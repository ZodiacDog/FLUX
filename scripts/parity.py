#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Cross-language parity: Python and Rust must produce byte-identical frames and identical
results (value or error code) for the same input.

    python scripts/parity.py [--rust rust/target/release/flux-rs] [--count 3000] [--seed 1] [--json]

1. Python-generated random values: Rust encodes the same bytes as Python; Rust decodes Python's
   frames to the same value.
2. Rust-generated random values (flux-rs fuzz-gen): Python decodes them to the same value and
   re-encodes the same bytes.
3. Corrupted frames (random byte flips, cuts and insertions, half of them with the CRC repaired
   so the payload parser is reached): both decoders return the same value or the same error code.
4. The golden vectors through the Rust CLI (plain, extended options, sessions).
5. Pre-shared dictionary frames, 6. HMAC-SHA256 signed frames (with and without a dictionary),
7. streaming sessions (plain; dictionary + signed + small learned table): byte-identical both ways.
8. Tampering: every byte position of signed frames flipped; both reject with the same code.
9. Corrupted dictionary/signed frames (CRC and tag repaired half the time): same result.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from flux_protocol import FluxError, decode_envelope, encode  # noqa: E402
from flux_protocol.codec import FluxDictionary, scan_varint  # noqa: E402
from flux_protocol.session import FluxSession  # noqa: E402
from flux_protocol.tagged import from_tagged, to_tagged  # noqa: E402

DEFAULT_RUST = os.path.join(ROOT, "rust", "target", "release", "flux-rs")
WORDS = ["", "a", "agent", "status", "ready", "\u00e9t\u00e9", "\u65e5\u672c", "\U0001f600", "id", "x\ny"]
DICT_WORDS = ["agent", "status", "ready", "\u65e5\u672c", "id", "tool", "args", "result"]
KEY = b"parity-key-\x00\xff"


def rand_value(rng: random.Random, depth: int = 0, max_depth: int = 5) -> object:
    kind = rng.randrange(7 if depth >= max_depth else 9)
    if kind == 0:
        return None
    if kind == 1:
        return rng.random() < 0.5
    if kind == 2:
        return rng.choice([2**63 - 1, -(2**63), rng.randint(-150, 150), rng.randint(-(2**63), 2**63 - 1),
                           rng.randint(-(2**20), 2**20)])
    if kind == 3:
        pick = rng.randrange(6)
        if pick == 0:
            return rng.choice([float("nan"), float("inf"), float("-inf"), -0.0])
        bits = struct.unpack("<d", rng.getrandbits(64).to_bytes(8, "little"))[0] if pick == 1 else None
        return bits if bits is not None and bits == bits else rng.uniform(-1e12, 1e12)
    if kind in (4, 5):
        return rng.choice(WORDS)
    if kind == 6:
        return bytes(rng.randrange(256) for _ in range(rng.randrange(6)))
    if kind == 7:
        return [rand_value(rng, depth + 1, max_depth) for _ in range(rng.randrange(5))]
    return {rng.choice(WORDS): rand_value(rng, depth + 1, max_depth) for _ in range(rng.randrange(5))}


def run_rust(binary: str, args: list[str], lines: list[str]) -> list[str]:
    out = subprocess.run([binary, *args], input="\n".join(lines) + "\n", capture_output=True, text=True,
                         timeout=600, check=True)
    return out.stdout.splitlines()


def py_result(blob: bytes, **options: object) -> str:
    try:
        env = decode_envelope(blob, **options)  # type: ignore[arg-type]
    except FluxError as exc:
        return f"ERR {int(exc.code)}"
    return json.dumps([int(env.message_type), to_tagged(env.payload)], ensure_ascii=False, separators=(",", ":"))


def py_session_result(session: FluxSession, blob: bytes) -> str:
    try:
        env = session.decode_envelope(blob)
    except FluxError as exc:
        return f"ERR {int(exc.code)}"
    return json.dumps([int(env.message_type), to_tagged(env.payload)], ensure_ascii=False, separators=(",", ":"))


def norm(line: str) -> str:
    return line if line.startswith("ERR") else json.dumps(json.loads(line), ensure_ascii=False, separators=(",", ":"))


def mutate(rng: random.Random, blob: bytes) -> bytes:
    b = bytearray(blob)
    op = rng.randrange(4)
    if op == 0 and b:
        for _ in range(rng.randint(1, 3)):
            b[rng.randrange(len(b))] = rng.randrange(256)
    elif op == 1 and b:
        del b[rng.randrange(len(b)):]
    elif op == 2:
        b.insert(rng.randrange(len(b) + 1), rng.randrange(256))
    else:
        b += bytes([rng.randrange(256)])
    if rng.random() < 0.5 and len(b) > 9 and b[:4] in (b"FLX2", b"FLX3"):
        b = bytearray(repair(bytes(b)))
    return bytes(b)


def repair(b: bytes, key: bytes = KEY) -> bytes:
    """Recompute the CRC (and the HMAC tag of a signed FLX3 frame) so deeper checks are reached."""
    i, flags = 5, 0
    if b[:4] == b"FLX3":
        flags, i = b[5], 6
        i += 4 if flags & 1 else 0
        if flags & 2:
            _, i, status = scan_varint(b, i + 4, len(b))
            if status not in (0, 3):
                return b
    length, start, status = scan_varint(b, i, len(b))
    if status not in (0, 3) or start + length > len(b):
        return b
    body = b[:start + length]
    body += struct.pack("<I", zlib.crc32(body))
    if flags & 4:
        body += hmac.new(key, body, hashlib.sha256).digest()
    return body


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rust", default=os.environ.get("FLUX_RS", DEFAULT_RUST))
    ap.add_argument("--count", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isfile(args.rust):
        print(f"flux-rs not found at {args.rust}; build it with: cargo build --release --manifest-path rust/Cargo.toml",
              file=sys.stderr)
        return 2
    rng = random.Random(args.seed)
    report: dict[str, dict] = {}

    # 1. Python values -> both encoders; Python frames -> Rust decoder
    values = [(rng.randrange(256), rand_value(rng)) for _ in range(args.count)]
    py_frames = [encode(v, t) for t, v in values]
    rust_hex = run_rust(args.rust, ["batch-encode"],
                        [json.dumps([t, to_tagged(v)], ensure_ascii=True) for t, v in values])
    same_bytes = sum(a.hex() == b for a, b in zip(py_frames, rust_hex, strict=True))
    rust_dec = run_rust(args.rust, ["batch-decode"], [f.hex() for f in py_frames])
    same_values = sum(norm(r) == py_result(f) for r, f in zip(rust_dec, py_frames, strict=True))
    report["python_values"] = {"cases": len(values), "byte_identical": same_bytes, "rust_decodes_same": same_values,
                               "wire_bytes": sum(len(f) for f in py_frames)}

    # 2. Rust values -> Python decode + re-encode
    rows = [json.loads(line) for line in run_rust(args.rust, ["fuzz-gen", "--seed", str(args.seed),
                                                               "--count", str(args.count)], [])]
    py_decodes = py_reencodes = 0
    for row in rows:
        blob = bytes.fromhex(row["hex"])
        env = decode_envelope(blob)
        py_decodes += to_tagged(env.payload) == row["value"] and int(env.message_type) == row["type"]
        py_reencodes += encode(from_tagged(row["value"]), row["type"]) == blob
    report["rust_values"] = {"cases": len(rows), "python_decodes_same": py_decodes, "byte_identical": py_reencodes}

    # 3. corrupted frames
    corrupt = [mutate(rng, rng.choice(py_frames)) for _ in range(args.count * 2)]
    rust_res = run_rust(args.rust, ["batch-decode"], [c.hex() for c in corrupt])
    agree = 0
    errors = 0
    mismatches: list[dict[str, str]] = []
    for blob, rres in zip(corrupt, rust_res, strict=True):
        pres = py_result(blob)
        errors += pres.startswith("ERR")
        if norm(rres) == pres:
            agree += 1
        elif len(mismatches) < 5:
            mismatches.append({"hex": blob.hex(), "python": pres, "rust": rres})
    report["corrupt_frames"] = {"cases": len(corrupt), "agree": agree, "rejected": errors, "mismatches": mismatches}

    # 4. golden vectors through the CLI
    with open(os.path.join(ROOT, "vectors", "golden.json"), encoding="utf-8") as handle:
        golden = json.load(handle)
    enc_lines = [json.dumps([row["message_type"], row["value"]]) for row in golden["valid"]]
    g_hex = run_rust(args.rust, ["batch-encode"], enc_lines)
    g_ok = sum(h == row["hex"] for h, row in zip(g_hex, golden["valid"], strict=True))
    plain_invalid = [row for row in golden["invalid"] if not row["options"]]
    g_err = run_rust(args.rust, ["batch-decode"], [row["hex"] for row in plain_invalid])
    g_err_ok = sum(line == f"ERR {row['error']}" for line, row in zip(g_err, plain_invalid, strict=True))
    report["golden_cli"] = {"valid": len(golden["valid"]), "valid_identical": g_ok,
                            "invalid": len(plain_invalid), "invalid_same_code": g_err_ok}

    # 4b. golden extended / option-carrying invalid / session vectors through the CLI
    tmp = tempfile.mkdtemp(prefix="flux-parity-")
    dict_files: dict[str, str] = {}

    def ext_args(dictionary: list[str] | None, key_hex: str | None) -> list[str]:
        out: list[str] = []
        if dictionary is not None:
            name = json.dumps(dictionary)
            if name not in dict_files:
                dict_files[name] = os.path.join(tmp, f"dict{len(dict_files)}.json")
                with open(dict_files[name], "w", encoding="utf-8") as handle:
                    handle.write(name)
            out += ["--dict", dict_files[name]]
        if key_hex is not None:
            out += ["--key", key_hex]
        return out

    g_ext_ok = 0
    for row in golden["extended"]:
        flags = ext_args(row["dictionary"], row["key_hex"])
        got = run_rust(args.rust, ["batch-encode", *flags], [json.dumps([row["message_type"], row["value"]])])
        back = run_rust(args.rust, ["batch-decode", *flags], [row["hex"]])
        g_ext_ok += got == [row["hex"]] and norm(back[0]) == json.dumps([row["message_type"], row["value"]],
                                                                          ensure_ascii=False, separators=(",", ":"))
    g_opt_ok = 0
    opt_invalid = [row for row in golden["invalid"] if row["options"]]
    for row in opt_invalid:
        o = row["options"]
        flags = ext_args(o.get("dictionary"), o.get("key_hex"))
        for name in ("max_depth", "max_payload"):
            if name in o:
                flags += [f"--{name.replace('_', '-')}", str(o[name])]
        if o.get("strict_types"):
            flags.append("--strict-types")
        if o.get("require_auth"):
            flags.append("--require-auth")
        if "session" in o:
            flags += ["--session", str(o["session"]["session_id"])]
        g_opt_ok += run_rust(args.rust, ["batch-decode", *flags], [row["hex"]]) == [f"ERR {row['error']}"]
    g_sess_ok = 0
    for row in golden["sessions"]:
        flags = [*ext_args(row["dictionary"], row["key_hex"]),
                 "--session", str(row["session_id"]), "--max-learned", str(row["max_learned"]),
                 "--learn-max-len", str(row["learn_max_len"])]
        msgs = row["messages"]
        got = run_rust(args.rust, ["batch-encode", *flags], [json.dumps([m["message_type"], m["value"]]) for m in msgs])
        back = run_rust(args.rust, ["batch-decode", *flags], [m["hex"] for m in msgs])
        g_sess_ok += got == [m["hex"] for m in msgs] and [norm(x) for x in back] == [
            json.dumps([m["message_type"], m["value"]], ensure_ascii=False, separators=(",", ":")) for m in msgs]
    report["golden_cli"].update({"extended": len(golden["extended"]), "extended_identical": g_ext_ok,
                                 "invalid_with_options": len(opt_invalid), "invalid_with_options_same_code": g_opt_ok,
                                 "sessions": len(golden["sessions"]), "sessions_identical": g_sess_ok})

    # 5-7. dictionary, signed, session streams: Python vs Rust byte-for-byte
    dictionary = FluxDictionary(DICT_WORDS)
    dict_flags = ext_args(DICT_WORDS, None)
    n_ext = max(50, args.count // 3)
    ext_values = values[:n_ext]
    lines = [json.dumps([t, to_tagged(v)], ensure_ascii=True) for t, v in ext_values]
    ext_report: dict[str, dict] = {}
    for label, dct, key in (("dictionary", dictionary, None), ("signed", None, KEY),
                            ("signed_dictionary", dictionary, KEY)):
        flags = (dict_flags if dct else []) + (["--key", KEY.hex()] if key else [])
        py = [encode(v, t, dictionary=dct, key=key) for t, v in ext_values]
        rs = run_rust(args.rust, ["batch-encode", *flags], lines)
        rs_dec = run_rust(args.rust, ["batch-decode", *flags], [f.hex() for f in py])
        ext_report[label] = {
            "cases": len(py),
            "byte_identical": sum(a.hex() == b for a, b in zip(py, rs, strict=True)),
            "rust_decodes_same": sum(norm(r) == py_result(f, dictionary=dct, key=key)
                                     for r, f in zip(rs_dec, py, strict=True)),
        }
    stream_values = [(t, v) for t, v in values[: max(200, args.count // 5)]]
    stream_lines = [json.dumps([t, to_tagged(v)], ensure_ascii=True) for t, v in stream_values]
    for label, kwargs, flags in (
        ("session", {}, ["--session", "77"]),
        ("session_dictionary_signed_small_table", {"dictionary": dictionary, "key": KEY, "max_learned": 16,
                                                   "learn_max_len": 6},
         [*dict_flags, "--key", KEY.hex(), "--session", "4026531840", "--max-learned", "16",
          "--learn-max-len", "6"]),
    ):
        sid = int(flags[flags.index("--session") + 1])
        tx = FluxSession(sid, **kwargs)  # type: ignore[arg-type]
        rx = FluxSession(sid, **kwargs)  # type: ignore[arg-type]
        py = [tx.encode(v, t) for t, v in stream_values]
        rs = run_rust(args.rust, ["batch-encode", *flags], stream_lines)
        rs_dec = run_rust(args.rust, ["batch-decode", *flags], [f.hex() for f in py])
        ext_report[label] = {
            "cases": len(py),
            "byte_identical": sum(a.hex() == b for a, b in zip(py, rs, strict=True)),
            "rust_decodes_same": sum(norm(r) == py_session_result(rx, f) for r, f in zip(rs_dec, py, strict=True)),
            "wire_bytes": sum(len(f) for f in py),
            "plain_wire_bytes": sum(len(encode(v, t)) for t, v in stream_values),
        }
    report["extensions"] = ext_report

    # 8. tamper every byte of signed frames
    signed = [encode(v, t, dictionary=dictionary, key=KEY) for t, v in values[:40]]
    tampered = []
    for f in signed:
        for i in range(len(f)):
            t = bytearray(f)
            t[i] ^= 0x01
            tampered.append(bytes(t))
    rs = run_rust(args.rust, ["batch-decode", *dict_flags, "--key", KEY.hex()], [t.hex() for t in tampered])
    py_t = [py_result(t, dictionary=dictionary, key=KEY) for t in tampered]
    report["tamper"] = {"frames": len(signed), "positions": len(tampered),
                        "python_rejected": sum(p.startswith("ERR") for p in py_t),
                        "rust_rejected": sum(r.startswith("ERR") for r in rs),
                        "same_code": sum(p == r for p, r in zip(py_t, rs, strict=True)),
                        "auth_failed": sum(p == "ERR 18" for p in py_t)}

    # 9. corrupted extended frames
    pool = [encode(v, t, dictionary=dictionary, key=KEY if i % 2 else None) for i, (t, v) in enumerate(ext_values)]
    corrupt_ext = [mutate(rng, rng.choice(pool)) for _ in range(args.count)]
    rs = run_rust(args.rust, ["batch-decode", *dict_flags, "--key", KEY.hex()], [c.hex() for c in corrupt_ext])
    agree_ext = 0
    for blob, rres in zip(corrupt_ext, rs, strict=True):
        pres = py_result(blob, dictionary=dictionary, key=KEY)
        if norm(rres) == pres:
            agree_ext += 1
        elif len(mismatches) < 10:
            mismatches.append({"hex": blob.hex(), "python": pres, "rust": rres})
    report["corrupt_extended"] = {"cases": len(corrupt_ext), "agree": agree_ext}

    ext_ok = all(r["byte_identical"] == r["rust_decodes_same"] == r["cases"] for r in ext_report.values())
    tp = report["tamper"]
    ok = (same_bytes == same_values == len(values) and py_decodes == py_reencodes == len(rows)
          and agree == len(corrupt) and g_ok == len(golden["valid"]) and g_err_ok == len(plain_invalid)
          and g_ext_ok == len(golden["extended"]) and g_opt_ok == len(opt_invalid)
          and g_sess_ok == len(golden["sessions"]) and ext_ok
          and tp["python_rejected"] == tp["rust_rejected"] == tp["same_code"] == tp["positions"]
          and agree_ext == len(corrupt_ext))
    report["ok"] = {"passed": ok}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        pv, rv, cf, gc = report["python_values"], report["rust_values"], report["corrupt_frames"], report["golden_cli"]
        print(f"[1] Python values: Rust bytes identical {pv['byte_identical']}/{pv['cases']}, "
              f"Rust decodes same {pv['rust_decodes_same']}/{pv['cases']}")
        print(f"[2] Rust values:   Python decodes same {rv['python_decodes_same']}/{rv['cases']}, "
              f"Python bytes identical {rv['byte_identical']}/{rv['cases']}")
        print(f"[3] Corrupt frames: same result {cf['agree']}/{cf['cases']} ({cf['rejected']} rejected)")
        for m in cf["mismatches"]:
            print("    MISMATCH", m)
        print(f"[4] Golden via CLI: encode {gc['valid_identical']}/{gc['valid']}, "
              f"errors {gc['invalid_same_code']}/{gc['invalid']}, extended {gc['extended_identical']}/"
              f"{gc['extended']}, option errors {gc['invalid_with_options_same_code']}/{gc['invalid_with_options']}, "
              f"sessions {gc['sessions_identical']}/{gc['sessions']}")
        for label, r in report["extensions"].items():
            extra = (f" ({r['wire_bytes']} wire bytes vs {r['plain_wire_bytes']} plain FLX2)"
                     if "wire_bytes" in r else "")
            print(f"[5-7] {label}: bytes identical {r['byte_identical']}/{r['cases']}, "
                  f"Rust decodes same {r['rust_decodes_same']}/{r['cases']}{extra}")
        print(f"[8] Tamper: {tp['positions']} flipped positions in {tp['frames']} signed frames; rejected "
              f"Python {tp['python_rejected']}, Rust {tp['rust_rejected']}, same code {tp['same_code']} "
              f"({tp['auth_failed']} AUTH_FAILED)")
        ce = report["corrupt_extended"]
        print(f"[9] Corrupt dictionary/signed frames: same result {ce['agree']}/{ce['cases']}")
        print("ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
