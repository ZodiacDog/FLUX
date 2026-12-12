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
4. The golden vectors through the Rust CLI.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import struct
import subprocess
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from flux_protocol import FluxError, decode_envelope, encode  # noqa: E402
from flux_protocol.codec import scan_varint  # noqa: E402
from flux_protocol.tagged import from_tagged, to_tagged  # noqa: E402

DEFAULT_RUST = os.path.join(ROOT, "rust", "target", "release", "flux-rs")
WORDS = ["", "a", "agent", "status", "ready", "\u00e9t\u00e9", "\u65e5\u672c", "\U0001f600", "id", "x\ny"]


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
    if rng.random() < 0.5 and len(b) > 9 and b[:4] == b"FLX2":
        length, start, status = scan_varint(bytes(b), 5, len(b))
        if status in (0, 3) and start + length <= len(b):
            body = bytes(b[:start + length])
            b = bytearray(body + struct.pack("<I", zlib.crc32(body)))
    return bytes(b)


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

    ok = (same_bytes == same_values == len(values) and py_decodes == py_reencodes == len(rows)
          and agree == len(corrupt) and g_ok == len(golden["valid"]) and g_err_ok == len(plain_invalid))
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
              f"errors {gc['invalid_same_code']}/{gc['invalid']}")
        print("ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
