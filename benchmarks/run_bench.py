#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Reproducible FLUX benchmark: speed (Python FLUX, Python calling the Rust core through ctypes,
native Rust FLUX, Python json, and msgpack/cbor2 when installed), wire size (raw and gzipped), a
stream of small repetitive agent messages (dictionary and session against gzipped JSON), and a
held-out corpus that checks how often FluxClient.recommend() picks the smallest encoding.

    cargo build --release --manifest-path rust/Cargo.toml
    python benchmarks/run_bench.py [--rust rust/target/release/flux-rs] [--min-ms 100] [--rounds 7]
                                   [--out benchmarks/results.json]

Timing: each operation is repeated until one round takes at least --min-ms, then --rounds rounds
are timed and the median per-call time is reported. Rust is timed inside flux-rs (native calls,
no Python involved); "FLUX py->rs" is the Python API backed by the Rust shared library (ctypes,
includes the json.dumps/json.loads boundary); everything else is timed in this Python process. gzip is level 6 with a
zeroed header timestamp.
"""

from __future__ import annotations

import argparse
import datetime
import functools
import importlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import zlib
from collections.abc import Callable
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from benchmarks.corpus import corpus  # noqa: E402
from flux_protocol import (  # noqa: E402
    FluxClient,
    FluxDictionary,
    FluxError,
    FluxSession,
    __version__,
    decode,
    encode,
    native,
)
from flux_protocol.client import gzip_bytes, json_bytes  # noqa: E402
from flux_protocol.tagged import to_tagged  # noqa: E402


def _optional(name: str) -> Any:
    """Import an optional comparison library, or None when it is not installed."""
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def _dist_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


msgpack: Any = _optional("msgpack")
cbor2: Any = _optional("cbor2")


def payloads() -> dict[str, Any]:
    """Deterministic sample payloads (the first five are the ones quoted in FLUX 0.2's README)."""
    words = ("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november "
             "oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu").split()
    return {
        "small function call": {"function": "process_batch",
                                "args": {"items": [1, 2, 3, 4, 5], "priority": "high"}},
        "agent message, 20 repeats": {"agent_id": "planner_01", "action": "delegate_task", "target": "executor_02",
                                      "payload": {"task_type": "analysis", "data": ["analysis"] * 20}},
        "demo agent message": {"agent_id": "planner_01", "action": "delegate_task", "target": "executor_02",
                               "payload": {"task_type": "analysis", "data": ["analysis", "analysis", "ok"]}},
        "50 event records": [{"id": i, "status": "ok", "type": "event"} for i in range(50)],
        "200 event records": [{"id": i, "status": "ready", "channel": "jobs"} for i in range(200)],
        "20 search results (unique text)": {"query": "rubidium clock", "results": [
            {"rank": i, "title": " ".join(words[(i + k) % 26] for k in range(5)).title(),
             "url": f"https://example.org/{words[i % 26]}/{i * 7919}",
             "snippet": " ".join(words[(i * 3 + k * 5) % 26] for k in range(24))} for i in range(20)]},
        "256 floats (embedding-like)": [round(((i * 7919) % 1000) / 997.0 - 0.5, 6) for i in range(256)],
    }


def time_ns(fn: Callable[[], Any], min_ms: int, rounds: int) -> float:
    iters = 1
    while True:
        start = time.perf_counter_ns()
        for _ in range(iters):
            fn()
        if time.perf_counter_ns() - start >= min_ms * 1_000_000:
            break
        iters *= 2
    samples = []
    for _ in range(rounds):
        start = time.perf_counter_ns()
        for _ in range(iters):
            fn()
        samples.append((time.perf_counter_ns() - start) / iters)
    samples.sort()
    return samples[len(samples) // 2]


def compact_json(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def rust_bench(binary: str, data: dict[str, Any], min_ms: int, rounds: int) -> dict[str, dict]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
        json.dump(to_tagged(data), tmp)
    try:
        out = subprocess.run([binary, "bench", tmp.name, "--min-ms", str(min_ms), "--rounds", str(rounds)],
                             capture_output=True, text=True, check=True, timeout=1800)
    finally:
        os.unlink(tmp.name)
    return {row["name"]: row for row in json.loads(out.stdout)}


STREAM_DICT = ["type", "agent", "call_id", "tool", "args", "status", "step", "ts", "progress", "result",
               "tool_call", "tool_result", "heartbeat", "ok", "running", "planner-01", "executor-02", "web_search",
               "read_file", "query", "path"]


def agent_stream(n: int = 300) -> list[Any]:
    """Small, repetitive agent messages, the traffic a dictionary or session is meant for."""
    out: list[Any] = []
    for i in range(n):
        kind = i % 3
        if kind == 0:
            out.append({"type": "tool_call", "agent": "planner-01", "call_id": f"c{i:05d}",
                        "tool": ("web_search", "read_file")[i % 2],
                        "args": {"query": f"item {i % 17}"} if i % 2 == 0 else {"path": f"docs/{i % 11}.md"}})
        elif kind == 1:
            out.append({"type": "tool_result", "agent": "executor-02", "call_id": f"c{i - 1:05d}", "status": "ok",
                        "result": {"items": i % 7, "ms": 20 + i % 13}})
        else:
            out.append({"type": "heartbeat", "agent": "executor-02", "status": "running", "step": i,
                        "ts": 1765500000 + i, "progress": round(i / n, 3)})
    return out


def stream_bench(min_ms: int, rounds: int) -> dict[str, Any]:
    msgs = agent_stream()
    d = FluxDictionary(STREAM_DICT)
    zdict = compact_json(STREAM_DICT)

    def json_each() -> list[bytes]:
        return [compact_json(m) for m in msgs]

    def gzip_each() -> list[bytes]:
        return [gzip_bytes(compact_json(m)) for m in msgs]

    def deflate_zdict_each() -> list[bytes]:
        out = []
        for m in msgs:
            z = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=zdict)
            out.append(z.compress(compact_json(m)) + z.flush())
        return out

    def deflate_stream() -> list[bytes]:
        z = zlib.compressobj(6, zlib.DEFLATED, -15)
        return [z.compress(compact_json(m)) + z.flush(zlib.Z_SYNC_FLUSH) for m in msgs]

    def flux_each() -> list[bytes]:
        return [encode(m) for m in msgs]

    def flux_dict_each() -> list[bytes]:
        return [encode(m, dictionary=d) for m in msgs]

    def flux_session(dictionary: FluxDictionary | None = None) -> list[bytes]:
        tx = FluxSession(1, dictionary=dictionary)
        return [tx.encode(m) for m in msgs]

    variants: dict[str, Callable[[], list[bytes]]] = {
        "json": json_each, "json_gzip_per_message": gzip_each, "deflate_zdict_per_message": deflate_zdict_each,
        "deflate_stream_sync_flush": deflate_stream, "flux": flux_each, "flux_dictionary": flux_dict_each,
        "flux_session": flux_session, "flux_session_dictionary": functools.partial(flux_session, d)}
    # check the FLUX variants really decode to the same messages before reporting anything
    rx, rxd = FluxSession(1), FluxSession(1, dictionary=d)
    assert [rx.decode(f) for f in flux_session()] == msgs
    assert [rxd.decode(f) for f in flux_session(d)] == msgs
    assert [decode(f, dictionary=d) for f in flux_dict_each()] == msgs
    inflate = zlib.decompressobj(-15)
    assert [json.loads(inflate.decompress(b)) for b in deflate_stream()] == msgs
    rows = {}
    for name, fn in variants.items():
        frames = fn()
        rows[name] = {"total_bytes": sum(map(len, frames)), "mean_bytes": round(sum(map(len, frames)) / len(msgs), 1),
                      "encode_ns_per_message": round(time_ns(fn, min_ms, rounds) / len(msgs), 1),
                      "stateful": name in ("deflate_stream_sync_flush", "flux_session", "flux_session_dictionary")}
    return {"messages": len(msgs), "dictionary_strings": len(STREAM_DICT), "rows": rows}


def recommend_validation(client: FluxClient) -> dict[str, Any]:
    """recommend() against the actual smallest encoding on the held-out corpus (no tuning)."""
    rows: list[dict[str, Any]] = []
    misses: list[dict[str, Any]] = []
    for name, value in corpus().items():
        f = encode(value)
        sizes = {"flux": len(f), "flux_gzip": len(gzip_bytes(f))}
        try:
            j = json_bytes(value)
            sizes.update(json=len(j), json_gzip=len(gzip_bytes(j)))
        except FluxError:
            pass  # bytes: JSON cannot carry it, only the FLUX options compete
        smallest = min(sizes, key=lambda k: sizes[k])
        rec = client.recommend(value)
        picked = rec.codec + ("_gzip" if rec.gzip else "")
        row = {"payload": name, "picked": picked, "smallest": smallest, "picked_bytes": sizes[picked],
               "smallest_bytes": sizes[smallest], "overhead_pct": round(100 * (sizes[picked] / sizes[smallest] - 1), 1)}
        rows.append(row)
        if picked != smallest:
            misses.append(row)
    total_picked = sum(r["picked_bytes"] for r in rows)
    total_best = sum(r["smallest_bytes"] for r in rows)
    return {"payloads": len(rows), "hits": len(rows) - len(misses),
            "hit_rate": round((len(rows) - len(misses)) / len(rows), 3),
            "bytes_vs_oracle_pct": round(100 * (total_picked / total_best - 1), 2),
            "worst_overhead_pct": max(r["overhead_pct"] for r in rows), "misses": misses, "rows": rows}


def machine() -> dict:
    cpu = platform.processor() or ""
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    rustc = ""
    try:
        rustc = subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=False).stdout.strip()
    except OSError:
        pass
    return {"cpu": cpu, "cpus": os.cpu_count(), "os": platform.platform(), "python": platform.python_version(),
            "rustc": rustc, "flux": __version__,
            "msgpack": _dist_version("msgpack") if msgpack else None,
            "cbor2": _dist_version("cbor2") if cbor2 else None}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="FLUX benchmark")
    ap.add_argument("--rust", default=os.path.join(ROOT, "rust", "target", "release", "flux-rs"))
    ap.add_argument("--min-ms", type=int, default=100)
    ap.add_argument("--rounds", type=int, default=7)
    ap.add_argument("--out", default=os.path.join(ROOT, "benchmarks", "results.json"))
    args = ap.parse_args(argv)
    data = payloads()
    rust = rust_bench(args.rust, data, args.min_ms, args.rounds) if os.path.isfile(args.rust) else {}
    client = FluxClient(backend="python")
    nat = native.native_codec()
    rows: list[dict[str, Any]] = []
    for name, value in data.items():
        j = compact_json(value)
        f = encode(value)
        assert decode(f) == value and json.loads(j) == value
        rec = client.recommend(value)
        sizes: dict[str, int] = {"json": len(j), "json_gzip": len(gzip_bytes(j)),
                                 "flux": len(f), "flux_gzip": len(gzip_bytes(f))}
        speed: dict[str, float] = {
            "json_encode_ns": time_ns(functools.partial(json.dumps, value, separators=(",", ":"), ensure_ascii=False),
                                      args.min_ms, args.rounds),
            "json_decode_ns": time_ns(functools.partial(json.loads, j), args.min_ms, args.rounds),
            "flux_py_encode_ns": time_ns(functools.partial(encode, value), args.min_ms, args.rounds),
            "flux_py_decode_ns": time_ns(functools.partial(decode, f), args.min_ms, args.rounds),
        }
        if rust:
            assert rust[name]["flux_bytes"] == len(f), name
            speed["flux_rs_encode_ns"] = float(rust[name]["encode_ns"])
            speed["flux_rs_decode_ns"] = float(rust[name]["decode_ns"])
        if nat is not None:
            assert nat.encode(value) == f and nat.decode(f) == value, name
            speed["flux_native_encode_ns"] = time_ns(functools.partial(nat.encode, value), args.min_ms, args.rounds)
            speed["flux_native_decode_ns"] = time_ns(functools.partial(nat.decode, f), args.min_ms, args.rounds)
        if msgpack is not None:
            m = msgpack.packb(value, use_bin_type=True)
            sizes.update(msgpack=len(m), msgpack_gzip=len(gzip_bytes(m)))
            speed["msgpack_encode_ns"] = time_ns(functools.partial(msgpack.packb, value, use_bin_type=True),
                                                 args.min_ms, args.rounds)
            speed["msgpack_decode_ns"] = time_ns(functools.partial(msgpack.unpackb, m, raw=False),
                                                 args.min_ms, args.rounds)
        if cbor2 is not None:
            c = cbor2.dumps(value)
            sizes.update(cbor=len(c), cbor_gzip=len(gzip_bytes(c)))
            speed["cbor2_encode_ns"] = time_ns(functools.partial(cbor2.dumps, value), args.min_ms, args.rounds)
            speed["cbor2_decode_ns"] = time_ns(functools.partial(cbor2.loads, c), args.min_ms, args.rounds)
        smallest = min(("json", "json_gzip", "flux", "flux_gzip"), key=lambda k: sizes[k])
        picked = rec.codec + ("_gzip" if rec.gzip else "")
        rows.append({"payload": name, "sizes": sizes, "speed_ns": {k: round(v, 1) for k, v in speed.items()},
                     "recommend": picked, "smallest_json_or_flux": smallest})
    stream = stream_bench(args.min_ms, args.rounds)
    validation = recommend_validation(client)
    result: dict[str, Any] = {
        "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "machine": machine(),
        "method": {"min_ms_per_round": args.min_ms, "rounds": args.rounds, "statistic": "median ns per call",
                   "gzip": "level 6, mtime=0", "json": "json.dumps(separators=(',', ':'), ensure_ascii=False)",
                   "rust": "timed natively inside flux-rs bench (no Python/FFI overhead)" if rust else "not run",
                   "native": ("Python API on the Rust cdylib via ctypes (json.dumps + FFI + Rust transcoder; "
                              "decode: Rust -> JSON text -> json.loads)") if nat else "shared library not built"},
        "notes": ([] if (msgpack and cbor2) else ["msgpack and/or cbor2 not installed: those columns are absent"])
        + ["rows: in-sample payloads (the policy thresholds were chosen from these)",
           "recommend_validation: held-out corpus (benchmarks/corpus.py), thresholds not tuned on it"],
        "rows": rows,
        "agent_stream": stream,
        "recommend_validation": validation,
    }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")
    print(f"machine: {result['machine']['cpu']} | Python {result['machine']['python']} | {result['machine']['rustc']}")
    print("\n| Payload | JSON | JSON+gz | FLUX | FLUX+gz | msgpack | CBOR | policy pick | smallest |")
    print("|---|---:|---:|---:|---:|---:|---:|---|---|")
    for r in rows:
        s = r["sizes"]
        print(f"| {r['payload']} | {s['json']} | {s['json_gzip']} | {s['flux']} | {s['flux_gzip']} | "
              f"{s.get('msgpack', '-')} | {s.get('cbor', '-')} | {r['recommend']} | {r['smallest_json_or_flux']} |")
    print("\n| Payload | json enc | json dec | FLUX-py enc | FLUX-py dec | FLUX py->rs enc | FLUX py->rs dec "
          "| FLUX-rs enc | FLUX-rs dec | msgpack enc | msgpack dec |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

    def us(v: float | None) -> str:
        return "-" if v is None else f"{v / 1000:.2f}"
    for r in rows:
        sp = r["speed_ns"]
        print(f"| {r['payload']} | {us(sp['json_encode_ns'])} | {us(sp['json_decode_ns'])} | "
              f"{us(sp['flux_py_encode_ns'])} | {us(sp['flux_py_decode_ns'])} | "
              f"{us(sp.get('flux_native_encode_ns'))} | {us(sp.get('flux_native_decode_ns'))} | "
              f"{us(sp.get('flux_rs_encode_ns'))} | "
              f"{us(sp.get('flux_rs_decode_ns'))} | {us(sp.get('msgpack_encode_ns'))} | "
              f"{us(sp.get('msgpack_decode_ns'))} |")
    print(f"\nAgent stream ({stream['messages']} small messages; bytes total / mean, encode us per message):")
    print("| Variant | total bytes | mean bytes | enc us/msg | stateful |")
    print("|---|---:|---:|---:|---|")
    for vname, row in stream["rows"].items():
        print(f"| {vname} | {row['total_bytes']} | {row['mean_bytes']} | {row['encode_ns_per_message'] / 1000:.2f} | "
              f"{'yes' if row['stateful'] else 'no'} |")
    v = validation
    print(f"\nrecommend() on the held-out corpus: {v['hits']}/{v['payloads']} picked the smallest "
          f"({v['hit_rate']:.0%}); total bytes {v['bytes_vs_oracle_pct']}% over always-smallest; "
          f"worst miss {v['worst_overhead_pct']}%")
    for miss in v["misses"]:
        print(f"  miss: {miss['payload']}: picked {miss['picked']} ({miss['picked_bytes']} B), "
              f"smallest {miss['smallest']} ({miss['smallest_bytes']} B, +{miss['overhead_pct']}%)")
    print(f"\n(times in microseconds per call; wrote {os.path.relpath(args.out, ROOT)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
