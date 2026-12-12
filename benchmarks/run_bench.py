#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Reproducible FLUX benchmark: speed (Python FLUX, Rust FLUX, Python json, and msgpack/cbor2
when installed) and wire size (raw and gzipped).

    cargo build --release --manifest-path rust/Cargo.toml
    python benchmarks/run_bench.py [--rust rust/target/release/flux-rs] [--min-ms 100] [--rounds 7]
                                   [--out benchmarks/results.json]

Timing: each operation is repeated until one round takes at least --min-ms, then --rounds rounds
are timed and the median per-call time is reported. Rust is timed inside flux-rs (native calls,
no Python involved); everything else is timed in this Python process. gzip is level 6 with a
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
from collections.abc import Callable
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from flux_protocol import FluxClient, __version__, decode, encode  # noqa: E402
from flux_protocol.client import gzip_bytes  # noqa: E402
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
    client = FluxClient()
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
    result: dict[str, Any] = {
        "measured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "machine": machine(),
        "method": {"min_ms_per_round": args.min_ms, "rounds": args.rounds, "statistic": "median ns per call",
                   "gzip": "level 6, mtime=0", "json": "json.dumps(separators=(',', ':'), ensure_ascii=False)",
                   "rust": "timed natively inside flux-rs bench (no Python/FFI overhead)" if rust else "not run"},
        "notes": [] if (msgpack and cbor2) else ["msgpack and/or cbor2 not installed: those columns are absent"],
        "rows": rows,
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
    print("\n| Payload | json enc | json dec | FLUX-py enc | FLUX-py dec | FLUX-rs enc | FLUX-rs dec "
          "| msgpack enc | msgpack dec |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")

    def us(v: float | None) -> str:
        return "-" if v is None else f"{v / 1000:.2f}"
    for r in rows:
        sp = r["speed_ns"]
        print(f"| {r['payload']} | {us(sp['json_encode_ns'])} | {us(sp['json_decode_ns'])} | "
              f"{us(sp['flux_py_encode_ns'])} | {us(sp['flux_py_decode_ns'])} | {us(sp.get('flux_rs_encode_ns'))} | "
              f"{us(sp.get('flux_rs_decode_ns'))} | {us(sp.get('msgpack_encode_ns'))} | "
              f"{us(sp.get('msgpack_decode_ns'))} |")
    print(f"\n(times in microseconds per call; wrote {os.path.relpath(args.out, ROOT)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
