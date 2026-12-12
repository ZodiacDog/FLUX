#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Compile, round-trip and exhaustively run the FLUX SCRAWL policy programs.

  python3 scrawl/check_scrawl.py [--rust rust/target/release/flux-rs] [--json]

1. Every .scrawl file here: `rosetta check` (no notes or warnings), `rosetta compile` to
   frames/<name>.syn, `rosetta decompile` and recompile - the bytes must be identical, and the
   committed frame must match.
2. Every input combination of every program is rendered into its '# @inputs-begin' block, run on
   the rosetta 1.4.0 VM, and the yields are compared with flux_protocol/policy.py and, with
   --rust, with the Rust policy tables (`flux-rs policy-table`).
rosetta is found via $ROSETTA or PATH. Exits 1 on any mismatch.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from flux_protocol import policy  # noqa: E402

PROGRAMS: dict[str, dict[str, Any]] = {
    "frame_gate.scrawl": {
        "registers": ["R1", "R2", "R3", "R4", "R5", "R6", "R7"],
        "domain": list(itertools.product(range(4), range(3), range(2), range(2), range(3), range(3), range(3))),
        "expected": lambda i: [policy.frame_verdict(*i)],
        "sample": [0],
    },
    "message_router.scrawl": {
        "registers": ["R1"],
        "domain": [(t,) for t in range(256)],
        "expected": lambda i: list(policy.route_message(i[0])),
        "sample": [1, 1, 1],
    },
    "compression_policy.scrawl": {
        "registers": ["R1", "R2", "R3", "R4"],
        "domain": list(itertools.product(range(2), range(3), range(2), range(2))),
        "expected": lambda i: list(policy.compression_choice(*i)),
        "sample": [2, 1],
    },
}
RUST_KEYS = {"frame_gate.scrawl": "frame_gate", "message_router.scrawl": "message_router",
             "compression_policy.scrawl": "compression_policy"}


def find_rosetta() -> str | None:
    env = os.environ.get("ROSETTA")
    if env and os.path.isfile(env):
        return env
    return shutil.which("rosetta")


def run(rosetta: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([rosetta, *args], capture_output=True, text=True, timeout=60, check=False)


def yielded(output: str) -> list[int]:
    match = re.search(r"yielded: \[(.*?)\]", output)
    return [int(x) for x in match.group(1).split(",") if x.strip()] if match else []


def render_inputs(source: str, registers: list[str], values: tuple[int, ...]) -> str:
    """Replace the '# @inputs-begin' .. '# @inputs-end' block with one CAS line per non-zero input."""
    lines = source.split("\n")
    start, end = lines.index("# @inputs-begin"), lines.index("# @inputs-end")
    sets = [f"R9 = state.compare_and_swap({reg}, expected=0, new={val})"
            for reg, val in zip(registers, values, strict=True) if val]
    return "\n".join(lines[: start + 1] + sets + lines[end:])


def run_source(rosetta: str, source: str) -> tuple[int, list[int], str]:
    with tempfile.NamedTemporaryFile("w", suffix=".scrawl", delete=False, encoding="utf-8") as tmp:
        tmp.write(source)
    try:
        result = run(rosetta, "run", tmp.name)
    finally:
        os.unlink(tmp.name)
    return result.returncode, yielded(result.stdout), result.stderr


def check_program(rosetta: str, name: str, write: bool) -> dict:
    """check, compile, decompile + recompile, compare with the committed frame, run the shipped copy."""
    path = os.path.join(HERE, name)
    frame_path = os.path.join(HERE, "frames", name.replace(".scrawl", ".syn"))
    check = run(rosetta, "check", path)
    original = run(rosetta, "compile", path).stdout.split()
    frame = bytes.fromhex("".join(original)) if original else b""
    if write:
        os.makedirs(os.path.dirname(frame_path), exist_ok=True)
        with open(frame_path, "wb") as handle:
            handle.write(frame)
    committed = b""
    if os.path.isfile(frame_path):
        with open(frame_path, "rb") as handle:
            committed = handle.read()
    decompiled = run(rosetta, "decompile", frame_path).stdout if committed else ""
    with tempfile.NamedTemporaryFile("w", suffix=".scrawl", delete=False) as tmp:
        tmp.write(decompiled)
    again = run(rosetta, "compile", tmp.name).stdout.split()
    os.unlink(tmp.name)
    round_trip = bool(original) and again == original and committed == frame
    sample = run(rosetta, "run", path)
    ok = (check.returncode == 0 and not check.stderr.strip() and round_trip
          and sample.returncode == 0 and yielded(sample.stdout) == PROGRAMS[name]["sample"])
    return {"program": name, "ok": ok, "check": check.stdout.strip().replace(HERE + os.sep, ""),
            "notes": check.stderr.strip(),
            "frame_bytes": len(frame), "round_trip": round_trip, "sample_yields": yielded(sample.stdout)}


def rust_tables(binary: str) -> dict:
    out = subprocess.run([binary, "policy-table"], capture_output=True, text=True, timeout=60, check=True)
    tables = json.loads(out.stdout)
    return {prog: {tuple(row["inputs"]): row["yields"] for row in rows} for prog, rows in tables.items()}


def check_tables(rosetta: str, rust: dict | None) -> dict:
    """Run every input combination; compare SCRAWL VM vs Python (and Rust)."""
    report = {}
    for name, spec in PROGRAMS.items():
        with open(os.path.join(HERE, name), encoding="utf-8") as handle:
            source = handle.read()
        cases = agree_py = agree_rust = 0
        failures: list[dict[str, Any]] = []
        rust_rows = rust.get(RUST_KEYS[name]) if rust is not None else None
        if rust_rows is not None and len(rust_rows) != len(spec["domain"]):
            failures.append({"error": f"Rust table has {len(rust_rows)} rows, expected {len(spec['domain'])}"})
        for values in spec["domain"]:
            code, got, err = run_source(rosetta, render_inputs(source, spec["registers"], values))
            want = spec["expected"](values)
            cases += 1
            py_ok = code == 0 and got == want
            agree_py += py_ok
            rust_ok = True
            if rust_rows is not None:
                rust_ok = rust_rows.get(tuple(values)) == got and code == 0
                agree_rust += rust_ok
            if not (py_ok and rust_ok):
                failures.append({"inputs": list(values), "scrawl": got, "python": want,
                                 "rust": rust_rows.get(tuple(values)) if rust_rows else None, "stderr": err})
        report[name] = {"cases": cases, "python_agree": agree_py,
                        "rust_agree": agree_rust if rust_rows is not None else None, "failures": failures[:5]}
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--rust", help="path to flux-rs for three-way parity")
    parser.add_argument("--write-frames", action="store_true", help="rewrite scrawl/frames/*.syn")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)
    rosetta = find_rosetta()
    if not rosetta:
        print("rosetta 1.4 not found; install with: cargo install --git "
              "https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta", file=sys.stderr)
        return 2
    version = run(rosetta, "--version").stdout.strip()
    programs = [check_program(rosetta, name, args.write_frames) for name in PROGRAMS]
    tables = check_tables(rosetta, rust_tables(args.rust) if args.rust else None)
    failures = sum(not p["ok"] for p in programs) + sum(len(t["failures"]) > 0 for t in tables.values())
    report = {"rosetta": version, "programs": programs, "tables": tables, "ok": failures == 0}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(version)
        print("\n[1] check, compile, decompile/recompile round-trip, committed frame, shipped sample")
        for p in programs:
            print(f"  {'PASS' if p['ok'] else 'FAIL'} {p['program']}: {p['check']}; "
                  f"round-trip {'identical' if p['round_trip'] else 'DIFFERENT'}; sample yields {p['sample_yields']}")
        print("\n[2] exhaustive VM tables (SCRAWL VM vs Python" + (" vs Rust)" if args.rust else ")"))
        total = 0
        for name, t in tables.items():
            total += t["cases"]
            rust_part = f", Rust {t['rust_agree']}/{t['cases']}" if t["rust_agree"] is not None else ""
            status = "PASS" if not t["failures"] else "FAIL"
            print(f"  {status} {name}: Python {t['python_agree']}/{t['cases']}{rust_part}")
            for f in t["failures"]:
                print(f"      {f}")
        print(f"\n{total} VM runs; {'ALL PASS' if failures == 0 else f'{failures} FAILURE(S)'}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
