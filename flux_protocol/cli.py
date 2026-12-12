# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""`flux-py` / `python -m flux_protocol`: encode, decode and inspect FLUX frames.

  flux-py encode [--type N] [--tagged] [--hex] < value.json > frame.flx
  flux-py decode [--tagged] [--hex] [--max-depth N] [--strict-types] < frame.flx
  flux-py inspect [--hex] < frame.flx
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import codec, policy
from .client import FluxClient
from .codec import FluxError
from .tagged import from_tagged, to_tagged
from .types import MessageType


def _read_input(as_hex: bool) -> bytes:
    raw = sys.stdin.buffer.read()
    return bytes.fromhex(raw.decode("ascii").strip()) if as_hex else raw


def _write_frame(frame: bytes, as_hex: bool) -> None:
    if as_hex:
        sys.stdout.write(frame.hex() + "\n")
    else:
        sys.stdout.buffer.write(frame)


def _stats(value: Any, depth: int = 1, acc: dict | None = None) -> dict:
    acc = acc if acc is not None else {"values": 0, "max_depth": 0}
    acc["values"] += 1
    if isinstance(value, (list, dict)):
        acc["max_depth"] = max(acc["max_depth"], depth)
        for item in value.values() if isinstance(value, dict) else value:
            _stats(item, depth + 1, acc)
    return acc


def _inspect(frame: bytes) -> dict:
    report: dict[str, Any] = {"frame_bytes": len(frame)}
    try:
        header = codec.read_header(frame)
    except FluxError as exc:
        report.update(ok=False, error=exc.code.name, detail=str(exc))
        return report
    route, reply, known = policy.route_message(header.message_type)
    stats = None
    try:
        value = codec.decode(frame)
        stats = _stats(value)
        stats["unique_strings"] = codec.encode_payload(value).unique_strings
        report["ok"] = True
    except FluxError as exc:
        report.update(ok=False, error=exc.code.name, detail=str(exc))
    names = {int(m): m.name for m in MessageType}
    report.update(version=header.version, message_type=header.message_type,
                  message_type_name=names.get(header.message_type, "UNKNOWN"),
                  route=policy.ROUTE_NAMES[route], reply_expected=bool(reply), known_type=bool(known),
                  payload_bytes=header.payload_end - header.payload_start, stats=stats)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="flux-py", description="FLUX binary codec (Python)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    enc = sub.add_parser("encode", help="JSON on stdin -> FLUX frame on stdout")
    enc.add_argument("--type", type=int, default=0, help="message type byte 0-255")
    enc.add_argument("--tagged", action="store_true", help="read the lossless tagged JSON form")
    enc.add_argument("--hex", action="store_true", help="write hex instead of raw bytes")
    dec = sub.add_parser("decode", help="FLUX frame on stdin -> JSON on stdout")
    dec.add_argument("--tagged", action="store_true", help="write the lossless tagged JSON form")
    dec.add_argument("--hex", action="store_true", help="read hex instead of raw bytes")
    dec.add_argument("--max-depth", type=int, default=codec.DEFAULT_MAX_DEPTH)
    dec.add_argument("--strict-types", action="store_true")
    ins = sub.add_parser("inspect", help="describe a frame")
    ins.add_argument("--hex", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "encode":
            obj = json.loads(sys.stdin.read())
            value = from_tagged(obj) if args.tagged else obj
            _write_frame(FluxClient().encode(value, args.type), args.hex)
        elif args.cmd == "decode":
            client = FluxClient(max_depth=args.max_depth, strict_types=args.strict_types)
            value = client.decode(_read_input(args.hex))
            out = to_tagged(value) if args.tagged else value
            print(json.dumps(out, ensure_ascii=False, allow_nan=args.tagged))
        else:
            print(json.dumps(_inspect(_read_input(args.hex)), indent=2))
    except FluxError as exc:
        print(f"error {exc.code.name}: {exc}", file=sys.stderr)
        return 1
    except (TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
