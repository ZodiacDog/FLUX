#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Regenerate vectors/golden.json from the Python implementation.

    python scripts/gen_vectors.py          # write vectors/golden.json
    python scripts/gen_vectors.py --check  # exit 1 if the file on disk differs

The Rust test suite (rust/tests/golden.rs) and tests/test_golden.py then check every vector
independently: valid values must encode to exactly these bytes and decode back; invalid frames
must fail with exactly the listed error code.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import sys
import zlib
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from flux_protocol import ErrorCode, FluxError, decode_envelope, encode  # noqa: E402
from flux_protocol.codec import Envelope, FluxDictionary, write_varint  # noqa: E402
from flux_protocol.session import FluxSession  # noqa: E402
from flux_protocol.tagged import to_tagged  # noqa: E402

OUT = os.path.join(ROOT, "vectors", "golden.json")


def frame(payload: bytes, message_type: int = 0, version: int = 2, length: bytes | None = None) -> bytes:
    """Build a frame by hand with a correct CRC (so a test reaches the check it targets)."""
    head = b"FLX" + str(version).encode() + bytes([message_type])
    head += write_varint(len(payload)) if length is None else length
    body = head + payload
    crc = zlib.crc32(body if version == 2 else payload)
    return body + struct.pack("<I", crc)


def frame3(payload: bytes, flags: int, ext: bytes = b"", message_type: int = 0, length: bytes | None = None,
           key: bytes | None = None) -> bytes:
    """Hand-built FLX3 frame with a correct CRC (and tag when key is given)."""
    body = b"FLX3" + bytes([message_type, flags]) + ext
    body += write_varint(len(payload)) if length is None else length
    body += payload
    body += struct.pack("<I", zlib.crc32(body))
    if key is not None:
        body += hmac.new(key, body, hashlib.sha256).digest()
    return body


def decode_kwargs(options: dict[str, Any]) -> dict[str, Any]:
    """Vector options -> decode_envelope keyword arguments."""
    kw: dict[str, Any] = {k: v for k, v in options.items() if k in ("max_depth", "max_payload", "strict_types",
                                                                     "require_auth")}
    if "dictionary" in options:
        kw["dictionary"] = FluxDictionary(options["dictionary"])
    if "key_hex" in options:
        kw["key"] = bytes.fromhex(options["key_hex"])
    return kw


def vector_decode(blob: bytes, options: dict[str, Any]) -> Envelope:
    """Decode a vector frame; options.session = {"session_id": n} decodes with a fresh FluxSession."""
    kw = decode_kwargs(options)
    if "session" in options:
        sess = FluxSession(options["session"]["session_id"], dictionary=kw.get("dictionary"), key=kw.get("key"))
        return sess.decode_envelope(blob)
    return decode_envelope(blob, **kw)


def nested(depth: int) -> object:
    value: object = None
    for _ in range(depth):
        value = [value]
    return value


VALID = [
    ("null", 0, None), ("false", 0, False), ("true", 0, True),
    ("int 0", 0, 0), ("int 1", 0, 1), ("int -1", 0, -1), ("int 63", 0, 63), ("int 64", 0, 64),
    ("int -64", 0, -64), ("int -65", 0, -65), ("int 300", 0, 300), ("int 2**31", 0, 2**31),
    ("int -2**31", 0, -(2**31)), ("int max (2**63 - 1)", 0, 2**63 - 1), ("int min (-2**63)", 0, -(2**63)),
    ("float 0.0", 0, 0.0), ("float -0.0", 0, -0.0), ("float 1.5", 0, 1.5), ("float -2.25", 0, -2.25),
    ("float NaN", 0, float("nan")), ("float +Infinity", 0, float("inf")), ("float -Infinity", 0, float("-inf")),
    ("float smallest subnormal", 0, 5e-324), ("float max", 0, 1.7976931348623157e308),
    ("string empty", 0, ""), ("string ascii", 0, "a"), ("string latin", 0, "h\u00e9llo"),
    ("string cjk", 0, "\u65e5\u672c\u8a9e"), ("string emoji (4-byte UTF-8)", 0, "\U0001f600"),
    ("string 200 bytes (2-byte length varint)", 0, "x" * 200), ("string control chars", 0, "a\nb\u0000c"),
    ("bytes empty", 0, b""), ("bytes 00 ff", 0, b"\x00\xff"), ("bytes 300", 0, bytes(range(256)) + bytes(44)),
    ("list empty", 0, []), ("list mixed", 0, [1, "a", None, True, 2.5, b"\x01"]),
    ("dict empty", 0, {}), ("dict nested", 0, {"a": 1, "b": [True, False], "c": {"d": "e"}}),
    ("dedup values", 0, ["agent", "agent", "other", "agent"]),
    ("dedup key and value share one table", 0, {"a": "a", "b": ["b", "a"]}),
    ("dedup repeated records", 0, [{"id": i, "status": "ready"} for i in range(3)]),
    ("unicode keys", 0, {"\u00e9t\u00e9": 1, "\u65e5": {"\u65e5": "\u65e5"}}),
    ("type FUNCTION_CALL", 1, {"function": "process_batch", "args": {"items": [1, 2, 3], "priority": "high"}}),
    ("type FUNCTION_RESULT", 2, {"ok": True}), ("type EVENT", 3, {"event": "tick"}),
    ("type 4 (unknown, carried)", 4, None), ("type 255 (unknown, carried)", 255, "x"),
    ("depth 64 (default limit, accepted)", 0, nested(64)),
]

DEEP65 = frame(bytes([7, 1]) * 65 + b"\x00")

DECODE_VALID: list[tuple[str, bytes, dict[str, Any]]] = [
    ("legacy FLX1 frame (CRC over payload only)", frame(bytes([8, 1, 5, 2]) + b"ok" + bytes([2]), 1, version=1), {}),
    ("legacy FLX1: type byte is not CRC-protected", frame(bytes([2]), 3, version=1), {}),
    ("depth 65 with max_depth=128", DEEP65, {"max_depth": 128}),
    ("type 200 without strict_types", frame(bytes([0]), 200), {}),
]

INVALID: list[tuple[str, bytes, dict[str, Any], ErrorCode]] = [
    ("empty input", b"", {}, ErrorCode.TRUNCATED),
    ("magic prefix only", b"FL", {}, ErrorCode.TRUNCATED),
    ("not FLUX", b"JSON{}", {}, ErrorCode.BAD_MAGIC),
    ("unknown version FLX9", b"FLX9" + frame(b"\x00")[4:], {}, ErrorCode.UNSUPPORTED_VERSION),
    ("magic only", b"FLX2", {}, ErrorCode.TRUNCATED),
    ("no length", b"FLX2\x00", {}, ErrorCode.TRUNCATED),
    ("length varint cut off", b"FLX2\x00\x80", {}, ErrorCode.TRUNCATED),
    ("declared length 2**63 (over max_payload)", b"FLX2\x00" + write_varint(2**63) + b"\x00", {}, ErrorCode.TOO_LARGE),
    ("length varint 11 bytes", b"FLX2\x00" + b"\xff" * 10 + b"\x01", {}, ErrorCode.TOO_LARGE),
    ("payload above max_payload=4", encode("hello"), {"max_payload": 4}, ErrorCode.TOO_LARGE),
    ("missing last CRC byte", encode({"ok": True})[:-1], {}, ErrorCode.TRUNCATED),
    ("one trailing byte", encode({"ok": True}) + b"\x00", {}, ErrorCode.TRAILING_BYTES),
    ("CRC bit flipped", encode({"ok": True})[:-1] + bytes([encode({"ok": True})[-1] ^ 1]), {}, ErrorCode.CRC_MISMATCH),
    ("payload byte flipped", encode("abc")[:7] + b"x" + encode("abc")[8:], {}, ErrorCode.CRC_MISMATCH),
    ("v2 type byte flipped", encode(True, 1)[:4] + b"\x02" + encode(True, 1)[5:], {}, ErrorCode.CRC_MISMATCH),
    ("empty payload", frame(b""), {}, ErrorCode.MALFORMED),
    ("non-canonical payload length", frame(b"\x00", length=b"\x81\x00"), {}, ErrorCode.MALFORMED),
    ("unknown tag 0x0a", frame(b"\x0a"), {}, ErrorCode.MALFORMED),
    ("unknown tag 0xff", frame(b"\xff"), {}, ErrorCode.MALFORMED),
    ("invalid UTF-8 0xff", frame(b"\x05\x01\xff"), {}, ErrorCode.MALFORMED),
    ("UTF-8 encoded surrogate", frame(b"\x05\x03\xed\xa0\x80"), {}, ErrorCode.MALFORMED),
    ("overlong UTF-8 NUL", frame(b"\x05\x02\xc0\x80"), {}, ErrorCode.MALFORMED),
    ("string length past end", frame(b"\x05\x05ab"), {}, ErrorCode.MALFORMED),
    ("bytes length past end", frame(b"\x06\x09\x00"), {}, ErrorCode.MALFORMED),
    ("string ref with empty table", frame(b"\x09\x00"), {}, ErrorCode.MALFORMED),
    ("string ref past table", frame(b"\x07\x02\x05\x01a\x09\x01"), {}, ErrorCode.MALFORMED),
    ("dict key is an int", frame(b"\x08\x01\x03\x02\x00"), {}, ErrorCode.MALFORMED),
    ("duplicate dict key", frame(b"\x08\x02\x05\x01k\x00\x09\x00\x00"), {}, ErrorCode.MALFORMED),
    ("dict value missing", frame(b"\x08\x01\x05\x01a"), {}, ErrorCode.MALFORMED),
    ("list count past end", frame(b"\x07\x05\x00"), {}, ErrorCode.MALFORMED),
    ("dict count past end", frame(b"\x08\x03\x05\x01a\x00"), {}, ErrorCode.MALFORMED),
    ("float cut short", frame(b"\x04\x00\x00"), {}, ErrorCode.MALFORMED),
    ("int varint 11 bytes", frame(b"\x03" + b"\xff" * 10 + b"\x01"), {}, ErrorCode.MALFORMED),
    ("int varint above 2**64 - 1", frame(b"\x03" + b"\xff" * 9 + b"\x02"), {}, ErrorCode.MALFORMED),
    ("int varint non-canonical", frame(b"\x03\x80\x00"), {}, ErrorCode.MALFORMED),
    ("int varint cut off", frame(b"\x03\x80"), {}, ErrorCode.MALFORMED),
    ("unconsumed bytes after the value", frame(b"\x00\x00"), {}, ErrorCode.MALFORMED),
    ("depth 65 (default max_depth=64)", DEEP65, {}, ErrorCode.DEPTH_EXCEEDED),
    ("depth 3 with max_depth=2", frame(b"\x07\x01\x08\x01\x05\x01a\x07\x00"), {"max_depth": 2},
     ErrorCode.DEPTH_EXCEEDED),
    ("depth limit hit before later garbage", frame(bytes([7, 1]) * 65 + b"\xff"), {}, ErrorCode.DEPTH_EXCEEDED),
    ("strict_types rejects type 200", frame(b"\x00", 200), {"strict_types": True}, ErrorCode.UNKNOWN_MESSAGE_TYPE),
]

AGENT_DICT = ["agent_id", "status", "ready", "tool", "args", "query"]
OTHER_DICT = ["agent_id", "status"]
KEY = b"flux-test-key"
_DICT_ID = FluxDictionary(AGENT_DICT).id
_AGENT_MSG = {"agent_id": "a1", "status": "ready", "tool": "search", "args": {"query": "x"}}

# (name, message_type, value, dictionary strings or None, key or None)
EXTENDED: list[tuple[str, int, Any, list[str] | None, bytes | None]] = [
    ("dictionary: agent message", 1, _AGENT_MSG, AGENT_DICT, None),
    ("dictionary: values and new strings", 0, ["ready", "new", "new", "status", "fresh"], AGENT_DICT, None),
    ("dictionary: empty dictionary", 0, "x", [], None),
    ("dictionary: unicode entries", 3, {"日本": "é", "é": ["日本"]},
     ["日本", "é"], None),
    ("signed: small result", 2, {"ok": True}, None, KEY),
    ("signed: bytes and floats", 0, [b"\x00\x01", 1.5, float("nan")], None, KEY),
    ("signed: key longer than the SHA-256 block (hashed first)", 1, "call", None, bytes(range(100))),
    ("signed + dictionary", 1, _AGENT_MSG, AGENT_DICT, KEY),
]

# (name, session_id, dictionary, key, max_learned, learn_max_len, [(type, value), ...])
SESSIONS: list[tuple[str, int, list[str] | None, bytes | None, int, int, list[tuple[int, Any]]]] = [
    ("session: repeated agent events", 7, None, None, 1024, 64,
     [(3, {"agent": "planner-7", "status": "running", "step": i}) for i in range(4)]),
    ("session: dictionary + signed", 0xDEADBEEF, AGENT_DICT, KEY, 1024, 64,
     [(1, {"agent_id": "agent-42", "tool": "web_search", "args": {"query": f"q{i}"}}) for i in range(3)]),
    ("session: tiny table resets and length filter", 1, None, None, 2, 4,
     [(0, ["ab", "abcdef", f"x{i}", f"y{i % 2}"]) for i in range(6)]),
]

_SIGNED = encode({"ok": True}, 2, key=KEY)
_DICT_FRAME = encode(_AGENT_MSG, 1, dictionary=FluxDictionary(AGENT_DICT))
_SESSION_FRAMES = [FluxSession(7).encode("hello")]
_s = FluxSession(7)
_s.encode("first")
_SESSION_SECOND = _s.encode("second")
_DICT_OPT = {"dictionary": AGENT_DICT}
_KEY_OPT = {"key_hex": KEY.hex()}

INVALID += [
    ("FLX3 reserved flag 0x08", frame3(b"\x00", 0x08), {}, ErrorCode.UNSUPPORTED_FEATURE),
    ("FLX3 reserved flag 0x80 with dictionary flag", frame3(b"\x00", 0x81, _DICT_ID), _DICT_OPT,
     ErrorCode.UNSUPPORTED_FEATURE),
    ("FLX3 with no flags (must be written as FLX2)", frame3(b"\x00", 0x00), {}, ErrorCode.MALFORMED),
    ("FLX3 cut after the type byte", b"FLX3\x00", {}, ErrorCode.TRUNCATED),
    ("FLX3 dictionary id cut short", b"FLX3\x00\x01\xaa\xbb", {}, ErrorCode.TRUNCATED),
    ("FLX3 session sequence cut off", b"FLX3\x00\x02\x07\x00\x00\x00\x80", {"session": {"session_id": 7}},
     ErrorCode.TRUNCATED),
    ("FLX3 session sequence 11 bytes", b"FLX3\x00\x02\x07\x00\x00\x00" + b"\xff" * 10 + b"\x01\x01\x00",
     {"session": {"session_id": 7}}, ErrorCode.MALFORMED),
    ("dictionary frame, decoder has no dictionary", _DICT_FRAME, {}, ErrorCode.DICTIONARY_MISMATCH),
    ("dictionary frame, decoder has another dictionary", _DICT_FRAME, {"dictionary": OTHER_DICT},
     ErrorCode.DICTIONARY_MISMATCH),
    ("dictionary frame with a bad CRC (CRC is checked before context)",
     _DICT_FRAME[:-1] + bytes([_DICT_FRAME[-1] ^ 1]), {}, ErrorCode.CRC_MISMATCH),
    ("string ref past the dictionary", frame3(b"\x09\x06", 0x01, _DICT_ID), _DICT_OPT, ErrorCode.MALFORMED),
    ("signed frame, no key", _SIGNED, {}, ErrorCode.AUTH_FAILED),
    ("signed frame, wrong key", _SIGNED, {"key_hex": b"other".hex()}, ErrorCode.AUTH_FAILED),
    ("signed frame, tag byte flipped", _SIGNED[:-1] + bytes([_SIGNED[-1] ^ 0x80]), _KEY_OPT, ErrorCode.AUTH_FAILED),
    ("signed frame, payload byte flipped (signature before CRC)", _SIGNED[:8] + bytes([_SIGNED[8] ^ 1]) + _SIGNED[9:],
     _KEY_OPT, ErrorCode.AUTH_FAILED),
    ("signed frame, message type changed", _SIGNED[:4] + b"\x01" + _SIGNED[5:], _KEY_OPT, ErrorCode.AUTH_FAILED),
    ("signed frame, last tag byte missing", _SIGNED[:-1], _KEY_OPT, ErrorCode.TRUNCATED),
    ("signed flag cleared (tag becomes trailing bytes)", _SIGNED[:5] + bytes([_SIGNED[5] & ~0x04]) + _SIGNED[6:],
     _KEY_OPT, ErrorCode.TRAILING_BYTES),
    ("unsigned frame, decoder has a key", encode({"ok": True}, 2), _KEY_OPT, ErrorCode.AUTH_REQUIRED),
    ("unsigned frame, require_auth without key", encode({"ok": True}, 2), {"require_auth": True},
     ErrorCode.AUTH_REQUIRED),
    ("session frame, plain decoder", _SESSION_FRAMES[0], {}, ErrorCode.SESSION_MISMATCH),
    ("session frame, other session id", _SESSION_FRAMES[0], {"session": {"session_id": 8}},
     ErrorCode.SESSION_MISMATCH),
    ("session frame 1 before frame 0", _SESSION_SECOND, {"session": {"session_id": 7}}, ErrorCode.SESSION_MISMATCH),
    ("plain frame, session decoder", encode("hello"), {"session": {"session_id": 7}}, ErrorCode.SESSION_MISMATCH),
    ("session non-canonical sequence", frame3(b"\x00", 0x02, b"\x07\x00\x00\x00\x80\x00"),
     {"session": {"session_id": 7}}, ErrorCode.MALFORMED),
]

ENCODE_ERRORS = [
    ("int 2**63", 0, 2**63, ErrorCode.INT_OUT_OF_RANGE),
    ("int -2**63 - 1", 0, -(2**63) - 1, ErrorCode.INT_OUT_OF_RANGE),
    ("int 2**100", 0, 2**100, ErrorCode.INT_OUT_OF_RANGE),
    ("depth 65", 0, nested(65), ErrorCode.DEPTH_EXCEEDED),
    ("message type 256", 256, None, ErrorCode.INVALID_MESSAGE_TYPE),
]


def build() -> dict:
    valid = []
    for name, kind, value in VALID:
        blob = encode(value, kind)
        env = decode_envelope(blob)
        assert to_tagged(env.payload) == to_tagged(value) and env.message_type == kind, name
        valid.append({"name": name, "message_type": kind, "value": to_tagged(value), "hex": blob.hex()})
    decode_valid = []
    for name, blob, options in DECODE_VALID:
        env = vector_decode(blob, options)
        decode_valid.append({"name": name, "hex": blob.hex(), "options": options,
                             "message_type": int(env.message_type), "value": to_tagged(env.payload)})
    invalid = []
    for name, blob, options, code in INVALID:
        try:
            vector_decode(blob, options)
        except FluxError as exc:
            assert exc.code == code, (name, exc.code, code, str(exc))
        else:
            raise AssertionError(f"{name}: decoded but should fail with {code.name}")
        invalid.append({"name": name, "hex": blob.hex(), "options": options,
                        "error": int(code), "error_name": code.name})
    encode_errors = []
    for name, kind, value, code in ENCODE_ERRORS:
        try:
            encode(value, kind)
        except FluxError as exc:
            assert exc.code == code, (name, exc.code)
        else:
            raise AssertionError(f"{name}: encoded but should fail")
        encode_errors.append({"name": name, "message_type": kind, "value": to_tagged(value),
                              "error": int(code), "error_name": code.name})
    extended = []
    for name, kind, value, words, key in EXTENDED:
        dictionary = None if words is None else FluxDictionary(words)
        blob = encode(value, kind, dictionary=dictionary, key=key)
        env = decode_envelope(blob, dictionary=dictionary, key=key)
        assert to_tagged(env.payload) == to_tagged(value) and env.message_type == kind, name
        row: dict[str, Any] = {"name": name, "message_type": kind, "value": to_tagged(value)}
        row["dictionary"] = words
        row["key_hex"] = None if key is None else key.hex()
        row["hex"] = blob.hex()
        extended.append(row)
    sessions = []
    for name, sid, words, key, max_learned, learn_max_len, messages in SESSIONS:
        dictionary = None if words is None else FluxDictionary(words)
        tx = FluxSession(sid, dictionary=dictionary, key=key, max_learned=max_learned, learn_max_len=learn_max_len)
        rx = FluxSession(sid, dictionary=dictionary, key=key, max_learned=max_learned, learn_max_len=learn_max_len)
        rows = []
        for kind, value in messages:
            blob = tx.encode(value, kind)
            env = rx.decode_envelope(blob)
            assert to_tagged(env.payload) == to_tagged(value), name
            rows.append({"message_type": kind, "value": to_tagged(value), "hex": blob.hex()})
        sessions.append({"name": name, "session_id": sid, "dictionary": words,
                         "key_hex": None if key is None else key.hex(), "max_learned": max_learned,
                         "learn_max_len": learn_max_len, "messages": rows})
    return {
        "format": "FLUX wire format v2 + FLX3 extension header (reads v1)",
        "spec": "docs/WIRE_FORMAT.md",
        "generated_by": "scripts/gen_vectors.py",
        "tagged_form": "flux_protocol/tagged.py",
        "valid": valid,
        "decode_valid": decode_valid,
        "invalid": invalid,
        "encode_errors": encode_errors,
        "extended": extended,
        "sessions": sessions,
    }


def render() -> str:
    data = build()
    lines = ["{"]
    keys = list(data)
    for k_index, key in enumerate(keys):
        comma = "," if k_index < len(keys) - 1 else ""
        value = data[key]
        if isinstance(value, list):
            lines.append(f"  {json.dumps(key)}: [")
            for i, row in enumerate(value):
                tail = "," if i < len(value) - 1 else ""
                lines.append("    " + json.dumps(row, ensure_ascii=True) + tail)
            lines.append("  ]" + comma)
        else:
            lines.append(f"  {json.dumps(key)}: {json.dumps(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    text = render()
    if "--check" in argv:
        with open(OUT, encoding="utf-8") as handle:
            same = handle.read() == text
        print("vectors/golden.json is up to date" if same else "vectors/golden.json is STALE")
        return 0 if same else 1
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    data = json.loads(text)
    sections = ("valid", "decode_valid", "invalid", "encode_errors", "extended", "sessions")
    print(f"wrote {OUT}: " + ", ".join(f"{len(data[k])} {k}" for k in sections))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
