# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""The FLUX binary codec (wire format v2, reads v1). The byte layout is in docs/WIRE_FORMAT.md.

    frame = magic(4) | message_type(1) | varint payload_length | payload | CRC-32 (4, little-endian)

v2 frames start with b"FLX2" and the CRC covers every byte before it (header and payload).
v1 frames (b"FLX1", FLUX 0.2) are still decoded; their CRC covers only the payload.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Callable
from typing import Any, NamedTuple

from . import policy
from .types import ErrorCode, MessageType, TypeTag

MAGIC_V1 = b"FLX1"
MAGIC_V2 = b"FLX2"
MAGIC = MAGIC_V2
INT_MIN = -(1 << 63)
INT_MAX = (1 << 63) - 1
U64_MAX = (1 << 64) - 1
DEFAULT_MAX_DEPTH = 64
MAX_DEPTH_LIMIT = 512
DEFAULT_MAX_PAYLOAD = 64 * 1024 * 1024
_DOUBLE = struct.Struct("<d")
_U32 = struct.Struct("<I")
_KNOWN_TYPES = frozenset(int(m) for m in MessageType)

_VERDICT_MESSAGES = {
    ErrorCode.BAD_MAGIC: "not a FLUX frame (bad magic)",
    ErrorCode.UNSUPPORTED_VERSION: "unsupported FLUX version",
    ErrorCode.TOO_LARGE: "declared payload length exceeds max_payload",
    ErrorCode.TRUNCATED: "truncated frame",
    ErrorCode.TRAILING_BYTES: "trailing bytes after the CRC",
    ErrorCode.CRC_MISMATCH: "CRC-32 mismatch",
    ErrorCode.DEPTH_EXCEEDED: "nesting deeper than max_depth",
    ErrorCode.MALFORMED: "malformed payload",
}


class FluxError(ValueError):
    """Every encode/decode failure. `code` is an ErrorCode shared with the Rust implementation."""

    def __init__(self, message: str, code: int = ErrorCode.MALFORMED) -> None:
        super().__init__(message)
        self.code = ErrorCode(code)


class Envelope(NamedTuple):
    """A decoded frame: the message type byte (a MessageType when known) and the value."""

    message_type: int
    payload: Any

    @property
    def type_name(self) -> str:
        """MessageType name, or "UNKNOWN" for bytes 4-255."""
        return MessageType(self.message_type).name if self.message_type in _KNOWN_TYPES else "UNKNOWN"


class _Fault(Exception):
    """Internal payload error: kind 1 = depth exceeded, 2 = malformed."""

    def __init__(self, kind: int, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


def check_limits(max_depth: int, max_payload: int) -> None:
    """Validate the configurable limits (raises ValueError)."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= MAX_DEPTH_LIMIT:
        raise ValueError(f"max_depth must be an int from 1 to {MAX_DEPTH_LIMIT}")
    if isinstance(max_payload, bool) or not isinstance(max_payload, int) or not 0 <= max_payload <= U64_MAX:
        raise ValueError("max_payload must be a non-negative int")


def check_message_type(message_type: int) -> int:
    """Return the message type as a plain int 0-255, or raise INVALID_MESSAGE_TYPE."""
    if isinstance(message_type, bool) or not isinstance(message_type, int) or not 0 <= message_type <= 255:
        raise FluxError(f"message_type must be an int from 0 to 255, got {message_type!r}",
                        ErrorCode.INVALID_MESSAGE_TYPE)
    return int(message_type)


def _put_varint(out: bytearray, n: int) -> None:
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)


def write_varint(n: int) -> bytes:
    """Unsigned LEB128 varint for 0 <= n < 2**64."""
    if not 0 <= n <= U64_MAX:
        raise FluxError("varint out of range", ErrorCode.INT_OUT_OF_RANGE)
    out = bytearray()
    _put_varint(out, n)
    return bytes(out)


def scan_varint(buf: bytes, i: int, end: int) -> tuple[int, int, int]:
    """Read a varint at buf[i:end] -> (value, next index, status).

    status 0 = ok, 1 = truncated, 2 = longer than 10 bytes or above 2**64 - 1,
    3 = non-canonical (a needless trailing 0x00 continuation byte); the value is still valid.
    """
    n = 0
    shift = 0
    for count in range(10):
        if i >= end:
            return 0, i, 1
        byte = buf[i]
        i += 1
        n |= (byte & 0x7F) << shift
        if byte < 0x80:
            if n > U64_MAX:
                return 0, i, 2
            if byte == 0 and count > 0:
                return n, i, 3
            return n, i, 0
        shift += 7
    return 0, i, 2


# --------------------------------------------------------------------------------- encoding


class _Encoder:
    __slots__ = ("max_depth", "out", "refs", "strings")

    def __init__(self, max_depth: int) -> None:
        self.out = bytearray()
        self.strings: dict[str, int] = {}
        self.refs = 0
        self.max_depth = max_depth

    def value(self, value: Any, depth: int) -> None:
        _handler(value)(self, value, depth)

    def string(self, s: str) -> None:
        index = self.strings.get(s)
        out = self.out
        if index is not None:
            out.append(TypeTag.STRING_REF)
            _put_varint(out, index)
            self.refs += 1
            return
        try:
            raw = s.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise FluxError(f"string is not valid Unicode (lone surrogate?): {exc.reason}",
                            ErrorCode.INVALID_STRING) from None
        self.strings[str.__str__(s)] = len(self.strings)
        out.append(TypeTag.STRING)
        _put_varint(out, len(raw))
        out += raw

    def enter(self, depth: int) -> None:
        if depth >= self.max_depth:
            raise FluxError(f"nesting deeper than max_depth={self.max_depth}", ErrorCode.DEPTH_EXCEEDED)


def _enc_none(enc: _Encoder, value: Any, depth: int) -> None:
    enc.out.append(TypeTag.NULL)


def _enc_bool(enc: _Encoder, value: Any, depth: int) -> None:
    enc.out.append(TypeTag.TRUE if value else TypeTag.FALSE)


def _enc_int(enc: _Encoder, value: Any, depth: int) -> None:
    if not INT_MIN <= value <= INT_MAX:
        raise FluxError(f"integer {value} is outside the signed 64-bit range [-2**63, 2**63 - 1]",
                        ErrorCode.INT_OUT_OF_RANGE)
    value = int(value)
    enc.out.append(TypeTag.INT)
    _put_varint(enc.out, (value << 1) ^ (value >> 63))


def _enc_float(enc: _Encoder, value: Any, depth: int) -> None:
    enc.out.append(TypeTag.FLOAT)
    enc.out += _DOUBLE.pack(value)


def _enc_str(enc: _Encoder, value: Any, depth: int) -> None:
    enc.string(value)


def _enc_bytes(enc: _Encoder, value: Any, depth: int) -> None:
    raw = bytes(value)
    enc.out.append(TypeTag.BYTES)
    _put_varint(enc.out, len(raw))
    enc.out += raw


def _enc_list(enc: _Encoder, value: Any, depth: int) -> None:
    enc.enter(depth)
    enc.out.append(TypeTag.LIST)
    _put_varint(enc.out, len(value))
    for item in value:  # one Python frame per nesting level (see MAX_DEPTH_LIMIT)
        _handler(item)(enc, item, depth + 1)


def _enc_dict(enc: _Encoder, value: Any, depth: int) -> None:
    enc.enter(depth)
    enc.out.append(TypeTag.DICT)
    _put_varint(enc.out, len(value))
    for key, item in value.items():
        if not isinstance(key, str):
            raise FluxError(f"dict keys must be strings, got {type(key).__name__}", ErrorCode.INVALID_KEY)
        enc.string(key)
        _handler(item)(enc, item, depth + 1)


_Handler = Callable[[_Encoder, Any, int], None]
_ENCODERS: dict[type, _Handler] = {
    type(None): _enc_none, bool: _enc_bool, int: _enc_int, float: _enc_float, str: _enc_str,
    bytes: _enc_bytes, bytearray: _enc_bytes, memoryview: _enc_bytes,
    list: _enc_list, tuple: _enc_list, dict: _enc_dict,
}
_SUBCLASS_ORDER: tuple[tuple[type, _Handler], ...] = (
    (bool, _enc_bool), (int, _enc_int), (float, _enc_float), (str, _enc_str),
    (bytes, _enc_bytes), (bytearray, _enc_bytes), (list, _enc_list), (tuple, _enc_list),
    (dict, _enc_dict),
)


def _handler(value: Any) -> _Handler:
    handler = _ENCODERS.get(type(value))
    return handler if handler is not None else _encoder_for_subclass(value)


def _encoder_for_subclass(value: Any) -> _Handler:
    for base, handler in _SUBCLASS_ORDER:
        if isinstance(value, base):
            return handler
    raise FluxError(f"unsupported type: {type(value).__name__}", ErrorCode.UNSUPPORTED_TYPE)


class PayloadStats(NamedTuple):
    payload: bytes
    unique_strings: int
    string_refs: int


def encode_payload(value: Any, *, max_depth: int = DEFAULT_MAX_DEPTH) -> PayloadStats:
    """Encode just the payload (no header or CRC) and report string-table statistics."""
    enc = _Encoder(max_depth)
    try:
        enc.value(value, 0)
    except RecursionError:  # only reachable when the caller is already deep in the stack
        raise FluxError("Python recursion limit reached while encoding", ErrorCode.DEPTH_EXCEEDED) from None
    return PayloadStats(bytes(enc.out), len(enc.strings), enc.refs)


def encode(value: Any, message_type: int = 0, *, max_depth: int = DEFAULT_MAX_DEPTH,
           max_payload: int = DEFAULT_MAX_PAYLOAD) -> bytes:
    """Encode one value as a FLUX v2 frame."""
    check_limits(max_depth, max_payload)
    kind = check_message_type(message_type)
    payload = encode_payload(value, max_depth=max_depth).payload
    if len(payload) > max_payload:
        raise FluxError(f"payload is {len(payload)} bytes, above max_payload={max_payload}",
                        ErrorCode.TOO_LARGE)
    body = MAGIC_V2 + bytes((kind,)) + write_varint(len(payload)) + payload
    return body + _U32.pack(zlib.crc32(body))


# --------------------------------------------------------------------------------- decoding


class _Reader:
    __slots__ = ("buf", "end", "i", "max_depth", "strings")

    def __init__(self, buf: bytes, start: int, end: int, max_depth: int) -> None:
        self.buf = buf
        self.i = start
        self.end = end
        self.strings: list[str] = []
        self.max_depth = max_depth

    def varint(self) -> int:
        i = self.i
        if i < self.end and self.buf[i] < 0x80:
            self.i = i + 1
            return self.buf[i]
        n, self.i, status = scan_varint(self.buf, i, self.end)
        if status == 1:
            raise _Fault(2, "truncated varint")
        if status == 2:
            raise _Fault(2, "varint longer than 64 bits")
        if status == 3:
            raise _Fault(2, "non-canonical varint")
        return n

    def take(self, n: int) -> bytes:
        i = self.i
        if n > self.end - i:
            raise _Fault(2, "length runs past the end of the payload")
        self.i = i + n
        return self.buf[i:i + n]

    def handler(self) -> Callable[[_Reader, int], Any]:
        """Read a type tag and return its decoder (returns before recursing: one frame per level)."""
        i = self.i
        if i >= self.end:
            raise _Fault(2, "truncated value")
        tag = self.buf[i]
        self.i = i + 1
        if tag >= len(_DECODERS):
            raise _Fault(2, f"unknown type tag 0x{tag:02x}")
        return _DECODERS[tag]

    def value(self, depth: int) -> Any:
        return self.handler()(self, depth)

    def enter(self, depth: int) -> None:
        if depth >= self.max_depth:
            raise _Fault(1, f"nesting deeper than max_depth={self.max_depth}")

    def new_string(self) -> str:
        raw = self.take(self.varint())
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _Fault(2, "invalid UTF-8 in string") from None
        self.strings.append(s)
        return s

    def string_ref(self) -> str:
        index = self.varint()
        if index >= len(self.strings):
            raise _Fault(2, f"string reference {index} is not in the string table")
        return self.strings[index]


def _dec_null(r: _Reader, depth: int) -> Any:
    return None


def _dec_false(r: _Reader, depth: int) -> Any:
    return False


def _dec_true(r: _Reader, depth: int) -> Any:
    return True


def _dec_int(r: _Reader, depth: int) -> Any:
    z = r.varint()
    return (z >> 1) ^ -(z & 1)


def _dec_float(r: _Reader, depth: int) -> Any:
    return _DOUBLE.unpack(r.take(8))[0]


def _dec_string(r: _Reader, depth: int) -> Any:
    return r.new_string()


def _dec_bytes(r: _Reader, depth: int) -> Any:
    return bytes(r.take(r.varint()))


def _dec_list(r: _Reader, depth: int) -> Any:
    r.enter(depth)
    n = r.varint()
    if n > r.end - r.i:
        raise _Fault(2, "list count exceeds the remaining payload")
    items = []
    for _ in range(n):  # a plain loop: list comprehensions add a frame per level before Python 3.12
        items.append(r.handler()(r, depth + 1))
    return items


def _dec_dict(r: _Reader, depth: int) -> Any:
    r.enter(depth)
    n = r.varint()
    if n > (r.end - r.i) // 2:
        raise _Fault(2, "dict count exceeds the remaining payload")
    out: dict[str, Any] = {}
    buf = r.buf
    for _ in range(n):
        if r.i >= r.end:
            raise _Fault(2, "truncated value")
        tag = buf[r.i]
        r.i += 1
        if tag == TypeTag.STRING:
            key = r.new_string()
        elif tag == TypeTag.STRING_REF:
            key = r.string_ref()
        else:
            raise _Fault(2, "dict key is not a string")
        if key in out:
            raise _Fault(2, f"duplicate dict key {key!r}")
        out[key] = r.handler()(r, depth + 1)
    return out


def _dec_string_ref(r: _Reader, depth: int) -> Any:
    return r.string_ref()


_DECODERS: tuple[Callable[[_Reader, int], Any], ...] = (
    _dec_null, _dec_false, _dec_true, _dec_int, _dec_float, _dec_string, _dec_bytes,
    _dec_list, _dec_dict, _dec_string_ref,
)


class FrameHeader(NamedTuple):
    version: int
    message_type: int
    payload_start: int
    payload_end: int


def _raise_verdict(verdict: int, detail: str | None = None) -> None:
    code = ErrorCode(verdict)
    raise FluxError(detail or _VERDICT_MESSAGES[code], code)


def _magic_state(buf: bytes) -> tuple[int, int, int]:
    """-> (magic_state, length_state, version)."""
    head = buf[:4]
    if head == MAGIC_V2:
        return 0, 0, 2
    if head == MAGIC_V1:
        return 0, 0, 1
    if len(head) < 4 and (MAGIC_V2.startswith(head) or MAGIC_V1.startswith(head)):
        return 0, 1, 0
    if head[:3] == b"FLX":
        return 2, 0, 0
    return 1, 0, 0


def read_header(buf: bytes, max_payload: int = DEFAULT_MAX_PAYLOAD) -> FrameHeader:
    """Check magic, version, length, size and CRC through policy.frame_verdict."""
    magic_state, length_state, version = _magic_state(buf)
    oversize, crc_ok, payload_state = 0, 1, 0
    message_type = start = end = 0
    detail: str | None = None
    n = len(buf)
    if magic_state == 0 and length_state == 0:
        if n < 5:
            length_state = 1
        else:
            message_type = buf[4]
            length, start, status = scan_varint(buf, 5, n)
            if status == 1:
                length_state = 1
            elif status == 2 or length > max_payload:
                oversize = 1
            else:
                end = start + length
                total = end + 4
                if n < total:
                    length_state = 1
                elif n > total:
                    length_state = 2
                else:
                    covered = buf[:end] if version == 2 else buf[start:end]
                    crc_ok = int(zlib.crc32(covered) == _U32.unpack_from(buf, end)[0])
                    if status == 3:
                        payload_state, detail = 2, "non-canonical payload length"
                    elif length == 0:
                        payload_state, detail = 2, "empty payload (a frame carries exactly one value)"
    verdict = policy.frame_verdict(magic_state, length_state, oversize, crc_ok, payload_state)
    if verdict:
        _raise_verdict(verdict, detail if verdict == ErrorCode.MALFORMED else None)
    return FrameHeader(version, message_type, start, end)


def _as_bytes(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"FLUX frames are bytes-like, got {type(data).__name__}")


def decode_envelope(data: bytes, *, max_depth: int = DEFAULT_MAX_DEPTH,
                    max_payload: int = DEFAULT_MAX_PAYLOAD, strict_types: bool = False) -> Envelope:
    """Decode a frame -> Envelope(message_type, payload).

    With strict_types=True, a message type outside MessageType raises UNKNOWN_MESSAGE_TYPE.
    """
    check_limits(max_depth, max_payload)
    buf = _as_bytes(data)
    header = read_header(buf, max_payload)
    if strict_types and header.message_type not in _KNOWN_TYPES:
        raise FluxError(f"unknown message type {header.message_type}", ErrorCode.UNKNOWN_MESSAGE_TYPE)
    reader = _Reader(buf, header.payload_start, header.payload_end, max_depth)
    try:
        value = reader.value(0)
        if reader.i != reader.end:
            raise _Fault(2, "unconsumed bytes after the value")
    except _Fault as fault:
        verdict = policy.frame_verdict(0, 0, 0, 1, fault.kind)
        _raise_verdict(verdict, fault.message)
    except RecursionError:  # only reachable when the caller is already deep in the stack
        _raise_verdict(ErrorCode.DEPTH_EXCEEDED, "Python recursion limit reached while decoding")
    kind: int = MessageType(header.message_type) if header.message_type in _KNOWN_TYPES else header.message_type
    return Envelope(kind, value)


def decode(data: bytes, *, max_depth: int = DEFAULT_MAX_DEPTH,
           max_payload: int = DEFAULT_MAX_PAYLOAD) -> Any:
    """Decode a frame and return only the value (backwards compatible with FLUX 0.2)."""
    return decode_envelope(data, max_depth=max_depth, max_payload=max_payload).payload
