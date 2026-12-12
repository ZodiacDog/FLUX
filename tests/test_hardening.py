# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Regression tests for every bug found in the 2026-12 review, plus the extra hardening."""

import math
import struct
import sys
import zlib

import pytest

from flux_protocol import (
    INT_MAX,
    INT_MIN,
    ErrorCode,
    FluxClient,
    FluxError,
    MessageType,
    decode,
    decode_envelope,
    encode,
)
from flux_protocol.codec import MAX_DEPTH_LIMIT, scan_varint, write_varint


def frame(payload: bytes, message_type: int = 0) -> bytes:
    body = b"FLX2" + bytes([message_type]) + write_varint(len(payload)) + payload
    return body + struct.pack("<I", zlib.crc32(body))


def nested(depth: int) -> object:
    value: object = None
    for _ in range(depth):
        value = [value]
    return value


def code_of(fn, *args, **kwargs) -> ErrorCode:
    with pytest.raises(FluxError) as info:
        fn(*args, **kwargs)
    return info.value.code


# --- bug 1: UTF-8 errors escaped as UnicodeDecodeError / UnicodeEncodeError -------------------

@pytest.mark.parametrize("raw", [b"\xff", b"\xed\xa0\x80", b"\xc0\x80", b"\xe6\x97"])
def test_invalid_utf8_raises_flux_error(raw):
    blob = frame(b"\x05" + bytes([len(raw)]) + raw)
    assert code_of(decode, blob) == ErrorCode.MALFORMED


@pytest.mark.parametrize("text", ["\ud800", "ok\udfff", "\udc00\ud800"])
def test_lone_surrogate_raises_flux_error(text):
    assert code_of(encode, text) == ErrorCode.INVALID_STRING
    assert code_of(encode, {text: 1}) == ErrorCode.INVALID_STRING


def test_flux_error_is_still_a_value_error():
    with pytest.raises(ValueError):
        decode(frame(b"\x05\x01\xff"))


# --- bug 2: no depth limit (RecursionError) ---------------------------------------------------

def test_encode_depth_limit_default_and_custom():
    assert decode(encode(nested(64))) == nested(64)
    assert code_of(encode, nested(65)) == ErrorCode.DEPTH_EXCEEDED
    assert code_of(encode, nested(3), max_depth=2) == ErrorCode.DEPTH_EXCEEDED
    assert decode(encode(nested(200), max_depth=200), max_depth=200) == nested(200)


def test_decode_depth_limit_default_and_custom():
    deep = encode(nested(65), max_depth=128)
    assert code_of(decode, deep) == ErrorCode.DEPTH_EXCEEDED
    assert decode(deep, max_depth=65) == nested(65)
    assert code_of(decode, deep, max_depth=64) == ErrorCode.DEPTH_EXCEEDED


def test_hostile_100k_nesting_is_a_clean_error():
    payload = b"\x07\x01" * 100_000 + b"\x00"
    assert code_of(decode, frame(payload)) == ErrorCode.DEPTH_EXCEEDED


def test_self_referencing_list_is_a_clean_error():
    loop: list = []
    loop.append(loop)
    assert code_of(encode, loop) == ErrorCode.DEPTH_EXCEEDED


def test_max_depth_limit_works_under_default_recursion_limit():
    assert sys.getrecursionlimit() >= 1000
    assert decode(encode(nested(MAX_DEPTH_LIMIT), max_depth=MAX_DEPTH_LIMIT), max_depth=MAX_DEPTH_LIMIT)


@pytest.mark.parametrize("bad", [0, -1, MAX_DEPTH_LIMIT + 1, True, 1.5])
def test_invalid_max_depth_rejected(bad):
    with pytest.raises(ValueError):
        encode(1, max_depth=bad)
    with pytest.raises(ValueError):
        FluxClient(max_depth=bad)


# --- bug 3: big ints encoded but could not be decoded -----------------------------------------

@pytest.mark.parametrize("value", [INT_MIN, INT_MAX, -(2**63), 2**63 - 1, 0, -1, 2**62, -(2**62)])
def test_int_boundaries_round_trip(value):
    assert decode(encode(value)) == value


@pytest.mark.parametrize("value", [2**63, -(2**63) - 1, 2**64, 2**100, -(2**100)])
def test_out_of_range_ints_rejected_at_encode(value):
    assert code_of(encode, value) == ErrorCode.INT_OUT_OF_RANGE


def test_int_extremes_use_ten_byte_varints():
    assert encode(INT_MIN)[6:17] == b"\x03" + b"\xff" * 9 + b"\x01"
    assert encode(INT_MAX)[6:17] == b"\x03" + b"\xfe" + b"\xff" * 8 + b"\x01"


def test_int_varint_above_64_bits_rejected_on_decode():
    assert code_of(decode, frame(b"\x03" + b"\xff" * 9 + b"\x02")) == ErrorCode.MALFORMED
    assert code_of(decode, frame(b"\x03" + b"\xff" * 10 + b"\x01")) == ErrorCode.MALFORMED


# --- bug 4: message type was write-only ---------------------------------------------------------

def test_decode_envelope_returns_message_type():
    for kind in MessageType:
        env = decode_envelope(encode({"k": 1}, kind))
        assert env.message_type is kind and env.payload == {"k": 1}
    kind, payload = decode_envelope(encode("x", 200))
    assert kind == 200 and not isinstance(kind, MessageType) and payload == "x"


def test_client_decode_envelope_and_strict_types():
    blob = encode(None, 77)
    assert FluxClient().decode_envelope(blob).message_type == 77
    assert code_of(FluxClient(strict_types=True).decode, blob) == ErrorCode.UNKNOWN_MESSAGE_TYPE


@pytest.mark.parametrize("bad", [-1, 256, True, 1.0, "1"])
def test_invalid_message_type_rejected(bad):
    assert code_of(encode, 1, bad) == ErrorCode.INVALID_MESSAGE_TYPE


def test_v2_crc_covers_the_message_type_byte():
    blob = bytearray(encode(True, MessageType.FUNCTION_CALL))
    blob[4] = MessageType.EVENT
    assert code_of(decode, bytes(blob)) == ErrorCode.CRC_MISMATCH


def test_legacy_v1_frames_still_decode():
    payload = b"\x08\x01\x05\x02ok\x02"
    v1 = b"FLX1\x01" + write_varint(len(payload)) + payload + struct.pack("<I", zlib.crc32(payload))
    env = decode_envelope(v1)
    assert env.payload == {"ok": True} and env.message_type == MessageType.FUNCTION_CALL


# --- bug 5: compare_sizes crashed on bytes and reported -533% for NaN ---------------------------

@pytest.mark.parametrize("value", [b"x", {"b": b"x"}, float("nan"), float("inf"), [float("-inf")]])
def test_compare_sizes_refuses_values_json_cannot_carry(value):
    assert code_of(FluxClient().compare_sizes, value) == ErrorCode.NOT_JSON_COMPATIBLE


def test_compare_sizes_numbers_are_real():
    data = [{"id": i, "status": "ready", "channel": "jobs"} for i in range(200)]
    stats = FluxClient().compare_sizes(data)
    assert stats["json_bytes"] == 8891 and stats["flux_bytes"] < stats["json_bytes"]
    assert stats["json_gzip_bytes"] < stats["json_bytes"]


# --- extra hardening ------------------------------------------------------------------------

def test_trailing_and_truncated_frames():
    blob = encode({"ok": True})
    assert code_of(decode, blob + b"\x00") == ErrorCode.TRAILING_BYTES
    for cut in range(len(blob)):
        assert code_of(decode, blob[:cut]) == ErrorCode.TRUNCATED, cut


def test_unknown_version_and_bad_magic():
    blob = encode(1)
    assert code_of(decode, b"FLX7" + blob[4:]) == ErrorCode.UNSUPPORTED_VERSION
    assert code_of(decode, b"{}") == ErrorCode.BAD_MAGIC


@pytest.mark.parametrize("tag", [0x0A, 0x10, 0x7F, 0xFF])
def test_unknown_type_tags(tag):
    assert code_of(decode, frame(bytes([tag]))) == ErrorCode.MALFORMED


def test_empty_payload_and_unconsumed_bytes():
    assert code_of(decode, frame(b"")) == ErrorCode.MALFORMED
    assert code_of(decode, frame(b"\x00\x00")) == ErrorCode.MALFORMED


def test_duplicate_and_non_string_keys_on_the_wire():
    assert code_of(decode, frame(b"\x08\x02\x05\x01k\x00\x09\x00\x00")) == ErrorCode.MALFORMED
    assert code_of(decode, frame(b"\x08\x01\x03\x02\x00")) == ErrorCode.MALFORMED
    assert code_of(encode, {(1, 2): 3}) == ErrorCode.INVALID_KEY


def test_floats_keep_their_bits():
    for x in (-0.0, 0.0, float("inf"), float("-inf"), 5e-324):
        y = decode(encode(x))
        assert struct.pack("<d", y) == struct.pack("<d", x)
    assert math.isnan(decode(encode(float("nan"))))


def test_max_payload_guard_both_directions():
    assert code_of(encode, "x" * 100, max_payload=50) == ErrorCode.TOO_LARGE
    blob = encode("x" * 100)
    assert code_of(decode, blob, max_payload=50) == ErrorCode.TOO_LARGE
    huge = b"FLX2\x00" + write_varint(2**40) + b"\x00"
    assert code_of(decode, huge) == ErrorCode.TOO_LARGE


def test_container_counts_cannot_force_allocation():
    assert code_of(decode, frame(b"\x07" + write_varint(10**9))) == ErrorCode.MALFORMED
    assert code_of(decode, frame(b"\x08" + write_varint(10**9) + b"\x00\x00")) == ErrorCode.MALFORMED


def test_non_canonical_varints_rejected():
    assert scan_varint(b"\x80\x00", 0, 2)[2] == 3
    assert code_of(decode, frame(b"\x03\x80\x00")) == ErrorCode.MALFORMED
    payload = b"\x00"
    body = b"FLX2\x00\x81\x00" + payload
    assert code_of(decode, body + struct.pack("<I", zlib.crc32(body))) == ErrorCode.MALFORMED


def test_bytes_like_inputs_and_wrong_types():
    blob = encode({"b": b"\x01"})
    assert decode(bytearray(blob)) == decode(memoryview(blob)) == {"b": b"\x01"}
    assert type(decode(bytearray(blob))["b"]) is bytes
    with pytest.raises(TypeError):
        decode("not bytes")
    assert decode(encode(memoryview(b"ab"))) == b"ab"


def test_subclasses_encode_as_their_base_types():
    class Name(str):
        def __str__(self) -> str:
            return "WRONG"

    class Count(int):
        pass

    assert decode(encode({Name("k"): [Name("v"), Count(3), MessageType.EVENT]})) == {"k": ["v", 3, 3]}


def test_tuples_decode_as_lists():
    assert decode(encode((1, (2, 3)))) == [1, [2, 3]]
