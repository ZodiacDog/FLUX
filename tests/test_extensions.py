# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""FLX3 extensions: pre-shared dictionary, streaming sessions, HMAC-SHA256 signed frames."""

import hashlib
import hmac

import pytest

from flux_protocol import (
    ErrorCode,
    FluxClient,
    FluxDictionary,
    FluxError,
    FluxSession,
    decode,
    decode_envelope,
    decode_signed,
    encode,
    encode_signed,
    policy,
)
from flux_protocol.codec import FLAG_DICTIONARY, FLAG_SESSION, FLAG_SIGNED, encode_payload, read_header

WORDS = ["agent_id", "status", "ready", "tool", "args"]
MSG = {"agent_id": "a1", "status": "ready", "tool": "search", "args": {"q": "x"}}

# RFC 4231 section 4, test cases 1-7 (case 5: first 128 bits)
RFC4231 = [
    (bytes([0x0B]) * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
    (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
    (bytes([0xAA]) * 20, bytes([0xDD]) * 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
    (bytes(range(1, 26)), bytes([0xCD]) * 50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
    (bytes([0x0C]) * 20, b"Test With Truncation", "a3b6167473100ee06e0c796c2955552b"),
    (bytes([0xAA]) * 131, b"Test Using Larger Than Block-Size Key - Hash Key First",
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
    (bytes([0xAA]) * 131, b"This is a test using a larger than block-size key and a larger than block-size data. "
     b"The key needs to be hashed before being used by the HMAC algorithm.",
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
]


@pytest.mark.parametrize(("key", "data", "expected"), RFC4231, ids=[f"case {i + 1}" for i in range(7)])
def test_rfc4231_stdlib_hmac(key, data, expected):
    assert hmac.new(key, data, hashlib.sha256).hexdigest()[: len(expected)] == expected


def test_dictionary_basics_and_fingerprint():
    d = FluxDictionary(WORDS)
    assert len(d) == 5 and d.strings == tuple(WORDS) and d.index["ready"] == 2 and len(d.index) == 5
    assert list(d.index) == WORDS and d.index.get("nope") is None
    canon = b"FLUXDICT" + bytes([5]) + b"".join(bytes([len(w)]) + w.encode() for w in WORDS)
    assert d.id == hashlib.sha256(canon).digest()[:4] and d.id_hex == d.id.hex()
    assert d == FluxDictionary(list(WORDS)) and hash(d) == hash(FluxDictionary(WORDS)) and d != WORDS
    assert "5 strings" in repr(d)
    assert FluxDictionary(WORDS[::-1]).id != d.id
    for bad, code in ((["a", "a"], ErrorCode.INVALID_STRING), ([1], ErrorCode.INVALID_STRING),
                      (["\ud800"], ErrorCode.INVALID_STRING), ([str(i) for i in range(65537)], ErrorCode.TOO_LARGE)):
        with pytest.raises(FluxError) as info:
            FluxDictionary(bad)
        assert info.value.code == code


def test_dictionary_frames_are_smaller_and_checked():
    d = FluxDictionary(WORDS)
    plain, small = encode(MSG, 1), encode(MSG, 1, dictionary=d)
    assert small[:4] == b"FLX3" and small[5] == FLAG_DICTIONARY and small[6:10] == d.id
    assert len(small) < len(plain)
    assert decode(small, dictionary=d) == MSG
    assert decode(plain, dictionary=d) == MSG  # a dictionary decoder still reads plain frames
    assert encode_payload(MSG, dictionary=d).string_refs >= 4
    for kwargs in ({}, {"dictionary": FluxDictionary(["agent_id"])}):
        with pytest.raises(FluxError) as info:
            decode(small, **kwargs)
        assert info.value.code == ErrorCode.DICTIONARY_MISMATCH
    with pytest.raises(TypeError):
        encode(MSG, dictionary=WORDS)


def test_signed_frames():
    key = b"secret"
    frame = encode_signed(MSG, key, 2)
    assert frame[5] == FLAG_SIGNED and frame[-32:] == hmac.new(key, frame[:-32], hashlib.sha256).digest()
    env = decode_signed(frame, key)
    assert env.message_type == 2 and env.payload == MSG
    assert decode_envelope(frame, key=bytearray(key)).payload == MSG
    cases = [
        (frame, {"key": b"Secret"}, ErrorCode.AUTH_FAILED),
        (frame, {}, ErrorCode.AUTH_FAILED),
        (encode(MSG), {"key": key}, ErrorCode.AUTH_REQUIRED),
        (encode(MSG), {"require_auth": True}, ErrorCode.AUTH_REQUIRED),
    ]
    for blob, kwargs, code in cases:
        with pytest.raises(FluxError) as info:
            decode_envelope(blob, **kwargs)
        assert info.value.code == code
    assert decode_envelope(encode(MSG), key=key, require_auth=False).payload == MSG
    rejected = 0
    for i in range(len(frame)):
        for bit in range(8):
            t = bytearray(frame)
            t[i] ^= 1 << bit
            with pytest.raises(FluxError):
                decode_signed(bytes(t), key)
            rejected += 1
    assert rejected == len(frame) * 8
    with pytest.raises(FluxError) as info:
        encode_signed(MSG, b"")
    assert info.value.code == ErrorCode.AUTH_FAILED
    with pytest.raises(TypeError):
        encode_signed(MSG, "text-key")


def test_header_fields_and_verdict_order():
    d = FluxDictionary(WORDS)
    s = FluxSession(5, dictionary=d, key=b"k")
    frame = s.encode(MSG, 1)
    h = read_header(frame, key=b"k", dictionary_id=d.id, session=(5, 0))
    assert (h.version, h.flags, h.dictionary_id, h.session_id, h.sequence) == (
        3, FLAG_DICTIONARY | FLAG_SESSION | FLAG_SIGNED, d.id, 5, 0)
    assert policy.frame_verdict(0, 0, 0, 0, 0, 2, 0) == ErrorCode.AUTH_FAILED  # signature before CRC
    assert policy.frame_verdict(0, 0, 0, 0, 0, 0, 1) == ErrorCode.CRC_MISMATCH  # CRC before context
    assert policy.frame_verdict(3, 1, 1, 0, 2, 2, 2) == ErrorCode.UNSUPPORTED_FEATURE


def test_session_lockstep_and_learning():
    tx, rx = FluxSession(9), FluxSession(9)
    sizes = []
    for i in range(6):
        msg = {"agent": "planner-7", "status": "running", "step": i}
        frame = tx.encode(msg, 3)
        sizes.append(len(frame))
        assert rx.decode(frame) == msg
    assert sizes[1] < sizes[0] and len(set(sizes[1:])) == 1
    assert (tx.tx_sequence, rx.rx_sequence, tx.tx_learned, rx.rx_learned) == (6, 6, 5, 5)
    old = tx.encode("again")
    assert rx.decode(old) == "again"
    with pytest.raises(FluxError) as info:
        rx.decode(old)  # replay
    assert info.value.code == ErrorCode.SESSION_MISMATCH
    assert rx.rx_sequence == 7  # a failed decode changes nothing
    tx.reset()
    rx.reset()
    assert rx.decode(tx.encode("fresh")) == "fresh"
    assert "FluxSession(id=9" in repr(tx)


def test_session_reset_rule_and_length_filter():
    tx, rx = FluxSession(1, max_learned=2, learn_max_len=3), FluxSession(1, max_learned=2, learn_max_len=3)
    for i in range(10):
        v = ["abc", "abcd", f"x{i}", f"y{i % 2}"]
        assert rx.decode(tx.encode(v)) == v
        assert tx.tx_learned == rx.rx_learned <= 2


def test_session_mismatch_cases():
    a = FluxSession(1)
    frame = a.encode("x")
    for receiver in (FluxSession(2), ):
        with pytest.raises(FluxError) as info:
            receiver.decode(frame)
        assert info.value.code == ErrorCode.SESSION_MISMATCH
    with pytest.raises(FluxError) as info:
        decode(frame)
    assert info.value.code == ErrorCode.SESSION_MISMATCH
    with pytest.raises(FluxError) as info:
        FluxSession(1).decode(encode("x"))
    assert info.value.code == ErrorCode.SESSION_MISMATCH
    d = FluxSession(1, dictionary=FluxDictionary(["x"]))
    with pytest.raises(FluxError) as info:
        d.decode(frame)
    assert info.value.code == ErrorCode.DICTIONARY_MISMATCH


@pytest.mark.parametrize("kwargs", [{"session_id": -1}, {"session_id": 2**32}, {"session_id": True},
                                    {"session_id": 1, "max_learned": -1}, {"session_id": 1, "learn_max_len": 70000},
                                    {"session_id": 1, "max_depth": 0}])
def test_session_argument_validation(kwargs):
    with pytest.raises(ValueError):
        FluxSession(**kwargs)


def test_session_rejects_non_dictionary():
    with pytest.raises(TypeError):
        FluxSession(1, dictionary=["a"])


def test_client_with_dictionary_key_and_session():
    d = FluxDictionary(WORDS)
    client = FluxClient(dictionary=d, key=b"k", backend="python")
    frame = client.encode(MSG, 1)
    assert client.decode(frame) == MSG and client.backend == "python"
    tx, rx = client.session(3), client.session(3)
    assert rx.decode(tx.encode(MSG)) == MSG
    with pytest.raises(ValueError):
        FluxClient(backend="gpu")
    with pytest.raises(TypeError):
        FluxClient(dictionary=WORDS)
