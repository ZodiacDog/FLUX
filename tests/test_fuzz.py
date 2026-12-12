# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Property / fuzz tests with fixed seeds (fast, deterministic; scale with FLUX_FUZZ_CASES).

Hypothesis-based properties run too when the hypothesis package is installed.
"""

import math
import os
import random
import struct

import pytest

from flux_protocol import FluxDictionary, FluxError, FluxSession, decode_envelope, encode
from flux_protocol.tagged import to_tagged

CASES = int(os.environ.get("FLUX_FUZZ_CASES", "1500"))
WORDS = ["", "a", "agent", "status", "ready", "\u00e9t\u00e9", "\u65e5\u672c", "\U0001f600", "id", "x\ny"]
DICT = FluxDictionary(["agent", "status", "ready", "id"])


def value(rng: random.Random, depth: int = 0):
    kind = rng.randrange(7 if depth >= 5 else 9)
    if kind == 0:
        return None
    if kind == 1:
        return rng.random() < 0.5
    if kind == 2:
        return rng.choice([2**63 - 1, -(2**63), rng.randint(-150, 150), rng.randint(-(2**63), 2**63 - 1)])
    if kind == 3:
        x = struct.unpack("<d", rng.getrandbits(64).to_bytes(8, "little"))[0]
        return rng.choice([x, float("inf"), -0.0, 1.5])
    if kind in (4, 5):
        return rng.choice(WORDS)
    if kind == 6:
        return bytes(rng.randrange(256) for _ in range(rng.randrange(6)))
    if kind == 7:
        return [value(rng, depth + 1) for _ in range(rng.randrange(5))]
    return {rng.choice(WORDS): value(rng, depth + 1) for _ in range(rng.randrange(5))}


def same(a, b) -> bool:
    return to_tagged(a) == to_tagged(b)


def test_round_trip_property():
    rng = random.Random(1)
    variants = [{}, {"dictionary": DICT}, {"key": b"k"}, {"dictionary": DICT, "key": b"k"}]
    for i in range(CASES):
        v, kind, kw = value(rng), rng.randrange(256), variants[i % 4]
        env = decode_envelope(encode(v, kind, **kw), **kw)
        assert env.message_type == kind and same(env.payload, v)


def test_corrupt_frames_only_raise_flux_errors():
    rng = random.Random(2)
    rejected = 0
    for i in range(CASES * 2):
        kw = [{}, {"dictionary": DICT, "key": b"k"}][i % 2]
        b = bytearray(encode(value(rng), 0, **kw))
        op = rng.randrange(3)
        if op == 0:
            b[rng.randrange(len(b))] = rng.randrange(256)
        elif op == 1:
            del b[rng.randrange(len(b)):]
        else:
            b.insert(rng.randrange(len(b) + 1), rng.randrange(256))
        try:
            decode_envelope(bytes(b), **kw)
        except FluxError:
            rejected += 1
    assert rejected > CASES


def test_random_garbage_never_crashes():
    rng = random.Random(3)
    for _ in range(CASES):
        n = rng.randrange(40)
        blob = rng.choice([b"FLX2", b"FLX3", b"FLX1", b""]) + bytes(rng.randrange(256) for _ in range(n))
        try:
            decode_envelope(blob, dictionary=DICT)
        except FluxError:
            pass


def test_session_stream_property():
    rng = random.Random(4)
    tx = FluxSession(11, dictionary=DICT, max_learned=32, learn_max_len=8)
    rx = FluxSession(11, dictionary=DICT, max_learned=32, learn_max_len=8)
    for _ in range(CASES // 2):
        v = value(rng)
        assert same(rx.decode(tx.encode(v)), v)
    assert tx.tx_sequence == rx.rx_sequence == CASES // 2


hypothesis = pytest.importorskip("hypothesis", reason="optional: pip install hypothesis")
st = hypothesis.strategies
json_scalars = st.none() | st.booleans() | st.integers(-(2**63), 2**63 - 1) | st.floats() | st.text() | st.binary()
flux_values = st.recursive(json_scalars, lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(), c, max_size=4),
                           max_leaves=20)


@hypothesis.settings(max_examples=300, deadline=None, derandomize=True)
@hypothesis.given(flux_values, st.integers(0, 255), st.booleans(), st.booleans())
def test_hypothesis_round_trip(v, kind, use_dict, use_key):
    kw: dict = {}
    if use_dict:
        kw["dictionary"] = DICT
    if use_key:
        kw["key"] = b"hyp"
    env = decode_envelope(encode(v, kind, **kw), **kw)
    assert env.message_type == kind and same(env.payload, v)
    if isinstance(v, float) and math.isnan(v):
        assert math.isnan(env.payload)
