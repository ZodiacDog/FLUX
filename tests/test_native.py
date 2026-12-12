# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Native backend (Rust cdylib via ctypes): identical bytes, values and error codes.

Build the library first (cargo build --release --manifest-path rust/Cargo.toml) or set
FLUX_NATIVE_LIB; tests that need it are skipped otherwise, the fallback tests always run.
"""

import hashlib
import hmac
import os
import random

import pytest

from flux_protocol import ErrorCode, FluxClient, FluxDictionary, FluxError, codec, native

NATIVE = native.native_codec()
needs_native = pytest.mark.skipif(NATIVE is None, reason="Rust shared library not built")
WORDS = ["agent", "status", "ready", "id", "tool"]


def outcome(fn, *args, **kwargs):
    try:
        return ("ok", fn(*args, **kwargs))
    except FluxError as exc:
        return ("err", int(exc.code))


def rand_json(rng: random.Random, depth: int = 0):
    kind = rng.randrange(6 if depth >= 4 else 8)
    if kind == 0:
        return rng.choice([None, True, False])
    if kind == 1:
        return rng.choice([0, -1, 2**63 - 1, -(2**63), rng.randint(-10**6, 10**6)])
    if kind == 2:
        return rng.choice([0.0, -0.0, 1.5, 1e16, 5e-324, 1.7976931348623157e308, rng.uniform(-1e9, 1e9)])
    if kind in (3, 4, 5):
        return rng.choice(["", "agent", "status", "ready", "\u00e9", "\u65e5\u672c", "\U0001f600", "q\"\\\n\t\x01"])
    if kind == 6:
        return [rand_json(rng, depth + 1) for _ in range(rng.randrange(5))]
    keys = ["id", "agent", "k", "\u00e9", "x y"]
    return {rng.choice(keys): rand_json(rng, depth + 1) for _ in range(rng.randrange(5))}


def test_missing_library_falls_back(tmp_path, monkeypatch):
    missing = str(tmp_path / native.LIB_NAME)
    assert native.load(missing) is None or os.path.isfile(missing)
    assert native.native_codec(missing) is None
    with pytest.raises(RuntimeError):
        FluxClient(backend="rust", native_library=missing)
    monkeypatch.setenv("FLUX_NATIVE_LIB", missing)
    assert native.candidate_paths()[0] == missing
    client = FluxClient(backend="python")
    assert client.backend == "python" and client.decode(client.encode({"a": 1})) == {"a": 1}


def test_bogus_library_file_is_ignored(tmp_path):
    bogus = tmp_path / native.LIB_NAME
    bogus.write_bytes(b"not a shared library")
    assert native.load(str(bogus)) is None


def test_plain_json_safe():
    assert native.plain_json_safe({"a": [1, 2.5, "x", None, True, (1,)]}, 64)
    assert not native.plain_json_safe({1: "a"}, 64)
    assert not native.plain_json_safe([b"x"], 64)
    assert not native.plain_json_safe(b"x", 64)
    assert not native.plain_json_safe([[[]]], 2)
    assert not native.plain_json_safe({"a": {"b": {}}}, 2)

    class MyDict(dict):
        pass
    assert not native.plain_json_safe([MyDict()], 64)
    assert not native.plain_json_safe({"a": MyDict()}, 64)
    assert not native.plain_json_safe({"a": object()}, 64)


@needs_native
def test_native_matches_python_on_random_values():
    rng = random.Random(2026)
    d = FluxDictionary(WORDS)
    n = int(os.environ.get("FLUX_FUZZ_CASES", "600"))
    for i in range(n):
        v = rand_json(rng)
        kw = [{}, {"dictionary": d}, {"key": b"k"}, {"dictionary": d, "key": b"k"}][i % 4]
        kind = rng.randrange(256)
        a = NATIVE.encode(v, kind, **kw)
        assert a == codec.encode(v, kind, **kw)
        env = NATIVE.decode_envelope(a, **kw)
        assert env == codec.decode_envelope(a, **kw)
        assert repr(env.payload) == repr(codec.decode_envelope(a, **kw).payload)  # -0.0 vs 0.0 too


@needs_native
@pytest.mark.parametrize("value", [b"\x00", float("nan"), float("inf"), {1: 2}, [2**63], "\ud800", [[[]]] * 2,
                                   {"a": bytearray(b"x")}, ("t", 1)])
def test_native_fallbacks_give_python_results(value):
    for kwargs in ({}, {"max_depth": 2}):
        assert outcome(NATIVE.encode, value, **kwargs) == outcome(codec.encode, value, **kwargs)
    try:
        frame = codec.encode(value)
    except FluxError:
        return
    assert repr(NATIVE.decode(frame)) == repr(codec.decode(frame))


@needs_native
def test_native_errors_and_corrupt_frames_match():
    rng = random.Random(7)
    d = FluxDictionary(WORDS)
    frames = [codec.encode(rand_json(rng), 1, dictionary=d, key=b"k" if i % 2 else None) for i in range(200)]
    for i in range(1500):
        b = bytearray(rng.choice(frames))
        b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        if i % 3 == 0:
            del b[rng.randrange(len(b)):]
        blob = bytes(b)
        for kw in ({}, {"dictionary": d}, {"dictionary": d, "key": b"k"}, {"strict_types": True}):
            assert outcome(NATIVE.decode_envelope, blob, **kw) == outcome(codec.decode_envelope, blob, **kw)


@needs_native
def test_native_hmac_matches_stdlib_and_rfc4231():
    lib = NATIVE.lib
    rng = random.Random(1)
    for n in (0, 1, 55, 56, 63, 64, 65, 200, 1000):
        key = bytes(rng.randrange(256) for _ in range(rng.choice([1, 20, 64, 65, 131])))
        data = bytes(rng.randrange(256) for _ in range(n))
        assert lib.hmac_sha256(key, data) == hmac.new(key, data, hashlib.sha256).digest()
    assert lib.hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex() == (
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")


@needs_native
def test_native_client_backend_and_dictionary_cache():
    d = FluxDictionary(WORDS)
    client = FluxClient(backend="rust", dictionary=d, key=b"key")
    assert client.backend == "rust" and FluxClient().backend == "rust"
    frame = client.encode({"agent": "a", "status": "ready"}, 2)
    assert client.decode_envelope(frame).payload == {"agent": "a", "status": "ready"}
    assert frame == codec.encode({"agent": "a", "status": "ready"}, 2, dictionary=d, key=b"key")
    assert NATIVE.lib.dictionary_handle(d) == NATIVE.lib.dictionary_handle(FluxDictionary(WORDS))
    with pytest.raises(FluxError) as info:
        NATIVE.decode(codec.encode("x", dictionary=d))
    assert info.value.code == ErrorCode.DICTIONARY_MISMATCH
    with pytest.raises(TypeError):
        NATIVE.encode("x", dictionary=WORDS)
    with pytest.raises(TypeError):
        NATIVE.decode_envelope(b"x", dictionary=WORDS)
    with pytest.raises(FluxError):
        NATIVE.lib.encode_json(b"[1,", 0, NATIVE._opts(64, 1 << 20, False, False, None, None))
    assert native.available() and native.load() is not None
    assert NATIVE.lib.version.count(".") == 2
