# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Policies, FluxClient helpers, the tagged JSON form and the Python CLI."""

import itertools
import json
import subprocess
import sys

import pytest

from flux_protocol import ErrorCode, FluxClient, MessageType, encode, policy
from flux_protocol.tagged import from_tagged, to_tagged


def test_frame_verdict_first_failure_wins():
    assert policy.frame_verdict(0, 0, 0, 1, 0) == 0
    for inputs in itertools.product(range(3), range(3), range(2), range(2), range(3)):
        verdict = policy.frame_verdict(*inputs)
        m, length, over, crc, pay = inputs
        if m:
            assert verdict == m
        elif over:
            assert verdict == ErrorCode.TOO_LARGE
        elif length:
            assert verdict in (ErrorCode.TRUNCATED, ErrorCode.TRAILING_BYTES)
        elif not crc:
            assert verdict == ErrorCode.CRC_MISMATCH
        else:
            assert verdict == (0, ErrorCode.DEPTH_EXCEEDED, ErrorCode.MALFORMED)[pay]


def test_routes():
    client = FluxClient()
    assert client.route(MessageType.FUNCTION_CALL) == (1, "call", True, True)
    assert client.route(0).name == "generic"
    assert client.route(250) == (4, "unhandled", False, False)


def test_recommend_follows_the_policy_on_measured_facts():
    client = FluxClient()
    small = client.recommend({"function": "f"})
    assert (small.codec, small.gzip, small.size_class) == ("json", False, 0)
    batch = [{"id": i, "status": "ready", "channel": "jobs"} for i in range(200)]
    big = client.recommend(batch)
    assert (big.codec, big.gzip, big.size_class, big.repetition) == ("flux", True, 2, True)
    assert client.recommend(batch, transport_compresses=True)[:2] == ("json", False)
    text = [{"title": f"title number {i}", "body": f"unique body text {i * 7919}"} for i in range(200)]
    assert client.recommend(text)[:2] == ("json", True)
    assert client.recommend({"blob": b"\x00" * 10})[:2] == ("flux", False)
    assert client.recommend({"x": float("nan")}).needs_binary


def test_tagged_round_trip_is_lossless():
    value = {"f": [float("nan"), -0.0, 1.5], "b": b"\x00", "s": "\u65e5", "i": -(2**63), "n": None}
    tagged = to_tagged(value)
    again = from_tagged(json.loads(json.dumps(tagged)))
    assert encode(again) == encode(value)
    with pytest.raises(ValueError):
        from_tagged(1.5)


def _cli(*args, stdin: bytes) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "flux_protocol", *args], input=stdin, capture_output=True,
                          check=False)


def test_cli_encode_decode_inspect():
    enc = _cli("encode", "--type", "1", "--hex", stdin=b'{"a": [1, 2.5, "x"]}')
    assert enc.returncode == 0
    dec = _cli("decode", "--hex", stdin=enc.stdout)
    assert json.loads(dec.stdout) == {"a": [1, 2.5, "x"]}
    info = json.loads(_cli("inspect", "--hex", stdin=enc.stdout).stdout)
    assert info["ok"] and info["message_type_name"] == "FUNCTION_CALL" and info["route"] == "call"
    bad = _cli("decode", "--hex", stdin=b"00")
    assert bad.returncode == 1 and b"BAD_MAGIC" in bad.stderr
    tagged = _cli("decode", "--hex", "--tagged", stdin=_cli("encode", "--hex", "--tagged",
                                                             stdin=b'{"bytes": "00ff"}').stdout)
    assert json.loads(tagged.stdout) == {"bytes": "00ff"}
