# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Every vector in vectors/golden.json (the Rust test suite checks the same file)."""

import json
import os

import pytest

from flux_protocol import FluxError, decode_envelope, encode
from flux_protocol.tagged import from_tagged, to_tagged

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(os.path.join(ROOT, "vectors", "golden.json"), encoding="utf-8") as _handle:
    GOLDEN = json.load(_handle)


def _ids(rows):
    return [row["name"] for row in rows]


@pytest.mark.parametrize("row", GOLDEN["valid"], ids=_ids(GOLDEN["valid"]))
def test_valid(row):
    value = from_tagged(row["value"])
    blob = encode(value, row["message_type"])
    assert blob.hex() == row["hex"]
    env = decode_envelope(bytes.fromhex(row["hex"]))
    assert env.message_type == row["message_type"]
    assert to_tagged(env.payload) == row["value"]


@pytest.mark.parametrize("row", GOLDEN["decode_valid"], ids=_ids(GOLDEN["decode_valid"]))
def test_decode_valid(row):
    env = decode_envelope(bytes.fromhex(row["hex"]), **row["options"])
    assert env.message_type == row["message_type"]
    assert to_tagged(env.payload) == row["value"]


@pytest.mark.parametrize("row", GOLDEN["invalid"], ids=_ids(GOLDEN["invalid"]))
def test_invalid(row):
    with pytest.raises(FluxError) as info:
        decode_envelope(bytes.fromhex(row["hex"]), **row["options"])
    assert int(info.value.code) == row["error"]
    assert info.value.code.name == row["error_name"]


@pytest.mark.parametrize("row", GOLDEN["encode_errors"], ids=_ids(GOLDEN["encode_errors"]))
def test_encode_errors(row):
    with pytest.raises(FluxError) as info:
        encode(from_tagged(row["value"]), row["message_type"])
    assert int(info.value.code) == row["error"]


def test_vectors_file_is_current():
    import subprocess
    import sys
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "gen_vectors.py"), "--check"],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
