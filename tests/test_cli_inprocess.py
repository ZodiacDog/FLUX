# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""The CLI and utils.measure, run in-process so coverage sees them."""

import io
import json
import sys

import pytest

from flux_protocol import cli, encode
from flux_protocol.utils import measure


class _Stdin:
    def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)

    def read(self) -> str:
        return self.buffer.getvalue().decode("utf-8")


def run(monkeypatch, capsys, args, stdin: bytes):
    monkeypatch.setattr(sys, "stdin", _Stdin(stdin))
    code = cli.main(args)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_encode_decode_round_trip(monkeypatch, capsys):
    code, out, _ = run(monkeypatch, capsys, ["encode", "--hex", "--type", "3"], b'{"k": [1, 2.5, null]}')
    assert code == 0
    code, dec, _ = run(monkeypatch, capsys, ["decode", "--hex"], out.encode())
    assert code == 0 and json.loads(dec) == {"k": [1, 2.5, None]}


def test_tagged_and_raw_bytes(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", _Stdin(b'{"dict": [["b", {"bytes": "00ff"}]]}'))
    raw = io.BytesIO()

    class _Out:
        buffer = raw

        @staticmethod
        def write(text: str) -> int:
            return len(text)

    monkeypatch.setattr(sys, "stdout", _Out())
    assert cli.main(["encode", "--tagged"]) == 0
    monkeypatch.undo()
    code, out, _ = run(monkeypatch, capsys, ["decode", "--tagged"], raw.getvalue())
    assert code == 0 and json.loads(out) == {"dict": [["b", {"bytes": "00ff"}]]}


def test_inspect_ok_and_errors(monkeypatch, capsys):
    frame = encode({"a": ["x", "x"]}, 200)
    code, out, _ = run(monkeypatch, capsys, ["inspect", "--hex"], frame.hex().encode())
    info = json.loads(out)
    assert code == 0 and info["ok"] and info["message_type_name"] == "UNKNOWN" and info["route"] == "unhandled"
    assert info["stats"] == {"values": 4, "max_depth": 2, "unique_strings": 2}
    _, out, _ = run(monkeypatch, capsys, ["inspect", "--hex"], b"00")
    assert json.loads(out)["error"] == "BAD_MAGIC"
    deep = encode([[[1]]])
    code, out, _ = run(monkeypatch, capsys, ["decode", "--hex", "--max-depth", "2"], deep.hex().encode())
    assert code == 1


@pytest.mark.parametrize(("args", "stdin", "code"), [
    (["decode", "--hex"], b"zz", 2),
    (["encode"], b"18446744073709551616", 1),
    (["decode", "--hex", "--strict-types"], encode(None, 9).hex().encode(), 1),
    (["decode", "--hex"], encode(b"x").hex().encode(), 2),
])
def test_cli_errors(monkeypatch, capsys, args, stdin, code):
    assert run(monkeypatch, capsys, args, stdin)[0] == code


def test_measure():
    rows = measure([{"a": 1}, [{"s": "x"}] * 3])
    assert all(r["decoded_ok"] for r in rows)
    assert rows[0]["json_bytes"] == 7
