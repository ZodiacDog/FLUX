# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Python <-> Rust byte-for-byte parity and the SCRAWL three-way policy check.

These need the Rust binary (rust/target/release/flux-rs) and rosetta 1.4.0. They skip when the
tools are missing, unless FLUX_REQUIRE_TOOLS=1 (set in CI's parity job), where they fail instead.
"""

import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUST = os.environ.get("FLUX_RS", os.path.join(ROOT, "rust", "target", "release", "flux-rs"))
ROSETTA = os.environ.get("ROSETTA") or shutil.which("rosetta")
REQUIRE = os.environ.get("FLUX_REQUIRE_TOOLS") == "1"


def _need(path, what):
    if path and os.path.isfile(path):
        return
    if REQUIRE:
        pytest.fail(f"{what} is required (FLUX_REQUIRE_TOOLS=1) but missing")
    pytest.skip(f"{what} not available")


def test_python_rust_parity():
    _need(RUST, "flux-rs")
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "parity.py"), "--rust", RUST,
                             "--count", "2000"], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout


def test_scrawl_three_way():
    _need(ROSETTA, "rosetta 1.4.0")
    _need(RUST, "flux-rs")
    env = dict(os.environ, ROSETTA=ROSETTA or "")
    result = subprocess.run([sys.executable, os.path.join(ROOT, "scrawl", "check_scrawl.py"), "--rust", RUST],
                            capture_output=True, text=True, check=False, env=env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1576 VM runs; ALL PASS" in result.stdout
