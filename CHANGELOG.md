# Changelog

## 2.0.0 (2026-12-12) - hardened codec, Rust and SCRAWL implementations

Developed and created by ML Innovations Research Lab (Michael L. McKnight). Contributor: Korg (AI assistant, Grok Bot).

### Fixed (bugs found in the 2026-12 review)
- **Invalid UTF-8 escaped as `UnicodeDecodeError`, and lone surrogates as `UnicodeEncodeError`.** Both are now `FluxError`
  (`MALFORMED` when decoding, `INVALID_STRING` when encoding). Corrupted-frame fuzzing found 1,310 such escapes in 20,000
  cases on 0.2.
- **No depth limit**, so a 100,000-deep frame raised `RecursionError`. Encode and decode now enforce `max_depth` (default 64,
  configurable 1-512) and raise `DEPTH_EXCEEDED`. A self-referencing list is a clean error too. The Python codec uses one
  stack frame per nesting level (plain loops, no comprehensions), so the 512 limit also works on Python 3.10/3.11.
- **Integers above about 2^69 encoded but could not be decoded.** The range is now exactly signed 64-bit, [-2^63, 2^63 - 1],
  the same as Rust's `i64`. Out-of-range values are rejected **when encoding** (`INT_OUT_OF_RANGE`), so no frame can be
  written that fails to decode.
- **The message type could be written but not read back.** New `decode_envelope()` / `FluxClient.decode_envelope()` return
  `Envelope(message_type, payload)`. `decode()` still returns only the value. `FluxClient(strict_types=True)` rejects
  unknown types.
- **`compare_sizes()` crashed with `TypeError` on bytes and reported -533% for NaN.** It now raises
  `NOT_JSON_COMPATIBLE` for values JSON cannot carry, and also reports gzipped sizes.
- ruff findings fixed (an unused import, deprecated `typing` imports, sorting, shebangs). mypy and Code Cleaner are clean.
  The Code Cleaner complexity warnings on `encode_value` / `_decode_value` are gone, because the codec now uses
  dispatch tables.

### Hardened
- **Wire format v2** (`FLX2`): the CRC-32 now covers the header too. In v1, a corrupted message-type byte went
  unnoticed. v1 frames still decode, and `FLX` + any other version byte is `UNSUPPORTED_VERSION`.
- **Canonical varints only**, at most 10 bytes. Overlong encodings are rejected, so every value has exactly one encoding.
- Rejected cleanly: empty payloads, bytes left over inside the payload, trailing bytes after the CRC, truncation at any
  point, unknown type tags, out-of-range string references, non-string dict keys, and **duplicate dict keys** (which
  could otherwise make two parsers see different data).
- `max_payload` guard (default 64 MiB) when encoding and decoding. Container counts are checked against the bytes
  left before anything is allocated.
- Stable numeric `ErrorCode`s shared by Python and Rust. When a frame has several problems, both implementations report the
  first one in a fixed order (`policy.frame_verdict`).
- Floats keep their exact bits (NaN, -0.0, ±Infinity, subnormals). `bytes`, `bytearray` and `memoryview` are accepted, and
  `bytes` always comes back. Subclasses of `str` and `int` encode as their base types.

### Added
- `docs/WIRE_FORMAT.md`: the byte-level specification, with worked examples.
- `vectors/golden.json`: 48 valid, 4 decode-only, 41 invalid and 5 encode-error vectors, checked by both test suites.
- `rust/`: a full Rust implementation using only the standard library, zero crates (`flux-rs encode | decode | inspect | bench |
  batch-encode | batch-decode | fuzz-gen | policy-table`). It is byte-for-byte identical to Python.
- `scrawl/`: `frame_gate`, `message_router` and `compression_policy` in SCRAWL v1.4.0, compiled to `frames/*.syn`.
  They agree with Python and Rust on all 388 input combinations.
- `scripts/parity.py`: cross-language fuzzing with random values from both sides plus corrupted frames.
- `FluxClient.route()`, `FluxClient.recommend()`, the `flux-py` CLI, `py.typed`.
- `benchmarks/run_bench.py` and `results.json`: encode and decode speed for Python FLUX, Rust FLUX, `json`, msgpack and
  cbor2, plus raw and gzipped sizes.
- CI: Python 3.10-3.13 (ruff, mypy, pytest with a 90% coverage floor), Rust (test, clippy `-D warnings`, release build),
  SCRAWL (rosetta 1.4.0), cross-language parity, a benchmark smoke run, a Code Cleaner bug hunt, and a weekly schedule.

### Removed
- `flux_*.png` charts (from an unpublished, unverified write-up), `START_HERE.md` and `a quick word` (folded into the
  README), and `benchmarks/run_benchmarks.py` (replaced by `run_bench.py`).

## 0.2.0 (2026-11 audit)

- Added the first real `flux_protocol` package. The original GitHub tree had documentation, charts and `setup.py`, but no
  codec.
- Withdrew the unverified 48% average reduction and $51,840/year savings claims. Licensed under Apache-2.0.

## 2025-12

- Initial public upload of documentation and charts.
