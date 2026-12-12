# Changelog

## 2.1.0 (2026-12-12) - native bindings, dictionary, sessions, signed frames

Developed and created by ML Innovations Research Lab (Michael L. McKnight). Contributor: Korg (AI assistant, Grok Bot).
`FLX2` frames are unchanged: anything 2.0 wrote, 2.1 writes identically, and 2.1 decoders read every 2.0 frame.

### Added
- **Native Python bindings to the Rust core.** The Rust crate now also builds a C-ABI shared library
  (`libflux_protocol`, still zero crates): `flux_encode_raw`, `flux_decode_raw`, `flux_free_buf`, `flux_dict_new` /
  `flux_dict_id` / `flux_dict_free`, `flux_hmac_sha256`, `flux_version`, `flux_abi_version`. Panics never cross the
  boundary. `flux_protocol/native.py` loads it with `ctypes` (`$FLUX_NATIVE_LIB`, the package folder, or
  `rust/target/release`), and `FluxClient(backend="auto" | "rust" | "python")` picks it. Values cross as JSON text into
  a one-pass Rust JSON-to-FLUX transcoder. Anything JSON cannot express exactly (bytes, NaN, non-string keys, subclasses)
  and every error goes through the pure-Python codec, so frames, values and error codes are identical either way.
  Measured: decode 1.3-5.7x faster than pure Python, encode up to 1.5x faster on string-heavy payloads, slower on tiny
  messages and float arrays (see README).
- **Pre-shared dictionaries** (`FluxDictionary`, Rust `Dictionary`): a list of strings both sides agree on, used as the
  start of every frame's string table. The frame carries a 4-byte SHA-256 fingerprint, and a decoder with a different
  dictionary, or none, fails with `DICTIONARY_MISMATCH`.
- **Streaming sessions** (`FluxSession`, Rust `Session`): per-direction learned string tables with a bounded,
  deterministic learning rule, a session id and a sequence number. Replayed, dropped or reordered frames fail with
  `SESSION_MISMATCH`, and a failed decode changes no state.
- **HMAC-SHA256 signed frames**: `encode_signed` / `decode_signed`, or `key=` on `encode`, `decode`, `FluxClient` and
  `FluxSession`. The 32-byte tag covers the whole frame. Rust carries its own SHA-256 and HMAC (`rust/src/hmac.rs`),
  verified against the FIPS 180-2 examples and all 7 RFC 4231 cases, with constant-time comparison in both languages.
- **`FLX3` extension frames** with a flags byte (dictionary, session, signed). New error codes: 16 `DICTIONARY_MISMATCH`,
  17 `AUTH_REQUIRED`, 18 `AUTH_FAILED`, 19 `SESSION_MISMATCH`, 20 `UNSUPPORTED_FEATURE`. `frame_verdict` now has 7
  inputs (1,296 combinations). The signature is checked before the CRC and context after it. Documented in
  `docs/WIRE_FORMAT.md` section 8.
- CLI: `--dict FILE`, `--key HEX` (and `--require-auth`, `--session ID` for flux-rs batch modes) on encode, decode
  and inspect in both languages. flux-py also has `--backend`.
- **Held-out corpus** (`benchmarks/corpus.py`, 28 agent-traffic payloads) to test `recommend()` on data it was not tuned
  on: 21/28 (75%) picked the smallest encoding, 1.3% more bytes in total than an oracle, worst miss +15.3%. Every miss is
  listed in the README and `results.json`. The thresholds were not changed.
- **Benchmarks**: a Python-on-Rust (ctypes) column, and a 300-message agent stream comparing JSON, gzip per message,
  deflate with a preset dictionary, a deflate stream, and FLUX plain / dictionary / session. FLUX's dictionary is 48%
  smaller than JSON+gzip per message; a stateful deflate stream is smaller still, and the README says so.
- **Fuzz and property tests**: seeded Python tests (`tests/test_fuzz.py`, round trips with every option, mutated
  frames only raise `FluxError`, session streams), optional Hypothesis properties, Rust `tests/fuzz.rs`
  (`FLUX_FUZZ_CASES`, 20,000 cases in CI), native-backend parity tests, and parity sections for dictionary, signed and
  session frames plus single-bit tampering at every position.
- Golden vectors: 8 extension vectors, 3 session streams and 25 more invalid frames (66 total). The old "unknown version"
  vector uses `FLX9`, since `FLX3` is now valid.
- SCRAWL `frame_gate` decides `UNSUPPORTED_FEATURE`, `AUTH_REQUIRED` / `AUTH_FAILED` and dictionary/session
  mismatches, checked on the VM against Python and Rust for all 1,296 inputs (1,576 VM runs in total).
- Packaging: version 2.1.0 in both languages, PyPI keywords, classifiers and URLs, `hypothesis` in the dev extras. Cargo
  keywords, categories, homepage, documentation, an `include` list and `rust/README.md`. Checked with `pip wheel
  --no-deps` and `cargo package` (nothing was published).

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
