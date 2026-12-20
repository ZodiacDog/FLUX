# FLUX

**FLUX is a compact binary format for the kind of data programs and AI agents pass around** (objects, lists, text,
numbers, true/false, null, and raw bytes). It works like JSON, but in binary. When the same text shows up many times
in a message, FLUX writes it once and points back to it, so big batches of similar records shrink a lot. Every message
carries a type label (call, result, event…) and a checksum that catches corruption. Optional extensions add a
**pre-shared dictionary** and **streaming sessions** for small repeated agent messages, and **HMAC-SHA256 signatures**
against tampering and replay.

It comes in three matching implementations:

* **Python**: `flux_protocol/`, standard library only, Python 3.10+. It uses the Rust core automatically through
  `ctypes` when the shared library is built, and falls back to pure Python when it is not
* **Rust**: `rust/`, standard library only, zero third-party crates (its own SHA-256 / HMAC), plus a C ABI
* **SCRAWL v1.4.0**: `scrawl/`, the frame admission, message routing and encoding-choice policies

Python and Rust produce **byte-for-byte identical** messages. This is checked by 134 shared test vectors and by fuzzing
each against the other, including dictionary, session and signed frames (see [Verified](#verified)). The exact format is in [docs/WIRE_FORMAT.md](docs/WIRE_FORMAT.md).

## The honest bottom line

The numbers below were measured on 2026-12-12 (Intel Xeon, 8 vCPU, Python 3.13.5, rustc 1.85.1). To reproduce them, run
`python benchmarks/run_bench.py`. The raw data is in [benchmarks/results.json](benchmarks/results.json).

* **Size without compression:** FLUX is **53-67% smaller than JSON** on repetitive messages and record batches, but it is
  **6.7% larger** on a tiny one-off message (a frame adds a 10-byte header and checksum), and only 3-9% smaller on unique text or numbers.
* **Size with gzip:** most of FLUX's advantage disappears. **JSON + gzip was as small or smaller in 5 of 7 cases.**
  FLUX + gzip won only on repetitive record batches (13% smaller on 200 records, 1% on 50). If your transport already
  compresses (HTTP gzip, for example), FLUX will rarely save meaningful bandwidth.
* **Speed, Python:** the pure-Python FLUX codec is **2.2-4.4× slower to encode and 3.9-9.3× slower to decode** than
  Python's built-in `json` (which is written in C). One exception: on float arrays it encodes faster than `json`.
* **Speed, Rust:** native Rust FLUX **encodes 1.7-22× faster than Python's `json`** and decodes 1.03-4.8× faster (about the same speed on
  record batches). Those are Rust calls from Rust programs.
* **Speed, Python on the Rust core (new in 2.1):** with the shared library built, the same Python API **decodes 1.3-5.7×
  faster** than pure-Python FLUX and **encodes up to 1.5× faster** on string-heavy payloads. It is still slower than
  Python's `json`, because values cross the boundary as JSON text, and on tiny messages and float arrays its encode is
  *slower* than pure Python (7.9 vs 6.0 µs, 86 vs 42 µs).
* **Small repeated agent messages (new in 2.1):** on a stream of 300 typical messages (~106 bytes each as JSON), gzip
  per message does nothing (31,897 vs 31,739 bytes). A FLUX dictionary cuts it to **16,554 bytes (48% smaller)**
  with no shared state, and a FLUX session to **15,327 (52% smaller)**. But a stateful deflate stream with sync flush
  gets **5,289 bytes**, so if you can keep a compression stream open, that beats FLUX.
* **`recommend()` on data it was not tuned on:** 21 of 28 held-out agent payloads (75%) got the smallest encoding.
  In total it sent 1.3% more bytes than always picking the smallest. The worst miss was 15% (details below).
* **Compared with MessagePack and CBOR:** both are smaller than FLUX on small messages. FLUX is much smaller on repetitive
  batches (2,974 vs 6,275 bytes for 200 records), because MessagePack and CBOR have no string table.

Use FLUX when you send **many similar records over a link that does not already compress**, when you need
**bytes, NaN or exact floats** that JSON cannot carry, when small messages must be compact **without** keeping a
compression stream (dictionary), or when you want **signed** frames without adding a crypto dependency. Otherwise,
JSON + gzip is simpler and just as small.

### Wire size (bytes)

| Payload | JSON | FLUX | JSON+gzip | FLUX+gzip | MessagePack | CBOR | `recommend()` picks |
|---|---:|---:|---:|---:|---:|---:|---|
| small function call | 75 | 80 (6.7% larger) | 91 | 99 | 56 | 56 | json |
| agent message, 20 repeats | 337 | 159 (52.8% smaller) | 122 | 138 | 277 | 275 | json + gzip |
| demo agent message | 144 | 126 (12.5% smaller) | 122 | 134 | 116 | 116 | json + gzip |
| 50 event records | 1,941 | 732 (62.3% smaller) | 191 | 189 | 1,303 | 1,328 | json + gzip |
| 200 event records | 8,891 | 2,974 (66.6% smaller) | 565 | 492 | 6,275 | 6,378 | flux + gzip |
| 20 search results (unique text) | 5,169 | 4,687 (9.3% smaller) | 762 | 827 | 4,869 | 4,892 | json + gzip |
| 256 floats (embedding-like) | 2,401 | 2,318 (3.5% smaller) | 1,028 | 2,128 | 2,307 | 2,307 | json + gzip |

`recommend()` matched the smallest JSON/FLUX option in 6 of 7 cases. In the other case (50 records) it picked JSON + gzip at
191 bytes, against 189 for FLUX + gzip. Its thresholds were tuned on these same 7 payloads, so treat it as a starting point, not
a guarantee.

**Held-out check (new in 2.1).** `benchmarks/corpus.py` has 28 agent-traffic payloads written after the thresholds
were fixed: tool calls, chat requests and responses, retrieval results, logs, telemetry, embeddings and 4 binary payloads.
They were not used to tune anything. `recommend()` picked the smallest of JSON / JSON+gzip / FLUX / FLUX+gzip on
**21/28 (75%)**, and its total was **1.3%** over the oracle. The misses:

| Payload | Picked | Smallest | Cost |
|---|---|---|---:|
| tool call: web search | json (123 B) | json + gzip (121 B) | +1.7% |
| tool result: short | json (125 B) | json + gzip (120 B) | +4.2% |
| retrieval: 40 chunks | flux + gzip (1,505 B) | json + gzip (1,305 B) | +15.3% |
| memory dump: 150 facts | flux + gzip (564 B) | json + gzip (544 B) | +3.7% |
| error report | json (117 B) | flux (112 B) | +4.5% |
| binary: thumbnail attachment | flux + gzip (681 B) | flux (658 B) | +3.5% |
| binary: audio chunk | flux + gzip (3,266 B) | flux (3,243 B) | +0.7% |

Two patterns: gzip does not help already-compressed bytes (images, audio), and large batches of mostly unique text favor
JSON + gzip even when keys repeat. The thresholds were left unchanged, so these numbers stay an honest test.

### Speed (microseconds per call, encode / decode, median of 7 rounds)

| Payload | Python `json` | Python FLUX (pure) | Python FLUX on Rust (ctypes) | **Rust FLUX** | msgpack (C ext.) |
|---|---:|---:|---:|---:|---:|
| small function call | 2.40 / 1.66 | 5.95 / 8.86 | 7.93 / 7.03 | **0.57 / 0.56** | 0.80 / 0.51 |
| agent message, 20 repeats | 3.73 / 2.42 | 11.94 / 15.75 | 11.25 / 8.72 | **1.53 / 1.35** | 1.22 / 1.15 |
| demo agent message | 2.63 / 1.78 | 7.22 / 10.33 | 8.77 / 7.74 | **1.06 / 0.87** | 0.84 / 0.73 |
| 50 event records | 18.44 / 14.30 | 74.50 / 120.90 | 55.79 / 27.65 | **8.21 / 13.83** | 9.75 / 9.23 |
| 200 event records | 68.83 / 56.93 | 301.10 / 529.78 | 203.45 / 93.16 | **36.17 / 53.35** | 37.55 / 43.74 |
| 20 search results (unique text) | 25.43 / 12.17 | 56.78 / 85.90 | 49.19 / 31.16 | **15.30 / 10.40** | 5.55 / 6.33 |
| 256 floats (embedding-like) | 56.26 / 22.18 | 42.46 / 87.03 | 86.04 / 48.86 | **2.58 / 4.63** | 5.05 / 4.16 |

"Python FLUX on Rust" is the ordinary Python API with the Rust shared library loaded. It produces byte-identical frames,
and anything the fast path cannot take (bytes, NaN, non-string keys, errors) goes through the pure-Python codec, so
results and error codes never differ. cbor2 numbers are in `benchmarks/results.json`.

### Small repeated agent messages (300-message stream)

| Encoding | Total bytes | Bytes / message | Encode µs / message | Shared state |
|---|---:|---:|---:|---|
| JSON | 31,739 | 105.8 | 2.52 | none |
| JSON + gzip, each message | 31,897 | 106.3 | 11.38 | none |
| deflate with a preset dictionary, each message | 14,424 | 48.1 | 8.25 | dictionary |
| deflate stream, sync flush per message | **5,289** | **17.6** | 5.65 | open compressor |
| FLUX | 31,554 | 105.2 | 6.75 | none |
| FLUX + pre-shared dictionary (21 strings) | 16,554 | 55.2 | 5.39 | dictionary |
| FLUX session | 15,327 | 51.1 | 5.55 | session |
| FLUX session + dictionary | 16,390 | 54.6 | 5.65 | session + dictionary |

The dictionary id costs 4 bytes per frame, which is why session + dictionary is slightly larger than a session alone on
this stream. FLUX's sessions and dictionaries are exact and inspectable (no compressor state to corrupt), but a
streaming compressor is smaller when you can keep one open.

The Python codec in 2.0 is also faster than 0.2's, even with the new checks. On the 200-record batch, measured with the same
benchmark harness on the same machine, encoding went from 613 to 299-313 µs and decoding from 812 to 505-511 µs.

## Install

```bash
git clone https://github.com/ZodiacDog/FLUX.git
cd FLUX
pip install -e .                                        # Python package + flux-py CLI
cargo build --release --manifest-path rust/Cargo.toml   # Rust library, C ABI shared library + flux-rs CLI
```

## Use it from Python

```python
from flux_protocol import FluxClient, MessageType, FluxError

client = FluxClient()                     # limits: max_depth=64, max_payload=64 MiB
frame = client.encode({"function": "process_batch", "args": {"items": [1, 2, 3]}},
                      MessageType.FUNCTION_CALL)

env = client.decode_envelope(frame)       # Envelope(message_type, payload)
print(env.type_name, env.payload)         # FUNCTION_CALL {...}
print(client.route(env.message_type))     # Route(route=1, name='call', reply_expected=True, known=True)

records = [{"id": i, "status": "ready"} for i in range(200)]
print(client.compare_sizes(records))      # JSON, FLUX and both gzipped, in bytes
print(client.recommend(records))          # which encoding to send, and why

try:
    client.decode(frame[:-1])
except FluxError as exc:                  # every failure is a FluxError (a ValueError)
    print(exc.code.name)                  # TRUNCATED
```

`decode(frame)` still returns just the value, as in 0.2. Run `python examples/demo.py` for a short tour.

### Dictionary, sessions and signatures

```python
from flux_protocol import FluxClient, FluxDictionary, FluxSession, encode_signed, decode_signed

shared = FluxDictionary(["agent", "status", "tool_call", "tool_result", "running"])   # agreed out of band
client = FluxClient(dictionary=shared, key=b"shared secret")    # every frame uses the dictionary and is signed
frame = client.encode({"agent": "planner", "status": "running"})
client.decode(frame)                                             # FluxError AUTH_FAILED if any byte changed

tx, rx = FluxSession(7, dictionary=shared), FluxSession(7, dictionary=shared)   # one per direction
for msg in ({"agent": "planner", "step": 1}, {"agent": "planner", "step": 2}):
    assert rx.decode(tx.encode(msg)) == msg                      # repeats become 2-byte references; replay is rejected

signed = encode_signed({"ok": True}, b"k")                       # plain FLUX + HMAC-SHA256 tag
decode_signed(signed, b"k")
```

`FluxClient(backend="auto")` (the default) uses the Rust core when `libflux_protocol` is found (`$FLUX_NATIVE_LIB`,
next to the package, or `rust/target/release`); `backend="rust"` requires it and `backend="python"` never uses it.

## Use it from Rust

```rust
use flux_protocol::{decode_envelope, encode, Value};

let value = Value::Dict(vec![("ok".into(), Value::Bool(true))]);
let frame = encode(&value, 1)?;                 // message type 1 = FUNCTION_CALL
let env = decode_envelope(&frame)?;
assert_eq!((env.message_type, env.payload), (1, value));
```

## Command line (same commands in Python and Rust)

```bash
echo '{"a": [1, 2.5, "x"]}' | flux-rs encode --type 1 --hex     # or: flux-py encode ...
echo '{"a": [1, 2.5, "x"]}' | flux-rs encode --hex | flux-rs inspect --hex
flux-rs decode --hex --tagged < frame.hex                         # lossless JSON view (NaN, bytes, key order)
echo '{"agent": "a"}' | flux-py encode --hex --dict words.json --key 6b6579 | flux-rs inspect --hex --dict words.json --key 6b6579
```

## SCRAWL

`scrawl/frame_gate.scrawl` decides which frames are accepted and which error is reported first. `scrawl/message_router.scrawl`
routes message types. `scrawl/compression_policy.scrawl` picks JSON or FLUX, with or without gzip. Each one is compiled to
`scrawl/frames/*.syn` with rosetta 1.4.0 and checked on the SCRAWL VM against Python and Rust for every input combination
(1,576 runs, all agree). The frame gate also covers the signature and dictionary/session checks. See [scrawl/README.md](scrawl/README.md).

## What the decoder guarantees

The decoder treats all input as untrusted. Any malformed input produces a `FluxError` with a stable numeric code, the same
code in Python and Rust. It does not crash with a Python `RecursionError` or `UnicodeDecodeError`. The Rust decoder reads with
bounds-checked access and did not panic on any of the 20,000 corrupted frames in the parity fuzz run:

* Magic and version checks. FLUX 0.2's `FLX1` frames are still read. New frames are `FLX2`, whose checksum also covers
  the message type.
* Truncation at any byte, trailing bytes, CRC mismatch, empty payloads, unknown type tags, invalid UTF-8,
  non-canonical numbers, bad string references, non-string or duplicate dict keys.
* Limits: nesting depth (`max_depth`, default 64), payload size (`max_payload`, default 64 MiB), and element counts checked
  against the remaining bytes before anything is allocated.
* Integers are exactly signed 64-bit. Out-of-range values are rejected **when encoding**, so a frame that cannot be decoded
  is never written.

The CRC-32 detects accidental corruption. It is **not** protection against tampering: sign frames (`key=`) or use TLS
for that. A signed frame with any changed bit fails with `AUTH_FAILED` (checked at every byte position in both languages).

## Verified

Every number below comes from commands run for the 2.1.0 release. CI repeats them on every push.

| Check | Result |
|---|---|
| Python tests (`pytest`) | 264 passed (+21 subtests) on Python 3.13 with the Rust binary, shared library and rosetta present, and on 3.10 and 3.12; includes seeded fuzz tests and Hypothesis properties; coverage 96% (CI floor 90%) |
| `ruff check .` / `mypy` | clean / clean (27 files) |
| Rust `cargo test` | 38 passed (25 unit, 6 golden-vector, 6 seeded fuzz/property, 1 doc test) |
| `cargo clippy --all-targets -- -D warnings` | 0 warnings |
| HMAC-SHA256 (`rust/src/hmac.rs`) | all 7 RFC 4231 test cases and the FIPS 180-2 SHA-256 examples; identical to Python's `hmac` |
| Golden vectors (`vectors/golden.json`) | 48 valid + 4 decode-only + 66 invalid + 5 encode-error + 8 extension + 3 session streams, all pass in Python and Rust |
| Cross-language parity (`scripts/parity.py --count 10000`) | 10,000/10,000 values byte-identical each way; 20,000/20,000 corrupted frames give the same result; dictionary, signed and signed+dictionary frames 3,333/3,333 each; sessions 2,000/2,000 (two configurations); 2,148/2,148 tampered positions rejected by both with the same code; 10,000/10,000 corrupted extension frames |
| Native backend (ctypes) | byte-identical to pure Python on random values with and without dictionary/key; same results and codes on 1,500 corrupted frames x 4 option sets |
| SCRAWL (`scrawl/check_scrawl.py`, rosetta 1.4.0) | 3 programs compile and round-trip byte-for-byte; 1,576/1,576 VM runs agree with Python and Rust (frame gate: all 1,296 input combinations) |
| Packaging | `pip wheel --no-deps .` builds `flux_protocol-2.1.0-py3-none-any.whl`; `cargo package --allow-dirty` packages and verifies 19 files (not published) |
| Code Cleaner `hunt` | 0 proven bugs, 0 medium/high warnings (51 low-severity complexity notes) |

## Credits

Developed and created by **ML Innovations Research Lab** (Michael L. McKnight).
Contributor: **Korg** (AI assistant, Grok Bot): the 2026 audit, the 0.2 codec, the 2.0 hardening, Rust and SCRAWL
implementations, and the 2.1 extensions (native bindings, dictionary, sessions, HMAC signing).

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

**M. L. McKnight**, ML Innovations Research Lab, Pheba, Mississippi.
Email: [ml.innovations.research.lab@gmail.com](mailto:ml.innovations.research.lab@gmail.com)
