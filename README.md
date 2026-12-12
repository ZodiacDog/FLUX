# FLUX

**FLUX is a compact binary format for the kind of data programs and AI agents pass around** (objects, lists, text,
numbers, true/false, null, and raw bytes). It works like JSON, but in binary. When the same text shows up many times
in a message, FLUX writes it once and points back to it, so big batches of similar records shrink a lot. Every message
carries a type label (call, result, event…) and a checksum that catches corruption.

It comes in three matching implementations:

* **Python**: `flux_protocol/`, standard library only, Python 3.10+
* **Rust**: `rust/`, standard library only, zero third-party crates
* **SCRAWL v1.4.0**: `scrawl/`, the frame admission, message routing and encoding-choice policies

Python and Rust produce **byte-for-byte identical** messages. This is checked by 98 shared test vectors and by fuzzing
each against the other (see [Verified](#verified)). The exact format is in [docs/WIRE_FORMAT.md](docs/WIRE_FORMAT.md).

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
* **Speed, Rust:** native Rust FLUX **encodes 1.7-22× faster than Python's `json`** and decodes 1.03-4.7× faster (about the same speed on
  record batches). Those are Rust calls from Rust programs. No Python binding exists, so a Python program cannot get
  this speed today.
* **Compared with MessagePack and CBOR:** both are smaller than FLUX on small messages. FLUX is much smaller on repetitive
  batches (2,974 vs 6,275 bytes for 200 records), because MessagePack and CBOR have no string table.

Use FLUX when you send **many similar records over a link that does not already compress**, or when you need
**bytes, NaN or exact floats** that JSON cannot carry. Otherwise, JSON + gzip is simpler and just as small.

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

### Speed (microseconds per call, encode / decode, median of 7 rounds)

| Payload | Python `json` | Python FLUX | **Rust FLUX** | msgpack (C ext.) | cbor2 (C ext.) |
|---|---:|---:|---:|---:|---:|
| small function call | 2.42 / 1.66 | 6.16 / 7.83 | **0.51 / 0.57** | 0.80 / 0.51 | 1.62 / 0.79 |
| agent message, 20 repeats | 3.60 / 2.45 | 11.05 / 13.67 | **1.38 / 1.37** | 1.24 / 1.11 | 2.91 / 1.98 |
| demo agent message | 2.64 / 1.75 | 7.57 / 9.13 | **0.97 / 0.88** | 0.83 / 0.70 | 1.83 / 1.06 |
| 50 event records | 18.91 / 14.11 | 77.27 / 114.48 | **8.17 / 13.71** | 9.75 / 9.93 | 24.91 / 17.50 |
| 200 event records | 70.37 / 55.00 | 312.66 / 510.79 | **35.11 / 53.15** | 38.03 / 44.82 | 96.49 / 72.39 |
| 20 search results (unique text) | 25.65 / 12.23 | 56.65 / 84.06 | **15.17 / 10.47** | 5.48 / 6.53 | 13.69 / 10.54 |
| 256 floats (embedding-like) | 56.51 / 22.33 | 41.95 / 87.58 | **2.52 / 4.76** | 5.03 / 4.30 | 17.42 / 7.62 |

The Python codec in 2.0 is also faster than 0.2's, even with the new checks. On the 200-record batch, measured with the same
benchmark harness on the same machine, encoding went from 613 to 299-313 µs and decoding from 812 to 505-511 µs.

## Install

```bash
git clone https://github.com/ZodiacDog/FLUX.git
cd FLUX
pip install -e .                                        # Python package + flux-py CLI
cargo build --release --manifest-path rust/Cargo.toml   # Rust library + flux-rs CLI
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
```

## SCRAWL

`scrawl/frame_gate.scrawl` decides which frames are accepted and which error is reported first. `scrawl/message_router.scrawl`
routes message types. `scrawl/compression_policy.scrawl` picks JSON or FLUX, with or without gzip. Each one is compiled to
`scrawl/frames/*.syn` with rosetta 1.4.0 and checked on the SCRAWL VM against Python and Rust for every input combination
(388 runs, all agree). See [scrawl/README.md](scrawl/README.md).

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

The CRC-32 detects accidental corruption. It is **not** protection against tampering: use TLS or a MAC for that.

## Verified

Every number below comes from commands run for the 2.0.0 release. CI repeats them on every push.

| Check | Result |
|---|---|
| Python tests (`pytest`) | 185 passed (+21 subtests) on Python 3.13 with Rust and rosetta present; 183 passed + 2 skipped (cross-language tests) on 3.10, 3.11 and 3.12 without them; coverage 96% (CI floor 90%) |
| `ruff check .` / `mypy` | clean / clean (20 files) |
| Rust `cargo test` | 20 passed (15 unit, 4 golden-vector, 1 doc test) |
| `cargo clippy --all-targets -- -D warnings` | 0 warnings |
| Golden vectors (`vectors/golden.json`) | 48 valid + 4 decode-only + 41 invalid + 5 encode-error, all pass in Python and Rust |
| Cross-language parity (`scripts/parity.py --count 10000`) | 10,000/10,000 Python values byte-identical in Rust; 10,000/10,000 Rust values byte-identical in Python; 20,000/20,000 corrupted frames give the same result |
| SCRAWL (`scrawl/check_scrawl.py`, rosetta 1.4.0) | 3 programs compile and round-trip byte-for-byte; 388/388 VM runs agree with Python and Rust |
| Code Cleaner `hunt` | 0 proven bugs (27 low-severity complexity notes on dispatch functions) |

## Credits

Developed and created by **ML Innovations Research Lab** (Michael L. McKnight).
Contributor: **Korg** (AI assistant, Grok Bot): the 2026 audit, the 0.2 codec, and the 2.0 hardening, Rust and SCRAWL
implementations.

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

**M. L. McKnight**, ML Innovations Research Lab, Pheba, Mississippi.
Email: [ml.innovation.research.lab@gmail.com](mailto:ml.innovation.research.lab@gmail.com)
