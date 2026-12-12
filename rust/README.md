# flux-protocol (Rust)

The Rust implementation of **FLUX**, a compact binary encoding for JSON-like values. It uses the
standard library only (zero external crates) and is byte-identical to the Python package
`flux-protocol` and checked against the shared golden vectors and a cross-language parity suite.

- Frames: `FLX2` (plain) and `FLX3` (extensions: pre-shared dictionary, streaming session,
  HMAC-SHA256 signature) with CRC-32 and numbered error codes.
- Built-in SHA-256 and HMAC-SHA256 (verified against FIPS 180-2 examples and all RFC 4231 cases),
  with constant-time tag comparison.
- A C ABI in the same library (`crate-type = ["rlib", "cdylib"]`): `flux_encode_raw`,
  `flux_decode_raw`, `flux_free_buf`, `flux_dict_new`, `flux_hmac_sha256` and friends, used by the
  Python package's `backend="rust"`.
- A command-line tool, `flux-rs` (encode, decode, inspect, batch modes, policy table, bench).

```rust
use flux_protocol::{decode, encode, Value};

let value = Value::Str("hello".into());
let frame = encode(&value, 1).unwrap();
assert_eq!(decode(&frame).unwrap(), value);
```

The wire format is documented in
[docs/WIRE_FORMAT.md](https://github.com/ZodiacDog/FLUX/blob/main/docs/WIRE_FORMAT.md).

Licensed under Apache-2.0. Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab.
