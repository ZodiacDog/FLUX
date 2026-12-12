// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! FLUX: a compact binary encoding for JSON-like values.
//!
//! This crate is the Rust implementation of the wire format in `docs/WIRE_FORMAT.md`. It uses
//! only the standard library and produces byte-for-byte the same frames as the Python package
//! `flux_protocol` (checked by `tests/golden.rs` and `scripts/parity.py`).
//!
//! ```
//! use flux_protocol::{decode_envelope, encode, Value};
//! let value = Value::Dict(vec![("ok".into(), Value::Bool(true))]);
//! let frame = encode(&value, 1).unwrap();
//! let env = decode_envelope(&frame).unwrap();
//! assert_eq!(env.message_type, 1);
//! assert_eq!(env.payload, value);
//! ```

pub mod codec;
pub mod crc32;
pub mod fuzz;
pub mod json;
pub mod policy;

pub use codec::{
    decode, decode_envelope, decode_envelope_with, encode, encode_with, read_header, Envelope,
    ErrorCode, FluxError, Header, Limits, Value, DEFAULT_MAX_DEPTH, DEFAULT_MAX_PAYLOAD,
    MAX_DEPTH_LIMIT,
};

/// Crate version (matches the Python package).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
