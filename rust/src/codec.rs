// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! FLUX wire format v2 encoder and decoder (reads v1). See `docs/WIRE_FORMAT.md`.
//!
//! `frame = magic(4) | message_type(1) | varint payload_length | payload | CRC-32 (4, LE)`

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::crc32::crc32;
use crate::policy;

/// Magic of frames written by FLUX 0.2 (CRC over the payload only). Decoded, never written.
pub const MAGIC_V1: [u8; 4] = *b"FLX1";
/// Magic of frames written by FLUX 2.x (CRC over header and payload).
pub const MAGIC_V2: [u8; 4] = *b"FLX2";
/// Default container nesting limit.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Largest accepted `max_depth`.
pub const MAX_DEPTH_LIMIT: usize = 512;
/// Default payload size limit (64 MiB).
pub const DEFAULT_MAX_PAYLOAD: u64 = 64 * 1024 * 1024;

/// Type tags (one byte in front of every value).
pub mod tag {
    pub const NULL: u8 = 0x00;
    pub const FALSE: u8 = 0x01;
    pub const TRUE: u8 = 0x02;
    pub const INT: u8 = 0x03;
    pub const FLOAT: u8 = 0x04;
    pub const STRING: u8 = 0x05;
    pub const BYTES: u8 = 0x06;
    pub const LIST: u8 = 0x07;
    pub const DICT: u8 = 0x08;
    pub const STRING_REF: u8 = 0x09;
}

/// Stable error codes, shared with the Python implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ErrorCode {
    BadMagic = 1,
    UnsupportedVersion = 2,
    TooLarge = 3,
    Truncated = 4,
    TrailingBytes = 5,
    CrcMismatch = 6,
    DepthExceeded = 7,
    Malformed = 8,
    UnsupportedType = 9,
    IntOutOfRange = 10,
    InvalidString = 11,
    InvalidKey = 12,
    UnknownMessageType = 13,
    InvalidMessageType = 14,
    NotJsonCompatible = 15,
}

impl ErrorCode {
    const ALL: [ErrorCode; 15] = [
        ErrorCode::BadMagic,
        ErrorCode::UnsupportedVersion,
        ErrorCode::TooLarge,
        ErrorCode::Truncated,
        ErrorCode::TrailingBytes,
        ErrorCode::CrcMismatch,
        ErrorCode::DepthExceeded,
        ErrorCode::Malformed,
        ErrorCode::UnsupportedType,
        ErrorCode::IntOutOfRange,
        ErrorCode::InvalidString,
        ErrorCode::InvalidKey,
        ErrorCode::UnknownMessageType,
        ErrorCode::InvalidMessageType,
        ErrorCode::NotJsonCompatible,
    ];

    /// The code for a number 1-15.
    pub fn from_u8(v: u8) -> Option<ErrorCode> {
        ErrorCode::ALL.get(usize::from(v).checked_sub(1)?).copied()
    }

    /// SCREAMING_CASE name, as in Python's `ErrorCode`.
    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::BadMagic => "BAD_MAGIC",
            ErrorCode::UnsupportedVersion => "UNSUPPORTED_VERSION",
            ErrorCode::TooLarge => "TOO_LARGE",
            ErrorCode::Truncated => "TRUNCATED",
            ErrorCode::TrailingBytes => "TRAILING_BYTES",
            ErrorCode::CrcMismatch => "CRC_MISMATCH",
            ErrorCode::DepthExceeded => "DEPTH_EXCEEDED",
            ErrorCode::Malformed => "MALFORMED",
            ErrorCode::UnsupportedType => "UNSUPPORTED_TYPE",
            ErrorCode::IntOutOfRange => "INT_OUT_OF_RANGE",
            ErrorCode::InvalidString => "INVALID_STRING",
            ErrorCode::InvalidKey => "INVALID_KEY",
            ErrorCode::UnknownMessageType => "UNKNOWN_MESSAGE_TYPE",
            ErrorCode::InvalidMessageType => "INVALID_MESSAGE_TYPE",
            ErrorCode::NotJsonCompatible => "NOT_JSON_COMPATIBLE",
        }
    }
}

/// An encode or decode failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FluxError {
    pub code: ErrorCode,
    pub message: String,
}

impl FluxError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> FluxError {
        FluxError { code, message: message.into() }
    }
}

impl fmt::Display for FluxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.name(), self.message)
    }
}

impl std::error::Error for FluxError {}

/// A FLUX value. Dict entries keep their order; keys are unique.
#[derive(Clone, Debug)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(Vec<(String, Value)>),
}

/// Floats compare by bit pattern, so NaN == NaN and 0.0 != -0.0 (what the wire carries).
impl PartialEq for Value {
    fn eq(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Float(a), Value::Float(b)) => a.to_bits() == b.to_bits(),
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Bytes(a), Value::Bytes(b)) => a == b,
            (Value::List(a), Value::List(b)) => a == b,
            (Value::Dict(a), Value::Dict(b)) => a == b,
            _ => false,
        }
    }
}

/// Configurable limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Containers may nest at most this deep (1..=MAX_DEPTH_LIMIT).
    pub max_depth: usize,
    /// Largest payload accepted or produced, in bytes.
    pub max_payload: u64,
    /// Reject message types outside 0-3 when decoding.
    pub strict_types: bool,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { max_depth: DEFAULT_MAX_DEPTH, max_payload: DEFAULT_MAX_PAYLOAD, strict_types: false }
    }
}

impl Limits {
    fn check(&self) -> Result<(), FluxError> {
        if self.max_depth == 0 || self.max_depth > MAX_DEPTH_LIMIT {
            return Err(FluxError::new(
                ErrorCode::DepthExceeded,
                format!("max_depth must be from 1 to {MAX_DEPTH_LIMIT}"),
            ));
        }
        Ok(())
    }
}

/// A decoded frame.
#[derive(Clone, Debug, PartialEq)]
pub struct Envelope {
    /// 1 for FLX1 frames, 2 for FLX2.
    pub version: u8,
    pub message_type: u8,
    pub payload: Value,
}

pub(crate) fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8 & 0x7F) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Read a varint at `buf[i..end]` -> (value, next, status): 0 ok, 1 truncated,
/// 2 longer than 10 bytes or above u64::MAX, 3 non-canonical (value valid).
pub fn scan_varint(buf: &[u8], mut i: usize, end: usize) -> (u64, usize, u8) {
    let mut n: u64 = 0;
    for count in 0..10u32 {
        if i >= end {
            return (0, i, 1);
        }
        let byte = buf[i];
        i += 1;
        if count == 9 && byte > 1 {
            return (0, i, 2);
        }
        n |= u64::from(byte & 0x7F) << (7 * count);
        if byte < 0x80 {
            if byte == 0 && count > 0 {
                return (n, i, 3);
            }
            return (n, i, 0);
        }
    }
    (0, i, 2)
}

struct Encoder<'a> {
    out: Vec<u8>,
    strings: HashMap<&'a str, u64>,
    max_depth: usize,
}

impl<'a> Encoder<'a> {
    fn string(&mut self, s: &'a str) {
        if let Some(&index) = self.strings.get(s) {
            self.out.push(tag::STRING_REF);
            put_varint(&mut self.out, index);
            return;
        }
        let index = self.strings.len() as u64;
        self.strings.insert(s, index);
        self.out.push(tag::STRING);
        put_varint(&mut self.out, s.len() as u64);
        self.out.extend_from_slice(s.as_bytes());
    }

    fn enter(&self, depth: usize) -> Result<(), FluxError> {
        if depth >= self.max_depth {
            return Err(FluxError::new(
                ErrorCode::DepthExceeded,
                format!("nesting deeper than max_depth={}", self.max_depth),
            ));
        }
        Ok(())
    }

    fn value(&mut self, v: &'a Value, depth: usize) -> Result<(), FluxError> {
        match v {
            Value::Null => self.out.push(tag::NULL),
            Value::Bool(b) => self.out.push(if *b { tag::TRUE } else { tag::FALSE }),
            Value::Int(i) => {
                self.out.push(tag::INT);
                put_varint(&mut self.out, ((*i << 1) ^ (*i >> 63)) as u64);
            }
            Value::Float(x) => {
                self.out.push(tag::FLOAT);
                self.out.extend_from_slice(&x.to_le_bytes());
            }
            Value::Str(s) => self.string(s),
            Value::Bytes(b) => {
                self.out.push(tag::BYTES);
                put_varint(&mut self.out, b.len() as u64);
                self.out.extend_from_slice(b);
            }
            Value::List(items) => {
                self.enter(depth)?;
                self.out.push(tag::LIST);
                put_varint(&mut self.out, items.len() as u64);
                for item in items {
                    self.value(item, depth + 1)?;
                }
            }
            Value::Dict(entries) => {
                self.enter(depth)?;
                if entries.len() > 1 {
                    let mut seen = HashSet::with_capacity(entries.len());
                    for (key, _) in entries {
                        if !seen.insert(key.as_str()) {
                            return Err(FluxError::new(ErrorCode::InvalidKey, format!("duplicate dict key {key:?}")));
                        }
                    }
                }
                self.out.push(tag::DICT);
                put_varint(&mut self.out, entries.len() as u64);
                for (key, item) in entries {
                    self.string(key);
                    self.value(item, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

/// Encode only the payload; returns (payload, unique strings).
pub fn encode_payload(value: &Value, max_depth: usize) -> Result<(Vec<u8>, usize), FluxError> {
    let mut enc = Encoder { out: Vec::with_capacity(64), strings: HashMap::new(), max_depth };
    enc.value(value, 0)?;
    let unique = enc.strings.len();
    Ok((enc.out, unique))
}

/// Encode one value as a FLUX v2 frame with default limits.
pub fn encode(value: &Value, message_type: u8) -> Result<Vec<u8>, FluxError> {
    encode_with(value, message_type, &Limits::default())
}

/// Encode one value as a FLUX v2 frame.
pub fn encode_with(value: &Value, message_type: u8, limits: &Limits) -> Result<Vec<u8>, FluxError> {
    limits.check()?;
    let (payload, _) = encode_payload(value, limits.max_depth)?;
    if payload.len() as u64 > limits.max_payload {
        return Err(FluxError::new(
            ErrorCode::TooLarge,
            format!("payload is {} bytes, above max_payload={}", payload.len(), limits.max_payload),
        ));
    }
    let mut frame = Vec::with_capacity(payload.len() + 19);
    frame.extend_from_slice(&MAGIC_V2);
    frame.push(message_type);
    put_varint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(&payload);
    let crc = crc32(&frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    Ok(frame)
}

struct Fault {
    kind: u8,
    message: String,
}

fn malformed(message: impl Into<String>) -> Fault {
    Fault { kind: 2, message: message.into() }
}

struct Reader<'b> {
    buf: &'b [u8],
    i: usize,
    end: usize,
    strings: Vec<String>,
    max_depth: usize,
}

impl Reader<'_> {
    fn varint(&mut self) -> Result<u64, Fault> {
        if self.i < self.end && self.buf[self.i] < 0x80 {
            self.i += 1;
            return Ok(u64::from(self.buf[self.i - 1]));
        }
        let (n, next, status) = scan_varint(self.buf, self.i, self.end);
        self.i = next;
        match status {
            0 => Ok(n),
            1 => Err(malformed("truncated varint")),
            2 => Err(malformed("varint longer than 64 bits")),
            _ => Err(malformed("non-canonical varint")),
        }
    }

    fn take(&mut self, n: u64) -> Result<&[u8], Fault> {
        if n > (self.end - self.i) as u64 {
            return Err(malformed("length runs past the end of the payload"));
        }
        let start = self.i;
        self.i += n as usize;
        Ok(&self.buf[start..self.i])
    }

    fn enter(&self, depth: usize) -> Result<(), Fault> {
        if depth >= self.max_depth {
            return Err(Fault { kind: 1, message: format!("nesting deeper than max_depth={}", self.max_depth) });
        }
        Ok(())
    }

    fn new_string(&mut self) -> Result<String, Fault> {
        let n = self.varint()?;
        let raw = self.take(n)?;
        let s = std::str::from_utf8(raw).map_err(|_| malformed("invalid UTF-8 in string"))?.to_owned();
        self.strings.push(s.clone());
        Ok(s)
    }

    fn string_ref(&mut self) -> Result<String, Fault> {
        let index = self.varint()?;
        usize::try_from(index)
            .ok()
            .and_then(|i| self.strings.get(i))
            .cloned()
            .ok_or_else(|| malformed(format!("string reference {index} is not in the string table")))
    }

    fn value(&mut self, depth: usize) -> Result<Value, Fault> {
        if self.i >= self.end {
            return Err(malformed("truncated value"));
        }
        let t = self.buf[self.i];
        self.i += 1;
        Ok(match t {
            tag::NULL => Value::Null,
            tag::FALSE => Value::Bool(false),
            tag::TRUE => Value::Bool(true),
            tag::INT => {
                let z = self.varint()?;
                Value::Int(((z >> 1) as i64) ^ -((z & 1) as i64))
            }
            tag::FLOAT => {
                let raw = self.take(8)?;
                let mut b = [0u8; 8];
                b.copy_from_slice(raw);
                Value::Float(f64::from_le_bytes(b))
            }
            tag::STRING => Value::Str(self.new_string()?),
            tag::BYTES => {
                let n = self.varint()?;
                Value::Bytes(self.take(n)?.to_vec())
            }
            tag::LIST => {
                self.enter(depth)?;
                let n = self.varint()?;
                if n > (self.end - self.i) as u64 {
                    return Err(malformed("list count exceeds the remaining payload"));
                }
                let mut items = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Value::List(items)
            }
            tag::DICT => {
                self.enter(depth)?;
                let n = self.varint()?;
                if n > ((self.end - self.i) / 2) as u64 {
                    return Err(malformed("dict count exceeds the remaining payload"));
                }
                let mut entries: Vec<(String, Value)> = Vec::with_capacity(n as usize);
                // Small dicts (the common case) check duplicates with a scan; big ones hash.
                let mut seen: HashSet<String> = HashSet::new();
                for _ in 0..n {
                    if self.i >= self.end {
                        return Err(malformed("truncated value"));
                    }
                    let kt = self.buf[self.i];
                    self.i += 1;
                    let key = match kt {
                        tag::STRING => self.new_string()?,
                        tag::STRING_REF => self.string_ref()?,
                        _ => return Err(malformed("dict key is not a string")),
                    };
                    let duplicate = if n <= 16 {
                        entries.iter().any(|(k, _)| *k == key)
                    } else {
                        !seen.insert(key.clone())
                    };
                    if duplicate {
                        return Err(malformed(format!("duplicate dict key {key:?}")));
                    }
                    let item = self.value(depth + 1)?;
                    entries.push((key, item));
                }
                Value::Dict(entries)
            }
            tag::STRING_REF => Value::Str(self.string_ref()?),
            other => return Err(malformed(format!("unknown type tag 0x{other:02x}"))),
        })
    }
}

/// A checked frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub message_type: u8,
    pub payload_start: usize,
    pub payload_end: usize,
}

fn verdict_error(verdict: u8, detail: Option<String>) -> FluxError {
    let code = ErrorCode::from_u8(verdict).unwrap_or(ErrorCode::Malformed);
    let message = match (code, detail) {
        (ErrorCode::Malformed | ErrorCode::DepthExceeded, Some(d)) => d,
        (ErrorCode::BadMagic, _) => "not a FLUX frame (bad magic)".into(),
        (ErrorCode::UnsupportedVersion, _) => "unsupported FLUX version".into(),
        (ErrorCode::TooLarge, _) => "declared payload length exceeds max_payload".into(),
        (ErrorCode::Truncated, _) => "truncated frame".into(),
        (ErrorCode::TrailingBytes, _) => "trailing bytes after the CRC".into(),
        (ErrorCode::CrcMismatch, _) => "CRC-32 mismatch".into(),
        (ErrorCode::DepthExceeded, _) => "nesting deeper than max_depth".into(),
        _ => "malformed payload".into(),
    };
    FluxError::new(code, message)
}

fn magic_state(buf: &[u8]) -> (u8, u8, u8) {
    let head = &buf[..buf.len().min(4)];
    if head == MAGIC_V2 {
        return (0, 0, 2);
    }
    if head == MAGIC_V1 {
        return (0, 0, 1);
    }
    if head.len() < 4 && (MAGIC_V2.starts_with(head) || MAGIC_V1.starts_with(head)) {
        return (0, 1, 0);
    }
    if head.len() >= 3 && &head[..3] == b"FLX" {
        return (2, 0, 0);
    }
    (1, 0, 0)
}

/// Check magic, version, size, length and CRC through `policy::frame_verdict`.
pub fn read_header(buf: &[u8], max_payload: u64) -> Result<Header, FluxError> {
    let (magic, mut length_state, version) = magic_state(buf);
    let (mut oversize, mut crc_ok, mut payload_state) = (0u8, 1u8, 0u8);
    let (mut message_type, mut start, mut end) = (0u8, 0usize, 0usize);
    let mut detail = None;
    let n = buf.len();
    if magic == 0 && length_state == 0 {
        match buf.get(4) {
            None => length_state = 1,
            Some(&kind) => {
                message_type = kind;
                let (length, next, status) = scan_varint(buf, 5, n);
                start = next;
                if status == 1 {
                    length_state = 1;
                } else if status == 2 || length > max_payload {
                    oversize = 1;
                } else {
                    let length = length as usize;
                    end = start + length;
                    match n.cmp(&(end + 4)) {
                        std::cmp::Ordering::Less => length_state = 1,
                        std::cmp::Ordering::Greater => length_state = 2,
                        std::cmp::Ordering::Equal => {
                            // n == end + 4, so both slices exist; .get keeps this panic-free.
                            let covered = if version == 2 { buf.get(..end) } else { buf.get(start..end) };
                            let stored = buf.get(end..).and_then(|t| <[u8; 4]>::try_from(t).ok());
                            crc_ok = match (covered, stored) {
                                (Some(c), Some(t)) => u8::from(crc32(c) == u32::from_le_bytes(t)),
                                _ => 0,
                            };
                            if status == 3 {
                                payload_state = 2;
                                detail = Some("non-canonical payload length".to_string());
                            } else if length == 0 {
                                payload_state = 2;
                                detail = Some("empty payload (a frame carries exactly one value)".to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    let verdict = policy::frame_verdict(magic, length_state, oversize, crc_ok, payload_state);
    if verdict != 0 {
        return Err(verdict_error(verdict, detail));
    }
    Ok(Header { version, message_type, payload_start: start, payload_end: end })
}

/// Decode a frame with default limits.
pub fn decode_envelope(buf: &[u8]) -> Result<Envelope, FluxError> {
    decode_envelope_with(buf, &Limits::default())
}

/// Decode a frame and return only the value (default limits).
pub fn decode(buf: &[u8]) -> Result<Value, FluxError> {
    decode_envelope(buf).map(|e| e.payload)
}

/// Decode a frame.
pub fn decode_envelope_with(buf: &[u8], limits: &Limits) -> Result<Envelope, FluxError> {
    limits.check()?;
    let header = read_header(buf, limits.max_payload)?;
    if limits.strict_types && header.message_type > 3 {
        return Err(FluxError::new(
            ErrorCode::UnknownMessageType,
            format!("unknown message type {}", header.message_type),
        ));
    }
    let mut reader = Reader {
        buf,
        i: header.payload_start,
        end: header.payload_end,
        strings: Vec::new(),
        max_depth: limits.max_depth,
    };
    let parsed = reader.value(0).and_then(|v| {
        if reader.i != reader.end {
            Err(malformed("unconsumed bytes after the value"))
        } else {
            Ok(v)
        }
    });
    match parsed {
        Ok(payload) => Ok(Envelope { version: header.version, message_type: header.message_type, payload }),
        Err(fault) => Err(verdict_error(policy::frame_verdict(0, 0, 0, 1, fault.kind), Some(fault.message))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(v: &Value) -> Value {
        decode(&encode(v, 0).unwrap()).unwrap()
    }

    fn nested(depth: usize) -> Value {
        let mut v = Value::Null;
        for _ in 0..depth {
            v = Value::List(vec![v]);
        }
        v
    }

    #[test]
    fn int_boundaries_round_trip() {
        for i in [0, 1, -1, 63, -64, 64, i64::MAX, i64::MIN, i64::MAX - 1, i64::MIN + 1] {
            assert_eq!(rt(&Value::Int(i)), Value::Int(i));
        }
        let f = encode(&Value::Int(i64::MIN), 0).unwrap();
        assert_eq!(&f[6..17], &[3, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    }

    #[test]
    fn floats_keep_bits() {
        for x in [0.0, -0.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1.5, f64::MIN_POSITIVE] {
            assert_eq!(rt(&Value::Float(x)), Value::Float(x));
        }
        assert_ne!(Value::Float(0.0), Value::Float(-0.0));
    }

    #[test]
    fn string_dedup_shares_keys_and_values() {
        let v = Value::Dict(vec![
            ("a".into(), Value::Str("a".into())),
            ("b".into(), Value::List(vec![Value::Str("b".into()), Value::Str("a".into())])),
        ]);
        let (payload, unique) = encode_payload(&v, 64).unwrap();
        assert_eq!(unique, 2);
        assert_eq!(payload, vec![8, 2, 5, 1, b'a', 9, 0, 5, 1, b'b', 7, 2, 9, 1, 9, 0]);
        assert_eq!(rt(&v), v);
    }

    #[test]
    fn depth_limit_both_directions() {
        assert!(encode(&nested(64), 0).is_ok());
        assert_eq!(encode(&nested(65), 0).unwrap_err().code, ErrorCode::DepthExceeded);
        let limits = Limits { max_depth: 128, ..Limits::default() };
        let deep = encode_with(&nested(65), 0, &limits).unwrap();
        assert_eq!(decode(&deep).unwrap_err().code, ErrorCode::DepthExceeded);
        assert!(decode_envelope_with(&deep, &limits).is_ok());
    }

    #[test]
    fn header_checks() {
        let frame = encode(&Value::Bool(true), 3).unwrap();
        let env = decode_envelope(&frame).unwrap();
        assert_eq!((env.version, env.message_type), (2, 3));
        let mut bad = frame.clone();
        bad[4] = 2; // the type byte is covered by the v2 CRC
        assert_eq!(decode(&bad).unwrap_err().code, ErrorCode::CrcMismatch);
        let mut long = frame.clone();
        long.push(0);
        assert_eq!(decode(&long).unwrap_err().code, ErrorCode::TrailingBytes);
        assert_eq!(decode(&frame[..frame.len() - 1]).unwrap_err().code, ErrorCode::Truncated);
        assert_eq!(decode(b"").unwrap_err().code, ErrorCode::Truncated);
        assert_eq!(decode(b"FLX9\x00\x01\x00\x00\x00\x00\x00").unwrap_err().code, ErrorCode::UnsupportedVersion);
        assert_eq!(decode(b"JSON{}").unwrap_err().code, ErrorCode::BadMagic);
        let strict = Limits { strict_types: true, ..Limits::default() };
        let odd = encode(&Value::Null, 200).unwrap();
        assert_eq!(decode_envelope_with(&odd, &strict).unwrap_err().code, ErrorCode::UnknownMessageType);
    }

    #[test]
    fn duplicate_keys_rejected() {
        let v = Value::Dict(vec![("k".into(), Value::Null), ("k".into(), Value::Null)]);
        assert_eq!(encode(&v, 0).unwrap_err().code, ErrorCode::InvalidKey);
    }

    #[test]
    fn varint_scan_statuses() {
        assert_eq!(scan_varint(&[0x80, 0x00], 0, 2).2, 3);
        assert_eq!(scan_varint(&[0x80], 0, 1).2, 1);
        let max = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];
        assert_eq!(scan_varint(&max, 0, 10), (u64::MAX, 10, 0));
        let over = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02];
        assert_eq!(scan_varint(&over, 0, 10).2, 2);
    }

    #[test]
    fn max_payload_guard() {
        let small = Limits { max_payload: 4, ..Limits::default() };
        let v = Value::Str("hello".into());
        assert_eq!(encode_with(&v, 0, &small).unwrap_err().code, ErrorCode::TooLarge);
        let frame = encode(&v, 0).unwrap();
        assert_eq!(decode_envelope_with(&frame, &small).unwrap_err().code, ErrorCode::TooLarge);
    }
}
