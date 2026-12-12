// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! FLUX wire format encoder and decoder: FLX2 frames, the FLX3 extension header (pre-shared
//! dictionary, streaming session, HMAC-SHA256 signature), and FLX1 for reading. See
//! `docs/WIRE_FORMAT.md`.
//!
//! `FLX2 = "FLX2" | type | varint len | payload | CRC-32 (4, LE)`
//! `FLX3 = "FLX3" | type | flags | [dict id (4)] | [session id (4, LE) | varint seq] | varint len | payload | CRC-32 | [HMAC tag (32)]`

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::crc32::crc32;
use crate::hmac::{constant_time_eq, hmac_sha256_parts, sha256};
use crate::policy;

/// Magic of frames written by FLUX 0.2 (CRC over the payload only). Decoded, never written.
pub const MAGIC_V1: [u8; 4] = *b"FLX1";
/// Magic of frames written by FLUX 2.x (CRC over header and payload).
pub const MAGIC_V2: [u8; 4] = *b"FLX2";
/// Magic of frames that use the extension header (flags byte).
pub const MAGIC_V3: [u8; 4] = *b"FLX3";
/// FLX3 flag: the frame was encoded against a pre-shared dictionary (4-byte id follows).
pub const FLAG_DICTIONARY: u8 = 0x01;
/// FLX3 flag: the frame belongs to a streaming session (session id + sequence follow).
pub const FLAG_SESSION: u8 = 0x02;
/// FLX3 flag: a 32-byte HMAC-SHA256 tag follows the CRC.
pub const FLAG_SIGNED: u8 = 0x04;
/// Every defined flag bit; the others are reserved.
pub const FLAGS_KNOWN: u8 = FLAG_DICTIONARY | FLAG_SESSION | FLAG_SIGNED;
/// Bytes of the dictionary fingerprint carried in FLX3 frames.
pub const DICTIONARY_ID_SIZE: usize = 4;
/// Bytes of the HMAC-SHA256 tag.
pub const TAG_SIZE: usize = 32;
/// Most strings a dictionary may hold.
pub const MAX_DICTIONARY_STRINGS: usize = 65536;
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
    DictionaryMismatch = 16,
    AuthRequired = 17,
    AuthFailed = 18,
    SessionMismatch = 19,
    UnsupportedFeature = 20,
}

impl ErrorCode {
    const ALL: [ErrorCode; 20] = [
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
        ErrorCode::DictionaryMismatch,
        ErrorCode::AuthRequired,
        ErrorCode::AuthFailed,
        ErrorCode::SessionMismatch,
        ErrorCode::UnsupportedFeature,
    ];

    /// The code for a number 1-20.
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
            ErrorCode::DictionaryMismatch => "DICTIONARY_MISMATCH",
            ErrorCode::AuthRequired => "AUTH_REQUIRED",
            ErrorCode::AuthFailed => "AUTH_FAILED",
            ErrorCode::SessionMismatch => "SESSION_MISMATCH",
            ErrorCode::UnsupportedFeature => "UNSUPPORTED_FEATURE",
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
    /// 1 for FLX1 frames, 2 for FLX2, 3 for FLX3.
    pub version: u8,
    pub message_type: u8,
    /// FLX3 flag bits (0 for FLX1/FLX2).
    pub flags: u8,
    pub payload: Value,
}

/// An ordered list of strings both sides agree on before any frame is sent. Entry i is
/// string-table index i in every frame encoded with it; frames carry a 4-byte fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dictionary {
    strings: Vec<String>,
    index: HashMap<String, u64>,
    id: [u8; DICTIONARY_ID_SIZE],
}

impl Dictionary {
    /// Build a dictionary (strings must be unique; at most MAX_DICTIONARY_STRINGS).
    pub fn new(strings: Vec<String>) -> Result<Dictionary, FluxError> {
        if strings.len() > MAX_DICTIONARY_STRINGS {
            return Err(FluxError::new(
                ErrorCode::TooLarge,
                format!("a dictionary holds at most {MAX_DICTIONARY_STRINGS} strings"),
            ));
        }
        let mut canon = b"FLUXDICT".to_vec();
        put_varint(&mut canon, strings.len() as u64);
        let mut index = HashMap::with_capacity(strings.len());
        for (i, s) in strings.iter().enumerate() {
            if index.insert(s.clone(), i as u64).is_some() {
                return Err(FluxError::new(ErrorCode::InvalidString, format!("duplicate dictionary string {s:?}")));
            }
            put_varint(&mut canon, s.len() as u64);
            canon.extend_from_slice(s.as_bytes());
        }
        let digest = sha256(&canon);
        let mut id = [0u8; DICTIONARY_ID_SIZE];
        id.copy_from_slice(&digest[..DICTIONARY_ID_SIZE]);
        Ok(Dictionary { strings, index, id })
    }

    /// The 4-byte fingerprint: SHA-256("FLUXDICT" | varint count | (varint len | UTF-8)*)[..4].
    pub fn id(&self) -> [u8; DICTIONARY_ID_SIZE] {
        self.id
    }

    pub fn strings(&self) -> &[String] {
        &self.strings
    }

    pub fn len(&self) -> usize {
        self.strings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.strings.is_empty()
    }

    pub(crate) fn index(&self) -> &HashMap<String, u64> {
        &self.index
    }
}

/// Everything a frame can be encoded or decoded with beyond the value itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameOptions<'a> {
    pub limits: Limits,
    /// Pre-shared dictionary (encode: use it and set the flag; decode: frames that carry its id).
    pub dictionary: Option<&'a Dictionary>,
    /// HMAC-SHA256 key (encode: sign; decode: verify signed frames).
    pub key: Option<&'a [u8]>,
    /// Decode only: reject unsigned frames (AUTH_REQUIRED).
    pub require_auth: bool,
}

fn check_key(key: Option<&[u8]>) -> Result<(), FluxError> {
    match key {
        Some([]) => Err(FluxError::new(ErrorCode::AuthFailed, "HMAC key must not be empty")),
        _ => Ok(()),
    }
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
    /// Strings first defined in this payload, in order, with their table index.
    strings: HashMap<&'a str, u64>,
    order: Vec<&'a str>,
    base: Option<&'a HashMap<String, u64>>,
    base_len: u64,
    max_depth: usize,
}

impl<'a> Encoder<'a> {
    fn new(max_depth: usize, base: Option<&'a HashMap<String, u64>>) -> Encoder<'a> {
        let base_len = base.map_or(0, |b| b.len() as u64);
        Encoder { out: Vec::with_capacity(64), strings: HashMap::new(), order: Vec::new(), base, base_len, max_depth }
    }

    fn string(&mut self, s: &'a str) {
        let found = match self.strings.get(s) {
            Some(&i) => Some(i),
            None => self.base.and_then(|b| b.get(s).copied()),
        };
        if let Some(index) = found {
            self.out.push(tag::STRING_REF);
            put_varint(&mut self.out, index);
            return;
        }
        let index = self.base_len + self.strings.len() as u64;
        self.strings.insert(s, index);
        self.order.push(s);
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
    let mut enc = Encoder::new(max_depth, None);
    enc.value(value, 0)?;
    let unique = enc.strings.len();
    Ok((enc.out, unique))
}

/// Encode a payload against a shared string table; returns (payload, newly defined strings).
pub fn encode_payload_with_base(
    value: &Value,
    max_depth: usize,
    base: Option<&HashMap<String, u64>>,
) -> Result<(Vec<u8>, Vec<String>), FluxError> {
    let mut enc = Encoder::new(max_depth, base);
    enc.value(value, 0)?;
    let new_strings = enc.order.iter().map(|s| (*s).to_owned()).collect();
    Ok((enc.out, new_strings))
}

/// Wrap a payload: FLX2 when no extension is used, FLX3 otherwise (session = (id, sequence)).
pub fn build_frame(
    message_type: u8,
    payload: &[u8],
    max_payload: u64,
    dictionary_id: Option<[u8; DICTIONARY_ID_SIZE]>,
    session: Option<(u32, u64)>,
    key: Option<&[u8]>,
) -> Result<Vec<u8>, FluxError> {
    check_key(key)?;
    if payload.len() as u64 > max_payload {
        return Err(FluxError::new(
            ErrorCode::TooLarge,
            format!("payload is {} bytes, above max_payload={}", payload.len(), max_payload),
        ));
    }
    let flags = if dictionary_id.is_some() { FLAG_DICTIONARY } else { 0 }
        | if session.is_some() { FLAG_SESSION } else { 0 }
        | if key.is_some() { FLAG_SIGNED } else { 0 };
    let mut frame = Vec::with_capacity(payload.len() + 64);
    if flags == 0 {
        frame.extend_from_slice(&MAGIC_V2);
        frame.push(message_type);
    } else {
        frame.extend_from_slice(&MAGIC_V3);
        frame.push(message_type);
        frame.push(flags);
        if let Some(id) = dictionary_id {
            frame.extend_from_slice(&id);
        }
        if let Some((sid, seq)) = session {
            frame.extend_from_slice(&sid.to_le_bytes());
            put_varint(&mut frame, seq);
        }
    }
    put_varint(&mut frame, payload.len() as u64);
    frame.extend_from_slice(payload);
    let crc = crc32(&frame);
    frame.extend_from_slice(&crc.to_le_bytes());
    if let Some(k) = key {
        let tag = hmac_sha256_parts(k, &[&frame]);
        frame.extend_from_slice(&tag);
    }
    Ok(frame)
}

/// Encode with a dictionary and/or HMAC key (FLX3 when either is set, else FLX2).
pub fn encode_opts(value: &Value, message_type: u8, opts: &FrameOptions<'_>) -> Result<Vec<u8>, FluxError> {
    opts.limits.check()?;
    check_key(opts.key)?;
    let mut enc = Encoder::new(opts.limits.max_depth, opts.dictionary.map(Dictionary::index));
    enc.value(value, 0)?;
    build_frame(message_type, &enc.out, opts.limits.max_payload, opts.dictionary.map(Dictionary::id), None, opts.key)
}

/// Encode an HMAC-SHA256 signed FLX3 frame (default limits, no dictionary).
pub fn encode_signed(value: &Value, message_type: u8, key: &[u8]) -> Result<Vec<u8>, FluxError> {
    encode_opts(value, message_type, &FrameOptions { key: Some(key), ..FrameOptions::default() })
}

/// Encode one value as a FLUX v2 frame with default limits.
pub fn encode(value: &Value, message_type: u8) -> Result<Vec<u8>, FluxError> {
    encode_with(value, message_type, &Limits::default())
}

/// Encode one value as a FLUX v2 frame.
pub fn encode_with(value: &Value, message_type: u8, limits: &Limits) -> Result<Vec<u8>, FluxError> {
    limits.check()?;
    let (payload, _) = encode_payload(value, limits.max_depth)?;
    build_frame(message_type, &payload, limits.max_payload, None, None, None)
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
    /// Strings defined in this payload (table indices base.len()..).
    strings: Vec<String>,
    base: &'b [String],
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
            .and_then(|i| match i.checked_sub(self.base.len()) {
                None => self.base.get(i),
                Some(local) => self.strings.get(local),
            })
            .cloned()
            .ok_or_else(|| malformed(format!("string reference {index} is not in the string table")))
    }

    fn str_at(&self, index: usize) -> &str {
        match index.checked_sub(self.base.len()) {
            None => &self.base[index],
            Some(local) => &self.strings[local],
        }
    }

    /// Table index of the string at the cursor (tag already read): definition or reference.
    fn string_index(&mut self, t: u8) -> Result<usize, Fault> {
        if t == tag::STRING {
            let n = self.varint()?;
            let raw = self.take(n)?;
            let s = std::str::from_utf8(raw).map_err(|_| malformed("invalid UTF-8 in string"))?.to_owned();
            self.strings.push(s);
            Ok(self.base.len() + self.strings.len() - 1)
        } else {
            let index = self.varint()?;
            usize::try_from(index)
                .ok()
                .filter(|&i| i < self.base.len() + self.strings.len())
                .ok_or_else(|| malformed(format!("string reference {index} is not in the string table")))
        }
    }

    /// Decode straight to compact JSON (kind 3 fault = a value JSON cannot carry).
    fn json_value(&mut self, depth: usize, out: &mut String) -> Result<(), Fault> {
        use std::fmt::Write as _;
        if self.i >= self.end {
            return Err(malformed("truncated value"));
        }
        let t = self.buf[self.i];
        self.i += 1;
        match t {
            tag::NULL => out.push_str("null"),
            tag::FALSE => out.push_str("false"),
            tag::TRUE => out.push_str("true"),
            tag::INT => {
                let z = self.varint()?;
                let _ = write!(out, "{}", ((z >> 1) as i64) ^ -((z & 1) as i64));
            }
            tag::FLOAT => {
                let raw = self.take(8)?;
                let mut b = [0u8; 8];
                b.copy_from_slice(raw);
                let x = f64::from_le_bytes(b);
                if !x.is_finite() {
                    return Err(Fault { kind: 3, message: "JSON cannot carry NaN or Infinity".into() });
                }
                let _ = write!(out, "{x:?}");
            }
            tag::STRING | tag::STRING_REF => {
                let index = self.string_index(t)?;
                write_json_str(out, self.str_at(index));
            }
            tag::BYTES => return Err(Fault { kind: 3, message: "JSON cannot carry bytes".into() }),
            tag::LIST => {
                self.enter(depth)?;
                let n = self.varint()?;
                if n > (self.end - self.i) as u64 {
                    return Err(malformed("list count exceeds the remaining payload"));
                }
                out.push('[');
                for k in 0..n {
                    if k > 0 {
                        out.push(',');
                    }
                    self.json_value(depth + 1, out)?;
                }
                out.push(']');
            }
            tag::DICT => {
                self.enter(depth)?;
                let n = self.varint()?;
                if n > ((self.end - self.i) / 2) as u64 {
                    return Err(malformed("dict count exceeds the remaining payload"));
                }
                out.push('{');
                let mut keys: Vec<usize> = Vec::new();
                let mut seen: HashSet<String> = HashSet::new();
                for k in 0..n {
                    if self.i >= self.end {
                        return Err(malformed("truncated value"));
                    }
                    let kt = self.buf[self.i];
                    self.i += 1;
                    if kt != tag::STRING && kt != tag::STRING_REF {
                        return Err(malformed("dict key is not a string"));
                    }
                    let index = self.string_index(kt)?;
                    let key = self.str_at(index);
                    let duplicate = if n <= 16 {
                        keys.iter().any(|&j| self.str_at(j) == key)
                    } else {
                        !seen.insert(key.to_owned())
                    };
                    if duplicate {
                        return Err(malformed(format!("duplicate dict key {key:?}")));
                    }
                    if n <= 16 {
                        keys.push(index);
                    }
                    if k > 0 {
                        out.push(',');
                    }
                    write_json_str(out, self.str_at(index));
                    out.push(':');
                    self.json_value(depth + 1, out)?;
                }
                out.push('}');
            }
            other => return Err(malformed(format!("unknown type tag 0x{other:02x}"))),
        }
        Ok(())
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
    /// FLX3 flag bits (0 for FLX1/FLX2).
    pub flags: u8,
    pub dictionary_id: Option<[u8; DICTIONARY_ID_SIZE]>,
    pub session_id: Option<u32>,
    pub sequence: Option<u64>,
}

/// What a decoder requires of a frame beyond its structure.
#[derive(Clone, Copy, Debug, Default)]
pub struct Expect<'a> {
    /// Key to verify signed frames with.
    pub key: Option<&'a [u8]>,
    /// Reject unsigned frames (AUTH_REQUIRED).
    pub require_auth: bool,
    /// Fingerprint of the decoder's dictionary, if it has one.
    pub dictionary_id: Option<[u8; DICTIONARY_ID_SIZE]>,
    /// (session id, next expected sequence) for a session decoder.
    pub session: Option<(u32, u64)>,
}

fn verdict_error(verdict: u8, detail: Option<String>) -> FluxError {
    let code = ErrorCode::from_u8(verdict).unwrap_or(ErrorCode::Malformed);
    if let Some(d) = detail {
        return FluxError::new(code, d);
    }
    let message = match code {
        ErrorCode::BadMagic => "not a FLUX frame (bad magic)",
        ErrorCode::UnsupportedVersion => "unsupported FLUX version",
        ErrorCode::UnsupportedFeature => "frame sets reserved flag bits",
        ErrorCode::TooLarge => "declared payload length exceeds max_payload",
        ErrorCode::Truncated => "truncated frame",
        ErrorCode::TrailingBytes => "trailing bytes after the CRC",
        ErrorCode::AuthRequired => "frame is not signed but this decoder requires an HMAC-SHA256 signature",
        ErrorCode::AuthFailed => "HMAC-SHA256 signature check failed",
        ErrorCode::CrcMismatch => "CRC-32 mismatch",
        ErrorCode::DictionaryMismatch => "frame needs a pre-shared dictionary this decoder does not have",
        ErrorCode::SessionMismatch => "frame does not match this session's id or next sequence number",
        ErrorCode::DepthExceeded => "nesting deeper than max_depth",
        _ => "malformed payload",
    };
    FluxError::new(code, message)
}

fn magic_state(buf: &[u8]) -> (u8, u8, u8) {
    let head = &buf[..buf.len().min(4)];
    if head == MAGIC_V2 {
        return (0, 0, 2);
    }
    if head == MAGIC_V3 {
        return (0, 0, 3);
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

/// Header fields and gate states gathered by scan_header (mirrors Python's _Scan).
#[derive(Default)]
struct Scan {
    magic: u8,
    length_state: u8,
    oversize: u8,
    payload_state: u8,
    version: u8,
    message_type: u8,
    flags: u8,
    start: usize,
    end: usize,
    complete: bool,
    detail: Option<String>,
    canon_issue: Option<&'static str>,
    dictionary_id: Option<[u8; DICTIONARY_ID_SIZE]>,
    session_id: Option<u32>,
    sequence: Option<u64>,
}

/// Parse magic, flags, extension fields and length; stop at the first structural problem.
fn scan_header(buf: &[u8], max_payload: u64) -> Scan {
    let mut sc = Scan::default();
    (sc.magic, sc.length_state, sc.version) = magic_state(buf);
    let n = buf.len();
    if sc.magic != 0 || sc.length_state != 0 {
        return sc;
    }
    let Some(&kind) = buf.get(4) else {
        sc.length_state = 1;
        return sc;
    };
    sc.message_type = kind;
    let mut i = 5usize;
    if sc.version == 3 {
        let Some(&flags) = buf.get(5) else {
            sc.length_state = 1;
            return sc;
        };
        sc.flags = flags;
        i = 6;
        if flags & !FLAGS_KNOWN != 0 {
            sc.magic = 3;
            return sc;
        }
        if flags == 0 {
            sc.canon_issue = Some("FLX3 frame with no flags (such a frame is written as FLX2)");
        }
        if flags & FLAG_DICTIONARY != 0 {
            let Some(raw) = buf.get(i..i + DICTIONARY_ID_SIZE) else {
                sc.length_state = 1;
                return sc;
            };
            let mut id = [0u8; DICTIONARY_ID_SIZE];
            id.copy_from_slice(raw);
            sc.dictionary_id = Some(id);
            i += DICTIONARY_ID_SIZE;
        }
        if flags & FLAG_SESSION != 0 {
            let Some(raw) = buf.get(i..i + 4) else {
                sc.length_state = 1;
                return sc;
            };
            sc.session_id = Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
            let (seq, next, status) = scan_varint(buf, i + 4, n);
            match status {
                1 => {
                    sc.length_state = 1;
                    return sc;
                }
                2 => {
                    sc.payload_state = 2;
                    sc.detail = Some("session sequence number longer than 64 bits".into());
                    return sc;
                }
                3 if sc.canon_issue.is_none() => sc.canon_issue = Some("non-canonical session sequence number"),
                _ => {}
            }
            sc.sequence = Some(seq);
            i = next;
        }
    }
    let (length, start, status) = scan_varint(buf, i, n);
    if status == 1 {
        sc.length_state = 1;
        return sc;
    }
    if status == 2 || length > max_payload {
        sc.oversize = 1;
        return sc;
    }
    if status == 3 && sc.canon_issue.is_none() {
        sc.canon_issue = Some("non-canonical payload length");
    }
    if length == 0 && sc.canon_issue.is_none() {
        sc.canon_issue = Some("empty payload (a frame carries exactly one value)");
    }
    let tag_len = if sc.flags & FLAG_SIGNED != 0 { TAG_SIZE as u64 } else { 0 };
    let total = (start as u64).saturating_add(length).saturating_add(4 + tag_len);
    match (n as u64).cmp(&total) {
        std::cmp::Ordering::Less => sc.length_state = 1,
        std::cmp::Ordering::Greater => sc.length_state = 2,
        std::cmp::Ordering::Equal => {
            sc.start = start;
            sc.end = start + length as usize;
            sc.complete = true;
        }
    }
    sc
}

/// 1 = dictionary mismatch, 2 = session mismatch (see policy::frame_verdict).
fn context_state(sc: &Scan, expect: &Expect<'_>) -> (u8, Option<String>) {
    let hex4 = |id: [u8; DICTIONARY_ID_SIZE]| crate::json::hex(&id);
    if sc.flags & FLAG_DICTIONARY != 0 && sc.dictionary_id != expect.dictionary_id {
        let have = expect.dictionary_id.map_or("none".to_string(), hex4);
        let frame = sc.dictionary_id.map_or("?".to_string(), hex4);
        return (1, Some(format!("frame uses dictionary {frame}, this decoder has {have}")));
    }
    if let Some((sid, seq)) = expect.session {
        if let Some(id) = expect.dictionary_id {
            if sc.flags & FLAG_DICTIONARY == 0 {
                return (1, Some(format!("session uses dictionary {} but the frame carries none", hex4(id))));
            }
        }
        if sc.flags & FLAG_SESSION == 0 {
            return (2, Some("session decoder got a frame that is not part of a session".into()));
        }
        if sc.session_id != Some(sid) {
            return (2, Some(format!("frame belongs to session {}, expected {sid}", sc.session_id.unwrap_or(0))));
        }
        if sc.sequence != Some(seq) {
            return (2, Some(format!("frame has sequence number {}, expected {seq}", sc.sequence.unwrap_or(0))));
        }
    } else if sc.flags & FLAG_SESSION != 0 {
        return (2, Some("frame belongs to a streaming session; decode it with a Session".into()));
    }
    (0, None)
}

/// Check magic, version, size, length and CRC through policy::frame_verdict.
pub fn read_header(buf: &[u8], max_payload: u64) -> Result<Header, FluxError> {
    read_header_with(buf, max_payload, &Expect::default())
}

/// Check magic, flags, size, length, signature, CRC and context through policy::frame_verdict.
pub fn read_header_with(buf: &[u8], max_payload: u64, expect: &Expect<'_>) -> Result<Header, FluxError> {
    let sc = scan_header(buf, max_payload);
    let (mut crc_ok, mut auth, mut ctx) = (1u8, 0u8, 0u8);
    let mut payload_state = sc.payload_state;
    let mut detail = sc.detail.clone();
    let mut auth_detail = None;
    let mut ctx_detail = None;
    if sc.complete {
        let end = sc.end;
        // scan_header proved buf.len() == end + 4 (+ 32 when signed); .get keeps this panic-free.
        let signed_part = buf.get(..end + 4).unwrap_or(&[]);
        let tag = buf.get(end + 4..).unwrap_or(&[]);
        if sc.flags & FLAG_SIGNED != 0 {
            match expect.key {
                None => {
                    auth = 2;
                    auth_detail = Some("frame is signed but no key was given to verify it".to_string());
                }
                Some(k) => {
                    if !constant_time_eq(&hmac_sha256_parts(k, &[signed_part]), tag) {
                        auth = 2;
                    }
                }
            }
        } else if expect.require_auth {
            auth = 1;
        }
        let covered = if sc.version >= 2 { buf.get(..end) } else { buf.get(sc.start..end) };
        let stored = buf.get(end..end + 4).and_then(|t| <[u8; 4]>::try_from(t).ok());
        crc_ok = match (covered, stored) {
            (Some(c), Some(t)) => u8::from(crc32(c) == u32::from_le_bytes(t)),
            _ => 0,
        };
        (ctx, ctx_detail) = context_state(&sc, expect);
        if let Some(c) = sc.canon_issue {
            payload_state = 2;
            detail = Some(c.to_string());
        }
    }
    let verdict = policy::frame_verdict(sc.magic, sc.length_state, sc.oversize, crc_ok, payload_state, auth, ctx);
    if verdict != 0 {
        let d = match verdict {
            8 => detail,
            18 => auth_detail,
            16 | 19 => ctx_detail,
            _ => None,
        };
        return Err(verdict_error(verdict, d));
    }
    Ok(Header {
        version: sc.version,
        message_type: sc.message_type,
        payload_start: sc.start,
        payload_end: sc.end,
        flags: sc.flags,
        dictionary_id: sc.dictionary_id,
        session_id: sc.session_id,
        sequence: sc.sequence,
    })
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
    decode_opts(buf, &FrameOptions { limits: *limits, ..FrameOptions::default() })
}

/// Decode with a dictionary and/or HMAC key.
pub fn decode_opts(buf: &[u8], opts: &FrameOptions<'_>) -> Result<Envelope, FluxError> {
    let expect = Expect {
        key: opts.key,
        require_auth: opts.require_auth,
        dictionary_id: opts.dictionary.map(Dictionary::id),
        session: None,
    };
    decode_frame(buf, &opts.limits, &expect, opts.dictionary, None).map(|(env, _)| env)
}

/// Decode a frame that must carry a valid HMAC-SHA256 tag for the key (default limits).
pub fn decode_signed(buf: &[u8], key: &[u8]) -> Result<Envelope, FluxError> {
    decode_opts(buf, &FrameOptions { key: Some(key), require_auth: true, ..FrameOptions::default() })
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut run = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'"' && b != b'\\' && b >= 0x20 {
            continue;
        }
        out.push_str(&s[run..i]);
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{b:04x}");
            }
        }
        run = i + 1;
    }
    out.push_str(&s[run..]);
    out.push('"');
}

/// Decode a frame straight to compact JSON text -> (message type, JSON). Values JSON cannot
/// carry (bytes, NaN, Infinity) fail with NOT_JSON_COMPATIBLE; all frame checks are the same
/// as decode_opts.
pub fn decode_to_json(buf: &[u8], opts: &FrameOptions<'_>) -> Result<(u8, String), FluxError> {
    opts.limits.check()?;
    check_key(opts.key)?;
    let expect = Expect {
        key: opts.key,
        require_auth: opts.require_auth,
        dictionary_id: opts.dictionary.map(Dictionary::id),
        session: None,
    };
    let header = read_header_with(buf, opts.limits.max_payload, &expect)?;
    if opts.limits.strict_types && header.message_type > 3 {
        return Err(FluxError::new(
            ErrorCode::UnknownMessageType,
            format!("unknown message type {}", header.message_type),
        ));
    }
    let base: &[String] = match opts.dictionary {
        Some(d) if header.flags & FLAG_DICTIONARY != 0 => d.strings(),
        _ => &[],
    };
    let mut reader = Reader {
        buf,
        i: header.payload_start,
        end: header.payload_end,
        strings: Vec::new(),
        base,
        max_depth: opts.limits.max_depth,
    };
    let mut out = String::with_capacity((header.payload_end - header.payload_start) * 2 + 8);
    let parsed = reader.json_value(0, &mut out).and_then(|()| {
        if reader.i != reader.end {
            Err(malformed("unconsumed bytes after the value"))
        } else {
            Ok(())
        }
    });
    match parsed {
        Ok(()) => Ok((header.message_type, out)),
        Err(f) if f.kind == 3 => Err(FluxError::new(ErrorCode::NotJsonCompatible, f.message)),
        Err(f) => Err(verdict_error(policy::frame_verdict(0, 0, 0, 1, f.kind, 0, 0), Some(f.message))),
    }
}

/// Shared decode path -> (envelope, strings newly defined in the payload).
/// base None means: the dictionary's strings when the frame carries the dictionary flag.
pub fn decode_frame(
    buf: &[u8],
    limits: &Limits,
    expect: &Expect<'_>,
    dictionary: Option<&Dictionary>,
    base: Option<&[String]>,
) -> Result<(Envelope, Vec<String>), FluxError> {
    limits.check()?;
    check_key(expect.key)?;
    let header = read_header_with(buf, limits.max_payload, expect)?;
    if limits.strict_types && header.message_type > 3 {
        return Err(FluxError::new(
            ErrorCode::UnknownMessageType,
            format!("unknown message type {}", header.message_type),
        ));
    }
    let base: &[String] = match (base, dictionary) {
        (Some(b), _) => b,
        (None, Some(d)) if header.flags & FLAG_DICTIONARY != 0 => d.strings(),
        _ => &[],
    };
    let mut reader = Reader {
        buf,
        i: header.payload_start,
        end: header.payload_end,
        strings: Vec::new(),
        base,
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
        Ok(payload) => Ok((
            Envelope { version: header.version, message_type: header.message_type, flags: header.flags, payload },
            reader.strings,
        )),
        Err(fault) => Err(verdict_error(policy::frame_verdict(0, 0, 0, 1, fault.kind, 0, 0), Some(fault.message))),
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

    #[test]
    fn dictionary_signed_and_mismatch() {
        let dict = Dictionary::new(vec!["agent_id".into(), "status".into(), "ready".into()]).unwrap();
        let v = Value::Dict(vec![
            ("agent_id".into(), Value::Str("a1".into())),
            ("status".into(), Value::Str("ready".into())),
        ]);
        let with = FrameOptions { dictionary: Some(&dict), ..FrameOptions::default() };
        let frame = encode_opts(&v, 1, &with).unwrap();
        assert_eq!(&frame[..4], b"FLX3");
        assert!(frame.len() < encode(&v, 1).unwrap().len());
        assert_eq!(decode_opts(&frame, &with).unwrap().payload, v);
        assert_eq!(decode(&frame).unwrap_err().code, ErrorCode::DictionaryMismatch);
        let other = Dictionary::new(vec!["agent_id".into()]).unwrap();
        let wrong = FrameOptions { dictionary: Some(&other), ..FrameOptions::default() };
        assert_eq!(decode_opts(&frame, &wrong).unwrap_err().code, ErrorCode::DictionaryMismatch);
        let signed = encode_signed(&v, 2, b"secret").unwrap();
        assert_eq!(decode_signed(&signed, b"secret").unwrap().payload, v);
        assert_eq!(decode_signed(&signed, b"Secret").unwrap_err().code, ErrorCode::AuthFailed);
        assert_eq!(decode(&signed).unwrap_err().code, ErrorCode::AuthFailed);
        assert_eq!(decode_signed(&encode(&v, 2).unwrap(), b"secret").unwrap_err().code, ErrorCode::AuthRequired);
        for i in 0..signed.len() {
            let mut t = signed.clone();
            t[i] ^= 0x01;
            assert!(decode_signed(&t, b"secret").is_err(), "tampered byte {i} accepted");
        }
        assert_eq!(encode_signed(&v, 2, b"").unwrap_err().code, ErrorCode::AuthFailed);
        let mut reserved = frame.clone();
        reserved[5] |= 0x80;
        assert_eq!(decode_opts(&reserved, &with).unwrap_err().code, ErrorCode::UnsupportedFeature);
        assert_eq!(Dictionary::new(vec!["a".into(), "a".into()]).unwrap_err().code, ErrorCode::InvalidString);
    }
}
