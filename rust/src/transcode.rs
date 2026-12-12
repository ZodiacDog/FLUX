// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! Direct JSON text -> FLUX frame transcoding for the C ABI: one pass over the JSON, no
//! intermediate value tree. Produces exactly the bytes of json::parse_value + encode_opts
//! (checked by the tests below and, through Python, by tests/test_native.py).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

use crate::codec::{build_frame, put_varint, tag, Dictionary, ErrorCode, FluxError, FrameOptions};

/// FxHash-style hasher (one multiply per word). Not DoS-resistant, which is fine here: it only
/// hashes strings of the value the caller is encoding, never bytes received from a peer.
#[derive(Default)]
struct FxHasher(u64);

impl Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
        }
        for &b in chunks.remainder() {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
        }
    }

    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

struct J2F<'a> {
    s: &'a [u8],
    i: usize,
    out: Vec<u8>,
    strings: FxMap<Cow<'a, str>, u64>,
    base: Option<&'a HashMap<String, u64>>,
    base_len: u64,
    max_depth: usize,
}

fn bad(message: impl Into<String>) -> FluxError {
    FluxError::new(ErrorCode::UnsupportedType, format!("JSON: {}", message.into()))
}

impl<'a> J2F<'a> {
    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.s.get(self.i) {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &[u8], byte: u8) -> Result<(), FluxError> {
        if self.s.get(self.i..self.i + word.len()) == Some(word) {
            self.i += word.len();
            self.out.push(byte);
            Ok(())
        } else {
            Err(bad(format!("unexpected input at byte {}", self.i)))
        }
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

    fn patch_count(&mut self, pos: usize, count: u64) {
        if count < 0x80 {
            self.out[pos] = count as u8;
        } else {
            let mut v = Vec::with_capacity(10);
            put_varint(&mut v, count);
            self.out.splice(pos..pos + 1, v);
        }
    }

    /// Emit a string (definition or back-reference); returns its table index.
    fn emit_str(&mut self, s: Cow<'a, str>) -> u64 {
        let found = match self.strings.get(s.as_ref()) {
            Some(&i) => Some(i),
            None => self.base.and_then(|b| b.get(s.as_ref()).copied()),
        };
        if let Some(index) = found {
            self.out.push(tag::STRING_REF);
            put_varint(&mut self.out, index);
            return index;
        }
        let index = self.base_len + self.strings.len() as u64;
        self.out.push(tag::STRING);
        put_varint(&mut self.out, s.len() as u64);
        self.out.extend_from_slice(s.as_bytes());
        self.strings.insert(s, index);
        index
    }

    fn hex4(&mut self) -> Result<u32, FluxError> {
        let digits = self.s.get(self.i..self.i + 4).ok_or_else(|| bad("truncated \\u escape"))?;
        let text = std::str::from_utf8(digits).map_err(|_| bad("bad \\u escape"))?;
        self.i += 4;
        u32::from_str_radix(text, 16).map_err(|_| bad("bad \\u escape"))
    }

    fn string(&mut self) -> Result<Cow<'a, str>, FluxError> {
        self.i += 1;
        let start = self.i;
        let s: &'a [u8] = self.s;
        while let Some(&b) = s.get(self.i) {
            match b {
                b'"' => {
                    let raw = &s[start..self.i];
                    self.i += 1;
                    return std::str::from_utf8(raw).map(Cow::Borrowed).map_err(|_| bad("invalid UTF-8"));
                }
                b'\\' => break,
                0..=0x1f => return Err(bad("control character in string")),
                _ => self.i += 1,
            }
        }
        let mut owned = String::from(std::str::from_utf8(&s[start..self.i]).map_err(|_| bad("invalid UTF-8"))?);
        loop {
            let run = self.i;
            while let Some(&b) = s.get(self.i) {
                if b == b'"' || b == b'\\' {
                    break;
                }
                if b < 0x20 {
                    return Err(bad("control character in string"));
                }
                self.i += 1;
            }
            owned.push_str(std::str::from_utf8(&s[run..self.i]).map_err(|_| bad("invalid UTF-8"))?);
            match s.get(self.i) {
                None => return Err(bad("unterminated string")),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(Cow::Owned(owned));
                }
                Some(_) => {
                    let esc = *s.get(self.i + 1).ok_or_else(|| bad("unterminated escape"))?;
                    self.i += 2;
                    match esc {
                        b'"' => owned.push('"'),
                        b'\\' => owned.push('\\'),
                        b'/' => owned.push('/'),
                        b'b' => owned.push('\u{8}'),
                        b'f' => owned.push('\u{c}'),
                        b'n' => owned.push('\n'),
                        b'r' => owned.push('\r'),
                        b't' => owned.push('\t'),
                        b'u' => {
                            let lone = || FluxError::new(ErrorCode::InvalidString, "JSON: lone surrogate");
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                if s.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err(lone());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(lone());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(lone());
                            } else {
                                hi
                            };
                            owned.push(char::from_u32(code).ok_or_else(|| bad("bad code point"))?);
                        }
                        _ => return Err(bad("bad escape")),
                    }
                }
            }
        }
    }

    fn number(&mut self) -> Result<(), FluxError> {
        let start = self.i;
        let mut float = false;
        while let Some(&b) = self.s.get(self.i) {
            match b {
                b'0'..=b'9' | b'-' | b'+' => {}
                b'.' | b'e' | b'E' => float = true,
                _ => break,
            }
            self.i += 1;
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| bad("bad number"))?;
        if text.is_empty() {
            return Err(bad(format!("unexpected input at byte {start}")));
        }
        if float {
            let x: f64 = text.parse().map_err(|_| bad("bad number"))?;
            self.out.push(tag::FLOAT);
            self.out.extend_from_slice(&x.to_le_bytes());
        } else {
            let n: i64 = match text.parse() {
                Ok(n) => n,
                Err(_) if text.parse::<f64>().is_ok() => {
                    return Err(FluxError::new(
                        ErrorCode::IntOutOfRange,
                        format!("integer {text} is outside the signed 64-bit range"),
                    ))
                }
                Err(_) => return Err(bad("bad number")),
            };
            self.out.push(tag::INT);
            put_varint(&mut self.out, ((n << 1) ^ (n >> 63)) as u64);
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<(), FluxError> {
        self.ws();
        match self.s.get(self.i) {
            None => Err(bad("unexpected end of JSON")),
            Some(b'n') => self.lit(b"null", tag::NULL),
            Some(b't') => self.lit(b"true", tag::TRUE),
            Some(b'f') => self.lit(b"false", tag::FALSE),
            Some(b'"') => {
                let s = self.string()?;
                self.emit_str(s);
                Ok(())
            }
            Some(b'[') => {
                self.enter(depth)?;
                self.i += 1;
                self.out.push(tag::LIST);
                let pos = self.out.len();
                self.out.push(0);
                let mut count = 0u64;
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.value(depth + 1)?;
                    count += 1;
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            self.patch_count(pos, count);
                            return Ok(());
                        }
                        _ => return Err(bad(format!("expected , or ] at byte {}", self.i))),
                    }
                }
            }
            Some(b'{') => {
                self.enter(depth)?;
                self.i += 1;
                self.out.push(tag::DICT);
                let pos = self.out.len();
                self.out.push(0);
                let mut keys: Vec<u64> = Vec::new();
                let mut seen: HashSet<u64> = HashSet::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.ws();
                    if self.s.get(self.i) != Some(&b'"') {
                        return Err(bad(format!("expected a string key at byte {}", self.i)));
                    }
                    let key = self.string()?;
                    let index = self.emit_str(key);
                    // equal strings share one table index, so index equality is key equality
                    let duplicate = if keys.len() < 16 {
                        let d = keys.contains(&index);
                        keys.push(index);
                        if keys.len() == 16 {
                            seen.extend(keys.iter().copied());
                        }
                        d
                    } else {
                        !seen.insert(index)
                    };
                    if duplicate {
                        return Err(FluxError::new(ErrorCode::InvalidKey, "duplicate dict key"));
                    }
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return Err(bad(format!("expected : at byte {}", self.i)));
                    }
                    self.i += 1;
                    self.value(depth + 1)?;
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            let count = keys.len().max(seen.len()) as u64;
                            self.patch_count(pos, count);
                            return Ok(());
                        }
                        _ => return Err(bad(format!("expected , or }} at byte {}", self.i))),
                    }
                }
            }
            Some(_) => self.number(),
        }
    }
}

/// Encode one JSON document straight to a frame (FLX2, or FLX3 with dictionary/key).
pub fn json_to_frame(text: &[u8], message_type: u8, opts: &FrameOptions<'_>) -> Result<Vec<u8>, FluxError> {
    let max_depth = opts.limits.max_depth;
    if max_depth == 0 || max_depth > crate::codec::MAX_DEPTH_LIMIT {
        return Err(FluxError::new(ErrorCode::DepthExceeded, "max_depth out of range"));
    }
    let base = opts.dictionary.map(Dictionary::index);
    let mut enc = J2F {
        s: text,
        i: 0,
        out: Vec::with_capacity(text.len() / 2 + 16),
        strings: FxMap::default(),
        base,
        base_len: base.map_or(0, |b| b.len() as u64),
        max_depth,
    };
    enc.value(0)?;
    enc.ws();
    if enc.i != text.len() {
        return Err(bad("trailing characters after the JSON value"));
    }
    build_frame(message_type, &enc.out, opts.limits.max_payload, opts.dictionary.map(Dictionary::id), None, opts.key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode_opts;
    use crate::json::parse_value;

    fn same(text: &str, opts: &FrameOptions<'_>) {
        let direct = json_to_frame(text.as_bytes(), 3, opts);
        let tree = parse_value(text, false).and_then(|v| encode_opts(&v, 3, opts));
        match (direct, tree) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{text}"),
            (Err(a), Err(b)) => assert_eq!(a.code, b.code, "{text}"),
            (a, b) => panic!("{text}: {a:?} vs {b:?}"),
        }
    }

    #[test]
    fn matches_the_tree_path() {
        let dict = Dictionary::new(vec!["status".into(), "ready".into()]).unwrap();
        let plain = FrameOptions::default();
        let with = FrameOptions { dictionary: Some(&dict), key: Some(b"k"), ..FrameOptions::default() };
        let big: String = format!("[{}]", (0..300).map(|i| i.to_string()).collect::<Vec<_>>().join(","));
        let wide: String =
            format!("{{{}}}", (0..40).map(|i| format!("\"k{i}\":\"ready\"")).collect::<Vec<_>>().join(","));
        for text in [
            "null", "true", "false", "0", "-1", "9223372036854775807", "-9223372036854775808", "1.5", "-0.0",
            "1e+16", "5e-324", "\"\"", "\"a\\nb\\u00e9\\ud83d\\ude00\"", "[]", "{}", "[1,[2,[3]]]",
            "{\"status\":\"ready\",\"x\":[\"ready\",\"new\",\"new\"]}", " { \"a\" : 1 , \"b\" : [ ] } ", &big, &wide,
        ] {
            same(text, &plain);
            same(text, &with);
        }
        for text in ["9223372036854775808", "\"\\ud800\"", "{\"a\":1,\"a\":2}", "[1,]", "nul", "[1] x"] {
            assert!(json_to_frame(text.as_bytes(), 0, &plain).is_err(), "{text}");
        }
        let deep = "[".repeat(65) + &"]".repeat(65);
        assert_eq!(json_to_frame(deep.as_bytes(), 0, &plain).unwrap_err().code, ErrorCode::DepthExceeded);
    }
}
