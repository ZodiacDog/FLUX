// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! A small JSON reader/writer (std only) for the CLI and tests, plus the lossless "tagged"
//! JSON view of FLUX values shared with Python (`flux_protocol/tagged.py`):
//! floats are `{"f64": "<16 hex digits>"}`, bytes `{"bytes": "<hex>"}`, dicts
//! `{"dict": [[key, value], ...]}`; everything else is plain JSON.

use crate::codec::{ErrorCode, FluxError, Value};

/// A parsed JSON value. Numbers keep their source text; objects keep their order.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

/// A JSON syntax error. `lone_surrogate` marks a `\\uD800`-style escape Rust strings cannot hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    pub message: String,
    pub lone_surrogate: bool,
}

const MAX_NESTING: usize = 1000;

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

fn err(message: impl Into<String>) -> JsonError {
    JsonError { message: message.into(), lone_surrogate: false }
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &str, value: Json) -> Result<Json, JsonError> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(value)
        } else {
            Err(err(format!("unexpected input at byte {}", self.i)))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > MAX_NESTING {
            return Err(err("JSON nested too deeply"));
        }
        self.ws();
        match self.s.get(self.i) {
            None => Err(err("unexpected end of JSON")),
            Some(b'n') => self.lit("null", Json::Null),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(err(format!("expected , or ] at byte {}", self.i))),
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut entries = Vec::new();
                self.ws();
                if self.s.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(entries));
                }
                loop {
                    self.ws();
                    if self.s.get(self.i) != Some(&b'"') {
                        return Err(err(format!("expected a string key at byte {}", self.i)));
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return Err(err(format!("expected : at byte {}", self.i)));
                    }
                    self.i += 1;
                    entries.push((key, self.value(depth + 1)?));
                    self.ws();
                    match self.s.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Obj(entries));
                        }
                        _ => return Err(err(format!("expected , or }} at byte {}", self.i))),
                    }
                }
            }
            Some(_) => self.number(),
        }
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.i;
        while self.i < self.s.len() && matches!(self.s[self.i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
            self.i += 1;
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| err("bad number"))?;
        if text.is_empty() || text.parse::<f64>().is_err() {
            return Err(err(format!("unexpected input at byte {start}")));
        }
        Ok(Json::Num(text.to_string()))
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self.s.get(self.i..self.i + 4).ok_or_else(|| err("truncated \\u escape"))?;
        let text = std::str::from_utf8(digits).map_err(|_| err("bad \\u escape"))?;
        self.i += 4;
        u32::from_str_radix(text, 16).map_err(|_| err("bad \\u escape"))
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.i < self.s.len() && self.s[self.i] != b'"' && self.s[self.i] != b'\\' {
                if self.s[self.i] < 0x20 {
                    return Err(err("control character in string"));
                }
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.i]).map_err(|_| err("invalid UTF-8"))?);
            match self.s.get(self.i) {
                None => return Err(err("unterminated string")),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(_) => {
                    self.i += 1;
                    let esc = *self.s.get(self.i).ok_or_else(|| err("unterminated escape"))?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&hi) {
                                if self.s.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err(JsonError { message: "lone surrogate".into(), lone_surrogate: true });
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(JsonError { message: "lone surrogate".into(), lone_surrogate: true });
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(JsonError { message: "lone surrogate".into(), lone_surrogate: true });
                            } else {
                                hi
                            };
                            out.push(char::from_u32(code).ok_or_else(|| err("bad code point"))?);
                        }
                        _ => return Err(err("bad escape")),
                    }
                }
            }
        }
    }
}

/// Parse one JSON document.
pub fn parse(text: &str) -> Result<Json, JsonError> {
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(err(format!("trailing characters at byte {}", p.i)));
    }
    Ok(v)
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Serialize compactly.
pub fn write(j: &Json, out: &mut String) {
    match j {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Num(n) => out.push_str(n),
        Json::Str(s) => write_str(s, out),
        Json::Arr(items) => {
            out.push('[');
            for (k, item) in items.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Json::Obj(entries) => {
            out.push('{');
            for (k, (key, item)) in entries.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                write_str(key, out);
                out.push(':');
                write(item, out);
            }
            out.push('}');
        }
    }
}

/// Serialize to a new string.
pub fn to_string(j: &Json) -> String {
    let mut out = String::new();
    write(j, &mut out);
    out
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// Decode a hex string.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let t = text.trim();
    if t.len() % 2 != 0 {
        return None;
    }
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok()).collect()
}

fn bad(message: impl Into<String>) -> FluxError {
    FluxError::new(ErrorCode::UnsupportedType, message)
}

fn int_from(text: &str) -> Result<Option<i64>, FluxError> {
    if text.contains(['.', 'e', 'E']) {
        return Ok(None);
    }
    match text.parse::<i64>() {
        Ok(i) => Ok(Some(i)),
        Err(_) => Err(FluxError::new(
            ErrorCode::IntOutOfRange,
            format!("integer {text} is outside the signed 64-bit range [-2**63, 2**63 - 1]"),
        )),
    }
}

/// Tagged JSON -> FLUX value.
pub fn from_tagged(j: &Json) -> Result<Value, FluxError> {
    Ok(match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Num(n) => Value::Int(int_from(n)?.ok_or_else(|| bad("tagged form writes floats as {\"f64\": hex}"))?),
        Json::Str(s) => Value::Str(s.clone()),
        Json::Arr(items) => Value::List(items.iter().map(from_tagged).collect::<Result<_, _>>()?),
        Json::Obj(entries) if entries.len() == 1 => match (&entries[0].0[..], &entries[0].1) {
            ("f64", Json::Str(h)) => {
                let b = unhex(h).filter(|b| b.len() == 8).ok_or_else(|| bad("bad f64 hex"))?;
                Value::Float(f64::from_bits(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])))
            }
            ("bytes", Json::Str(h)) => Value::Bytes(unhex(h).ok_or_else(|| bad("bad bytes hex"))?),
            ("dict", Json::Arr(pairs)) => {
                let mut out = Vec::with_capacity(pairs.len());
                for pair in pairs {
                    match pair {
                        Json::Arr(kv) if kv.len() == 2 => match &kv[0] {
                            Json::Str(k) => out.push((k.clone(), from_tagged(&kv[1])?)),
                            _ => return Err(FluxError::new(ErrorCode::InvalidKey, "dict keys must be strings")),
                        },
                        _ => return Err(bad("tagged dict entries are [key, value] pairs")),
                    }
                }
                Value::Dict(out)
            }
            _ => return Err(bad("not a tagged FLUX value")),
        },
        Json::Obj(_) => return Err(bad("not a tagged FLUX value")),
    })
}

/// FLUX value -> tagged JSON.
pub fn to_tagged(v: &Value) -> Json {
    match v {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Int(i) => Json::Num(i.to_string()),
        Value::Float(x) => Json::Obj(vec![("f64".into(), Json::Str(format!("{:016x}", x.to_bits())))]),
        Value::Str(s) => Json::Str(s.clone()),
        Value::Bytes(b) => Json::Obj(vec![("bytes".into(), Json::Str(hex(b)))]),
        Value::List(items) => Json::Arr(items.iter().map(to_tagged).collect()),
        Value::Dict(entries) => Json::Obj(vec![(
            "dict".into(),
            Json::Arr(entries.iter().map(|(k, v)| Json::Arr(vec![Json::Str(k.clone()), to_tagged(v)])).collect()),
        )]),
    }
}

/// Plain JSON -> FLUX value (objects become dicts; a later duplicate key replaces the earlier
/// value, as Python's json module does).
pub fn from_plain(j: &Json) -> Result<Value, FluxError> {
    Ok(match j {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Num(n) => match int_from(n)? {
            Some(i) => Value::Int(i),
            None => Value::Float(n.parse::<f64>().map_err(|_| bad("bad number"))?),
        },
        Json::Str(s) => Value::Str(s.clone()),
        Json::Arr(items) => Value::List(items.iter().map(from_plain).collect::<Result<_, _>>()?),
        Json::Obj(entries) => {
            let mut out: Vec<(String, Value)> = Vec::with_capacity(entries.len());
            for (k, item) in entries {
                let v = from_plain(item)?;
                match out.iter_mut().find(|(key, _)| key == k) {
                    Some(slot) => slot.1 = v,
                    None => out.push((k.clone(), v)),
                }
            }
            Value::Dict(out)
        }
    })
}

/// FLUX value -> plain JSON; bytes and non-finite floats are NOT_JSON_COMPATIBLE.
pub fn to_plain(v: &Value) -> Result<Json, FluxError> {
    Ok(match v {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Int(i) => Json::Num(i.to_string()),
        Value::Float(x) if x.is_finite() => Json::Num(format!("{x:?}")),
        Value::Float(_) => {
            return Err(FluxError::new(ErrorCode::NotJsonCompatible, "JSON cannot carry NaN or Infinity (use --tagged)"))
        }
        Value::Str(s) => Json::Str(s.clone()),
        Value::Bytes(_) => {
            return Err(FluxError::new(ErrorCode::NotJsonCompatible, "JSON cannot carry bytes (use --tagged)"))
        }
        Value::List(items) => Json::Arr(items.iter().map(to_plain).collect::<Result<_, _>>()?),
        Value::Dict(entries) => {
            Json::Obj(entries.iter().map(|(k, v)| Ok((k.clone(), to_plain(v)?))).collect::<Result<_, FluxError>>()?)
        }
    })
}

/// Parse JSON text and map a lone-surrogate escape to INVALID_STRING.
pub fn parse_value(text: &str, tagged: bool) -> Result<Value, FluxError> {
    let j = parse(text).map_err(|e| {
        let code = if e.lone_surrogate { ErrorCode::InvalidString } else { ErrorCode::UnsupportedType };
        FluxError::new(code, format!("JSON: {}", e.message))
    })?;
    if tagged {
        from_tagged(&j)
    } else {
        from_plain(&j)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_round_trip() {
        let text = r#"{"dict":[["a",[1,-2,{"f64":"7ff8000000000000"},{"bytes":"00ff"},"\u00e9\ud83d\ude00",null,true]]]}"#;
        let v = parse_value(text, true).unwrap();
        assert_eq!(from_tagged(&to_tagged(&v)).unwrap(), v);
        assert_eq!(parse_value(&to_string(&to_tagged(&v)), true).unwrap(), v);
    }

    #[test]
    fn errors() {
        assert_eq!(parse_value("\"\\ud800\"", false).unwrap_err().code, ErrorCode::InvalidString);
        assert_eq!(parse_value("9223372036854775808", false).unwrap_err().code, ErrorCode::IntOutOfRange);
        assert_eq!(parse_value("-9223372036854775808", false).unwrap(), Value::Int(i64::MIN));
        assert_eq!(parse_value("1.5", false).unwrap(), Value::Float(1.5));
        assert!(parse("[1,]").is_err());
        assert!(to_plain(&Value::Float(f64::NAN)).is_err());
    }
}
