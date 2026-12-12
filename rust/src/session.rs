// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! Streaming sessions: string tables that persist across a sequence of frames, in lockstep
//! with flux_protocol/session.py (byte-for-byte; see docs/WIRE_FORMAT.md section 9).
//!
//! Each direction keeps table = dictionary strings + learned strings. After a frame is encoded
//! (sender) or decoded and verified (receiver), both sides apply the same rule to the strings
//! the frame newly defined:
//!
//! candidates = new strings with UTF-8 length <= learn_max_len, in payload order;
//! if learned + candidates > max_learned, learned is cleared (deterministic reset);
//! learned += candidates[..max_learned]; sequence += 1.

use std::collections::HashMap;

use crate::codec::{
    build_frame, decode_frame, encode_payload_with_base, Dictionary, Envelope, ErrorCode, Expect, FluxError, Limits,
    Value,
};

/// Learning limits; both peers must use the same values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionConfig {
    /// Most learned strings kept per direction (0..=MAX_LEARNED_LIMIT).
    pub max_learned: usize,
    /// Only strings of at most this many UTF-8 bytes are learned.
    pub learn_max_len: usize,
}

/// Default learned-table size per direction.
pub const DEFAULT_MAX_LEARNED: usize = 1024;
/// Default longest learned string, in bytes.
pub const DEFAULT_LEARN_MAX_LEN: usize = 64;
/// Largest accepted max_learned.
pub const MAX_LEARNED_LIMIT: usize = 1 << 20;

impl Default for SessionConfig {
    fn default() -> SessionConfig {
        SessionConfig { max_learned: DEFAULT_MAX_LEARNED, learn_max_len: DEFAULT_LEARN_MAX_LEN }
    }
}

#[derive(Clone, Debug)]
struct Direction {
    sequence: u64,
    learned: usize,
    table: Vec<String>,
    index: HashMap<String, u64>,
}

impl Direction {
    fn new(dictionary: Option<&Dictionary>) -> Direction {
        let table: Vec<String> = dictionary.map(|d| d.strings().to_vec()).unwrap_or_default();
        let index = table.iter().enumerate().map(|(i, s)| (s.clone(), i as u64)).collect();
        Direction { sequence: 0, learned: 0, table, index }
    }
}

/// Stateful encoder/decoder for one ordered stream of frames in each direction.
#[derive(Clone, Debug)]
pub struct Session {
    session_id: u32,
    dictionary: Option<Dictionary>,
    key: Option<Vec<u8>>,
    require_auth: bool,
    config: SessionConfig,
    limits: Limits,
    tx: Direction,
    rx: Direction,
}

impl Session {
    /// A session; with a key every frame is signed and unsigned frames are rejected.
    pub fn new(
        session_id: u32,
        dictionary: Option<Dictionary>,
        key: Option<Vec<u8>>,
        config: SessionConfig,
        limits: Limits,
    ) -> Result<Session, FluxError> {
        if config.max_learned > MAX_LEARNED_LIMIT || config.learn_max_len > 65535 {
            return Err(FluxError::new(ErrorCode::TooLarge, "session learning limits out of range"));
        }
        if matches!(key.as_deref(), Some([])) {
            return Err(FluxError::new(ErrorCode::AuthFailed, "HMAC key must not be empty"));
        }
        if limits.max_depth == 0 || limits.max_depth > crate::codec::MAX_DEPTH_LIMIT {
            return Err(FluxError::new(ErrorCode::DepthExceeded, "max_depth out of range"));
        }
        let tx = Direction::new(dictionary.as_ref());
        let rx = tx.clone();
        let require_auth = key.is_some();
        Ok(Session { session_id, dictionary, key, require_auth, config, limits, tx, rx })
    }

    /// Forget learned strings and restart both sequence numbers (both peers must do it).
    pub fn reset(&mut self) {
        self.tx = Direction::new(self.dictionary.as_ref());
        self.rx = self.tx.clone();
    }

    pub fn tx_sequence(&self) -> u64 {
        self.tx.sequence
    }

    pub fn rx_sequence(&self) -> u64 {
        self.rx.sequence
    }

    pub fn tx_learned(&self) -> usize {
        self.tx.learned
    }

    pub fn rx_learned(&self) -> usize {
        self.rx.learned
    }

    fn learn(dir: &mut Direction, dictionary: Option<&Dictionary>, config: SessionConfig, new_strings: Vec<String>) {
        let candidates: Vec<String> = new_strings.into_iter().filter(|s| s.len() <= config.learn_max_len).collect();
        if !candidates.is_empty() {
            if dir.learned + candidates.len() > config.max_learned {
                let fresh = Direction::new(dictionary);
                dir.table = fresh.table;
                dir.index = fresh.index;
                dir.learned = 0;
            }
            for s in candidates.into_iter().take(config.max_learned) {
                dir.index.insert(s.clone(), dir.table.len() as u64);
                dir.table.push(s);
                dir.learned += 1;
            }
        }
        dir.sequence = dir.sequence.wrapping_add(1);
    }

    /// Encode the next frame of the outgoing stream.
    pub fn encode(&mut self, value: &Value, message_type: u8) -> Result<Vec<u8>, FluxError> {
        let (payload, new_strings) = encode_payload_with_base(value, self.limits.max_depth, Some(&self.tx.index))?;
        let frame = build_frame(
            message_type,
            &payload,
            self.limits.max_payload,
            self.dictionary.as_ref().map(Dictionary::id),
            Some((self.session_id, self.tx.sequence)),
            self.key.as_deref(),
        )?;
        Session::learn(&mut self.tx, self.dictionary.as_ref(), self.config, new_strings);
        Ok(frame)
    }

    /// Decode the next frame of the incoming stream (it must be exactly the next one).
    pub fn decode(&mut self, buf: &[u8]) -> Result<Envelope, FluxError> {
        let expect = Expect {
            key: self.key.as_deref(),
            require_auth: self.require_auth,
            dictionary_id: self.dictionary.as_ref().map(Dictionary::id),
            session: Some((self.session_id, self.rx.sequence)),
        };
        let (env, new_strings) =
            decode_frame(buf, &self.limits, &expect, self.dictionary.as_ref(), Some(&self.rx.table))?;
        Session::learn(&mut self.rx, self.dictionary.as_ref(), self.config, new_strings);
        Ok(env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(i: i64) -> Value {
        Value::Dict(vec![
            ("agent".into(), Value::Str("planner-7".into())),
            ("status".into(), Value::Str("running".into())),
            ("step".into(), Value::Int(i)),
        ])
    }

    #[test]
    fn lockstep_round_trip_and_shrinking_frames() {
        let cfg = SessionConfig::default();
        let mut a = Session::new(9, None, None, cfg, Limits::default()).unwrap();
        let mut b = Session::new(9, None, None, cfg, Limits::default()).unwrap();
        let mut sizes = Vec::new();
        for i in 0..5 {
            let f = a.encode(&msg(i), 3).unwrap();
            sizes.push(f.len());
            assert_eq!(b.decode(&f).unwrap().payload, msg(i));
        }
        assert!(sizes[1] < sizes[0]);
        assert_eq!(sizes[1], sizes[4]);
        let f = a.encode(&msg(5), 3).unwrap();
        // replay of an old frame / skipped frame
        let mut c = b.clone();
        assert_eq!(c.decode(&a.encode(&msg(6), 3).unwrap()).unwrap_err().code, ErrorCode::SessionMismatch);
        assert_eq!(b.decode(&f).unwrap().payload, msg(5));
        assert_eq!(b.decode(&f).unwrap_err().code, ErrorCode::SessionMismatch);
    }

    #[test]
    fn deterministic_reset_when_full() {
        let cfg = SessionConfig { max_learned: 3, learn_max_len: 64 };
        let mut a = Session::new(1, None, None, cfg, Limits::default()).unwrap();
        let mut b = Session::new(1, None, None, cfg, Limits::default()).unwrap();
        for i in 0..20 {
            let v = Value::List(vec![Value::Str(format!("s{i}")), Value::Str(format!("t{}", i % 4))]);
            let f = a.encode(&v, 0).unwrap();
            assert_eq!(b.decode(&f).unwrap().payload, v);
            assert!(a.tx_learned() <= 3);
            assert_eq!(a.tx_learned(), b.rx_learned());
        }
    }
}
