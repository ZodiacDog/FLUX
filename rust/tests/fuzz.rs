// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! Deterministic-seed property/fuzz tests (fast enough for every CI run; scale with
//! FLUX_FUZZ_CASES). Properties:
//! 1. encode -> decode is the identity for random values, with and without a dictionary,
//!    HMAC key, or streaming session;
//! 2. mutated frames never panic, and the JSON fast path (decode_to_json) accepts exactly the
//!    frames decode_opts accepts (except values JSON cannot carry);
//! 3. the direct JSON -> frame transcoder produces the same bytes as parse + encode;
//! 4. every single-bit flip of a signed frame is rejected.

use flux_protocol::codec::decode_to_json;
use flux_protocol::fuzz::{self, Rng};
use flux_protocol::json;
use flux_protocol::transcode::json_to_frame;
use flux_protocol::{
    decode_opts, encode_opts, Dictionary, ErrorCode, FrameOptions, Limits, Session, SessionConfig, Value,
};

fn cases() -> u64 {
    std::env::var("FLUX_FUZZ_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(1500)
}

fn dictionary() -> Dictionary {
    Dictionary::new(["agent", "status", "ready", "id", "\u{65e5}\u{672c}"].iter().map(|s| s.to_string()).collect())
        .unwrap()
}

fn mutate(rng: &mut Rng, frame: &[u8]) -> Vec<u8> {
    let mut b = frame.to_vec();
    match rng.below(4) {
        0 if !b.is_empty() => {
            for _ in 0..=rng.below(3) {
                let i = rng.below(b.len() as u64) as usize;
                b[i] = rng.below(256) as u8;
            }
        }
        1 if !b.is_empty() => b.truncate(rng.below(b.len() as u64) as usize),
        2 => {
            let i = rng.below(b.len() as u64 + 1) as usize;
            b.insert(i, rng.below(256) as u8);
        }
        _ => b.push(rng.below(256) as u8),
    }
    b
}

#[test]
fn round_trip_plain_dictionary_signed() {
    let dict = dictionary();
    let mut rng = Rng::new(0xF1_0C);
    let variants = [
        FrameOptions::default(),
        FrameOptions { dictionary: Some(&dict), ..FrameOptions::default() },
        FrameOptions { key: Some(b"fuzz-key"), require_auth: true, ..FrameOptions::default() },
        FrameOptions { dictionary: Some(&dict), key: Some(b"k"), require_auth: true, ..FrameOptions::default() },
    ];
    for i in 0..cases() {
        let v = fuzz::value(&mut rng, 0, 6);
        let kind = rng.below(256) as u8;
        let opts = &variants[(i % 4) as usize];
        let frame = encode_opts(&v, kind, opts).unwrap();
        let env = decode_opts(&frame, opts).unwrap();
        assert_eq!((env.message_type, &env.payload), (kind, &v), "case {i}");
    }
}

#[test]
fn sessions_stay_in_lockstep() {
    let mut rng = Rng::new(7);
    for (cfg, dict, key) in [
        (SessionConfig::default(), None, None),
        (SessionConfig { max_learned: 8, learn_max_len: 5 }, Some(dictionary()), Some(b"s".to_vec())),
        (SessionConfig { max_learned: 0, learn_max_len: 64 }, None, None),
    ] {
        let mut tx = Session::new(42, dict.clone(), key.clone(), cfg, Limits::default()).unwrap();
        let mut rx = Session::new(42, dict, key, cfg, Limits::default()).unwrap();
        for i in 0..cases() / 3 {
            let v = fuzz::value(&mut rng, 0, 4);
            let frame = tx.encode(&v, 3).unwrap();
            if i % 97 == 5 {
                let bad = mutate(&mut rng, &frame);
                if bad != frame {
                    let mut probe = rx.clone();
                    assert!(probe.decode(&bad).is_err() || probe.rx_sequence() == rx.rx_sequence() + 1);
                }
            }
            assert_eq!(rx.decode(&frame).unwrap().payload, v, "message {i}");
            assert!(tx.tx_learned() <= cfg.max_learned);
        }
        assert_eq!(tx.tx_sequence(), rx.rx_sequence());
    }
}

#[test]
fn mutated_frames_never_panic_and_fast_path_agrees() {
    let dict = dictionary();
    let opts = FrameOptions { dictionary: Some(&dict), key: Some(b"k"), require_auth: false, ..FrameOptions::default() };
    let mut rng = Rng::new(99);
    let mut rejected = 0u64;
    for i in 0..cases() * 2 {
        let v = fuzz::value(&mut rng, 0, 5);
        let sign = FrameOptions { key: if i % 2 == 0 { Some(b"k") } else { None }, ..opts };
        let frame = encode_opts(&v, 0, &sign).unwrap();
        let bad = mutate(&mut rng, &frame);
        let full = decode_opts(&bad, &opts);
        let fast = decode_to_json(&bad, &opts);
        match (&full, &fast) {
            (Ok(env), Ok((_, text))) => {
                let back = json::parse_value(text, false).unwrap();
                assert_eq!(json::to_plain(&back).ok(), json::to_plain(&env.payload).ok(), "{i}");
            }
            (Ok(_), Err(e)) => assert_eq!(e.code, ErrorCode::NotJsonCompatible, "{i}: {e}"),
            (Err(a), Err(b)) => {
                rejected += 1;
                assert!(a.code == b.code || b.code == ErrorCode::NotJsonCompatible, "{i}: {a} vs {b}");
            }
            (Err(a), Ok(_)) => panic!("{i}: fast path accepted a frame decode_opts rejects: {a}"),
        }
    }
    assert!(rejected > cases());
}

#[test]
fn transcoder_matches_parse_and_encode() {
    let dict = dictionary();
    let mut rng = Rng::new(3);
    let mut checked = 0;
    for i in 0..cases() {
        let v = fuzz::value(&mut rng, 0, 6);
        let Ok(j) = json::to_plain(&v) else { continue };
        let text = json::to_string(&j);
        let opts = if i % 2 == 0 {
            FrameOptions::default()
        } else {
            FrameOptions { dictionary: Some(&dict), key: Some(b"t"), ..FrameOptions::default() }
        };
        let direct = json_to_frame(text.as_bytes(), 1, &opts).unwrap();
        let tree = encode_opts(&json::parse_value(&text, false).unwrap(), 1, &opts).unwrap();
        assert_eq!(direct, tree, "{text}");
        checked += 1;
    }
    assert!(checked > cases() / 4);
}

#[test]
fn every_bit_flip_of_a_signed_frame_is_rejected() {
    let key = b"tamper";
    let opts = FrameOptions { key: Some(key), require_auth: true, ..FrameOptions::default() };
    let mut rng = Rng::new(11);
    let mut flips = 0;
    for _ in 0..20 {
        let v = fuzz::value(&mut rng, 0, 3);
        let frame = encode_opts(&v, 2, &opts).unwrap();
        for i in 0..frame.len() {
            for bit in 0..8 {
                let mut t = frame.clone();
                t[i] ^= 1 << bit;
                assert!(decode_opts(&t, &opts).is_err(), "byte {i} bit {bit} accepted");
                flips += 1;
            }
        }
    }
    assert!(flips > 1000);
}

#[test]
fn plain_values_round_trip_through_tree_and_json() {
    let mut rng = Rng::new(5);
    for _ in 0..cases() {
        let v: Value = fuzz::value(&mut rng, 0, 4);
        let frame = encode_opts(&v, 0, &FrameOptions::default()).unwrap();
        if let Ok((_, text)) = decode_to_json(&frame, &FrameOptions::default()) {
            let back = json::parse_value(&text, false).unwrap();
            assert_eq!(json::to_plain(&back).unwrap(), json::to_plain(&v).unwrap());
        }
    }
}
