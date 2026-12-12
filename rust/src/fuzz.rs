// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! Deterministic random FLUX values for cross-language fuzzing (`flux-rs fuzz-gen`).

use crate::codec::Value;

/// xorshift64* - small, fast, deterministic.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

const WORDS: [&str; 10] = ["", "a", "agent", "status", "ready", "\u{e9}t\u{e9}", "\u{65e5}\u{672c}", "\u{1f600}", "id", "x\ny"];

fn int(rng: &mut Rng) -> i64 {
    match rng.below(6) {
        0 => i64::MAX,
        1 => i64::MIN,
        2 => rng.below(300) as i64 - 150,
        _ => rng.next_u64() as i64 >> rng.below(64),
    }
}

fn float(rng: &mut Rng) -> f64 {
    match rng.below(8) {
        0 => f64::NAN,
        1 => -0.0,
        2 => f64::INFINITY,
        3 => f64::NEG_INFINITY,
        _ => {
            let bits = rng.next_u64();
            let x = f64::from_bits(bits);
            if x.is_nan() {
                1.25
            } else {
                x
            }
        }
    }
}

/// A random value with containers nested at most `max_depth` deep.
pub fn value(rng: &mut Rng, depth: usize, max_depth: usize) -> Value {
    let kinds = if depth >= max_depth { 7 } else { 9 };
    match rng.below(kinds) {
        0 => Value::Null,
        1 => Value::Bool(rng.below(2) == 1),
        2 => Value::Int(int(rng)),
        3 => Value::Float(float(rng)),
        4 | 5 => Value::Str(WORDS[rng.below(WORDS.len() as u64) as usize].to_string()),
        6 => Value::Bytes((0..rng.below(6)).map(|_| rng.below(256) as u8).collect()),
        7 => Value::List((0..rng.below(5)).map(|_| value(rng, depth + 1, max_depth)).collect()),
        _ => {
            let mut entries: Vec<(String, Value)> = Vec::new();
            for _ in 0..rng.below(5) {
                let key = WORDS[rng.below(WORDS.len() as u64) as usize].to_string();
                if entries.iter().all(|(k, _)| *k != key) {
                    let v = value(rng, depth + 1, max_depth);
                    entries.push((key, v));
                }
            }
            Value::Dict(entries)
        }
    }
}
