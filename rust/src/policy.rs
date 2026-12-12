// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! The three FLUX decision policies, identical to `flux_protocol/policy.py` and to the SCRAWL
//! programs in `scrawl/` (all input combinations checked by `scrawl/check_scrawl.py`).

/// Admission verdict for one frame: 0 = accept, otherwise an ErrorCode value.
///
/// magic_state 0 ok / 1 not FLUX / 2 unknown version / 3 reserved FLX3 flags; length_state
/// 0 exact / 1 truncated / 2 trailing; oversize 0/1; crc_ok 0/1; payload_state 0 ok / 1 too
/// deep / 2 malformed; auth_state 0 ok / 1 signature required / 2 signature failed;
/// context_state 0 ok / 1 dictionary mismatch / 2 session mismatch. Order: magic, size,
/// length, signature, CRC, context, payload.
pub fn frame_verdict(
    magic_state: u8,
    length_state: u8,
    oversize: u8,
    crc_ok: u8,
    payload_state: u8,
    auth_state: u8,
    context_state: u8,
) -> u8 {
    if magic_state == 1 {
        1
    } else if magic_state == 2 {
        2
    } else if magic_state >= 3 {
        20
    } else if oversize != 0 {
        3
    } else if length_state == 1 {
        4
    } else if length_state >= 2 {
        5
    } else if auth_state == 1 {
        17
    } else if auth_state >= 2 {
        18
    } else if crc_ok == 0 {
        6
    } else if context_state == 1 {
        16
    } else if context_state >= 2 {
        19
    } else if payload_state == 1 {
        7
    } else if payload_state >= 2 {
        8
    } else {
        0
    }
}

/// Route ids returned by [`route_message`].
pub const ROUTE_NAMES: [&str; 5] = ["generic", "call", "result", "event", "unhandled"];

/// (route, reply_expected, known) for a message type byte.
pub fn route_message(message_type: u8) -> (u8, u8, u8) {
    match message_type {
        0 => (0, 0, 1),
        1 => (1, 1, 1),
        2 => (2, 0, 1),
        3 => (3, 0, 1),
        _ => (4, 0, 0),
    }
}

/// (codec, gzip): codec 1 = JSON, 2 = FLUX.
pub fn compression_choice(needs_binary: u8, size_class: u8, repetition: u8, transport_compresses: u8) -> (u8, u8) {
    let gzip = u8::from(size_class >= 1 && transport_compresses == 0);
    let codec = if needs_binary != 0 || (size_class >= 2 && repetition != 0 && transport_compresses == 0) { 2 } else { 1 };
    (codec, gzip)
}

fn row(out: &mut String, inputs: &[u8], yields: &[u8]) {
    if !out.ends_with('[') {
        out.push(',');
    }
    let ins: Vec<String> = inputs.iter().map(u8::to_string).collect();
    let ys: Vec<String> = yields.iter().map(u8::to_string).collect();
    out.push_str(&format!("{{\"inputs\":[{}],\"yields\":[{}]}}", ins.join(","), ys.join(",")));
}

/// Every input combination the SCRAWL checker runs, as JSON (`flux-rs policy-table`).
pub fn policy_table_json() -> String {
    let mut out = String::from("{\"frame_gate\":[");
    for m in 0..4u8 {
        for l in 0..3u8 {
            for o in 0..2u8 {
                for c in 0..2u8 {
                    for p in 0..3u8 {
                        for a in 0..3u8 {
                            for x in 0..3u8 {
                                row(&mut out, &[m, l, o, c, p, a, x], &[frame_verdict(m, l, o, c, p, a, x)]);
                            }
                        }
                    }
                }
            }
        }
    }
    out.push_str("],\"message_router\":[");
    for t in 0..=255u8 {
        let (r, reply, known) = route_message(t);
        row(&mut out, &[t], &[r, reply, known]);
    }
    out.push_str("],\"compression_policy\":[");
    for b in 0..2u8 {
        for s in 0..3u8 {
            for r in 0..2u8 {
                for t in 0..2u8 {
                    let (codec, gz) = compression_choice(b, s, r, t);
                    row(&mut out, &[b, s, r, t], &[codec, gz]);
                }
            }
        }
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_priority() {
        assert_eq!(frame_verdict(0, 0, 0, 1, 0, 0, 0), 0);
        assert_eq!(frame_verdict(1, 2, 1, 0, 2, 2, 2), 1);
        assert_eq!(frame_verdict(2, 0, 0, 1, 0, 0, 0), 2);
        assert_eq!(frame_verdict(3, 1, 1, 0, 0, 2, 0), 20);
        assert_eq!(frame_verdict(0, 1, 1, 1, 0, 0, 0), 3);
        assert_eq!(frame_verdict(0, 1, 0, 0, 0, 2, 0), 4);
        assert_eq!(frame_verdict(0, 2, 0, 0, 0, 2, 0), 5);
        assert_eq!(frame_verdict(0, 0, 0, 0, 2, 1, 2), 17);
        assert_eq!(frame_verdict(0, 0, 0, 0, 2, 2, 2), 18);
        assert_eq!(frame_verdict(0, 0, 0, 0, 1, 0, 1), 6);
        assert_eq!(frame_verdict(0, 0, 0, 1, 2, 0, 1), 16);
        assert_eq!(frame_verdict(0, 0, 0, 1, 2, 0, 2), 19);
        assert_eq!(frame_verdict(0, 0, 0, 1, 1, 0, 0), 7);
        assert_eq!(frame_verdict(0, 0, 0, 1, 2, 0, 0), 8);
    }

    #[test]
    fn routes_and_codecs() {
        assert_eq!(route_message(1), (1, 1, 1));
        assert_eq!(route_message(200), (4, 0, 0));
        assert_eq!(compression_choice(1, 0, 0, 1), (2, 0));
        assert_eq!(compression_choice(1, 1, 0, 0), (2, 1));
        assert_eq!(compression_choice(0, 0, 1, 0), (1, 0));
        assert_eq!(compression_choice(0, 2, 1, 0), (2, 1));
        assert_eq!(compression_choice(0, 2, 1, 1), (1, 0));
        assert_eq!(compression_choice(0, 1, 1, 0), (1, 1));
        assert_eq!(compression_choice(0, 2, 0, 0), (1, 1));
    }

    #[test]
    fn table_is_complete() {
        let t = policy_table_json();
        assert_eq!(t.matches("\"inputs\"").count(), 1296 + 256 + 24);
    }
}
