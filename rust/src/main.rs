// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! `flux-rs`: the FLUX command line (Rust).

use std::hint::black_box;
use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;
use std::time::Instant;

use flux_protocol::codec::{encode_payload, read_header_with, Expect};
use flux_protocol::json::{self, hex, Json};
use flux_protocol::{
    decode_envelope_with, decode_opts, encode_opts, encode_with, fuzz, policy, Dictionary, Envelope, FluxError,
    FrameOptions, Limits, Session, SessionConfig, Value,
};

const USAGE: &str = "flux-rs 2.1.0 - FLUX binary codec (Rust)

usage:
  flux-rs encode [--type N] [--tagged] [--hex] [EXT]  JSON on stdin -> frame on stdout
  flux-rs decode [--tagged] [--hex] [--envelope] [--max-depth N] [--strict-types] [EXT]
  flux-rs inspect [--hex] [--dict FILE] [--key HEX]   describe a frame
  flux-rs bench <payloads.json> [--min-ms N] [--rounds N]
  flux-rs batch-encode [EXT]                           lines [type, tagged] -> hex | ERR code
  flux-rs batch-decode [--max-depth N] [--max-payload N] [--strict-types] [EXT]
                                                       lines hex -> [type, tagged] | ERR code
  EXT: --dict FILE (JSON array of strings)  --key HEX (HMAC-SHA256)  --require-auth
       --session ID [--max-learned N] [--learn-max-len N]   (lines are one ordered stream)
  flux-rs fuzz-gen --seed N --count N                  random values: {type, value, hex}
  flux-rs policy-table                                 every policy input combination (JSON)
  flux-rs --version";

struct Args {
    rest: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        let before = self.rest.len();
        self.rest.retain(|a| a != name);
        before != self.rest.len()
    }

    fn opt(&mut self, name: &str) -> Result<Option<u64>, String> {
        match self.rest.iter().position(|a| a == name) {
            None => Ok(None),
            Some(p) if p + 1 < self.rest.len() => {
                let v = self.rest.remove(p + 1);
                self.rest.remove(p);
                v.parse::<u64>().map(Some).map_err(|_| format!("{name} needs a non-negative integer"))
            }
            Some(_) => Err(format!("{name} needs a value")),
        }
    }

    fn opt_str(&mut self, name: &str) -> Result<Option<String>, String> {
        match self.rest.iter().position(|a| a == name) {
            None => Ok(None),
            Some(p) if p + 1 < self.rest.len() => {
                let v = self.rest.remove(p + 1);
                self.rest.remove(p);
                Ok(Some(v))
            }
            Some(_) => Err(format!("{name} needs a value")),
        }
    }
}

/// Dictionary / signature / session options shared by the codec commands.
enum Codec {
    Plain { dictionary: Option<Dictionary>, key: Option<Vec<u8>>, require_auth: bool, limits: Limits },
    Stream(Box<Session>),
}

impl Codec {
    fn from_args(args: &mut Args, limits: Limits) -> Result<Codec, String> {
        let dictionary = match args.opt_str("--dict")? {
            None => None,
            Some(path) => {
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
                let words = match json::parse(&text).map_err(|e| format!("{path}: {}", e.message))? {
                    Json::Arr(items) => items
                        .into_iter()
                        .map(|i| match i {
                            Json::Str(s) => Ok(s),
                            _ => Err(format!("{path}: dictionary entries must be strings")),
                        })
                        .collect::<Result<Vec<String>, String>>()?,
                    _ => return Err(format!("{path}: expected a JSON array of strings")),
                };
                Some(Dictionary::new(words).map_err(flux_err)?)
            }
        };
        let key = match args.opt_str("--key")? {
            None => None,
            Some(h) => Some(json::unhex(&h).ok_or("--key must be hex")?),
        };
        let require_auth = args.flag("--require-auth") || key.is_some();
        let max_learned = args.opt("--max-learned")?;
        let learn_max_len = args.opt("--learn-max-len")?;
        match args.opt("--session")? {
            None => Ok(Codec::Plain { dictionary, key, require_auth, limits }),
            Some(id) => {
                let id = u32::try_from(id).map_err(|_| "--session must fit 32 bits".to_string())?;
                let mut cfg = SessionConfig::default();
                if let Some(n) = max_learned {
                    cfg.max_learned = n as usize;
                }
                if let Some(n) = learn_max_len {
                    cfg.learn_max_len = n as usize;
                }
                let session = Session::new(id, dictionary, key, cfg, limits).map_err(flux_err)?;
                Ok(Codec::Stream(Box::new(session)))
            }
        }
    }

    fn encode(&mut self, value: &Value, kind: u8) -> Result<Vec<u8>, FluxError> {
        match self {
            Codec::Plain { dictionary, key, limits, .. } => {
                let opts =
                    FrameOptions { limits: *limits, dictionary: dictionary.as_ref(), key: key.as_deref(), require_auth: false };
                encode_opts(value, kind, &opts)
            }
            Codec::Stream(s) => s.encode(value, kind),
        }
    }

    fn decode(&mut self, frame: &[u8]) -> Result<Envelope, FluxError> {
        match self {
            Codec::Plain { dictionary, key, require_auth, limits } => {
                let opts = FrameOptions {
                    limits: *limits,
                    dictionary: dictionary.as_ref(),
                    key: key.as_deref(),
                    require_auth: *require_auth,
                };
                decode_opts(frame, &opts)
            }
            Codec::Stream(s) => s.decode(frame),
        }
    }
}

fn read_stdin() -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

fn read_frame(hex: bool) -> Result<Vec<u8>, String> {
    let raw = read_stdin()?;
    if hex {
        json::unhex(&String::from_utf8_lossy(&raw)).ok_or_else(|| "stdin is not valid hex".to_string())
    } else {
        Ok(raw)
    }
}

fn flux_err(e: FluxError) -> String {
    format!("error {}", e)
}

fn limits(args: &mut Args) -> Result<Limits, String> {
    let mut l = Limits::default();
    if let Some(d) = args.opt("--max-depth")? {
        l.max_depth = usize::try_from(d).map_err(|_| "--max-depth too large".to_string())?;
    }
    if let Some(p) = args.opt("--max-payload")? {
        l.max_payload = p;
    }
    l.strict_types = args.flag("--strict-types");
    Ok(l)
}

fn cmd_encode(mut args: Args) -> Result<(), String> {
    let kind = args.opt("--type")?.unwrap_or(0);
    let kind = u8::try_from(kind).map_err(|_| "error INVALID_MESSAGE_TYPE: --type must be 0-255".to_string())?;
    let tagged = args.flag("--tagged");
    let as_hex = args.flag("--hex");
    let mut codec = Codec::from_args(&mut args, Limits::default())?;
    let text = String::from_utf8(read_stdin()?).map_err(|_| "stdin is not UTF-8".to_string())?;
    let value = json::parse_value(&text, tagged).map_err(flux_err)?;
    let frame = codec.encode(&value, kind).map_err(flux_err)?;
    let mut out = io::stdout().lock();
    if as_hex {
        writeln!(out, "{}", hex(&frame)).map_err(|e| e.to_string())
    } else {
        out.write_all(&frame).map_err(|e| e.to_string())
    }
}

fn cmd_decode(mut args: Args) -> Result<(), String> {
    let tagged = args.flag("--tagged");
    let as_hex = args.flag("--hex");
    let envelope = args.flag("--envelope");
    let l = limits(&mut args)?;
    let mut codec = Codec::from_args(&mut args, l)?;
    let env = codec.decode(&read_frame(as_hex)?).map_err(flux_err)?;
    let body = if tagged { json::to_tagged(&env.payload) } else { json::to_plain(&env.payload).map_err(flux_err)? };
    let out = if envelope {
        Json::Obj(vec![
            ("version".into(), Json::Num(env.version.to_string())),
            ("flags".into(), Json::Num(env.flags.to_string())),
            ("message_type".into(), Json::Num(env.message_type.to_string())),
            ("payload".into(), body),
        ])
    } else {
        body
    };
    println!("{}", json::to_string(&out));
    Ok(())
}

#[derive(Default)]
struct Stats {
    values: u64,
    max_depth: usize,
}

fn walk(v: &Value, depth: usize, s: &mut Stats) {
    s.values += 1;
    match v {
        Value::List(items) => {
            s.max_depth = s.max_depth.max(depth);
            items.iter().for_each(|i| walk(i, depth + 1, s));
        }
        Value::Dict(entries) => {
            s.max_depth = s.max_depth.max(depth);
            entries.iter().for_each(|(_, i)| walk(i, depth + 1, s));
        }
        _ => {}
    }
}

fn cmd_inspect(mut args: Args) -> Result<(), String> {
    let as_hex = args.flag("--hex");
    let mut codec = Codec::from_args(&mut args, Limits::default())?;
    let frame = read_frame(as_hex)?;
    let mut fields: Vec<(String, Json)> = vec![("frame_bytes".into(), Json::Num(frame.len().to_string()))];
    let header = match &codec {
        Codec::Plain { dictionary, key, require_auth, .. } => {
            let expect = Expect {
                key: key.as_deref(),
                require_auth: *require_auth,
                dictionary_id: dictionary.as_ref().map(Dictionary::id),
                session: None,
            };
            read_header_with(&frame, flux_protocol::DEFAULT_MAX_PAYLOAD, &expect)
        }
        Codec::Stream(_) => return Err("inspect takes --dict and --key, not --session".into()),
    };
    match header {
        Err(e) => {
            fields.push(("ok".into(), Json::Bool(false)));
            fields.push(("error".into(), Json::Str(e.code.name().into())));
            fields.push(("detail".into(), Json::Str(e.message)));
        }
        Ok(h) => {
            let (route, reply, known) = policy::route_message(h.message_type);
            let names = ["GENERIC", "FUNCTION_CALL", "FUNCTION_RESULT", "EVENT"];
            let name = names.get(usize::from(h.message_type)).copied().unwrap_or("UNKNOWN");
            match codec.decode(&frame) {
                Ok(env) => {
                    let mut s = Stats::default();
                    walk(&env.payload, 1, &mut s);
                    let unique = encode_payload(&env.payload, flux_protocol::MAX_DEPTH_LIMIT).map(|p| p.1).unwrap_or(0);
                    fields.push(("ok".into(), Json::Bool(true)));
                    fields.push(("values".into(), Json::Num(s.values.to_string())));
                    fields.push(("max_depth".into(), Json::Num(s.max_depth.to_string())));
                    fields.push(("unique_strings".into(), Json::Num(unique.to_string())));
                }
                Err(e) => {
                    fields.push(("ok".into(), Json::Bool(false)));
                    fields.push(("error".into(), Json::Str(e.code.name().into())));
                    fields.push(("detail".into(), Json::Str(e.message)));
                }
            }
            fields.push(("version".into(), Json::Num(h.version.to_string())));
            fields.push(("flags".into(), Json::Num(h.flags.to_string())));
            if let Some(id) = h.dictionary_id {
                fields.push(("dictionary_id".into(), Json::Str(hex(&id))));
            }
            if let (Some(sid), Some(seq)) = (h.session_id, h.sequence) {
                fields.push(("session_id".into(), Json::Num(sid.to_string())));
                fields.push(("sequence".into(), Json::Num(seq.to_string())));
            }
            fields.push(("message_type".into(), Json::Num(h.message_type.to_string())));
            fields.push(("message_type_name".into(), Json::Str(name.into())));
            fields.push(("route".into(), Json::Str(policy::ROUTE_NAMES[usize::from(route)].into())));
            fields.push(("reply_expected".into(), Json::Bool(reply == 1)));
            fields.push(("known_type".into(), Json::Bool(known == 1)));
            fields.push(("payload_bytes".into(), Json::Num((h.payload_end - h.payload_start).to_string())));
        }
    }
    println!("{}", json::to_string(&Json::Obj(fields)));
    Ok(())
}

/// Median nanoseconds per call over `rounds` rounds, each at least `min_ms` long.
fn time_ns<F: FnMut()>(mut f: F, min_ms: u64, rounds: usize) -> (f64, u64) {
    let mut iters: u64 = 1;
    loop {
        let t = Instant::now();
        for _ in 0..iters {
            f();
        }
        if t.elapsed().as_millis() as u64 >= min_ms {
            break;
        }
        iters *= 2;
    }
    let mut samples: Vec<f64> = (0..rounds)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..iters {
                f();
            }
            t.elapsed().as_nanos() as f64 / iters as f64
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    (samples[samples.len() / 2], iters)
}

fn cmd_bench(mut args: Args) -> Result<(), String> {
    let min_ms = args.opt("--min-ms")?.unwrap_or(100);
    let rounds = args.opt("--rounds")?.unwrap_or(7) as usize;
    let path = args.rest.first().ok_or("bench needs a payloads file (tagged JSON dict)")?.clone();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let payloads = match json::parse_value(&text, true).map_err(flux_err)? {
        Value::Dict(entries) => entries,
        _ => return Err("payloads file must be a tagged dict {\"dict\": [[name, value], ...]}".into()),
    };
    let l = Limits::default();
    let mut rows = Vec::new();
    for (name, value) in &payloads {
        let frame = encode_with(value, 0, &l).map_err(flux_err)?;
        let (enc_ns, enc_iters) = time_ns(|| {
            black_box(encode_with(black_box(value), 0, &l).ok());
        }, min_ms, rounds.max(1));
        let (dec_ns, dec_iters) = time_ns(|| {
            black_box(decode_envelope_with(black_box(&frame), &l).ok());
        }, min_ms, rounds.max(1));
        rows.push(Json::Obj(vec![
            ("name".into(), Json::Str(name.clone())),
            ("flux_bytes".into(), Json::Num(frame.len().to_string())),
            ("encode_ns".into(), Json::Num(format!("{enc_ns:.1}"))),
            ("decode_ns".into(), Json::Num(format!("{dec_ns:.1}"))),
            ("encode_iterations".into(), Json::Num(enc_iters.to_string())),
            ("decode_iterations".into(), Json::Num(dec_iters.to_string())),
        ]));
    }
    println!("{}", json::to_string(&Json::Arr(rows)));
    Ok(())
}

fn cmd_batch_encode(mut args: Args) -> Result<(), String> {
    let mut codec = Codec::from_args(&mut args, Limits::default())?;
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let result = json::parse(&line)
            .map_err(|e| {
                let code = if e.lone_surrogate {
                    flux_protocol::ErrorCode::InvalidString
                } else {
                    flux_protocol::ErrorCode::UnsupportedType
                };
                FluxError::new(code, e.message)
            })
            .and_then(|j| match j {
                Json::Arr(pair) if pair.len() == 2 => {
                    let kind = match &pair[0] {
                        Json::Num(n) => n.parse::<u8>().map_err(|_| {
                            FluxError::new(flux_protocol::ErrorCode::InvalidMessageType, "type must be 0-255")
                        })?,
                        _ => return Err(FluxError::new(flux_protocol::ErrorCode::InvalidMessageType, "type")),
                    };
                    let value = json::from_tagged(&pair[1])?;
                    codec.encode(&value, kind)
                }
                _ => Err(FluxError::new(flux_protocol::ErrorCode::UnsupportedType, "lines are [type, tagged value]")),
            });
        match result {
            Ok(frame) => writeln!(out, "{}", hex(&frame)),
            Err(e) => writeln!(out, "ERR {}", e.code as u8),
        }
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_batch_decode(mut args: Args) -> Result<(), String> {
    let l = limits(&mut args)?;
    let mut codec = Codec::from_args(&mut args, l)?;
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let frame = json::unhex(&line).ok_or("batch-decode lines are hex")?;
        match codec.decode(&frame) {
            Ok(env) => {
                let row = Json::Arr(vec![Json::Num(env.message_type.to_string()), json::to_tagged(&env.payload)]);
                writeln!(out, "{}", json::to_string(&row))
            }
            Err(e) => writeln!(out, "ERR {}", e.code as u8),
        }
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_fuzz_gen(mut args: Args) -> Result<(), String> {
    let seed = args.opt("--seed")?.unwrap_or(1);
    let count = args.opt("--count")?.unwrap_or(100);
    let mut rng = fuzz::Rng::new(seed);
    let mut out = io::BufWriter::new(io::stdout().lock());
    for _ in 0..count {
        let kind = rng.below(256) as u8;
        let value = fuzz::value(&mut rng, 0, 5);
        let frame = encode_with(&value, kind, &Limits::default()).map_err(flux_err)?;
        let row = Json::Obj(vec![
            ("type".into(), Json::Num(kind.to_string())),
            ("value".into(), json::to_tagged(&value)),
            ("hex".into(), Json::Str(hex(&frame))),
        ]);
        writeln!(out, "{}", json::to_string(&row)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut all: Vec<String> = std::env::args().skip(1).collect();
    if all.is_empty() || all[0] == "-h" || all[0] == "--help" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let cmd = all.remove(0);
    let args = Args { rest: all };
    let result = match cmd.as_str() {
        "--version" | "-V" => {
            println!("flux-rs {}", flux_protocol::VERSION);
            Ok(())
        }
        "encode" => cmd_encode(args),
        "decode" => cmd_decode(args),
        "inspect" => cmd_inspect(args),
        "bench" => cmd_bench(args),
        "batch-encode" => cmd_batch_encode(args),
        "batch-decode" => cmd_batch_decode(args),
        "fuzz-gen" => cmd_fuzz_gen(args),
        "policy-table" => {
            println!("{}", policy::policy_table_json());
            Ok(())
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
