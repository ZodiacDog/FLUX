# SCRAWL policy programs

FLUX makes three decisions with fixed rules. Each rule is written three times: in SCRAWL (ROSETTA v1.4.0), in Python
(`flux_protocol/policy.py`) and in Rust (`rust/src/policy.rs`). The codecs call the Python and Rust versions directly,
so these programs match the code that runs.

| Program | Inputs | Yields | Input combinations checked |
|---------|--------|--------|---------------------------:|
| `frame_gate.scrawl` | magic state (0-3, 3 = reserved FLX3 flag), length state (0-2), oversize (0/1), CRC ok (0/1), payload state (0-2), auth state (0 ok / 1 unsigned but required / 2 bad tag), context state (0 ok / 1 dictionary / 2 session mismatch) | admission verdict: 0 accept or an error code (1-8, 16-20) | 1,296 |
| `message_router.scrawl` | message type byte (0-255) | route, reply expected, known type | 256 |
| `compression_policy.scrawl` | needs binary, size class (0-2), repetition, transport compresses | codec (1 JSON / 2 FLUX), gzip (0/1) | 24 |

SCRAWL has no immediate load or subtract. The inputs are therefore set with compare-and-swap lines between `# @inputs-begin` and
`# @inputs-end`, and "is it 1 or 2?" tests are written as countdown `loop`s. Each file runs as shipped with the sample input
documented in its header.

```bash
export ROSETTA=/path/to/rosetta   # 1.4.0: cargo install --git https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta
cargo build --release --manifest-path rust/Cargo.toml
python3 scrawl/check_scrawl.py --rust rust/target/release/flux-rs
```

For each program, the checker runs `rosetta check` (notes are not allowed) and compiles it to SYNAPSE bytes. It confirms that the
committed `frames/<name>.syn` matches those bytes, then decompiles and recompiles it, and the bytes must be identical. Finally it runs all
1,576 input combinations on the VM and compares the yields with Python and with `flux-rs policy-table`. On this release
(2.1.0), all 1,576 agree. Use `--write-frames` after you edit a program.

The compression policy is a heuristic. Its thresholds came from the 7 payloads in `benchmarks/results.json`. On the
held-out corpus in `benchmarks/corpus.py` (28 payloads, not used for tuning) it picked the smallest encoding 21 times
(75%); see the main README.
