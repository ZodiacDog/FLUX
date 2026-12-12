#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""A short tour: encode/decode with a message type, routing, size comparisons, the encoding
recommendation, and what a corrupted frame looks like.  Run: python examples/demo.py"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flux_protocol import FluxClient, FluxDictionary, FluxError, FluxSession, MessageType, encode

client = FluxClient()

call = {"function": "process_batch", "args": {"items": [1, 2, 3, 4, 5], "priority": "high"}}
frame = client.encode(call, MessageType.FUNCTION_CALL)
env = client.decode_envelope(frame)
route = client.route(env.message_type)
print(f"1. {len(frame)}-byte frame -> {env.type_name}, route={route.name}, reply expected={route.reply_expected}")
assert env.payload == call

samples = {
    "small call": call,
    "agent message": {"agent_id": "planner_01", "action": "delegate_task", "target": "executor_02",
                      "payload": {"task_type": "analysis", "data": ["analysis", "analysis", "ok"]}},
    "200 records": [{"id": i, "status": "ready", "channel": "jobs"} for i in range(200)],
}
print("2. sizes in bytes (compact JSON / FLUX / JSON+gzip / FLUX+gzip) and the recommendation")
for name, data in samples.items():
    s = client.compare_sizes(data)
    rec = client.recommend(data)
    pick = rec.codec + ("+gzip" if rec.gzip else "")
    print(f"   {name:14} {s['json_bytes']:5} {s['flux_bytes']:5} {s['json_gzip_bytes']:5} "
          f"{s['flux_gzip_bytes']:5}   -> {pick}")

print("3. values JSON cannot carry")
blob = client.encode({"image": b"\x89PNG", "score": float("nan")})
print(f"   bytes + NaN round-trip in {len(blob)} bytes:", client.decode(blob))
try:
    client.compare_sizes({"image": b"\x89PNG"})
except FluxError as exc:
    print(f"   compare_sizes refuses honestly: {exc.code.name}")

print("4. corrupted frames fail with a clear error code")
bad = bytearray(frame)
bad[4] = MessageType.EVENT
for label, broken in (("type byte changed", bytes(bad)), ("cut short", frame[:-2]), ("extra byte", frame + b"!")):
    try:
        client.decode(broken)
    except FluxError as exc:
        print(f"   {label:18} -> {exc.code.name}")

print("5. dictionary, session and signature (FLX3 extensions)")
shared = FluxDictionary(["agent_id", "status", "running", "step"])
msg = {"agent_id": "planner_01", "status": "running", "step": 3}
print(f"   plain {len(encode(msg))} B, with dictionary {len(encode(msg, dictionary=shared))} B")
tx, rx = FluxSession(1, dictionary=shared), FluxSession(1, dictionary=shared)
sizes = []
for i in range(3):
    frame_i = tx.encode({"agent_id": "planner_01", "status": "running", "note": "fetching page", "step": i})
    assert rx.decode(frame_i)["step"] == i
    sizes.append(len(frame_i))
print(f"   session frames: {sizes} B (new strings are learned after the first frame)")
signed = FluxClient(key=b"demo key", backend="python")
tampered = bytearray(signed.encode(msg))
tampered[12] ^= 1
try:
    signed.decode(bytes(tampered))
except FluxError as exc:
    print(f"   signed frame with one flipped bit -> {exc.code.name}")
backend = FluxClient().backend
print(f"   FluxClient() backend here: {backend} (rust = shared library found)")
