# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""Held-out agent-traffic corpus for validating FluxClient.recommend().

These payloads were written after the policy thresholds were fixed and were NOT used to choose
them: run_bench.py reports how often recommend() picks the smallest of json / json+gzip / flux /
flux+gzip, and lists every miss. Everything is generated deterministically (no randomness, no
network), and the shapes imitate real traffic: tool calls, chat completions, logs, telemetry,
retrieval results, embeddings and binary attachments.
"""

from __future__ import annotations

from typing import Any

_WORDS = ("the of and to in is that for on with as by at from this be are or it an was which "
          "model agent tool result error retry cache vector memory task plan step token budget "
          "latency request response stream index query score window context prompt policy").split()


def _text(seed: int, n: int) -> str:
    return " ".join(_WORDS[(seed * 31 + i * 17 + (i * i) % 7) % len(_WORDS)] for i in range(n))


def _bytes(seed: int, n: int) -> bytes:
    x = seed * 2654435761 & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out.append(x >> 16 & 0xFF)
    return bytes(out)


def corpus() -> dict[str, Any]:
    """28 named payloads; 4 of them carry bytes, so JSON cannot represent them."""
    c: dict[str, Any] = {}
    c["heartbeat"] = {"type": "heartbeat", "agent": "worker-3", "ts": 1765500000}
    c["ack"] = {"ok": True, "id": "msg-000187"}
    c["tool call: web search"] = {"type": "tool_call", "id": "call_8f2a", "name": "web_search",
                                  "arguments": {"query": "rust ctypes abi stability", "max_results": 5}}
    c["tool call: file write"] = {"type": "tool_call", "id": "call_8f2b", "name": "write_file",
                                  "arguments": {"path": "src/lib.rs", "content": _text(1, 90)}}
    c["tool result: short"] = {"type": "tool_result", "id": "call_8f2a", "status": "ok", "output": _text(2, 12)}
    c["chat completion request"] = {
        "model": "any-model", "temperature": 0.2, "max_tokens": 1024,
        "messages": [{"role": r, "content": _text(i, 25 + 9 * i)}
                     for i, r in enumerate(["system", "user", "assistant", "user", "assistant", "user"])]}
    c["chat completion response"] = {
        "id": "resp_19f", "object": "chat.completion", "created": 1765500123,
        "choices": [{"index": 0, "finish_reason": "stop",
                     "message": {"role": "assistant", "content": _text(7, 160)}}],
        "usage": {"prompt_tokens": 812, "completion_tokens": 203, "total_tokens": 1015}}
    c["streaming delta"] = {"choices": [{"index": 0, "delta": {"content": " token"}}]}
    c["planner to executor"] = {"from": "planner", "to": "executor", "task": {
        "id": "t-77", "steps": [{"n": i, "action": a, "status": "pending"}
                                for i, a in enumerate(["fetch", "parse", "summarize", "verify", "report"])]}}
    c["retrieval: 8 chunks"] = {"query": "budget policy", "chunks": [
        {"doc": f"handbook-{i % 3}.md", "chunk": i, "score": round(0.91 - i * 0.03, 3), "text": _text(i + 20, 40)}
        for i in range(8)]}
    c["retrieval: 40 chunks"] = {"query": "error retry", "chunks": [
        {"doc": f"runbook-{i % 5}.md", "chunk": i, "score": round(0.88 - i * 0.01, 3), "text": _text(i + 40, 60)}
        for i in range(40)]}
    c["log batch: 30 lines"] = [{"level": ("INFO", "WARN", "INFO", "DEBUG")[i % 4], "logger": "agent.runtime",
                                 "ts": 1765500000 + i, "msg": f"step {i} finished in {12 + i % 9} ms"}
                                for i in range(30)]
    c["log batch: 400 lines"] = [{"level": ("INFO", "WARN", "INFO", "DEBUG", "ERROR")[i % 5],
                                  "logger": ("agent.runtime", "agent.tools", "agent.memory")[i % 3],
                                  "ts": 1765500000 + i, "msg": f"step {i} finished in {12 + i % 9} ms"}
                                 for i in range(400)]
    c["telemetry: 120 samples"] = {"host": "gpu-node-2", "metric": "latency_ms",
                                   "samples": [{"t": i, "v": round(40 + (i * 37 % 23) * 0.7, 2)} for i in range(120)]}
    c["telemetry: 1500 ints"] = {"metric": "tokens_per_step", "values": [(i * 7919) % 4096 for i in range(1500)]}
    c["embedding: 64 dims"] = {"id": "e1", "vector": [round(((i * 104729) % 2000) / 1000 - 1, 5) for i in range(64)]}
    c["embedding batch: 8 x 384"] = {"model": "embed-small", "data": [
        {"index": k, "embedding": [round(((i * 7919 + k * 31) % 2000) / 1000 - 1, 6) for i in range(384)]}
        for k in range(8)]}
    c["memory write"] = {"op": "upsert", "namespace": "user-facts", "key": "pref-12",
                         "value": {"text": _text(5, 30), "confidence": 0.86, "tags": ["preference", "ui"]}}
    c["memory dump: 150 facts"] = [{"namespace": "user-facts", "key": f"fact-{i}", "kind": ("pref", "event")[i % 2],
                                    "source": "conversation", "confidence": 0.9} for i in range(150)]
    c["error report"] = {"type": "error", "code": "TOOL_TIMEOUT", "retryable": True,
                         "detail": {"tool": "web_search", "elapsed_ms": 30000, "attempt": 3}}
    c["unicode chat"] = {"role": "user", "content": "Bonjour, ça va? 日本語のテキスト 🙂 " + _text(9, 20)}
    c["config snapshot"] = {"agents": {name: {"model": "any-model", "temperature": 0.3, "max_steps": 25,
                                              "tools": ["search", "read_file", "write_file"]}
                                       for name in ("planner", "executor", "critic", "summarizer")}}
    c["job queue: 600 jobs"] = [{"job": i, "state": ("queued", "running", "done")[i % 3], "queue": "default",
                                 "priority": "normal"} for i in range(600)]
    c["sparse table: 80 rows"] = [{"a": i, "b": None, "c": False, "d": "", "e": [], "f": {}} for i in range(80)]
    c["binary: thumbnail attachment"] = {"type": "tool_result", "mime": "image/png", "data": _bytes(1, 600)}
    c["binary: audio chunk"] = {"stream": "mic-1", "seq": 42, "pcm": _bytes(2, 3200)}
    c["binary: tiny signature"] = {"alg": "ed25519", "sig": _bytes(3, 64)}
    c["binary: hashes batch"] = [{"path": f"src/file_{i}.py", "sha256": _bytes(i + 10, 32)} for i in range(50)]
    return c
