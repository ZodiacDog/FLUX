# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
# FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
"""The three FLUX decision policies.

Each function here is also written in SCRAWL (scrawl/*.scrawl) and in Rust (rust/src/policy.rs).
scrawl/check_scrawl.py runs every input combination on the rosetta 1.4.0 VM and checks that all
three agree. The codec calls these functions, so the policies are the code that runs, not a copy.
"""

from __future__ import annotations

# frame_verdict -------------------------------------------------------------------------------
# Inputs (all small integers):
#   magic_state   0 = "FLX1"/"FLX2", 1 = not a FLUX frame, 2 = "FLX" + an unknown version byte
#   length_state  0 = frame length matches the header, 1 = truncated, 2 = trailing bytes
#   oversize      1 = declared payload length is above max_payload (or does not fit 64 bits)
#   crc_ok        1 = CRC-32 matches (pass 1 when it could not be computed; a check above fails)
#   payload_state 0 = payload parsed, 1 = nesting deeper than max_depth, 2 = malformed payload
# Result: an ErrorCode value; the first failing check in this order wins, 0 = accept.
VERDICT_ACCEPT = 0


def frame_verdict(magic_state: int, length_state: int, oversize: int, crc_ok: int,
                  payload_state: int) -> int:
    """Admission verdict for one frame (0 = accept, otherwise an ErrorCode)."""
    if magic_state == 1:
        return 1  # BAD_MAGIC
    if magic_state >= 2:
        return 2  # UNSUPPORTED_VERSION
    if oversize:
        return 3  # TOO_LARGE
    if length_state == 1:
        return 4  # TRUNCATED
    if length_state >= 2:
        return 5  # TRAILING_BYTES
    if not crc_ok:
        return 6  # CRC_MISMATCH
    if payload_state == 1:
        return 7  # DEPTH_EXCEEDED
    if payload_state >= 2:
        return 8  # MALFORMED
    return VERDICT_ACCEPT


# route_message -------------------------------------------------------------------------------
ROUTE_GENERIC = 0
ROUTE_CALL = 1
ROUTE_RESULT = 2
ROUTE_EVENT = 3
ROUTE_UNHANDLED = 4
ROUTE_NAMES = ("generic", "call", "result", "event", "unhandled")


def route_message(message_type: int) -> tuple[int, int, int]:
    """(route, reply_expected, known) for an envelope type byte 0-255."""
    if message_type == 0:
        return (ROUTE_GENERIC, 0, 1)
    if message_type == 1:
        return (ROUTE_CALL, 1, 1)
    if message_type == 2:
        return (ROUTE_RESULT, 0, 1)
    if message_type == 3:
        return (ROUTE_EVENT, 0, 1)
    return (ROUTE_UNHANDLED, 0, 0)


# compression_choice --------------------------------------------------------------------------
# Inputs:
#   needs_binary          1 = JSON cannot carry the value (bytes, NaN or Infinity)
#   size_class            0 = under 128 bytes, 1 = under 4096 bytes, 2 = 4096 bytes or more
#   repetition            1 = at least three quarters of the string occurrences are repeats
#   transport_compresses  1 = the transport already compresses (for example HTTP gzip)
# Result: (codec, gzip) with codec 1 = JSON, 2 = FLUX and gzip 0/1.
CODEC_JSON = 1
CODEC_FLUX = 2
SIZE_SMALL_LIMIT = 128
SIZE_LARGE_LIMIT = 4096


def compression_choice(needs_binary: int, size_class: int, repetition: int,
                       transport_compresses: int) -> tuple[int, int]:
    """Pick a codec and whether to gzip it.

    A heuristic whose thresholds were chosen from benchmarks/results.json (7 payloads), not
    validated on independent data: gzip anything from 128 bytes up unless the transport already
    compresses; FLUX only when JSON cannot carry the value, or for large, highly repetitive
    payloads on an uncompressed transport (where FLUX+gzip beat JSON+gzip in the benchmark).
    """
    gzip = 1 if size_class >= 1 and not transport_compresses else 0
    if needs_binary:
        return (CODEC_FLUX, gzip)
    if size_class >= 2 and repetition and not transport_compresses:
        return (CODEC_FLUX, gzip)
    return (CODEC_JSON, gzip)


def size_class_for(length: int) -> int:
    """Bucket a byte length for compression_choice."""
    if length < SIZE_SMALL_LIMIT:
        return 0
    if length < SIZE_LARGE_LIMIT:
        return 1
    return 2
