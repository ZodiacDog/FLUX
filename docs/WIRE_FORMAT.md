# FLUX wire format, version 2 (with FLX3 extensions)

This is the exact byte layout that the Python package (`flux_protocol/`) and the Rust crate
(`rust/`) both implement. `vectors/golden.json` holds test vectors for every rule below. Both test
suites check every vector, and `scripts/parity.py` fuzzes the two implementations against each other.

All multi-byte fixed-width numbers are **little-endian**. Plain frames are `FLX2` (section 1). A frame that uses a
pre-shared dictionary, a streaming session or an HMAC-SHA256 signature is an `FLX3` frame (section 8). Frames that use
none of them are byte-for-byte the same as in 2.0.

## 1. Frame

```
offset  size      field
0       4         magic: "FLX2" (46 4C 58 32)
4       1         message_type: 0-255
5       1-10      payload_length: unsigned varint (section 3)
5+v     length    payload: exactly one encoded value (section 4)
end     4         CRC-32 (IEEE, as zlib.crc32) of every byte from offset 0 to the end of the payload
```

* A frame carries **exactly one** value, so an empty payload is malformed. The payload must also end
  exactly where the value ends; extra bytes inside the payload are malformed.
* The frame must end exactly after the CRC. Extra bytes after the CRC are `TRAILING_BYTES`.
* **Version 1** frames (`"FLX1"`, written by FLUX 0.2) have the same layout, but their CRC covers **only the
  payload**, so in v1 a corrupted `message_type` byte goes undetected. Decoders accept v1 frames, and
  encoders write v2, or v3 when an extension is used (section 8). Any other `"FLX"` + byte is `UNSUPPORTED_VERSION`. Anything else is
  `BAD_MAGIC`. An input shorter than 4 bytes that is a prefix of a valid magic (including the empty input)
  is `TRUNCATED`.

## 2. Message type

| Byte | Name | Route (`policy.route_message`) | Reply expected |
|---:|---|---|---|
| 0 | GENERIC | generic | no |
| 1 | FUNCTION_CALL | call | yes |
| 2 | FUNCTION_RESULT | result | no |
| 3 | EVENT | event | no |
| 4-255 | (unknown) | unhandled | no |

Decoders carry unknown types through unchanged. With `strict_types` they reject them as
`UNKNOWN_MESSAGE_TYPE`, after the frame checks pass and before the payload is parsed. The message type never
changes how the payload is encoded.

## 3. Varints and zigzag

* **varint**: unsigned LEB128. Each byte holds 7 bits, least significant group first, and the high bit
  (0x80) means another byte follows. The range is 0 to 2^64 - 1, at most **10 bytes**. The 10th byte may only be
  0x00 or 0x01.
* **Canonical only**: a varint whose last byte is 0x00 and is not its only byte (for example `80 00` for 0) is
  rejected. Every value therefore has exactly one encoding, so `decode(encode(x))` is stable and frames can be
  compared or hashed byte for byte.
* **zigzag** (for INT): `z = (n << 1) ^ (n >> 63)` on a signed 64-bit n, which maps 0, -1, 1, -2, ... to 0, 1, 2, 3, ...
  The decoder computes `n = (z >> 1) ^ -(z & 1)`.

Header length errors: if the varint is cut off, the frame is `TRUNCATED`. If it is longer than 10 bytes, above 2^64 - 1, or
above `max_payload`, the frame is `TOO_LARGE`. A non-canonical length is `MALFORMED`.

## 4. Values

Each value is a one-byte tag, followed by its body.

| Tag | Type | Body |
|---:|---|---|
| 0x00 | null | none |
| 0x01 | false | none |
| 0x02 | true | none |
| 0x03 | int | varint of the zigzag value. **Range: signed 64-bit, [-2^63, 2^63 - 1]** |
| 0x04 | float | 8 bytes, IEEE-754 binary64, little-endian. The bits are kept exactly: NaN, -0.0, ±Infinity, subnormals |
| 0x05 | string | varint byte length, then that many bytes of **strict UTF-8** (no surrogates, no overlong forms). The string is appended to the string table |
| 0x06 | bytes | varint length, then the raw bytes |
| 0x07 | list | varint count, then count values |
| 0x08 | dict | varint count, then count pairs of (key, value). Each key must be tag 0x05 or 0x09, and keys must be unique |
| 0x09 | string reference | varint index into the string table |
| 0x0A-0xFF | (reserved) | a decoder rejects them as `MALFORMED` |

### String table (deduplication)

Each frame starts with an empty table. Encoders write a string's bytes (tag 0x05) the first time it
appears and append it to the table. Every later occurrence of the same string is written as tag 0x09 with its
table index. Dict keys and string values share **one** table. They are numbered in the order they first
appear while encoding depth-first (each key comes before its value, and list items go in order). An index outside the
table is `MALFORMED`. Two conforming encoders produce identical bytes for the same value and key order.

### Limits

* **Depth**: every list or dict is one nesting level, so `[[1]]` has depth 2. The level is checked when the container
  tag is read, before its count. Anything deeper than `max_depth` (default **64**, configurable from 1 to 512) is
  `DEPTH_EXCEEDED`. Encoders enforce the same limit, so a conforming encoder never writes a frame that a decoder
  with the same setting rejects.
* **Counts**: a list count larger than the bytes remaining in the payload, or a dict count larger than half of them, is
  rejected before anything is allocated (each item takes at least one byte, and each dict pair at least two).
* **Payload size**: `max_payload` (default 64 MiB) applies to encoding and decoding.

Encoders also reject what the format cannot represent: integers outside the 64-bit range
(`INT_OUT_OF_RANGE`), strings that are not valid Unicode, such as lone surrogates (`INVALID_STRING`), non-string or
duplicate dict keys (`INVALID_KEY`), other types (`UNSUPPORTED_TYPE`), and message types outside 0-255
(`INVALID_MESSAGE_TYPE`).

## 5. Admission order

When a frame has more than one problem, both implementations report the **first** failing check in this order. The order is
defined once in `frame_verdict` (`flux_protocol/policy.py`, `rust/src/policy.rs`,
`scrawl/frame_gate.scrawl`, which agree on all 1,296 input combinations).

| Code | Name | Check |
|---:|---|---|
| 1 | BAD_MAGIC | not a FLUX frame |
| 2 | UNSUPPORTED_VERSION | "FLX" + an unknown version byte |
| 20 | UNSUPPORTED_FEATURE | `FLX3` with a reserved flag bit set |
| 3 | TOO_LARGE | declared length above `max_payload` |
| 4 | TRUNCATED | input ends before the CRC (or before the signature) |
| 5 | TRAILING_BYTES | bytes after the CRC (or after the signature) |
| 17 | AUTH_REQUIRED | the decoder has a key (or `require_auth`) and the frame is not signed |
| 18 | AUTH_FAILED | the HMAC-SHA256 tag does not match (also: signed frame but no key, or an empty key) |
| 6 | CRC_MISMATCH | CRC-32 differs |
| 16 | DICTIONARY_MISMATCH | the frame's dictionary id is not the decoder's dictionary (or it has none) |
| 19 | SESSION_MISMATCH | session frame without a session, wrong session id or sequence, or a plain frame given to a session |
| 7 | DEPTH_EXCEEDED | nesting deeper than `max_depth` (found while parsing) |
| 8 | MALFORMED | anything else wrong inside the payload |

The signature is checked **before** the CRC: on a signed frame, any change is an `AUTH_FAILED`, so an attacker learns
nothing from which check failed. Context (dictionary, session) is checked after the CRC, so random corruption reports
`CRC_MISMATCH`, not a misleading mismatch.

Other codes: 9 UNSUPPORTED_TYPE, 10 INT_OUT_OF_RANGE, 11 INVALID_STRING, 12 INVALID_KEY,
13 UNKNOWN_MESSAGE_TYPE, 14 INVALID_MESSAGE_TYPE, 15 NOT_JSON_COMPATIBLE (from `compare_sizes`).

## 6. Worked examples

These come from `encode()` and are checked in `vectors/golden.json`.

```
{"ok": True}, message_type 1 (FUNCTION_CALL)
46 4c 58 32   magic "FLX2"
01            message_type = 1
07            payload length 7
08 01         dict, 1 pair
05 02 6f 6b   string "ok" (string table: 0 = "ok")
02            true
df 04 66 25   CRC-32 of the 13 bytes before it = 0x256604df

{"a": "a", "b": ["b", "a"]}
46 4c 58 32 00 10
08 02                  dict, 2 pairs
05 01 61               key "a"            (table: 0 = "a")
09 00                  value -> table[0]  "a"
05 01 62               key "b"            (table: 1 = "b")
07 02 09 01 09 00      list of 2: table[1] "b", table[0] "a"
6d e5 79 d7            CRC-32

-2                     46 4c 58 32 00 02 03 03 65 bc e7 83       (zigzag(-2) = 3)
1.5                    46 4c 58 32 00 09 04 00 00 00 00 00 00 f8 3f 7d ba ff 34
```

## 7. Not in the format

FLUX does no compression and no encryption. The CRC-32 catches accidental corruption, but it is **not** a security check,
because anyone who changes a frame can recompute it. For integrity against an attacker, sign frames (section 8.3) or use
TLS. A signature proves who wrote a frame and that it was not changed; it does not hide the contents, and on its own it does
not stop a captured frame from being replayed (sessions do: section 8.2). Dicts are ordered key lists. Because duplicates
are rejected on both sides, decoding into a hash map is safe.

## 8. FLX3 extension frames

```
offset  size      field
0       4         magic: "FLX3" (46 4C 58 33)
4       1         message_type: 0-255
5       1         flags: 0x01 DICTIONARY, 0x02 SESSION, 0x04 SIGNED (0xF8 reserved)
6       4         dictionary id                          (only if DICTIONARY)
.       4 + 1-10  session id (u32 LE), sequence (varint)  (only if SESSION)
.       1-10      payload_length: unsigned varint
.       length    payload (section 4; string references may point into the shared table)
.       4         CRC-32 of every byte before it
end     32        HMAC-SHA256(key, every byte before it, CRC included)   (only if SIGNED)
```

* An `FLX3` frame must set at least one flag (flags = 0 is `MALFORMED`: write `FLX2` instead). A reserved bit is
  `UNSUPPORTED_FEATURE`. Fields appear in the order shown, only when their flag is set.
* A decoder configured with a dictionary or key still reads plain `FLX2` frames, except that a key makes signatures
  required by default (`AUTH_REQUIRED`; Python `require_auth=False` / Rust `FrameOptions::require_auth` relaxes it).

### 8.1 Pre-shared dictionary

A dictionary is an ordered list of unique, valid UTF-8 strings (at most 65,536), agreed on out of band. Its id is the
first 4 bytes of `SHA-256("FLUXDICT" | varint(count) | (varint(byte length) | UTF-8 bytes) for each string)`.
With a dictionary, the frame's string table **starts** with the dictionary strings as indices 0..n-1. The encoder writes
tag 0x09 for any dictionary string from its first use, and new strings get indices from n up, exactly as in section 4. A
decoder without the matching dictionary rejects the frame with `DICTIONARY_MISMATCH` before parsing the payload.
Duplicate entries are `INVALID_STRING` when the dictionary is built.

### 8.2 Streaming session

Both ends keep, per direction, a session id (u32), a sequence counter (starts at 0) and a learned string list. The frame's
string table starts with the dictionary strings (if any) followed by the learned strings. After each frame (encoder after
writing, decoder after a successful decode, so a rejected frame changes nothing):

1. candidates = the strings this frame added to the table (in table order) whose UTF-8 length is at most `learn_max_len`
   (default 64);
2. if learned + candidates would exceed `max_learned` (default 1,024), the learned list is cleared first;
3. learned += candidates (at most `max_learned` of them); sequence += 1.

The decoder rejects a session frame whose id or sequence differs from its own (`SESSION_MISMATCH`), so replayed,
dropped and reordered frames are detected. Sessions need an ordered, reliable transport (TCP, WebSocket, a queue with
ordering); after a loss, both sides call `reset()`. Both sides must use the same `max_learned` and `learn_max_len`.

### 8.3 HMAC-SHA256 signature

The tag is HMAC-SHA256 (RFC 2104 / FIPS 198-1, SHA-256 per FIPS 180-4) with the shared key over every byte of the frame
before the tag, CRC included. Keys must be non-empty (an empty key is `AUTH_FAILED`). Comparison is constant-time
in both implementations. The Rust crate carries its own SHA-256/HMAC (`rust/src/hmac.rs`, no crates), checked against
the FIPS 180-2 examples and all seven RFC 4231 test cases; Python uses the standard library `hmac` module.

### 8.4 Example

```
"ok" with dictionary ["ok"], signed with key "k", message_type 0
46 4c 58 33 00 05        "FLX3", type 0, flags = DICTIONARY | SIGNED
<4 bytes>                dictionary id
02 09 00                 payload length 2: table[0] = "ok"
<4 bytes>                CRC-32 of everything above
<32 bytes>               HMAC-SHA256("k", everything above)
```

`vectors/golden.json` has exact extension vectors (section "extended"), session streams ("sessions") and 25 invalid
extension frames.
