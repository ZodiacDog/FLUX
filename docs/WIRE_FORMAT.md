# FLUX wire format, version 2

This is the exact byte layout that the Python package (`flux_protocol/`) and the Rust crate
(`rust/`) both implement. `vectors/golden.json` holds test vectors for every rule below. Both test
suites check every vector, and `scripts/parity.py` fuzzes the two implementations against each other.

All multi-byte fixed-width numbers are **little-endian**.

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
  encoders always write v2. Any other `"FLX"` + byte is `UNSUPPORTED_VERSION`. Anything else is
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
`scrawl/frame_gate.scrawl`, which agree on all 108 input combinations).

| Code | Name | Check |
|---:|---|---|
| 1 | BAD_MAGIC | not a FLUX frame |
| 2 | UNSUPPORTED_VERSION | "FLX" + an unknown version byte |
| 3 | TOO_LARGE | declared length above `max_payload` |
| 4 | TRUNCATED | input ends before the CRC |
| 5 | TRAILING_BYTES | bytes after the CRC |
| 6 | CRC_MISMATCH | CRC-32 differs |
| 7 | DEPTH_EXCEEDED | nesting deeper than `max_depth` (found while parsing) |
| 8 | MALFORMED | anything else wrong inside the payload |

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

FLUX does no compression, encryption, authentication, or streaming. The CRC-32 catches accidental corruption, but it is
**not** a security check, because anyone who changes a frame can recompute it. Use TLS or a MAC if you need integrity against
an attacker. Dicts are ordered key lists. Because duplicates are rejected on both sides, decoding into a hash map is safe.
