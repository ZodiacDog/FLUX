// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025-2026 Michael L. McKnight (ML), ML Innovations Research Lab
// FLUX: https://github.com/ZodiacDog/FLUX · contributor: Korg (AI assistant)
//! C ABI for the cdylib (libflux_protocol.so / .dylib / flux_protocol.dll).
//!
//! flux_protocol/native.py calls these with Python's standard-library ctypes. Values cross the
//! boundary as compact JSON text (the caller's C JSON encoder/decoder does the object work);
//! frames cross as raw bytes. Every function:
//! - returns 0 on success, 1-20 for a FLUX ErrorCode (the out buffer then holds the UTF-8 error
//!   message), -1 for a null pointer or bad argument, -2 for input that is not UTF-8 JSON, and
//!   -3 if Rust panicked (caught here; a panic never unwinds into C);
//! - hands back buffers the caller must release with flux_free_buf exactly once.
//!
//! No external crates. The only unsafe code is pointer/slice conversion at this boundary.

use std::ffi::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::codec::{decode_to_json, Dictionary, ErrorCode, FluxError, FrameOptions, Limits};
use crate::hmac::hmac_sha256;
use crate::json;

/// Version of this C ABI; bumped on any incompatible change.
pub const ABI_VERSION: u32 = 1;

/// A byte buffer owned by Rust. Release with flux_free_buf.
#[repr(C)]
#[derive(Debug)]
pub struct FluxBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

/// Encode/decode options. A null options pointer means the defaults.
#[repr(C)]
#[derive(Debug)]
pub struct FluxOptions {
    /// 1..=512 (0 = default 64).
    pub max_depth: u32,
    /// Decode: reject message types outside 0-3.
    pub strict_types: u8,
    /// Decode: reject unsigned frames.
    pub require_auth: u8,
    /// Largest payload in bytes.
    pub max_payload: u64,
    /// HMAC-SHA256 key (null = none).
    pub key: *const u8,
    pub key_len: usize,
    /// Dictionary from flux_dict_new (null = none).
    pub dictionary: *const FluxDict,
}

/// Opaque pre-shared dictionary handle.
#[derive(Debug)]
pub struct FluxDict(Dictionary);

const BAD_ARGUMENT: i32 = -1;
const BAD_INPUT: i32 = -2;
const PANICKED: i32 = -3;

static VERSION_C: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// Turn (ptr, len) into a slice; a null pointer is allowed only for len 0.
///
/// # Safety
/// A non-null ptr must point to len readable bytes that outlive the returned slice.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if ptr.is_null() {
        None
    } else {
        // SAFETY: the caller guarantees ptr points to len readable bytes.
        Some(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
}

/// Store a Vec in *out, transferring ownership to the caller.
///
/// # Safety
/// out must be a valid, writable FluxBuf pointer.
unsafe fn give(out: *mut FluxBuf, data: Vec<u8>) {
    let mut data = std::mem::ManuallyDrop::new(data);
    let buf = FluxBuf { ptr: data.as_mut_ptr(), len: data.len(), cap: data.capacity() };
    // SAFETY: the caller guarantees out is valid and writable.
    unsafe { out.write(buf) };
}

fn error_status(e: &FluxError) -> i32 {
    i32::from(e.code as u8)
}

/// # Safety
/// opts is null or points to a valid FluxOptions whose key/dictionary pointers are valid.
unsafe fn options<'a>(opts: *const FluxOptions) -> Result<FrameOptions<'a>, i32> {
    if opts.is_null() {
        return Ok(FrameOptions::default());
    }
    // SAFETY: non-null and valid per the caller's contract.
    let o = unsafe { &*opts };
    let key = if o.key.is_null() {
        if o.key_len != 0 {
            return Err(BAD_ARGUMENT);
        }
        None
    } else {
        // SAFETY: the caller guarantees key points to key_len bytes.
        Some(unsafe { std::slice::from_raw_parts(o.key, o.key_len) })
    };
    // SAFETY: a non-null dictionary came from flux_dict_new and has not been freed.
    let dictionary = if o.dictionary.is_null() { None } else { Some(unsafe { &(*o.dictionary).0 }) };
    let max_depth = if o.max_depth == 0 { crate::codec::DEFAULT_MAX_DEPTH } else { o.max_depth as usize };
    Ok(FrameOptions {
        limits: Limits { max_depth, max_payload: o.max_payload, strict_types: o.strict_types != 0 },
        dictionary,
        key,
        require_auth: o.require_auth != 0,
    })
}

fn guarded<F: FnOnce() -> i32>(f: F) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(PANICKED)
}

/// Encode compact JSON text (one value) as a frame.
///
/// # Safety
/// json_ptr must point to json_len readable bytes (or be null with json_len 0); opts must be
/// null or valid; out must be a valid writable FluxBuf. On status 0 out holds the frame, on
/// 1-20 the error message; release it with flux_free_buf.
#[no_mangle]
pub unsafe extern "C" fn flux_encode_raw(
    json_ptr: *const u8,
    json_len: usize,
    message_type: u8,
    opts: *const FluxOptions,
    out: *mut FluxBuf,
) -> i32 {
    guarded(|| {
        if out.is_null() {
            return BAD_ARGUMENT;
        }
        // SAFETY: forwarded caller guarantees.
        let Some(raw) = (unsafe { input(json_ptr, json_len) }) else { return BAD_ARGUMENT };
        // SAFETY: forwarded caller guarantees.
        let opts = match unsafe { options(opts) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        let result = crate::transcode::json_to_frame(raw, message_type, &opts);
        match result {
            // SAFETY: out checked non-null above.
            Ok(frame) => unsafe { give(out, frame) },
            Err(e) => {
                // SAFETY: out checked non-null above.
                unsafe { give(out, e.message.clone().into_bytes()) };
                return error_status(&e);
            }
        }
        0
    })
}

/// Decode a frame to compact JSON text. Values JSON cannot carry (bytes, NaN, Infinity)
/// return NOT_JSON_COMPATIBLE (15) so the caller can fall back to a lossless decoder.
///
/// # Safety
/// frame_ptr must point to frame_len readable bytes (or be null with frame_len 0); opts null
/// or valid; out a valid writable FluxBuf; out_message_type null or writable.
#[no_mangle]
pub unsafe extern "C" fn flux_decode_raw(
    frame_ptr: *const u8,
    frame_len: usize,
    opts: *const FluxOptions,
    out: *mut FluxBuf,
    out_message_type: *mut u8,
) -> i32 {
    guarded(|| {
        if out.is_null() {
            return BAD_ARGUMENT;
        }
        // SAFETY: forwarded caller guarantees.
        let Some(frame) = (unsafe { input(frame_ptr, frame_len) }) else { return BAD_ARGUMENT };
        // SAFETY: forwarded caller guarantees.
        let opts = match unsafe { options(opts) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        let result = decode_to_json(frame, &opts);
        match result {
            Ok((kind, text)) => {
                if !out_message_type.is_null() {
                    // SAFETY: non-null and writable per the caller's contract.
                    unsafe { out_message_type.write(kind) };
                }
                // SAFETY: out checked non-null above.
                unsafe { give(out, text.into_bytes()) };
                0
            }
            Err(e) => {
                // SAFETY: out checked non-null above.
                unsafe { give(out, e.message.clone().into_bytes()) };
                error_status(&e)
            }
        }
    })
}

/// Release a buffer returned by this library (a zeroed buffer is ignored).
///
/// # Safety
/// buf must come from this library and must not be used or freed again.
#[no_mangle]
pub unsafe extern "C" fn flux_free_buf(buf: FluxBuf) {
    if !buf.ptr.is_null() {
        // SAFETY: ptr/len/cap came from a Vec<u8> leaked by give().
        drop(unsafe { Vec::from_raw_parts(buf.ptr, buf.len, buf.cap) });
    }
}

/// Build a dictionary from a JSON array of strings.
///
/// # Safety
/// json_ptr must point to json_len readable bytes; out must be writable; err null or a valid
/// writable FluxBuf (it receives the message on failure). Free the handle with flux_dict_free.
#[no_mangle]
pub unsafe extern "C" fn flux_dict_new(
    json_ptr: *const u8,
    json_len: usize,
    out: *mut *mut FluxDict,
    err: *mut FluxBuf,
) -> i32 {
    guarded(|| {
        if out.is_null() {
            return BAD_ARGUMENT;
        }
        // SAFETY: forwarded caller guarantees.
        let Some(raw) = (unsafe { input(json_ptr, json_len) }) else { return BAD_ARGUMENT };
        let Ok(text) = std::str::from_utf8(raw) else { return BAD_INPUT };
        let strings = match json::parse(text) {
            Ok(json::Json::Arr(items)) => {
                let mut v = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        json::Json::Str(s) => v.push(s),
                        _ => return BAD_INPUT,
                    }
                }
                v
            }
            _ => return BAD_INPUT,
        };
        match Dictionary::new(strings) {
            Ok(d) => {
                // SAFETY: out checked non-null above.
                unsafe { out.write(Box::into_raw(Box::new(FluxDict(d)))) };
                0
            }
            Err(e) => {
                if !err.is_null() {
                    // SAFETY: non-null and writable per the caller's contract.
                    unsafe { give(err, e.message.clone().into_bytes()) };
                }
                error_status(&e)
            }
        }
    })
}

/// Write the dictionary's 4-byte fingerprint to out.
///
/// # Safety
/// dict must come from flux_dict_new; out must point to 4 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn flux_dict_id(dict: *const FluxDict, out: *mut u8) -> i32 {
    if dict.is_null() || out.is_null() {
        return BAD_ARGUMENT;
    }
    // SAFETY: valid handle and 4 writable bytes per the caller's contract.
    unsafe {
        let id = (*dict).0.id();
        std::ptr::copy_nonoverlapping(id.as_ptr(), out, id.len());
    }
    0
}

/// Free a dictionary handle (null is ignored).
///
/// # Safety
/// dict must come from flux_dict_new and must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn flux_dict_free(dict: *mut FluxDict) {
    if !dict.is_null() {
        // SAFETY: the handle came from Box::into_raw in flux_dict_new.
        drop(unsafe { Box::from_raw(dict) });
    }
}

/// HMAC-SHA256 (exposed so callers can cross-check this implementation, e.g. RFC 4231).
///
/// # Safety
/// key/data must point to key_len/data_len readable bytes (null allowed for length 0);
/// out must point to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn flux_hmac_sha256(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() {
        return BAD_ARGUMENT;
    }
    // SAFETY: forwarded caller guarantees.
    let (Some(k), Some(d)) = (unsafe { input(key, key_len) }, unsafe { input(data, data_len) }) else {
        return BAD_ARGUMENT;
    };
    let tag = hmac_sha256(k, d);
    // SAFETY: out points to 32 writable bytes per the caller's contract.
    unsafe { std::ptr::copy_nonoverlapping(tag.as_ptr(), out, tag.len()) };
    0
}

/// Library version as a NUL-terminated string (static; do not free).
#[no_mangle]
pub extern "C" fn flux_version() -> *const c_char {
    VERSION_C.as_ptr().cast()
}

/// C ABI version (see ABI_VERSION).
#[no_mangle]
pub extern "C" fn flux_abi_version() -> u32 {
    ABI_VERSION
}

/// Error code value for a status (for callers that want the name): 0 when not a FLUX code.
pub fn status_code(status: i32) -> Option<ErrorCode> {
    u8::try_from(status).ok().and_then(ErrorCode::from_u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> FluxBuf {
        FluxBuf { ptr: std::ptr::null_mut(), len: 0, cap: 0 }
    }

    fn take(buf: FluxBuf) -> Vec<u8> {
        // SAFETY: test buffers come from give().
        let v = unsafe { std::slice::from_raw_parts(buf.ptr, buf.len).to_vec() };
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        unsafe { flux_free_buf(buf) };
        v
    }

    #[test]
    fn encode_decode_round_trip_through_the_abi() {
        let text = br#"{"agent":"a","n":[1,2.5,null,true]}"#;
        let mut out = empty();
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        let status = unsafe { flux_encode_raw(text.as_ptr(), text.len(), 1, std::ptr::null(), &mut out) };
        assert_eq!(status, 0);
        let frame = take(out);
        assert_eq!(&frame[..4], b"FLX2");
        let mut back = empty();
        let mut kind = 0u8;
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        let status = unsafe { flux_decode_raw(frame.as_ptr(), frame.len(), std::ptr::null(), &mut back, &mut kind) };
        assert_eq!((status, kind), (0, 1));
        assert_eq!(take(back), text.to_vec());
    }

    #[test]
    fn errors_dictionary_and_signing() {
        let mut out = empty();
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        let s = unsafe { flux_decode_raw(b"JSON".as_ptr(), 4, std::ptr::null(), &mut out, std::ptr::null_mut()) };
        assert_eq!(s, 1);
        assert!(!take(out).is_empty());
        let words = br#"["agent","status"]"#;
        let mut dict: *mut FluxDict = std::ptr::null_mut();
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        assert_eq!(unsafe { flux_dict_new(words.as_ptr(), words.len(), &mut dict, std::ptr::null_mut()) }, 0);
        let mut id = [0u8; 4];
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        assert_eq!(unsafe { flux_dict_id(dict, id.as_mut_ptr()) }, 0);
        let key = b"k3y";
        let opts = FluxOptions {
            max_depth: 64,
            strict_types: 0,
            require_auth: 1,
            max_payload: 1 << 20,
            key: key.as_ptr(),
            key_len: key.len(),
            dictionary: dict,
        };
        let text = br#"{"agent":"x","status":"ok"}"#;
        let mut out = empty();
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        assert_eq!(unsafe { flux_encode_raw(text.as_ptr(), text.len(), 0, &opts, &mut out) }, 0);
        let mut frame = take(out);
        assert_eq!(frame[5], 0x05);
        assert_eq!(&frame[6..10], &id);
        let mut back = empty();
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        assert_eq!(unsafe { flux_decode_raw(frame.as_ptr(), frame.len(), &opts, &mut back, std::ptr::null_mut()) }, 0);
        assert_eq!(take(back), text.to_vec());
        let last = frame.len() - 1;
        frame[last] ^= 1;
        let mut back = empty();
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        assert_eq!(unsafe { flux_decode_raw(frame.as_ptr(), frame.len(), &opts, &mut back, std::ptr::null_mut()) }, 18);
        take(back);
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        unsafe { flux_dict_free(dict) };
        let mut tag = [0u8; 32];
        // SAFETY: pointers come from live local buffers / ABI-allocated handles freed exactly once.
        assert_eq!(unsafe { flux_hmac_sha256(b"key".as_ptr(), 3, b"".as_ptr(), 0, tag.as_mut_ptr()) }, 0);
        assert_eq!(status_code(18), Some(ErrorCode::AuthFailed));
        assert_eq!(flux_abi_version(), ABI_VERSION);
    }
}
