//! KeroGuard WebAssembly Core (`keroguard-core`).
//!
//! Strict scope per AGENTS.md & `.agents/rules/rust-wasm.md`:
//! - ONLY PoW solving (`blake2b_k16`, `argon2id_lite`) and delta+varint trace encoding.
//! - NO client-side risk scoring, NO embedded secrets, NO threads/atomics (`SharedArrayBuffer`).

pub mod codec;
pub mod pow_argon2;
pub mod pow_blake2b;

use core::alloc::Layout;
use std::alloc::{alloc, dealloc};

/// Protocol v1 ABI version exported to the JS Web Worker bridge.
#[unsafe(no_mangle)]
pub extern "C" fn kg_abi_version() -> u32 {
    1
}

/// Allocates `len` bytes in WASM linear memory (1-byte aligned).
/// Returns null pointer if `len == 0` or allocation fails.
#[unsafe(no_mangle)]
pub extern "C" fn kg_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 1) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero size and valid alignment (1).
    unsafe { alloc(layout) }
}

/// Frees a buffer previously allocated by `kg_alloc`.
///
/// # Safety
/// `ptr` MUST be a valid pointer returned by `kg_alloc(len)` and not freed previously.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kg_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        // SAFETY: Caller guarantees `ptr` was allocated via `kg_alloc(len)` with alignment 1.
        unsafe { dealloc(ptr, layout) };
    }
}

/// Solves a single `blake2b_k16` sub-challenge over raw linear memory pointers.
/// Returns the winning nonce, or `u64::MAX` if no solution was found within `max_iters`.
///
/// # Safety
/// - `salt_ptr` MUST point to 16 readable bytes.
/// - `cid_ptr` MUST point to `cid_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kg_solve_blake2b_sub(
    salt_ptr: *const u8,
    cid_ptr: *const u8,
    cid_len: usize,
    sub_index: u16,
    difficulty_bits: u8,
    start_nonce: u64,
    max_iters: u64,
) -> u64 {
    if salt_ptr.is_null() || cid_ptr.is_null() || cid_len == 0 || cid_len > 128 {
        return u64::MAX;
    }

    // SAFETY: Caller guarantees `salt_ptr` is valid for 16 bytes and `cid_ptr` for `cid_len` bytes.
    let salt_slice = unsafe { core::slice::from_raw_parts(salt_ptr, 16) };
    let cid_slice = unsafe { core::slice::from_raw_parts(cid_ptr, cid_len) };

    let mut salt = [0u8; 16];
    salt.copy_from_slice(salt_slice);

    pow_blake2b::solve_subchallenge(
        &salt,
        cid_slice,
        sub_index,
        difficulty_bits,
        start_nonce,
        max_iters,
    )
    .unwrap_or(u64::MAX)
}

/// Solves `argon2id_lite` memory-hard PoW over raw linear memory pointers.
/// Returns the winning nonce, or `u64::MAX` if invalid params or not found within `max_iters`.
///
/// # Safety
/// - `salt_ptr` MUST point to 16 readable bytes.
/// - `cid_ptr` MUST point to `cid_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kg_solve_argon2id(
    salt_ptr: *const u8,
    cid_ptr: *const u8,
    cid_len: usize,
    memory_kib: u32,
    iterations: u32,
    difficulty_bits: u8,
    start_nonce: u64,
    max_iters: u64,
) -> u64 {
    if salt_ptr.is_null() || cid_ptr.is_null() || cid_len == 0 || cid_len > 128 {
        return u64::MAX;
    }

    // SAFETY: Caller guarantees `salt_ptr` is valid for 16 bytes and `cid_ptr` for `cid_len` bytes.
    let salt_slice = unsafe { core::slice::from_raw_parts(salt_ptr, 16) };
    let cid_slice = unsafe { core::slice::from_raw_parts(cid_ptr, cid_len) };

    let mut salt = [0u8; 16];
    salt.copy_from_slice(salt_slice);

    pow_argon2::solve_argon2id(
        &salt,
        cid_slice,
        memory_kib,
        iterations,
        difficulty_bits,
        start_nonce,
        max_iters,
    )
    .unwrap_or(u64::MAX)
}

/// Encodes packed 16-byte event records into `PROTOCOL_V1 §5` delta+varint format.
/// Returns encoded byte length written into `out_ptr`, or `0` on invalid input / insufficient capacity.
///
/// # Safety
/// - `records_ptr` MUST point to `event_count * 16` readable bytes (may be null only if `event_count == 0`).
/// - `out_ptr` MUST point to `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kg_encode_events(
    flags: u8,
    duration_ms: u32,
    records_ptr: *const u8,
    event_count: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> usize {
    if out_ptr.is_null() || event_count > codec::MAX_EVENTS {
        return 0;
    }
    let raw_records: &[u8] = if event_count == 0 {
        &[]
    } else {
        if records_ptr.is_null() {
            return 0;
        }
        // SAFETY: Caller guarantees `records_ptr` is valid for `event_count * 16` bytes.
        unsafe { core::slice::from_raw_parts(records_ptr, event_count * codec::FFI_RECORD_BYTES) }
    };

    let Some(encoded) = codec::encode_packed_records(flags, duration_ms, raw_records) else {
        return 0;
    };
    if encoded.len() > out_cap {
        return 0;
    }

    // SAFETY: Caller guarantees `out_ptr` is valid for `out_cap >= encoded.len()` writable bytes.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(out_ptr, encoded.len()) };
    out_slice.copy_from_slice(&encoded);
    encoded.len()
}
