//! Minimal audited `unsafe` WebAssembly ABI and fail-closed `getrandom` host bridge.
//!
//! All `unsafe` operations in `dualbraid-wasm` are strictly confined to this module.
//! Every pointer and length crosses the ABI through explicit null and upper-bound checks,
//! and guest memory allocations are volatile-zeroized via `zeroize::Zeroize` prior to drop.

use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use zeroize::Zeroize;

use crate::api::{WasmStatus, dispatch_request, run_prepared_bench_batch};

/// Upper bound (`16 MiB`) on any single WASM guest request or response buffer allocation.
pub const MAX_WASM_BUFFER_BYTES: usize = 16 * 1024 * 1024;

static LAST_STATUS: AtomicU32 = AtomicU32::new(0);
static LAST_LEN: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    /// Host-provided cryptographic random byte generator imported from `env.host_getrandom`.
    ///
    /// Returns `0` on success after filling `len` random bytes at `ptr`. Any nonzero return value
    /// signals entropy failure and causes `__getrandom_v03_custom` to volatile-zeroize `ptr[..len]`
    /// and fail closed with `getrandom::Error::UNEXPECTED`.
    fn host_getrandom(ptr: *mut u8, len: usize) -> u32;
}

/// Custom `getrandom 0.4.3` backend hook for `wasm32-unknown-unknown`.
///
/// # Safety
/// Invoked solely by `getrandom::fill` with a valid writable buffer `(dest, len)`.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    if len == 0 {
        return Ok(());
    }
    if dest.is_null() {
        return Err(getrandom::Error::UNEXPECTED);
    }
    let rc = unsafe { host_getrandom(dest, len) };
    if rc != 0 {
        // Fail-closed: wipe any partial bytes written by a faulty host before returning error.
        let slice = unsafe { core::slice::from_raw_parts_mut(dest, len) };
        slice.zeroize();
        return Err(getrandom::Error::UNEXPECTED);
    }
    Ok(())
}

/// Allocate a zero-initialized guest buffer of exact length `len` bytes.
///
/// Returns null if `len == 0` or `len > MAX_WASM_BUFFER_BYTES`. Callers must release every
/// non-null allocation by passing the exact `(ptr, len)` pair to [`db_free`].
#[unsafe(no_mangle)]
pub extern "C" fn db_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_WASM_BUFFER_BYTES {
        return ptr::null_mut();
    }
    let boxed: Box<[u8]> = vec![0u8; len].into_boxed_slice();
    Box::into_raw(boxed) as *mut u8
}

/// Volatile-zeroize and free a guest buffer previously returned by [`db_alloc`] or [`db_invoke`].
///
/// # Safety
/// `ptr` must be null or a live allocation returned by [`db_alloc`] or [`db_invoke`] with exact
/// length `len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn db_free(ptr_raw: *mut u8, len: usize) {
    if ptr_raw.is_null() || len == 0 || len > MAX_WASM_BUFFER_BYTES {
        return;
    }
    let slice_ptr = ptr::slice_from_raw_parts_mut(ptr_raw, len);
    let mut boxed = unsafe { Box::from_raw(slice_ptr) };
    boxed.zeroize();
    drop(boxed);
}

/// Return the byte length of the response buffer emitted by the most recent [`db_invoke`] call.
#[unsafe(no_mangle)]
pub extern "C" fn db_last_len() -> usize {
    LAST_LEN.load(Ordering::SeqCst)
}

/// Return the status code emitted by the most recent [`db_invoke`] call.
///
/// Codes match `dualbraid-cli`: `0` success, `2` invalid input, `3` authentication failure,
/// `4` quota exceeded, and `5` verification failure.
#[unsafe(no_mangle)]
pub extern "C" fn db_last_status() -> u32 {
    LAST_STATUS.load(Ordering::SeqCst)
}

/// Dispatch a UTF-8 JSON request buffer `(req_ptr, req_len)` into `dualbraid-wasm`.
///
/// Returns a newly allocated guest response buffer whose length and status are retrieved via
/// [`db_last_len`] and [`db_last_status`]. Callers must release the returned pointer using
/// [`db_free`].
///
/// # Safety
/// When `req_len > 0`, `req_ptr` must reference `req_len` readable bytes inside guest memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn db_invoke(req_ptr: *const u8, req_len: usize) -> *mut u8 {
    let (status, mut payload) = if req_len == 0 || req_len > MAX_WASM_BUFFER_BYTES {
        (
            WasmStatus::InvalidInput.as_u32(),
            b"{\"schema_version\":\"dualbraid-wasm-v1\",\"ok\":false,\"status\":2,\"error\":\"invalid request buffer length\"}\n"
                .to_vec(),
        )
    } else if req_ptr.is_null() {
        (
            WasmStatus::InvalidInput.as_u32(),
            b"{\"schema_version\":\"dualbraid-wasm-v1\",\"ok\":false,\"status\":2,\"error\":\"null request pointer\"}\n"
                .to_vec(),
        )
    } else {
        let slice = unsafe { core::slice::from_raw_parts(req_ptr, req_len) };
        match core::str::from_utf8(slice) {
            Ok(req_str) => dispatch_request(req_str),
            Err(_) => (
                WasmStatus::InvalidInput.as_u32(),
                b"{\"schema_version\":\"dualbraid-wasm-v1\",\"ok\":false,\"status\":2,\"error\":\"request payload is not valid UTF-8\"}\n"
                    .to_vec(),
            ),
        }
    };

    if payload.len() > MAX_WASM_BUFFER_BYTES {
        payload.zeroize();
        LAST_STATUS.store(WasmStatus::QuotaExceeded.as_u32(), Ordering::SeqCst);
        LAST_LEN.store(0, Ordering::SeqCst);
        return ptr::null_mut();
    }

    let resp_len = payload.len();
    LAST_STATUS.store(status, Ordering::SeqCst);
    LAST_LEN.store(resp_len, Ordering::SeqCst);

    if resp_len == 0 {
        return ptr::null_mut();
    }

    let boxed: Box<[u8]> = payload.as_slice().into();
    payload.zeroize();
    Box::into_raw(boxed) as *mut u8
}

/// Execute `batch_iters` iterations of the currently prepared benchmark fixture inside WASM
/// without JSON marshaling overhead in the timed loop.
///
/// Returns `0` on success or a documented nonzero [`WasmStatus`] code on failure.
#[unsafe(no_mangle)]
pub extern "C" fn db_bench_run(batch_iters: u32) -> u32 {
    run_prepared_bench_batch(batch_iters)
}
