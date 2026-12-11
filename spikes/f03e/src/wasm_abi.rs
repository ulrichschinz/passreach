//! Minimal C ABI for the WASM vector harness (`tools/wasm_vectors.mjs`). Spike-only: the
//! production binding is wasm-bindgen in `pr-crypto`. All pointers refer to the module's own
//! linear memory and are produced by `f03e_alloc`.

use crate::{open, seal, COMMIT_LEN, KEY_LEN, NONCE_LEN};
use alloc::vec::Vec;
use core::slice;

/// Allocates `len` bytes (at least 1) and returns the pointer.
#[no_mangle]
pub extern "C" fn f03e_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

/// Frees a buffer from `f03e_alloc(len)`.
///
/// # Safety
/// `ptr` must come from `f03e_alloc` with the same `len` and must not be used afterwards.
#[no_mangle]
pub unsafe extern "C" fn f03e_free(ptr: *mut u8, len: usize) {
    // SAFETY: same allocation parameters as in `f03e_alloc`.
    drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
}

/// Seals. Writes `commit(32) ‖ ct(pt_len + 16)` to `out` and returns the number of bytes written.
///
/// # Safety
/// `key` → 32 B, `nonce` → 24 B, `aad` → `aad_len` B, `pt` → `pt_len` B, `out` → `pt_len + 48` B.
#[no_mangle]
pub unsafe extern "C" fn f03e_seal(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_len: usize,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
) -> usize {
    // SAFETY: lengths as documented; guaranteed by the harness.
    let (key, nonce, aad, pt) = unsafe {
        (
            &*key.cast::<[u8; KEY_LEN]>(),
            &*nonce.cast::<[u8; NONCE_LEN]>(),
            slice::from_raw_parts(aad, aad_len),
            slice::from_raw_parts(pt, pt_len),
        )
    };
    let s = seal(key, nonce, aad, pt);
    let n = COMMIT_LEN + s.ct.len();
    // SAFETY: `out` has room for pt_len + 48 bytes.
    let out = unsafe { slice::from_raw_parts_mut(out, n) };
    out[..COMMIT_LEN].copy_from_slice(&s.commit);
    out[COMMIT_LEN..].copy_from_slice(&s.ct);
    n
}

/// Opens. Writes the plaintext to `out` and returns its length, or -1 for `Error::Decrypt`.
/// `commit`, `nonce` and `ct` carry explicit lengths so that malformed inputs can be tested.
///
/// # Safety
/// `key` → 32 B; every other pointer → its length; `out` → at least `ct_len` B.
#[no_mangle]
pub unsafe extern "C" fn f03e_open(
    key: *const u8,
    aad: *const u8,
    aad_len: usize,
    commit: *const u8,
    commit_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ct: *const u8,
    ct_len: usize,
    out: *mut u8,
) -> i32 {
    // SAFETY: lengths as documented; guaranteed by the harness.
    let (key, aad, commit, nonce, ct) = unsafe {
        (
            &*key.cast::<[u8; KEY_LEN]>(),
            slice::from_raw_parts(aad, aad_len),
            slice::from_raw_parts(commit, commit_len),
            slice::from_raw_parts(nonce, nonce_len),
            slice::from_raw_parts(ct, ct_len),
        )
    };
    match open(key, aad, commit, nonce, ct) {
        Ok(p) => {
            // SAFETY: plaintext is shorter than ct, `out` has ct_len bytes.
            unsafe { slice::from_raw_parts_mut(out, p.len()) }.copy_from_slice(&p);
            p.len() as i32
        }
        Err(_) => -1,
    }
}
