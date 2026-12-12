// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Argon2id in a separate, discardable WASM instance (ADR 0304, ADR 0544).
//!
//! The module exports only integer functions, so that the host
//! (`host/kdf-host.mjs`) can drive a fresh `WebAssembly.Instance` directly,
//! without wasm-bindgen's JavaScript glue (which keeps one instance per
//! page) and without heap allocations for the inputs:
//!
//! 0. the host calls [`kdf_prepare`], which checks the parameters and
//!    grows the linear memory to what the derivation needs (allocating and
//!    freeing the block memory), so that no `memory.grow` happens while the
//!    password is in memory: a grow may move the buffer, and the engine
//!    would free the old copy without wiping it;
//! 1. the host writes the password into [`kdf_password_ptr`] (at most
//!    [`MAX_PASSWORD_LEN`] bytes) and the 32-byte salt into
//!    [`kdf_salt_ptr`];
//! 2. [`kdf_derive`] runs `argon2id_into`, writes 32 bytes to
//!    [`kdf_output_ptr`], wipes the password buffer and returns a status;
//! 3. the host copies the output, overwrites the whole linear memory
//!    (shadow stack, buffers, Argon2 blocks) with zeros and drops the
//!    instance.
//!
//! The buffers live in a static, so their addresses are fixed for the life
//! of the instance and lie above the stack in the stack-first layout that
//! `build.rs` requests and the host checks.

#![forbid(unsafe_code)]

use std::sync::{Mutex, MutexGuard};

use pr_crypto::{Error, KdfParams, argon2id_into};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::wasm_bindgen;
use zeroize::Zeroize;

/// Longest password the module accepts, in bytes of `UTF-8(NFKC(password))`.
pub const MAX_PASSWORD_LEN: usize = 4096;

/// [`kdf_derive`] succeeded; the output is at [`kdf_output_ptr`].
pub const STATUS_OK: u32 = 0;
/// The password length is above [`MAX_PASSWORD_LEN`].
pub const STATUS_INVALID_INPUT: u32 = 1;
/// The parameters are outside the allowed range (`KdfParams::new`).
pub const STATUS_KDF_PARAMS: u32 = 2;
/// The block memory could not be allocated: "out of memory", never "wrong
/// password" (ADR 0304).
pub const STATUS_OUT_OF_MEMORY: u32 = 3;
/// Any other failure.
pub const STATUS_ERROR: u32 = 4;

struct Io {
    password: [u8; MAX_PASSWORD_LEN],
    salt: [u8; 32],
    output: [u8; 32],
}

static IO: Mutex<Io> = Mutex::new(Io {
    password: [0; MAX_PASSWORD_LEN],
    salt: [0; 32],
    output: [0; 32],
});

fn io() -> MutexGuard<'static, Io> {
    // The module is single-threaded; a poisoned lock still holds valid bytes.
    IO.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn addr(p: *const u8) -> u32 {
    // wasm32 addresses fit in u32; 0 tells the host that something is wrong.
    u32::try_from(p.addr()).unwrap_or(0)
}

/// Address of the password buffer ([`MAX_PASSWORD_LEN`] bytes).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[must_use]
pub fn kdf_password_ptr() -> u32 {
    addr(io().password.as_ptr())
}

/// Capacity of the password buffer.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[must_use]
pub fn kdf_password_capacity() -> u32 {
    u32::try_from(MAX_PASSWORD_LEN).unwrap_or(0)
}

/// Address of the 32-byte salt buffer.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[must_use]
pub fn kdf_salt_ptr() -> u32 {
    addr(io().salt.as_ptr())
}

/// Address of the 32-byte output buffer.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[must_use]
pub fn kdf_output_ptr() -> u32 {
    addr(io().output.as_ptr())
}

/// Checks the parameters and grows the linear memory for a derivation with
/// `m_kib` KiB before any password is written: allocates the Argon2 block
/// memory plus a margin and frees it again. The allocator keeps the freed
/// memory (WASM memory never shrinks), so [`kdf_derive`] then runs without
/// `memory.grow`; the host checks that. Returns a `STATUS_*` value.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[must_use]
pub fn kdf_prepare(m_kib: u32, t: u32) -> u32 {
    if KdfParams::new(m_kib, t, KdfParams::P).is_err() {
        return STATUS_KDF_PARAMS;
    }
    let Some(bytes) = usize::try_from(m_kib)
        .ok()
        .and_then(|k| k.checked_mul(1024))
        .and_then(|b| b.checked_add(PREPARE_MARGIN))
    else {
        return STATUS_OUT_OF_MEMORY;
    };
    let mut v: Vec<u8> = Vec::new();
    if v.try_reserve_exact(bytes).is_err() {
        return STATUS_OUT_OF_MEMORY;
    }
    // Touch nothing: the pages are fresh zeros; dropping returns them to
    // the allocator's free memory.
    drop(v);
    STATUS_OK
}

/// Extra bytes [`kdf_prepare`] reserves beyond the block memory (the
/// allocator's bookkeeping and alignment).
const PREPARE_MARGIN: usize = 64 * 1024;

/// Runs Argon2id v1.3 (p = 1, 32-byte output) on the first `password_len`
/// bytes of the password buffer and the salt buffer, writes the output
/// buffer, and wipes the password buffer whatever the outcome. Returns a
/// `STATUS_*` value; on failure the output buffer is zero.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[must_use]
pub fn kdf_derive(password_len: u32, m_kib: u32, t: u32) -> u32 {
    let mut guard = io();
    let io = &mut *guard;
    let status = derive(io, password_len, m_kib, t);
    io.password.zeroize();
    if status != STATUS_OK {
        io.output.zeroize();
    }
    status
}

fn derive(io: &mut Io, password_len: u32, m_kib: u32, t: u32) -> u32 {
    let Some(password) = usize::try_from(password_len)
        .ok()
        .and_then(|n| io.password.get(..n))
    else {
        return STATUS_INVALID_INPUT;
    };
    let params = match KdfParams::new(m_kib, t, KdfParams::P) {
        Ok(p) => p,
        Err(_) => return STATUS_KDF_PARAMS,
    };
    match argon2id_into(password, &io.salt, &params, &mut io.output) {
        Ok(()) => STATUS_OK,
        Err(Error::OutOfMemory) => STATUS_OUT_OF_MEMORY,
        Err(Error::KdfParams) => STATUS_KDF_PARAMS,
        Err(_) => STATUS_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The buffers are one static; tests that use them take turns.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn run(password: &[u8], salt: [u8; 32], m: u32, t: u32) -> (u32, [u8; 32]) {
        {
            let mut g = io();
            g.password[..password.len()].copy_from_slice(password);
            g.salt = salt;
        }
        let len = u32::try_from(password.len()).unwrap();
        let status = kdf_derive(len, m, t);
        let g = io();
        assert!(g.password.iter().all(|b| *b == 0), "password buffer wiped");
        (status, g.output)
    }

    #[test]
    fn derives_like_pr_crypto_and_wipes_the_password() {
        let _s = serial();
        let salt = [5; 32];
        let (status, out) = run(b"493817", salt, 65_536, 3);
        assert_eq!(status, STATUS_OK);
        let want = pr_crypto::argon2id(b"493817", &salt, &KdfParams::PIN).unwrap();
        assert_eq!(&out, want.as_bytes());
    }

    #[test]
    fn statuses() {
        let _s = serial();
        assert_eq!(run(b"pw", [0; 32], 1024, 3).0, STATUS_KDF_PARAMS);
        assert_eq!(run(b"pw", [0; 32], 65_536, 2).0, STATUS_KDF_PARAMS);
        let too_long = kdf_password_capacity() + 1;
        assert_eq!(kdf_derive(too_long, 65_536, 3), STATUS_INVALID_INPUT);
        assert_eq!(io().output, [0; 32]);
    }

    #[test]
    fn prepare_checks_parameters() {
        assert_eq!(kdf_prepare(65_536, 3), STATUS_OK);
        assert_eq!(kdf_prepare(1024, 3), STATUS_KDF_PARAMS);
        assert_eq!(kdf_prepare(65_536, 2), STATUS_KDF_PARAMS);
    }

    #[test]
    fn addresses_fit_u32_or_are_zero() {
        assert_eq!(addr(core::ptr::without_provenance(0x1234)), 0x1234);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(addr(core::ptr::without_provenance(1 << 40)), 0);
        // Natively the statics usually lie above 4 GiB; the exports are for wasm32.
        let _ = (kdf_password_ptr(), kdf_salt_ptr(), kdf_output_ptr());
    }
}
