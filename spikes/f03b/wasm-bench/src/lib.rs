//! Raw C-ABI shim around the F-03b glue crate for measuring in WebAssembly.
//! No wasm-bindgen: the host passes pointers into linear memory and provides
//! `env.random_fill(ptr, len) -> i32` (0 = ok) as the CSPRNG.
//!
//! Spike-only code. The `unsafe` here is the FFI boundary; the glue crate
//! itself is `#![forbid(unsafe_code)]`.
#![allow(clippy::missing_safety_doc)]

#[cfg(any(feature = "sign", feature = "verify"))]
use f03b_composite_sig as cs;

#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
}

#[cfg(any(feature = "sign", feature = "verify"))]
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(ptr, len) }
    }
}

#[cfg(feature = "sign")]
mod sign {
    use super::{bytes, cs};

    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        fn random_fill(ptr: *mut u8, len: usize) -> i32;
    }

    struct HostRng;
    #[derive(Debug)]
    struct HostRngError;
    impl core::fmt::Display for HostRngError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("host RNG failed")
        }
    }
    impl core::error::Error for HostRngError {}
    impl rand_core::TryRng for HostRng {
        type Error = HostRngError;
        fn try_next_u32(&mut self) -> Result<u32, HostRngError> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, HostRngError> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), HostRngError> {
            if unsafe { random_fill(dst.as_mut_ptr(), dst.len()) } == 0 {
                Ok(())
            } else {
                Err(HostRngError)
            }
        }
    }
    impl rand_core::TryCryptoRng for HostRng {}

    fn boxed(k: Result<cs::SigningKey, cs::Error>) -> *mut cs::SigningKey {
        match k {
            Ok(k) => Box::into_raw(Box::new(k)),
            Err(_) => core::ptr::null_mut(),
        }
    }

    /// `seeds` = ML-DSA seed (32) ‖ P-384 seed (48).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sk_new(seeds: *const u8) -> *mut cs::SigningKey {
        let s = unsafe { bytes(seeds, 80) };
        let (Ok(m), Ok(e)) = (s[..32].try_into(), s[32..].try_into()) else {
            return core::ptr::null_mut();
        };
        boxed(cs::SigningKey::from_seeds(m, e))
    }

    /// RFC 10073 private key encoding (96 bytes).
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sk_from_rfc(sk: *const u8, len: usize) -> *mut cs::SigningKey {
        boxed(cs::SigningKey::from_rfc_private_key(unsafe {
            bytes(sk, len)
        }))
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sk_free(k: *mut cs::SigningKey) {
        if !k.is_null() {
            drop(unsafe { Box::from_raw(k) });
        }
    }

    /// Writes the 2689-byte public key to `out`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sk_public(k: *const cs::SigningKey, out: *mut u8) {
        let pk = unsafe { &*k }.verifying_key().as_bytes();
        unsafe { core::ptr::copy_nonoverlapping(pk.as_ptr(), out, pk.len()) };
    }

    unsafe fn put(sig: Result<Vec<u8>, cs::Error>, out: *mut u8) -> usize {
        match sig {
            Ok(s) => {
                unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), out, s.len()) };
                s.len()
            }
            Err(_) => 0,
        }
    }

    /// PassReach sign. `out` must have room for 4731 bytes. Returns the length, 0 on error.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sk_sign(
        k: *const cs::SigningKey,
        label: *const u8,
        label_len: usize,
        msg: *const u8,
        msg_len: usize,
        out: *mut u8,
    ) -> usize {
        let (label, msg) = unsafe { (bytes(label, label_len), bytes(msg, msg_len)) };
        unsafe { put((*k).sign(label, msg, &mut HostRng), out) }
    }

    /// RFC 10073 sign with explicit ctx.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn sk_sign_rfc(
        k: *const cs::SigningKey,
        m: *const u8,
        m_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        out: *mut u8,
    ) -> usize {
        let (m, ctx) = unsafe { (bytes(m, m_len), bytes(ctx, ctx_len)) };
        unsafe { put((*k).sign_rfc(&[m], ctx, &mut HostRng), out) }
    }
}

#[cfg(feature = "verify")]
mod verify {
    use super::{bytes, cs};

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn vk_new(pk: *const u8, len: usize) -> *mut cs::VerifyingKey {
        match cs::VerifyingKey::from_bytes(unsafe { bytes(pk, len) }) {
            Ok(k) => Box::into_raw(Box::new(k)),
            Err(_) => core::ptr::null_mut(),
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn vk_free(k: *mut cs::VerifyingKey) {
        if !k.is_null() {
            drop(unsafe { Box::from_raw(k) });
        }
    }

    /// Writes the 16-byte key_id to `out`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn vk_key_id(k: *const cs::VerifyingKey, out: *mut u8) {
        let id = unsafe { &*k }.key_id();
        unsafe { core::ptr::copy_nonoverlapping(id.as_ptr(), out, id.len()) };
    }

    /// PassReach verify. 1 = valid, 0 = invalid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn vk_verify(
        k: *const cs::VerifyingKey,
        label: *const u8,
        label_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> i32 {
        let (label, msg, sig) = unsafe {
            (
                bytes(label, label_len),
                bytes(msg, msg_len),
                bytes(sig, sig_len),
            )
        };
        unsafe { &*k }.verify(label, msg, sig).is_ok() as i32
    }

    /// RFC 10073 verify with explicit ctx. `low_s_only` != 0 applies the PassReach low-S rule.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn vk_verify_rfc(
        k: *const cs::VerifyingKey,
        m: *const u8,
        m_len: usize,
        ctx: *const u8,
        ctx_len: usize,
        sig: *const u8,
        sig_len: usize,
        low_s_only: i32,
    ) -> i32 {
        let (m, ctx, sig) = unsafe { (bytes(m, m_len), bytes(ctx, ctx_len), bytes(sig, sig_len)) };
        let policy = if low_s_only != 0 {
            cs::SPolicy::LowOnly
        } else {
            cs::SPolicy::Any
        };
        unsafe { &*k }.verify_rfc(&[m], ctx, sig, policy).is_ok() as i32
    }
}
