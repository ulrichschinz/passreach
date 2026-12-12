// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Spike F-03d (K-04): Argon2id timings.
//!
//! Two implementations behind one shape of call:
//!
//! * [`rustcrypto`]: `argon2` 0.6 (RustCrypto), the candidate named in
//!   `docs/03` §2. With `wipe = true` it runs the way `pr-crypto` would:
//!   the caller owns the block memory and overwrites it afterwards, because
//!   `argon2` 0.6 does not zeroize its internally allocated blocks on drop.
//! * [`alternative`]: `rust-argon2` 3.0 (sru-systems), built without its
//!   thread pool, as the one other pure-Rust implementation that builds for
//!   `wasm32-unknown-unknown`.
//!
//! The `extern "C"` exports in `wasm` are what Node and the browser workers
//! call; the native benchmark (`examples/bench_native.rs`) calls the same
//! Rust functions directly.

pub mod rfc9106;

/// Argon2 variant, numbered like the RFC 9106 type field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// Argon2d (type 0).
    D,
    /// Argon2i (type 1).
    I,
    /// Argon2id (type 2).
    Id,
}

impl Variant {
    /// From the RFC 9106 type number.
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::D),
            1 => Some(Self::I),
            2 => Some(Self::Id),
            _ => None,
        }
    }
}

/// Inputs of one Argon2 v1.3 computation.
pub struct Input<'a> {
    pub variant: Variant,
    pub password: &'a [u8],
    pub salt: &'a [u8],
    pub secret: &'a [u8],
    pub ad: &'a [u8],
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Error without detail: the spike only needs "worked or not".
#[derive(Debug, PartialEq, Eq)]
pub struct Failed;

pub mod rustcrypto {
    use super::{Failed, Input, Variant};
    use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
    use zeroize::Zeroize;

    /// Argon2 with `argon2` 0.6. `wipe`: allocate the blocks here and
    /// overwrite them before freeing (production shape).
    pub fn hash(inp: &Input<'_>, out: &mut [u8], wipe: bool) -> Result<(), Failed> {
        let alg = match inp.variant {
            Variant::D => Algorithm::Argon2d,
            Variant::I => Algorithm::Argon2i,
            Variant::Id => Algorithm::Argon2id,
        };
        let mut pb = ParamsBuilder::new();
        pb.m_cost(inp.m_kib)
            .t_cost(inp.t)
            .p_cost(inp.p)
            .output_len(out.len());
        if !inp.ad.is_empty() {
            pb.data(AssociatedData::new(inp.ad).map_err(|_| Failed)?);
        }
        let params = pb.build().map_err(|_| Failed)?;
        let blocks = params.block_count();
        let ctx = if inp.secret.is_empty() {
            Argon2::new(alg, Version::V0x13, params)
        } else {
            Argon2::new_with_secret(inp.secret, alg, Version::V0x13, params).map_err(|_| Failed)?
        };
        if wipe {
            let mut mem: Vec<Block> = Vec::new();
            mem.try_reserve_exact(blocks).map_err(|_| Failed)?;
            mem.resize(blocks, Block::new());
            let r = ctx.hash_password_into_with_memory(inp.password, inp.salt, out, &mut mem[..]);
            for b in mem.iter_mut() {
                b.zeroize();
            }
            r.map_err(|_| Failed)
        } else {
            ctx.hash_password_into(inp.password, inp.salt, out)
                .map_err(|_| Failed)
        }
    }
}

pub mod alternative {
    use super::{Failed, Input, Variant};
    use argon2_alt::{Config, ThreadMode, Variant as V, Version};

    /// Argon2 with `rust-argon2` 3.0 (sequential, no threads).
    pub fn hash(inp: &Input<'_>, out: &mut [u8]) -> Result<(), Failed> {
        let cfg = Config {
            ad: inp.ad,
            hash_length: u32::try_from(out.len()).map_err(|_| Failed)?,
            lanes: inp.p,
            mem_cost: inp.m_kib,
            secret: inp.secret,
            thread_mode: ThreadMode::Sequential,
            time_cost: inp.t,
            variant: match inp.variant {
                Variant::D => V::Argon2d,
                Variant::I => V::Argon2i,
                Variant::Id => V::Argon2id,
            },
            version: Version::Version13,
        };
        let tag = argon2_alt::hash_raw(inp.password, inp.salt, &cfg).map_err(|_| Failed)?;
        if tag.len() != out.len() {
            return Err(Failed);
        }
        out.copy_from_slice(&tag);
        Ok(())
    }
}

type HashInto<'a> = dyn Fn(&mut [u8]) -> Result<(), Failed> + 'a;

/// Runs every RFC 9106 §5 vector through both implementations (and
/// `argon2` 0.6 in both memory modes). Bit `3*i + k` is set when vector `i`
/// passed with implementation `k` (0 = RustCrypto, 1 = RustCrypto wiped,
/// 2 = rust-argon2). All nine bits set = all passed.
pub fn rfc9106_selftest() -> u32 {
    let mut bits = 0u32;
    for (i, v) in rfc9106::VECTORS.iter().enumerate() {
        let inp = v.input();
        let mut out = [0u8; 32];
        let checks: [&HashInto<'_>; 3] = [
            &|o| rustcrypto::hash(&inp, o, false),
            &|o| rustcrypto::hash(&inp, o, true),
            &|o| alternative::hash(&inp, o),
        ];
        for (k, f) in checks.iter().enumerate() {
            out.fill(0);
            if f(&mut out).is_ok() && out == v.tag {
                bits |= 1 << (3 * i + k);
            }
        }
    }
    bits
}

/// The value [`rfc9106_selftest`] returns when everything passed.
pub const RFC9106_ALL_PASSED: u32 = (1 << (3 * rfc9106::VECTORS.len())) - 1;

#[cfg(target_arch = "wasm32")]
mod wasm {
    //! Raw exports for the JS harnesses. Pointers come from `buf_alloc`.
    use super::{Input, Variant, alternative, rustcrypto};

    #[unsafe(no_mangle)]
    pub extern "C" fn buf_alloc(len: usize) -> *mut u8 {
        let mut v = vec![0u8; len.max(1)].into_boxed_slice();
        let p = v.as_mut_ptr();
        core::mem::forget(v);
        p
    }

    /// # Safety
    /// `p`/`len` must come from one `buf_alloc` call.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn buf_free(p: *mut u8, len: usize) {
        // SAFETY: caller contract above.
        drop(unsafe { Box::from_raw(core::ptr::slice_from_raw_parts_mut(p, len.max(1))) });
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn rfc9106_selftest() -> u32 {
        super::rfc9106_selftest()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn rfc9106_all_passed() -> u32 {
        super::RFC9106_ALL_PASSED
    }

    /// `implementation`: 0 = RustCrypto, 1 = RustCrypto wiped, 2 = rust-argon2.
    /// `bufs` points to 5 (ptr, len) pairs of u32: password, salt, secret,
    /// ad, out. Returns 0 on success.
    ///
    /// # Safety
    /// Every (ptr, len) pair must describe memory from `buf_alloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn argon2_hash(
        implementation: u32,
        variant: u32,
        m_kib: u32,
        t: u32,
        p: u32,
        bufs: *const u32,
    ) -> i32 {
        // SAFETY: caller contract above; `bufs` holds 10 u32 values.
        let b = unsafe { core::slice::from_raw_parts(bufs, 10) };
        // SAFETY: each pair describes a live buffer from `buf_alloc`.
        let s = |i: usize| unsafe {
            core::slice::from_raw_parts(b[2 * i] as usize as *const u8, b[2 * i + 1] as usize)
        };
        // SAFETY: as above; `out` does not overlap the inputs.
        let out =
            unsafe { core::slice::from_raw_parts_mut(b[8] as usize as *mut u8, b[9] as usize) };
        let Some(variant) = Variant::from_u32(variant) else {
            return -2;
        };
        let inp = Input {
            variant,
            password: s(0),
            salt: s(1),
            secret: s(2),
            ad: s(3),
            m_kib,
            t,
            p,
        };
        let r = match implementation {
            0 => rustcrypto::hash(&inp, out, false),
            1 => rustcrypto::hash(&inp, out, true),
            2 => alternative::hash(&inp, out),
            _ => return -3,
        };
        if r.is_ok() { 0 } else { -1 }
    }
}

/// Fixed input of every timing run (native and WASM), so the tags can be
/// compared byte for byte across environments.
pub mod bench_input {
    pub const PASSWORD: &[u8] = b"correct horse battery staple";
    /// 32-byte salt as in `docs/03` §3.2: 0x00, 0x01, ..., 0x1f.
    pub const SALT: [u8; 32] = {
        let mut s = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            s[i] = i as u8;
            i += 1;
        }
        s
    };
    pub const T: u32 = 3;
    pub const P: u32 = 1;
    pub const M_MIB: [u32; 3] = [64, 128, 256];
}
