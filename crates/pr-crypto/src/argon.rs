// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Argon2id (RFC 9106, v1.3) with the parameters of ADR 0304.
//!
//! `pr-crypto` allocates the block memory itself, hands it to
//! `argon2::Argon2::hash_password_into_with_memory` and wipes every block
//! afterwards, also on error (`argon2` 0.6 frees its own allocation without
//! wiping it). An allocation failure is [`Error::OutOfMemory`], never a
//! wrong password (ADR 0304, Android gate item 4).
//!
//! # Host duties in WASM (ADR 0304, ADR 0544)
//!
//! Clearing the blocks does not clear the WASM shadow stack: about 2.4 KiB
//! of password-dependent data (BLAKE2b state, `H0`) stays below
//! `__stack_pointer`, and linear memory is never returned to the host. This
//! crate therefore keeps the KDF a pure function without global state, and
//! browsers run it only through `crates/pr-crypto/kdf-wasm`: a small module
//! linked stack-first, one fresh instance per derivation, whose host
//! (`kdf-wasm/host/kdf-host.mjs`) checks the layout before writing the
//! password, and afterwards overwrites the whole linear memory with zeros
//! and drops the instance. `just crypto-kdf-wasm` runs the acceptance test
//! against the real module, including the residue scan of `spikes/f03d`.
//! Copies of the password in JavaScript strings and the allocator's record
//! of the password length remain outside this control (ADR 0304 item 5).
//!
//! On `wasm32`, [`argon2id`] and [`argon2id_into`] exist only with the
//! Cargo feature `wasm-kdf`, which only `pr-crypto-kdf-wasm` (and the
//! vector harness) enables; `just crypto-feature-gate` checks that. So the
//! long-lived core instance (`pr-wasm`) cannot run the KDF by mistake
//! (C-01 critique round 1, major 3).

use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
use zeroize::Zeroize;
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
use zeroize::Zeroizing;

use crate::Error;
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
use crate::SymmetricKey;

/// Argon2id parameters, restricted to the range PassReach accepts.
///
/// `spec/protocol.md` §4.1 and ADR 0304: one fixed set for all accounts
/// ([`KdfParams::DEFAULT`]: m = 256 MiB, t = 3, p = 1), the PIN set
/// ([`KdfParams::PIN`]: m = 64 MiB, t = 3, p = 1), and a hard floor of
/// m ≥ 64 MiB, t ≥ 3. The schema range is m 64–256 MiB, t 3–16, p = 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl KdfParams {
    /// Lowest memory cost: 64 MiB.
    pub const MIN_M_KIB: u32 = 64 * 1024;
    /// Highest memory cost: 256 MiB.
    pub const MAX_M_KIB: u32 = 256 * 1024;
    /// Lowest number of passes.
    pub const MIN_T: u32 = 3;
    /// Highest number of passes.
    pub const MAX_T: u32 = 16;
    /// The only parallelism: extension workers have no threads.
    pub const P: u32 = 1;

    /// The parameter set of every account: m = 256 MiB, t = 3, p = 1 (ADR 0304).
    pub const DEFAULT: Self = Self {
        m_kib: Self::MAX_M_KIB,
        t: 3,
        p: 1,
    };
    /// PIN unlock in the extension: m = 64 MiB, t = 3, p = 1 (ADR 0304).
    pub const PIN: Self = Self {
        m_kib: Self::MIN_M_KIB,
        t: 3,
        p: 1,
    };

    /// Checks parameters read from an envelope against the allowed range.
    ///
    /// # Errors
    /// [`Error::KdfParams`] outside m 64–256 MiB, t 3–16, p = 1.
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, Error> {
        if !(Self::MIN_M_KIB..=Self::MAX_M_KIB).contains(&m_kib)
            || !(Self::MIN_T..=Self::MAX_T).contains(&t)
            || p != Self::P
        {
            return Err(Error::KdfParams);
        }
        Ok(Self { m_kib, t, p })
    }

    /// Memory cost in KiB.
    #[must_use]
    pub fn m_kib(&self) -> u32 {
        self.m_kib
    }

    /// Number of passes.
    #[must_use]
    pub fn t(&self) -> u32 {
        self.t
    }

    /// Parallelism (always 1).
    #[must_use]
    pub fn p(&self) -> u32 {
        self.p
    }
}

/// Argon2 variant (RFC 9106 type field). Only Argon2id is used by PassReach;
/// the others exist for the RFC 9106 vectors.
#[cfg_attr(
    not(feature = "test-vectors"),
    allow(dead_code, reason = "read by the test-vectors hazmat module")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variant {
    /// Argon2d.
    D,
    /// Argon2i.
    I,
    /// Argon2id.
    Id,
}

/// Argon2 v1.3 with caller-chosen everything, own block memory, wiped after use.
#[cfg_attr(
    all(
        target_arch = "wasm32",
        not(feature = "wasm-kdf"),
        not(feature = "test-vectors")
    ),
    allow(
        dead_code,
        reason = "Argon2id is gated on wasm32 behind `wasm-kdf` (ADR 0544)"
    )
)]
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the RFC 9106 input list; crate-internal"
)]
pub(crate) fn argon2_raw(
    variant: Variant,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    let alg = match variant {
        Variant::D => Algorithm::Argon2d,
        Variant::I => Algorithm::Argon2i,
        Variant::Id => Algorithm::Argon2id,
    };
    let mut pb = ParamsBuilder::new();
    pb.m_cost(m_kib).t_cost(t).p_cost(p).output_len(out.len());
    if !ad.is_empty() {
        pb.data(AssociatedData::new(ad).map_err(|_| Error::InvalidInput)?);
    }
    let params = pb.build().map_err(|_| Error::KdfParams)?;
    let blocks = params.block_count();
    let ctx = if secret.is_empty() {
        Argon2::new(alg, Version::V0x13, params)
    } else {
        Argon2::new_with_secret(secret, alg, Version::V0x13, params)
            .map_err(|_| Error::InvalidInput)?
    };
    let mut mem: Vec<Block> = Vec::new();
    mem.try_reserve_exact(blocks)
        .map_err(|_| Error::OutOfMemory)?;
    mem.resize(blocks, Block::new());
    let r = ctx.hash_password_into_with_memory(password, salt, out, &mut mem[..]);
    // Test hook: fail after the output was written, to check that callers
    // wipe it on error.
    #[cfg(test)]
    let r = if tests::FAIL_AFTER_HASH.with(core::cell::Cell::get) {
        Err(argon2::Error::MemoryTooLittle)
    } else {
        r
    };
    for b in &mut mem {
        b.zeroize();
    }
    r.map_err(|_| Error::InvalidInput)
}

/// Argon2id v1.3 into a caller-owned 32-byte buffer (`argon_out` of
/// `spec/protocol.md` §4.1).
///
/// `password` is `UTF-8(NFKC(password))`, normalised by the caller without
/// trimming. `salt` is the envelope's 32-byte random salt. The caller-owned
/// output lets a WASM host find and wipe it (see the module docs on host
/// duties).
///
/// # Errors
/// [`Error::OutOfMemory`] if the block memory cannot be allocated;
/// [`Error::InvalidInput`] if `password` is longer than 2^32 − 1 bytes.
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
pub fn argon2id_into(
    password: &[u8],
    salt: &[u8; 32],
    params: &KdfParams,
    out: &mut [u8; 32],
) -> Result<(), Error> {
    let r = argon2_raw(
        Variant::Id,
        password,
        salt,
        &[],
        &[],
        params.m_kib,
        params.t,
        params.p,
        out,
    );
    if r.is_err() {
        out.zeroize();
    }
    r
}

/// Argon2id v1.3: `argon_out = Argon2id(password, salt, m, t, p = 1, 32 B)`.
///
/// See [`argon2id_into`].
///
/// # Errors
/// As [`argon2id_into`].
#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
pub fn argon2id(
    password: &[u8],
    salt: &[u8; 32],
    params: &KdfParams,
) -> Result<SymmetricKey, Error> {
    let mut out = Zeroizing::new([0u8; 32]);
    argon2id_into(password, salt, params, &mut out)?;
    Ok(SymmetricKey::from_zeroizing(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    std::thread_local! {
        /// Makes `argon2_raw` fail after hashing (output already written).
        pub(crate) static FAIL_AFTER_HASH: Cell<bool> = const { Cell::new(false) };
    }

    #[test]
    fn output_is_wiped_on_error() {
        let salt = [3u8; 32];
        let mut out = [0xaau8; 32];
        FAIL_AFTER_HASH.with(|f| f.set(true));
        let r = argon2id_into(b"pw", &salt, &KdfParams::PIN, &mut out);
        FAIL_AFTER_HASH.with(|f| f.set(false));
        assert!(r.is_err());
        assert_eq!(out, [0u8; 32], "a failed derivation leaves no output bytes");
        // Without the hook the same call writes the real output.
        argon2id_into(b"pw", &salt, &KdfParams::PIN, &mut out).unwrap();
        assert_ne!(out, [0u8; 32]);
    }

    #[test]
    fn params_range() {
        assert_eq!(KdfParams::new(65536, 3, 1).unwrap(), KdfParams::PIN);
        assert_eq!(KdfParams::new(262_144, 3, 1).unwrap(), KdfParams::DEFAULT);
        assert!(KdfParams::new(131_072, 16, 1).is_ok());
        for (m, t, p) in [
            (65535, 3, 1),
            (262_145, 3, 1),
            (65536, 2, 1),
            (65536, 17, 1),
            (65536, 3, 2),
            (65536, 3, 0),
        ] {
            assert_eq!(KdfParams::new(m, t, p), Err(Error::KdfParams));
        }
        let d = KdfParams::DEFAULT;
        assert_eq!((d.m_kib(), d.t(), d.p()), (262_144, 3, 1));
    }

    #[test]
    fn raw_rejects_bad_parameters_without_panicking() {
        let mut out = [0u8; 32];
        // m below 8 blocks per lane, t = 0, p = 0, short salt, long ad.
        assert!(argon2_raw(Variant::Id, b"pw", &[0; 16], &[], &[], 1, 1, 1, &mut out).is_err());
        assert!(argon2_raw(Variant::Id, b"pw", &[0; 16], &[], &[], 64, 0, 1, &mut out).is_err());
        assert!(argon2_raw(Variant::Id, b"pw", &[0; 16], &[], &[], 64, 1, 0, &mut out).is_err());
        assert!(argon2_raw(Variant::Id, b"pw", &[0; 4], &[], &[], 64, 1, 1, &mut out).is_err());
        assert!(
            argon2_raw(
                Variant::Id,
                b"pw",
                &[0; 16],
                &[],
                &[0; 33],
                64,
                1,
                1,
                &mut out
            )
            .is_err()
        );
        assert!(
            argon2_raw(
                Variant::Id,
                b"pw",
                &[0; 16],
                &[1; 8],
                &[2; 4],
                64,
                1,
                1,
                &mut out
            )
            .is_ok()
        );
        assert!(argon2_raw(Variant::D, b"pw", &[0; 16], &[], &[], 64, 1, 1, &mut out).is_ok());
        assert!(argon2_raw(Variant::I, b"pw", &[0; 16], &[], &[], 64, 1, 1, &mut out).is_ok());
    }

    #[test]
    fn pin_parameters_derive_and_differ_by_password() {
        let salt = [7u8; 32];
        let a = argon2id(b"1234", &salt, &KdfParams::PIN).unwrap();
        let b = argon2id(b"1235", &salt, &KdfParams::PIN).unwrap();
        let a2 = argon2id(b"1234", &salt, &KdfParams::PIN).unwrap();
        assert!(a.ct_eq(&a2));
        assert!(!a.ct_eq(&b));
    }
}
