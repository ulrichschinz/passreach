// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Test-only fault injection for the defence-in-depth paths no honest input
//! reaches (C-01 critique round 2, m4): a signature corrupted before its
//! self-check (a fault attack), a dependency that draws fewer or more
//! random bytes than the crate drew, and KEM seeds whose P-384 part is
//! invalid (probability 2^-190 per seed). Every switch is per thread and
//! one-shot or counted, so parallel tests do not see each other's faults.
//! This module exists only in `cfg(test)` builds.

use core::cell::Cell;

/// How [`crate::fixed_rng::FixedRng`] misbehaves on its next request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FixedRngFault {
    /// The request is served, but one byte counts as not drawn (as if the
    /// dependency had asked for one byte less than the crate drew).
    Short,
    /// The request is served and then reported as an overrun (as if the
    /// dependency had asked for more).
    Over,
}

std::thread_local! {
    static FIXED_RNG: Cell<Option<FixedRngFault>> = const { Cell::new(None) };
    static CORRUPT_SIGNATURE: Cell<bool> = const { Cell::new(false) };
    static REJECT_KEM_SEEDS: Cell<usize> = const { Cell::new(0) };
}

/// The pending `FixedRng` fault, consumed by the first request.
pub(crate) fn take_fixed_rng() -> Option<FixedRngFault> {
    FIXED_RNG.with(Cell::take)
}

/// True once after [`with_corrupt_signature`] armed it.
pub(crate) fn take_corrupt_signature() -> bool {
    CORRUPT_SIGNATURE.with(Cell::take)
}

/// True while seeds are still to be rejected; counts one down.
pub(crate) fn take_kem_seed_reject() -> bool {
    REJECT_KEM_SEEDS.with(|c| {
        let n = c.get();
        c.set(n.saturating_sub(1));
        n > 0
    })
}

/// Runs `f` with the next `FixedRng` request disturbed by `fault`.
pub(crate) fn with_fixed_rng_fault<T>(fault: FixedRngFault, f: impl FnOnce() -> T) -> T {
    FIXED_RNG.with(|c| c.set(Some(fault)));
    let out = f();
    FIXED_RNG.with(|c| c.set(None));
    out
}

/// Runs `f` with the next signature corrupted before its self-check.
pub(crate) fn with_corrupt_signature<T>(f: impl FnOnce() -> T) -> T {
    CORRUPT_SIGNATURE.with(|c| c.set(true));
    let out = f();
    CORRUPT_SIGNATURE.with(|c| c.set(false));
    out
}

/// Runs `f` with the next `n` KEM seeds treated as invalid.
pub(crate) fn with_rejected_kem_seeds<T>(n: usize, f: impl FnOnce() -> T) -> T {
    REJECT_KEM_SEEDS.with(|c| c.set(n));
    let out = f();
    REJECT_KEM_SEEDS.with(|c| c.set(0));
    out
}
