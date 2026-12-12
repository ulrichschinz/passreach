// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Randomness from the operating system's CSPRNG (`getrandom`).
//!
//! Every random value of the crate comes from [`fill`]: nonces, seeds,
//! signing and encapsulation randomness. A failure is reported as
//! [`Error::Rng`] and nothing is produced; there is no fallback.

use crate::Error;

/// Fills `buf` from the OS CSPRNG (`getrandom`; on `wasm32-unknown-unknown`
/// `crypto.getRandomValues`).
///
/// # Errors
/// [`Error::Rng`] if the OS generator fails.
pub fn random_bytes(buf: &mut [u8]) -> Result<(), Error> {
    fill(buf)
}

/// Crate-internal alias of [`random_bytes`]; a test build can make it fail.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), Error> {
    #[cfg(test)]
    if fail::active() {
        return Err(Error::Rng);
    }
    getrandom::fill(buf).map_err(|_| Error::Rng)
}

/// Test switch: makes [`fill`] fail on the current thread.
#[cfg(test)]
pub(crate) mod fail {
    use core::cell::Cell;
    std::thread_local! {
        static FAIL: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn active() -> bool {
        FAIL.with(Cell::get)
    }

    /// Runs `f` with a failing RNG.
    pub(crate) fn with_failing_rng<T>(f: impl FnOnce() -> T) -> T {
        FAIL.with(|c| c.set(true));
        let out = f();
        FAIL.with(|c| c.set(false));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_and_differs() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        random_bytes(&mut a).unwrap();
        random_bytes(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn failure_is_reported() {
        let mut a = [0u8; 8];
        assert_eq!(
            fail::with_failing_rng(|| random_bytes(&mut a)),
            Err(Error::Rng)
        );
        assert!(random_bytes(&mut a).is_ok());
    }
}
