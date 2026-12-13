// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A one-shot RNG that hands out exactly the bytes drawn for one operation.
//!
//! The crate draws all randomness of an operation up front with
//! [`crate::rng::fill`] (so that an OS failure is an error, not a panic) and
//! passes it to `ml-dsa` and `hpke`, which want an RNG object, through this
//! type. Asking for more bytes than were drawn never repeats or invents
//! randomness: the request is filled with zeros and [`FixedRng::overrun`]
//! turns true, and every caller checks it and discards the result.

use rand_core::{Infallible, TryCryptoRng, TryRng};
use zeroize::Zeroize;

/// Serves `N` fixed bytes, then reports an overrun.
pub(crate) struct FixedRng<const N: usize> {
    buf: [u8; N],
    pos: usize,
    overrun: bool,
}

impl<const N: usize> FixedRng<N> {
    /// Takes the bytes by reference; the copy inside is wiped on drop.
    pub(crate) fn new(bytes: &[u8; N]) -> Self {
        Self {
            buf: *bytes,
            pos: 0,
            overrun: false,
        }
    }

    /// True if more bytes were requested than were drawn.
    #[cfg(test)]
    pub(crate) fn overrun(&self) -> bool {
        self.overrun
    }

    /// True if every byte was handed out and nothing more was asked for.
    pub(crate) fn exactly_used(&self) -> bool {
        !self.overrun && self.pos == N
    }
}

impl<const N: usize> Drop for FixedRng<N> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl<const N: usize> TryRng for FixedRng<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.pos.saturating_add(dst.len());
        match self.buf.get(self.pos..end) {
            Some(src) => {
                dst.copy_from_slice(src);
                self.pos = end;
            }
            None => {
                dst.fill(0);
                self.pos = N;
                self.overrun = true;
            }
        }
        #[cfg(test)]
        match crate::fault::take_fixed_rng() {
            Some(crate::fault::FixedRngFault::Short) => self.pos = self.pos.saturating_sub(1),
            Some(crate::fault::FixedRngFault::Over) => self.overrun = true,
            None => {}
        }
        Ok(())
    }
}

impl<const N: usize> TryCryptoRng for FixedRng<N> {}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::Rng;

    #[test]
    fn hands_out_exactly_once() {
        let mut r = FixedRng::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(r.next_u32(), u32::from_le_bytes([1, 2, 3, 4]));
        assert_eq!(
            r.next_u64(),
            u64::from_le_bytes([5, 6, 7, 8, 9, 10, 11, 12])
        );
        assert!(r.exactly_used());
        let mut b = [7u8; 2];
        r.fill_bytes(&mut b);
        assert_eq!(b, [0, 0]);
        assert!(r.overrun());
        assert!(!r.exactly_used());
    }

    #[test]
    fn partial_use_is_not_exact() {
        let mut r = FixedRng::new(&[9u8; 4]);
        let mut b = [0u8; 3];
        r.fill_bytes(&mut b);
        assert!(!r.overrun());
        assert!(!r.exactly_used());
    }
}
