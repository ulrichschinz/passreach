//! Test support. Not for production use.

use core::convert::Infallible;
use hpke::rand_core::{TryCryptoRng, TryRng};

/// An "RNG" that hands out a fixed byte string, front to back.
///
/// Used to drive the derandomised encapsulation of the drafts
/// (`EncapsDerand(ek, randomness)`) through APIs that take an RNG.
/// **Panics** when more bytes are requested than were supplied.
pub struct FixedRng<'a> {
    bytes: &'a [u8],
}

impl<'a> FixedRng<'a> {
    /// Creates the RNG over `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Number of bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.bytes.len()
    }
}

impl TryRng for FixedRng<'_> {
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
        assert!(dst.len() <= self.bytes.len(), "FixedRng: out of bytes");
        let (head, tail) = self.bytes.split_at(dst.len());
        dst.copy_from_slice(head);
        self.bytes = tail;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng<'_> {}
