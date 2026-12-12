// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Padding of item plaintext (`spec/protocol.md` §3.7; owned by `pr-crypto`
//! per ADR 0306).
//!
//! `pad(p)`: 4-byte big-endian `len(p)`, then `p`, then `0x00` bytes up to
//! the total length `T`:
//! - `len(p) + 4 ≤ 512` → `T = 512`;
//! - else, up to 16 KiB, the next power of two;
//! - above 16 KiB, the next multiple of 16 KiB.

use alloc::vec::Vec;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};

use zeroize::Zeroizing;

use crate::{Error, SecretBytes};

/// Largest input of [`pad`]: 256 KiB, the item plaintext limit
/// (`spec/protocol.md` §2.4). The largest padded size is then 272 KiB.
pub const MAX_PAD_INPUT_LEN: usize = 256 * 1024;

const PREFIX_LEN: usize = 4;
const SMALL_STEP: usize = 512;
const LARGE_STEP: usize = 16 * 1024;

/// The padded total length `T` for a plaintext of `len` bytes, or `None`
/// above [`MAX_PAD_INPUT_LEN`].
#[must_use]
pub fn padded_len(len: usize) -> Option<usize> {
    if len > MAX_PAD_INPUT_LEN {
        return None;
    }
    let total = len + PREFIX_LEN;
    Some(if total <= SMALL_STEP {
        SMALL_STEP
    } else if total <= LARGE_STEP {
        total.next_power_of_two()
    } else {
        total.div_ceil(LARGE_STEP) * LARGE_STEP
    })
}

/// `pad(p)` of `spec/protocol.md` §3.7.
///
/// # Errors
/// [`Error::InvalidInput`] if `plaintext` is longer than [`MAX_PAD_INPUT_LEN`];
/// [`Error::OutOfMemory`].
pub fn pad(plaintext: &[u8]) -> Result<SecretBytes, Error> {
    let total = padded_len(plaintext.len()).ok_or(Error::InvalidInput)?;
    let prefix = u32::try_from(plaintext.len()).map_err(|_| Error::InvalidInput)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| Error::OutOfMemory)?;
    out.extend_from_slice(&prefix.to_be_bytes());
    out.extend_from_slice(plaintext);
    out.resize(total, 0);
    Ok(SecretBytes::new(out))
}

/// `unpad` of `spec/protocol.md` §3.7: checks that the buffer is at least
/// the 4-byte prefix, that the prefix does not exceed the buffer, that the
/// buffer length is exactly the step for the prefix value, and that every
/// padding byte is `0x00`; returns the content.
///
/// Only the padded length `T` (the step) is public. Within one step the
/// exact content length is not: the padding check and the copy therefore
/// run over all `T − 4` bytes after the prefix, with a constant-time mask
/// for "content or padding", so `unpad`'s own time depends on `T` only, not
/// on the content length or the padding values. (What the caller does with
/// the content afterwards, e.g. decoding it, is outside this promise.)
///
/// # Errors
/// [`Error::InvalidInput`] for every violation.
pub fn unpad(padded: &[u8]) -> Result<SecretBytes, Error> {
    let (prefix, rest) = padded
        .split_first_chunk::<PREFIX_LEN>()
        .ok_or(Error::InvalidInput)?;
    let len = usize::try_from(u32::from_be_bytes(*prefix)).map_err(|_| Error::InvalidInput)?;
    if len > rest.len() || padded_len(len) != Some(padded.len()) {
        return Err(Error::InvalidInput);
    }
    // One pass over the whole rest: byte i is content if i < len. Content
    // bytes are copied, padding bytes must be zero and are copied as zero.
    // Zeroizing: wiped on every return path, spare capacity included.
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(rest.len())
        .map_err(|_| Error::OutOfMemory)?;
    let len64 = len as u64;
    let mut nonzero = Choice::from(0);
    for (i, b) in rest.iter().enumerate() {
        let is_content = (i as u64).ct_lt(&len64);
        nonzero |= !is_content & !b.ct_eq(&0);
        out.push(u8::conditional_select(&0, b, is_content));
    }
    if bool::from(nonzero) {
        return Err(Error::InvalidInput);
    }
    // Only zeros are cut off.
    out.truncate(len);
    Ok(SecretBytes::from_zeroizing(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn steps() {
        assert_eq!(padded_len(0), Some(512));
        assert_eq!(padded_len(508), Some(512));
        assert_eq!(padded_len(509), Some(1024));
        assert_eq!(padded_len(1020), Some(1024));
        assert_eq!(padded_len(1021), Some(2048));
        assert_eq!(padded_len(16380), Some(16384));
        assert_eq!(padded_len(16381), Some(32768));
        assert_eq!(padded_len(17000), Some(32768));
        assert_eq!(padded_len(32764), Some(32768));
        assert_eq!(padded_len(32765), Some(49152));
        assert_eq!(padded_len(MAX_PAD_INPUT_LEN), Some(278_528));
        assert_eq!(padded_len(MAX_PAD_INPUT_LEN + 1), None);
    }

    #[test]
    fn round_trip_every_small_length_and_steps() {
        for len in (0..2100).chain([16379, 16380, 16381, 16384, 40000, MAX_PAD_INPUT_LEN]) {
            let p = vec![0xa5u8; len];
            let padded = pad(&p).unwrap();
            assert_eq!(Some(padded.len()), padded_len(len));
            assert_eq!(unpad(padded.expose()).unwrap().expose(), &p[..]);
        }
        assert_eq!(
            pad(&vec![0; MAX_PAD_INPUT_LEN + 1]).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn rejections() {
        let good = pad(b"hello").unwrap();
        let g = good.expose();
        assert!(unpad(&g[..3]).is_err(), "truncated prefix");
        let mut nz = g.to_vec();
        nz[511] = 1;
        assert!(unpad(&nz).is_err(), "nonzero padding");
        let mut over = g.to_vec();
        over[..4].copy_from_slice(&600u32.to_be_bytes());
        assert!(unpad(&over).is_err(), "prefix exceeds buffer");
        assert!(unpad(&vec![0u8; 600]).is_err(), "not a step");
        let mut oversized = vec![0u8; 1024];
        oversized[3] = 10;
        assert!(unpad(&oversized).is_err(), "content fits a smaller step");
        let mut huge = vec![0u8; 512];
        huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(unpad(&huge).is_err(), "prefix above the item limit");
    }
}
