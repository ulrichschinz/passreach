// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Sealing of local rows that must stay readable whatever happens to the
//! account (ADR 0720): under a key derived from this device's own private
//! KEM key. A rotation re-seals the device keys and leaves them as they
//! are, so the rows open before, during and after it. The device keys exist
//! only while the client is unlocked.

use pr_account::DeviceKeys;
use pr_crypto::{COMMIT_LEN, NONCE_LEN, SecretBytes, SymmetricKey};
use pr_format::Id16;

use super::internal;
use crate::ClientResult;

/// Version byte in front of every sealed row (1 was the unsealed page of
/// ADR 0680).
pub(super) const VERSION: u8 = 2;

/// Plaintexts are zero-padded to a multiple of this, so a row does not
/// tell the exact length of what is in it.
const PAD: usize = 1024;

fn key(device: &DeviceKeys) -> ClientResult<SymmetricKey> {
    let mut out = [0u8; 32];
    // `device-keys` with a suffix no other use has: the label register of
    // the spec has no label of its own for this yet (ADR 0720).
    pr_crypto::hkdf(
        &device.kem.to_seed()[..],
        &[],
        pr_crypto::labels::DEVICE_KEYS,
        &[b"/local-outbox"],
        &mut out,
    )
    .map_err(internal)?;
    let k = SymmetricKey::from_bytes(&out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(k)
}

/// The `LocalSealedHeader` shape (`spec/cddl/50-local.cddl`) with purpose
/// `outbox`, followed by the row's version and place:
/// `[0, "local-sealed", account_id, "outbox", 2, place]`.
fn aad(account_id: &Id16, place: &[u8]) -> ClientResult<Vec<u8>> {
    let len = u8::try_from(place.len()).map_err(internal)?;
    let mut a = vec![0x86, 0x00, 0x6c];
    a.extend_from_slice(b"local-sealed");
    a.push(0x50);
    a.extend_from_slice(account_id);
    a.push(0x66);
    a.extend_from_slice(b"outbox");
    a.push(VERSION);
    a.extend_from_slice(&[0x58, len]);
    a.extend_from_slice(place);
    Ok(a)
}

/// Seals `plain` for the row at `place` (its key in the store).
pub(super) fn seal(
    device: &DeviceKeys,
    account_id: &Id16,
    place: &[u8],
    plain: &[u8],
) -> ClientResult<Vec<u8>> {
    let mut padded = zeroize::Zeroizing::new(vec![0u8; plain.len().next_multiple_of(PAD)]);
    padded[..plain.len()].copy_from_slice(plain);
    let s =
        pr_crypto::aead_seal(&key(device)?, &aad(account_id, place)?, &padded).map_err(internal)?;
    let mut out = vec![VERSION];
    out.extend_from_slice(&s.commit);
    out.extend_from_slice(&s.nonce);
    out.extend_from_slice(&s.ct);
    Ok(out)
}

/// Opens [`seal`]'s bytes; `None` if they are damaged, of another version,
/// of another row or of another device. The zero padding is still there.
pub(super) fn open(
    device: &DeviceKeys,
    account_id: &Id16,
    place: &[u8],
    bytes: &[u8],
) -> Option<SecretBytes> {
    let rest = bytes.strip_prefix(&[VERSION])?;
    let (commit, rest) = rest.split_at_checked(COMMIT_LEN)?;
    let (nonce, ct) = rest.split_at_checked(NONCE_LEN)?;
    pr_crypto::aead_open(
        &key(device).ok()?,
        &aad(account_id, place).ok()?,
        commit,
        nonce,
        ct,
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_opens_only_in_its_place_and_on_its_device() {
        let (d, other) = (
            DeviceKeys::generate().unwrap(),
            DeviceKeys::generate().unwrap(),
        );
        let acc = [3; 16];
        let mut sealed = seal(&d, &acc, b"row-1", b"secret").unwrap();
        let open_len = |s: &[u8]| open(&d, &acc, b"row-1", s).map(|p| p.expose().len());
        assert_eq!(open_len(&sealed), Some(PAD));
        assert!(
            open(&d, &acc, b"row-1", &sealed)
                .unwrap()
                .expose()
                .starts_with(b"secret\0")
        );
        assert!(open(&d, &acc, b"row-2", &sealed).is_none());
        assert!(open(&d, &[4; 16], b"row-1", &sealed).is_none());
        assert!(open(&other, &acc, b"row-1", &sealed).is_none());
        assert!(open(&d, &acc, b"row-1", &sealed[..40]).is_none());
        sealed[0] = 3;
        assert_eq!(open_len(&sealed), None);
    }
}
