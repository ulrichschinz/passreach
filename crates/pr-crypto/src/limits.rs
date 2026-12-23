// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Plaintext bounds per sealed structure of suite 0 (SCR-07 items 3 and 4).
//!
//! [`crate::aead_seal`] / [`crate::aead_open`] accept plaintexts up to
//! [`crate::MAX_PLAINTEXT_LEN`] (64 MiB, needed by `LocalSealed`), and
//! [`crate::seal_to`] / [`crate::open_from`] up to
//! [`crate::MAX_SEAL_TO_PLAINTEXT_LEN`] (the CDDL cap of `SealedTo`). Each
//! structure that carries a sealed value has a much smaller bound in
//! `spec/cddl/`. A caller that opens a structure passes its bound to
//! [`crate::aead_open_bounded`] or [`crate::open_from_bounded`], so an
//! oversized ciphertext is refused before any key derivation, also when the
//! caller did not go through `pr-format`'s decoder.

/// A sealed 32-byte key (`sealed-key`: `wrapped_item_key`, every
/// `sealed_urk`): ct 48 bytes.
pub const SEALED_KEY: usize = 32;
/// `sealed_body`: `pad(enc(ItemBody))` ≤ 272 KiB (protocol §2.4): ct ≤ 278 544.
pub const SEALED_BODY: usize = 278_528;
/// `KeyEnvelope.sealed_identity`: `enc(IdentityKeys)` with up to 4999 vault
/// roots (SCR-22), 167 to 170 135 bytes: ct 183 to 170 151.
pub const IDENTITY_KEYS: usize = 170_135;
/// The generic CDDL `AeadSealed` (`ct` ≤ 278 544); no structure carries it
/// unbounded any more (SCR-08: the pairing payload has its own bound).
pub const AEAD_SEALED: usize = 278_528;
/// The sealed `enc(PairingPayload)` of a pairing hand-over
/// (`sealed-pairing-payload`, protocol §2.4): at most 62 625 bytes, ct ≤ 62 641.
pub const PAIRING_PAYLOAD: usize = 62_625;
/// One attachment chunk of `pad(file)` (protocol §6.8): 64 KiB, ct ≤ 65 552.
pub const ATTACHMENT_CHUNK: usize = 65_536;
/// `LocalSealed` (local index, device keys, rekey-pending): 64 MiB.
pub const LOCAL_SEALED: usize = 64 * 1024 * 1024;
/// `seal_to` of `enc(RekeyGrant)` (protocol §8.2): 100–104 bytes.
pub const REKEY_GRANT: usize = 104;
/// `seal_to` of a vault key `VK` (protocol §12): 32 bytes.
pub const VAULT_KEY: usize = 32;

/// Each bound is derived again from the CDDL sizes it comes from, so an
/// off-by-one in a constant fails here (C-01 critique round 2, m2).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AEAD_OVERHEAD, MAX_PAD_INPUT_LEN, MAX_PLAINTEXT_LEN, MAX_SEAL_TO_PLAINTEXT_LEN,
        SYMMETRIC_KEY_LEN, TAG_LEN, padded_len,
    };

    /// Length of a CBOR head for major type argument `n` (RFC 8949 §3).
    fn head(n: usize) -> usize {
        match n {
            0..=23 => 1,
            24..=0xff => 2,
            0x100..=0xffff => 3,
            0x1_0000..=0xffff_ffff => 5,
            _ => 9,
        }
    }
    fn bstr(n: usize) -> usize {
        head(n) + n
    }
    fn text(s: &str) -> usize {
        head(s.len()) + s.len()
    }

    #[test]
    fn bounds_match_the_cddl() {
        // spec/cddl/00-common.cddl: sealed-key = [hash32, nonce24, bstr .size 48].
        assert_eq!(SEALED_KEY + TAG_LEN, 48);
        assert_eq!(SEALED_KEY, SYMMETRIC_KEY_LEN);
        // sealed-body / AeadSealed: ct .size (..278544); protocol §2.4: the
        // padded body of an at most 256 KiB enc(ItemBody).
        assert_eq!(SEALED_BODY + TAG_LEN, 278_544);
        assert_eq!(padded_len(MAX_PAD_INPUT_LEN), Some(SEALED_BODY));
        assert_eq!(AEAD_SEALED + TAG_LEN, 278_544);
        // 10-account.cddl: sealed_identity ct .size (183..170151), and
        // enc(IdentityKeys) = [suite, "identity-keys", sig-priv (80),
        // kem-priv (32), key32, [*4999 key32]].
        assert_eq!(IDENTITY_KEYS + TAG_LEN, 170_151);
        let identity = |roots: usize| {
            head(6)
                + 1
                + text("identity-keys")
                + bstr(80)
                + bstr(32)
                + bstr(32)
                + head(roots)
                + roots * bstr(32)
        };
        assert_eq!(
            (identity(0) + TAG_LEN, identity(4999)),
            (183, IDENTITY_KEYS)
        );
        // Two entries per rotation after genesis: no chain has more.
        assert_eq!((10_000 - 1) / 2, 4999);
        // 10-account.cddl: RekeyGrant = [suite, "rekey-grant", account-id,
        // epoch: u32, urk: key32, ask: key32]; the largest epoch head is 5 bytes.
        let grant = |epoch_len: usize| {
            head(6) + 1 + text("rekey-grant") + bstr(16) + epoch_len + bstr(32) + bstr(32)
        };
        assert_eq!((grant(1), grant(5)), (100, 104));
        assert_eq!(REKEY_GRANT, grant(5));
        const { assert!(REKEY_GRANT <= MAX_SEAL_TO_PLAINTEXT_LEN) };
        // Protocol §6.8 and 70-api.cddl: chunks of 64 KiB; the largest blob is
        // 100 MiB padded to 16 KiB steps, 104 873 984 bytes in 1601 chunks,
        // blob-size-range up to 104 989 256 with 72 bytes per chunk.
        assert_eq!(ATTACHMENT_CHUNK, 64 * 1024);
        let largest = 1600 * ATTACHMENT_CHUNK + 16 * 1024;
        assert_eq!(largest, 104_873_984);
        assert_eq!(largest + 1601 * AEAD_OVERHEAD, 104_989_256);
        // 00-common.cddl: sealed-pairing-payload ct .size (173..62641);
        // 40-pairing-session.cddl: PairingPayload = [suite, "pairing-payload",
        // account-id, urk: key32, ask: key32, ChainHead [seq ≤ 9999, hash32],
        // vault-heads (≤ 1024 entries id16 => [counter: uint, hash32]),
        // device-id], at its largest with 8-byte counters.
        assert_eq!(PAIRING_PAYLOAD + TAG_LEN, 62_641);
        let chain_head = head(2) + 3 + bstr(32);
        let vault_head = head(2) + 9 + bstr(32);
        let heads = head(1024) + 1024 * (bstr(16) + vault_head);
        let payload = head(8)
            + 1
            + text("pairing-payload")
            + bstr(16)
            + bstr(32)
            + bstr(32)
            + chain_head
            + heads
            + bstr(16);
        assert_eq!(PAIRING_PAYLOAD, payload);
        const { assert!(PAIRING_PAYLOAD <= AEAD_SEALED) };
        // protocol §12: the vault key VK, a 32-byte key.
        assert_eq!(VAULT_KEY, SYMMETRIC_KEY_LEN);
        // LocalSealed is the generic AEAD cap.
        assert_eq!(LOCAL_SEALED, MAX_PLAINTEXT_LEN);
    }
}
