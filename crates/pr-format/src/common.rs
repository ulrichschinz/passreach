// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Common types of `spec/cddl/00-common.cddl`.

use crate::cbor::{Reader, Writer};
use crate::codec::{Codec, Schema, Secret, UintIn, repeated, string_max, sum};
use crate::error::DecodeError;
use crate::limits::{KEM_PUB, MAX_CHAIN_SEQ, MAX_ID_MAP_ENTRIES, SIG_PRIV, SIG_PUB};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// `id16`: a 16-byte random identifier (`account_id`, `vault_id`, …).
pub type Id16 = [u8; 16];
/// `hash32`: `H(x) = SHA-512(x)[0..32]`.
pub type Hash32 = [u8; 32];
/// `nonce24`.
pub type Nonce24 = [u8; 24];
/// `key32`: a 256-bit symmetric key or secret.
pub type Key32 = Secret<32>;
/// `sig-pub`: ML-DSA-87 public key ‖ uncompressed P-384 point.
pub type SigPub = [u8; SIG_PUB];
/// `sig-priv`: ML-DSA seed (32) ‖ P-384 scalar (48).
pub type SigPriv = Secret<SIG_PRIV>;
/// `kem-pub`: ML-KEM-1024 encapsulation key ‖ P-384 point.
pub type KemPub = [u8; KEM_PUB];
/// `kem-priv`: one 32-byte seed.
pub type KemPriv = Secret<32>;
/// `kem-ct`: the HPKE `enc` of MLKEM1024-P384.
pub type KemCt = [u8; KEM_PUB];

/// `chain-seq-any = uint .le 9999`.
pub(crate) type ChainSeqAny = UintIn<0, MAX_CHAIN_SEQ>;
/// `revision = uint .ge 1`.
pub(crate) type Revision = UintIn<1, { u64::MAX }>;

/// Output of `aead_seal`: `[commit: hash32, nonce: nonce24, ct: bstr .size (MIN..MAX)]`.
///
/// The spec names five size variants: [`AeadSealed`], [`SealedKey`],
/// [`SealedBody`], [`SealedIdentity`] and [`SealedLocal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed<const MIN: usize, const MAX: usize> {
    /// Key commitment tag.
    pub commit: Hash32,
    /// Random nonce.
    pub nonce: Nonce24,
    /// Ciphertext including the 16-byte tag.
    pub ct: Vec<u8>,
}

impl<const MIN: usize, const MAX: usize> Schema for Sealed<MIN, MAX> {
    const MAX: usize = sum(&[1, string_max(32), string_max(24), string_max(MAX)]);
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.array_exact(3)?;
        Ok(Self {
            commit: Schema::read(r)?,
            nonce: Schema::read(r)?,
            ct: crate::codec::Bytes::<MIN, MAX>::read_value(r)?,
        })
    }
    fn write(&self, w: &mut Writer) {
        w.array(3);
        w.bytes(&self.commit);
        w.bytes(&self.nonce);
        w.bytes(&self.ct);
    }
}

/// `AeadSealed`: any `aead_seal` output with a body-sized ciphertext.
pub type AeadSealed = Sealed<16, 278_544>;
/// `sealed-key`: a sealed 32-byte key (48-byte ciphertext).
pub type SealedKey = Sealed<48, 48>;
/// `sealed-body`: a sealed padded item body.
pub type SealedBody = Sealed<528, 278_544>;
/// The sealed `IdentityKeys` of a `KeyEnvelope`: 183 bytes of ciphertext
/// without a vault root, 170 151 with 4999 (SCR-22).
pub type SealedIdentity = Sealed<183, 170_151>;
/// The sealed plaintext of `LocalSealed` (up to a 64 MiB local index).
pub type SealedLocal = Sealed<16, 67_108_880>;
/// `sealed-pairing-payload`: the sealed `enc(PairingPayload)` of a pairing
/// hand-over, 157 … 62 625 bytes of plaintext (SCR-07 item 4).
pub type SealedPairingPayload = Sealed<173, 62_641>;

closed_array! {
    /// `seal_to` output: `[kem_ct, sealed]` (HPKE Base, `protocol.md` §3.3).
    pub struct SealedTo {
        /// HPKE `enc`.
        pub kem_ct: KemCt,
        /// HPKE ciphertext (plaintext and 16-byte tag).
        pub sealed: Vec<u8> as crate::codec::Bytes<16, 65_536>,
    }
}

closed_array! {
    /// `sealed-rekey-grant`: `seal_to` of `enc(RekeyGrant)`, 100 … 104 bytes
    /// of plaintext (SCR-07 item 3).
    pub struct SealedRekeyGrant {
        /// HPKE `enc`.
        pub kem_ct: KemCt,
        /// HPKE ciphertext (plaintext and 16-byte tag).
        pub sealed: Vec<u8> as crate::codec::Bytes<116, 120>,
    }
}

closed_array! {
    /// `sealed-vault-key`: `seal_to` of a 32-byte vault key (SCR-07 item 3).
    pub struct SealedVaultKey {
        /// HPKE `enc`.
        pub kem_ct: KemCt,
        /// HPKE ciphertext (plaintext and 16-byte tag).
        pub sealed: Vec<u8> as crate::codec::Bytes<48, 48>,
    }
}

text_enum! {
    /// `seal-label`: the label of a `seal_to` use.
    pub enum SealLabel {
        /// Rotation grant to a remaining device.
        Rekey = "passreach/v1/seal/rekey",
        /// Vault-key grant to a member.
        VaultKey = "passreach/v1/seal/vault-key",
    }
}

closed_array! {
    /// `SealInfo`: the HPKE `info` of `seal_to`.
    pub struct SealInfo: "seal-info" {
        /// Which `seal_to` use.
        pub label: SealLabel,
        /// `H(recipient kem_pub)` over all 1665 bytes.
        pub recipient_key_hash: Hash32,
        /// `account_id` (rekey) or `vault_id` (vault-key).
        pub scope: Id16,
        /// Epoch of the sealed key.
        pub epoch: u32 as crate::codec::U32,
    }
}

closed_array! {
    /// `VaultHead = [counter, commit_hash]`.
    pub struct VaultHead {
        /// Counter of the head commit.
        pub counter: u64,
        /// `H(embedded commit bytes)`.
        pub commit_hash: Hash32,
    }
}

closed_array! {
    /// `ChainHead = [seq, entry_hash]`.
    pub struct ChainHead {
        /// Sequence number of the head entry.
        pub seq: u64 as ChainSeqAny,
        /// `H(embedded entry bytes)`.
        pub entry_hash: Hash32,
    }
}

/// `vault-heads = { * bstr => VaultHead }`: vault id → head, keys 16-byte
/// ids in bytewise order, at most 1024 entries (`protocol.md` §2.1 rule 5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultHeads(pub BTreeMap<Id16, VaultHead>);

impl Schema for VaultHeads {
    const MAX: usize = repeated(
        MAX_ID_MAP_ENTRIES as usize,
        string_max(16).saturating_add(<VaultHead as Schema>::MAX),
    );
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let n = r.map()?;
        let mut m = BTreeMap::new();
        for _ in 0..n {
            let id = r.id_key()?;
            m.insert(id, Schema::read(r)?);
        }
        Ok(Self(m))
    }
    fn write(&self, w: &mut Writer) {
        // Equal-length byte-string keys sort bytewise like the ids.
        w.map(self.0.len());
        for (id, head) in &self.0 {
            w.bytes(id);
            head.write(w);
        }
    }
}
