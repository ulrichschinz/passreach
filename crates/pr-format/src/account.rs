// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Envelopes and the account chain (`spec/cddl/10-account.cddl`,
//! `protocol.md` §4–§5).

use crate::api::EmptyBody;
use crate::cbor::{Reader, Writer};
use crate::codec::{
    DeviceNameText, Embedded, KeyList, List, Schema, Signature, TextLen, U32, UintIn, head_len,
    largest, string_max, sum,
};
use crate::common::{
    Hash32, Id16, KemPriv, KemPub, Key32, SealedIdentity, SealedKey, SigPriv, SigPub, VaultHeads,
};
use crate::error::{DecodeError, Rule};
use crate::limits::{MAX_CHAIN_SEQ, MAX_VAULT_ROOTS};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// Argon2id parameters: `["argon2id-v13", m_kib, t, p: 1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB, 65 536 … 262 144.
    pub m_kib: u64,
    /// Iterations, 3 … 16.
    pub t: u64,
}

/// The algorithm name of `KdfParams`.
const KDF_ALG: &str = "argon2id-v13";

impl Schema for KdfParams {
    /// `["argon2id-v13", m_kib ≤ 262 144, t ≤ 16, 1]`.
    const MAX: usize = sum(&[
        1,
        string_max(KDF_ALG.len()),
        head_len(262_144),
        head_len(16),
        1,
    ]);
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.array_exact(4)?;
        if r.text()? != KDF_ALG {
            return Err(DecodeError::InvalidValue);
        }
        let m_kib = <UintIn<65_536, 262_144> as crate::codec::Codec>::read_value(r)?;
        let t = <UintIn<3, 16> as crate::codec::Codec>::read_value(r)?;
        if r.uint()? != 1 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { m_kib, t })
    }
    fn write(&self, w: &mut Writer) {
        w.array(4);
        w.text(KDF_ALG);
        w.uint(self.m_kib);
        w.uint(self.t);
        w.uint(1);
    }
}

closed_array! {
    /// AAD of the password envelope: `PwEnvelope` without `sealed_urk`.
    pub struct PwEnvelopeHeader: "pw-envelope" {
        /// Account.
        pub account_id: Id16,
        /// Argon2id parameters.
        pub kdf: KdfParams,
        /// Argon2id salt.
        pub salt: Hash32,
        /// Creation time (informational).
        pub created_at: u64,
        /// Version, ≥ 1.
        pub envelope_version: u64 as UintIn<1, { u64::MAX }>,
    }
}

closed_array! {
    /// The password envelope (`protocol.md` §4.2).
    pub struct PwEnvelope: "pw-envelope" {
        /// Account.
        pub account_id: Id16,
        /// Argon2id parameters.
        pub kdf: KdfParams,
        /// Argon2id salt.
        pub salt: Hash32,
        /// Creation time (informational).
        pub created_at: u64,
        /// Version, ≥ 1.
        pub envelope_version: u64 as UintIn<1, { u64::MAX }>,
        /// `aead_seal(K_unlock, aad = PwEnvelopeHeader, URK)`.
        pub sealed_urk: SealedKey,
    }
}

closed_array! {
    /// AAD of the key envelope.
    pub struct KeyEnvelopeHeader: "key-envelope" {
        /// Account.
        pub account_id: Id16,
        /// Account epoch.
        pub epoch: u32 as U32,
    }
}

closed_array! {
    /// The key envelope (`protocol.md` §4.3).
    pub struct KeyEnvelope: "key-envelope" {
        /// Account.
        pub account_id: Id16,
        /// Account epoch.
        pub epoch: u32 as U32,
        /// Sealed `IdentityKeys`.
        pub sealed_identity: SealedIdentity,
    }
}

closed_array! {
    /// Plaintext of the key envelope.
    pub struct IdentityKeys: "identity-keys" {
        /// `IK_sig` private seeds.
        pub ik_sig_priv: SigPriv,
        /// `IK_kem` private seed.
        pub ik_kem_priv: KemPriv,
        /// The Account Secret Key.
        pub ask: Key32,
        /// The vault roots of the earlier epochs, by position (SCR-22); 32
        /// zero bytes where the sealing device did not have one. The writer
        /// puts in exactly `epoch` of them; a reader checks each one against
        /// the chain (`pr-account`).
        pub vault_roots: Vec<Key32> as KeyList<MAX_VAULT_ROOTS>,
    }
}

closed_array! {
    /// Input of the commitment to a vault root (SCR-22, `protocol.md` §4.3).
    pub struct VaultRootInput: "vault-root" {
        /// Account.
        pub account_id: Id16,
        /// The epoch of the root.
        pub epoch: u32 as U32,
        /// `VR[epoch]`.
        pub root: Key32,
    }
}

closed_array! {
    /// AAD of the recovery envelope.
    pub struct RecoveryEnvelopeHeader: "recovery-envelope" {
        /// Account.
        pub account_id: Id16,
        /// Creation time.
        pub created_at: u64,
    }
}

closed_array! {
    /// The recovery envelope: URK under the recovery code.
    pub struct RecoveryEnvelope: "recovery-envelope" {
        /// Account.
        pub account_id: Id16,
        /// Creation time.
        pub created_at: u64,
        /// The sealed URK.
        pub sealed_urk: SealedKey,
    }
}

closed_array! {
    /// Plaintext of a rotation grant (sealed with `seal_to`).
    pub struct RekeyGrant: "rekey-grant" {
        /// Account.
        pub account_id: Id16,
        /// The new account epoch.
        pub epoch: u32 as U32,
        /// The new URK.
        pub urk: Key32,
        /// The new ASK.
        pub ask: Key32,
    }
}

// ------------------------------------------------------------- payloads --

closed_map! {
    /// A device certificate in the account chain.
    pub struct DeviceCert {
        /// Device id.
        req 1 => pub device_id: Id16,
        /// `DK_sig_pub`.
        req 2 => pub sig_pub: SigPub,
        /// `DK_kem_pub`.
        req 3 => pub kem_pub: KemPub,
        /// Device name, 1 … 64 bytes.
        req 4 => pub name: String as DeviceNameText,
        /// Platform name, 1 … 32 bytes.
        req 5 => pub platform: String as TextLen<1, 32>,
    }
}

closed_map! {
    /// Payload of the genesis entry.
    pub struct GenesisPayload {
        /// `IK_sig_pub`.
        req 1 => pub ik_sig_pub: SigPub,
        /// `IK_kem_pub`.
        req 2 => pub ik_kem_pub: KemPub,
        /// The first device.
        req 3 => pub device: DeviceCert,
        /// `pw_envelope_hash`.
        req 4 => pub pw_envelope_hash: Hash32,
        /// `key_envelope_hash`.
        req 5 => pub key_envelope_hash: Hash32,
        /// `account_vault_id`.
        req 6 => pub account_vault_id: Id16,
        /// `personal_vault_id`, another one (SCR-22).
        req 7 => pub personal_vault_id: Id16,
        /// Commitment to the vault root of epoch 0 (SCR-22).
        req 8 => pub vault_root_hash: Hash32,
    }
    check check_genesis_payload;
}

/// `genesis-vault-ids`.
fn check_genesis_payload(p: &GenesisPayload) -> Result<(), DecodeError> {
    if p.account_vault_id == p.personal_vault_id {
        return Err(DecodeError::Rule(Rule::GenesisVaultIds));
    }
    Ok(())
}

closed_map! {
    /// Payload of `device_revoke`.
    pub struct DeviceRevokePayload {
        /// The revoked device.
        req 1 => pub device_id: Id16,
        /// Vault heads fixed at revocation.
        req 2 => pub vault_heads: VaultHeads,
    }
}

closed_map! {
    /// Payload of `device_rename` (SCR-10).
    pub struct DeviceRenamePayload {
        /// The renamed device; equals the signer of the entry.
        req 1 => pub device_id: Id16,
        /// Its new display name, 1 … 64 bytes, as in `DeviceCert`.
        req 2 => pub name: String as DeviceNameText,
    }
}

closed_map! {
    /// Payload of `pw_envelope_hash`.
    pub struct PwEnvelopeHashPayload {
        /// `H(enc(PwEnvelope))`.
        req 1 => pub pw_envelope_hash: Hash32,
    }
}

closed_map! {
    /// Payload of `security_state`.
    pub struct SecurityStatePayload {
        /// Minimum suite, ≤ 255.
        req 1 => pub min_suite: u64 as UintIn<0, 255>,
        /// Flags (no bits defined in suite 0).
        req 2 => pub flags: u64,
    }
}

closed_map! {
    /// Payload of `identity_rotate`.
    pub struct IdentityRotatePayload {
        /// New `IK_sig_pub`.
        req 1 => pub ik_sig_pub: SigPub,
        /// New `IK_kem_pub`.
        req 2 => pub ik_kem_pub: KemPub,
        /// New `pw_envelope_hash`.
        req 3 => pub pw_envelope_hash: Hash32,
        /// New `key_envelope_hash`.
        req 4 => pub key_envelope_hash: Hash32,
        /// Account epoch that starts with this entry.
        req 5 => pub epoch: u32 as U32,
        /// Commitment to the vault root of that epoch (SCR-22).
        req 6 => pub vault_root_hash: Hash32,
    }
}

closed_map! {
    /// Payload of `recovery_set`.
    pub struct RecoverySetPayload {
        /// `H(enc(RecoveryEnvelope))`.
        req 1 => pub recovery_envelope_hash: Hash32,
    }
}

closed_map! {
    /// Payload of `rotation_begin`.
    pub struct RotationBeginPayload {
        /// New account epoch.
        req 1 => pub epoch: u32 as U32,
        /// Remaining devices, 1 … 64, sorted and unique.
        req 2 => pub remaining: Vec<Id16> as List<Id16, 1, 64>,
        /// Cut-off heads for commits of excluded devices.
        req 3 => pub vault_heads: VaultHeads,
    }
    check check_rotation_begin;
}

closed_map! {
    /// Payload of `rotation_end`.
    pub struct RotationEndPayload {
        /// Epoch that is now complete.
        req 1 => pub epoch: u32 as U32,
    }
}

/// `true` if `items` is strictly ascending (sorted and unique).
pub(crate) fn strictly_ascending<T: Ord>(items: impl IntoIterator<Item = T>) -> bool {
    let mut prev: Option<T> = None;
    for x in items {
        if prev.as_ref().is_some_and(|p| *p >= x) {
            return false;
        }
        prev = Some(x);
    }
    true
}

/// `rotation-devices-sorted-unique`.
fn check_rotation_begin(p: &RotationBeginPayload) -> Result<(), DecodeError> {
    if strictly_ascending(p.remaining.iter()) {
        Ok(())
    } else {
        Err(DecodeError::Rule(Rule::RotationDevicesSortedUnique))
    }
}

// --------------------------------------------------------- chain entries --

/// Type and payload of an account-chain entry (`protocol.md` §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainPayload {
    /// `genesis`.
    Genesis(Box<GenesisPayload>),
    /// `device_add`.
    DeviceAdd(Box<DeviceCert>),
    /// `device_add_recovery` (signed by the identity key only).
    DeviceAddRecovery(Box<DeviceCert>),
    /// `device_revoke`.
    DeviceRevoke(DeviceRevokePayload),
    /// `device_rename` (SCR-10).
    DeviceRename(DeviceRenamePayload),
    /// `pw_envelope_hash`.
    PwEnvelopeHash(PwEnvelopeHashPayload),
    /// `security_state`.
    SecurityState(SecurityStatePayload),
    /// `identity_rotate`.
    IdentityRotate(Box<IdentityRotatePayload>),
    /// `recovery_set`.
    RecoverySet(RecoverySetPayload),
    /// `recovery_revoke` (empty payload).
    RecoveryRevoke,
    /// `rotation_begin`.
    RotationBegin(RotationBeginPayload),
    /// `rotation_end`.
    RotationEnd(RotationEndPayload),
}

impl ChainPayload {
    /// Largest encoded payload of any entry type.
    const MAX: usize = largest(&[
        <GenesisPayload as Schema>::MAX,
        <DeviceCert as Schema>::MAX,
        <DeviceRevokePayload as Schema>::MAX,
        <DeviceRenamePayload as Schema>::MAX,
        <PwEnvelopeHashPayload as Schema>::MAX,
        <SecurityStatePayload as Schema>::MAX,
        <IdentityRotatePayload as Schema>::MAX,
        <RecoverySetPayload as Schema>::MAX,
        <EmptyBody as Schema>::MAX,
        <RotationBeginPayload as Schema>::MAX,
        <RotationEndPayload as Schema>::MAX,
    ]);

    /// The entry type as encoded.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Genesis(_) => "genesis",
            Self::DeviceAdd(_) => "device_add",
            Self::DeviceAddRecovery(_) => "device_add_recovery",
            Self::DeviceRevoke(_) => "device_revoke",
            Self::DeviceRename(_) => "device_rename",
            Self::PwEnvelopeHash(_) => "pw_envelope_hash",
            Self::SecurityState(_) => "security_state",
            Self::IdentityRotate(_) => "identity_rotate",
            Self::RecoverySet(_) => "recovery_set",
            Self::RecoveryRevoke => "recovery_revoke",
            Self::RotationBegin(_) => "rotation_begin",
            Self::RotationEnd(_) => "rotation_end",
        }
    }

    /// Number of signatures a signed entry of this type carries
    /// (`SignedChainEntry`).
    #[must_use]
    pub const fn signature_count(&self) -> usize {
        match self {
            Self::Genesis(_) => 2,
            Self::IdentityRotate(_) => 3,
            _ => 1,
        }
    }

    fn read(entry_type: &str, r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match entry_type {
            "genesis" => Self::Genesis(Box::new(Schema::read(r)?)),
            "device_add" => Self::DeviceAdd(Box::new(Schema::read(r)?)),
            "device_add_recovery" => Self::DeviceAddRecovery(Box::new(Schema::read(r)?)),
            "device_revoke" => Self::DeviceRevoke(Schema::read(r)?),
            "device_rename" => Self::DeviceRename(Schema::read(r)?),
            "pw_envelope_hash" => Self::PwEnvelopeHash(Schema::read(r)?),
            "security_state" => Self::SecurityState(Schema::read(r)?),
            "identity_rotate" => Self::IdentityRotate(Box::new(Schema::read(r)?)),
            "recovery_set" => Self::RecoverySet(Schema::read(r)?),
            "recovery_revoke" => {
                EmptyBody::read(r)?;
                Self::RecoveryRevoke
            }
            "rotation_begin" => Self::RotationBegin(Schema::read(r)?),
            "rotation_end" => Self::RotationEnd(Schema::read(r)?),
            _ => return Err(DecodeError::InvalidValue),
        })
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Self::Genesis(p) => p.write(w),
            Self::DeviceAdd(p) | Self::DeviceAddRecovery(p) => p.write(w),
            Self::DeviceRevoke(p) => p.write(w),
            Self::DeviceRename(p) => p.write(w),
            Self::PwEnvelopeHash(p) => p.write(w),
            Self::SecurityState(p) => p.write(w),
            Self::IdentityRotate(p) => p.write(w),
            Self::RecoverySet(p) => p.write(w),
            Self::RecoveryRevoke => EmptyBody.write(w),
            Self::RotationBegin(p) => p.write(w),
            Self::RotationEnd(p) => p.write(w),
        }
    }
}

/// An account-chain entry (`ChainEntry`):
/// `[suite, "chain", account_id, seq, prev_hash, type, payload, time, signer]`.
///
/// Decoding enforces the per-type shape of the CDDL (genesis has `seq` 0,
/// every other type 1 … 9999; `device_add_recovery` has no signer, every
/// other type a device id) and the rules `chain-prev-hash`,
/// `chain-genesis-signer` and `chain-rename-self`. Signer validity, signatures and hash links need
/// the chain and belong to `pr-account` (ADR 0521).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEntry {
    /// Account.
    pub account_id: Id16,
    /// Sequence number; 0 for genesis.
    pub seq: u64,
    /// `H(embedded bytes of the previous entry)`; zero for genesis.
    pub prev_hash: Hash32,
    /// Type and payload.
    pub payload: ChainPayload,
    /// Time (informational).
    pub time: u64,
    /// Signing device; `None` only for `device_add_recovery`.
    pub signer: Option<Id16>,
}

impl Schema for ChainEntry {
    /// `[0, "chain", id, seq ≤ 9999, hash, type, payload, time, signer / nil]`.
    const MAX: usize = sum(&[
        1,
        1,
        string_max(5),
        string_max(16),
        head_len(MAX_CHAIN_SEQ),
        string_max(32),
        string_max("device_add_recovery".len()),
        ChainPayload::MAX,
        9,
        string_max(16),
    ]);
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.array_exact(9)?;
        r.header("chain")?;
        let account_id = Schema::read(r)?;
        let seq = r.uint()?;
        let prev_hash: Hash32 = Schema::read(r)?;
        let entry_type = r.text()?;
        let payload = ChainPayload::read(entry_type, r)?;
        let time = r.uint()?;
        let signer: Option<Id16> = Schema::read(r)?;
        let genesis = matches!(payload, ChainPayload::Genesis(_));
        if genesis {
            if seq != 0 {
                return Err(DecodeError::InvalidValue);
            }
        } else if !(1..=MAX_CHAIN_SEQ).contains(&seq) {
            return Err(DecodeError::IntRange);
        }
        if matches!(payload, ChainPayload::DeviceAddRecovery(_)) != signer.is_none() {
            return Err(DecodeError::WrongType);
        }
        let e = Self {
            account_id,
            seq,
            prev_hash,
            payload,
            time,
            signer,
        };
        check_chain_entry(&e)?;
        Ok(e)
    }

    fn write(&self, w: &mut Writer) {
        w.array(9);
        w.header("chain");
        w.bytes(&self.account_id);
        w.uint(self.seq);
        w.bytes(&self.prev_hash);
        w.text(self.payload.type_name());
        self.payload.write(w);
        w.uint(self.time);
        self.signer.write(w);
    }
}

/// `chain-prev-hash`, `chain-genesis-signer` and `chain-rename-self`.
fn check_chain_entry(e: &ChainEntry) -> Result<(), DecodeError> {
    if (e.seq == 0) != (e.prev_hash == [0; 32]) {
        return Err(DecodeError::Rule(Rule::ChainPrevHash));
    }
    if let ChainPayload::Genesis(g) = &e.payload
        && e.signer != Some(g.device.device_id)
    {
        return Err(DecodeError::Rule(Rule::ChainGenesisSigner));
    }
    if let ChainPayload::DeviceRename(p) = &e.payload
        && e.signer != Some(p.device_id)
    {
        return Err(DecodeError::Rule(Rule::ChainRenameSelf));
    }
    Ok(())
}

/// One CDDL rule per entry type: a [`ChainEntry`] whose payload has that type.
macro_rules! chain_variant {
    ($( $(#[$meta:meta])* $name:ident => $variant:ident ),* $(,)?) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, PartialEq, Eq)]
            pub struct $name(ChainEntry);

            impl $name {
                /// The entry, if its payload has this type.
                #[must_use]
                pub fn new(entry: ChainEntry) -> Option<Self> {
                    matches!(entry.payload, ChainPayload::$variant { .. }).then_some(Self(entry))
                }

                /// The entry.
                #[must_use]
                pub const fn entry(&self) -> &ChainEntry {
                    &self.0
                }

                /// The entry, by value.
                #[must_use]
                pub fn into_entry(self) -> ChainEntry {
                    self.0
                }
            }

            impl Schema for $name {
                const MAX: usize = <ChainEntry as Schema>::MAX;
                fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                    Self::new(ChainEntry::read(r)?).ok_or(DecodeError::InvalidValue)
                }
                fn write(&self, w: &mut Writer) {
                    self.0.write(w);
                }
            }
        )*
    };
}

chain_variant! {
    /// `ChainGenesis`: the first entry.
    ChainGenesis => Genesis,
    /// `ChainDeviceAdd`.
    ChainDeviceAdd => DeviceAdd,
    /// `ChainDeviceAddRecovery`.
    ChainDeviceAddRecovery => DeviceAddRecovery,
    /// `ChainDeviceRevoke`.
    ChainDeviceRevoke => DeviceRevoke,
    /// `ChainDeviceRename` (SCR-10).
    ChainDeviceRename => DeviceRename,
    /// `ChainPwEnvelopeHash`.
    ChainPwEnvelopeHash => PwEnvelopeHash,
    /// `ChainSecurityState`.
    ChainSecurityState => SecurityState,
    /// `ChainIdentityRotate`.
    ChainIdentityRotate => IdentityRotate,
    /// `ChainRecoverySet`.
    ChainRecoverySet => RecoverySet,
    /// `ChainRecoveryRevoke`.
    ChainRecoveryRevoke => RecoveryRevoke,
    /// `ChainRotationBegin`.
    ChainRotationBegin => RotationBegin,
    /// `ChainRotationEnd`.
    ChainRotationEnd => RotationEnd,
}

/// `SignedChainEntry = [#6.24(bstr .cbor ChainEntry), [signature …]]`, with
/// two signatures for genesis, three for `identity_rotate` and one otherwise.
///
/// `pr-format` does not verify the signatures (`pr-account` does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedChainEntry {
    /// The entry, with its bytes as received.
    pub content: Embedded<ChainEntry>,
    /// The signatures, in the order of `10-account.cddl`.
    pub signatures: Vec<Signature>,
}

impl SignedChainEntry {
    /// The input of every hash that refers to this entry (`prev_hash`, chain
    /// head, genesis hash): the embedded bytes, never the signatures.
    #[must_use]
    pub fn hash_input(&self) -> &[u8] {
        self.content.hash_input()
    }

    /// The entry.
    #[must_use]
    pub const fn entry(&self) -> &ChainEntry {
        self.content.value()
    }
}

impl Schema for SignedChainEntry {
    /// The entry and at most three signatures (`identity_rotate`).
    const MAX: usize = sum(&[
        1,
        <Embedded<ChainEntry> as Schema>::MAX,
        1,
        3 * <Signature as Schema>::MAX,
    ]);
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.array_exact(2)?;
        let content: Embedded<ChainEntry> = Schema::read(r)?;
        let want = content.value().payload.signature_count();
        if r.array()? != want as u64 {
            return Err(DecodeError::WrongLength);
        }
        let mut signatures = Vec::with_capacity(want);
        for _ in 0..want {
            signatures.push(Signature::read(r)?);
        }
        Ok(Self {
            content,
            signatures,
        })
    }

    fn write(&self, w: &mut Writer) {
        w.array(2);
        self.content.write(w);
        w.array(self.signatures.len());
        for s in &self.signatures {
            s.write(w);
        }
    }
}

/// The embedded bytes of the genesis entry in a `BootstrapResponse` whose
/// genesis payload has exactly the keys 1 to 6: an account made by a test
/// version before SCR-22. `None` for anything else.
///
/// A caller must compare the hash of these bytes with the pinned Genesis hash
/// before it believes that *its* account is one; nothing here is verified.
#[must_use]
pub fn genesis_before_scr22(bootstrap: &[u8]) -> Option<&[u8]> {
    fn find(bytes: &[u8]) -> Result<Option<&[u8]>, DecodeError> {
        crate::cbor::validate(bytes)?;
        let mut r = Reader::new(bytes);
        if r.map()? == 0 || r.ukey()? != 1 || r.array()? == 0 {
            return Ok(None);
        }
        r.array_exact(2)?;
        let entry = r.embedded()?;
        let mut e = Reader::new(entry);
        e.array_exact(9)?;
        e.header("chain")?;
        e.raw()?; // account_id
        if e.uint()? != 0 {
            return Ok(None);
        }
        e.raw()?; // prev_hash
        if e.text()? != "genesis" || e.map()? != 6 {
            return Ok(None);
        }
        for key in 1..=6 {
            if e.ukey()? != key {
                return Ok(None);
            }
            e.raw()?;
        }
        Ok(Some(entry))
    }
    find(bootstrap).ok().flatten()
}

// ------------------------------------------------------------ chain pages --

/// The rotation epoch of `rotation_begin` and `identity_rotate` entries.
fn rotation_epoch(p: &ChainPayload) -> Option<u32> {
    match p {
        ChainPayload::RotationBegin(b) => Some(b.epoch),
        ChainPayload::IdentityRotate(r) => Some(r.epoch),
        _ => None,
    }
}

/// How a run of chain entries is checked by [`check_chain_page`].
#[derive(Clone, Copy)]
pub(crate) enum PageKind {
    /// A page delivered by the server (`ChainListResponse`,
    /// `BootstrapResponse`), with the head `seq` if the response names it.
    /// An `identity_rotate` first in the page may pair with an entry of the
    /// previous page; a `rotation_begin` last in the page is only an error
    /// when it is the head.
    Delivered(Option<u64>),
    /// Entries uploaded by a restore (`RestoreUploadRequest`): both halves
    /// of a rotation pair must be in the upload.
    Upload,
}

/// The parts of `chain-page-linked`, `chain-rotation-order`,
/// `chain-head-hash` and `restore-upload` that the page decides without
/// hashing, signatures or chain state (ADR 0521). The `prev_hash` links,
/// the signatures and the history rules (`chain-signer-valid`, …) are
/// `pr-account`'s (`tools/vectors/handed-off-rules.json`).
pub(crate) fn check_chain_page(
    entries: &[SignedChainEntry],
    kind: PageKind,
) -> Result<(), DecodeError> {
    let rule = |r| Err(DecodeError::Rule(r));
    for pair in entries.windows(2) {
        let [a, b] = pair else { continue };
        let (a, b) = (a.entry(), b.entry());
        if b.account_id != a.account_id || Some(b.seq) != a.seq.checked_add(1) {
            return rule(Rule::ChainPageLinked);
        }
    }
    let pair_rule = match kind {
        PageKind::Delivered(_) => Rule::ChainRotationOrder,
        PageKind::Upload => Rule::RestoreUpload,
    };
    for (i, se) in entries.iter().enumerate() {
        let e = se.entry();
        let next = entries.get(i + 1).map(SignedChainEntry::entry);
        let prev = i
            .checked_sub(1)
            .and_then(|j| entries.get(j))
            .map(SignedChainEntry::entry);
        match &e.payload {
            ChainPayload::RotationBegin(_) => match next {
                Some(n) if matches!(n.payload, ChainPayload::IdentityRotate(_)) => {
                    if n.signer != e.signer
                        || rotation_epoch(&n.payload) != rotation_epoch(&e.payload)
                    {
                        return rule(Rule::ChainRotationOrder);
                    }
                }
                Some(_) => return rule(pair_rule),
                None => match kind {
                    PageKind::Upload => return rule(Rule::RestoreUpload),
                    PageKind::Delivered(Some(head)) if head == e.seq => {
                        return rule(Rule::ChainRotationOrder);
                    }
                    PageKind::Delivered(_) => {}
                },
            },
            ChainPayload::IdentityRotate(_) => match prev {
                Some(p) if matches!(p.payload, ChainPayload::RotationBegin(_)) => {}
                Some(_) => return rule(pair_rule),
                None if matches!(kind, PageKind::Upload) => return rule(Rule::RestoreUpload),
                None => {}
            },
            _ => {}
        }
    }
    if let (PageKind::Delivered(Some(head)), Some(last)) = (kind, entries.last())
        && head < last.entry().seq
    {
        return rule(Rule::ChainHeadHash);
    }
    Ok(())
}
