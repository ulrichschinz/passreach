// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! API v1 request and response bodies (`spec/cddl/70-api.cddl`,
//! `spec/api.md`). All are closed integer-keyed maps.
//!
//! The rules that relate the parts of one body to each other (entry types a
//! request expects, seq and counter runs, records against ops, grant sets,
//! envelope presence) are checked here as far as the body decides them
//! without hashing, signatures or chain state (ADR 0521). Hash links,
//! signatures and the chain history are `pr-account`'s and `pr-vault`'s:
//! `tools/vectors/handed-off-rules.json` lists them with their vectors.

use crate::account::{
    ChainPayload, KeyEnvelope, PageKind, PwEnvelope, RecoveryEnvelope, SignedChainEntry,
    check_chain_page, strictly_ascending,
};
use crate::cbor::{Reader, Writer};
use crate::codec::{
    DeviceNameText, List, Nullable, Schema, Secret, Signature, TextLen, U32, UintIn,
};
use crate::common::{
    ChainHead, ChainSeqAny, Hash32, Id16, KemCt, KemPub, Key32, SealedPairingPayload,
    SealedRekeyGrant, SigPub, VaultHead, VaultHeads,
};
use crate::error::{DecodeError, Rule};
use crate::limits::MAX_PAGE;
use crate::vault::{
    Record, SignedCommit, check_commit_page, check_genesis_commit, check_records_match_ops,
    check_records_sorted,
};
use alloc::string::String;
use alloc::vec::Vec;

/// `EmptyBody = {}` (also the payload of `recovery_revoke`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EmptyBody;

impl Schema for EmptyBody {
    const MAX: usize = 1;
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        if r.map()? == 0 {
            Ok(Self)
        } else {
            r.ukey()?;
            Err(DecodeError::UnknownKey)
        }
    }
    fn write(&self, w: &mut Writer) {
        w.map(0);
    }
}

closed_map! {
    /// Error response body (`spec/errors.md`).
    pub struct ErrorBody {
        /// Error code, 1 … 64 bytes.
        req 1 => pub code: String as TextLen<1, 64>,
        /// Human-readable detail, never secret, 0 … 1024 bytes, or `null`.
        req 2 => pub detail: Option<String> as Nullable<TextLen<0, 1024>>,
    }
}

closed_map! {
    /// Limits advertised by the server.
    pub struct ServerLimits {
        /// `max_item_plaintext_bytes`.
        req 1 => pub max_item_plaintext_bytes: u64,
        /// `max_commit_records`.
        req 2 => pub max_commit_records: u64,
        /// `max_commit_bytes`.
        req 3 => pub max_commit_bytes: u64,
        /// `max_attachment_bytes`.
        req 4 => pub max_attachment_bytes: u64,
        /// `max_request_bytes`.
        req 5 => pub max_request_bytes: u64,
        /// `blob_chunk_bytes`.
        req 6 => pub blob_chunk_bytes: u64,
        /// `max_chain_entries`.
        req 7 => pub max_chain_entries: u64,
        /// `max_page_entries`.
        req 8 => pub max_page_entries: u64,
    }
}

closed_map! {
    /// `GET /v1/server`.
    pub struct ServerInfoResponse {
        /// `server_id = H(srv_sig_pub)`.
        req 1 => pub server_id: [u8; 32],
        /// `srv_sig_pub`.
        req 2 => pub srv_sig_pub: SigPub,
        /// Version (informational).
        req 3 => pub version: String as TextLen<1, 32>,
        /// Minimum client (informational).
        req 4 => pub min_client: String as TextLen<1, 32>,
        /// Capabilities (informational), ≤ 32.
        req 5 => pub capabilities: Vec<String> as List<TextLen<1, 32>, 0, 32>,
        /// Limits.
        req 6 => pub limits: ServerLimits,
    }
}

text_enum! {
    /// `HealthResponse` status.
    pub enum HealthStatus {
        /// `ok`
        Ok = "ok",
        /// `degraded`
        Degraded = "degraded",
    }
}

text_enum! {
    /// `HealthResponse` role.
    pub enum ServerRole {
        /// `primary`
        Primary = "primary",
        /// `standby`
        Standby = "standby",
    }
}

closed_map! {
    /// `GET /v1/health`.
    pub struct HealthResponse {
        /// Status.
        req 1 => pub status: HealthStatus,
        /// Role.
        req 2 => pub role: ServerRole,
    }
}

closed_map! {
    /// Genesis of a vault: counter-0 commit and its records.
    pub struct VaultGenesis {
        /// Genesis commit.
        req 1 => pub commit: SignedCommit,
        /// Records, ≤ 500.
        req 2 => pub records: Vec<Record> as List<Record, 0, MAX_PAGE>,
    }
    check check_vault_genesis;
}

fn check_vault_genesis(g: &VaultGenesis) -> Result<(), DecodeError> {
    check_genesis_commit(&g.commit)?;
    check_records_match_ops(&g.commit, &g.records)
}

/// Shorthand for a rule error.
const fn broken(r: Rule) -> Result<(), DecodeError> {
    Err(DecodeError::Rule(r))
}

closed_map! {
    /// `POST /v1/accounts`.
    pub struct CreateAccountRequest {
        /// Invitation token.
        req 1 => pub invite_token: Secret<32>,
        /// Genesis entry.
        req 2 => pub genesis_entry: SignedChainEntry,
        /// Password envelope.
        req 3 => pub pw_envelope: PwEnvelope,
        /// Key envelope.
        req 4 => pub key_envelope: KeyEnvelope,
        /// `k_auth`.
        req 5 => pub k_auth: Key32,
        /// Account vault genesis.
        req 6 => pub account_vault: VaultGenesis,
        /// Personal vault genesis.
        req 7 => pub personal_vault: VaultGenesis,
    }
    check check_create_account;
}

/// `create-account-genesis` without the envelope hashes: a genesis entry
/// whose account is the envelopes' and whose vaults are the ones the two
/// vault geneses create; both vault genesis commits are authored by
/// the new account's first device at `author_chain_seq` 0, the only chain
/// position that exists when they are signed (SCR-03 decision 15).
fn check_create_account(b: &CreateAccountRequest) -> Result<(), DecodeError> {
    let g = b.genesis_entry.entry();
    let ChainPayload::Genesis(p) = &g.payload else {
        return broken(Rule::CreateAccountGenesis);
    };
    if g.account_id != b.pw_envelope.account_id
        || g.account_id != b.key_envelope.account_id
        || b.account_vault.commit.content.value().vault_id != p.account_vault_id
        || b.personal_vault.commit.content.value().vault_id != p.personal_vault_id
    {
        return broken(Rule::CreateAccountGenesis);
    }
    for vault in [&b.account_vault, &b.personal_vault] {
        let c = vault.commit.content.value();
        if c.author_account_id != g.account_id
            || Some(c.author_device_id) != g.signer
            || c.author_chain_seq != 0
        {
            return broken(Rule::CreateAccountGenesis);
        }
    }
    Ok(())
}

closed_map! {
    /// Response to `CreateAccountRequest`.
    pub struct CreateAccountResponse {
        /// Account.
        req 1 => pub account_id: Id16,
    }
}

closed_map! {
    /// `POST /v1/pairing`.
    pub struct PairingCreateRequest {
        /// Pairing id.
        req 1 => pub pairing_id: Id16,
    }
}

closed_map! {
    /// The new device's hello.
    pub struct PairingHello {
        /// Id chosen by the new device.
        req 1 => pub device_id: Id16,
        /// `dk_sig_pub`.
        req 2 => pub dk_sig_pub: SigPub,
        /// `dk_kem_pub`.
        req 3 => pub dk_kem_pub: KemPub,
        /// Device name.
        req 4 => pub name: String as DeviceNameText,
        /// Platform name.
        req 5 => pub platform: String as TextLen<1, 32>,
        /// MAC over `PairingMacInput`.
        req 6 => pub mac: [u8; 64],
    }
}

closed_map! {
    /// The existing device's hand-over.
    pub struct PairingHandover {
        /// Existing device.
        req 1 => pub existing_device_id: Id16,
        /// KEM ciphertext.
        req 2 => pub kem_ct: KemCt,
        /// Sealed `PairingPayload`.
        req 3 => pub sealed_payload: SealedPairingPayload,
    }
}

closed_map! {
    /// The new device's decision on the safety number (ADR 0124, SCR-08).
    pub struct PairingConfirm {
        /// `true`: confirm; `false`: reject.
        req 1 => pub accept: bool,
        /// MAC over `PairingConfirmMacInput`.
        req 2 => pub mac: [u8; 64],
    }
}

closed_map! {
    /// Pairing status.
    pub struct PairingStatusResponse {
        /// Hello, or `null`.
        req 1 => pub hello: Option<PairingHello>,
        /// Hand-over, or `null`.
        req 2 => pub handover: Option<PairingHandover>,
        /// The new device's decision, once deposited.
        opt 3 => pub confirm: PairingConfirm,
    }
}

closed_map! {
    /// Bootstrap of a new device.
    pub struct BootstrapResponse {
        /// Chain page, ascending seq, 0 … 500 (empty when the device is
        /// up to date, SCR-03 decision 6).
        req 1 => pub chain: Vec<SignedChainEntry> as List<SignedChainEntry, 0, MAX_PAGE>,
        /// Password envelope.
        req 2 => pub pw_envelope: PwEnvelope,
        /// Key envelope.
        req 3 => pub key_envelope: KeyEnvelope,
        /// Seq of the chain head.
        req 4 => pub head_seq: u64 as ChainSeqAny,
        /// Recovery envelope, or `null`.
        req 5 => pub recovery_envelope: Option<RecoveryEnvelope>,
    }
    check check_bootstrap;
}

fn check_bootstrap(b: &BootstrapResponse) -> Result<(), DecodeError> {
    check_chain_page(&b.chain, PageKind::Delivered(Some(b.head_seq)))
}

closed_map! {
    /// `POST /v1/auth/challenge`.
    pub struct AuthChallengeRequest {
        /// Device.
        req 1 => pub device_id: Id16,
    }
}

closed_map! {
    /// Challenge nonce.
    pub struct AuthChallengeResponse {
        /// Nonce.
        req 1 => pub nonce: [u8; 32],
    }
}

closed_map! {
    /// Device login.
    pub struct AuthDeviceRequest {
        /// Device.
        req 1 => pub device_id: Id16,
        /// Nonce.
        req 2 => pub nonce: [u8; 32],
        /// Signature over `AuthSigInput`.
        req 3 => pub signature: Signature,
    }
}

closed_map! {
    /// Session token.
    pub struct AuthDeviceResponse {
        /// Token.
        req 1 => pub token: Secret<32>,
        /// Lifetime in seconds.
        req 2 => pub expires_in: u64,
    }
}

closed_map! {
    /// Emergency-kit login.
    pub struct AuthEmergencyKitRequest {
        /// Account.
        req 1 => pub account_id: Id16,
        /// `k_auth`.
        req 2 => pub k_auth: Key32,
    }
}

closed_map! {
    /// Identity challenge for a recovery login.
    pub struct AuthIdentityChallengeRequest {
        /// Account.
        req 1 => pub account_id: Id16,
    }
}

closed_map! {
    /// Recovery login with the identity key.
    pub struct AuthIdentityRequest {
        /// Account.
        req 1 => pub account_id: Id16,
        /// Nonce.
        req 2 => pub nonce: [u8; 32],
        /// Signature over `IdentityAuthSigInput`.
        req 3 => pub signature: Signature,
        /// `recovery_auth`.
        req 4 => pub recovery_auth: Key32,
    }
}

closed_map! {
    /// Enrolment token.
    pub struct AuthEmergencyKitResponse {
        /// Enrolment token.
        req 1 => pub enroll_token: Secret<32>,
        /// Lifetime in seconds.
        req 2 => pub expires_in: u64,
    }
}

closed_map! {
    /// Storage quota.
    pub struct Quota {
        /// Used bytes.
        req 1 => pub used_bytes: u64,
        /// Limit in bytes.
        req 2 => pub limit_bytes: u64,
    }
}

text_enum! {
    /// `vault-kind`.
    pub enum VaultKind {
        /// `account`
        Account = "account",
        /// `personal`
        Personal = "personal",
        /// `shared`
        Shared = "shared",
    }
}

closed_map! {
    /// One vault of an account.
    pub struct VaultInfo {
        /// Vault.
        req 1 => pub vault_id: Id16,
        /// Kind.
        req 2 => pub kind: VaultKind,
        /// Head.
        req 3 => pub head: VaultHead,
        /// Epoch of the head commit.
        req 4 => pub epoch: u32 as U32,
    }
}

closed_map! {
    /// `GET /v1/account`.
    pub struct AccountResponse {
        /// Account.
        req 1 => pub account_id: Id16,
        /// Chain head.
        req 2 => pub chain_head: ChainHead,
        /// Vaults, ≤ 1024.
        req 3 => pub vaults: Vec<VaultInfo> as List<VaultInfo, 0, 1024>,
        /// Quota.
        req 4 => pub quota: Quota,
    }
}

closed_map! {
    /// A chain page.
    pub struct ChainListResponse {
        /// Entries, ascending seq, ≤ 500.
        req 1 => pub entries: Vec<SignedChainEntry> as List<SignedChainEntry, 0, MAX_PAGE>,
        /// Chain head.
        req 2 => pub head: ChainHead,
    }
    check check_chain_list;
}

fn check_chain_list(c: &ChainListResponse) -> Result<(), DecodeError> {
    check_chain_page(&c.entries, PageKind::Delivered(Some(c.head.seq)))
}

closed_map! {
    /// Append one chain entry.
    pub struct ChainAppendRequest {
        /// The entry; a type without an endpoint of its own.
        req 1 => pub entry: SignedChainEntry,
    }
    check check_chain_append;
}

/// `chain-append-type`: `POST /v1/account/chain` takes only the entry types
/// without an endpoint of their own (`spec/api.md` §2.6, SCR-03 decision 10).
fn check_chain_append(b: &ChainAppendRequest) -> Result<(), DecodeError> {
    match b.entry.entry().payload {
        ChainPayload::DeviceAdd(_)
        | ChainPayload::DeviceAddRecovery(_)
        | ChainPayload::DeviceRevoke(_)
        | ChainPayload::DeviceRename(_)
        | ChainPayload::SecurityState(_)
        | ChainPayload::RecoveryRevoke
        | ChainPayload::RotationEnd(_) => Ok(()),
        ChainPayload::Genesis(_)
        | ChainPayload::PwEnvelopeHash(_)
        | ChainPayload::IdentityRotate(_)
        | ChainPayload::RecoverySet(_)
        | ChainPayload::RotationBegin(_) => broken(Rule::ChainAppendType),
    }
}

closed_map! {
    /// Restore re-upload (ADR 0120, 0122).
    pub struct RestoreUploadRequest {
        /// Entries, consecutive, 1 … 500.
        req 1 => pub entries: Vec<SignedChainEntry> as List<SignedChainEntry, 1, MAX_PAGE>,
        /// Password envelope named by the latest uploaded entry.
        opt 2 => pub pw_envelope: PwEnvelope,
        /// Key envelope named by an uploaded `identity_rotate`.
        opt 3 => pub key_envelope: KeyEnvelope,
        /// Recovery envelope named by an uploaded `recovery_set`.
        opt 4 => pub recovery_envelope: RecoveryEnvelope,
    }
    check check_restore_upload;
}

/// `restore-upload`, `chain-page-linked` (seq) and the presence part of
/// `restore-envelope`: an envelope is uploaded exactly when the latest
/// uploaded entry that concerns it names one.
fn check_restore_upload(b: &RestoreUploadRequest) -> Result<(), DecodeError> {
    check_chain_page(&b.entries, PageKind::Upload)?;
    // Whether the latest uploaded entry names a password, key and recovery
    // envelope.
    let (mut pw, mut key, mut recovery) = (false, false, false);
    for se in &b.entries {
        match &se.entry().payload {
            ChainPayload::Genesis(_) => (pw, key) = (true, true),
            ChainPayload::PwEnvelopeHash(_) => pw = true,
            ChainPayload::IdentityRotate(_) => (pw, key, recovery) = (true, true, false),
            ChainPayload::RecoverySet(_) => recovery = true,
            ChainPayload::RecoveryRevoke => recovery = false,
            _ => {}
        }
    }
    if pw != b.pw_envelope.is_some()
        || key != b.key_envelope.is_some()
        || recovery != b.recovery_envelope.is_some()
    {
        return broken(Rule::RestoreEnvelope);
    }
    Ok(())
}

closed_map! {
    /// Verifiers after a restore (ADR 0122); at least one, each with the
    /// hash of the envelope it belongs to (SCR-23).
    pub struct VerifierUpdateRequest {
        /// `k_auth`.
        opt 1 => pub k_auth: Key32,
        /// `recovery_auth`.
        opt 2 => pub recovery_auth: Key32,
        /// `H(password envelope)` whose opening gave `k_auth`.
        opt 3 => pub pw_envelope_hash: Hash32,
        /// `H(recovery envelope)` that belongs to `recovery_auth`.
        opt 4 => pub recovery_envelope_hash: Hash32,
    }
    check check_verifier_update;
}

/// `verifier-update`: at least one of the two verifiers, and the hash of an
/// envelope exactly with its verifier.
fn check_verifier_update(v: &VerifierUpdateRequest) -> Result<(), DecodeError> {
    let (kit, code) = (v.k_auth.is_some(), v.recovery_auth.is_some());
    let named = kit == v.pw_envelope_hash.is_some() && code == v.recovery_envelope_hash.is_some();
    if named && (kit || code) {
        Ok(())
    } else {
        Err(DecodeError::Rule(Rule::VerifierUpdate))
    }
}

closed_map! {
    /// The heads a device has verified itself, stated while the account is in
    /// the restore phase (SCR-18, ADR 0765).
    pub struct ReconcileRequest {
        /// Head of the account chain.
        req 1 => pub chain_head: ChainHead,
        /// Heads of the vaults the device holds.
        req 2 => pub vault_heads: VaultHeads,
        /// A person ends the phase, without these devices (SCR-20).
        opt 3 => pub finish_without: Vec<Id16> as List<Id16, 0, 64>,
    }
}

closed_map! {
    /// Response to `ReconcileRequest`.
    pub struct ReconcileResponse {
        /// Whether the account is still in the restore phase.
        req 1 => pub restoring: bool,
        /// Whether the server holds a `k_auth` verifier (SCR-20).
        req 2 => pub k_auth_set: bool,
        /// Whether the server holds a `recovery_auth` verifier (SCR-20).
        req 3 => pub recovery_auth_set: bool,
        /// The state of the phase while it lasts (SCR-20).
        opt 4 => pub phase: RestorePhase,
    }
}

closed_map! {
    /// What an account in the restore phase waits for (SCR-20, ADR 0775).
    pub struct RestorePhase {
        /// Active devices that have not stated their heads, or stated some
        /// the server does not hold.
        req 1 => pub waiting: Vec<Id16> as List<Id16, 0, 64>,
        /// When the backup was made, if it says so.
        opt 2 => pub backup_at: u64,
    }
}

closed_map! {
    /// Response to `ChainAppendRequest`.
    pub struct ChainAppendResponse {
        /// New head seq.
        req 1 => pub seq: u64 as ChainSeqAny,
    }
}

closed_map! {
    /// Password change.
    pub struct EnvelopeUpdateRequest {
        /// New password envelope.
        req 1 => pub pw_envelope: PwEnvelope,
        /// `k_auth` for the new password.
        req 2 => pub k_auth: Key32,
        /// `pw_envelope_hash` entry.
        req 3 => pub entry: SignedChainEntry,
    }
    check check_envelope_update;
}

/// `envelope-update-entry` without the hash: a `pw_envelope_hash` entry.
fn check_envelope_update(b: &EnvelopeUpdateRequest) -> Result<(), DecodeError> {
    if matches!(b.entry.entry().payload, ChainPayload::PwEnvelopeHash(_)) {
        Ok(())
    } else {
        broken(Rule::EnvelopeUpdateEntry)
    }
}

closed_map! {
    /// Set or replace the recovery envelope.
    pub struct RecoveryUpdateRequest {
        /// Recovery envelope.
        req 1 => pub recovery_envelope: RecoveryEnvelope,
        /// `recovery_set` entry.
        req 2 => pub entry: SignedChainEntry,
        /// `recovery_auth`.
        req 3 => pub recovery_auth: Key32,
    }
    check check_recovery_update;
}

/// `recovery-update-entry` without the hash: a `recovery_set` entry of the
/// envelope's account.
fn check_recovery_update(b: &RecoveryUpdateRequest) -> Result<(), DecodeError> {
    let e = b.entry.entry();
    if matches!(e.payload, ChainPayload::RecoverySet(_))
        && e.account_id == b.recovery_envelope.account_id
    {
        Ok(())
    } else {
        broken(Rule::RecoveryUpdateEntry)
    }
}

closed_map! {
    /// A rotation grant for one remaining device.
    pub struct DeviceGrant {
        /// Remaining device.
        req 1 => pub device_id: Id16,
        /// `RekeyGrant` sealed to its `DK_kem`.
        req 2 => pub sealed: SealedRekeyGrant,
    }
}

closed_map! {
    /// Rotation start (ADR 0118).
    pub struct RekeyRequest {
        /// `rotation_begin` entry.
        req 1 => pub rotation_begin: SignedChainEntry,
        /// `identity_rotate` entry.
        req 2 => pub identity_rotate: SignedChainEntry,
        /// New password envelope.
        req 3 => pub pw_envelope: PwEnvelope,
        /// New key envelope.
        req 4 => pub key_envelope: KeyEnvelope,
        /// New `k_auth`.
        req 5 => pub k_auth: Key32,
        /// One grant per remaining device except the signer, sorted, ≤ 63.
        req 6 => pub grants: Vec<DeviceGrant> as List<DeviceGrant, 0, 63>,
    }
    check check_rekey;
}

/// `rekey-entry`, `rekey-atomic` and `rekey-grants` without the envelope
/// hashes and the `prev_hash` link.
fn check_rekey(b: &RekeyRequest) -> Result<(), DecodeError> {
    let (rb, ir) = (b.rotation_begin.entry(), b.identity_rotate.entry());
    let (ChainPayload::RotationBegin(begin), ChainPayload::IdentityRotate(rotate)) =
        (&rb.payload, &ir.payload)
    else {
        return broken(Rule::RekeyEntry);
    };
    if Some(ir.seq) != rb.seq.checked_add(1)
        || rotate.epoch != begin.epoch
        || ir.signer != rb.signer
    {
        return broken(Rule::RekeyAtomic);
    }
    if b.key_envelope.epoch != rotate.epoch {
        return broken(Rule::RekeyEntry);
    }
    // `remaining` is sorted and unique (`rotation-devices-sorted-unique`), so
    // the grants must be exactly that list without the signer, in order.
    let want = begin.remaining.iter().filter(|d| Some(**d) != rb.signer);
    let got = b.grants.iter().map(|g| &g.device_id);
    if want.ne(got) {
        return broken(Rule::RekeyGrants);
    }
    Ok(())
}

closed_map! {
    /// A stored rotation grant.
    pub struct StoredGrant {
        /// Account epoch.
        req 1 => pub epoch: u32 as U32,
        /// The sealed grant.
        req 2 => pub sealed: SealedRekeyGrant,
    }
}

closed_map! {
    /// `GET /v1/account/grants`.
    pub struct GrantsResponse {
        /// The grant, or `null`.
        req 1 => pub grant: Option<StoredGrant>,
    }
}

closed_map! {
    /// One device of the account.
    pub struct DeviceInfo {
        /// Device.
        req 1 => pub device_id: Id16,
        /// Name.
        req 2 => pub name: String as DeviceNameText,
        /// Platform.
        req 3 => pub platform: String as TextLen<1, 32>,
        /// Last seen, or `null`.
        req 4 => pub last_seen: Option<u64>,
        /// Revoked.
        req 5 => pub revoked: bool,
    }
}

closed_map! {
    /// `GET /v1/account/devices`.
    pub struct DevicesResponse {
        /// Devices, ≤ 1024.
        req 1 => pub devices: Vec<DeviceInfo> as List<DeviceInfo, 0, 1024>,
    }
}

text_enum! {
    /// Kind of a vault created by a client.
    pub enum NewVaultKind {
        /// `personal`
        Personal = "personal",
        /// `shared`
        Shared = "shared",
    }
}

closed_map! {
    /// `POST /v1/vaults`.
    pub struct CreateVaultRequest {
        /// Kind.
        req 1 => pub kind: NewVaultKind,
        /// Genesis commit.
        req 2 => pub commit: SignedCommit,
        /// Records, ≤ 500.
        req 3 => pub records: Vec<Record> as List<Record, 0, MAX_PAGE>,
    }
    check check_create_vault;
}

fn check_create_vault(c: &CreateVaultRequest) -> Result<(), DecodeError> {
    check_genesis_commit(&c.commit)?;
    check_records_match_ops(&c.commit, &c.records)
}

closed_map! {
    /// A page of commits.
    pub struct CommitsResponse {
        /// Commits, ascending counter, gap-free, ≤ 500.
        req 1 => pub commits: Vec<SignedCommit> as List<SignedCommit, 0, MAX_PAGE>,
        /// Latest record of each item named in the ops, ≤ 500.
        req 2 => pub records: Vec<Record> as List<Record, 0, MAX_PAGE>,
        /// Vault head.
        req 3 => pub head: VaultHead,
    }
    check check_commits;
}

fn check_commits(c: &CommitsResponse) -> Result<(), DecodeError> {
    check_commit_page(&c.commits, &c.records, &c.head)
}

closed_map! {
    /// A snapshot page.
    pub struct SnapshotResponse {
        /// Head commit.
        req 1 => pub head_commit: SignedCommit,
        /// Records, ascending `item_id`, ≤ 500.
        req 2 => pub records: Vec<Record> as List<Record, 0, MAX_PAGE>,
        /// Next page cursor, or `null`.
        req 3 => pub next: Option<Id16>,
    }
    check check_snapshot;
}

/// `snapshot-records-sorted` and `snapshot-cursor`: the cursor is exclusive,
/// so `next` is set only on a page with records and names the last one
/// (SCR-03 decision 3).
fn check_snapshot(s: &SnapshotResponse) -> Result<(), DecodeError> {
    check_records_sorted(&s.records)?;
    match (&s.next, s.records.last()) {
        (None, _) => Ok(()),
        (Some(next), Some(last)) if *next == last.item_id => Ok(()),
        (Some(_), _) => broken(Rule::SnapshotCursor),
    }
}

closed_map! {
    /// Push a commit.
    pub struct CommitPushRequest {
        /// The commit.
        req 1 => pub commit: SignedCommit,
        /// Its records, ≤ 500.
        req 2 => pub records: Vec<Record> as List<Record, 0, MAX_PAGE>,
    }
    check check_push;
}

fn check_push(p: &CommitPushRequest) -> Result<(), DecodeError> {
    check_records_match_ops(&p.commit, &p.records)
}

closed_map! {
    /// Response to `CommitPushRequest`.
    pub struct CommitPushResponse {
        /// New head.
        req 1 => pub head: VaultHead,
    }
}

closed_map! {
    /// One record.
    pub struct RecordResponse {
        /// The record.
        req 1 => pub record: Record,
    }
}

closed_map! {
    /// Start a blob upload.
    pub struct BlobCreateRequest {
        /// Blob.
        req 1 => pub blob_id: Id16,
        /// Vault.
        req 2 => pub vault_id: Id16,
        /// Blob size, 584 … 104 989 256 bytes.
        req 3 => pub size: u64 as UintIn<584, 104_989_256>,
    }
}

closed_map! {
    /// Resume point of a blob upload.
    pub struct BlobCreateResponse {
        /// Chunks already stored.
        req 1 => pub chunks_stored: u64,
    }
}

closed_map! {
    /// Complete a blob upload.
    pub struct BlobCompleteRequest {
        /// SHA-512 of the whole ciphertext.
        req 1 => pub sha512: [u8; 64],
    }
}

closed_map! {
    /// SSE event: a vault changed.
    pub struct VaultEvent {
        /// Vault.
        req 1 => pub vault_id: Id16,
        /// Counter.
        req 2 => pub counter: u64,
    }
}

closed_map! {
    /// SSE event: the chain changed.
    pub struct ChainEvent {
        /// Head seq.
        req 1 => pub seq: u64 as ChainSeqAny,
    }
}

closed_map! {
    /// One audit event.
    pub struct AuditEvent {
        /// Id, ascending.
        req 1 => pub id: u64,
        /// Device, or `null`.
        req 2 => pub device_id: Option<Id16>,
        /// Kind, 1 … 64 bytes.
        req 3 => pub kind: String as TextLen<1, 64>,
        /// Source address, 0 … 64 bytes, or `null`.
        req 4 => pub source: Option<String> as Nullable<TextLen<0, 64>>,
        /// Time.
        req 5 => pub time: u64,
    }
}

closed_map! {
    /// An audit page.
    pub struct AuditResponse {
        /// Events, ids strictly ascending, ≤ 500.
        req 1 => pub events: Vec<AuditEvent> as List<AuditEvent, 0, MAX_PAGE>,
    }
    check check_audit;
}

/// `audit-ascending`: event ids are unique and strictly ascending (SCR-03
/// decision 7).
fn check_audit(a: &AuditResponse) -> Result<(), DecodeError> {
    if strictly_ascending(a.events.iter().map(|e| e.id)) {
        Ok(())
    } else {
        broken(Rule::AuditAscending)
    }
}
