// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! API v1 request and response bodies (`spec/cddl/70-api.cddl`,
//! `spec/api.md`). All are closed integer-keyed maps.
//!
//! Rules that relate several signed objects or envelopes to each other
//! (hash links, entry types expected by a request, records against ops,
//! grant sets) need hashes or chain state and belong to `pr-account`,
//! `pr-vault` and the server (ADR 0521).

use crate::account::{KeyEnvelope, PwEnvelope, RecoveryEnvelope, SignedChainEntry};
use crate::cbor::{Reader, Writer};
use crate::codec::{List, Nullable, Schema, Secret, Signature, TextLen, U32, UintIn};
use crate::common::{
    AeadSealed, ChainHead, ChainSeqAny, Id16, KemCt, KemPub, Key32, SealedTo, SigPub, VaultHead,
};
use crate::error::{DecodeError, Rule};
use crate::limits::MAX_PAGE;
use crate::vault::{Record, SignedCommit, check_genesis_commit, check_records_sorted};
use alloc::string::String;
use alloc::vec::Vec;

/// `EmptyBody = {}` (also the payload of `recovery_revoke`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EmptyBody;

impl Schema for EmptyBody {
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
    check_genesis_commit(&g.commit)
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
        req 4 => pub name: String as TextLen<1, 64>,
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
        req 3 => pub sealed_payload: AeadSealed,
    }
}

closed_map! {
    /// Pairing status.
    pub struct PairingStatusResponse {
        /// Hello, or `null`.
        req 1 => pub hello: Option<PairingHello>,
        /// Hand-over, or `null`.
        req 2 => pub handover: Option<PairingHandover>,
    }
}

closed_map! {
    /// Bootstrap of a new device.
    pub struct BootstrapResponse {
        /// Chain page, ascending seq, 1 … 500.
        req 1 => pub chain: Vec<SignedChainEntry> as List<SignedChainEntry, 1, MAX_PAGE>,
        /// Password envelope.
        req 2 => pub pw_envelope: PwEnvelope,
        /// Key envelope.
        req 3 => pub key_envelope: KeyEnvelope,
        /// Seq of the chain head.
        req 4 => pub head_seq: u64 as ChainSeqAny,
        /// Recovery envelope, or `null` (PROVISIONAL).
        req 5 => pub recovery_envelope: Option<RecoveryEnvelope>,
    }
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
    /// Identity challenge for a recovery login (PROVISIONAL, R-01).
    pub struct AuthIdentityChallengeRequest {
        /// Account.
        req 1 => pub account_id: Id16,
    }
}

closed_map! {
    /// Recovery login with the identity key (PROVISIONAL, R-01).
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
}

closed_map! {
    /// Append one chain entry.
    pub struct ChainAppendRequest {
        /// The entry.
        req 1 => pub entry: SignedChainEntry,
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
}

closed_map! {
    /// Verifiers after a restore (ADR 0122); at least one key.
    pub struct VerifierUpdateRequest {
        /// `k_auth`.
        opt 1 => pub k_auth: Key32,
        /// `recovery_auth`.
        opt 2 => pub recovery_auth: Key32,
    }
    check check_verifier_update;
}

/// `verifier-update`: at least one of the two keys.
fn check_verifier_update(v: &VerifierUpdateRequest) -> Result<(), DecodeError> {
    if v.k_auth.is_some() || v.recovery_auth.is_some() {
        Ok(())
    } else {
        Err(DecodeError::Rule(Rule::VerifierUpdate))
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
}

closed_map! {
    /// Set or replace the recovery envelope (PROVISIONAL, R-01).
    pub struct RecoveryUpdateRequest {
        /// Recovery envelope.
        req 1 => pub recovery_envelope: RecoveryEnvelope,
        /// `recovery_set` entry.
        req 2 => pub entry: SignedChainEntry,
        /// `recovery_auth`.
        req 3 => pub recovery_auth: Key32,
    }
}

closed_map! {
    /// A rotation grant for one remaining device.
    pub struct DeviceGrant {
        /// Remaining device.
        req 1 => pub device_id: Id16,
        /// `RekeyGrant` sealed to its `DK_kem`.
        req 2 => pub sealed: SealedTo,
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
}

closed_map! {
    /// A stored rotation grant.
    pub struct StoredGrant {
        /// Account epoch.
        req 1 => pub epoch: u32 as U32,
        /// The sealed grant.
        req 2 => pub sealed: SealedTo,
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
        req 2 => pub name: String as TextLen<1, 64>,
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
    check_genesis_commit(&c.commit)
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

fn check_snapshot(s: &SnapshotResponse) -> Result<(), DecodeError> {
    check_records_sorted(&s.records)
}

closed_map! {
    /// Push a commit.
    pub struct CommitPushRequest {
        /// The commit.
        req 1 => pub commit: SignedCommit,
        /// Its records, ≤ 500.
        req 2 => pub records: Vec<Record> as List<Record, 0, MAX_PAGE>,
    }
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
        /// Events, ≤ 500.
        req 1 => pub events: Vec<AuditEvent> as List<AuditEvent, 0, MAX_PAGE>,
    }
}
