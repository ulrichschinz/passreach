// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every structure by its CDDL rule name, with its size limit: the
//! [`Wire`] implementations, the list [`STRUCTURES`] and [`roundtrip`], which
//! the spec-vector tests, the WASM harness and the fuzz targets use.

use crate::account::*;
use crate::api::*;
use crate::codec::Wire;
use crate::common::*;
use crate::error::{DecodeError, EncodeError};
use crate::item::*;
use crate::limits::{
    MAX_COMMIT_BYTES, MAX_ITEM_BODY_BYTES, MAX_LOCAL_SEALED_BYTES, MAX_MESSAGE_BYTES,
    MAX_PAGE_RESPONSE_BYTES, MAX_RECORD_BYTES, MAX_REKEY_PENDING_BYTES, MAX_REQUEST_BYTES,
};
use crate::local::*;
use crate::pairing::*;
use crate::sharing::*;
use crate::vault::*;
use alloc::vec::Vec;

/// Outcome of [`roundtrip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Roundtrip {
    /// The decoder rejected the input.
    Rejected(DecodeError),
    /// The decoder accepted the input; this is the encoding of the decoded
    /// value (for a valid input, the input itself).
    Accepted(Result<Vec<u8>, EncodeError>),
}

fn run<T: Wire>(bytes: &[u8]) -> Roundtrip {
    match T::decode(bytes) {
        Err(e) => Roundtrip::Rejected(e),
        Ok(v) => Roundtrip::Accepted(v.encode()),
    }
}

const MSG: usize = MAX_MESSAGE_BYTES;
const REQ: usize = MAX_REQUEST_BYTES;
const ITEM: usize = MAX_ITEM_BODY_BYTES;
const PAGE: usize = MAX_PAGE_RESPONSE_BYTES;

wire! {
    // 00-common
    AeadSealed => MSG,
    SealedTo => MSG,
    SealInfo => MSG,
    VaultHead => MSG,
    ChainHead => MSG,
    // 10-account
    KdfParams => MSG,
    PwEnvelopeHeader => MSG,
    PwEnvelope => MSG,
    KeyEnvelopeHeader => MSG,
    KeyEnvelope => MSG,
    IdentityKeys => MSG,
    RecoveryEnvelopeHeader => MSG,
    RecoveryEnvelope => MSG,
    RekeyGrant => MSG,
    DeviceCert => MSG,
    GenesisPayload => MSG,
    DeviceRevokePayload => MSG,
    DeviceRenamePayload => MSG,
    PwEnvelopeHashPayload => MSG,
    SecurityStatePayload => MSG,
    IdentityRotatePayload => MSG,
    RecoverySetPayload => MSG,
    RotationBeginPayload => MSG,
    RotationEndPayload => MSG,
    ChainEntry => MSG,
    ChainGenesis => MSG,
    ChainDeviceAdd => MSG,
    ChainDeviceAddRecovery => MSG,
    ChainDeviceRevoke => MSG,
    ChainDeviceRename => MSG,
    ChainPwEnvelopeHash => MSG,
    ChainSecurityState => MSG,
    ChainIdentityRotate => MSG,
    ChainRecoverySet => MSG,
    ChainRecoveryRevoke => MSG,
    ChainRotationBegin => MSG,
    ChainRotationEnd => MSG,
    SignedChainEntry => MSG,
    // 20-vault
    RecordKeyAad => MSG,
    RecordBodyAad => MSG,
    Record => MAX_RECORD_BYTES,
    CommitOp => MSG,
    Commit => MAX_COMMIT_BYTES,
    SignedCommit => MAX_COMMIT_BYTES,
    StateList => MSG,
    AttachmentChunkAad => MSG,
    // 30-item
    ItemBody => ITEM,
    Field => ITEM,
    Uri => ITEM,
    PasswordHistoryEntry => ITEM,
    Attachment => ITEM,
    SigilOverride => ITEM,
    AppLink => ITEM,
    Passkey => ITEM,
    Conflict => ITEM,
    VaultKeysBody => ITEM,
    AccountSettingsBody => ITEM,
    MatchConfirmation => ITEM,
    ContactBody => ITEM,
    // 40-pairing-session
    PairingMacInput => MSG,
    PairingConfirmMacInput => MSG,
    SasInput => MSG,
    PairingTranscript => MSG,
    PairingPayload => MSG,
    AuthSigInput => MSG,
    IdentityAuthSigInput => MSG,
    ServerResponseSigInput => MSG,
    // 50-local
    LocalSealedHeader => MSG,
    LocalSealed => MAX_LOCAL_SEALED_BYTES,
    ExportHeader => MSG,
    ServerSealHeader => MSG,
    ExportFile => MAX_LOCAL_SEALED_BYTES,
    ServerBackupChunkHeader => MSG,
    DeviceKeys => MSG,
    PinSlotHeader => MSG,
    PinSlot => MSG,
    PrfSlotHeader => MSG,
    PrfSlot => MSG,
    RekeyPending => MAX_REKEY_PENDING_BYTES,
    // 60-sharing
    MemberPayload => MSG,
    MemberLogEntry => MSG,
    SignedMemberLogEntry => MSG,
    VaultKeyGrant => MSG,
    SignedVaultKeyGrant => MSG,
    ContactCard => MSG,
    SignedContactCard => MSG,
    // 70-api
    EmptyBody => REQ,
    ErrorBody => MSG,
    ServerLimits => MSG,
    ServerInfoResponse => MSG,
    HealthResponse => MSG,
    VaultGenesis => REQ,
    CreateAccountRequest => REQ,
    CreateAccountResponse => MSG,
    PairingCreateRequest => REQ,
    PairingHello => REQ,
    PairingHandover => REQ,
    PairingConfirm => REQ,
    PairingStatusResponse => MSG,
    BootstrapResponse => MSG,
    AuthChallengeRequest => REQ,
    AuthChallengeResponse => MSG,
    AuthDeviceRequest => REQ,
    AuthDeviceResponse => MSG,
    AuthEmergencyKitRequest => REQ,
    AuthIdentityChallengeRequest => REQ,
    AuthIdentityRequest => REQ,
    AuthEmergencyKitResponse => MSG,
    Quota => MSG,
    VaultInfo => MSG,
    AccountResponse => MSG,
    ChainListResponse => MSG,
    ChainAppendRequest => REQ,
    RestoreUploadRequest => REQ,
    VerifierUpdateRequest => REQ,
    ReconcileRequest => REQ,
    ReconcileResponse => MSG,
    RestorePhase => MSG,
    ChainAppendResponse => MSG,
    EnvelopeUpdateRequest => REQ,
    RecoveryUpdateRequest => REQ,
    DeviceGrant => REQ,
    RekeyRequest => REQ,
    StoredGrant => MSG,
    GrantsResponse => MSG,
    DeviceInfo => MSG,
    DevicesResponse => MSG,
    CreateVaultRequest => REQ,
    CommitsResponse => PAGE,
    SnapshotResponse => PAGE,
    CommitPushRequest => REQ,
    CommitPushResponse => MSG,
    RecordResponse => MSG,
    BlobCreateRequest => REQ,
    BlobCreateResponse => MSG,
    BlobCompleteRequest => REQ,
    VaultEvent => MSG,
    ChainEvent => MSG,
    AuditEvent => MSG,
    AuditResponse => MSG,
}

/// `vault-heads` is a helper rule of the CDDL, not a structure with vectors,
/// but it is decoded on its own (`DeviceRevokePayload`, `PairingPayload`).
impl Wire for VaultHeads {
    const NAME: &'static str = "vault-heads";
    const MAX_BYTES: usize = crate::codec::min(<Self as crate::codec::Schema>::MAX, MSG);
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        crate::codec::decode_top(bytes, Self::MAX_BYTES, MSG)
    }
    fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        crate::codec::encode_top(self, Self::MAX_BYTES, MSG)
    }
}
