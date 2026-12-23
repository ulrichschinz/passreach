// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The structure family of each fuzz target. Shared by the fuzz crate and
//! `crates/pr-format/tests/fuzz_corpus.rs` (which checks that each target's
//! committed corpus holds a valid instance of each of its structures).

/// `spec/cddl/00-common.cddl`.
pub const COMMON: &[&str] = &[
    "AeadSealed",
    "SealedTo",
    "SealInfo",
    "VaultHead",
    "ChainHead",
];

/// `spec/cddl/10-account.cddl`.
pub const ACCOUNT: &[&str] = &[
    "KdfParams",
    "PwEnvelopeHeader",
    "PwEnvelope",
    "KeyEnvelopeHeader",
    "KeyEnvelope",
    "IdentityKeys",
    "VaultRootInput",
    "RecoveryEnvelopeHeader",
    "RecoveryEnvelope",
    "RekeyGrant",
    "DeviceCert",
    "GenesisPayload",
    "DeviceRevokePayload",
    "DeviceRenamePayload",
    "PwEnvelopeHashPayload",
    "SecurityStatePayload",
    "IdentityRotatePayload",
    "RecoverySetPayload",
    "RotationBeginPayload",
    "RotationEndPayload",
    "ChainEntry",
    "ChainGenesis",
    "ChainDeviceAdd",
    "ChainDeviceAddRecovery",
    "ChainDeviceRevoke",
    "ChainDeviceRename",
    "ChainPwEnvelopeHash",
    "ChainSecurityState",
    "ChainIdentityRotate",
    "ChainRecoverySet",
    "ChainRecoveryRevoke",
    "ChainRotationBegin",
    "ChainRotationEnd",
    "SignedChainEntry",
];

/// `spec/cddl/20-vault.cddl`.
pub const VAULT: &[&str] = &[
    "RecordKeyAad",
    "RecordBodyAad",
    "Record",
    "CommitOp",
    "Commit",
    "SignedCommit",
    "StateList",
    "AttachmentChunkAad",
];

/// `spec/cddl/30-item.cddl` (open schemas).
pub const ITEM: &[&str] = &[
    "ItemBody",
    "Field",
    "Uri",
    "PasswordHistoryEntry",
    "Attachment",
    "SigilOverride",
    "AppLink",
    "Passkey",
    "Conflict",
    "AccountSettingsBody",
    "MatchConfirmation",
    "ContactBody",
];

/// `spec/cddl/40-pairing-session.cddl`, `50-local.cddl`, `60-sharing.cddl`.
pub const SESSION: &[&str] = &[
    "PairingMacInput",
    "PairingConfirmMacInput",
    "SasInput",
    "PairingTranscript",
    "PairingPayload",
    "AuthSigInput",
    "IdentityAuthSigInput",
    "ServerResponseSigInput",
    "LocalSealedHeader",
    "LocalSealed",
    "ExportHeader",
    "ServerSealHeader",
    "ExportFile",
    "ServerBackupChunkHeader",
    "DeviceKeys",
    "PinSlotHeader",
    "PinSlot",
    "PrfSlotHeader",
    "PrfSlot",
    "RekeyPending",
    "MemberPayload",
    "MemberLogEntry",
    "SignedMemberLogEntry",
    "VaultKeyGrant",
    "SignedVaultKeyGrant",
    "ContactCard",
    "SignedContactCard",
];

/// `spec/cddl/70-api.cddl`: every structure not in another family.
pub fn api() -> Vec<&'static str> {
    pr_format::STRUCTURES
        .iter()
        .copied()
        .filter(|n| {
            ![COMMON, ACCOUNT, VAULT, ITEM, SESSION]
                .iter()
                .any(|f| f.contains(n))
        })
        .collect()
}

/// The fuzz target whose family holds `name` (`common`, `account`, `vault`,
/// `item`, `session` or `api`).
pub fn family_of(name: &str) -> &'static str {
    [
        ("common", COMMON),
        ("account", ACCOUNT),
        ("vault", VAULT),
        ("item", ITEM),
        ("session", SESSION),
    ]
    .iter()
    .find(|(_, f)| f.contains(&name))
    .map_or("api", |(t, _)| t)
}
