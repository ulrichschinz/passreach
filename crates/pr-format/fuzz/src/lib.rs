// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared fuzz oracles for pr-format.
//!
//! Every input goes to every decoder of one structure family and to the
//! profile validator. Oracles:
//!
//! * no panic, no abort, no runaway allocation (libFuzzer's `-malloc_limit_mb`);
//! * whenever a decoder accepts, `encode(decode(b)) == b` (the encoder's own
//!   self-check also proves `decode(encode(x)) == x`);
//! * whatever a typed decoder accepts, the profile validator accepts;
//! * the profile verdict agrees with the independent minicbor-based validator
//!   (`differential` target only).

#![forbid(unsafe_code)]

use pr_format::{RawCbor, Roundtrip, roundtrip, validate};

#[path = "../../tests/common/mini.rs"]
pub mod mini;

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
    "RecoveryEnvelopeHeader",
    "RecoveryEnvelope",
    "RekeyGrant",
    "DeviceCert",
    "GenesisPayload",
    "DeviceRevokePayload",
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
    "VaultKeysBody",
    "AccountSettingsBody",
    "MatchConfirmation",
    "ContactBody",
];

/// `spec/cddl/40-pairing-session.cddl`, `50-local.cddl`, `60-sharing.cddl`.
pub const SESSION: &[&str] = &[
    "PairingMacInput",
    "SasInput",
    "PairingTranscript",
    "PairingPayload",
    "AuthSigInput",
    "IdentityAuthSigInput",
    "ServerResponseSigInput",
    "LocalSealedHeader",
    "LocalSealed",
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

/// Run the oracles for every structure in `names`.
pub fn check(names: &[&str], data: &[u8]) {
    let profile = validate(data);
    if let Ok(raw) = RawCbor::new(data) {
        assert_eq!(raw.as_bytes(), data);
    }
    for name in names {
        match roundtrip(name, data) {
            None => panic!("unknown structure {name}"),
            Some(Roundtrip::Rejected(_)) => {}
            Some(Roundtrip::Accepted(out)) => {
                let out =
                    out.unwrap_or_else(|e| panic!("{name}: accepted value does not encode: {e:?}"));
                assert_eq!(out, data, "{name}: encode(decode(b)) != b");
                assert!(
                    profile.is_ok(),
                    "{name}: typed decoder accepted what the profile rejects"
                );
            }
        }
    }
}

/// Profile verdict of pr-format and of the minicbor-based validator agree.
pub fn differential(data: &[u8]) {
    let ours = validate(data).is_ok();
    assert_eq!(
        ours,
        mini::valid(data),
        "pr-format vs minicbor profile verdict"
    );
}
