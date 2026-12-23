// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Local storage formats (`spec/cddl/50-local.cddl`, `protocol.md` §11,
//! SCR-06, SCR-12). Never sent to the server. `PrfSlot` is reserved and not
//! part of the G0 freeze.

use crate::account::KdfParams;
use crate::codec::{Bytes, SecretBytes, SecretBytesIn, TextLen, U32, UintIn};
use crate::common::{Hash32, Id16, KemPriv, Key32, SealedKey, SealedLocal, SigPriv};
use crate::error::DecodeError;
use alloc::string::String;
use alloc::vec::Vec;

text_enum! {
    /// What a `LocalSealed` holds.
    pub enum LocalPurpose {
        /// `DeviceKeys`.
        DeviceKeys = "device-keys",
        /// The persisted local index.
        LocalIndex = "local-index",
        /// `RekeyPending`.
        RekeyPending = "rekey-pending",
    }
}

closed_array! {
    /// AAD of `LocalSealed`.
    pub struct LocalSealedHeader: "local-sealed" {
        /// Account.
        pub account_id: Id16,
        /// Purpose.
        pub purpose: LocalPurpose,
    }
}

text_enum! {
    /// What a server-local seal of `passreachd` holds (SCR-12, SCR-13).
    pub enum ServerSealPurpose {
        /// The wrapped `SRV_sig` seed (ADR 0694, 0739); scope is
        /// `H("passreachd/server-seed")`.
        ServerSeed = "server-seed",
        /// The same, wrapped before SCR-13; only opened.
        OldServerSeed = "device-keys",
        /// A server backup of version 1 (ADR 0688); scope is the
        /// `server_id`; only opened. Newer ones: [`ServerBackupChunkHeader`].
        ServerBackup = "server-backup",
    }
}

closed_array! {
    /// AAD of a server-local seal (SCR-12). Shares its struct type with
    /// [`LocalSealedHeader`]; the 32-byte scope in place of the 16-byte
    /// account id keeps the two apart.
    pub struct ServerSealHeader: "local-sealed" {
        /// What the seal belongs to, see [`ServerSealPurpose`].
        pub scope: Hash32,
        /// Purpose.
        pub purpose: ServerSealPurpose,
    }
}

closed_array! {
    /// AAD of an encrypted PassReach export `ExportFile` (SCR-09, ADR 0685).
    pub struct ExportHeader: "export" {
        /// Argon2id parameters of the export password.
        pub kdf: KdfParams,
        /// Argon2id salt.
        pub salt: Hash32,
    }
}

closed_array! {
    /// Encrypted PassReach export PRX1 (SCR-09): the payload sealed under
    /// `HKDF(Argon2id(export password), "passreach/v1/export")`.
    pub struct ExportFile: "export" {
        /// Argon2id parameters of the export password.
        pub kdf: KdfParams,
        /// Argon2id salt.
        pub salt: Hash32,
        /// `aead_seal(K_export, aad = ExportHeader, payload)`.
        pub sealed: SealedLocal,
    }
}

closed_array! {
    /// AAD of one chunk of a server backup (SCR-13, ADR 0736).
    pub struct ServerBackupChunkHeader: "server-backup" {
        /// The server the backup is of.
        pub server_id: Hash32,
        /// Random for every backup.
        pub backup_id: Id16,
        /// 0-based chunk number.
        pub index: u64,
        /// `true` only for the last chunk.
        pub last: bool,
    }
}

closed_array! {
    /// A locally sealed blob.
    pub struct LocalSealed: "local-sealed" {
        /// Account.
        pub account_id: Id16,
        /// Purpose.
        pub purpose: LocalPurpose,
        /// The seal (ciphertext up to 64 MiB + tag).
        pub sealed: SealedLocal,
    }
}

closed_array! {
    /// Plaintext for purpose `device-keys`.
    pub struct DeviceKeys: "device-keys" {
        /// Device.
        pub device_id: Id16,
        /// `DK_sig` private seeds.
        pub dk_sig_priv: SigPriv,
        /// `DK_kem` private seed.
        pub dk_kem_priv: KemPriv,
    }
}

closed_array! {
    /// AAD of the PIN slot.
    pub struct PinSlotHeader: "pin-slot" {
        /// Account.
        pub account_id: Id16,
        /// Argon2id parameters.
        pub kdf: KdfParams,
        /// Salt.
        pub salt: Hash32,
        /// Pepper holder: 0 none (Firefox, Chrome fallback), 1 the Chrome
        /// offscreen document (SCR-06).
        pub holder: u64 as UintIn<0, 1>,
        /// Id of the holder's pepper: present exactly when `holder` is 1.
        pub pepper_id: Option<Id16>,
    }
    check check_pin_header;
}

/// `pin-holder`: `pepper_id` is `null` for holder 0 and an id for holder 1
/// (a CDDL group choice, so a mismatch is a schema error).
fn check_pin_holder(holder: u64, pepper_id: Option<&Id16>) -> Result<(), DecodeError> {
    if (holder == 1) == pepper_id.is_some() {
        Ok(())
    } else {
        Err(DecodeError::InvalidValue)
    }
}

fn check_pin_header(h: &PinSlotHeader) -> Result<(), DecodeError> {
    check_pin_holder(h.holder, h.pepper_id.as_ref())
}

fn check_pin_slot(s: &PinSlot) -> Result<(), DecodeError> {
    check_pin_holder(s.holder, s.pepper_id.as_ref())
}

closed_array! {
    /// URK under Argon2id(PIN), in `storage.session` only.
    pub struct PinSlot: "pin-slot" {
        /// Account.
        pub account_id: Id16,
        /// Argon2id parameters.
        pub kdf: KdfParams,
        /// Salt.
        pub salt: Hash32,
        /// Pepper holder (see [`PinSlotHeader`]).
        pub holder: u64 as UintIn<0, 1>,
        /// Id of the holder's pepper, present exactly when `holder` is 1.
        pub pepper_id: Option<Id16>,
        /// Failed attempts, 0 … 5, written before each attempt; not
        /// authenticated (`protocol.md` §11.2).
        pub failures: u64 as UintIn<0, 5>,
        /// The sealed URK.
        pub sealed_urk: SealedKey,
    }
    check check_pin_slot;
}

closed_array! {
    /// AAD of the passkey PRF slot.
    pub struct PrfSlotHeader: "prf-slot" {
        /// Account.
        pub account_id: Id16,
        /// Server host name (A-label form), 1 … 253 bytes.
        pub rp_id: String as TextLen<1, 253>,
        /// Credential id, 16 … 1023 bytes.
        pub credential_id: Vec<u8> as Bytes<16, 1023>,
        /// PRF input.
        pub prf_input: [u8; 32],
    }
}

closed_array! {
    /// URK under a WebAuthn PRF output (`protocol.md` §11.3).
    pub struct PrfSlot: "prf-slot" {
        /// Account.
        pub account_id: Id16,
        /// Server host name (A-label form), 1 … 253 bytes.
        pub rp_id: String as TextLen<1, 253>,
        /// Credential id, 16 … 1023 bytes.
        pub credential_id: Vec<u8> as Bytes<16, 1023>,
        /// PRF input.
        pub prf_input: [u8; 32],
        /// The sealed URK.
        pub sealed_urk: SealedKey,
    }
}

closed_array! {
    /// Write-ahead record of a rotation (`protocol.md` §8.1, ADR 0121).
    pub struct RekeyPending: "rekey-pending" {
        /// Account.
        pub account_id: Id16,
        /// The new account epoch.
        pub epoch: u32 as U32,
        /// New URK.
        pub urk_new: Key32,
        /// New ASK.
        pub ask_new: Key32,
        /// New `IK_sig` private seeds.
        pub ik_sig_priv_new: SigPriv,
        /// New `IK_kem` private seed.
        pub ik_kem_priv_new: KemPriv,
        /// Exact bytes of the `PUT /v1/account/rekey` body, 1 … 9 MiB. They
        /// carry the new `k_auth` in clear, so they are a [`SecretBytes`].
        pub request: SecretBytes as SecretBytesIn<1, 9_437_184>,
        /// Creation time.
        pub created_at: u64,
    }
}
