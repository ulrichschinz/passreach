// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Local storage formats (`spec/cddl/50-local.cddl`, `protocol.md` §11,
//! PROVISIONAL). Never sent to the server.

use crate::account::KdfParams;
use crate::codec::{Bytes, SecretBytes, SecretBytesIn, TextLen, U32};
use crate::common::{Hash32, Id16, KemPriv, Key32, SealedKey, SealedLocal, SigPriv};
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
    }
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
        /// The sealed URK.
        pub sealed_urk: SealedKey,
    }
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
