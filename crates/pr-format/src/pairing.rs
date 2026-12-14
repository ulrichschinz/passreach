// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Pairing and session inputs (`spec/cddl/40-pairing-session.cddl`,
//! `protocol.md` §9–§10). These structures are hashed, MACed, signed or
//! sealed; except for `PairingPayload` (inside a seal) they are never sent.

use crate::codec::{Secret, TextLen, UintIn};
use crate::common::{ChainHead, Hash32, Id16, KemCt, KemPub, Key32, SigPub, VaultHeads};
use crate::error::{DecodeError, Rule};
use alloc::string::String;

closed_array! {
    /// Input of the MAC of the new device's decision on the safety number
    /// (ADR 0124, SCR-08).
    pub struct PairingConfirmMacInput: "pairing-confirm" {
        /// Mailbox id.
        pub pairing_id: Id16,
        /// MAC of the hello the decision answers.
        pub hello_mac: [u8; 64],
        /// `true`: the safety numbers match; `false`: reject.
        pub accept: bool,
    }
}

closed_array! {
    /// Input of the pairing MAC.
    pub struct PairingMacInput: "pairing-mac" {
        /// The new device.
        pub device_id: Id16,
        /// Its `DK_sig_pub`.
        pub dk_sig_pub: SigPub,
        /// Its `DK_kem_pub`.
        pub dk_kem_pub: KemPub,
        /// Device name, 1 … 64 bytes.
        pub name: String as TextLen<1, 64>,
        /// Platform name, 1 … 32 bytes.
        pub platform: String as TextLen<1, 32>,
    }
}

closed_array! {
    /// Input of the safety number (SAS).
    pub struct SasInput: "sas" {
        /// The 20-byte pairing secret.
        pub ps: Secret<20>,
        /// `DK_sig_pub` of the new device.
        pub dk_sig_pub: SigPub,
        /// `DK_kem_pub` of the new device.
        pub dk_kem_pub: KemPub,
        /// Genesis hash of the account.
        pub genesis_hash: Hash32,
        /// Account.
        pub account_id: Id16,
    }
}

closed_array! {
    /// AAD of the pairing hand-over seal.
    pub struct PairingTranscript: "pairing-transcript" {
        /// Account.
        pub account_id: Id16,
        /// Genesis hash.
        pub genesis_hash: Hash32,
        /// Pairing id.
        pub pairing_id: Id16,
        /// The new device.
        pub new_device_id: Id16,
        /// Its `DK_sig_pub`.
        pub dk_sig_pub: SigPub,
        /// Its `DK_kem_pub`.
        pub dk_kem_pub: KemPub,
        /// Device name.
        pub name: String as TextLen<1, 64>,
        /// Platform name.
        pub platform: String as TextLen<1, 32>,
        /// The pairing MAC.
        pub mac: [u8; 64],
        /// The existing device.
        pub existing_device_id: Id16,
        /// KEM ciphertext of the hand-over.
        pub kem_ct: KemCt,
    }
}

closed_array! {
    /// Plaintext of the pairing hand-over.
    pub struct PairingPayload: "pairing-payload" {
        /// Account.
        pub account_id: Id16,
        /// URK.
        pub urk: Key32,
        /// ASK.
        pub ask: Key32,
        /// Chain head.
        pub chain_head: ChainHead,
        /// Vault heads, at least the account vault.
        pub vault_heads: VaultHeads,
        /// The existing device.
        pub existing_device_id: Id16,
    }
}

closed_array! {
    /// Signed by `DK_sig` with label `passreach/v1/auth`.
    pub struct AuthSigInput: "auth" {
        /// `H(srv_sig_pub)`.
        pub server_id: Hash32,
        /// Device.
        pub device_id: Id16,
        /// Server nonce.
        pub nonce: [u8; 32],
    }
}

closed_array! {
    /// Signed by `IK_sig` with label `passreach/v1/recovery-login` (PROVISIONAL, R-01).
    pub struct IdentityAuthSigInput: "auth-identity" {
        /// `H(srv_sig_pub)`.
        pub server_id: Hash32,
        /// Account.
        pub account_id: Id16,
        /// Server nonce.
        pub nonce: [u8; 32],
    }
}

text_enum! {
    /// HTTP method of a signed response.
    pub enum HttpMethod {
        /// `GET`
        Get = "GET",
        /// `POST`
        Post = "POST",
        /// `PUT`
        Put = "PUT",
        /// `DELETE`
        Delete = "DELETE",
    }
}

closed_array! {
    /// Signed by `SRV_sig` with label `passreach/v1/server-response`.
    pub struct ServerResponseSigInput: "server-response" {
        /// Request method.
        pub method: HttpMethod,
        /// Path plus `?query` exactly as sent, 1 … 2048 bytes.
        pub target: String as TextLen<1, 2048>,
        /// `H(request body)`.
        pub request_body_hash: Hash32,
        /// HTTP status, 100 … 599.
        pub status: u64 as UintIn<100, 599>,
        /// `H(response body)`.
        pub response_body_hash: Hash32,
        /// Client nonce; all zero only on a `400`, `429` or `503`.
        pub nonce: [u8; 16],
    }
    check check_response_sig_input;
}

/// `response-zero-nonce`: the all-zero nonce stands in for a missing or
/// invalid request nonce, which only `400`, `429` and `503` answer
/// (`spec/api.md` §1.7, SCR-03 decision 1).
fn check_response_sig_input(v: &ServerResponseSigInput) -> Result<(), DecodeError> {
    if v.nonce == [0; 16] && !matches!(v.status, 400 | 429 | 503) {
        Err(DecodeError::Rule(Rule::ResponseZeroNonce))
    } else {
        Ok(())
    }
}
