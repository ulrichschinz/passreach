// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The label register of `spec/labels.md` (`08` §9) as constants.
//!
//! Every derived key, signature, MAC and labelled hash uses exactly one of
//! these labels. Signature labels are typed ([`crate::SignatureLabel`]), so
//! that a signature cannot be made under an HKDF or hash label; the others
//! are plain strings for [`crate::hkdf`] and [`crate::labelled_hash`].
//! A test compares this module with `spec/labels.md`.

use crate::SignatureLabel;

// --- HKDF info labels ---------------------------------------------------------

/// HKDF info: encryption key inside `aead_seal` (protocol §3.2).
pub const AEAD_ENC: &str = "passreach/v1/aead/enc";
/// HKDF info: key-commitment tag inside `aead_seal` (protocol §3.2).
pub const AEAD_COMMIT: &str = "passreach/v1/aead/commit";
/// HKDF info (followed by `account_id`): root key from Argon2id output and ASK (protocol §4.1).
pub const PW_ROOT: &str = "passreach/v1/pw-root";
/// HKDF-Expand info: `K_unlock`, opens the password envelope (protocol §4.1).
pub const UNLOCK: &str = "passreach/v1/unlock";
/// HKDF-Expand info: `K_auth`, emergency-kit login (protocol §4.1).
pub const SERVER_AUTH: &str = "passreach/v1/server-auth";
/// HKDF info: `VK_account` from URK (protocol §6.6).
pub const ACCOUNT_VAULT: &str = "passreach/v1/account-vault";
/// HKDF info: HMAC key for `PairingMacInput` (protocol §9.1).
pub const PAIRING_MAC: &str = "passreach/v1/pairing/mac";
/// HKDF info: key of the key envelope, from URK (protocol §4.3).
pub const IDENTITY: &str = "passreach/v1/identity";
/// HKDF info: hand-over key from KEM secret and pairing secret (protocol §9.1).
pub const SEAL_PAIRING: &str = "passreach/v1/seal/pairing";
/// HKDF info: key of the recovery envelope (protocol §4.4; not `seal_to`).
pub const SEAL_RECOVERY: &str = "passreach/v1/seal/recovery";
/// HKDF info: export format PRX1 (reserved, C-09).
pub const EXPORT: &str = "passreach/v1/export";
/// HKDF info: PIN slot key from Argon2id(PIN) (protocol §11.2).
pub const PIN_UNLOCK: &str = "passreach/v1/pin-unlock";
/// HKDF info: persisted local search index (protocol §11.1).
pub const LOCAL_INDEX: &str = "passreach/v1/local-index";
/// HKDF info: local seal of the device private keys, from URK (protocol §11.1).
pub const DEVICE_KEYS: &str = "passreach/v1/device-keys";
/// HKDF info: key of the passkey PRF slot (protocol §11.3).
pub const PRF_UNLOCK: &str = "passreach/v1/prf-unlock";
/// HKDF info: `recovery_auth` from the recovery code (protocol §4.4).
pub const RECOVERY_AUTH: &str = "passreach/v1/recovery-auth";
/// HKDF info: local seal of the rekey write-ahead record (protocol §8.1).
pub const REKEY_PENDING: &str = "passreach/v1/rekey-pending";

// --- labelled-hash labels -----------------------------------------------------

/// Labelled hash: safety number (`SasInput`, protocol §9.1).
pub const SAS: &str = "passreach/v1/sas";
/// Labelled hash: mailbox id from the pairing secret (protocol §9.1).
pub const PAIRING_ID: &str = "passreach/v1/pairing-id";
/// Labelled hash: computed sigils (`09` §5).
pub const SIGIL: &str = "passreach/v1/sigil";
/// Labelled hash: home seal (`09` §5).
pub const HOME_SEAL: &str = "passreach/v1/home-seal";
/// Labelled hash: check bits of the ASK text form (protocol §9.3).
pub const KIT_CHECK: &str = "passreach/v1/kit-check";

// --- seal_to labels (SealInfo) ------------------------------------------------

/// `seal_to` label: rotation grant to a device (protocol §8.2).
pub const SEAL_REKEY: &str = "passreach/v1/seal/rekey";
/// `seal_to` label: shared vault key to a member (protocol §12).
pub const SEAL_VAULT_KEY: &str = "passreach/v1/seal/vault-key";

// --- signature labels ---------------------------------------------------------

/// Signature label: account chain entries (protocol §5.3).
pub const CHAIN: SignatureLabel = SignatureLabel::registered("passreach/v1/chain");
/// Signature label: vault commits (protocol §6.2).
pub const COMMIT: SignatureLabel = SignatureLabel::registered("passreach/v1/commit");
/// Signature label: session challenge (protocol §10.1).
pub const AUTH: SignatureLabel = SignatureLabel::registered("passreach/v1/auth");
/// Signature label: signed API responses (protocol §10.2).
pub const SERVER_RESPONSE: SignatureLabel =
    SignatureLabel::registered("passreach/v1/server-response");
/// Signature label: release manifests (reserved, SEC-05).
pub const RELEASE: SignatureLabel = SignatureLabel::registered("passreach/v1/release");
/// Signature label: member log entries (protocol §12, provisional).
pub const MEMBER_LOG: SignatureLabel = SignatureLabel::registered("passreach/v1/member-log");
/// Signature label: vault key grants (protocol §12, provisional).
pub const VAULT_GRANT: SignatureLabel = SignatureLabel::registered("passreach/v1/vault-grant");
/// Signature label: contact cards (protocol §12, provisional).
pub const CONTACT_CARD: SignatureLabel = SignatureLabel::registered("passreach/v1/contact-card");
/// Signature label: identity login of a recovery (protocol §4.4, provisional).
pub const RECOVERY_LOGIN: SignatureLabel =
    SignatureLabel::registered("passreach/v1/recovery-login");

/// Every HKDF info label above.
pub const HKDF_LABELS: &[&str] = &[
    AEAD_ENC,
    AEAD_COMMIT,
    PW_ROOT,
    UNLOCK,
    SERVER_AUTH,
    ACCOUNT_VAULT,
    PAIRING_MAC,
    IDENTITY,
    SEAL_PAIRING,
    SEAL_RECOVERY,
    EXPORT,
    PIN_UNLOCK,
    LOCAL_INDEX,
    DEVICE_KEYS,
    PRF_UNLOCK,
    RECOVERY_AUTH,
    REKEY_PENDING,
];
/// Every labelled-hash label above.
pub const HASH_LABELS: &[&str] = &[SAS, PAIRING_ID, SIGIL, HOME_SEAL, KIT_CHECK];
/// Every `seal_to` label above.
pub const SEAL_LABELS: &[&str] = &[SEAL_REKEY, SEAL_VAULT_KEY];
/// Every signature label above.
pub const SIGNATURE_LABELS: &[SignatureLabel] = &[
    CHAIN,
    COMMIT,
    AUTH,
    SERVER_RESPONSE,
    RELEASE,
    MEMBER_LOG,
    VAULT_GRANT,
    CONTACT_CARD,
    RECOVERY_LOGIN,
];
