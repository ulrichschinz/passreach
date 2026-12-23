// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The label register of `spec/labels.md` (`08` §9) as constants.
//!
//! Every derived key, signature, MAC and labelled hash uses exactly one of
//! these labels. Every label is typed by its use: [`SignatureLabel`] for
//! [`crate::sign`], [`HkdfLabel`] for [`crate::hkdf`] and
//! [`crate::hkdf_expand`], [`HashLabel`] for [`crate::labelled_hash`]; only
//! this crate can create them, so a label of one use cannot be passed to
//! another, and the two AEAD labels, which are not an [`HkdfLabel`], cannot
//! be passed to `hkdf` at all (`spec/protocol.md` §3.2: no other HKDF call
//! may use an `info` that begins with an AEAD label). The test
//! `tests/labels.rs` compares this module with `spec/labels.md`.

pub use crate::SignatureLabel;

/// A registered HKDF info label (`spec/labels.md`, "Used as: HKDF info").
/// The `info` of [`crate::hkdf`] always starts with one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HkdfLabel(&'static str);

impl HkdfLabel {
    const fn registered(label: &'static str) -> Self {
        Self(label)
    }

    /// The label string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// A registered labelled-hash label (`spec/labels.md`, "Used as: labelled
/// hash") for [`crate::labelled_hash`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashLabel(&'static str);

impl HashLabel {
    const fn registered(label: &'static str) -> Self {
        Self(label)
    }

    /// The label string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// The common prefix of the two AEAD labels; no [`HkdfLabel`] starts with it.
pub const AEAD_PREFIX: &str = "passreach/v1/aead/";

// --- HKDF info labels ---------------------------------------------------------

/// HKDF info: encryption key inside `aead_seal` (protocol §3.2). Used only
/// inside the crate; deliberately not an [`HkdfLabel`].
pub const AEAD_ENC: &str = "passreach/v1/aead/enc";
/// HKDF info: key-commitment tag inside `aead_seal` (protocol §3.2). Used
/// only inside the crate; deliberately not an [`HkdfLabel`].
pub const AEAD_COMMIT: &str = "passreach/v1/aead/commit";
/// HKDF info (followed by `account_id`): root key from Argon2id output and ASK (protocol §4.1).
pub const PW_ROOT: HkdfLabel = HkdfLabel::registered("passreach/v1/pw-root");
/// HKDF-Expand info: `K_unlock`, opens the password envelope (protocol §4.1).
pub const UNLOCK: HkdfLabel = HkdfLabel::registered("passreach/v1/unlock");
/// HKDF-Expand info: `K_auth`, emergency-kit login (protocol §4.1).
pub const SERVER_AUTH: HkdfLabel = HkdfLabel::registered("passreach/v1/server-auth");
/// HKDF info (followed by `account_id` and the epoch): vault root of an epoch
/// from its URK (protocol §4.3, SCR-22).
pub const VAULT_ROOT: HkdfLabel = HkdfLabel::registered("passreach/v1/vault-root");
/// HKDF info (followed by `vault_id`): key of the account or personal vault
/// from the vault root (protocol §6.6, SCR-22).
pub const VAULT_KEY: HkdfLabel = HkdfLabel::registered("passreach/v1/vault-key");
/// HKDF info: HMAC key for `PairingMacInput` (protocol §9.1).
pub const PAIRING_MAC: HkdfLabel = HkdfLabel::registered("passreach/v1/pairing/mac");
/// HKDF info: key of the key envelope, from URK (protocol §4.3).
pub const IDENTITY: HkdfLabel = HkdfLabel::registered("passreach/v1/identity");
/// HKDF info: hand-over key from KEM secret and pairing secret (protocol §9.1).
pub const SEAL_PAIRING: HkdfLabel = HkdfLabel::registered("passreach/v1/seal/pairing");
/// HKDF info: key of the recovery envelope (protocol §4.4; not `seal_to`).
pub const SEAL_RECOVERY: HkdfLabel = HkdfLabel::registered("passreach/v1/seal/recovery");
/// HKDF info: export format PRX1 (reserved, C-09).
pub const EXPORT: HkdfLabel = HkdfLabel::registered("passreach/v1/export");
/// HKDF info: PIN slot key from Argon2id(PIN) (protocol §11.2).
pub const PIN_UNLOCK: HkdfLabel = HkdfLabel::registered("passreach/v1/pin-unlock");
/// HKDF info: persisted local search index (protocol §11.1).
pub const LOCAL_INDEX: HkdfLabel = HkdfLabel::registered("passreach/v1/local-index");
/// HKDF info: local seal of the device private keys, from URK (protocol §11.1).
pub const DEVICE_KEYS: HkdfLabel = HkdfLabel::registered("passreach/v1/device-keys");
/// HKDF info: key of the passkey PRF slot (protocol §11.3).
pub const PRF_UNLOCK: HkdfLabel = HkdfLabel::registered("passreach/v1/prf-unlock");
/// HKDF info: `recovery_auth` from the recovery code (protocol §4.4).
pub const RECOVERY_AUTH: HkdfLabel = HkdfLabel::registered("passreach/v1/recovery-auth");
/// HKDF info: local seal of the rekey write-ahead record (protocol §8.1).
pub const REKEY_PENDING: HkdfLabel = HkdfLabel::registered("passreach/v1/rekey-pending");
/// HKDF info: check value of a split URK in the extension (protocol §11.5,
/// SCR-06).
pub const HOLD_CHECK: HkdfLabel = HkdfLabel::registered("passreach/v1/hold-check");

// --- labelled-hash labels -----------------------------------------------------

/// Labelled hash: safety number (`SasInput`, protocol §9.1).
pub const SAS: HashLabel = HashLabel::registered("passreach/v1/sas");
/// Labelled hash: mailbox id from the pairing secret (protocol §9.1).
pub const PAIRING_ID: HashLabel = HashLabel::registered("passreach/v1/pairing-id");
/// Labelled hash: computed sigils (`09` §5).
pub const SIGIL: HashLabel = HashLabel::registered("passreach/v1/sigil");
/// Labelled hash: home seal (`09` §5).
pub const HOME_SEAL: HashLabel = HashLabel::registered("passreach/v1/home-seal");
/// Labelled hash: check bits of the ASK text form (protocol §9.3).
pub const KIT_CHECK: HashLabel = HashLabel::registered("passreach/v1/kit-check");
/// Labelled hash: hashed "never for this site" origins (protocol §13, ADR 0123).
pub const NEVER_ORIGIN: HashLabel = HashLabel::registered("passreach/v1/never-origin");
/// Labelled hash: commitment to a vault root in the chain (`VaultRootInput`,
/// protocol §4.3, SCR-22).
pub const VAULT_COMMITMENT: HashLabel = HashLabel::registered("passreach/v1/vault-commitment");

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
/// Signature label: member log entries (protocol §12, reserved).
pub const MEMBER_LOG: SignatureLabel = SignatureLabel::registered("passreach/v1/member-log");
/// Signature label: vault key grants (protocol §12, reserved).
pub const VAULT_GRANT: SignatureLabel = SignatureLabel::registered("passreach/v1/vault-grant");
/// Signature label: contact cards (protocol §12, reserved).
pub const CONTACT_CARD: SignatureLabel = SignatureLabel::registered("passreach/v1/contact-card");
/// Signature label: identity login of a recovery (protocol §4.4).
pub const RECOVERY_LOGIN: SignatureLabel =
    SignatureLabel::registered("passreach/v1/recovery-login");

/// The two AEAD labels (crate-internal HKDF infos of `aead_seal`).
pub const AEAD_LABELS: &[&str] = &[AEAD_ENC, AEAD_COMMIT];
/// Every [`HkdfLabel`] above.
pub const HKDF_LABELS: &[HkdfLabel] = &[
    PW_ROOT,
    UNLOCK,
    SERVER_AUTH,
    VAULT_ROOT,
    VAULT_KEY,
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
    HOLD_CHECK,
];
/// Every labelled-hash label above.
pub const HASH_LABELS: &[HashLabel] = &[
    SAS,
    PAIRING_ID,
    SIGIL,
    HOME_SEAL,
    KIT_CHECK,
    NEVER_ORIGIN,
    VAULT_COMMITMENT,
];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_hkdf_label_starts_with_the_aead_prefix() {
        for l in AEAD_LABELS {
            assert!(l.starts_with(AEAD_PREFIX));
        }
        for l in HKDF_LABELS {
            assert!(!l.as_str().starts_with(AEAD_PREFIX), "{}", l.as_str());
        }
    }
}
