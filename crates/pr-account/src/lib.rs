// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach account chain, password envelope, devices, emergency kit and
//! contacts (work package C-03; `spec/protocol.md` §4, §5, §8, §9).
//!
//! | Part | Items | Spec |
//! |---|---|---|
//! | Verified account chain | [`ChainState`]: full and incremental verification, head and fork checks, devices with recorded heads | §5 |
//! | Rule parts handed off by `pr-format` | [`checks`] | ADR 0521 |
//! | Password, key and recovery envelopes | [`open_pw_envelope`], [`seal_pw_envelope`], [`open_key_envelope`], [`open_recovery_envelope`] | §4.1–§4.4 |
//! | Account Secret Key and kit | [`AccountSecretKey`], [`EmergencyKit`] | §4.5, §9.3 |
//! | Writing the chain | [`new_account`], [`device_add`], [`device_add_recovery`], [`device_rename`], [`device_revoke`], [`change_password`], [`set_recovery`], … | §5.2, §9 |
//! | Create and unlock (client path) | [`new_account`], [`NewAccount::create_request`], [`password_unlock`], [`kit_login`], [`unlock_identity`], [`recovery_unlock`] | §4, §5.1, §9.2 |
//! | Rotation | [`prepare_rekey`], [`accept_rekey_grant`], [`rotation_end`] | §8 |
//! | Devices that stay | [`stay_candidates`], [`devices_unchanged_since`], [`open_rotation_matches`], [`left_open_rotation`] | §5.6 |
//! | Safety number of a pairing | [`safety_number`] | §9.1 |
//! | Recovery on an enrolled device | [`recovery_path`] | ADR 0125 |
//!
//! # Client path
//!
//! 1. **Create.** [`new_account`] with fresh [`DeviceKeys`], the
//!    [`Password`] and [`pr_crypto::KdfParams::DEFAULT`] yields every secret
//!    of the first device (ASK, URK, identity keys, `K_auth`), both
//!    envelopes and the verified genesis [`ChainState`].
//!    [`NewAccount::create_request`] adds the invite token and the two vault
//!    genesis commits (built with `pr_vault::build_commit` by the first
//!    device at chain seq 0) and returns the checked `CreateAccountRequest`
//!    for `POST /v1/accounts`. Store the ASK in the secure slot and show the
//!    [`EmergencyKit`] ([`emergency_kit`], [`EmergencyKit::link`],
//!    [`AccountSecretKey::to_text`]).
//! 2. **Load the chain.** [`ChainState::verify_full`] against the pinned
//!    genesis hash, or [`ChainState::verify_bootstrap`] /
//!    [`ChainState::verify_page`] when paging from the server;
//!    [`ChainState::extend`] for new entries.
//! 3. **Unlock.** [`password_unlock`] (password + ASK from the secure slot)
//!    opens the anchored password envelope, then the key envelope, and
//!    returns [`AccountKeys`] and `K_auth`. On a new device without the ASK
//!    stored: [`AccountSecretKey::from_typed`] or [`EmergencyKit::from_link`]
//!    and [`kit_login`].
//! 4. **Devices.** [`device_add`] (paired device, signed by an active one),
//!    [`device_add_recovery`] (kit or recovery code, signed by `IK_sig`),
//!    [`device_revoke`] (with the current vault heads).
//! 5. **Password change.** [`change_password`] returns the
//!    `EnvelopeUpdateRequest`.
//!
//! `tests/lifecycle.rs` runs this path end to end with real signatures.
//!
//! # Guarantees
//!
//! - **Typed errors.** Every manipulation of the chain (signature, order,
//!   gap, fork, foreign device, KDF downgrade, …) is an [`AccountError`];
//!   chain errors name the rule ([`ChainRule`]) and the entry's `seq`.
//! - **Verified or untouched.** A [`ChainState`] exists only after
//!   verification; growing it returns a new state and leaves the old one
//!   as it was when anything fails.
//! - **Anchor before work.** Envelopes are used only if the verified chain
//!   anchors them, and the KDF floor holds, before Argon2id runs.
//! - **Bounded opens.** Every sealed value is opened with the bound of its
//!   structure (`pr_crypto::limits`).
//! - **No panics, no `unsafe`.**
//!
//! Signatures are verified through [`SignatureCheck`]; shipped code uses
//! [`Composite`]. The draft spec vectors carry placeholder signatures
//! (ADR 0117), checked with `PlaceholderSignatures` behind the feature
//! `placeholder-signatures` that only tests and fuzz targets enable.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod account;
mod ask;
mod chain;
pub mod checks;
mod envelope;
mod error;
mod kit;
mod recovery;
mod roots;
mod rotation;
mod sas;
mod sig;
mod stay;

pub use account::{
    AccountKeys, DeviceKeys, NewAccount, NewAccountInput, Signer, append, apply_envelope_update,
    apply_recovery_update, change_password, device_add, device_add_recovery, device_rename,
    device_revoke, emergency_kit, genesis_entry, kit_login, new_account, password_unlock,
    random_id, recovery_unlock, revoke_recovery, security_state, set_recovery, sign_entry,
    unlock_identity,
};
pub use ask::{ASK_TEXT_CHARS, AccountSecretKey, base32_decode, base32_encode};
pub use chain::{
    ChainEvent, ChainState, DeviceOrigin, DeviceRecord, DeviceStatus, HeadStatus,
    MAX_CHAIN_ENTRIES, OpenRotation, SUITE,
};
pub use envelope::{
    DerivedPassword, Password, PasswordKey, RecoveryCode, Unlocked, Urk, check_pw_envelope,
    envelope_kdf, open_key_envelope, open_local_pw_envelope, open_pw_envelope,
    open_recovery_envelope, pw_envelope_hash, seal_key_envelope, seal_pw_envelope,
    seal_recovery_envelope,
};
pub use error::{
    AccountError, ChainError, ChainRule, GrantError, LinkError, RotationError, TextError,
};
pub use kit::{EmergencyKit, MAX_SERVER_URLS, check_server_urls};
pub use recovery::{RecoveryPath, recovery_path};
pub use roots::{VaultRoots, vault_key, vault_root, vault_root_hash};
pub use rotation::{
    AcceptedGrant, MAX_REMAINING, PreparedRekey, RekeyInput, accept_rekey_grant, apply_rekey,
    prepare_rekey, rotation_end,
};
pub use sas::{SAFETY_WORDS, safety_number};
pub use sig::{Composite, EntrySigner, SignatureCheck};
#[cfg(feature = "placeholder-signatures")]
pub use sig::{PlaceholderKey, PlaceholderSignatures};
pub use stay::{
    StayCandidate, StayDoubt, devices_unchanged_since, left_open_rotation, open_rotation_matches,
    stay_candidates,
};
