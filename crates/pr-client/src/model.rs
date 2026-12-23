// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Argument and result types of the API functions other than items.

use crate::{
    AccountId, ClientError, DeviceId, ImportPlanId, ItemId, ItemSummary, Origin, PairingId,
    PendingSaveId, SecretBytes, SecretString, Status, VaultId,
};

// --- Pending save (`07` §4.3) -------------------------------------------------

wire! {
    /// A login captured on a page (held at most 5 minutes, only in memory).
    #[derive(Clone, Debug)]
    pub struct CapturedLogin {
        /// The frame origin from the browser.
        pub origin: Origin,
        /// The user name, possibly from the previous step.
        pub username: Option<String>,
        /// The password.
        pub password: SecretString,
    }
}

wire! {
    /// What a pending save would do.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum PendingSaveKind {
        /// "Save?": a new login.
        New,
        /// "Update password for *name*?".
        Update {
            /// The item to update.
            item_id: ItemId,
            /// Its name, for the question.
            item_name: String,
        },
    }
}

wire! {
    /// A captured login waiting for the user's answer. Holds no secret.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PendingSave {
        /// The id.
        pub id: PendingSaveId,
        /// Where it was captured.
        pub origin: Origin,
        /// The user name.
        pub username: Option<String>,
        /// New login or update.
        pub kind: PendingSaveKind,
        /// When it is dropped, seconds since 1970.
        pub expires_at: u64,
    }
}

// --- Health (`07` §1.2, `09` §6.3) --------------------------------------------

wire! {
    /// The password health report, computed locally.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct HealthReport {
        /// 0–100: share of logins without findings.
        pub score: u8,
        /// Logins checked (not trashed, with a password).
        pub checked: u32,
        /// Weak passwords.
        pub weak: Vec<ItemSummary>,
        /// Groups of logins sharing one password.
        pub reused: Vec<Vec<ItemSummary>>,
        /// Passwords older than a year.
        pub old: Vec<ItemSummary>,
        /// Logins with an address but neither TOTP nor passkey.
        pub no_second_factor: Vec<ItemSummary>,
        /// The part of `no_second_factor` whose site is known to offer TOTP
        /// codes (built-in offline list, no network lookup).
        pub totp_offered: Vec<ItemSummary>,
        /// Logins without any address: autofill cannot offer them.
        pub no_url: Vec<ItemSummary>,
        /// Known-compromised passwords; `None` while the opt-in breach check
        /// (E-10) is off.
        pub compromised: Option<Vec<ItemSummary>>,
    }
}

// --- Conflicts ------------------------------------------------------------------

wire! {
    /// How to resolve a conflict entry.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Resolution {
        /// Keep the current value; drop the other.
        KeepCurrent,
        /// Use the other value; the current one is dropped (a password goes
        /// to the password history).
        UseOther,
    }
}

wire! {
    /// An item with unresolved conflicts.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ItemConflicts {
        /// The item.
        pub item: ItemSummary,
        /// Its conflict entries.
        pub conflicts: Vec<crate::ConflictView>,
    }
}

// --- Templates (`07` §5) ----------------------------------------------------------

wire! {
    /// A field a template suggests.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TemplateField {
        /// The kind.
        pub kind: crate::FieldKind,
        /// The default label (English; see ADR 0577).
        pub label: String,
        /// Sensitive by default.
        pub sensitive: bool,
    }
}

wire! {
    /// An item template.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Template {
        /// The id stored in `ItemBody.type`, e.g. `login`.
        pub id: String,
        /// The default name (English; see ADR 0577).
        pub name: String,
        /// Whether items of this template carry addresses.
        pub has_uris: bool,
        /// The suggested fields.
        pub fields: Vec<TemplateField>,
    }
}

// --- Generator (`07` §4.4) ------------------------------------------------------

wire! {
    /// Options for a random password.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasswordOptions {
        /// Length, 8–128.
        pub length: u32,
        /// Upper-case letters.
        pub uppercase: bool,
        /// Lower-case letters.
        pub lowercase: bool,
        /// Digits.
        pub digits: bool,
        /// Symbols.
        pub symbols: bool,
        /// Leave out characters that are easy to confuse (`l1I0O`).
        pub easy_to_type: bool,
    }
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            easy_to_type: false,
        }
    }
}

wire! {
    /// Options for a passphrase (English EFF word list in the real client).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PassphraseOptions {
        /// Number of words, 3–20.
        pub words: u32,
        /// Separator between words.
        pub separator: String,
        /// Capitalise each word.
        pub capitalize: bool,
        /// Append a digit to one word.
        pub include_number: bool,
    }
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".to_owned(),
            capitalize: false,
            include_number: false,
        }
    }
}

wire! {
    /// Kinds of generated user names.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum UsernameOptions {
        /// A random word with digits.
        RandomWord,
        /// `local+word@domain` from the user's address.
        PlusAddress {
            /// The base e-mail address.
            email: String,
        },
        /// `word@domain` for a catch-all domain.
        CatchAll {
            /// The domain.
            domain: String,
        },
    }
}

wire! {
    /// A previously generated value.
    #[derive(Clone, Debug)]
    pub struct GeneratedValue {
        /// The value.
        pub value: SecretString,
        /// When it was generated.
        pub created_at: u64,
    }
}

// --- TOTP --------------------------------------------------------------------------

wire! {
    /// A current TOTP code.
    #[derive(Clone, Debug)]
    pub struct TotpCode {
        /// The code.
        pub code: SecretString,
        /// The period in seconds.
        pub period: u32,
        /// Seconds the code stays valid.
        pub remaining: u32,
    }
}

wire! {
    /// The parameters of an `otpauth://` URI, for confirming a setup.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TotpSetup {
        /// The issuer.
        pub issuer: Option<String>,
        /// The account name.
        pub account: Option<String>,
        /// Number of digits.
        pub digits: u32,
        /// Period in seconds.
        pub period: u32,
        /// `SHA1`, `SHA256` or `SHA512`.
        pub algorithm: String,
    }
}

// --- Passkeys ----------------------------------------

wire! {
    /// The relying party's wish for user verification (WebAuthn
    /// `userVerification`). The authenticator sets the UV flag only after a
    /// real check by the client (`04` §6.2 rule 7), never because the
    /// caller says so.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum UserVerification {
        /// The ceremony fails with `RepromptRequired` unless the user is
        /// verified.
        Required,
        /// Verify if possible; UV is set only if the user was verified.
        #[default]
        Preferred,
        /// UV is set only if the user was verified anyway.
        Discouraged,
    }
}

wire! {
    /// A WebAuthn registration, already checked by the browser bridge.
    #[derive(Clone, Debug)]
    pub struct PasskeyCreateRequest {
        /// The relying party id.
        pub rp_id: String,
        /// The relying party name.
        pub rp_name: String,
        /// The user name.
        pub user_name: String,
        /// The user handle (opaque bytes).
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub user_handle: Vec<u8>,
        /// The challenge.
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub challenge: Vec<u8>,
        /// Store the passkey in this item; `None` creates a login.
        pub item_id: Option<ItemId>,
        /// What the relying party asked for.
        pub user_verification: UserVerification,
        /// A proof of presence the user just gave for this ceremony (master
        /// password, PIN or passkey). Only this sets the UV flag; the
        /// "confirm again" window does not ([`crate::Passkeys`]).
        pub proof: Option<AccessProof>,
        /// Credential ids of the passkeys in `item_id` the user agreed to
        /// replace (SCR-17). An item keeps one passkey per relying party
        /// and user handle; if one is stored already and is not named here,
        /// the registration fails and changes nothing.
        #[cfg_attr(feature = "wasm", serde(default))]
        pub replace: Vec<String>,
    }
}

/// The refusal of a registration that would replace a passkey the request
/// does not name; the same in the fake and the real client.
#[cfg(any(feature = "fake", feature = "real"))]
pub(crate) fn would_replace() -> crate::ClientError {
    crate::ClientError::InvalidState {
        reason: "the item already has a passkey for this account".to_owned(),
    }
}

wire! {
    /// The result of a registration.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasskeyCreated {
        /// The item holding the passkey.
        pub item_id: ItemId,
        /// The credential id, base64url without padding.
        pub credential_id: String,
        /// The public key, COSE encoded.
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub public_key: Vec<u8>,
        /// The authenticator data (UV flag set only after a real check).
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub authenticator_data: Vec<u8>,
    }
}

wire! {
    /// A WebAuthn assertion request.
    #[derive(Clone, Debug)]
    pub struct PasskeyGetRequest {
        /// The relying party id.
        pub rp_id: String,
        /// The challenge.
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub challenge: Vec<u8>,
        /// The credential the user chose.
        pub credential_id: String,
        /// What the relying party asked for.
        pub user_verification: UserVerification,
        /// A proof of presence the user just gave; see
        /// [`PasskeyCreateRequest::proof`].
        pub proof: Option<AccessProof>,
    }
}

wire! {
    /// A WebAuthn assertion.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasskeyAssertion {
        /// The credential id.
        pub credential_id: String,
        /// The user handle.
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub user_handle: Vec<u8>,
        /// The authenticator data (signature counter always 0; UV flag set
        /// only after a real check).
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub authenticator_data: Vec<u8>,
        /// The signature.
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub signature: Vec<u8>,
    }
}

wire! {
    /// A passkey offered for a relying party.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasskeyCandidate {
        /// The item.
        pub item: ItemSummary,
        /// The credential id.
        pub credential_id: String,
        /// The user name.
        pub user_name: String,
        /// The user handle: a registration for the same handle in the same
        /// item replaces this passkey ([`PasskeyCreateRequest::replace`]).
        #[cfg_attr(feature = "wasm", serde(with = "crate::secret::bytes"), tsify(type = "Uint8Array"))]
        pub user_handle: Vec<u8>,
    }
}

// --- Sync ------------------------------------------------------------------------

wire! {
    /// The sync state (`04` §3.1 `sync.state()`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SyncState {
        /// Last successful sync.
        pub last_ok: Option<u64>,
        /// Local changes waiting in the outbox.
        pub pending_writes: u32,
        /// Items with conflicts.
        pub conflicts: u32,
        /// Whether the server identity matches the pin.
        pub server_identity_ok: bool,
        /// The full status.
        pub status: Status,
    }
}

wire! {
    /// The result of a sync run.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SyncReport {
        /// Records received.
        pub pulled: u32,
        /// Local changes sent.
        pub pushed: u32,
        /// New conflicts.
        pub new_conflicts: u32,
    }
}

wire! {
    /// The result of "take over server state".
    #[derive(Clone, Debug)]
    pub struct ReanchorOutcome {
        /// The status afterwards.
        pub status: Status,
        /// The encrypted export of the local changes that were dropped
        /// (format [`ExportFormat::PassReachEncrypted`], encrypted with the
        /// master password given to `reanchor`); `None` if there were none.
        /// The UI offers to save it; [`crate::Transfer::plan_import`] with
        /// [`ImportFormat::PassReachEncrypted`] reads it back.
        pub safety_export: Option<ExportFile>,
        /// Items whose changes this device brought along (SCR-20).
        pub carried_over: u32,
    }
}

wire! {
    /// What "take over server state" would cost (`08` §4.7).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ReanchorPreview {
        /// Local changes that would be dropped (an encrypted export is
        /// written first).
        pub local_changes_lost: u32,
        /// The other devices went on without this one, or the server does
        /// not know it any more: no sync will get further by itself (SCR-20).
        pub needed: bool,
        /// Why `reanchor` would refuse, if it would (SCR-20).
        pub block: Option<ReanchorBlock>,
    }
}

wire! {
    /// Why this device cannot take over the server state (SCR-20). Its items
    /// stay readable; an export brings them over by hand.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum ReanchorBlock {
        /// The account has other keys there than here (a key rotation that
        /// one side does not know).
        KeysDiffer,
        /// This device was removed there.
        DeviceRemoved,
        /// Devices this device knows as removed are in use there
        /// (`spec/protocol.md` §6.9: they are never let back in). Remove them
        /// there first.
        RemovedDevices {
            /// Their names.
            names: Vec<String>,
        },
        /// Devices this device knows as removed have changed the account or
        /// a vault there. Removing them there does not undo that: this
        /// device never takes it over (`spec/protocol.md` §6.9).
        WrittenByRemoved {
            /// Their names.
            names: Vec<String>,
            /// The devices they let in, and those let in by these.
            let_in: Vec<String>,
        },
    }
}

wire! {
    /// The wait for the devices after the server was restored from a backup
    /// (`spec/protocol.md` §6.9, SCR-20).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RestorePhase {
        /// Position of the account chain the list is from, for
        /// [`crate::SyncApi::finish_restore`].
        pub head_seq: u64,
        /// When the backup was made (Unix seconds), if it says so.
        pub backup_at: Option<u64>,
        /// The devices the server knows and that are not removed.
        pub devices: Vec<RestoreDevice>,
    }
}

wire! {
    /// One device in [`RestorePhase`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RestoreDevice {
        /// The device.
        pub device: Device,
        /// It has not connected since, or not everything it had has come
        /// back yet.
        pub missing: bool,
    }
}

// --- Devices, pairing, onboarding ------------------------------------------------

wire! {
    /// The platform of a device.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum DevicePlatform {
        /// Browser extension in Chromium.
        Chromium,
        /// Browser extension in Firefox.
        Firefox,
        /// The CLI.
        Cli,
        /// Android.
        Android,
    }
}

wire! {
    /// A device of the account.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Device {
        /// The id.
        pub id: DeviceId,
        /// Its name.
        pub name: String,
        /// Its platform.
        pub platform: DevicePlatform,
        /// When it was last seen by the server.
        pub last_seen: Option<u64>,
        /// Whether it is this device.
        pub this_device: bool,
        /// Whether it is revoked.
        pub revoked: bool,
    }
}

wire! {
    /// How this device introduces itself to the account: the name and
    /// platform the pairing hello authenticates (`08` §7.1 step 2) and
    /// `device_add` records. Other devices show them in their device list.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DeviceInfo {
        /// The name, 1–64 bytes after trimming, without the characters
        /// [`DeviceInfo::name_char_ok`] refuses (`spec/protocol.md` §5.2).
        pub name: String,
        /// The platform.
        pub platform: DevicePlatform,
    }
}

impl DeviceInfo {
    /// The longest device name in UTF-8 bytes.
    pub const MAX_NAME_BYTES: usize = 64;

    /// Whether a device name may contain `c` (`spec/protocol.md` §5.2, rule
    /// `device-name-text`): no control characters, line separators or
    /// bidirectional formatting characters.
    #[must_use]
    pub const fn name_char_ok(c: char) -> bool {
        !matches!(c,
            '\0'..='\x1f' | '\x7f'..='\u{9f}' | '\u{61c}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }

    /// The device name in `name`: trimmed and checked.
    ///
    /// # Errors
    /// `Empty` for a blank name, `OutOfRange` above 64 bytes, `Malformed`
    /// with a character [`DeviceInfo::name_char_ok`] refuses.
    pub fn parse_name(name: &str) -> Result<&str, crate::InvalidReason> {
        let name = name.trim();
        if name.is_empty() {
            Err(crate::InvalidReason::Empty)
        } else if name.len() > Self::MAX_NAME_BYTES {
            Err(crate::InvalidReason::OutOfRange)
        } else if name.chars().all(Self::name_char_ok) {
            Ok(name)
        } else {
            Err(crate::InvalidReason::Malformed)
        }
    }

    /// Checks the name as every API function that takes a `DeviceInfo`
    /// does.
    ///
    /// # Errors
    /// [`ClientError::InvalidInput`] (`device`) with the reason of
    /// [`DeviceInfo::parse_name`].
    pub fn check(&self) -> Result<(), ClientError> {
        Self::parse_name(&self.name)
            .map(|_| ())
            .map_err(|reason| ClientError::invalid("device", reason))
    }
}

wire! {
    /// A recovery-code login on a device without account: the account comes
    /// from the emergency kit, the device introduces itself.
    #[derive(Clone, Debug)]
    pub struct NewDevice {
        /// The emergency kit's key or its link.
        pub kit: SecretString,
        /// This device.
        pub device: DeviceInfo,
    }
}

wire! {
    /// Who added a device to the account.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum AddedBy {
        /// Nobody: it created the account.
        FirstDevice,
        /// Another device of the account paired it.
        Device {
            /// That device (it may be revoked by now).
            id: DeviceId,
            /// Its name.
            name: String,
        },
        /// It signed in with the emergency kit or the recovery code.
        KitOrRecoveryCode,
    }
}

wire! {
    /// Why a device is left out by default (`spec/protocol.md` §5.6).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum StayDoubt {
        /// The device being removed, or one revoked since the last key
        /// rotation, added it, directly or through other devices.
        AddedBySuspect,
        /// It signed in with the kit or recovery code after such a device
        /// had joined, and that device could have done this itself.
        Unattributed,
    }
}

wire! {
    /// One device that can stay, as the user sees it before confirming.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StayDevice {
        /// The device (`last_seen` is not filled in).
        pub device: Device,
        /// When it was added, seconds since 1970.
        pub added_at: u64,
        /// Who added it.
        pub added_by: AddedBy,
        /// Whether it stays by default.
        pub stays: bool,
        /// Why not; `None` if it stays by default.
        pub doubt: Option<StayDoubt>,
    }
}

wire! {
    /// The devices that can stay after a revocation or key rotation
    /// ([`crate::Devices::stay_preview`], SCR-15), oldest first.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StayPreview {
        /// The state of the account this list is from; goes back in
        /// [`StayChoice::head_seq`].
        pub head_seq: u64,
        /// Every active device except the one being removed.
        pub devices: Vec<StayDevice>,
    }
}

impl StayPreview {
    /// The default choice: every device without a doubt.
    pub fn suggested(&self) -> StayChoice {
        StayChoice {
            head_seq: self.head_seq,
            remaining: self
                .devices
                .iter()
                .filter(|d| d.stays)
                .map(|d| d.device.id.clone())
                .collect(),
        }
    }
}

wire! {
    /// The devices the user confirmed to stay. Every other device is
    /// removed.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StayChoice {
        /// [`StayPreview::head_seq`] of the list the user saw.
        pub head_seq: u64,
        /// The devices that stay, this one included.
        pub remaining: Vec<DeviceId>,
    }
}

wire! {
    /// The answer to "was the device unlocked, or is that unclear?"
    /// (`07` §4.6).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WasUnlocked {
        /// It was surely locked: revoke only. The keys stay the same, so
        /// this does not stop a device that knows them (`spec/protocol.md`
        /// §5.6). A recovery code stays valid; see
        /// [`RevokeOutcome::offer_new_recovery_code`].
        No,
        /// It was unlocked: rotate keys.
        Yes,
        /// Unclear: rotate keys.
        Unsure,
    }
}

wire! {
    /// The outcome of a revocation.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RevokeOutcome {
        /// Whether a key rotation was started.
        pub rotation_started: bool,
        /// Logins whose passwords should be changed, most important first.
        pub change_passwords: Vec<ItemSummary>,
        /// "Revoke only" left a valid recovery code: the UI offers a new
        /// code or removing it (`docs/02` residual risk 9, see
        /// [`crate::Devices::revoke`]). Always `false` after a rotation,
        /// which invalidates the code.
        pub offer_new_recovery_code: bool,
    }
}

wire! {
    /// A pairing started on this (existing) device.
    #[derive(Clone, Debug)]
    pub struct PairingOffer {
        /// The session.
        pub id: PairingId,
        /// The link or QR content for the new device (contains a one-time
        /// secret).
        pub link: SecretString,
        /// Expiry (10 minutes).
        pub expires_at: u64,
    }
}

wire! {
    /// A pairing in progress, as the new device sees it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PairingSession {
        /// The session.
        pub id: PairingId,
        /// The safety number to compare on both devices (six words,
        /// `spec/protocol.md` §9.1 step 3).
        pub safety_number: String,
    }
}

wire! {
    /// The new device of a pairing, as the existing device sees it once
    /// the new device has answered (`08` §7.1 step 3).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PairingPeer {
        /// The name the new device gave itself.
        pub name: String,
        /// Its platform.
        pub platform: DevicePlatform,
        /// The safety number; the user compares it with the one on the new
        /// device.
        pub safety_number: String,
    }
}

wire! {
    /// A pairing started on this (existing) device.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PairingStatus {
        /// The session.
        pub id: PairingId,
        /// Expiry (10 minutes after the start).
        pub expires_at: u64,
        /// The new device, once it has answered; `None` while waiting.
        pub peer: Option<PairingPeer>,
    }
}

wire! {
    /// What an invitation link says, shown before the user chooses a
    /// password.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct InviteInfo {
        /// The server's endpoints in order (`spec/protocol.md` §9.3).
        pub server_urls: Vec<String>,
        /// The server fingerprint as four word groups.
        pub fingerprint: Vec<String>,
    }
}

wire! {
    /// The emergency kit (`08` §11). Print or save it, then confirm.
    #[derive(Clone, Debug)]
    pub struct EmergencyKit {
        /// The account.
        pub account_id: AccountId,
        /// The server's endpoints in order.
        pub server_urls: Vec<String>,
        /// The server fingerprint as four word groups (`09` §6.5).
        pub server_fingerprint: Vec<String>,
        /// The Genesis hash of the account chain, lower-case hex.
        pub genesis_hash: String,
        /// The Account Secret Key (52 Base32 characters in 13 groups,
        /// `spec/protocol.md` §9.3).
        pub secret_key: SecretString,
        /// The kit link for the QR code (`passreach:kit?…`, contains the
        /// secret key).
        pub link: SecretString,
        /// When it was created.
        pub created_at: u64,
    }
}

// --- Account -------------------------------------------------------------------------

wire! {
    /// The unlock methods set up on this device (needed on the lock screen).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UnlockMethods {
        /// PIN unlock is set up.
        pub pin: bool,
        /// Passkey (PRF) unlock is set up.
        pub platform_key: bool,
    }
}

wire! {
    /// The proof that unlocks or confirms with a passkey (PRF output).
    #[derive(Clone, Debug)]
    pub struct PlatformKeyAssertion {
        /// The credential used.
        pub credential_id: String,
        /// The PRF output.
        pub prf_output: SecretBytes,
    }
}

wire! {
    /// A proof of presence for "confirm again" (reprompt) and exports.
    ///
    /// A PIN or passkey only guards access at the running browser (`08`
    /// §10.1). Calls that hand out or replace a G3 secret (`docs/02`:
    /// master password, Account Secret Key, recovery code) or change the
    /// account's keys accept only [`AccessProof::Password`]:
    /// [`crate::Account::emergency_kit`],
    /// [`crate::Account::create_recovery_code`],
    /// [`crate::Account::remove_recovery_code`],
    /// [`crate::Account::rotate_keys`] and [`crate::Devices::revoke`].
    /// So do the calls that would let a PIN or passkey session reach them
    /// or outlast the session: [`crate::Devices::confirm_pairing`] (the
    /// new device gets URK and Account Secret Key),
    /// [`crate::Account::set_pin`] and
    /// [`crate::Account::register_platform_key`].
    /// Another proof there gives `InvalidInput` (`proof`, `NotAllowed`)
    /// before it is checked, so it counts toward no limit (ADR 0572).
    #[derive(Clone, Debug)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind", content = "value"))]
    pub enum AccessProof {
        /// The master password.
        Password(SecretString),
        /// The PIN.
        Pin(SecretString),
        /// A passkey.
        PlatformKey(PlatformKeyAssertion),
    }
}

wire! {
    /// Progress of a key rotation (`08` §4.8).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RotationProgress {
        /// Items re-encrypted.
        pub done: u32,
        /// Items in total.
        pub total: u32,
        /// Whether the user confirmed the new emergency kit
        /// ([`crate::Account::confirm_rotation_kit`]); until then the
        /// rotation stays open.
        pub kit_confirmed: bool,
    }
}

wire! {
    /// Kinds of entries in the user's security log.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SecurityEventKind {
        /// Device added.
        DeviceAdded,
        /// Device revoked.
        DeviceRevoked,
        /// Keys rotated.
        KeysRotated,
        /// Master password changed.
        PasswordChanged,
        /// Recovery code created.
        RecoveryCodeCreated,
        /// Emergency-kit login.
        EmergencyKitUsed,
        /// Vault exported.
        Exported,
        /// Server state taken over.
        Reanchored,
        /// Recovery code removed (`recovery_revoke`).
        RecoveryCodeRemoved,
        /// Signed in with the recovery code; a new master password was set.
        RecoveryCodeUsed,
        /// A sensitive value was revealed ([`crate::Vault::reveal`],
        /// `04` §3.1 "explicit, audited").
        SecretRevealed,
        /// An attachment was opened ([`crate::Vault::attachment`]).
        AttachmentOpened,
        /// The emergency kit was handed out to be shown, printed or
        /// exported ([`crate::Account::emergency_kit`],
        /// [`crate::Onboarding::create_account`]; `spec/protocol.md` §9.4,
        /// ADR 0126).
        EmergencyKitShown,
        /// The entry's device wrote faulty account data (SCR-21, SCR-22): a
        /// record of the account's own data that could not be read, of which
        /// this device wrote the last readable version back; false old keys
        /// at a key rotation, which this device left out; or, with an item,
        /// a last possible version nobody can change any more.
        AccountDataRepaired,
    }
}

wire! {
    /// An entry of the security log.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SecurityEvent {
        /// What happened.
        pub kind: SecurityEventKind,
        /// When.
        pub time: u64,
        /// By which device.
        pub device_id: DeviceId,
        /// The item concerned, if any.
        pub item_id: Option<ItemId>,
    }
}

// --- Transfer ----------------------------------------------------------------------

wire! {
    /// Export formats (`07` §1.2).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum ExportFormat {
        /// Bitwarden JSON (unencrypted).
        BitwardenJson,
        /// Bitwarden CSV (unencrypted).
        BitwardenCsv,
        /// Credential Exchange Format (unencrypted).
        Cxf,
        /// PassReach export (PRX1) encrypted with the export password.
        PassReachEncrypted,
    }
}

wire! {
    /// Import formats.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum ImportFormat {
        /// Bitwarden JSON.
        BitwardenJson,
        /// Bitwarden CSV.
        BitwardenCsv,
        /// Bitwarden encrypted JSON.
        BitwardenEncryptedJson,
        /// Chrome, Firefox or Safari CSV.
        BrowserCsv,
        /// KeePass KDBX.
        Kdbx,
        /// 1Password 1PUX.
        OnePux,
        /// LastPass CSV.
        LastPassCsv,
        /// Credential Exchange Format.
        Cxf,
        /// PassReach's own encrypted export (PRX1), including the safety
        /// export of "take over server state".
        PassReachEncrypted,
    }
}

wire! {
    /// A guess of an import file's format.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FormatGuess {
        /// The format.
        pub format: ImportFormat,
        /// Confidence 0–100.
        pub confidence: u8,
    }
}

wire! {
    /// An export request.
    #[derive(Clone, Debug)]
    pub struct ExportRequest {
        /// The format.
        pub format: ExportFormat,
        /// Confirms the user (master password, PIN or passkey).
        pub proof: AccessProof,
        /// The password of an encrypted export.
        pub export_password: Option<SecretString>,
    }
}

wire! {
    /// An export file.
    #[derive(Clone, Debug)]
    pub struct ExportFile {
        /// Suggested file name.
        pub file_name: String,
        /// The content.
        pub content: SecretBytes,
    }
}

impl ImportFormat {
    /// Whether files of this format are encrypted and need
    /// [`ImportRequest::password`].
    pub fn needs_password(self) -> bool {
        matches!(
            self,
            Self::BitwardenEncryptedJson | Self::Kdbx | Self::PassReachEncrypted
        )
    }
}

wire! {
    /// A file to import.
    #[derive(Clone, Debug)]
    pub struct ImportRequest {
        /// The file content.
        pub content: SecretBytes,
        /// The format; `None` uses the best guess of
        /// [`crate::Transfer::detect`].
        pub format: Option<ImportFormat>,
        /// The file's password, for encrypted formats
        /// ([`ImportFormat::needs_password`]).
        pub password: Option<SecretString>,
    }
}

wire! {
    /// What the import would do with one entry of the file.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum ImportEntryStatus {
        /// A new item.
        New,
        /// An item with the same name, user name and addresses exists.
        Duplicate {
            /// The existing item.
            existing: ItemId,
        },
        /// The entry cannot be taken over.
        Unmappable {
            /// Why, for the report (English, for developers and the log).
            reason: String,
        },
    }
}

wire! {
    /// One entry of an import plan.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ImportPlanEntry {
        /// The entry's position in the file (1-based line or record).
        pub position: u32,
        /// The item name it would get.
        pub name: String,
        /// The template it would use.
        pub template: String,
        /// New, duplicate or not mappable.
        pub status: ImportEntryStatus,
    }
}

wire! {
    /// The preview of an import (C-09: new, duplicate, not mappable).
    /// Nothing is written until [`crate::Transfer::apply_import`]. The plan
    /// holds the file's values in memory until it is applied, discarded or
    /// the vault locks.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ImportPlan {
        /// The plan, for `apply_import` and `discard_import`.
        pub id: ImportPlanId,
        /// The format that was read.
        pub format: ImportFormat,
        /// Every entry of the file in file order.
        pub entries: Vec<ImportPlanEntry>,
    }
}

wire! {
    /// Which entries of a plan to import.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ImportChoice {
        /// Also import entries marked as duplicates (as new items).
        pub include_duplicates: bool,
    }
}

wire! {
    /// An entry the import could not take over.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ImportSkip {
        /// The entry's position (1-based line or record).
        pub position: u32,
        /// Why, for the report.
        pub reason: String,
    }
}

wire! {
    /// The import report (`07` §3: "Bericht über nicht Zuordenbares").
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ImportReport {
        /// Items created.
        pub imported: u32,
        /// Duplicates left out.
        pub duplicates_skipped: u32,
        /// Entries not taken over.
        pub skipped: Vec<ImportSkip>,
    }
}

// --- Diagnostics (`04` §6.3, `09` §6.6) -------------------------------------------

wire! {
    /// Steps of the connection check.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum DiagStep {
        /// Name resolution.
        Dns,
        /// TCP connection.
        Tcp,
        /// TLS handshake.
        Tls,
        /// Post-quantum key exchange (where observable).
        PqKex,
        /// The server's signature key matches the pin.
        ServerIdentity,
        /// Sign-in.
        Auth,
        /// State of the vault.
        Vault,
    }
}

wire! {
    /// The outcome of a step.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum DiagOutcome {
        /// The step worked.
        Ok,
        /// The step failed.
        Failed {
            /// Why.
            error: ClientError,
        },
        /// Not checked because an earlier step failed.
        Skipped,
        /// This platform cannot observe the step (e.g. DNS in a browser).
        NotObservable,
    }
}

wire! {
    /// One step of the connection check.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DiagResult {
        /// The step.
        pub step: DiagStep,
        /// Its outcome.
        pub outcome: DiagOutcome,
    }
}

// --- Sharing (phase 4, reserved) ----------------------------------------------

wire! {
    /// Kinds of vault.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum VaultKind {
        /// The personal vault ("Privat").
        Personal,
        /// A shared vault (phase 4).
        Shared,
    }
}

wire! {
    /// A vault visible to the user (the account vault is never listed).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct VaultInfo {
        /// The id.
        pub id: VaultId,
        /// The name.
        pub name: String,
        /// The kind.
        pub kind: VaultKind,
        /// Whether the user may write.
        pub writable: bool,
    }
}

wire! {
    /// A pinned contact (phase 4).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Contact {
        /// The contact's account.
        pub account_id: AccountId,
        /// The display name.
        pub display_name: String,
    }
}

// --- Settings ------------------------------------------------------------------------

wire! {
    /// Settings: device-local ones and account-wide ones (account vault).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Settings {
        /// Lock after this many idle seconds (device-local; default 900).
        pub lock_timeout_secs: u32,
        /// What happens when the idle time runs out (device-local).
        pub timeout_action: TimeoutAction,
        /// Clear the clipboard after this many seconds (device-local;
        /// default 30).
        pub clipboard_clear_secs: u32,
        /// Groups of registrable domains the user declared equivalent
        /// (account-wide).
        pub equivalent_domains: Vec<Vec<String>>,
        /// Hosts for which saving is never offered (account-wide).
        pub never_save_hosts: Vec<String>,
        /// The match mode new addresses get (account-wide; default
        /// `host`, `08` §6).
        pub default_match_mode: crate::MatchMode,
        /// The server's endpoints in the order they are tried (account-wide,
        /// `04` §3.2). 1–8 values `https://host[:port]`; every endpoint must
        /// present the pinned server identity, or it is not used.
        pub server_urls: Vec<String>,
    }
}

wire! {
    /// What the idle timeout does (`07` §1.2 "Aktion bei Timeout").
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum TimeoutAction {
        /// Lock; PIN and passkey unlock stay available.
        #[default]
        Lock,
        /// Lock, and switch off PIN and passkey (PRF) unlock until the next
        /// unlock with the master password; then both work again. There
        /// is deliberately no "log out" action that deletes local data
        /// (ADR 0570).
        LockRequirePassword,
    }
}

// --- Events ------------------------------------------------------------------------

wire! {
    /// Phases of a sync run.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SyncPhase {
        /// Fetching and verifying commits.
        Pull,
        /// Merging.
        Merge,
        /// Sending the outbox.
        Push,
        /// Finished.
        Done,
    }
}

wire! {
    /// Why the vault was locked.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum LockReason {
        /// The user locked it.
        User,
        /// Idle timeout.
        Idle,
        /// System lock or browser start.
        System,
    }
}

wire! {
    /// Something the UI should react to.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum ClientEvent {
        /// The status changed.
        StatusChanged {
            /// The new status.
            status: Status,
        },
        /// The vault was locked.
        Locked {
            /// Why.
            reason: LockReason,
        },
        /// Sync progress.
        SyncProgress {
            /// The phase.
            phase: SyncPhase,
            /// Units done.
            done: u32,
            /// Units in total.
            total: u32,
        },
        /// Items changed (locally or by sync).
        ItemsChanged {
            /// The items.
            item_ids: Vec<ItemId>,
        },
        /// A captured login waits for the user's answer.
        PendingSaveOffered {
            /// The pending save.
            id: PendingSaveId,
        },
        /// An item got a conflict.
        ConflictDetected {
            /// The item.
            item_id: ItemId,
        },
        /// A key rotation made progress.
        RotationProgress {
            /// The progress.
            progress: RotationProgress,
        },
        /// Existing device: the new device of a pairing answered; the
        /// safety number can be shown ([`crate::Devices::pairing_status`]).
        PairingReady {
            /// The pairing.
            id: PairingId,
        },
        /// Both devices confirmed and the new device joined the account.
        PairingCompleted {
            /// The pairing.
            id: PairingId,
        },
    }
}
