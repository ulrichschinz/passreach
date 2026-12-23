// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The public client API as traits (`04` §3.1, extended by F-04).
//!
//! [`Client`] is the root; its namespaces (`client.vault()`,
//! `client.autofill()`, …) mirror `04` §3.1. Every trait is object safe, so
//! apps and the contract suite work with `&dyn Client` and do not care
//! whether the fake or the real client is behind it (ADR 0570, ADR 0579).
//!
//! Rules that hold for every function:
//! - Functions that read or write item data return [`ClientError::Locked`]
//!   unless the vault is unlocked, and [`ClientError::NoAccount`] without
//!   an account.
//! - Sensitive values leave the client only through the functions whose
//!   documentation says so ([`Vault::reveal`], [`Autofill::fill_payload`],
//!   [`Totp::code`], …); everything else carries [`crate::SecretHandle`]s.
//! - Writes are visible locally at once and wait in the outbox until a sync
//!   pushes them ("offline first", `04` §3.2).

use crate::{
    AccessProof, AttachmentId, AttachmentView, Candidates, CapturedLogin, Classification,
    ClientEvent, ClientResult, ConflictId, Contact, Device, DeviceId, DeviceInfo, DiagResult,
    EmergencyKit, ExportFile, ExportRequest, FillPayload, FormatGuess, GeneratedValue,
    HealthReport, ImportChoice, ImportPlan, ImportPlanId, ImportReport, ImportRequest, InviteInfo,
    ItemConflicts, ItemDraft, ItemId, ItemSummary, ItemView, ListFilter, NewDevice, Origin,
    PairingId, PairingOffer, PairingSession, PairingStatus, PasskeyAssertion, PasskeyCandidate,
    PasskeyCreateRequest, PasskeyCreated, PasskeyGetRequest, PassphraseOptions, PasswordOptions,
    PendingSave, PendingSaveId, PlatformKeyAssertion, ReanchorOutcome, ReanchorPreview, Resolution,
    RestorePhase, Revision, RevokeOutcome, RotationProgress, SecretBytes, SecretHandle,
    SecretString, SecurityEvent, Settings, SigilKind, Site, Status, StayChoice, StayPreview,
    SyncReport, SyncState, TagCount, Template, TotpCode, TotpSetup, UnlockMethods, UsernameOptions,
    VaultInfo, WasUnlocked,
    future::{ApiFuture, BoxFuture, MaybeSend, MaybeSync},
};

/// The root of the client API.
pub trait Client: MaybeSend + MaybeSync {
    /// The current status (account, lock, trust, connection). Never fails
    /// and never blocks.
    fn status(&self) -> Status;

    /// A new subscription to [`ClientEvent`]s: state changes, sync progress
    /// and item changes after this call.
    fn events(&self) -> Box<dyn EventStream>;

    /// One round of live sync (S-07): waits for a change hint on the
    /// server's event stream, then runs a normal, verified sync; `None`
    /// when the stream ended without a hint. Hosts call it in a loop with
    /// backoff on errors. Default: `Unsupported` (clients without a
    /// server stream, such as the fake).
    fn watch_once(&self) -> ApiFuture<'_, Option<SyncReport>> {
        Box::pin(async {
            Err(crate::ClientError::Unsupported {
                feature: "live-sync".to_owned(),
            })
        })
    }

    /// Unlocks with the master password.
    ///
    /// Errors: [`crate::ClientError::WrongPassword`],
    /// [`crate::ClientError::TooManyAttempts`], `NoAccount`. Unlocking an
    /// unlocked vault succeeds without effect.
    fn unlock_with_password(&self, password: SecretString) -> ApiFuture<'_, Status>;

    /// Unlocks with the PIN (`08` §10.1). A wrong PIN gives
    /// [`crate::ClientError::WrongPin`]; five wrong PINs delete the PIN
    /// slot; afterwards [`crate::ClientError::PinUnavailable`].
    fn unlock_with_pin(&self, pin: SecretString) -> ApiFuture<'_, Status>;

    /// Unlocks with a passkey PRF output (`04` §3.1
    /// `unlock_with_platform_key`).
    fn unlock_with_platform_key(&self, assertion: PlatformKeyAssertion) -> ApiFuture<'_, Status>;

    /// Locks: drops keys, decrypted data, the reprompt window and captured
    /// logins. Locking a locked vault succeeds without effect.
    ///
    /// The contract has no logout: the device stays in the account, and
    /// what happens to its session on the server is the client's own
    /// business. Lock never fails because of the server; if the client
    /// ends the session (`POST /v1/auth/logout`), a repeat that gets `401`
    /// counts as success (`spec/api.md` §1.9).
    fn lock(&self) -> ApiFuture<'_, Status>;

    /// The sigil of `key` as SVG of `size` pixels (`09` §5).
    ///
    /// For [`SigilKind::Web`] the key may be any host; the client computes
    /// the registrable domain. For [`SigilKind::Item`] it is the item id in
    /// hex. Works in every state.
    fn sigil(&self, kind: SigilKind, key: &str, size: u32) -> ClientResult<String>;

    /// The home seal of this device as SVG (`09` §5, ADR 0403); `dark`
    /// selects the "Nacht" theme. Needs an account, not an unlocked vault
    /// (the lock screen shows it).
    fn home_seal(&self, size: u32, dark: bool) -> ClientResult<String>;

    /// Account setup and new devices.
    fn onboarding(&self) -> &dyn Onboarding;
    /// Unlock methods, reprompt, password, recovery, rotation, log.
    fn account(&self) -> &dyn Account;
    /// Items.
    fn vault(&self) -> &dyn Vault;
    /// Matching and filling.
    fn autofill(&self) -> &dyn Autofill;
    /// "Save?" and "Update password?".
    fn pending_save(&self) -> &dyn PendingSaves;
    /// Passkey authenticator.
    fn passkeys(&self) -> &dyn Passkeys;
    /// TOTP codes.
    fn totp(&self) -> &dyn Totp;
    /// Synchronisation.
    fn sync(&self) -> &dyn SyncApi;
    /// Devices of the account.
    fn devices(&self) -> &dyn Devices;
    /// Shared vaults and contacts (phase 4).
    fn sharing(&self) -> &dyn Sharing;
    /// Import and export.
    fn transfer(&self) -> &dyn Transfer;
    /// Password, passphrase and user-name generator.
    fn generator(&self) -> &dyn Generator;
    /// Connection diagnosis.
    fn diagnostics(&self) -> &dyn Diagnostics;
    /// Password health.
    fn health(&self) -> &dyn Health;
    /// Conflicts.
    fn conflicts(&self) -> &dyn Conflicts;
    /// Item templates.
    fn templates(&self) -> &dyn Templates;
    /// Settings.
    fn settings(&self) -> &dyn SettingsApi;
}

/// A subscription to client events.
pub trait EventStream: MaybeSend {
    /// The next event; waits until one arrives. `None` once the client is
    /// gone.
    fn next(&mut self) -> BoxFuture<'_, Option<ClientEvent>>;

    /// The next event if one is already queued.
    fn try_next(&mut self) -> Option<ClientEvent>;
}

/// Account setup and new devices (`04` §3.1 `onboarding`, `08` §7).
pub trait Onboarding: MaybeSend + MaybeSync {
    /// Reads an invitation link (`passreach:invite?u=…&f=…&t=…`,
    /// `spec/protocol.md` §9.3): the server endpoints and fingerprint, to
    /// show before anything is sent. Only parses: whether the invitation is
    /// still valid is known only to the server, so an expired or used
    /// invitation is reported by [`Onboarding::create_account`]. Errors:
    /// `InviteInvalid` for a link that is not an invitation.
    fn inspect_invite(&self, link: &str) -> ApiFuture<'_, InviteInfo>;

    /// Creates the account on the invited server, registers this device as
    /// `device` and unlocks the new, empty vault. Needs state `NoAccount`.
    /// Errors: `AccountExists`, `PasswordTooShort`, `InvalidInput`
    /// (`device`), `InviteInvalid` (malformed, unknown or expired
    /// invitation), `InviteUsed`, connection errors. The returned kit
    /// contains the Account Secret Key; returning it writes an
    /// [`crate::SecurityEventKind::EmergencyKitShown`] entry, as
    /// [`Account::emergency_kit`] does. After a lost response the client
    /// repeats the identical request and gets the same account; the
    /// invitation is consumed by that request only (`spec/api.md` §1.9,
    /// §2.2).
    fn create_account(
        &self,
        link: &str,
        password: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, EmergencyKit>;

    /// Confirms that the emergency kit is stored (setup step 3).
    fn confirm_kit_stored(&self) -> ApiFuture<'_, ()>;

    /// Starts pairing as a new device with the link an existing device
    /// shows ([`Devices::start_pairing`], `08` §7.1 step 2): pins the server
    /// and the Genesis hash from the link and answers in the pairing
    /// mailbox with this device's name and platform (`device`, authenticated
    /// by the hello's MAC); the existing device shows them. Returns the
    /// safety number to compare. Needs state `NoAccount`. Errors:
    /// `InvalidInput` (not a pairing link, or `device`), `PairingExpired`,
    /// `PairingAlreadyAnswered` (another device answered this link first),
    /// connection errors.
    fn pair_as_new_device(
        &self,
        link: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, PairingSession>;

    /// The user's decision on the safety number on the new device. It is
    /// stored in the pairing mailbox first (`PairingConfirm`,
    /// `spec/protocol.md` §9.1 step 3, ADR 0124); the existing device
    /// hands over only after an accepting decision, so a "no" here always
    /// comes before the keys leave.
    ///
    /// On `true` the future completes once the existing device has
    /// approved too and handed over the keys (`08` §7.1 steps 3–5): the
    /// device has joined and the vault is unlocked. On `false` the
    /// pairing is aborted with `PairingMismatch` once the decision is
    /// stored. A rejection on the existing device sends nothing here: the
    /// wait ends with `PairingExpired` when the mailbox does, at the
    /// latest after 10 minutes.
    ///
    /// `PairingAlreadyAnswered` if a different decision is already stored
    /// (`AlreadySet`: someone else who holds the link answered first; an
    /// identical decision counts as a repeat): this device aborts, waits
    /// for no hand-over and never takes the stored decision for its own;
    /// the user must cancel on the existing device. Errors also:
    /// `NotFound` (no pairing `id` on this device), connection errors.
    fn confirm_pairing(&self, id: PairingId, matches: bool) -> ApiFuture<'_, Status>;

    /// Logs in with the emergency kit and the master password when no other
    /// device is available (`08` §7.2) and registers this device as
    /// `device` (`device_add_recovery`). A lost response to that append
    /// (a repeat gets `401` or `ChainConflict`) is resolved by the
    /// bootstrap check of `spec/api.md` §1.9, not reported: the device is
    /// enrolled exactly once.
    ///
    /// Only the kit of the account's current Account Secret Key opens it:
    /// every key rotation makes a new one ([`Account::emergency_kit`]), and
    /// a kit from before the latest rotation no longer opens the envelopes
    /// (`spec/protocol.md` §8.1, §9.2). The client cannot tell such a kit
    /// from a wrong password, so both give `WrongPassword` and count toward
    /// the same pause. Errors: `WrongPassword`, `TooManyAttempts`,
    /// `InvalidInput`, `ServerUntrusted` (`GenesisMismatch` for a bootstrap
    /// that withholds the chain), connection errors.
    fn login_with_emergency_kit(
        &self,
        kit: SecretString,
        password: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, Status>;

    /// Recovery login when the master password is forgotten
    /// (`spec/protocol.md` §4.4): opens the recovery envelope with the
    /// recovery code and sets `new_password` as the master password.
    ///
    /// On a device without account (`NoAccount`), `new_device` names the
    /// account (the emergency kit or its link) and this device, which is
    /// enrolled. The kit only names the account and its server here, so a
    /// kit from before a key rotation does as well as the current one. On
    /// a locked device the account pinned here is used; pass `None` (a kit
    /// of another account gives `InvalidInput`). A new device is enrolled
    /// exactly once, as in [`Onboarding::login_with_emergency_kit`].
    ///
    /// The code is not used up: it opens the recovery envelope, which
    /// keeps the same URK, until it is replaced
    /// ([`Account::create_recovery_code`]), removed, or a key rotation
    /// invalidates it (`spec/protocol.md` §4.4). Validity is the account's
    /// state on the server, not this device's: a code replaced, removed or
    /// rotated out on any device of the account gives `BadCredentials`
    /// here, on a new device as on a locked one.
    ///
    /// A locked device keeps its `device_id` if it is still active in the
    /// verified chain and its device keys open under the recovered URK
    /// (ADR 0125, `spec/protocol.md` §4.4): it logs in with its own device
    /// key and writes only the new password envelope; the device list
    /// does not change. Otherwise (revoked, or it missed a key rotation)
    /// it is enrolled as a new device with a new `device_id`, exactly once,
    /// and revokes its old id if that is still active; an id already
    /// revoked stays as it is. Local data stays usable either way.
    ///
    /// Order of checks: input (`InvalidInput`, `InvalidState`,
    /// `PasswordTooShort`) before anything is sent, so a short new password
    /// is refused whatever the code; then the server (`Offline`,
    /// `ServerUntrusted`, connection errors), then the code, which is
    /// checked here against the recovery envelope from bootstrap. A wrong
    /// code fails there and the server sees no attempt (the code is 32
    /// random bytes, and the envelope is public through bootstrap anyway).
    /// Only an enrolment (a new device, or the second case above) then
    /// signs in with the identity login, which counts toward the server's
    /// limit for the account (`spec/api.md` §1.6): beyond it the answer is
    /// `RateLimited` until the server's pause is over, also for the right
    /// code. A device that keeps its id never meets that limit. A
    /// successful login ends a suspension of PIN and passkey unlock like a
    /// password unlock. Errors: `BadCredentials` (wrong code, no valid
    /// recovery envelope), `PasswordTooShort`, `InvalidInput`,
    /// `InvalidState` (unlocked), `RateLimited`, `Offline`,
    /// `ServerUntrusted`, connection errors.
    fn login_with_recovery_code(
        &self,
        new_device: Option<NewDevice>,
        code: SecretString,
        new_password: SecretString,
    ) -> ApiFuture<'_, Status>;
}

/// Unlock methods and account security (`07` §1.3).
pub trait Account: MaybeSend + MaybeSync {
    /// Which quick-unlock methods are set up. Works while locked.
    fn unlock_methods(&self) -> ApiFuture<'_, UnlockMethods>;

    /// Sets up PIN unlock; replaces a PIN that is set up.
    ///
    /// The PIN is at least 8 digits, or a passphrase of at least 4 words
    /// (letters only, separated by single spaces or hyphens;
    /// `spec/protocol.md` §11.2, SCR-08): a memory image of a device
    /// locked with a PIN slot allows offline guessing.
    ///
    /// **Not offered in the browser extension** until the owner decides
    /// (SCR-08 pending decision 2, deviation from goal Z8 of `docs/02`):
    /// the extension's bindings (`pr-wasm`) refuse this call with
    /// `Unsupported` (`feature` `pin-unlock`) and its UI does not offer
    /// it. Other clients follow the same rule if they offer it.
    ///
    /// Needs the master password ([`AccessProof::Password`], ADR 0572): a
    /// PIN or passkey session must not install an unlock method of its
    /// own choosing, which would replace the owner's PIN or outlive the
    /// session. The proof is checked before the PIN. Errors:
    /// `InvalidInput` (`proof`, `NotAllowed`) for a PIN or passkey proof,
    /// `WrongPassword`, `TooManyAttempts`, `InvalidInput` (`pin`,
    /// `OutOfRange`) for a PIN that does not meet the rule.
    fn set_pin(&self, pin: SecretString, proof: AccessProof) -> ApiFuture<'_, UnlockMethods>;

    /// Removes PIN unlock.
    fn remove_pin(&self) -> ApiFuture<'_, UnlockMethods>;

    /// Sets up passkey (PRF) unlock with a credential the UI registered.
    ///
    /// Needs the master password like [`Account::set_pin`], with the same
    /// proof errors: a passkey slot lives in `storage.local` and unlocks
    /// for up to 14 days (`08` §10.1), so a PIN, which holds only for the
    /// session, must not turn into one. `InvalidInput` (`assertion`,
    /// `Malformed`) for a malformed assertion.
    fn register_platform_key(
        &self,
        assertion: PlatformKeyAssertion,
        proof: AccessProof,
    ) -> ApiFuture<'_, UnlockMethods>;

    /// Removes passkey unlock.
    fn remove_platform_key(&self) -> ApiFuture<'_, UnlockMethods>;

    /// "Confirm again": opens a short window (5 minutes) in which items with
    /// `reprompt` reveal, fill and sign passkey assertions. The window does
    /// not make passkey ceremonies user verified ([`Passkeys`]). Errors: `WrongPassword`; for a PIN `WrongPin` (wrong PINs
    /// count toward the PIN slot, not toward the password pause) and
    /// `PinUnavailable`.
    fn confirm_access(&self, proof: AccessProof) -> ApiFuture<'_, ()>;

    /// Changes the master password.
    fn change_password(&self, old: SecretString, new: SecretString) -> ApiFuture<'_, ()>;

    /// Creates a new recovery code (shown once) and invalidates the old one.
    /// Needs the master password ([`AccessProof::Password`], see
    /// [`AccessProof`] for why a PIN or passkey is not enough). Errors:
    /// `InvalidInput` (`proof`, `NotAllowed`) for a PIN or passkey proof,
    /// `WrongPassword`, `TooManyAttempts`, `Offline`, `ServerUntrusted`,
    /// connection errors.
    fn create_recovery_code(&self, proof: AccessProof) -> ApiFuture<'_, SecretString>;

    /// Removes the recovery code (`recovery_revoke`, `spec/protocol.md`
    /// §4.4); afterwards a forgotten password can only be recovered with
    /// another device or the emergency kit. Needs the master password
    /// like [`Account::create_recovery_code`], with the same errors, and
    /// `InvalidState` if no recovery code is set up.
    fn remove_recovery_code(&self, proof: AccessProof) -> ApiFuture<'_, ()>;

    /// Whether a recovery code is set up.
    fn has_recovery_code(&self) -> ApiFuture<'_, bool>;

    /// Whether a recovery code was set up that no new device can sign in
    /// with any more, because the server was restored from a backup (SCR-20).
    /// [`Account::has_recovery_code`] is `false` then; a new code helps.
    fn recovery_code_lost(&self) -> ApiFuture<'_, bool>;

    /// Starts or resumes a key rotation (`08` §4.8). A rotation
    /// invalidates the recovery code (`spec/protocol.md` §4.4): afterwards
    /// [`Account::has_recovery_code`] is `false` until a new one is
    /// created.
    ///
    /// A rotation makes a new Account Secret Key, so it needs a new
    /// emergency kit and the old one stops opening the account
    /// (`spec/protocol.md` §8.1, §9.2). The rotation stays open until the
    /// user confirms the new kit: the UI shows it
    /// ([`Account::emergency_kit`]), tells the user to destroy the old kit
    /// and the old recovery code, and calls
    /// [`Account::confirm_rotation_kit`]. While a rotation is open, this
    /// call resumes it instead of starting another (see `stay`), and the
    /// result has `kit_confirmed: false`. A revocation that rotates
    /// ([`Devices::revoke`]) opens a rotation the same way.
    ///
    /// Needs the master password: a rotation writes a new password
    /// envelope (`spec/api.md` `PUT /v1/account/rekey`) and changes the
    /// keys of every device.
    ///
    /// `stay` is the list the user confirmed after seeing
    /// [`Devices::stay_preview`] (without a device to remove): only these
    /// devices get the new keys, every other one is removed (SCR-15).
    /// The list of an open rotation is fixed: the call resumes it only if it
    /// keeps exactly the devices in `stay`.
    ///
    /// Errors as [`Account::create_recovery_code`], for `stay` as
    /// [`Devices::revoke`], and `InvalidState` if the open rotation keeps a
    /// device that is not in `stay` (nothing happened; finish it with
    /// [`Account::confirm_rotation_kit`], then remove the device).
    fn rotate_keys(&self, stay: StayChoice, proof: AccessProof) -> ApiFuture<'_, RotationProgress>;

    /// The open key rotation, if any: one whose new kit the user has not
    /// confirmed yet (also one started on another device of the account).
    /// `None` when no rotation is open. The UI reminds the user at every
    /// unlock while it is open (`spec/protocol.md` §8.1).
    fn rotation_state(&self) -> ApiFuture<'_, Option<RotationProgress>>;

    /// The account's current emergency kit (`08` §11): after a key
    /// rotation the new one. Explicit and needs the master password, like
    /// [`Account::create_recovery_code`], because it contains the Account
    /// Secret Key. Works on every unlocked device of the account.
    ///
    /// Every call that returns the kit writes an
    /// [`crate::SecurityEventKind::EmergencyKitShown`] entry in the
    /// security log (`spec/protocol.md` §9.4, ADR 0126). The UI does not
    /// keep the kit: it calls this again for each showing, printing or
    /// export, so each is logged. Errors:
    /// `InvalidInput` (`proof`, `NotAllowed`) for a PIN or passkey proof,
    /// `WrongPassword`, `TooManyAttempts`; a refused proof logs nothing.
    fn emergency_kit(&self, proof: AccessProof) -> ApiFuture<'_, EmergencyKit>;

    /// The user confirms that the new kit of the open rotation is printed
    /// or stored (`spec/protocol.md` §8.1): the rotation is finished and
    /// the old Account Secret Key is discarded. Returns the progress with
    /// `kit_confirmed: true`; afterwards [`Account::rotation_state`] is
    /// `None`. Errors: `InvalidState` if no rotation is open or if this
    /// device has not shown the new kit ([`Account::emergency_kit`]) since
    /// the rotation, connection errors.
    fn confirm_rotation_kit(&self) -> ApiFuture<'_, RotationProgress>;

    /// The user's security log, newest first.
    fn security_log(&self) -> ApiFuture<'_, Vec<SecurityEvent>>;
}

/// Items (`04` §3.1 `vault`).
pub trait Vault: MaybeSend + MaybeSync {
    /// The items of a view, filtered and sorted. Only display fields.
    fn list(&self, filter: ListFilter) -> ApiFuture<'_, Vec<ItemSummary>>;

    /// Full-text search over all non-sensitive fields of items outside the
    /// trash: several terms (all must match), `#tag` terms (with sub-tags)
    /// and prefixes; one typo is tolerated in longer terms (at the latest
    /// from five characters, C-13). Ranking: name > address > user name >
    /// rest (ADR 0574). Both clients understand the filters
    /// `type:<template>`, `is:fav`, `is:totp` and `is:passkey`
    /// (`crate::search`).
    fn search(&self, query: &str) -> ApiFuture<'_, Vec<ItemSummary>>;

    /// One item; sensitive values are handles.
    fn get(&self, id: ItemId) -> ApiFuture<'_, ItemView>;

    /// The value behind a handle. Explicit, audited (a
    /// [`crate::SecurityEventKind::SecretRevealed`] entry in the security
    /// log), and the only way to read a sensitive field. Items with
    /// `reprompt` need [`Account::confirm_access`] first
    /// (`RepromptRequired`).
    fn reveal(&self, handle: SecretHandle) -> ApiFuture<'_, SecretString>;

    /// Creates an item.
    fn create(&self, draft: ItemDraft) -> ApiFuture<'_, ItemView>;

    /// Replaces an item's content. `base_revision` is the revision the edit
    /// started from; if the item changed since, the client merges per
    /// `spec/protocol.md` §7.2 (the edit is the local side) instead of
    /// failing, and values that lose go to the item's conflicts.
    /// Fields with [`crate::FieldInput::Keep`] keep their stored value. A
    /// replaced password goes to the password history.
    fn update(&self, id: ItemId, base_revision: u64, draft: ItemDraft) -> ApiFuture<'_, ItemView>;

    /// Moves an item to the trash (kept 30 days).
    fn trash(&self, id: ItemId) -> ApiFuture<'_, ()>;

    /// Restores an item from the trash.
    fn restore(&self, id: ItemId) -> ApiFuture<'_, ()>;

    /// Deletes an item from the trash for good.
    fn delete_forever(&self, id: ItemId) -> ApiFuture<'_, ()>;

    /// Empties the trash; returns the number of items deleted.
    fn empty_trash(&self) -> ApiFuture<'_, u32>;

    /// Moves an item into or out of the archive.
    fn set_archived(&self, id: ItemId, archived: bool) -> ApiFuture<'_, ()>;

    /// Marks or unmarks a favourite.
    fn set_favorite(&self, id: ItemId, favorite: bool) -> ApiFuture<'_, ()>;

    /// Copies an item ("Item klonen"); the copy is named `"<name> (copy)"`.
    fn duplicate(&self, id: ItemId) -> ApiFuture<'_, ItemView>;

    /// All tags with their item counts.
    fn tags(&self) -> ApiFuture<'_, Vec<TagCount>>;

    /// The local revisions of an item, newest first (`08` §4.5).
    fn history(&self, id: ItemId) -> ApiFuture<'_, Vec<Revision>>;

    /// Writes an old revision's content as a new revision.
    fn restore_revision(&self, id: ItemId, revision: u64) -> ApiFuture<'_, ItemView>;

    /// Adds an attachment (at most 100 MiB).
    fn add_attachment(
        &self,
        id: ItemId,
        name: &str,
        content: SecretBytes,
    ) -> ApiFuture<'_, AttachmentView>;

    /// The content of an attachment (explicit and audited, like `reveal`).
    ///
    /// Errors: `NotFound` (`Attachment`) for an unknown attachment, and for
    /// a blob the server does not hold complete yet (`404`: the uploading
    /// device has not finished; try again later); `AttachmentDamaged` for
    /// content that does not open, among it a blob shorter than its item
    /// says (`spec/api.md` §2.8); `Server` (`Forbidden`) if the server
    /// refuses the blob to this device; `RepromptRequired`, `Offline` and
    /// connection errors for content not held on this device.
    /// `RangeNotSatisfiable` never shows: the client fetches again without
    /// `Range`.
    fn attachment(&self, id: ItemId, attachment: AttachmentId) -> ApiFuture<'_, SecretBytes>;

    /// Removes an attachment.
    fn remove_attachment(&self, id: ItemId, attachment: AttachmentId) -> ApiFuture<'_, ()>;
}

/// Matching and filling (`04` §3.1 `autofill`, `08` §6, SCR-02).
pub trait Autofill: MaybeSend + MaybeSync {
    /// How well the site fits the item: hit, related or unrelated.
    /// Errors: `InvalidInput` if a page `url` does not belong to its origin.
    fn classify(&self, site: Site, item: ItemId) -> ApiFuture<'_, Classification>;

    /// Hits and related items for a site; items in the archive or the
    /// trash are never candidates.
    fn candidates(&self, site: Site) -> ApiFuture<'_, Candidates>;

    /// The values for one fill, only after a user action in trusted UI.
    ///
    /// The user's choice in trusted UI ([`crate::FillRequest::mode`])
    /// decides what may leave the item; the content script's
    /// [`crate::FillRequest::fields`] only narrows it. The payload holds the
    /// values whose kind is requested, allowed by the mode
    /// ([`crate::FillMode::allows`]) and fillable at all
    /// ([`crate::fillable`]: never `secret`, `pin`, `ssh_private`,
    /// `multiline`). Only `login`, `card` and `identity` items are filled,
    /// each only in its own mode. Errors: `InvalidInput` (`fields`) if no
    /// field kind is given, `InvalidInput` (`mode`) if the mode does not fit
    /// the item's template.
    ///
    /// Fails with `ConfirmationRequired`, listing every warning at once,
    /// until the request carries a valid token for each: related site,
    /// unrelated site, plain `http` (top page, frame or form target), form
    /// in a frame of another origin, form submitting to another site
    /// (SCR-02 rule 5), payment data on a page that is not a hit. Tokens
    /// are single-use, expire, and are bound to this item, target (without
    /// the page address), mode, requested kinds, warning kind and the texts
    /// of the dialog; a new `ConfirmationRequired` for the same fill
    /// replaces the older tokens, and lock drops them all. Items in the trash give
    /// `InvalidState`; items with `reprompt` need [`Account::confirm_access`]
    /// first. Counts as a use of the item.
    ///
    /// What only the content script can enforce (ADR 0572): a password goes
    /// only into a field that is `type=password` at fill time (SCR-02 rule
    /// 6), nothing goes into hidden or zero-size fields, and one payload
    /// fills one frame.
    fn fill_payload(&self, request: crate::FillRequest) -> ApiFuture<'_, FillPayload>;

    /// "Remember for this site": adds the page's host as an address of the
    /// item. Only for related web sites; unrelated sites need a manual edit
    /// (`08` §6: no quick "remember").
    fn remember_site(&self, site: Site, item: ItemId) -> ApiFuture<'_, ItemView>;
}

/// "Save?" and "Update password?" (`07` §4.3).
pub trait PendingSaves: MaybeSend + MaybeSync {
    /// Hands a captured login to the client. Returns the question to ask,
    /// or `None` if nothing is to be asked (same credentials already saved,
    /// "never for this site", …). Captured values are dropped after 5
    /// minutes and on lock.
    fn offer(&self, login: CapturedLogin) -> ApiFuture<'_, Option<PendingSave>>;

    /// The open questions, oldest first.
    fn list(&self) -> ApiFuture<'_, Vec<PendingSave>>;

    /// "Save" / "Update": writes the item and returns it.
    fn accept(&self, id: PendingSaveId) -> ApiFuture<'_, ItemView>;

    /// "Not now".
    fn dismiss(&self, id: PendingSaveId) -> ApiFuture<'_, ()>;

    /// "Never for this site": remembers the host in the account vault.
    fn never_for_site(&self, id: PendingSaveId) -> ApiFuture<'_, ()>;
}

/// The passkey authenticator in the core (`04` §6.2 rule 7).
///
/// Every function checks the origin from the browser: only `https`, and
/// the `rp_id` must be its host or a registrable parent of it (never a
/// public suffix); `InvalidInput` (`rpId`) otherwise.
///
/// User verification is never taken from the caller, and never from the
/// "confirm again" window either: the UV flag is set only if this request
/// carries a valid [`AccessProof`]. A request with
/// [`crate::UserVerification::Required`] fails with `RepromptRequired`
/// without one. A wrong proof fails like [`Account::confirm_access`]; a
/// wrong master password counts toward the same pause as a wrong unlock
/// (proofs come only from trusted UI, so this cannot be used to lock the
/// user out from a page). Items with `reprompt` need the window or a proof
/// in the request; items in the trash are never used.
pub trait Passkeys: MaybeSend + MaybeSync {
    /// Passkeys stored for a relying party, for the page at `origin`.
    fn list(&self, rp_id: &str, origin: Origin) -> ApiFuture<'_, Vec<PasskeyCandidate>>;

    /// Registers a passkey, in a new login or in
    /// [`crate::PasskeyCreateRequest::item_id`] (`InvalidState` for an item
    /// in the trash).
    ///
    /// Never replaces a passkey silently (SCR-17): if the item already has
    /// one for the same relying party and user handle that is not named in
    /// [`crate::PasskeyCreateRequest::replace`], the call fails with
    /// `InvalidState` and the stored passkey stays.
    fn create(
        &self,
        request: PasskeyCreateRequest,
        origin: Origin,
    ) -> ApiFuture<'_, PasskeyCreated>;

    /// Signs an assertion with a stored passkey.
    fn get(&self, request: PasskeyGetRequest, origin: Origin) -> ApiFuture<'_, PasskeyAssertion>;
}

/// TOTP codes.
pub trait Totp: MaybeSend + MaybeSync {
    /// The current code of an item's TOTP field (explicit, like `reveal`).
    fn code(&self, id: ItemId) -> ApiFuture<'_, TotpCode>;

    /// Checks an `otpauth://` URI before it is stored.
    fn parse_setup(&self, uri: SecretString) -> ApiFuture<'_, TotpSetup>;
}

/// Synchronisation (`04` §3.2).
pub trait SyncApi: MaybeSend + MaybeSync {
    /// Syncs now. Errors: `Offline`, `ServerUntrusted`,
    /// `ServerIdentityMismatch`, connection problems.
    ///
    /// Server answers the client handles itself (SCR-03; the status shows
    /// the outcome):
    /// - An empty chain or commits page whose head is above the client's
    ///   position withholds entries: `ServerUntrusted` (`ChainGap`,
    ///   `CommitGap`), never "up to date" (`spec/api.md` §1.8).
    /// - `SnapshotRequired` less than 89 days (own clock) after the last
    ///   pull that reached the server head, or a snapshot head equal to the
    ///   known head: `ServerUntrusted` (`SnapshotUnexpected`), no snapshot
    ///   is loaded. Every sync checks the first case again; from 89 days on
    ///   the snapshot is loaded (`spec/protocol.md` §6.7).
    /// - A server head below the known one: [`TrustState::ServerBehind`]
    ///   while the client uploads what the server lost; inside the gap a
    ///   snapshot load left: [`TrustState::Restoring`], local changes stay
    ///   in the outbox until another device fills the gap (§6.9). Neither
    ///   is an error.
    /// - A session token the server dropped early (`401`, or `429` while
    ///   the source's failure bucket is full) is replaced by
    ///   authenticating again, once; it is not reported (`spec/api.md`
    ///   §1.6).
    ///
    /// [`TrustState::ServerBehind`]: crate::TrustState::ServerBehind
    /// [`TrustState::Restoring`]: crate::TrustState::Restoring
    fn now(&self) -> ApiFuture<'_, SyncReport>;

    /// The sync state.
    fn state(&self) -> ApiFuture<'_, SyncState>;

    /// Whether this device was left behind after the server was restored,
    /// and what "take over server state" would drop (`08` §4.7, SCR-20).
    /// Asks the server; changes nothing.
    fn reanchor_preview(&self) -> ApiFuture<'_, ReanchorPreview>;

    /// "Take over server state" (`spec/protocol.md` §6.9, SCR-20): never
    /// automatic, needs the master password the other devices use. This
    /// device joins the state the others went on with and brings along what
    /// only it has: its own changes are merged into the items as after any
    /// other sync, so nothing is dropped. A client that has to drop changes
    /// exports them first, encrypted with that password, and returns the
    /// file for the user to keep. On an error nothing has changed here.
    ///
    /// Errors: `WrongPassword`; `InvalidState` if the preview names a
    /// [`ReanchorBlock`]; `Server` with the code `Restoring` if this device
    /// has to wait for another one; the errors of a sync.
    fn reanchor(&self, password: SecretString) -> ApiFuture<'_, ReanchorOutcome>;

    /// Syncs and tells whether the account waits for its devices after the
    /// server was restored from a backup (`spec/protocol.md` §6.9, SCR-20).
    /// `None`: it does not. Until a person ends the wait, the items stay
    /// readable, and changes are saved here and wait in the outbox.
    ///
    /// Errors: as [`SyncApi::now`]; `Server` with the code `Restoring` if
    /// the server does not know this device yet
    /// ([`SyncApi::reanchor_preview`] tells more).
    fn restore_phase(&self) -> ApiFuture<'_, Option<RestorePhase>>;

    /// Ends the wait in the user's name, then syncs. Only after the user has
    /// seen [`RestorePhase`] and confirmed that no other device was added
    /// after the backup: such a device would be left behind. `lost`: the
    /// missing devices the user goes on without; `head_seq` as shown.
    ///
    /// Errors: `DevicesChanged` if the list is not the one shown any more or
    /// a device is missing that `lost` does not name; the errors of a sync.
    fn finish_restore(&self, head_seq: u64, lost: Vec<DeviceId>) -> ApiFuture<'_, SyncReport>;
}

/// Devices (`07` §4.6).
pub trait Devices: MaybeSend + MaybeSync {
    /// The account's devices.
    fn list(&self) -> ApiFuture<'_, Vec<Device>>;

    /// Starts pairing a new device from this one (`08` §7.1 step 1): the
    /// offer's link goes to the new device.
    fn start_pairing(&self) -> ApiFuture<'_, PairingOffer>;

    /// The state of a pairing started here: waiting, or the new device's
    /// name, platform and the safety number to compare (`08` §7.1 step 3).
    /// [`ClientEvent::PairingReady`] tells when the new device answered.
    /// Errors: `NotFound`, `PairingExpired`.
    fn pairing_status(&self, id: PairingId) -> ApiFuture<'_, PairingStatus>;

    /// The user's answer on this (existing) device to "do the safety
    /// numbers match?" (`08` §7.1 steps 3–5, `spec/protocol.md` §9.1).
    ///
    /// On `true` this device waits for the new device's decision
    /// (`PairingConfirm`, ADR 0124) and checks its MAC against the hello
    /// the user compared. Only an accepting decision with a valid MAC
    /// leads to the hand-over: the new device is added to the account and
    /// the future completes with it. A rejecting decision, or one whose
    /// MAC does not verify, aborts with `PairingMismatch`, and the expiry
    /// of the mailbox (10 minutes) or a lock of this device with
    /// `PairingExpired`; in each case nothing is handed over and no device
    /// is added. If the decision is already there, the future completes
    /// at once. On `false` the pairing is aborted with `PairingMismatch`
    /// and nothing is handed over; so is a `true` after the new device
    /// has already rejected, without checking the proof.
    ///
    /// A `true` needs the master password ([`AccessProof::Password`], ADR
    /// 0572, `spec/protocol.md` §9.4): the hand-over gives the new device
    /// URK and Account Secret Key and lasting access to future data, so a
    /// PIN or passkey session must not approve it. The proof is checked
    /// after the new device answered and before the wait; a refused or
    /// wrong proof leaves the pairing open, so the user can try again
    /// until it expires. An abort (`false`) does not check the proof.
    ///
    /// Errors: `InvalidInput` (`proof`, `NotAllowed`) for a PIN or passkey
    /// proof, `WrongPassword`, `TooManyAttempts`, `InvalidState` before
    /// the new device answered, `PairingMismatch`, `PairingExpired`,
    /// `NotFound`, connection errors.
    fn confirm_pairing(
        &self,
        id: PairingId,
        matches: bool,
        proof: AccessProof,
    ) -> ApiFuture<'_, Device>;

    /// The devices that can stay when `removing` is revoked, or (`None`)
    /// when the keys are rotated: each with the date it was added and by
    /// whom, and whether it stays by default (`spec/protocol.md` §5.6,
    /// SCR-15). Devices that the removed one added, directly or through
    /// others, are left out by default. Syncs first; the UI shows the list
    /// and passes the user's choice to [`Devices::revoke`] or
    /// [`Account::rotate_keys`].
    ///
    /// Errors: `InvalidInput` (`id`, `NotAllowed`) for this device,
    /// `NotFound`, `InvalidState` (already revoked), `Offline`,
    /// `ServerUntrusted`, connection errors.
    fn stay_preview(&self, removing: Option<DeviceId>) -> ApiFuture<'_, StayPreview>;

    /// Revokes another device; rotates keys unless it was surely locked.
    /// Only the devices in `stay` remain: "revoke only" revokes every other
    /// device too, a rotation leaves them out.
    /// "Revoke only" removes the device itself last: after an error (say
    /// `Offline`) the caller shows [`Devices::stay_preview`] again and
    /// repeats the call for those that are left.
    ///
    /// A rotation needs a new emergency kit and stays open until it is
    /// confirmed, as after [`Account::rotate_keys`].
    ///
    /// Needs the master password, like [`Account::rotate_keys`]: a PIN or
    /// passkey at the running browser must not remove the owner's other
    /// devices or change the account's keys. The proof is checked before
    /// anything else changes.
    ///
    /// "Revoke only" ([`WasUnlocked::No`]) keeps the keys. It ends the
    /// device's access to the server, and nothing else: a device that knows
    /// the keys can still read what it has and whatever else it gets hold
    /// of, and the UI must say so (`spec/protocol.md` §5.6).
    ///
    /// It also leaves a recovery code valid.
    /// If the code was ever typed on the revoked device, that device can
    /// still enrol a helper through the identity login, even with an
    /// honest server (`docs/02` residual risk 9). So when a code is set
    /// up, [`RevokeOutcome::offer_new_recovery_code`] is `true` and the UI
    /// offers a new code ([`Account::create_recovery_code`], which revokes
    /// the old one) or removing it ([`Account::remove_recovery_code`]).
    ///
    /// Errors: `InvalidInput` (`proof`, `NotAllowed`) for a PIN or passkey
    /// proof, `WrongPassword`, `TooManyAttempts`, `InvalidInput` (`id`,
    /// `NotAllowed`) for this device, `NotFound`, `InvalidState` (already
    /// revoked), `InvalidInput` (`stay`, `NotAllowed`) if the list names
    /// the removed or an inactive device or lacks this one,
    /// `DevicesChanged` if a device was added or removed since the preview
    /// (show the new list), `InvalidState` for a rotation while another one
    /// is open, `Offline`, `ServerUntrusted`,
    /// connection errors.
    fn revoke(
        &self,
        id: DeviceId,
        was_unlocked: WasUnlocked,
        stay: StayChoice,
        proof: AccessProof,
    ) -> ApiFuture<'_, RevokeOutcome>;

    /// Renames this device on every device of the account (a signed
    /// `device_rename` entry, SCR-10). `name` is trimmed; 1 to 64 bytes.
    ///
    /// Errors: `InvalidInput` (`name`, `Empty` or `OutOfRange`), `Locked`,
    /// `Offline`, `ServerUntrusted`, connection errors.
    fn rename_this_device(&self, name: &str) -> ApiFuture<'_, ()>;
}

/// Shared vaults (phase 4; only reading in this contract).
pub trait Sharing: MaybeSend + MaybeSync {
    /// The vaults visible to the user.
    fn vaults(&self) -> ApiFuture<'_, Vec<VaultInfo>>;

    /// Pinned contacts.
    fn contacts(&self) -> ApiFuture<'_, Vec<Contact>>;
}

/// Import and export (`07` §1.2, C-09).
pub trait Transfer: MaybeSend + MaybeSync {
    /// Exports the vault; needs a proof of presence.
    fn export(&self, request: ExportRequest) -> ApiFuture<'_, ExportFile>;

    /// Guesses the format of a file, best first.
    fn detect(&self, content: SecretBytes) -> ApiFuture<'_, Vec<FormatGuess>>;

    /// Reads a file and plans the import without writing anything: every
    /// entry is new, a duplicate or not mappable. Encrypted formats need the
    /// file's password (`InvalidInput` `password` without it,
    /// `WrongFilePassword` if it does not open the file); formats this build
    /// cannot read give `Unsupported`.
    fn plan_import(&self, request: ImportRequest) -> ApiFuture<'_, ImportPlan>;

    /// Writes the planned items and returns the report. The plan is used
    /// up. Errors: `NotFound` for an unknown, applied or discarded plan,
    /// for a plan dropped by lock, and for the oldest plans once more are
    /// open than the client keeps (they hold file values in memory).
    fn apply_import(&self, plan: ImportPlanId, choice: ImportChoice)
    -> ApiFuture<'_, ImportReport>;

    /// Drops a plan and the file values it holds.
    fn discard_import(&self, plan: ImportPlanId) -> ApiFuture<'_, ()>;
}

/// The generator (`07` §4.4). Generating works while locked; the history
/// lives in the vault and needs it unlocked.
pub trait Generator: MaybeSend + MaybeSync {
    /// A random password.
    fn password(&self, options: PasswordOptions) -> ApiFuture<'_, SecretString>;

    /// A passphrase.
    fn passphrase(&self, options: PassphraseOptions) -> ApiFuture<'_, SecretString>;

    /// A user name.
    fn username(&self, options: UsernameOptions) -> ApiFuture<'_, String>;

    /// Previously generated values, newest first.
    fn history(&self) -> ApiFuture<'_, Vec<GeneratedValue>>;
}

/// Connection diagnosis (`04` §3.1, `09` §6.6).
pub trait Diagnostics: MaybeSend + MaybeSync {
    /// Checks a server URL step by step.
    fn check_server(&self, url: &str) -> ApiFuture<'_, Vec<DiagResult>>;
}

/// Password health (`07` §1.2 "Berichte").
pub trait Health: MaybeSend + MaybeSync {
    /// The report, computed locally.
    fn report(&self) -> ApiFuture<'_, HealthReport>;
}

/// Conflicts (`07` §4.5, `spec/protocol.md` §7.2).
pub trait Conflicts: MaybeSend + MaybeSync {
    /// Items with unresolved conflicts.
    fn list(&self) -> ApiFuture<'_, Vec<ItemConflicts>>;

    /// Resolves one conflict entry.
    fn resolve(
        &self,
        item: ItemId,
        conflict: ConflictId,
        resolution: Resolution,
    ) -> ApiFuture<'_, ItemView>;
}

/// Item templates (`07` §5).
pub trait Templates: MaybeSend + MaybeSync {
    /// All templates. Works in every state.
    fn list(&self) -> ApiFuture<'_, Vec<Template>>;
}

/// Settings.
pub trait SettingsApi: MaybeSend + MaybeSync {
    /// The settings.
    fn get(&self) -> ApiFuture<'_, Settings>;

    /// Replaces the settings.
    fn set(&self, settings: Settings) -> ApiFuture<'_, Settings>;
}
