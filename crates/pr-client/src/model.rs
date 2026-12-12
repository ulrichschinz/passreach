// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Argument and result types of the API functions other than items.

use crate::{
    AccountId, ClientError, ConfirmationKind, DeviceId, InvalidReason, ItemId, ItemSummary,
    PairingId, PendingSaveId, SecretBytes, SecretString, Status, VaultId,
};

// --- Autofill (`08` §6, SCR-02) ----------------------------------------------

wire! {
    /// A web origin as the browser reports it for a frame: scheme, host in
    /// A-label form (lower case, no trailing dot) and port.
    ///
    /// The port is `None` for the scheme's default port.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct Origin {
        /// `https`, `http` or another scheme.
        pub scheme: String,
        /// The host, lower case, A-label form.
        pub host: String,
        /// The port, `None` for the default port of the scheme.
        pub port: Option<u16>,
    }
}

impl Origin {
    /// Parses `scheme://host[:port][/…]`; anything after the authority is
    /// ignored. The host must already be in A-label (ASCII) form.
    ///
    /// # Errors
    /// [`ClientError::InvalidInput`] if the text is not such an address.
    pub fn parse(text: &str) -> Result<Self, ClientError> {
        let bad = || ClientError::invalid("origin", InvalidReason::Malformed);
        let (scheme, rest) = text.split_once("://").ok_or_else(bad)?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+')
        {
            return Err(bad());
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (inner, after) = v6.split_once(']').ok_or_else(bad)?;
            (format!("[{inner}]"), after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), Some(p)),
                None => (authority.to_owned(), None),
            }
        };
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || !host.is_ascii() || host.contains(char::is_whitespace) {
            return Err(bad());
        }
        let port = match port {
            None | Some("") => None,
            Some(p) => Some(p.parse::<u16>().map_err(|_| bad())?),
        };
        let default = match scheme.as_str() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        };
        let port = if port == default { None } else { port };
        Ok(Self { scheme, host, port })
    }

    /// `scheme://host[:port]`.
    pub fn to_url(&self) -> String {
        match self.port {
            Some(p) => format!("{}://{}:{}", self.scheme, self.host, p),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }

    /// `host[:port]`.
    pub fn host_port(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{}", self.host, p),
            None => self.host.clone(),
        }
    }
}

wire! {
    /// How well a page fits an item (`08` §6).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum MatchLevel {
        /// "Treffer": fill at once, under "Here".
        Hit,
        /// "Verwandt": same registrable domain, other host; filling needs a
        /// confirmation naming both hosts.
        Related,
        /// "Kein Bezug": only via search; filling needs a warning.
        Unrelated,
    }
}

wire! {
    /// Why a page is not a hit for an item.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum MismatchReason {
        /// Other host (and, for `Unrelated`, other registrable domain).
        OtherHost,
        /// Same host, other port (SCR-02 rule 1: unrelated).
        OtherPort,
        /// The schemes differ, e.g. an `http` page for an `https` item
        /// (SCR-02 rule 2: unrelated).
        InsecureScheme,
        /// The item has no address that can match.
        NoAddress,
    }
}

wire! {
    /// The result of [`crate::Autofill::classify`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Classification {
        /// The level.
        pub level: MatchLevel,
        /// Why it is not a hit; `None` for hits.
        pub reason: Option<MismatchReason>,
        /// The item address the level comes from, if any.
        pub matched_uri: Option<String>,
        /// What the item was saved for, in the form a dialog must show:
        /// the host, or `host:port` if the hosts are equal, or the origin
        /// with scheme if the schemes differ.
        pub saved: Option<String>,
        /// The page in the same form.
        pub current: String,
    }
}

wire! {
    /// An item offered for a page.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Candidate {
        /// The item.
        pub item: ItemSummary,
        /// Hit or related.
        pub level: MatchLevel,
        /// The address that matched.
        pub matched_uri: String,
    }
}

wire! {
    /// The popup's sections for a page (`09` §6.2).
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Candidates {
        /// "Here": hits, most recently used first.
        pub hits: Vec<Candidate>,
        /// "Related sites".
        pub related: Vec<Candidate>,
    }
}

wire! {
    /// A fill request, made only after a user action in trusted UI
    /// (`04` §6.2 rule 1).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FillRequest {
        /// The item to fill.
        pub item_id: ItemId,
        /// The origin of the frame with the form, from the browser.
        pub frame: Origin,
        /// The origin of the top-level page, if the form is in a frame.
        pub top: Option<Origin>,
        /// The origin of the form's effective submission target
        /// (`formaction` of the default button, else `action`), if the
        /// content script found one (SCR-02 rule 5).
        pub form_action: Option<Origin>,
        /// Confirmations the user has given for this fill.
        pub confirmed: Vec<ConfirmationKind>,
    }
}

wire! {
    /// One value to fill.
    #[derive(Clone, Debug)]
    pub struct FillValue {
        /// The field kind, for the content script's field mapping.
        pub kind: crate::FieldKind,
        /// The field label.
        pub label: String,
        /// The value.
        pub value: SecretString,
    }
}

wire! {
    /// What the content script receives for one fill, and nothing else.
    #[derive(Clone, Debug)]
    pub struct FillPayload {
        /// The item that was filled.
        pub item_id: ItemId,
        /// The user name, if the item has one.
        pub username: Option<SecretString>,
        /// The password, if the item has one.
        pub password: Option<SecretString>,
        /// The current TOTP code, if the item has a TOTP field.
        pub totp: Option<SecretString>,
        /// Further values (cards, identities) by field.
        pub fields: Vec<FillValue>,
    }
}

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

// --- Passkeys (provisional until C-11) ----------------------------------------

wire! {
    /// A WebAuthn registration, already checked by the browser bridge.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasskeyCreateRequest {
        /// The relying party id.
        pub rp_id: String,
        /// The relying party name.
        pub rp_name: String,
        /// The user name.
        pub user_name: String,
        /// The user handle (opaque bytes).
        pub user_handle: Vec<u8>,
        /// The challenge.
        pub challenge: Vec<u8>,
        /// Store the passkey in this item; `None` creates a login.
        pub item_id: Option<ItemId>,
        /// Whether the user was verified (password, PIN or PRF) just now.
        pub user_verified: bool,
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
        pub public_key: Vec<u8>,
        /// The authenticator data.
        pub authenticator_data: Vec<u8>,
    }
}

wire! {
    /// A WebAuthn assertion request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasskeyGetRequest {
        /// The relying party id.
        pub rp_id: String,
        /// The challenge.
        pub challenge: Vec<u8>,
        /// The credential the user chose.
        pub credential_id: String,
        /// Whether the user was verified just now.
        pub user_verified: bool,
    }
}

wire! {
    /// A WebAuthn assertion.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasskeyAssertion {
        /// The credential id.
        pub credential_id: String,
        /// The user handle.
        pub user_handle: Vec<u8>,
        /// The authenticator data (signature counter always 0).
        pub authenticator_data: Vec<u8>,
        /// The signature.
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
    /// What "take over server state" would cost (`08` §4.7).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ReanchorPreview {
        /// Local changes that would be dropped (an encrypted export is
        /// written first).
        pub local_changes_lost: u32,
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
    /// The answer to "was the device unlocked, or is that unclear?"
    /// (`07` §4.6).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum WasUnlocked {
        /// It was locked: revoking suffices.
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
    /// A pairing in progress.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PairingSession {
        /// The session.
        pub id: PairingId,
        /// The safety number to compare on both devices.
        pub safety_number: String,
    }
}

wire! {
    /// What an invitation link says, shown before the user chooses a
    /// password.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct InviteInfo {
        /// The server's base URL.
        pub server_url: String,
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
        /// The server URL.
        pub server_url: String,
        /// The Account Secret Key.
        pub secret_key: SecretString,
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
        /// Whether the new emergency kit was confirmed.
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
        /// PassReach export encrypted with the export password.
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

// --- Sharing (phase 4, provisional) ----------------------------------------------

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
        /// Clear the clipboard after this many seconds (device-local;
        /// default 30).
        pub clipboard_clear_secs: u32,
        /// Groups of registrable domains the user declared equivalent
        /// (account-wide).
        pub equivalent_domains: Vec<Vec<String>>,
        /// Hosts for which saving is never offered (account-wide).
        pub never_save_hosts: Vec<String>,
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
    }
}
