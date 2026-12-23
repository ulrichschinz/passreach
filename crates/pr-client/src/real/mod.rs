// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The real client (work package C-07, sprint cut, owner decision
//! 2026-12-14).
//!
//! Built on `pr-account` (account creation, password unlock, emergency-kit
//! login), `pr-vault` (replicas, commits, merge) and `pr-sync` (HTTP API,
//! verified pulls, pushes).
//!
//! What works: `Onboarding::create_account`, `Onboarding::login_with_emergency_kit`
//! (a second device logs in with the master password and the kit, which
//! carries the Account Secret Key), `unlock_with_password`, `lock`,
//! `Vault::{list, search, get, reveal, create, update, trash, restore,
//! delete_forever, empty_trash, set_archived, set_favorite, duplicate,
//! tags}`, `SyncApi::{now, state}`, `sigil`, `home_seal`.
//!
//! Pairing (`Devices::{start_pairing, pairing_status, confirm_pairing}`,
//! `Onboarding::{pair_as_new_device, confirm_pairing}`, module `pairing`)
//! works too, and so do import and the encrypted export (`Transfer`, module
//! `transfer`, ADR 0745).
//!
//! Left out in this sprint (each call gives `Unsupported`): PIN
//! and passkey unlock, autofill, passkeys, TOTP, devices, sharing,
//! generator, diagnostics, health,
//! templates, settings, attachments, history, recovery, rotation.
//!
//! Known limits of the sprint version:
//! - `lock` drops the keys and the decrypted replicas at once and waits for
//!   nothing (ADR 0710); changes not sent yet stay in the outbox and go out
//!   after the next unlock.
//! - The server's response signatures are not verified yet; the server is
//!   identified by `server_id` from the invitation or kit, checked
//!   against `GET /v1/server`.

mod attach;
mod branch;
mod chainstate;
mod cut;
mod devices;
mod diagnose;
mod edits;
mod enrol;
mod extras;
mod gate;
mod items;
mod local_seal;
mod mend;
mod named_heads;
mod outbox;
mod pairing;
mod passkeys;
mod persist;
mod recovery;
mod restored;
mod reupload;
mod rotation;
mod seclog;
mod settings;
mod staging;
mod stubs;
mod transfer;

use std::sync::{Arc, Mutex, MutexGuard};

use pr_account::{
    AccountSecretKey, ChainState, Composite, DeviceKeys, NewAccountInput, Password, Urk,
    base32_decode, base32_encode,
};
use pr_crypto::SymmetricKey;
use pr_format::{
    Id16, ItemBody, KeyEnvelope, PwEnvelope, Secret, VaultGenesis, VaultHead, VaultKeysBody,
    VaultKeysType, VaultKind, Wire,
};
use pr_sync::{Api, Http, SyncError};
use pr_vault::{Author, Changes, Keyring, Replica, VaultKeys as _, VaultState};

use crate::api::*;
use crate::*;

/// The vault keys epoch this sprint version writes in (no rotation yet).
const EPOCH: u32 = 0;

/// `Unsupported` for a namespace function the sprint version leaves out.
pub(crate) fn unsup<'a, T: 'a>(feature: &str) -> ApiFuture<'a, T> {
    let e = ClientError::Unsupported {
        feature: feature.to_owned(),
    };
    Box::pin(async move { Err(e) })
}

/// `Argon2id(password, salt, kdf)` as a [`pr_account::DerivedPassword`]:
/// through the platform's external KDF when it has one (the browser's
/// discarded KDF instance), else in-process on native targets. A WASM
/// client without external KDF refuses (ADR 0304/0544: never in the core).
async fn derive_password(
    platform: Option<&dyn crate::platform::Platform>,
    password: &SecretString,
    salt: [u8; 32],
    kdf: &pr_crypto::KdfParams,
) -> ClientResult<pr_account::DerivedPassword> {
    let pw = Password::new(password.expose());
    if let Some(fut) = platform.and_then(|p| {
        p.password_kdf(
            SecretBytes::from(pw.as_bytes().to_vec()),
            salt,
            kdf.m_kib(),
            kdf.t(),
        )
    }) {
        drop(pw);
        let out = fut
            .await
            .map_err(|e| internal(format!("password KDF: {e:?}")))?;
        let bytes: [u8; 32] = out
            .expose()
            .try_into()
            .map_err(|_| internal("password KDF returned a wrong length"))?;
        let key = SymmetricKey::from_zeroizing(zeroize::Zeroizing::new(bytes));
        return Ok(pr_account::DerivedPassword::new(salt, kdf, key));
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let out = pr_account::PasswordKey::argon2id(&pw, &salt, kdf).map_err(internal)?;
        Ok(pr_account::DerivedPassword::new(salt, kdf, out))
    }
    #[cfg(target_arch = "wasm32")]
    {
        drop(pw);
        Err(internal("no separate KDF instance on this platform"))
    }
}

fn internal(detail: impl core::fmt::Debug) -> ClientError {
    ClientError::Internal {
        detail: format!("{detail:?}"),
    }
}

/// A refused local change. Nothing was changed then.
fn change_err(e: pr_vault::ReplicaError) -> ClientError {
    match e {
        pr_vault::ReplicaError::Build(pr_vault::BuildError::ItemTooLarge) => {
            ClientError::TooLarge { limit: 256 * 1024 }
        }
        // Deleted, or its key has not arrived yet.
        pr_vault::ReplicaError::NotEditable => ClientError::InvalidState {
            reason: "this item cannot be changed now: it is deleted, or another of your \
                     devices still has to bring its key; sync that device or remove it"
                .to_owned(),
        },
        other => internal(other),
    }
}

fn sync_err(e: SyncError) -> ClientError {
    match e {
        SyncError::Offline => ClientError::Offline,
        SyncError::Cancelled => ClientError::Locked,
        SyncError::Transport(d) => ClientError::Internal {
            detail: format!("transport: {d}"),
        },
        SyncError::Api { status: 401, .. } => ClientError::SessionExpired,
        SyncError::Api { code, .. } => match code.as_str() {
            "BadCredentials" => ClientError::BadCredentials,
            "InviteUsed" => ClientError::InviteUsed,
            "InviteInvalid" | "InviteExpired" | "Expired" => ClientError::InviteInvalid,
            "UnknownDevice" => ClientError::UnknownDevice,
            "DeviceRevoked" => ClientError::DeviceRevoked,
            "QuotaExceeded" => ClientError::QuotaExceeded,
            _ => ClientError::Server { code },
        },
        SyncError::Untrusted(code) => ClientError::ServerUntrusted {
            reason: reason_of(&code),
        },
        SyncError::AuthorChainBehind => ClientError::ServerUntrusted {
            reason: UntrustedReason::CommitAuthor,
        },
        SyncError::Restoring | SyncError::HeadBelow(_) | SyncError::ServerChainBehind { .. } => {
            chainstate::restoring()
        }
        SyncError::NoSession => ClientError::SessionExpired,
        // A reverse proxy whose backend is down: discarded as well, but no
        // sign of another server (ADR 0726).
        SyncError::ServerIdentityMismatch { detail, .. } if detail == pr_sync::UNSIGNED_GATEWAY => {
            ClientError::Offline
        }
        // A response not signed by the pinned server (spec/api.md §1.3):
        // discarded, state `ServerIdentityMismatch`.
        SyncError::ServerIdentityMismatch { expected, detail } => {
            ClientError::ServerIdentityMismatch {
                expected: base32_encode(&expected),
                received: detail.to_owned(),
            }
        }
        other => internal(other),
    }
}

/// An error of the account keys that a server's answer can cause: an
/// envelope that is not the one the verified chain anchors is the server's
/// doing (`spec/errors.md` §2: `EnvelopeNotAnchored`, treated as
/// `ServerUntrusted`), never the user's password or a fault of this client.
fn account_err(e: pr_account::AccountError) -> ClientError {
    use pr_account::AccountError as E;
    match e {
        E::EnvelopeNotAnchored | E::RecoveryNotValid | E::AccountMismatch => {
            chainstate::untrusted(UntrustedReason::EnvelopeNotAnchored)
        }
        E::WeakKdf => ClientError::KdfTooWeak,
        other => internal(other),
    }
}

/// [`account_err`] of an attempt to open an envelope with a password.
fn password_err(e: pr_account::AccountError) -> ClientError {
    match e {
        pr_account::AccountError::Decrypt => ClientError::WrongPassword { attempts: 1 },
        other => account_err(other),
    }
}

/// The sub-code of `ServerUntrusted` (`spec/errors.md` §2) by its name.
fn reason_of(code: &str) -> UntrustedReason {
    use UntrustedReason as R;
    match code {
        "ChainGap" => R::ChainGap,
        "ChainFork" => R::ChainFork,
        "ChainSignature" => R::ChainSignature,
        "ChainSigner" => R::ChainSigner,
        "ChainCurrentIk" => R::ChainCurrentIk,
        "ChainExcludedDevice" => R::ChainExcludedDevice,
        "ChainDeviceReused" => R::ChainDeviceReused,
        "ChainRotationOrder" => R::ChainRotationOrder,
        "MinSuite" => R::MinSuite,
        "CommitGap" => R::CommitGap,
        "CommitFork" => R::CommitFork,
        "CommitAuthor" => R::CommitAuthor,
        "CommitAfterRevoke" => R::CommitAfterRevoke,
        "CommitRevision" => R::CommitRevision,
        "RecordHashMismatch" => R::RecordHashMismatch,
        "RecordMissing" => R::RecordMissing,
        "StateRootMismatch" => R::StateRootMismatch,
        "Rollback" => R::Rollback,
        "HeadHash" => R::HeadHash,
        "GenesisMismatch" => R::GenesisMismatch,
        _ => R::CommitSignature,
    }
}

/// A new vault's first commit as a one-commit page (the encoding of stored
/// pages, ADR 0680).
fn page_of(built: &pr_vault::BuiltCommit) -> ClientResult<Vec<u8>> {
    pr_format::CommitsResponse {
        commits: vec![built.commit.clone()],
        records: built.records.clone(),
        head: built.head(),
    }
    .encode()
    .map_err(internal)
}

/// Seconds since 1970 (std clock natively, `Date.now()` in the browser).
fn now_secs() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        (js_sys::Date::now() / 1000.0) as u64
    }
}

fn vk_account(urk: &Urk) -> Result<SymmetricKey, ClientError> {
    let mut out = [0u8; 32];
    pr_crypto::hkdf(
        urk.as_bytes(),
        &[],
        pr_crypto::labels::ACCOUNT_VAULT,
        &[],
        &mut out,
    )
    .map_err(internal)?;
    let k = SymmetricKey::from_bytes(&out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(k)
}

/// The `vault-keys` item `body` if it is the one of the vault `vault_id`.
fn vault_keys_of(body: &ItemBody, vault_id: &Id16) -> Option<VaultKeysBody> {
    if body.item_type != "vault-keys" {
        return None;
    }
    let bytes = zeroize::Zeroizing::new(body.encode().ok()?);
    let vk = VaultKeysBody::decode(&bytes).ok()?;
    (vk.vault_id == *vault_id).then_some(vk)
}

/// An empty replica of the personal vault. Its keys come from an item that
/// other devices write.
fn personal_replica(device_id: Id16, vault_id: Id16) -> Replica {
    let mut r = Replica::new(device_id, vault_id);
    r.doubt_unused_keys();
    r
}

fn keyring(epoch: u32, key: &SymmetricKey) -> Keyring {
    let mut k = Keyring::new();
    k.insert(epoch, SymmetricKey::from_bytes(key.as_bytes()));
    k
}

// ------------------------------------------------------------- links --

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if unreserved(b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let h = b.get(i + 1..i + 3)?;
            // `from_str_radix` would take a sign.
            if !h.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let h = core::str::from_utf8(h).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `https://host[:port]`, or `http://` on loopback (local mock server;
/// sprint addition so the alpha runs against `just mock`).
fn url_ok(u: &str) -> bool {
    if let Some(rest) = u.strip_prefix("https://") {
        return !rest.is_empty() && !rest.contains('/');
    }
    if let Some(rest) = u.strip_prefix("http://") {
        let host = rest.rsplit_once(':').map_or(rest, |(h, _)| h);
        return matches!(host, "127.0.0.1" | "localhost" | "[::1]") && !rest.contains('/');
    }
    false
}

/// Parses `passreach:<kind>?k1=v1&…` with the keys in the given order.
fn parse_link<'a>(text: &'a str, kind: &str, keys: &[&str]) -> Option<Vec<&'a str>> {
    let rest = text.trim().strip_prefix(&format!("passreach:{kind}?"))?;
    let mut out = Vec::new();
    let mut parts = rest.split('&');
    for key in keys {
        let (k, v) = parts.next()?.split_once('=')?;
        if k != *key {
            return None;
        }
        out.push(v);
    }
    parts.next().is_none().then_some(out)
}

fn parse_urls(u: &str) -> Option<Vec<String>> {
    let urls: Option<Vec<String>> = u.split(',').map(pct_decode).collect();
    let urls = urls?;
    (!urls.is_empty() && urls.len() <= 8 && urls.iter().all(|x| url_ok(x))).then_some(urls)
}

fn join_urls(urls: &[String]) -> String {
    urls.iter()
        .map(|u| pct_encode(u))
        .collect::<Vec<_>>()
        .join(",")
}

/// An invitation link (`spec/protocol.md` §9.3).
#[must_use]
pub fn invite_link(server_url: &str, server_id: &[u8; 32], token: &[u8; 32]) -> String {
    format!(
        "passreach:invite?u={}&f={}&t={}",
        join_urls(&[server_url.to_owned()]),
        base32_encode(server_id),
        base32_encode(token)
    )
}

struct Invite {
    urls: Vec<String>,
    server_id: [u8; 32],
    token: [u8; 32],
}

fn parse_invite(link: &str) -> ClientResult<Invite> {
    let v = parse_link(link, "invite", &["u", "f", "t"]).ok_or(ClientError::InviteInvalid)?;
    Ok(Invite {
        urls: parse_urls(v[0]).ok_or(ClientError::InviteInvalid)?,
        server_id: base32_decode::<32>(v[1]).map_err(|_| ClientError::InviteInvalid)?,
        token: base32_decode::<32>(v[2]).map_err(|_| ClientError::InviteInvalid)?,
    })
}

struct Kit {
    urls: Vec<String>,
    server_id: [u8; 32],
    account_id: Id16,
    genesis_hash: [u8; 32],
    ask: AccountSecretKey,
}

fn kit_link(k: &Kit) -> String {
    format!(
        "passreach:kit?u={}&f={}&a={}&g={}&k={}",
        join_urls(&k.urls),
        base32_encode(&k.server_id),
        base32_encode(&k.account_id),
        base32_encode(&k.genesis_hash),
        k.ask.to_compact().as_str()
    )
}

fn parse_kit(link: &str) -> ClientResult<Kit> {
    let bad = || ClientError::invalid("kit", InvalidReason::Malformed);
    let v = parse_link(link, "kit", &["u", "f", "a", "g", "k"]).ok_or_else(bad)?;
    Ok(Kit {
        urls: parse_urls(v[0]).ok_or_else(bad)?,
        server_id: base32_decode::<32>(v[1]).map_err(|_| bad())?,
        account_id: base32_decode::<16>(v[2]).map_err(|_| bad())?,
        genesis_hash: base32_decode::<32>(v[3]).map_err(|_| bad())?,
        ask: AccountSecretKey::from_compact(v[4]).map_err(|_| bad())?,
    })
}

fn platform_name(p: DevicePlatform) -> &'static str {
    match p {
        DevicePlatform::Chromium => "chromium",
        DevicePlatform::Firefox => "firefox",
        DevicePlatform::Cli => "cli",
        DevicePlatform::Android => "android",
    }
}

// ------------------------------------------------------------- state --

/// The decrypted vaults while unlocked.
struct Vaults {
    urk: Urk,
    account: Replica,
    account_keys: Keyring,
    personal: Replica,
    personal_keys: Keyring,
    /// The server's verified head of the personal vault, if the last pull
    /// had to stop before it ([`RealClient::head_beyond`]).
    personal_beyond: Option<VaultHead>,
    account_disk: outbox::VaultDisk,
    personal_disk: outbox::VaultDisk,
    /// Faulty records of the account vault the security log has named.
    told: mend::Told,
    /// Bases of open edit forms and the salt of conflict ids (ADR 0730).
    forms: edits::Forms,
    /// Planned imports; they hold file values and go with the vaults at lock.
    imports: Vec<transfer::Plan>,
}

impl Vaults {
    /// One vault: its replica, its keys and what is known of its rows.
    fn side(&mut self, personal: bool) -> (&mut Replica, &mut Keyring, &mut outbox::VaultDisk) {
        if personal {
            (
                &mut self.personal,
                &mut self.personal_keys,
                &mut self.personal_disk,
            )
        } else {
            (
                &mut self.account,
                &mut self.account_keys,
                &mut self.account_disk,
            )
        }
    }
}

struct AccountState {
    api: Arc<Api>,
    urls: Vec<String>,
    server_id: [u8; 32],
    device_id: Id16,
    /// The device keys; dropped on lock when they are persisted sealed.
    device: Option<Arc<DeviceKeys>>,
    /// `LocalSealed` device keys (persistent clients).
    sealed_device: Option<Vec<u8>>,
    chain: ChainState,
    ask: AccountSecretKey,
    pw_envelope: PwEnvelope,
    key_envelope: KeyEnvelope,
    personal_vault_id: Id16,
    vaults: Option<Vaults>,
    last_sync: Option<u64>,
    /// The branch on disk that the chain and the vaults here belong to
    /// ([`persist::Storage::branch`]).
    branch: Option<Vec<u8>>,
}

struct Inner {
    account: Option<AccountState>,
    trust: TrustState,
    connection: Connection,
    /// Head of the account chain on disk (its bootstrap pages reach it);
    /// `None` if unknown.
    stored_head: Option<pr_format::ChainHead>,
    /// When "confirm again" was last answered (Unix seconds); dropped on
    /// lock.
    confirmed_at: Option<u64>,
    /// Without storage only: the unsent changes of a locked client, sealed
    /// as they would be on disk, by vault id (ADR 0710).
    kept_outbox: std::collections::HashMap<Id16, pr_store::Entries>,
    /// Pairings started on this device, by mailbox id.
    pairings: std::collections::HashMap<Id16, pairing::Started>,
    /// The pairing this new device answered.
    joining: Option<pairing::Joining>,
    /// What the server said last about the restore phase; `None` without one.
    phase: Option<pr_format::RestorePhase>,
    /// Whether the server holds the verifier of a recovery login, as far as
    /// it has said so.
    recovery_auth_set: Option<bool>,
    /// [`RealClient::owes_entries`], as of the last look at the chain.
    owes_entries: bool,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            account: None,
            trust: TrustState::Ok,
            connection: Connection::Online,
            stored_head: None,
            confirmed_at: None,
            kept_outbox: std::collections::HashMap::new(),
            pairings: std::collections::HashMap::new(),
            joining: None,
            phase: None,
            recovery_auth_set: None,
            owes_entries: false,
        }
    }
}

/// The real client. See the module documentation for what the sprint
/// version offers.
pub struct RealClient {
    http: Arc<dyn Http>,
    /// Ends the requests under way at every lock (ADR 0710).
    cut: Arc<cut::Cut>,
    inner: Mutex<Inner>,
    /// Held while the vaults are pulled or pushed (ADR 0700).
    sync_gate: gate::Gate,
    /// Held while the disk is brought to the state of the vaults or back
    /// (ADR 0720). Taken after `sync_gate`, never the other way round.
    write_gate: gate::Gate,
    storage: Option<persist::Storage>,
    settings: Mutex<Settings>,
    /// Values the generator produced while unlocked, newest first; in
    /// memory only, cleared at lock (`07` §4.4, E-04 "generator history").
    generated: Mutex<Vec<GeneratedValue>>,
    /// This device's own security-log entries (kit shown, secret revealed,
    /// attachment opened); `None` until loaded from storage.
    local_log: Mutex<Option<Vec<crate::SecurityEvent>>>,
}

impl core::fmt::Debug for RealClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RealClient(..)")
    }
}

/// No events in the sprint version: the stream ends at once.
struct NoEvents;

impl EventStream for NoEvents {
    fn next(&mut self) -> BoxFuture<'_, Option<ClientEvent>> {
        Box::pin(async { None })
    }
    fn try_next(&mut self) -> Option<ClientEvent> {
        None
    }
}

impl RealClient {
    /// A client without account that talks HTTP through `http`
    /// (natively `pr_sync::native::HyperHttp`).
    #[must_use]
    pub fn new(http: Arc<dyn Http>) -> Self {
        let (http, cut) = Self::cut_http(http);
        Self {
            http,
            cut,
            inner: Mutex::new(Inner::default()),
            sync_gate: gate::Gate::default(),
            write_gate: gate::Gate::default(),
            storage: None,
            settings: Mutex::new(settings::defaults()),
            generated: Mutex::new(Vec::new()),
            local_log: Mutex::new(None),
        }
    }

    fn cut_http(inner: Arc<dyn Http>) -> (Arc<dyn Http>, Arc<cut::Cut>) {
        let cut = Arc::new(cut::Cut::default());
        let http = Arc::new(cut::CutHttp {
            inner,
            cut: Arc::clone(&cut),
        });
        (http, cut)
    }

    /// A persistent client: account metadata and sealed device keys in
    /// `store` (natively `pr_store::SqliteStore`, in the browser
    /// `pr_store::IdbStore`), the Account Secret Key in `platform`'s secure
    /// slot. Call [`RealClient::load`] once after construction.
    #[must_use]
    pub fn with_storage(
        http: Arc<dyn Http>,
        store: Arc<dyn pr_store::Store>,
        platform: Arc<dyn crate::platform::Platform>,
    ) -> Self {
        let (http, cut) = Self::cut_http(http);
        Self {
            http,
            cut,
            inner: Mutex::new(Inner::default()),
            sync_gate: gate::Gate::default(),
            write_gate: gate::Gate::default(),
            storage: Some(persist::Storage { store, platform }),
            settings: Mutex::new(settings::defaults()),
            generated: Mutex::new(Vec::new()),
            local_log: Mutex::new(None),
        }
    }

    /// Loads the stored account (state `Locked`), or stays `NoAccount`.
    /// Online, the chain is fetched again from the pinned Genesis hash. The
    /// stored copy, verified again from the same hash (ADR 0680 step 4), is
    /// used whenever the server does not answer, answers something that
    /// does not verify, or is behind (ADR 0726); the status says which.
    pub async fn load(&self) -> ClientResult<Status> {
        let Some(storage) = &self.storage else {
            return Ok(self.status_now());
        };
        self.load_settings(storage).await?;
        // First: if another process joins another branch meanwhile, what is
        // read below counts as the old one and is read again.
        let branch = storage.branch().await?;
        let Some((mut saved, sealed, ask)) = storage.load().await? else {
            return Ok(self.status_now());
        };
        let base = saved
            .urls
            .first()
            .cloned()
            .ok_or_else(|| internal("no server url"))?;
        let api = Arc::new(Api::new(&base, self.http.clone(), saved.server_id));
        let server = async {
            Self::check_server(&api, &saved.server_id).await?;
            Self::bootstrap_chain(&api, &saved.account_id, &saved.genesis_hash).await
        }
        .await;
        let pages = storage.load_boot().await?;
        let local = Self::chain_from_pages(&pages, &saved.genesis_hash)
            .ok()
            .map(|(c, pw, key)| (c, pw, key, pages));
        let pin = pr_format::ChainHead {
            seq: saved.head_seq,
            entry_hash: saved.head_hash,
        };
        let server = match (&local, server) {
            (Some(l), Ok(s))
                if s.0.require_at_least(&l.0.head()).is_ok()
                    && l.0.require_at_least(&pin).is_ok()
                    && self
                        .cuts_off(&l.0, &s.0, &saved.device_id, &saved.personal_vault_id)
                        .await? =>
            {
                Err(chainstate::untrusted(UntrustedReason::CommitAfterRevoke))
            }
            (_, s) => s,
        };
        let start = chainstate::choose(local, server, &pin)?;
        let (chain, pw_env, key_env, pages) = start.boot;
        let mut stored_head = Some(chain.head());
        if start.from_server {
            let head = chain.head();
            saved.head_seq = head.seq;
            saved.head_hash = head.entry_hash;
            // If this fails, the older copy stays, and the next sync
            // stores the chain before it takes over anything else.
            if storage.save_chain(&saved, &pages).await.is_err() {
                stored_head = None;
            }
        }
        let last_sync = storage.load_last_sync().await?;
        let mut g = self.lock_inner();
        if !start.online {
            g.connection = Connection::Offline;
        }
        g.trust = start.trust;
        g.stored_head = stored_head;
        g.account = Some(AccountState {
            api,
            urls: saved.urls,
            server_id: saved.server_id,
            device_id: saved.device_id,
            device: None,
            sealed_device: Some(sealed),
            chain,
            ask: AccountSecretKey::from_bytes(&ask),
            pw_envelope: pw_env,
            key_envelope: key_env,
            personal_vault_id: saved.personal_vault_id,
            vaults: None,
            last_sync,
            branch,
        });
        drop(g);
        Ok(self.status_now())
    }

    /// The chain from the pinned Genesis hash through bootstrap, with the
    /// current envelopes and the pages as received (for offline `load`).
    async fn bootstrap_chain(
        api: &Api,
        account_id: &Id16,
        genesis_hash: &[u8; 32],
    ) -> ClientResult<chainstate::Boot> {
        let b = pr_sync::fetch_bootstrap(api, account_id, genesis_hash, None)
            .await
            .map_err(sync_err)?;
        chainstate::boot_of(b)
    }

    /// The chain from stored bootstrap pages, verified from the pinned
    /// Genesis hash like a server response. Fails closed on any mismatch.
    fn chain_from_pages(
        pages: &[Vec<u8>],
        genesis_hash: &[u8; 32],
    ) -> ClientResult<(ChainState, PwEnvelope, KeyEnvelope)> {
        fn bad<E>(_: E) -> ClientError {
            internal("stored chain does not verify")
        }
        let mut it = pages.iter();
        let first = it.next().ok_or(ClientError::Offline)?;
        let boot = pr_format::BootstrapResponse::decode(first).map_err(bad)?;
        let (mut chain, _) =
            ChainState::verify_bootstrap(&boot, genesis_hash, &Composite).map_err(bad)?;
        let mut pw_env = boot.pw_envelope;
        let mut key_env = boot.key_envelope;
        for bytes in it {
            let next = pr_format::BootstrapResponse::decode(bytes).map_err(bad)?;
            chain = chain.extend(&next.chain, &Composite).map_err(bad)?;
            pw_env = next.pw_envelope;
            key_env = next.key_envelope;
        }
        Ok((chain, pw_env, key_env))
    }

    /// Persists a newly set-up device (no-op without storage).
    #[expect(
        clippy::too_many_arguments,
        reason = "one call site; the parts of a new device"
    )]
    async fn persist_new(
        &self,
        chain: &ChainState,
        device: &DeviceKeys,
        personal_vault_id: Id16,
        server_id: [u8; 32],
        urls: &[String],
        urk: &Urk,
        ask: &AccountSecretKey,
        boot: &[Vec<u8>],
    ) -> ClientResult<Option<Vec<u8>>> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let account_id = *chain.account_id();
        let sealed = persist::seal_device(&account_id, urk, device)?;
        let head = chain.head();
        let saved = persist::Saved {
            account_id,
            device_id: device.device_id,
            personal_vault_id,
            server_id,
            genesis_hash: *chain.genesis_hash(),
            head_seq: head.seq,
            head_hash: head.entry_hash,
            urls: urls.to_vec(),
        };
        storage
            .save_new(&saved, sealed.clone(), ask.expose(), boot)
            .await?;
        self.set_stored_head((!boot.is_empty()).then_some(head));
        Ok(Some(sealed))
    }

    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn platform(&self) -> Option<&dyn crate::platform::Platform> {
        self.storage.as_ref().map(|s| &*s.platform)
    }

    fn with_account<T>(
        &self,
        f: impl FnOnce(&mut AccountState) -> ClientResult<T>,
    ) -> ClientResult<T> {
        let mut g = self.lock_inner();
        let acc = g.account.as_mut().ok_or(ClientError::NoAccount)?;
        f(acc)
    }

    fn with_vaults<T>(
        &self,
        f: impl FnOnce(&mut Vaults, &AccountState) -> ClientResult<T>,
    ) -> ClientResult<T> {
        let mut g = self.lock_inner();
        let acc = g.account.as_mut().ok_or(ClientError::NoAccount)?;
        let mut v = acc.vaults.take().ok_or(ClientError::Locked)?;
        let r = f(&mut v, acc);
        acc.vaults = Some(v);
        r
    }

    fn status_now(&self) -> Status {
        let g = self.lock_inner();
        match &g.account {
            None => Status {
                lock: LockState::NoAccount,
                account: None,
                trust: TrustState::Ok,
                connection: Connection::Online,
                pending_writes: 0,
                conflicts: 0,
            },
            Some(a) => Status {
                lock: if a.vaults.is_some() {
                    LockState::Unlocked
                } else {
                    LockState::Locked
                },
                account: Some(AccountInfo {
                    account_id: AccountId::from_bytes(*a.chain.account_id()),
                    device_id: DeviceId::from_bytes(a.device_id),
                    server_urls: a.urls.clone(),
                    server_fingerprint: vec![base32_encode(&a.server_id)],
                }),
                trust: g.trust,
                connection: g.connection,
                pending_writes: a.vaults.as_ref().map_or(0, |v| {
                    (v.personal.pending_count() + v.account.pending_count()) as u32
                }),
                // Items, not entries: what waits for the user.
                conflicts: a.vaults.as_ref().map_or(0, |v| {
                    u32::try_from(edits::open_conflicts(&v.personal).len()).unwrap_or(u32::MAX)
                }),
            },
        }
    }

    /// Checks the server's identity against the pinned `server_id`.
    async fn check_server(api: &Api, server_id: &[u8; 32]) -> ClientResult<()> {
        let info = api.server_info().await.map_err(sync_err)?;
        let computed = pr_crypto::h(&info.srv_sig_pub);
        if computed != *server_id || info.server_id != *server_id {
            return Err(ClientError::ServerIdentityMismatch {
                expected: base32_encode(server_id),
                received: base32_encode(&computed),
            });
        }
        Ok(())
    }

    /// Pulls one vault to the server head. Returns the received commits and
    /// the changes that became items of their own because the merge would
    /// have been too large.
    async fn pull_vault(&self, personal: bool) -> ClientResult<(u32, u32)> {
        let (mut pulled, mut split) = (0u32, 0u32);
        let (mut cuts, mut chain_loads) = (reupload::Cuts::new(), 0u32);
        // Rounds of a re-upload in which the server's head did not move.
        let (mut server_at, mut stuck) = (None, 0u32);
        // Epochs whose personal key was looked for. One pull may see several
        // rotations; a key that nobody has is looked for once.
        let mut asked_for = std::collections::BTreeSet::new();
        loop {
            let (api, vault_id, after, authors) = self.with_account(|a| {
                let v = a.vaults.as_ref().ok_or(ClientError::Locked)?;
                let r = if personal { &v.personal } else { &v.account };
                let vid = *r.state().vault_id();
                let authors = pr_sync::authors(&a.chain, &[vid]);
                Ok((a.api.clone(), vid, pr_sync::pull_after(r), authors))
            })?;
            let page = reupload::fetch_page(&api, &vault_id, after, &mut cuts)
                .await
                .map_err(sync_err)?;
            let empty = page.commits.is_empty();
            // A key was uploaded after this device had read the account
            // vault: first the key, then what needs it, so that no item is
            // unreadable in between, even if the connection ends here.
            if personal {
                let missing = self.with_vaults(|v, a| {
                    // For an epoch the account does not have there is none.
                    let epochs = page.records.iter().map(|r| r.epoch);
                    let epochs = epochs.filter(|e| *e <= a.chain.epoch());
                    let mut new = false;
                    for e in epochs.filter(|e| v.personal_keys.key(*e).is_none()) {
                        new |= asked_for.insert(e);
                    }
                    Ok(new)
                })?;
                if missing {
                    Box::pin(self.pull_vault(false)).await?;
                    self.with_vaults(|v, a| {
                        Self::judge_account(v, &a.chain, &a.device_id);
                        Self::load_personal_keys(v, &a.personal_vault_id)
                    })?;
                }
                // The keys are out of reach: what is here stays readable, and
                // the status says so (`note_outcome`). The rest is only
                // verified, so that this device can still name the server's
                // head, as the removal of a lost device needs it. A record
                // under an epoch the account does not have stops nothing.
                let too_early = self.with_vaults(|v, a| {
                    v.personal_beyond = None;
                    let epoch = a.chain.epoch();
                    let mut records = page.records.iter().filter(|r| r.epoch <= epoch);
                    let stop = pr_sync::pull_after(&v.personal) == after
                        && records.any(|r| v.personal_keys.key(r.epoch).is_none())
                        && Self::keys_out_of_reach(v, &a.personal_vault_id);
                    Ok(stop.then(|| v.personal.state().clone()))
                })?;
                if let Some(state) = too_early {
                    match Self::head_beyond(&api, state, page, &authors).await {
                        Ok(head) => {
                            self.with_vaults(|v, _| {
                                v.personal_beyond = head;
                                Ok(())
                            })?;
                            return Ok((pulled, split));
                        }
                        // As below.
                        Err(SyncError::AuthorChainBehind) if chain_loads < 3 => {
                            chain_loads += 1;
                            self.refresh_account_chain().await?;
                            Box::pin(self.adopt_rotation()).await?;
                            continue;
                        }
                        Err(e) => return Err(sync_err(e)),
                    }
                }
            }
            // Another process may have sent a commit since the last look.
            // It was on disk before it was sent, so whatever this page holds
            // of it is known now.
            let _ = self.refresh(personal).await;
            let applied = self.with_vaults(|v, _| {
                let (r, k, d) = v.side(personal);
                if pr_sync::pull_after(r) != after {
                    return Ok(Ok(None));
                }
                let (mut at_head, mut n) = (false, 0);
                for part in outbox::portions(r, page) {
                    let (end, report, m) = match pr_sync::apply_commits(r, &part, &authors, k) {
                        Ok(x) => x,
                        Err(e) => return Ok(Err(e)),
                    };
                    pulled = pulled.saturating_add(m as u32);
                    split = split.saturating_add(report.split.len() as u32);
                    if m > 0 && self.storage.is_some() {
                        d.add_page(r, &part)?;
                    }
                    (at_head, n) = (end, n + m);
                }
                if at_head {
                    d.check_owed(r)?;
                }
                Ok(Ok(Some((at_head, n))))
            })?;
            let (at_head, n) = match applied {
                Ok(Some(x)) => x,
                // The other process has pulled meanwhile: go on from there.
                Ok(None) => continue,
                // The server lost commits this device has (§6.9).
                Err(SyncError::HeadBelow(h)) if stuck < 3 => {
                    if server_at.is_some_and(|c| h.counter <= c) {
                        stuck += 1;
                    }
                    server_at = Some(h.counter);
                    self.reupload(personal, &h).await?;
                    continue;
                }
                // A device joined after this sync read the chain (§6.4
                // step 3): read it again, no fault of the server.
                Err(SyncError::AuthorChainBehind) if chain_loads < 3 => {
                    chain_loads += 1;
                    self.refresh_account_chain().await?;
                    Box::pin(self.adopt_rotation()).await?;
                    continue;
                }
                Err(e) => return Err(sync_err(e)),
            };
            // ADR 0680: keep the verified page (ciphertext as received) so
            // the next unlock replays it instead of downloading it again,
            // together with what the merge changed. A disk that refuses it
            // does not stop the pull; the end of the sync reports it.
            if n > 0 {
                let _ = self.flush(personal).await;
            }
            if at_head || empty {
                return Ok((pulled, split));
            }
        }
    }

    /// The server's head of a vault, from `state` on, whose next page is
    /// `page`: every commit is verified, nothing is taken over.
    async fn head_beyond(
        api: &Api,
        mut state: VaultState,
        mut page: pr_format::CommitsResponse,
        authors: &pr_vault::AuthorTable,
    ) -> Result<Option<VaultHead>, SyncError> {
        loop {
            let out = pr_sync::verify_commits(&state, &page, authors)?;
            state = out.state;
            if out.at_head {
                return Ok(state.head().cloned());
            }
            let after = state.head().map(|h| h.counter);
            page = api.commits(state.vault_id(), after).await?;
        }
    }

    /// Pushes the local changes of one vault, one commit after the other.
    /// Each commit is on disk before it leaves (ADR 0720) and is sent again
    /// unchanged until its fate is known.
    async fn push_vault(&self, personal: bool) -> ClientResult<u32> {
        let mut pushed = 0u32;
        let mut retries = 0;
        if personal {
            // The push of the account vault before may have brought a key.
            self.with_vaults(|v, a| {
                let _ = Self::load_personal_keys(v, &a.personal_vault_id);
                v.personal.reopen(&v.personal_keys).map_err(internal)
            })?;
        }
        loop {
            if !self.next_commit(personal)? {
                return Ok(pushed);
            }
            // A disk that refuses the write does not keep the change from
            // the server; the end of the sync reports it.
            let _ = self.flush(personal).await;
            // Another process may have settled it meanwhile.
            let flight = self.with_vaults(|v, a| {
                let (r, _, _) = v.side(personal);
                Ok(r.in_flight()
                    .map(|f| (f.clone(), *r.state().vault_id(), a.api.clone())))
            })?;
            let Some((flight, vault_id, api)) = flight else {
                retries += 1;
                if retries > 5 {
                    return Ok(pushed);
                }
                continue;
            };
            match api.push(&vault_id, flight.request()).await {
                Ok(_) => {
                    pushed = pushed.saturating_add(1);
                    self.accepted(personal, &flight)?;
                    let _ = self.flush(personal).await;
                }
                Err(SyncError::Api { status, .. })
                    if matches!(status, 409 | 412) && retries < 5 =>
                {
                    // Either the head moved, or this very commit arrived
                    // earlier and its answer was lost: the pull tells.
                    retries += 1;
                    self.pull_vault(personal).await?;
                    self.refused(personal, &flight)?;
                }
                Err(SyncError::Api { status, code })
                    if (400..500).contains(&status) && !matches!(status, 401 | 408 | 429) =>
                {
                    // Refused as it is: sending it again would not help. The
                    // changes stay and go into the next commit.
                    self.pull_vault(personal).await?;
                    self.refused(personal, &flight)?;
                    let _ = self.flush(personal).await;
                    return Err(sync_err(SyncError::Api { status, code }));
                }
                Err(e) => return Err(sync_err(e)),
            }
        }
    }

    /// Makes sure a commit is in flight if there is something to send.
    fn next_commit(&self, personal: bool) -> ClientResult<bool> {
        self.with_vaults(|v, a| {
            if personal && !Self::personal_key_is_shared(v, &a.personal_vault_id) {
                return Ok(false);
            }
            let dev = a.device.as_ref().ok_or(ClientError::Locked)?;
            let author = Author {
                account_id: *a.chain.account_id(),
                device_id: dev.device_id,
                chain_seq: a.chain.head_seq(),
                key: &dev.sig,
            };
            let (r, k, _) = v.side(personal);
            let epoch = k.current_epoch().unwrap_or(EPOCH);
            if epoch < a.chain.epoch() {
                // The account has newer keys, and a removed device may know
                // this one. The changes wait for the new key (ADR 0770).
                return Ok(false);
            }
            if let Some(f) = r.in_flight() {
                if f.epoch() == epoch {
                    return Ok(true);
                }
                // Built before a key rotation. The pull before this push did
                // not bring it, so the server does not have it.
                r.abandon_send();
            }
            let built = r
                .prepare_commit(&author, k, epoch, now_secs())
                .map_err(internal)?;
            Ok(match built {
                Some(b) => {
                    r.begin_send(&b);
                    true
                }
                None => false,
            })
        })
    }

    /// The server has taken `flight`: it becomes part of the replica like a
    /// pulled commit, and a stored page (ADR 0680).
    fn accepted(&self, personal: bool, flight: &pr_vault::InFlight) -> ClientResult<()> {
        self.with_vaults(|v, a| {
            let (r, k, d) = v.side(personal);
            let page = outbox::after(flight.page(), pr_sync::pull_after(r));
            if page.commits.is_empty() {
                // Another process that shares the store was faster.
                return Ok(());
            }
            let authors = pr_sync::authors(&a.chain, &[*r.state().vault_id()]);
            pr_sync::apply_commits(r, &page, &authors, k).map_err(sync_err)?;
            if self.storage.is_some() {
                d.add_page(r, &flight.page())?;
            }
            Ok(())
        })
    }

    /// The server refused `flight`; after a pull, forget it unless the pull
    /// has settled it already.
    fn refused(&self, personal: bool, flight: &pr_vault::InFlight) -> ClientResult<()> {
        self.with_vaults(|v, _| {
            let (r, _, _) = v.side(personal);
            if r.in_flight().is_some_and(|f| f.head() == flight.head()) {
                r.abandon_send();
            }
            Ok(())
        })
    }

    /// Whether the account vault as the server has it holds the personal
    /// vault key this device seals with. Nothing may be sealed under a key
    /// that only this device knows.
    fn personal_key_is_shared(v: &Vaults, personal_id: &Id16) -> bool {
        let ring = &v.personal_keys;
        let newest = ring.current_epoch().and_then(|e| Some((e, ring.key(e)?)));
        newest.is_some_and(|(e, key)| mend::is_shared(&v.account, personal_id, e, key))
    }

    /// Whether the item with the personal vault's keys is sealed under an
    /// account key this device never got: it missed a rotation (or joined
    /// during one), and the next has not re-encrypted the item yet. Another
    /// device that can read it has to do that. A change of this device to
    /// that very revision replaces it, so then nothing is out of reach.
    fn keys_out_of_reach(v: &Vaults, personal_id: &Id16) -> bool {
        use pr_vault::ItemStatus as S;
        let mut sealed = false;
        for (id, i) in v.account.items() {
            match i.status() {
                S::Open(c)
                    if c.body()
                        .is_some_and(|b| vault_keys_of(b, personal_id).is_some()) =>
                {
                    return false;
                }
                S::Locked { .. } => {
                    let own = v.account.outbox_entry(id);
                    sealed |= own.is_none_or(|e| e.base_revision != Some(i.record().revision));
                }
                _ => {}
            }
        }
        sealed
    }

    /// Reads the personal vault keys from the account vault: from what the
    /// server has, never from a change that waits here, so nothing is opened
    /// or sealed with a key another device may yet replace (ADR 0770). A key
    /// this device has read once stays, whatever was written over it (ADR
    /// 0790). The server's content that a waiting change was based on counts
    /// as well: after a lock, a client without storage has no other copy it
    /// can open.
    fn load_personal_keys(v: &mut Vaults, personal_id: &Id16) -> ClientResult<()> {
        v.account.learn_from_bases();
        if let Some(ring) = mend::known_keys(&v.account, &v.personal, personal_id) {
            v.personal_keys = ring;
            Ok(())
        } else if Self::keys_out_of_reach(v, personal_id) {
            Err(rotation::unfinished())
        } else {
            Err(internal("no vault-keys item for the personal vault"))
        }
    }

    /// After the URK is known: opens the vaults and brings them up to date.
    async fn open_vaults(&self, urk: Urk) -> ClientResult<()> {
        let epoch = self.with_account(|a| Ok(a.chain.epoch()))?;
        self.open_vaults_at(urk, epoch, self.cut.generation()).await
    }

    /// Opens the vaults with the URK of `epoch`: first from the stored chain,
    /// commit pages and outbox (ADR 0680 step 4), then from the server. If
    /// the local copy opens, no answer of the server and no missing answer
    /// keeps the user out (ADR 0726); the status shows it. The one exception
    /// is the pinned server saying that this device was removed, unless the
    /// device holds something the others do not have (ADR 0777). If the
    /// account has moved on to a newer epoch, the vaults open with the old
    /// keys and take the new ones over like an unlocked device.
    ///
    /// The unlock began under `generation`: a lock since then wins (ADR
    /// 0710).
    async fn open_vaults_at(&self, urk: Urk, epoch: u32, generation: u64) -> ClientResult<()> {
        let device = self.with_account(|a| a.device.clone().ok_or(ClientError::Locked))?;
        // The live sync starts as soon as the vaults are there: not before
        // the stored pages and the outbox are back in them.
        let _pass = self.sync_gate.enter().await;
        if self.with_account(|a| Ok(a.personal_vault_id == [0; 16]))? {
            self.learn_personal_vault().await?;
        }
        let vk = vk_account(&urk)?;
        let forms = edits::Forms::new()?;
        let opened = self.with_account(|a| {
            if self.cut.generation() != generation {
                return Err(ClientError::Locked);
            }
            if a.vaults.is_some() {
                // Another unlock was faster; its vaults may hold changes.
                return Ok(false);
            }
            // An unlock that failed meanwhile may have dropped it.
            a.device = Some(device);
            a.vaults = Some(Vaults {
                account: Replica::account_vault(a.device_id, *a.chain.account_vault_id()),
                account_keys: keyring(epoch, &vk),
                personal: personal_replica(a.device_id, a.personal_vault_id),
                personal_keys: Keyring::new(),
                personal_beyond: None,
                account_disk: outbox::VaultDisk::new(),
                personal_disk: outbox::VaultDisk::new(),
                told: mend::Told::new(),
                imports: Vec::new(),
                urk,
                forms,
            });
            Ok(true)
        })?;
        if !opened {
            return Ok(());
        }
        let mut r = self.fill_vaults().await;
        if self.cut.generation() != generation {
            r = Err(ClientError::Locked);
        }
        if r.is_err() {
            let _ = self.with_account(|a| {
                a.vaults = None;
                Ok(())
            });
        }
        r
    }

    /// The two steps of [`Self::open_vaults_at`], in the gate.
    async fn fill_vaults(&self) -> ClientResult<()> {
        let pid = self.with_account(|a| Ok(a.personal_vault_id))?;
        // The disk first: it holds what no one else has. A disk that cannot
        // be read is no reason to stay locked either, the server may still
        // give the vaults; the next save or sync reads it again.
        let _ = self.load_epoch_keys().await;
        let account_disk = self.refresh(false).await;
        let kept = self.kept_keys().await.unwrap_or_default();
        let keys = self.with_vaults(|v, _| {
            mend::keep(&mut v.account, &pid, &kept);
            v.told = mend::told_before(&v.account);
            Self::load_personal_keys(v, &pid)
        });
        let disk = account_disk.and(self.refresh(true).await);
        let online = async {
            self.login().await?;
            self.refresh_account_chain().await?;
            // Before the pulls, which send a restored server what it lost.
            self.state_heads().await?;
            // Rotated elsewhere: the new keys before the new records.
            self.adopt_rotation().await?;
            self.unless_owed(self.pull_vault(false).await)?;
            self.with_vaults(|v, _| {
                Self::load_personal_keys(v, &pid)?;
                v.personal
                    .reopen(&v.personal_keys)
                    .map(|_| ())
                    .map_err(internal)
            })?;
            self.unless_owed(self.pull_vault(true).await)?;
            let waits = self.state_heads().await?;
            if !waits {
                self.check_owes_nothing()?;
            }
            Ok(waits)
        }
        .await;
        self.note_outcome(&online);
        if online == Ok(true) {
            self.set_trust(TrustState::Restoring);
        }
        let online = online.map(drop);
        if online == Err(ClientError::DeviceRevoked)
            && disk.is_ok()
            && keys.is_ok()
            && self.holds_more().await
        {
            // Nobody else has it: it can still be read and exported here.
            self.set_trust(TrustState::ServerUntrusted {
                reason: UntrustedReason::CommitAfterRevoke,
            });
            return Ok(());
        }
        match (online, disk, keys) {
            (Err(e @ (ClientError::DeviceRevoked | ClientError::Locked)), ..) => Err(e),
            (Err(e), Ok(()), Ok(())) => {
                if chainstate::trust_after(&e).is_none() {
                    self.lock_inner().connection = Connection::Offline;
                }
                Ok(())
            }
            // Neither the server nor the disk: the disk is the fault the
            // user can do something about.
            (Err(ClientError::Offline | ClientError::Connection { .. }), Err(e), _) => Err(e),
            (r, ..) => r,
        }
    }

    /// The first login of a new device: which vault is the personal one.
    async fn learn_personal_vault(&self) -> ClientResult<()> {
        self.login().await?;
        let api = self.with_account(|a| Ok(a.api.clone()))?;
        let acct = api.account().await.map_err(sync_err)?;
        let id = acct
            .vaults
            .iter()
            .find(|v| v.kind == VaultKind::Personal)
            .map(|v| v.vault_id)
            .ok_or_else(|| internal("no personal vault"))?;
        self.with_account(|a| {
            a.personal_vault_id = id;
            Ok(())
        })?;
        // Kept for a start without the server.
        if let Some(storage) = &self.storage {
            storage.save_meta(&self.saved_now()?).await?;
        }
        Ok(())
    }

    async fn create_account_impl(
        &self,
        link: String,
        password: SecretString,
        device: DeviceInfo,
    ) -> ClientResult<EmergencyKit> {
        self.require_unused().await?;
        if password.len() < 8 {
            return Err(ClientError::PasswordTooShort { min: 8 });
        }
        device.check()?;
        let invite = parse_invite(&link)?;
        let base = invite.urls[0].clone();
        let api = Arc::new(Api::new(&base, self.http.clone(), invite.server_id));
        Self::check_server(&api, &invite.server_id).await?;
        let now = now_secs();
        let mut salt = [0u8; 32];
        pr_crypto::random_bytes(&mut salt).map_err(internal)?;
        let pw = derive_password(
            self.platform(),
            &password,
            salt,
            &pr_crypto::KdfParams::DEFAULT,
        )
        .await?;
        let keys = DeviceKeys::generate().map_err(internal)?;
        let na = pr_account::new_account(NewAccountInput {
            device: keys,
            device_name: device.name.trim().to_owned(),
            platform: platform_name(device.platform).to_owned(),
            password: &pw,
            kdf: pr_crypto::KdfParams::DEFAULT,
            time: now,
        })
        .map_err(|e| match e {
            pr_account::AccountError::Encode(_) => {
                ClientError::invalid("device", InvalidReason::OutOfRange)
            }
            other => internal(other),
        })?;
        let device_id = na.device.device_id;
        let account_id = na.account_id;
        // Vault keys: VK_account from the URK, a random VK for the personal
        // vault stored in the account vault (`spec/protocol.md` §6.6).
        let vk_acct = vk_account(&na.urk)?;
        let vk_personal = SymmetricKey::generate().map_err(internal)?;
        let personal_id = pr_account::random_id().map_err(internal)?;
        let mut keys_map = std::collections::BTreeMap::new();
        keys_map.insert(u64::from(EPOCH), Secret::new(*vk_personal.as_bytes()));
        let vkb = VaultKeysBody {
            schema_version: 1,
            item_type: VaultKeysType::VaultKeys,
            name: pr_format::SecretString::from("Personal"),
            created_at: now,
            modified_at: now,
            vault_id: personal_id,
            vault_kind: "personal".to_owned(),
            keys: keys_map,
            unknown: Default::default(),
        };
        let body = ItemBody::decode(&vkb.encode().map_err(internal)?).map_err(internal)?;
        let mut acct_replica = Replica::account_vault(device_id, na.account_vault_id);
        acct_replica.create(body).map_err(internal)?;
        let acct_keys = keyring(EPOCH, &vk_acct);
        let pers_keys = keyring(EPOCH, &vk_personal);
        let author = Author {
            account_id,
            device_id,
            chain_seq: 0,
            key: &na.device.sig,
        };
        let acct_genesis = acct_replica
            .prepare_commit(&author, &acct_keys, EPOCH, now)
            .map_err(internal)?
            .ok_or_else(|| internal("empty account vault genesis"))?;
        let pers_genesis = pr_vault::build_commit(
            &VaultState::empty(personal_id),
            Changes {
                records: Vec::new(),
                purged: Vec::new(),
                epoch: EPOCH,
                time: now,
                author: &author,
            },
        )
        .map_err(internal)?;
        let req = pr_format::CreateAccountRequest {
            invite_token: Secret::new(invite.token),
            genesis_entry: na.genesis.clone(),
            pw_envelope: na.pw_envelope.clone(),
            key_envelope: na.key_envelope.clone(),
            k_auth: Secret::new(*na.k_auth.as_bytes()),
            account_vault: VaultGenesis {
                commit: acct_genesis.commit.clone(),
                records: acct_genesis.records.clone(),
            },
            personal_vault: VaultGenesis {
                commit: pers_genesis.commit.clone(),
                records: pers_genesis.records.clone(),
            },
        };
        // The server knows an identical repeat (`spec/api.md` §1.9): a lost
        // answer must not cost the invitation and leave an account behind
        // that nobody can open.
        let mut created = api.create_account(&req).await;
        for _ in 0..2 {
            if !matches!(created, Err(SyncError::Offline | SyncError::Transport(_))) {
                break;
            }
            pairing::pause_ms(500).await;
            created = api.create_account(&req).await;
        }
        created.map_err(sync_err)?;
        acct_replica
            .commit_accepted(&acct_genesis, &acct_keys)
            .map_err(internal)?;
        let mut pers_replica = personal_replica(device_id, personal_id);
        pers_replica
            .commit_accepted(&pers_genesis, &pers_keys)
            .map_err(internal)?;
        let device = Arc::new(na.device);
        // The first bootstrap page, as the server would send it: the very
        // next start can be offline.
        let boot = pr_format::BootstrapResponse {
            chain: vec![na.genesis.clone()],
            pw_envelope: na.pw_envelope.clone(),
            key_envelope: na.key_envelope.clone(),
            head_seq: na.state.head_seq(),
            recovery_envelope: None,
        }
        .encode()
        .map_err(internal)?;
        let sealed_device = self
            .persist_new(
                &na.state,
                &device,
                personal_id,
                invite.server_id,
                &invite.urls,
                &na.urk,
                &na.ask,
                &[boot],
            )
            .await?;
        // ADR 0680: the genesis commits are the first stored pages, so the
        // next unlock replays from the start instead of refetching.
        if let Some(storage) = &self.storage {
            // Best effort: the next unlock can fetch them.
            for (r, genesis) in [
                (&acct_replica, &acct_genesis),
                (&pers_replica, &pers_genesis),
            ] {
                let ops = outbox::first_page_ops(
                    r.state().vault_id(),
                    &genesis.head(),
                    page_of(genesis)?,
                );
                let _ = storage.store.commit(ops).await;
            }
        }
        let kit = Kit {
            urls: invite.urls.clone(),
            server_id: invite.server_id,
            account_id,
            genesis_hash: *na.state.genesis_hash(),
            ask: AccountSecretKey::from_bytes(na.ask.expose()),
        };
        let view = EmergencyKit {
            account_id: AccountId::from_bytes(account_id),
            server_urls: kit.urls.clone(),
            server_fingerprint: vec![base32_encode(&kit.server_id)],
            genesis_hash: base32_encode(&kit.genesis_hash),
            secret_key: SecretString::from(kit.ask.to_text().as_str()),
            link: SecretString::from(kit_link(&kit)),
            created_at: now,
        };
        let forms = edits::Forms::new()?;
        {
            let mut g = self.lock_inner();
            if g.account.is_some() {
                return Err(ClientError::AccountExists);
            }
            g.account = Some(AccountState {
                api,
                urls: invite.urls,
                server_id: invite.server_id,
                device_id,
                device: Some(device),
                sealed_device,
                chain: na.state,
                ask: na.ask,
                pw_envelope: na.pw_envelope,
                key_envelope: na.key_envelope,
                personal_vault_id: personal_id,
                vaults: Some(Vaults {
                    urk: na.urk,
                    account: acct_replica,
                    account_keys: acct_keys,
                    personal: pers_replica,
                    personal_keys: pers_keys,
                    personal_beyond: None,
                    account_disk: outbox::VaultDisk::new(),
                    personal_disk: outbox::VaultDisk::new(),
                    told: mend::Told::new(),
                    forms,
                    imports: Vec::new(),
                }),
                last_sync: Some(now),
                branch: None,
            });
        }
        self.save_local_envelope().await;
        // The account exists: whatever the login says, the user gets the kit
        // now, and the next sync signs in again.
        let login = self.login().await;
        self.note_outcome(&login);
        Ok(view)
    }

    async fn kit_login_impl(
        &self,
        kit: SecretString,
        password: SecretString,
        device: DeviceInfo,
    ) -> ClientResult<Status> {
        self.require_unused().await?;
        device.check()?;
        let kit = parse_kit(kit.expose())?;
        let api = Arc::new(Api::new(&kit.urls[0], self.http.clone(), kit.server_id));
        Self::check_server(&api, &kit.server_id).await?;
        // Chain from the kit's Genesis hash.
        let (chain, pw_env, key_env, pages) =
            Self::bootstrap_chain(&api, &kit.account_id, &kit.genesis_hash).await?;
        let pa_kit = pr_account::EmergencyKit {
            server_urls: kit.urls.clone(),
            server_id: kit.server_id,
            account_id: kit.account_id,
            genesis_hash: kit.genesis_hash,
            ask: AccountSecretKey::from_bytes(kit.ask.expose()),
        };
        // Anchor and KDF floor before any Argon2id work (ADR 0662).
        pr_account::check_pw_envelope(&chain, &pw_env).map_err(account_err)?;
        let kdf = pr_account::envelope_kdf(&pw_env).map_err(account_err)?;
        let pw = derive_password(self.platform(), &password, pw_env.salt, &kdf).await?;
        let (keys, k_auth) =
            pr_account::kit_login(&pa_kit, &chain, &pw_env, &key_env, &pw).map_err(password_err)?;
        api.login_emergency_kit(&kit.account_id, k_auth.as_bytes())
            .await
            .map_err(sync_err)?;
        let dk = DeviceKeys::generate().map_err(internal)?;
        let cert = dk
            .cert(device.name.trim(), platform_name(device.platform))
            .map_err(|_| ClientError::invalid("device", InvalidReason::OutOfRange))?;
        let (chain, pw_env, key_env, boot) = Self::enrol(
            &api,
            (chain, pw_env, key_env, pages),
            &keys.identity_sig,
            &cert,
            enrol::Token::Kit(&k_auth),
        )
        .await?;
        api.clear_token();
        let device = Arc::new(dk);
        // Kept before anything else is asked: the chain lists this device
        // now. Whatever fails from here on, the next unlock goes on with it
        // instead of leaving it behind.
        let sealed_device = self
            .persist_new(
                &chain,
                &device,
                [0; 16],
                kit.server_id,
                &kit.urls,
                &keys.urk,
                &keys.ask,
                &boot,
            )
            .await?;
        {
            let mut g = self.lock_inner();
            if g.account.is_some() {
                return Err(ClientError::AccountExists);
            }
            g.account = Some(AccountState {
                api,
                urls: kit.urls,
                server_id: kit.server_id,
                device_id: device.device_id,
                device: Some(device),
                sealed_device,
                chain,
                ask: keys.ask,
                pw_envelope: pw_env,
                key_envelope: key_env,
                personal_vault_id: [0; 16],
                vaults: None,
                last_sync: None,
                branch: None,
            });
        }
        self.open_vaults(keys.urk).await?;
        Ok(self.status_now())
    }

    async fn unlock_impl(&self, password: SecretString) -> ClientResult<Status> {
        let generation = self.cut.generation();
        self.follow_branch().await?;
        let unfit = self.with_account(|a| {
            let fits = pr_account::check_pw_envelope(&a.chain, &a.pw_envelope).is_ok();
            Ok((!fits).then(|| a.chain.clone()))
        })?;
        if let Some(chain) = unfit {
            self.fetch_chain(&chain).await?;
        }
        let r = match self.unlock_with(&password, generation).await {
            // Perhaps the password was changed elsewhere, or here and the
            // answer was lost.
            Err(ClientError::WrongPassword { .. }) if self.fetch_newer().await => {
                self.unlock_with(&password, generation).await
            }
            r => r,
        };
        if r.is_err() {
            let _ = self.with_account(|a| {
                if a.vaults.is_none() && a.sealed_device.is_some() {
                    a.device = None;
                }
                Ok(())
            });
        }
        r.map(|()| self.status_now())
    }

    /// Unlocks with the envelopes this device holds.
    async fn unlock_with(&self, password: &SecretString, generation: u64) -> ClientResult<()> {
        // Anchor and KDF floor first, then the KDF outside the lock (it may
        // run in a separate instance), then the opening.
        let params = self.with_account(|a| {
            if a.vaults.is_some() {
                return Ok(None);
            }
            pr_account::check_pw_envelope(&a.chain, &a.pw_envelope).map_err(account_err)?;
            let kdf = pr_account::envelope_kdf(&a.pw_envelope).map_err(account_err)?;
            Ok(Some((a.pw_envelope.salt, kdf)))
        })?;
        let Some((salt, kdf)) = params else {
            return Ok(());
        };
        let pw = derive_password(self.platform(), password, salt, &kdf).await?;
        let opened = self.with_account(|a| {
            if a.vaults.is_some() {
                return Ok(None);
            }
            let u = pr_account::open_pw_envelope(&a.chain, &a.pw_envelope, &pw, &a.ask)
                .map_err(password_err)?;
            let sealed = match &a.device {
                Some(_) => None,
                None => Some((
                    *a.chain.account_id(),
                    a.sealed_device
                        .clone()
                        .ok_or_else(|| internal("device keys missing"))?,
                )),
            };
            let env = a.pw_envelope.encode().map_err(internal)?;
            let k_auth = Some((u.k_auth, env));
            Ok(Some(((u.urk, a.chain.epoch(), k_auth), sealed)))
        });
        let (urk, epoch, k_auth) = match opened {
            // The keys were rotated while this device was locked (R-02).
            Err(e @ ClientError::WrongPassword { .. }) => {
                let old = self.unlock_after_rotation(password, generation).await?;
                let (urk, epoch) = old.ok_or(e)?;
                (urk, epoch, None)
            }
            other => {
                let Some((opened, sealed)) = other? else {
                    return Ok(());
                };
                if let Some((account_id, sealed)) = sealed {
                    self.open_device_keys(&account_id, &opened.0, &sealed, generation)
                        .await?;
                }
                opened
            }
        };
        if k_auth.is_some() {
            // Before the server is asked: only the envelope that was
            // opened may be kept, not one that arrives meanwhile.
            self.save_local_envelope().await;
        }
        self.open_vaults_at(urk, epoch, generation).await?;
        if let Some((k_auth, envelope)) = k_auth {
            self.restore_with_kit_login(password, &k_auth).await;
            self.renew_k_auth(&k_auth, &envelope).await;
        }
        Ok(())
    }

    /// Whether the server has a longer chain than this locked device; it is
    /// taken over then, with the envelopes it names. Needs no session.
    async fn fetch_newer(&self) -> bool {
        let Ok((api, chain)) = self.with_account(|a| Ok((a.api.clone(), a.chain.clone()))) else {
            return false;
        };
        let after = Some(chain.head_seq());
        match api.bootstrap(chain.account_id(), after).await {
            Ok(b) if !b.chain.is_empty() => self.fetch_chain(&chain).await.is_ok(),
            _ => false,
        }
    }

    /// Locks (ADR 0710): the keys and everything decrypted go first and at
    /// once. Nothing here waits, neither for the network nor for a sync
    /// that holds the gate. Changes not sent yet are in the outbox on disk
    /// (ADR 0720) and go out after the next unlock.
    fn lock_now(&self) -> ClientResult<Status> {
        // First the generation: an unlock that is about to finish sees it
        // and gives up, or has finished and is undone below.
        self.cut.cut();
        self.forget_generated();
        let api = {
            let mut g = self.lock_inner();
            g.confirmed_at = None;
            let g = &mut *g;
            let a = g.account.as_mut().ok_or(ClientError::NoAccount)?;
            if self.storage.is_none() {
                // Without storage the sealed outbox is kept in memory.
                outbox::keep(a, &mut g.kept_outbox);
            }
            a.vaults = None;
            if a.sealed_device.is_some() {
                // Persisted sealed: drop the keys until the next unlock.
                a.device = None;
            }
            a.api.clone()
        };
        // The server learns of it when it can.
        if let Some(token) = api.take_token() {
            self.http.detach(Box::pin(async move {
                let _ = api.end_session(token).await;
            }));
        }
        Ok(self.status_now())
    }

    /// Syncs; a session the server dropped is replaced once by logging in
    /// again (`spec/api.md` §1.6), not reported.
    async fn sync_impl(&self) -> ClientResult<SyncReport> {
        let _pass = self.sync_gate.enter().await;
        let report = self.sync_in_gate().await?;
        if self.with_vaults(|v, a| Ok(Self::keys_out_of_reach(v, &a.personal_vault_id)))? {
            return Err(rotation::cannot_follow());
        }
        Ok(report)
    }

    /// [`Self::sync_impl`] for the user: "synced" is never the answer while
    /// changes are left behind that no later sync would send either.
    async fn sync_told(&self) -> ClientResult<SyncReport> {
        let report = self.sync_impl().await?;
        self.none_left_behind()?;
        Ok(report)
    }

    /// The sync for a caller that already holds the gate. It succeeds also
    /// if this device cannot read the vault keys, because such a device must
    /// still be able to remove a lost one; the trust state says so.
    async fn sync_in_gate(&self) -> ClientResult<SyncReport> {
        let r = self.sync_retry().await;
        self.note_outcome(&r);
        r
    }

    /// One round of live sync (S-07): waits on the server's event stream
    /// for a change hint, then runs a normal, verified sync. `Ok(Some)`
    /// after a hint (the report of the sync it caused), `Ok(None)` when the
    /// stream ended without one. The host calls it in a loop with backoff
    /// on errors; hints are never trusted beyond "go and sync".
    pub async fn watch_once_impl(&self) -> ClientResult<Option<SyncReport>> {
        let api = self.with_account(|a| {
            if a.vaults.is_none() {
                return Err(ClientError::Locked);
            }
            Ok(a.api.clone())
        })?;
        if !api.has_token() {
            // Logs in and catches up on what changed while not watching.
            self.sync_impl().await?;
        }
        match api.wait_change().await {
            Ok(Some(_)) => self.sync_told().await.map(Some),
            Ok(None) => Ok(None),
            Err(e) => {
                let r = Err(sync_err(e));
                if r == Err(ClientError::SessionExpired) {
                    api.clear_token();
                }
                self.note_outcome(&r);
                r
            }
        }
    }

    async fn sync_retry(&self) -> ClientResult<SyncReport> {
        match self.sync_once().await {
            Err(ClientError::SessionExpired) => {
                if let Ok(api) = self.with_account(|a| Ok(a.api.clone())) {
                    api.clear_token();
                }
                self.sync_once().await
            }
            r => r,
        }
    }

    async fn sync_once(&self) -> ClientResult<SyncReport> {
        self.with_vaults(|_, _| Ok(()))?;
        self.follow_branch().await?;
        self.login().await?;
        // The chain on disk only moves forward, and before the vaults.
        self.refresh_account_chain().await?;
        // Items that got a conflict in this sync, by a merge here, in
        // another process or on another device (ADR 0731).
        let before = self.with_vaults(|v, _| Ok(edits::open_conflicts(&v.personal)))?;
        // What another process on this device wrote meanwhile.
        let _ = self.refresh(false).await;
        let _ = self.refresh(true).await;
        // A restored server takes back only what a device has stated.
        let restoring = self.state_heads().await?;
        // Another device rotated the keys: take the new epoch over first
        // (R-02, `spec/protocol.md` §8.2).
        self.adopt_rotation().await?;
        let (mut pulled, _) = self.unless_owed(self.pull_vault(false).await)?;
        if !restoring {
            // In the restore phase another device may still bring back what
            // is missing: the records are judged after it.
            self.mend_account_vault().await?;
        }
        let pid = self.with_account(|a| Ok(a.personal_vault_id))?;
        self.with_vaults(|v, _| {
            Self::load_personal_keys(v, &pid)?;
            v.personal
                .reopen(&v.personal_keys)
                .map(|_| ())
                .map_err(internal)
        })?;
        let (p, split) = self.unless_owed(self.pull_vault(true).await)?;
        pulled += p;
        self.with_vaults(|v, a| {
            // A record that opened now may tell which key is the right one.
            let _ = Self::load_personal_keys(v, &a.personal_vault_id);
            v.personal.reopen(&v.personal_keys).map_err(internal)?;
            if !restoring {
                Self::judge_personal(v, &a.chain, &a.device_id);
            }
            Ok(())
        })?;
        let new_conflicts = self.with_vaults(|v, _| {
            let now = edits::open_conflicts(&v.personal);
            let new = now
                .iter()
                .filter(|(id, n)| before.get(*id).is_none_or(|b| b < *n));
            let new = u32::try_from(new.count()).unwrap_or(u32::MAX);
            Ok(new.saturating_add(split))
        })?;
        let waits = self.state_heads().await?;
        if !waits {
            self.check_owes_nothing()?;
        }
        if waits {
            // Other devices may hold commits the server lost: what is new
            // here waits in the outbox, or it would fork the vault.
            self.flush(false).await?;
            self.flush(true).await?;
            return Err(chainstate::restoring());
        }
        self.tend_vaults().await?;
        let mut pushed = self.push_vault(false).await?;
        pushed += self.push_vault(true).await?;
        // Whatever a write above could not store: now, or the user hears.
        self.flush(false).await?;
        self.flush(true).await?;
        self.drop_epoch_keys().await?;
        let report = SyncReport {
            pulled,
            pushed,
            new_conflicts,
        };
        if self.with_vaults(|v, a| Ok(Self::keys_out_of_reach(v, &a.personal_vault_id)))? {
            // Not up to date.
            return Ok(report);
        }
        let synced_at = now_secs();
        if let Some(storage) = &self.storage {
            storage.save_last_sync(synced_at).await?;
        }
        self.with_account(|a| {
            a.last_sync = Some(synced_at);
            Ok(())
        })?;
        Ok(report)
    }
}

impl Client for RealClient {
    fn status(&self) -> Status {
        self.status_now()
    }

    fn events(&self) -> Box<dyn EventStream> {
        Box::new(NoEvents)
    }

    fn watch_once(&self) -> ApiFuture<'_, Option<SyncReport>> {
        Box::pin(self.watch_once_impl())
    }

    fn unlock_with_password(&self, password: SecretString) -> ApiFuture<'_, Status> {
        Box::pin(self.unlock_impl(password))
    }

    fn unlock_with_pin(&self, _pin: SecretString) -> ApiFuture<'_, Status> {
        unsup("pin-unlock")
    }

    fn unlock_with_platform_key(&self, _assertion: PlatformKeyAssertion) -> ApiFuture<'_, Status> {
        unsup("platform-key-unlock")
    }

    fn lock(&self) -> ApiFuture<'_, Status> {
        extras::ready(self.lock_now())
    }

    fn sigil(&self, kind: SigilKind, key: &str, size: u32) -> ClientResult<String> {
        items::render_sigil(kind, key, size)
    }

    fn home_seal(&self, size: u32, dark: bool) -> ClientResult<String> {
        let seed = self.with_account(|a| Ok(*a.chain.genesis_hash()))?;
        if !(8..=2048).contains(&size) {
            return Err(ClientError::invalid("size", InvalidReason::OutOfRange));
        }
        let theme = if dark {
            pr_sigil::Theme::Night
        } else {
            pr_sigil::Theme::Paper
        };
        Ok(pr_sigil::HomeSeal::from_seed(&seed).to_svg(size, theme))
    }

    fn onboarding(&self) -> &dyn Onboarding {
        self
    }
    fn account(&self) -> &dyn crate::Account {
        self
    }
    fn vault(&self) -> &dyn crate::Vault {
        self
    }
    fn autofill(&self) -> &dyn crate::Autofill {
        self
    }
    fn pending_save(&self) -> &dyn PendingSaves {
        self
    }
    fn passkeys(&self) -> &dyn Passkeys {
        self
    }
    fn totp(&self) -> &dyn Totp {
        self
    }
    fn sync(&self) -> &dyn SyncApi {
        self
    }
    fn devices(&self) -> &dyn Devices {
        self
    }
    fn sharing(&self) -> &dyn Sharing {
        self
    }
    fn transfer(&self) -> &dyn Transfer {
        self
    }
    fn generator(&self) -> &dyn Generator {
        self
    }
    fn diagnostics(&self) -> &dyn Diagnostics {
        self
    }
    fn health(&self) -> &dyn Health {
        self
    }
    fn conflicts(&self) -> &dyn Conflicts {
        self
    }
    fn templates(&self) -> &dyn Templates {
        self
    }
    fn settings(&self) -> &dyn SettingsApi {
        self
    }
}

impl Onboarding for RealClient {
    fn inspect_invite(&self, link: &str) -> ApiFuture<'_, InviteInfo> {
        let r = parse_invite(link).map(|i| InviteInfo {
            server_urls: i.urls,
            fingerprint: vec![base32_encode(&i.server_id)],
        });
        Box::pin(async move { r })
    }

    fn create_account(
        &self,
        link: &str,
        password: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, EmergencyKit> {
        Box::pin(self.create_account_impl(link.to_owned(), password, device))
    }

    fn confirm_kit_stored(&self) -> ApiFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn pair_as_new_device(
        &self,
        link: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, PairingSession> {
        Box::pin(self.pair_as_new_device_impl(link, device))
    }

    fn confirm_pairing(&self, id: PairingId, matches: bool) -> ApiFuture<'_, Status> {
        Box::pin(self.confirm_pairing_new(id, matches))
    }

    fn login_with_emergency_kit(
        &self,
        kit: SecretString,
        password: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, Status> {
        Box::pin(self.kit_login_impl(kit, password, device))
    }

    fn login_with_recovery_code(
        &self,
        new_device: Option<NewDevice>,
        code: SecretString,
        new_password: SecretString,
    ) -> ApiFuture<'_, Status> {
        Box::pin(self.recovery_login_impl(new_device, code, new_password))
    }
}

impl SyncApi for RealClient {
    fn now(&self) -> ApiFuture<'_, SyncReport> {
        Box::pin(self.sync_told())
    }

    fn state(&self) -> ApiFuture<'_, SyncState> {
        let status = self.status_now();
        let last_ok = self.with_account(|a| Ok(a.last_sync)).ok().flatten();
        Box::pin(async move {
            Ok(SyncState {
                last_ok,
                pending_writes: status.pending_writes,
                conflicts: status.conflicts,
                server_identity_ok: status.trust != TrustState::ServerIdentityMismatch,
                status,
            })
        })
    }

    fn reanchor_preview(&self) -> ApiFuture<'_, ReanchorPreview> {
        Box::pin(self.reanchor_preview_impl())
    }

    fn reanchor(&self, password: SecretString) -> ApiFuture<'_, ReanchorOutcome> {
        Box::pin(self.reanchor_impl(password))
    }

    fn restore_phase(&self) -> ApiFuture<'_, Option<RestorePhase>> {
        Box::pin(self.restore_phase_impl())
    }

    fn finish_restore(&self, head_seq: u64, lost: Vec<DeviceId>) -> ApiFuture<'_, SyncReport> {
        Box::pin(self.finish_restore_impl(head_seq, lost))
    }
}

#[cfg(test)]
mod kdf_tests {
    use super::*;
    use crate::platform::{Argon2Hint, FixedPlatform, Platform, PlatformError};
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn ready<T>(f: impl Future<Output = T>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(f).poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("pending"),
        }
    }

    /// A platform whose external KDF returns a marker (or fails), and
    /// records what it was asked.
    struct ExternalKdf {
        inner: FixedPlatform,
        calls: AtomicUsize,
        reply: Option<Vec<u8>>,
    }

    impl Platform for ExternalKdf {
        fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
            self.inner.random(buf)
        }
        fn now(&self) -> u64 {
            self.inner.now()
        }
        fn secure_slot_get(
            &self,
            name: &str,
        ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
            self.inner.secure_slot_get(name)
        }
        fn secure_slot_put(
            &self,
            name: &str,
            value: SecretBytes,
        ) -> BoxFuture<'_, Result<(), PlatformError>> {
            self.inner.secure_slot_put(name, value)
        }
        fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
            self.inner.secure_slot_delete(name)
        }
        fn argon2_hint(&self) -> Argon2Hint {
            self.inner.argon2_hint()
        }
        fn password_kdf(
            &self,
            password: SecretBytes,
            _salt: [u8; 32],
            m_kib: u32,
            t: u32,
        ) -> Option<BoxFuture<'_, Result<SecretBytes, PlatformError>>> {
            assert_eq!(password.expose(), b"pw pw pw pw");
            assert_eq!((m_kib, t), (65_536, 3));
            self.calls.fetch_add(1, Ordering::SeqCst);
            let reply = self.reply.clone();
            Some(Box::pin(async move {
                reply
                    .map(SecretBytes::from)
                    .ok_or(PlatformError::Unavailable)
            }))
        }
    }

    fn kdf() -> pr_crypto::KdfParams {
        pr_crypto::KdfParams::new(65_536, 3, 1).expect("params")
    }

    #[test]
    fn the_platform_kdf_is_used_when_offered() {
        let p = ExternalKdf {
            inner: FixedPlatform::new(1, 1),
            calls: AtomicUsize::new(0),
            reply: Some(vec![0xab; 32]),
        };
        let pw = SecretString::from("pw pw pw pw".to_owned());
        let d = ready(derive_password(Some(&p), &pw, [4; 32], &kdf())).expect("derived");
        assert_eq!(p.calls.load(Ordering::SeqCst), 1);
        let out = pr_account::PasswordKey::argon2id(&d, &[4; 32], &kdf()).expect("same salt");
        assert_eq!(out.as_bytes(), &[0xab; 32]);
    }

    #[test]
    fn a_failing_or_short_platform_kdf_fails_closed() {
        for reply in [None, Some(vec![1; 31]), Some(vec![1; 33])] {
            let p = ExternalKdf {
                inner: FixedPlatform::new(1, 1),
                calls: AtomicUsize::new(0),
                reply,
            };
            let pw = SecretString::from("pw pw pw pw".to_owned());
            let r = ready(derive_password(Some(&p), &pw, [4; 32], &kdf()));
            assert!(matches!(r, Err(ClientError::Internal { .. })));
        }
    }
}

#[cfg(test)]
mod link_and_error_tests {
    use super::*;

    const SID: [u8; 32] = [5; 32];
    const TOKEN: [u8; 32] = [6; 32];

    fn invite(u: &str) -> String {
        format!(
            "passreach:invite?u={u}&f={}&t={}",
            base32_encode(&SID),
            base32_encode(&TOKEN)
        )
    }

    #[test]
    fn invite_links_round_trip() {
        let link = invite_link("https://vault.example:8443", &SID, &TOKEN);
        let i = parse_invite(&link).expect("own link parses");
        assert_eq!(i.urls, ["https://vault.example:8443"]);
        assert_eq!(i.server_id, SID);
        assert_eq!(i.token, TOKEN);
        // Surrounding white space (pasted links) is fine.
        assert!(parse_invite(&format!("  {link}\n")).is_ok());
        // Loopback over http, for the local mock server.
        for u in [
            "http://127.0.0.1:4000",
            "http://localhost",
            "http://[::1]:9",
        ] {
            assert!(parse_invite(&invite_link(u, &SID, &TOKEN)).is_ok(), "{u}");
        }
    }

    /// The server address and identity come from the invitation: anything
    /// but a clean `https://host[:port]` (or loopback `http`) is refused,
    /// as is a link with extra, missing or reordered parameters.
    #[test]
    fn malformed_invites_are_refused() {
        let bad = [
            invite("http%3A%2F%2Fvault.example"),
            invite("https%3A%2F%2Fvault.example%2Fpath"),
            invite("https%3A%2F%2F"),
            invite("ftp%3A%2F%2Fvault.example"),
            invite("http%3A%2F%2F127.0.0.2"),
            invite("https%3A%2F%2Fa%ZZ"),
            invite("https%3A%2F%2Fa%2"),
            invite(""),
            invite(&["https%3A%2F%2Fa.example"; 9].join(",")),
            format!("{}&x=1", invite_link("https://a.example", &SID, &TOKEN)),
            format!(
                "passreach:invite?f={}&u=https%3A%2F%2Fa.example&t={}",
                base32_encode(&SID),
                base32_encode(&TOKEN)
            ),
            format!(
                "passreach:invite?u=https%3A%2F%2Fa.example&f={}",
                base32_encode(&SID)
            ),
            format!(
                "passreach:invite?u=https%3A%2F%2Fa.example&f=AAAA&t={}",
                base32_encode(&TOKEN)
            ),
            invite_link("https://a.example", &SID, &TOKEN).replace("invite", "kit"),
            "https://a.example".to_owned(),
        ];
        for link in bad {
            assert!(
                matches!(parse_invite(&link), Err(ClientError::InviteInvalid)),
                "{link}"
            );
        }
        // Eight addresses are the most a link may carry.
        assert!(parse_invite(&invite(&["https%3A%2F%2Fa.example"; 8].join(","))).is_ok());
    }

    #[test]
    fn kit_links_round_trip_and_refuse_damage() {
        let kit = Kit {
            urls: vec![
                "https://a.example".to_owned(),
                "https://b.example".to_owned(),
            ],
            server_id: SID,
            account_id: [7; 16],
            genesis_hash: [8; 32],
            ask: AccountSecretKey::from_bytes(&[9; 32]),
        };
        let link = kit_link(&kit);
        let back = parse_kit(&link).expect("own kit parses");
        assert_eq!(back.urls, kit.urls);
        assert_eq!(back.server_id, SID);
        assert_eq!(back.account_id, [7; 16]);
        assert_eq!(back.genesis_hash, [8; 32]);
        assert_eq!(
            back.ask.to_compact().as_str(),
            kit.ask.to_compact().as_str()
        );
        let malformed = |r: ClientResult<Kit>| {
            matches!(
                r,
                Err(ClientError::InvalidInput {
                    reason: InvalidReason::Malformed,
                    ..
                })
            )
        };
        assert!(malformed(parse_kit(
            &link.replace("passreach:kit", "passreach:invite")
        )));
        assert!(malformed(parse_kit(&link.replace("&a=", "&x="))));
        // A cut-off secret key does not parse.
        assert!(malformed(parse_kit(&link[..link.len() - 3])));
    }

    /// Server and transport failures reach the UI as typed errors; nothing
    /// unknown is mapped to a success or a softer error.
    #[test]
    fn sync_errors_map_to_typed_client_errors() {
        let api = |status: u16, code: &str| SyncError::Api {
            status,
            code: code.to_owned(),
        };
        assert_eq!(sync_err(SyncError::Offline), ClientError::Offline);
        assert!(matches!(
            sync_err(SyncError::Transport("reset".into())),
            ClientError::Internal { detail } if detail.contains("reset")
        ));
        // 401 is a lost session whatever the code says.
        assert_eq!(
            sync_err(api(401, "BadCredentials")),
            ClientError::SessionExpired
        );
        assert_eq!(sync_err(SyncError::NoSession), ClientError::SessionExpired);
        let cases = [
            ("BadCredentials", ClientError::BadCredentials),
            ("InviteUsed", ClientError::InviteUsed),
            ("InviteInvalid", ClientError::InviteInvalid),
            ("InviteExpired", ClientError::InviteInvalid),
            ("Expired", ClientError::InviteInvalid),
            ("UnknownDevice", ClientError::UnknownDevice),
            ("DeviceRevoked", ClientError::DeviceRevoked),
            ("QuotaExceeded", ClientError::QuotaExceeded),
        ];
        for (code, want) in cases {
            assert_eq!(sync_err(api(403, code)), want, "{code}");
        }
        assert_eq!(
            sync_err(api(500, "Whatever")),
            ClientError::Server {
                code: "Whatever".into()
            }
        );
        assert_eq!(
            sync_err(SyncError::Untrusted("bad commit".into())),
            ClientError::ServerUntrusted {
                reason: UntrustedReason::CommitSignature
            }
        );
        assert_eq!(
            sync_err(SyncError::ServerIdentityMismatch {
                expected: SID,
                detail: "signature",
            }),
            ClientError::ServerIdentityMismatch {
                expected: base32_encode(&SID),
                received: "signature".into(),
            }
        );
        for e in [
            SyncError::Decode("x".into()),
            SyncError::Encode("x".into()),
            SyncError::Vault("x".into()),
        ] {
            assert!(matches!(sync_err(e), ClientError::Internal { .. }));
        }
    }
}

#[cfg(test)]
mod key_order_tests {
    use super::*;
    use pr_mock_server::server::{Config, MockServer, ResponseSigner};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const PW: &str = "correct horse battery staple";

    #[derive(Debug)]
    struct Signer(pr_crypto::SigningKey, Vec<u8>);
    impl ResponseSigner for Signer {
        fn public(&self) -> &[u8] {
            &self.1
        }
        fn server_id(&self) -> [u8; 32] {
            pr_crypto::h(&self.1)
        }
        fn sign(&self, input: &[u8]) -> Vec<u8> {
            self.0
                .sign(pr_crypto::labels::SERVER_RESPONSE, input)
                .expect("signs")
        }
    }

    /// Notes the commit uploads and lets only so many more through.
    pub(super) struct Net {
        inner: pr_sync::native::HyperHttp,
        pub(super) allowed: AtomicUsize,
        uploads: Mutex<Vec<String>>,
    }
    impl pr_sync::Http for Net {
        fn send(
            &self,
            req: pr_sync::HttpReq,
        ) -> pr_sync::SyncFuture<'_, Result<pr_sync::HttpResp, SyncError>> {
            if req.method == "POST" && req.url.ends_with("/commits") {
                self.uploads.lock().expect("lock").push(req.url.clone());
                let less = |n: usize| n.checked_sub(1);
                if self.allowed.try_update(SeqCst, SeqCst, less).is_err() {
                    return Box::pin(async { Err(SyncError::Offline) });
                }
            }
            self.inner.send(req)
        }
        fn stream(
            &self,
            req: pr_sync::HttpReq,
        ) -> pr_sync::SyncFuture<'_, Result<pr_sync::HttpStream, SyncError>> {
            self.inner.stream(req)
        }
    }

    pub(super) fn pw() -> AccessProof {
        AccessProof::Password(SecretString::from(PW))
    }

    pub(super) async fn rotate(c: &RealClient) -> ClientResult<RotationProgress> {
        let stay = c.devices().stay_preview(None).await?.suggested();
        c.account().rotate_keys(stay, pw()).await
    }

    /// A client with one uploaded item.
    pub(super) async fn client() -> (MockServer, Arc<Net>, RealClient) {
        let key = pr_crypto::SigningKey::generate().expect("key");
        let public = key.verifying_key().as_bytes().to_vec();
        let mock = MockServer::start(Config {
            listen: "127.0.0.1:0".parse().expect("address"),
            signer: Some(Arc::new(Signer(key, public))),
            ..Config::default()
        })
        .await
        .expect("server");
        let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
        let net = Arc::new(Net {
            inner: pr_sync::native::HyperHttp::default(),
            allowed: AtomicUsize::new(usize::MAX),
            uploads: Mutex::default(),
        });
        let c = RealClient::new(net.clone());
        let info = DeviceInfo {
            name: "first".to_owned(),
            platform: DevicePlatform::Cli,
        };
        c.onboarding()
            .create_account(&link, SecretString::from(PW), info)
            .await
            .expect("account");
        let draft = ItemDraft {
            template: "login".to_owned(),
            name: "Mail".to_owned(),
            ..ItemDraft::default()
        };
        c.vault().create(draft).await.expect("item");
        c.sync().now().await.expect("sync");
        (mock, net, c)
    }

    /// ADR 0722, decision 4: after a rotation whose account vault upload
    /// failed, only this device knows the new personal vault key. Nothing
    /// sealed under it may leave, whoever asks.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_leaves_under_a_personal_key_only_this_device_has() {
        let (_mock, net, c) = client().await;
        net.allowed.store(0, SeqCst);
        let rotated = rotate(&c).await;
        assert!(rotated.is_err());
        net.uploads.lock().expect("lock").clear();
        let pending = || c.with_vaults(|v, _| Ok(v.personal.pending_count()));
        assert_eq!(pending(), Ok(1), "the item waits for the new key");
        assert_eq!(c.push_vault(true).await, Ok(0));
        assert_eq!(*net.uploads.lock().expect("lock"), Vec::<String>::new());

        net.allowed.store(usize::MAX, SeqCst);
        c.push_vault(false).await.expect("the key is shared");
        assert_eq!(c.push_vault(true).await, Ok(1));
        assert_eq!(pending(), Ok(0));
    }
    fn epochs(c: &RealClient) -> Vec<u64> {
        c.with_vaults(|v, a| {
            let mut bodies = v.account.visible();
            let keys = bodies.find_map(|(_, b)| vault_keys_of(b, &a.personal_vault_id));
            Ok(keys.expect("the item").keys.into_keys().collect())
        })
        .expect("unlocked")
    }

    /// ADR 0770: no key leaves the account vault, and one that a program of
    /// an older version has taken out at the end of its rotation comes back
    /// with the next sync of a device that has read it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_personal_key_never_goes_away() {
        let (_mock, _net, c) = client().await;
        for n in 1..=2 {
            rotate(&c).await.expect("rotated");
            c.account().confirm_rotation_kit().await.expect("confirmed");
            assert_eq!(epochs(&c), (0..=n).collect::<Vec<_>>());
        }
        c.with_vaults(|v, a| {
            let mut bodies = v.account.visible();
            let (id, mut keys) = bodies
                .find_map(|(id, b)| Some((*id, vault_keys_of(b, &a.personal_vault_id)?)))
                .expect("the item");
            drop(bodies);
            keys.keys.retain(|e, _| *e == 2);
            let body = ItemBody::decode(&keys.encode().expect("encodes")).expect("decodes");
            v.account.edit(&id, body).map_err(internal)
        })
        .expect("changed");
        c.push_vault(false).await.expect("pushed");
        assert_eq!(epochs(&c), [2]);
        // As after a restart: only what the stored revisions tell.
        c.with_vaults(|v, _| {
            v.personal_keys = Keyring::new();
            Ok(())
        })
        .expect("unlocked");
        c.sync().now().await.expect("sync");
        assert_eq!(epochs(&c), [0, 1, 2]);
    }

    /// ADR 0770: a record under a key nobody has any more is shown as
    /// damaged, with its last readable content, and does not keep a rotation
    /// open for good. The old account vault key is not deleted over a record
    /// of the account vault (ADR 0722, decision 5).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_record_under_an_unknown_key_is_shown() {
        let (_mock, _net, c) = client().await;
        let list = || async { c.vault().list(ListFilter::default()).await.expect("list") };
        let id = list().await[0].id.clone();
        c.with_vaults(|v, a| {
            // Another program seals under a key it has not shared.
            let mut other = v.personal.clone();
            let body = other.visible().next().expect("item").1.clone();
            let mut second = body.clone();
            second.name = "New".into();
            other.edit(&id.to_bytes(), body).map_err(internal)?;
            other.create(second).map_err(internal)?;
            let key = SymmetricKey::generate().map_err(internal)?;
            let dev = a.device.clone().expect("device");
            let author = Author {
                account_id: *a.chain.account_id(),
                device_id: dev.device_id,
                chain_seq: a.chain.head_seq(),
                key: &dev.sig,
            };
            let built = other
                .prepare_commit(&author, &keyring(7, &key), 7, now_secs())
                .map_err(internal)?
                .expect("a commit");
            v.personal
                .commit_accepted(&built, &v.personal_keys)
                .map_err(internal)
        })
        .expect("unlocked");
        let mut names: Vec<_> = list().await;
        names.sort_by(|a, b| a.name.cmp(&b.name));
        assert!(names.iter().all(|i| i.damaged_by.is_some()));
        let names: Vec<_> = names.into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["", "Mail"], "one was never readable");
        let view = c.vault().get(id.clone()).await.expect("shown");
        assert!(view.summary.damaged_by.is_some());
        let found = c.vault().search("mail").await.expect("search");
        assert_eq!(found.len(), 1);
        assert!(found[0].damaged_by.is_some());
        assert!(c.vault().set_favorite(id, true).await.is_err());

        let left = |c: &RealClient| c.rotation_state_now().expect("state");
        assert!(left(&c).is_none());
        c.with_vaults(|v, _| {
            let epoch_8 = rotation::count_below(v, 8);
            assert_eq!(epoch_8, 1, "only the item with the vault keys");
            Ok(())
        })
        .expect("unlocked");

        // The same in the account vault does count.
        c.with_vaults(|v, a| {
            let mut other = v.account.clone();
            let body = v.personal.visible().next().map(|(_, b)| b.clone());
            let body = body.unwrap_or_else(|| {
                ItemBody::new("login".to_owned(), pr_format::SecretString::from("x"), 1, 1)
            });
            other.create(body).map_err(internal)?;
            let key = SymmetricKey::generate().map_err(internal)?;
            let dev = a.device.clone().expect("device");
            let author = Author {
                account_id: *a.chain.account_id(),
                device_id: dev.device_id,
                chain_seq: a.chain.head_seq(),
                key: &dev.sig,
            };
            let built = other
                .prepare_commit(&author, &keyring(7, &key), 7, now_secs())
                .map_err(internal)?
                .expect("a commit");
            v.account
                .commit_accepted(&built, &v.account_keys)
                .map_err(internal)?;
            assert_eq!(rotation::count_below(v, 8), 2, "and the locked record");
            assert_eq!(rotation::count_below(v, 7), 1, "not once it is new");
            Ok(())
        })
        .expect("unlocked");
    }
}
