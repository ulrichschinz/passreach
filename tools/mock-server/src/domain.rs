// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! In-memory state and the endpoint logic of the mock, independent of HTTP.
//!
//! What the mock checks and what it does not is recorded in ADR 0503: it
//! checks encodings, closed schemas, links, compare-and-swap, the structural
//! signing rules of `protocol.md` §5.3, record hashes and `state_root`, but it
//! verifies no signature (an all-zero signature counts as invalid).

use std::collections::{BTreeMap, HashMap};

#[path = "persist.rs"]
mod persist;
pub use persist::{
    SNAPSHOT_VERSION, begin_restoring_in, convert_snapshot, has_account_before_scr22, restored,
    snapshot_version,
};
#[path = "kept.rs"]
mod kept;
#[path = "restoring.rs"]
mod restoring;
use restoring::Restoring;

use crate::cbor::{Value, encode};
use crate::error::{ApiError, ApiResult};
use crate::parse::{
    Commit, Entry, Hash, Id, Record, array, elem, field, fixed, is_zero_sig, state_root, text, uint,
};
use crate::util::{Rng, ct_eq, h, hmac_sha512, sha512};

/// Server limits (`ServerLimits`, api.md §1.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Key 1: item plaintext bytes.
    pub item_plaintext: u64,
    /// Key 2: records per commit.
    pub commit_records: u64,
    /// Key 3: commit bytes including records.
    pub commit_bytes: u64,
    /// Key 4: attachment file bytes.
    pub attachment: u64,
    /// Key 5: request body bytes.
    pub request: u64,
    /// Key 6: blob chunk bytes.
    pub chunk: u64,
    /// Key 7: account chain entries.
    pub chain_entries: u64,
    /// Key 8: page size (chain, commits, snapshot, audit, bootstrap).
    pub page: u64,
    /// Items per vault, tombstones included (api.md §1.5, SCR-08). Not a
    /// `ServerLimits` key, so never advertised; lowered only by tests.
    pub vault_items: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            item_plaintext: 262_144,
            commit_records: 500,
            commit_bytes: 8_388_608,
            attachment: 104_857_600,
            request: 9_437_184,
            chunk: 4_194_304,
            chain_entries: 10_000,
            page: 500,
            vault_items: 100_000,
        }
    }
}

impl Limits {
    /// Encoded as `ServerLimits`.
    pub fn to_value(&self) -> Value {
        Value::map([
            (1, Value::Uint(self.item_plaintext)),
            (2, Value::Uint(self.commit_records)),
            (3, Value::Uint(self.commit_bytes)),
            (4, Value::Uint(self.attachment)),
            (5, Value::Uint(self.request)),
            (6, Value::Uint(self.chunk)),
            (7, Value::Uint(self.chain_entries)),
            (8, Value::Uint(self.page)),
        ])
    }
}

/// Settings of the domain that do not change at run time.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Advertised limits.
    pub limits: Limits,
    /// Quota per account in bytes.
    pub quota_bytes: u64,
    /// `POST /v1/pairing` per device and hour (ADR 0115).
    pub pairing_per_hour: usize,
}

/// A hint for the event stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A vault has a new head.
    Vault {
        /// Account that owns the vault.
        account: Id,
        /// The vault.
        vault: Id,
        /// New head counter.
        counter: u64,
    },
    /// The account chain has a new entry.
    Chain {
        /// The account.
        account: Id,
        /// seq of the entry.
        seq: u64,
    },
}

impl Event {
    /// The account the event belongs to.
    pub fn account(&self) -> Id {
        match self {
            Event::Vault { account, .. } | Event::Chain { account, .. } => *account,
        }
    }
}

/// How the vaults here stand to the `vault_heads` of a re-uploaded entry.
enum Heads {
    /// They contain them.
    Here,
    /// They have not reached them yet: the commits up to there can follow.
    Missing,
    /// They went on without the entry, for good.
    Stale,
}

/// Result of an operation: response body plus events to publish.
pub struct Done {
    /// Response body (CBOR value).
    pub body: Value,
    /// Events.
    pub events: Vec<Event>,
}

fn done(body: Value) -> ApiResult<Done> {
    Ok(Done {
        body,
        events: Vec::new(),
    })
}

fn empty() -> Value {
    Value::Map(Vec::new())
}

/// Real verification of client signatures (passreachd). The mock has none
/// and checks only the structural rules (ADR 0503).
pub trait ClientVerifier: Send + Sync + std::fmt::Debug {
    /// Verifies a whole account chain, given as encoded `SignedChainEntry`
    /// items from genesis on, with every signature.
    fn verify_chain(&self, entries: &[Vec<u8>]) -> Result<(), String>;
    /// Verifies the `AuthSigInput` signature of `device`, whose key is taken
    /// from the verified chain.
    fn verify_auth(&self, entries: &[Vec<u8>], device: &Id, nonce: &[u8; 32], sig: &[u8]) -> bool;
    /// Verifies a commit signature (label `passreach/v1/commit` over the
    /// embedded commit bytes) under the `DK_sig_pub` of `device` in the
    /// verified chain.
    fn verify_commit(&self, entries: &[Vec<u8>], device: &Id, commit: &[u8], sig: &[u8]) -> bool;
    /// Verifies the `IdentityAuthSigInput` signature under the current
    /// `IK_sig_pub` of the verified chain (label
    /// `passreach/v1/recovery-login`).
    fn verify_identity_auth(
        &self,
        entries: &[Vec<u8>],
        account: &Id,
        nonce: &[u8; 32],
        sig: &[u8],
    ) -> bool;
}

/// Runs the real commit-signature check, if a verifier is installed.
fn real_commit_check(
    verifier: Option<&std::sync::Arc<dyn ClientVerifier>>,
    chain: &[Entry],
    c: &Commit,
) -> ApiResult<()> {
    let Some(v) = verifier else {
        return Ok(());
    };
    let Some(Value::Embedded { bytes, .. }) = c.signed.at(0) else {
        return Err(ApiError::bad("commit is not embedded"));
    };
    if v.verify_commit(&chain_bytes(chain, None), &c.author_device, bytes, &c.sig) {
        Ok(())
    } else {
        Err(ApiError::new(
            "BadSignature",
            "commit signature does not verify",
        ))
    }
}

/// Encoded chain entries of an account plus an optional new one.
fn chain_bytes(chain: &[Entry], extra: Option<&Entry>) -> Vec<Vec<u8>> {
    chain
        .iter()
        .chain(extra)
        .map(|e| encode(&e.signed))
        .collect()
}

/// Who is calling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    /// A device with a session token.
    Device {
        /// Account.
        account: Id,
        /// Device.
        device: Id,
    },
    /// An emergency-kit or identity login with an enroll token.
    Enroll {
        /// Account.
        account: Id,
        /// `H(enroll token)`.
        token_hash: Hash,
    },
}

/// Per-request context.
#[derive(Clone, Debug, Default)]
pub struct Ctx {
    /// Mock clock, seconds since 1970.
    pub now: u64,
    /// Peer address, for audit events.
    pub source: Option<String>,
}

#[derive(Clone, Debug)]
struct Device {
    name: String,
    platform: String,
    active: bool,
    last_seen: Option<u64>,
}

#[derive(Clone, Debug)]
struct AuditEvent {
    id: u64,
    device: Option<Id>,
    kind: &'static str,
    source: Option<String>,
    time: u64,
}

#[derive(Clone, Debug)]
struct Account {
    id: Id,
    chain: Vec<Entry>,
    pw_env: Value,
    key_env: Value,
    recovery_env: Option<Value>,
    k_auth_verifier: Option<[u8; 64]>,
    recovery_verifier: Option<[u8; 64]>,
    devices: Vec<(Id, Device)>,
    epoch: u64,
    rotation_open: bool,
    grants: HashMap<Id, (u64, Value)>,
    /// `H` of the last applied rekey request, for its byte-identical replay
    /// (never the request: it carries `k_auth`, ADR 0737).
    last_rekey: Option<Hash>,
    vaults: Vec<Id>,
    quota_limit: u64,
    pairing_creates: HashMap<Id, Vec<u64>>,
    /// Set after a restore from a backup, until its devices have reconciled
    /// (protocol.md §6.9).
    restoring: Option<Restoring>,
}

impl Account {
    fn device(&self, id: &Id) -> Option<&Device> {
        self.devices.iter().find(|(d, _)| d == id).map(|(_, d)| d)
    }

    fn device_mut(&mut self, id: &Id) -> Option<&mut Device> {
        self.devices
            .iter_mut()
            .find(|(d, _)| d == id)
            .map(|(_, d)| d)
    }

    fn is_active(&self, id: &Id) -> bool {
        self.device(id).is_some_and(|d| d.active)
    }

    fn head(&self) -> (u64, Hash) {
        match self.chain.last() {
            Some(e) => (e.seq, e.hash),
            None => (0, [0; 32]),
        }
    }
}

#[derive(Clone, Debug)]
struct StoredCommit {
    counter: u64,
    hash: Hash,
    signed: Value,
    size: usize,
    ops: Vec<(Id, u64, Hash)>,
    purged: Vec<Id>,
    epoch: u64,
    /// When the server accepted it (retention, protocol.md §6.7).
    accepted: u64,
}

#[derive(Clone, Debug)]
struct Vault {
    account: Id,
    kind: String,
    /// Retained commits, ascending; the first has counter `base`.
    commits: Vec<StoredCommit>,
    base: u64,
    state: BTreeMap<Id, (u64, Hash)>,
    records: HashMap<Hash, (Value, usize)>,
    by_revision: HashMap<(Id, u64), Hash>,
    /// When the server accepted the commit that superseded or purged a held
    /// record. Exactly the records that are not current have an entry.
    superseded: HashMap<Hash, u64>,
    /// `H(request body)` of the `POST /v1/vaults` that created it (none for
    /// the two vaults of `POST /v1/accounts`), for identical repeats.
    create_hash: Option<Hash>,
}

impl Vault {
    fn head(&self) -> Option<&StoredCommit> {
        self.commits.last()
    }

    fn head_pair(&self) -> (u64, Hash) {
        self.head()
            .map(|c| (c.counter, c.hash))
            .unwrap_or((0, [0; 32]))
    }

    fn commit(&self, counter: u64) -> Option<&StoredCommit> {
        let idx = counter.checked_sub(self.base)?;
        self.commits.get(usize::try_from(idx).ok()?)
    }

    fn used_bytes(&self) -> u64 {
        self.records.values().map(|(_, n)| *n as u64).sum()
    }
}

#[derive(Clone, Debug)]
struct Session {
    account: Id,
    device: Id,
    expires: u64,
}

#[derive(Clone, Debug)]
struct Enroll {
    account: Id,
    expires: u64,
    /// For the entries of a kept chain ([`kept`]): void as soon as the chain
    /// of the account changes, and after a restart.
    kept: bool,
}

#[derive(Clone, Debug)]
struct Challenge {
    subject: Id,
    expires: u64,
}

#[derive(Clone, Debug)]
struct Invite {
    /// Last valid second, if the invitation expires.
    expires: Option<u64>,
    /// Once consumed: `H(request body)` and the account it created. Kept as
    /// long as the invitation (the mock never drops it), which is at least
    /// the later of its expiry and 7 days after consumption (api.md §1.9).
    consumed: Option<(Hash, Id)>,
    /// Admin note naming the person the invitation is for (not secret,
    /// never sent to clients).
    note: Option<String>,
}

#[derive(Clone, Debug)]
struct Pairing {
    account: Id,
    creator: Id,
    expires: u64,
    hello: Option<Value>,
    /// The new device's decision (`PairingConfirm`, ADR 0124).
    confirm: Option<Value>,
    handover: Option<Value>,
}

/// Durable storage of completed blobs (passreachd keeps them in SQLite;
/// without one, blobs live in memory only). Only ciphertext reaches it:
/// blobs are sealed by the client (`spec/protocol.md` §6.8).
pub trait BlobStore: std::fmt::Debug + Send + Sync {
    /// Stores a completed blob. An error leaves the upload incomplete.
    fn put(&self, blob: &Id, account: &Id, vault: &Id, data: &[u8]) -> Result<(), String>;
    /// The owner account, vault and size of a stored blob.
    fn meta(&self, blob: &Id) -> Option<(Id, Id, u64)>;
    /// The bytes of a stored blob.
    fn get(&self, blob: &Id) -> Option<Vec<u8>>;
    /// Bytes of the stored blobs of `account` (quota).
    fn used(&self, account: &Id) -> u64;
}

#[derive(Clone, Debug)]
struct Blob {
    account: Id,
    vault: Id,
    size: u64,
    chunks: BTreeMap<u64, Vec<u8>>,
    complete: bool,
    /// Last upload request, to drop abandoned uploads.
    touched: u64,
}

/// The whole mutable state of the mock. Cloned for backups (server-behind
/// simulation, ADR 0504).
#[derive(Clone, Debug)]
pub struct Domain {
    settings: Settings,
    pepper: [u8; 32],
    rng: Rng,
    accounts: HashMap<Id, Account>,
    device_index: HashMap<Id, Id>,
    vaults: HashMap<Id, Vault>,
    /// Keyed by `H(token)`; the token itself is never kept (ADR 0737).
    invites: HashMap<Hash, Invite>,
    sessions: HashMap<Hash, Session>,
    enrolls: HashMap<Hash, Enroll>,
    challenges: HashMap<[u8; 32], Challenge>,
    identity_challenges: HashMap<[u8; 32], Challenge>,
    pairings: HashMap<Id, Pairing>,
    blobs: HashMap<Id, Blob>,
    blob_store: Option<std::sync::Arc<dyn BlobStore>>,
    audit: HashMap<Id, Vec<AuditEvent>>,
    audit_seq: u64,
    verifier: Option<std::sync::Arc<dyn ClientVerifier>>,
    /// Commits kept aside, by vault ([`kept`]). In memory only.
    kept: HashMap<Id, kept::Kept>,
    /// Chains that wait for such commits, by account. In memory only.
    kept_chains: HashMap<Id, kept::KeptChain>,
}

/// Admin view of one invitation; the token itself is never shown again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteInfo {
    /// First 6 bytes of `H(token)` as hex: names the invitation.
    pub id: String,
    /// Last valid second (unix time), if it expires.
    pub expires: Option<u64>,
    /// The account it created, once used.
    pub consumed_by: Option<Id>,
    /// Admin note (whom the invitation is for).
    pub note: Option<String>,
}

/// Admin view of one account (no keys, envelopes or verifiers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    /// account_id.
    pub id: Id,
    /// `created_at` of the password envelope, as claimed by the client.
    pub created_at: Option<u64>,
    /// Devices ever added.
    pub devices: usize,
    /// Devices not removed.
    pub active_devices: usize,
    /// Vaults of the account.
    pub vaults: usize,
    /// Note of the invitation that created the account, if any.
    pub note: Option<String>,
    /// Storage quota in bytes.
    pub quota: u64,
    /// Since when it waits for its devices after a restore, if it does.
    pub restoring: Option<u64>,
    /// When the backup it came from was made, if it says so.
    pub backup_at: Option<u64>,
    /// The devices not removed: name, when the server last saw it, and
    /// whether a restore phase still waits for it.
    pub active: Vec<(String, Option<u64>, bool)>,
}

/// What [`Domain::delete_account`] removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Deleted {
    /// account_id.
    pub account: Id,
    /// Devices of the account.
    pub devices: usize,
    /// Vaults (with their commits and records).
    pub vaults: usize,
    /// Sessions, enroll tokens, pairing mailboxes and unfinished uploads.
    pub transient: usize,
}

/// Longest admin note of an invitation, in characters.
pub const NOTE_MAX: usize = 64;

/// Checks an admin note: 1 to [`NOTE_MAX`] characters, no control
/// characters.
pub fn check_note(note: &str) -> Result<String, String> {
    let n = note.trim();
    if n.is_empty() || n.chars().count() > NOTE_MAX || n.chars().any(char::is_control) {
        return Err(format!(
            "note: 1 to {NOTE_MAX} characters without control characters"
        ));
    }
    Ok(n.to_owned())
}

/// The public name of an invitation token.
pub fn invite_id(token: &[u8; 32]) -> String {
    hex_id(&h(token)[..6])
}

/// Superseded and purged records are kept this long: the 90 days of
/// protocol.md §6.7, which are a floor.
pub const RECORD_RETENTION: u64 = 90 * 86_400;
/// Commits (without records) are kept this long (protocol.md §6.7).
pub const COMMIT_RETENTION: u64 = 400 * 86_400;
/// Audit events are kept as long as commits (ADR 0737).
pub const AUDIT_RETENTION: u64 = 400 * 86_400;
/// An upload nobody continued for this long starts again at chunk 0.
pub const UPLOAD_RETENTION: u64 = 7 * 86_400;

/// What [`Domain::retain`] deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Retained {
    /// Superseded or purged records.
    pub records: usize,
    /// Commits.
    pub commits: usize,
    /// Audit events.
    pub audit: usize,
}

const DUMMY_VERIFIER: [u8; 64] = [0x5a; 64];
const SESSION_SECS: u64 = 900;
const ENROLL_SECS: u64 = 300;
const CHALLENGE_SECS: u64 = 60;
const PAIRING_SECS: u64 = 600;
/// How long an expired pairing mailbox is kept to answer `Expired`.
const PAIRING_SWEEP_GRACE: u64 = 86_400;

/// `true` once something issued with `expires = issued + lifetime` is no
/// longer valid. A lifetime of L seconds includes its last second: valid at
/// an age of exactly L, expired at L + 1 ("older than 60 s", errors.md
/// `ChallengeExpired`). One rule for challenges, sessions, enroll tokens and
/// pairing mailboxes (ADR 0503, spec question 10).
fn expired(expires: u64, now: u64) -> bool {
    now > expires
}

fn hex_id(id: &[u8]) -> String {
    crate::util::hex(id)
}

impl Domain {
    /// Empty state.
    pub fn new(mut settings: Settings, mut rng: Rng) -> Domain {
        // Pages hold at most 500 entries (api.md §1.5); the advertised page
        // size is the enforced one (ADR 0505).
        settings.limits.page = settings.limits.page.clamp(1, 500);
        let pepper = rng.array();
        Domain {
            settings,
            pepper,
            rng,
            accounts: HashMap::new(),
            device_index: HashMap::new(),
            vaults: HashMap::new(),
            invites: HashMap::new(),
            sessions: HashMap::new(),
            enrolls: HashMap::new(),
            challenges: HashMap::new(),
            identity_challenges: HashMap::new(),
            pairings: HashMap::new(),
            blobs: HashMap::new(),
            blob_store: None,
            audit: HashMap::new(),
            audit_seq: 0,
            verifier: None,
            kept: HashMap::new(),
            kept_chains: HashMap::new(),
        }
    }

    /// Replaces the state with a backup but keeps the random generator
    /// running (so restored servers do not hand out tokens twice).
    pub fn restore_from(&mut self, backup: &Domain) {
        let rng = self.rng.clone();
        *self = backup.clone();
        self.rng = rng;
        self.kept.clear();
        self.kept_chains.clear();
    }

    /// Installs durable blob storage (passreachd).
    pub fn set_blob_store(&mut self, s: std::sync::Arc<dyn BlobStore>) {
        self.blob_store = Some(s);
    }

    /// Bytes of the blobs of `account`: stored ones from the blob store,
    /// the rest (uploads in progress, or all without a store) from memory.
    fn blob_bytes(&self, account: &Id) -> u64 {
        let store = self.blob_store.as_ref();
        let mem: u64 = self
            .blobs
            .values()
            .filter(|b| b.account == *account && (store.is_none() || !b.complete))
            .map(|b| b.size)
            .sum();
        mem + store.map_or(0, |s| s.used(account))
    }

    /// Loads the metadata of a stored blob into memory (after a restart).
    fn load_blob(&mut self, blob: &Id) {
        if self.blobs.contains_key(blob) {
            return;
        }
        if let Some((account, vault, size)) = self.blob_store.as_ref().and_then(|s| s.meta(blob)) {
            self.blobs.insert(
                *blob,
                Blob {
                    account,
                    vault,
                    size,
                    chunks: BTreeMap::new(),
                    complete: true,
                    touched: 0,
                },
            );
        }
    }

    /// The bytes of a complete blob, from memory or the store.
    fn blob_bytes_of(&self, blob: &Id) -> Option<Vec<u8>> {
        let b = self.blobs.get(blob)?;
        if b.chunks.is_empty() && b.complete {
            return self.blob_store.as_ref()?.get(blob);
        }
        Some(b.chunks.values().flatten().copied().collect())
    }

    /// Sets the client signature verifier.
    pub fn set_verifier(&mut self, v: std::sync::Arc<dyn ClientVerifier>) {
        self.verifier = Some(v);
    }

    /// The limits.
    pub fn limits(&self) -> &Limits {
        &self.settings.limits
    }

    /// Replaces the limits (`/mock/config`); the page size is clamped to
    /// 1–500 as in [`Domain::new`].
    pub fn set_limits(&mut self, mut limits: Limits) {
        limits.page = limits.page.clamp(1, 500);
        self.settings.limits = limits;
    }

    fn verifier(&self, secret: &[u8]) -> [u8; 64] {
        hmac_sha512(&self.pepper, secret)
    }

    fn record_audit(&mut self, account: Id, device: Option<Id>, kind: &'static str, ctx: &Ctx) {
        self.audit_seq += 1;
        let ev = AuditEvent {
            id: self.audit_seq,
            device,
            kind,
            source: ctx.source.clone(),
            time: ctx.now,
        };
        self.audit.entry(account).or_default().push(ev);
    }

    // --------------------------------------------------------------- admin --

    /// The invitations, without their tokens, sorted by id (`passreach-admin`).
    pub fn invite_infos(&self) -> Vec<InviteInfo> {
        let mut v: Vec<InviteInfo> = self
            .invites
            .iter()
            .map(|(th, inv)| InviteInfo {
                id: hex_id(&th[..6]),
                expires: inv.expires,
                consumed_by: inv.consumed.map(|(_, acc)| acc),
                note: inv.note.clone(),
            })
            .collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    /// Revokes the unconsumed invitation whose id starts with `prefix`
    /// (at least 4 hex digits). A consumed invitation stays: it answers a
    /// repeated registration request (api.md §1.9).
    pub fn revoke_invite(&mut self, prefix: &str) -> Result<String, String> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.len() < 4 {
            return Err("give at least 4 hex digits of the invitation id".into());
        }
        let hits: Vec<Hash> = self
            .invites
            .keys()
            .filter(|t| hex_id(&t[..6]).starts_with(&prefix))
            .copied()
            .collect();
        let token = match hits.as_slice() {
            [] => return Err(format!("no invitation {prefix}")),
            [t] => *t,
            _ => return Err(format!("{prefix} matches several invitations")),
        };
        if self
            .invites
            .get(&token)
            .is_some_and(|i| i.consumed.is_some())
        {
            return Err(format!(
                "invitation {} was already used; revoke the account's devices instead",
                hex_id(&token[..6])
            ));
        }
        self.invites.remove(&token);
        Ok(hex_id(&token[..6]))
    }

    /// The accounts, without any secret or envelope, sorted by id.
    pub fn account_infos(&self) -> Vec<AccountInfo> {
        let mut v: Vec<AccountInfo> = self
            .accounts
            .values()
            .map(|a| AccountInfo {
                id: a.id,
                // PwEnvelope key 5 `created_at` (protocol.md §3), as the
                // client claimed it.
                created_at: a.pw_env.at(5).and_then(Value::as_uint),
                devices: a.devices.len(),
                active_devices: a.devices.iter().filter(|(_, d)| d.active).count(),
                vaults: a.vaults.len(),
                note: self
                    .invites
                    .values()
                    .find(|i| i.consumed.is_some_and(|(_, acc)| acc == a.id))
                    .and_then(|i| i.note.clone()),
                quota: a.quota_limit,
                restoring: a.restoring.as_ref().map(|r| r.since),
                backup_at: a.restoring.as_ref().and_then(|r| r.backup_at),
                active: {
                    let waiting = a.restoring.as_ref().map(|r| self.waiting_for(a, r));
                    let missing = |id| waiting.as_ref().is_some_and(|w| w.contains(id));
                    let active = a.devices.iter().filter(|(_, d)| d.active);
                    active
                        .map(|(id, d)| (d.name.clone(), d.last_seen, missing(id)))
                        .collect()
                },
            })
            .collect();
        v.sort_by_key(|a| a.id);
        v
    }

    /// The account whose hex id starts with `prefix` (at least 4 digits).
    pub fn find_account(&self, prefix: &str) -> Result<Id, String> {
        let prefix = prefix.to_ascii_lowercase();
        if prefix.len() < 4 {
            return Err("give at least 4 hex digits of the account id".into());
        }
        let hits: Vec<Id> = self
            .accounts
            .keys()
            .filter(|a| hex_id(&a[..]).starts_with(&prefix))
            .copied()
            .collect();
        match hits.as_slice() {
            [] => Err(format!("no account {prefix}")),
            [a] => Ok(*a),
            _ => Err(format!("{prefix} matches several accounts")),
        }
    }

    /// Removes an account and everything that belongs to it: chain,
    /// envelopes, verifiers, devices, vaults with commits and records,
    /// sessions, enroll tokens, challenges, pairing mailboxes, unfinished
    /// uploads, audit events and the invitation that created it. Stored
    /// blobs live outside the domain; the caller removes them.
    pub fn delete_account(&mut self, account: &Id) -> Result<Deleted, String> {
        let acc = self
            .accounts
            .remove(account)
            .ok_or_else(|| format!("no account {}", hex_id(account)))?;
        let devices: Vec<Id> = acc.devices.iter().map(|(d, _)| *d).collect();
        let mut out = Deleted {
            account: *account,
            devices: devices.len(),
            ..Deleted::default()
        };
        self.device_index.retain(|_, a| a != account);
        let before = self.vaults.len();
        self.vaults.retain(|_, v| v.account != *account);
        self.kept.retain(|id, _| self.vaults.contains_key(id));
        self.kept_chains.remove(account);
        out.vaults = before - self.vaults.len();
        let n0 = self.sessions.len() + self.enrolls.len() + self.pairings.len() + self.blobs.len();
        self.sessions.retain(|_, s| s.account != *account);
        self.enrolls.retain(|_, e| e.account != *account);
        self.pairings.retain(|_, p| p.account != *account);
        self.blobs.retain(|_, b| b.account != *account);
        out.transient = n0
            - (self.sessions.len() + self.enrolls.len() + self.pairings.len() + self.blobs.len());
        let mine = |c: &Challenge| c.subject == *account || devices.contains(&c.subject);
        self.challenges.retain(|_, c| !mine(c));
        self.identity_challenges.retain(|_, c| !mine(c));
        self.audit.remove(account);
        // The consumed invitation would answer a repeated registration with
        // an account that no longer exists: drop it too.
        self.invites
            .retain(|_, i| !i.consumed.is_some_and(|(_, a)| a == *account));
        Ok(out)
    }

    /// A copy of the state that holds only `account` (same pepper and
    /// server state otherwise): the content of an account export, which
    /// restores as a one-account server.
    pub fn only_account(&self, account: &Id) -> Result<Domain, String> {
        if !self.accounts.contains_key(account) {
            return Err(format!("no account {}", hex_id(account)));
        }
        let mut d = self.clone();
        let others: Vec<Id> = d
            .accounts
            .keys()
            .filter(|a| *a != account)
            .copied()
            .collect();
        for o in others {
            d.delete_account(&o)?;
        }
        // Open invitations belong to the source server.
        d.invites.retain(|_, i| i.consumed.is_some());
        Ok(d)
    }

    // ------------------------------------------------------------- control --

    /// Registers an invitation token (the admin tool's job in production),
    /// valid until `expires` (mock clock) if given.
    pub fn add_invite(&mut self, token: Option<[u8; 32]>, expires: Option<u64>) -> [u8; 32] {
        self.add_invite_for(token, expires, None)
    }

    /// [`Domain::add_invite`] with an admin note naming the person.
    pub fn add_invite_for(
        &mut self,
        token: Option<[u8; 32]>,
        expires: Option<u64>,
        note: Option<String>,
    ) -> [u8; 32] {
        let token = token.unwrap_or_else(|| self.rng.array());
        self.invites.insert(
            h(&token),
            Invite {
                expires,
                consumed: None,
                note,
            },
        );
        token
    }

    /// The number of entries in an account's chain.
    pub fn chain_len(&self, account: &Id) -> ApiResult<usize> {
        let acc = self.accounts.get(account);
        Ok(acc.ok_or_else(|| ApiError::bare("NotFound"))?.chain.len())
    }

    /// Sets the quota of an account.
    pub fn set_quota(&mut self, account: &Id, limit: u64) -> ApiResult<()> {
        let acc = self
            .accounts
            .get_mut(account)
            // Reachable through `/mock/quota` only (control endpoint).
            .ok_or_else(|| ApiError::bare("NotFound"))?;
        acc.quota_limit = limit;
        Ok(())
    }

    /// Simulates retention: drops commits below `before` and every record no
    /// retained commit or the current state still needs; with `superseded`
    /// also every record that is not current, as once the 90-day record
    /// retention has passed (protocol.md §6.7). Commits keep their
    /// counters; a page that needs a dropped record is `SnapshotRequired`.
    pub fn prune(&mut self, vault: &Id, before: u64, superseded: bool) -> ApiResult<()> {
        let v = self
            .vaults
            .get_mut(vault)
            // Reachable through `/mock/prune` only (control endpoint).
            .ok_or_else(|| ApiError::bare("NotFound"))?;
        let (head, _) = v.head_pair();
        let before = before.min(head);
        if before > v.base {
            let drop_n =
                usize::try_from(before - v.base).map_err(|_| ApiError::bare("Internal"))?;
            v.commits.drain(..drop_n);
            v.base = before;
        }
        let mut keep: std::collections::HashSet<Hash> = v.state.values().map(|(_, h)| *h).collect();
        if !superseded {
            for c in &v.commits {
                keep.extend(c.ops.iter().map(|o| o.2));
            }
        }
        v.records.retain(|h, _| keep.contains(h));
        let records = &v.records;
        v.by_revision.retain(|_, h| records.contains_key(h));
        v.superseded.retain(|h, _| records.contains_key(h));
        Ok(())
    }

    /// Deletes what its retention has passed (protocol.md §6.7): records
    /// [`RECORD_RETENTION`] after they were superseded or purged, commits
    /// [`COMMIT_RETENTION`] after they were accepted (never the head), audit
    /// events after [`AUDIT_RETENTION`], and uploads nobody continued for
    /// [`UPLOAD_RETENTION`]. A record that is in the current state stays,
    /// whatever `superseded` says. Without `history` no record and no commit
    /// goes (`Config::retain_history`).
    pub fn retain(&mut self, now: u64, history: bool) -> Retained {
        let over = |since: u64, keep: u64| since.saturating_add(keep) < now;
        let mut out = Retained::default();
        for v in self.vaults.values_mut().filter(|_| history) {
            let n = v.records.len();
            let superseded = &v.superseded;
            let current: std::collections::HashSet<Hash> =
                v.state.values().map(|(_, hash)| *hash).collect();
            v.records.retain(|hash, _| {
                current.contains(hash)
                    || !superseded
                        .get(hash)
                        .is_some_and(|t| over(*t, RECORD_RETENTION))
            });
            out.records += n - v.records.len();
            let records = &v.records;
            v.by_revision.retain(|_, hash| records.contains_key(hash));
            v.superseded.retain(|hash, _| records.contains_key(hash));
            let old = v
                .commits
                .iter()
                .take(v.commits.len().saturating_sub(1))
                .take_while(|c| over(c.accepted, COMMIT_RETENTION))
                .count();
            v.commits.drain(..old);
            if let Some(first) = v.commits.first() {
                v.base = first.counter;
            }
            out.commits += old;
        }
        for evs in self.audit.values_mut() {
            let n = evs.len();
            evs.retain(|e| !over(e.time, AUDIT_RETENTION));
            out.audit += n - evs.len();
        }
        self.blobs
            .retain(|_, b| b.complete || !over(b.touched, UPLOAD_RETENTION));
        self.sweep_expired(now);
        out
    }

    /// Current head of a vault, for the stale-head fault switch.
    pub fn vault_head(&self, vault: &Id) -> Option<u64> {
        self.vaults.get(vault).map(|v| v.head_pair().0)
    }

    // ---------------------------------------------------------------- auth --

    /// Resolves an `Authorization` header to a session or an enroll token;
    /// each endpoint decides which of the two it admits.
    pub fn authenticate(&mut self, header: Option<&str>, ctx: &Ctx) -> ApiResult<Caller> {
        let unauthorized = || ApiError::new("Unauthorized", "missing, unknown or expired token");
        let header = header.ok_or_else(unauthorized)?;
        let b64 = header.strip_prefix("PassReach ").ok_or_else(unauthorized)?;
        let token = crate::util::unb64url(b64).ok_or_else(unauthorized)?;
        if token.len() != 32 {
            return Err(unauthorized());
        }
        let th = h(&token);
        if let Some(s) = self.sessions.get(&th).cloned() {
            if expired(s.expires, ctx.now) {
                self.sessions.remove(&th);
                return Err(unauthorized());
            }
            let acc = self.accounts.get_mut(&s.account).ok_or_else(unauthorized)?;
            let dev = acc.device_mut(&s.device).ok_or_else(unauthorized)?;
            if !dev.active {
                self.sessions.remove(&th);
                return Err(ApiError::new("DeviceRevoked", "this device was removed"));
            }
            dev.last_seen = Some(ctx.now);
            return Ok(Caller::Device {
                account: s.account,
                device: s.device,
            });
        }
        if let Some(e) = self.enrolls.get(&th) {
            if expired(e.expires, ctx.now) {
                self.enrolls.remove(&th);
                return Err(unauthorized());
            }
            return Ok(Caller::Enroll {
                account: e.account,
                token_hash: th,
            });
        }
        Err(unauthorized())
    }

    /// The token hash of an `Authorization` header, if it is well formed.
    fn token_hash(header: Option<&str>) -> Option<Hash> {
        let token = crate::util::unb64url(header?.strip_prefix("PassReach ")?)?;
        (token.len() == 32).then(|| h(&token))
    }

    /// `true` if `header` carries a token that would authenticate now.
    /// Changes nothing; [`Domain::authenticate`] decides.
    pub fn token_known(&self, header: Option<&str>, now: u64) -> bool {
        Self::token_hash(header).is_some_and(|th| {
            self.session_live(&th, now)
                || self
                    .enrolls
                    .get(&th)
                    .is_some_and(|e| !expired(e.expires, now))
        })
    }

    /// `true` while the session with this token hash exists, has not expired
    /// and belongs to an active device.
    pub fn session_live(&self, token_hash: &Hash, now: u64) -> bool {
        self.sessions.get(token_hash).is_some_and(|s| {
            !expired(s.expires, now)
                && self
                    .accounts
                    .get(&s.account)
                    .is_some_and(|a| a.is_active(&s.device))
        })
    }

    /// Step 4 of api.md §1.7 for a Token (`enroll_ok = false`) or a Token
    /// or Enroll endpoint: a missing, unknown, expired or spent token, or an
    /// enroll token where only a session is taken, is `401 Unauthorized`; a
    /// revoked device `403 DeviceRevoked`.
    pub fn authenticate_for(
        &mut self,
        header: Option<&str>,
        enroll_ok: bool,
        ctx: &Ctx,
    ) -> ApiResult<Caller> {
        match self.authenticate(header, ctx)? {
            Caller::Enroll { .. } if !enroll_ok => Err(ApiError::new(
                "Unauthorized",
                "enroll tokens only append a recovery device",
            )),
            c => Ok(c),
        }
    }

    /// A session caller. An enroll token is recognised (so that it is not
    /// mistaken for an unknown token) and refused with `Unauthorized`: it is
    /// not a session (api.md §1.4).
    fn device_caller(&mut self, header: Option<&str>, ctx: &Ctx) -> ApiResult<(Id, Id)> {
        match self.authenticate(header, ctx)? {
            Caller::Device { account, device } => Ok((account, device)),
            // Defensive (ADR 0503): not reachable through the API. The
            // pipeline refuses an enroll token at step 4 on every endpoint
            // but `POST /v1/account/chain` and `POST /v1/vaults/{id}/commits`,
            // whose handlers do not call this.
            Caller::Enroll { .. } => Err(ApiError::new(
                "Unauthorized",
                "enroll tokens only append a recovery device",
            )),
        }
    }

    /// Drops expired challenges, sessions and enroll tokens, and pairing
    /// mailboxes a day after they expired (until then they still answer
    /// `Expired` rather than `NotFound`). A missing entry gets the same
    /// answer as an expired one, so this changes no response; it keeps the
    /// persisted state from growing with every login (S-03/S-08).
    fn sweep_expired(&mut self, now: u64) {
        self.challenges.retain(|_, c| !expired(c.expires, now));
        self.identity_challenges
            .retain(|_, c| !expired(c.expires, now));
        self.sessions.retain(|_, s| !expired(s.expires, now));
        self.enrolls.retain(|_, e| !expired(e.expires, now));
        self.kept.retain(|_, k| !k.expired(now));
        self.kept_chains.retain(|_, k| !k.expired(now));
        self.pairings
            .retain(|_, p| !expired(p.expires.saturating_add(PAIRING_SWEEP_GRACE), now));
    }

    /// `POST /v1/auth/challenge`.
    pub fn auth_challenge(&mut self, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let device: Id = fixed(field(req, 1)?)?;
        if !self.device_index.contains_key(&device) {
            return Err(ApiError::bare("UnknownDevice"));
        }
        self.sweep_expired(ctx.now);
        let nonce: [u8; 32] = self.rng.array();
        self.challenges.insert(
            nonce,
            Challenge {
                subject: device,
                expires: ctx.now + CHALLENGE_SECS,
            },
        );
        done(Value::map([(1, Value::bytes(&nonce))]))
    }

    /// `POST /v1/auth/device`. With the nonce of an identity challenge a
    /// device proves itself against a chain that waits for its commits
    /// ([`kept`]).
    pub fn auth_device(&mut self, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let device: Id = fixed(field(req, 1)?)?;
        let nonce: [u8; 32] = fixed(field(req, 2)?)?;
        let sig = field(req, 3)?.as_bytes().unwrap_or_default();
        let ch = self.challenges.remove(&nonce);
        if ch.is_none()
            && let Some(c) = self.identity_challenges.remove(&nonce)
            && !expired(c.expires, ctx.now)
        {
            return self.auth_kept(c.subject, device, &nonce, sig, ctx);
        }
        let account = self.device_index.get(&device).copied();
        let valid = ch.is_some_and(|c| c.subject == device && !expired(c.expires, ctx.now));
        if !valid {
            if let Some(a) = account {
                self.record_audit(a, Some(device), "auth.device.fail", ctx);
            }
            return Err(ApiError::bare("ChallengeExpired"));
        }
        // Defensive: a challenge is only issued for a device in
        // `device_index`, and devices are never removed from it, so a valid
        // challenge always has an account. Not reachable through the API.
        let account = account.ok_or_else(|| ApiError::bare("ChallengeExpired"))?;
        let active = self
            .accounts
            .get(&account)
            .is_some_and(|a| a.is_active(&device));
        if !active {
            self.record_audit(account, Some(device), "auth.device.fail", ctx);
            return Err(ApiError::new("DeviceRevoked", "this device was removed"));
        }
        let real_ok = match (&self.verifier, self.accounts.get(&account)) {
            (Some(v), Some(acc)) => {
                v.verify_auth(&chain_bytes(&acc.chain, None), &device, &nonce, sig)
            }
            _ => true,
        };
        if is_zero_sig(sig) || !real_ok {
            self.record_audit(account, Some(device), "auth.device.fail", ctx);
            return Err(ApiError::bare("BadSignature"));
        }
        let token: [u8; 32] = self.rng.array();
        self.sessions.insert(
            h(&token),
            Session {
                account,
                device,
                expires: ctx.now + SESSION_SECS,
            },
        );
        self.record_audit(account, Some(device), "auth.device.ok", ctx);
        done(Value::map([
            (1, Value::bytes(&token)),
            (2, Value::Uint(SESSION_SECS)),
        ]))
    }

    fn issue_enroll(&mut self, account: Id, kept: bool, ctx: &Ctx) -> Value {
        let token: [u8; 32] = self.rng.array();
        self.enrolls.insert(
            h(&token),
            Enroll {
                account,
                expires: ctx.now + ENROLL_SECS,
                kept,
            },
        );
        Value::map([(1, Value::bytes(&token)), (2, Value::Uint(ENROLL_SECS))])
    }

    /// `POST /v1/auth/emergency-kit`.
    pub fn auth_emergency_kit(&mut self, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let account: Id = fixed(field(req, 1)?)?;
        let k_auth: [u8; 32] = fixed(field(req, 2)?)?;
        // Same work for unknown accounts: HMAC against a dummy verifier.
        let stored = self.accounts.get(&account).and_then(|a| a.k_auth_verifier);
        let computed = self.verifier(&k_auth);
        let ok = ct_eq(&computed, &stored.unwrap_or(DUMMY_VERIFIER)) && stored.is_some();
        if !ok {
            if self.accounts.contains_key(&account) {
                self.record_audit(account, None, "auth.emergency_kit.fail", ctx);
            }
            return Err(ApiError::bare("BadCredentials"));
        }
        self.record_audit(account, None, "auth.emergency_kit.ok", ctx);
        done(self.issue_enroll(account, false, ctx))
    }

    /// `POST /v1/auth/identity-challenge`.
    pub fn auth_identity_challenge(&mut self, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let account: Id = fixed(field(req, 1)?)?;
        self.sweep_expired(ctx.now);
        let nonce: [u8; 32] = self.rng.array();
        self.identity_challenges.insert(
            nonce,
            Challenge {
                subject: account,
                expires: ctx.now + CHALLENGE_SECS,
            },
        );
        done(Value::map([(1, Value::bytes(&nonce))]))
    }

    /// `POST /v1/auth/identity` (gate of ADR 0118).
    pub fn auth_identity(&mut self, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let account: Id = fixed(field(req, 1)?)?;
        let nonce: [u8; 32] = fixed(field(req, 2)?)?;
        let sig = field(req, 3)?.as_bytes().unwrap_or_default();
        let recovery_auth: [u8; 32] = fixed(field(req, 4)?)?;
        let ch = self.identity_challenges.remove(&nonce);
        if !ch.is_some_and(|c| c.subject == account && !expired(c.expires, ctx.now)) {
            if self.accounts.contains_key(&account) {
                self.record_audit(account, None, "auth.identity.fail", ctx);
            }
            return Err(ApiError::bare("ChallengeExpired"));
        }
        let computed = self.verifier(&recovery_auth);
        let acc = self.accounts.get(&account);
        let stored = acc.and_then(|a| {
            if a.recovery_env.is_some() {
                a.recovery_verifier
            } else {
                None
            }
        });
        let real_ok = match (&self.verifier, acc) {
            (Some(v), Some(a)) => {
                v.verify_identity_auth(&chain_bytes(&a.chain, None), &account, &nonce, sig)
            }
            (Some(_), None) => false,
            (None, _) => true,
        };
        let ok = ct_eq(&computed, &stored.unwrap_or(DUMMY_VERIFIER))
            && stored.is_some()
            && !is_zero_sig(sig)
            && real_ok;
        if !ok {
            if self.accounts.contains_key(&account) {
                self.record_audit(account, None, "auth.identity.fail", ctx);
            }
            return Err(ApiError::bare("BadCredentials"));
        }
        self.record_audit(account, None, "auth.identity.ok", ctx);
        done(self.issue_enroll(account, false, ctx))
    }

    /// `POST /v1/auth/logout`.
    pub fn logout(&mut self, header: Option<&str>, ctx: &Ctx) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let b64 = header
            .and_then(|h| h.strip_prefix("PassReach "))
            .unwrap_or_default();
        if let Some(token) = crate::util::unb64url(b64) {
            self.sessions.remove(&h(&token));
        }
        self.record_audit(account, Some(device), "session.logout", ctx);
        done(empty())
    }

    // ------------------------------------------------------------- account --

    /// The checks every vault genesis commit gets; author checks are the
    /// caller's (a request rule at account creation, the author checks of
    /// protocol.md §6.7 on `POST /v1/vaults`).
    fn check_vault_genesis(
        &self,
        vg_commit: &Value,
        records: &Value,
    ) -> ApiResult<(Commit, Vec<Record>)> {
        let c = Commit::parse(vg_commit)?;
        c.check_shape()?;
        if c.counter != 0 {
            return Err(ApiError::bad("vault genesis commit must have counter 0"));
        }
        let recs = match_records(&c, records)?;
        if is_zero_sig(&c.sig) {
            return Err(ApiError::bare("BadSignature"));
        }
        let mut state = BTreeMap::new();
        apply_ops(&mut state, &c);
        if state_root(&state) != c.state_root {
            return Err(ApiError::bare("StateRootMismatch"));
        }
        self.check_vault_items(&state)?;
        Ok((c, recs))
    }

    fn new_vault(account: Id, kind: &str, c: &Commit, recs: Vec<Record>, now: u64) -> Vault {
        let mut v = Vault {
            account,
            kind: kind.to_owned(),
            commits: Vec::new(),
            base: 0,
            state: BTreeMap::new(),
            records: HashMap::new(),
            by_revision: HashMap::new(),
            superseded: HashMap::new(),
            create_hash: None,
        };
        push_commit(&mut v, c, recs, now);
        v
    }

    /// `POST /v1/accounts`. `raw` is the request body as received: a
    /// byte-identical repeat with the consumed invitation answers the same
    /// `account_id` again, also after the invitation's expiry (the repeat
    /// check comes first); any other request with it is `InviteUsed`
    /// (api.md §1.9, §2.2, SCR-03).
    pub fn create_account(&mut self, req: &Value, raw: &[u8], ctx: &Ctx) -> ApiResult<Done> {
        let invite: Hash = h(&fixed::<32>(field(req, 1)?)?);
        let inv = self
            .invites
            .get(&invite)
            .ok_or_else(|| ApiError::bare("InviteInvalid"))?;
        if let Some((hash, account)) = inv.consumed {
            if ct_eq(&h(raw), &hash) {
                return done(Value::map([(1, Value::bytes(&account))]));
            }
            return Err(ApiError::bare("InviteUsed"));
        }
        if inv.expires.is_some_and(|e| expired(e, ctx.now)) {
            return Err(ApiError::new("InviteInvalid", "the invitation expired"));
        }
        let g = Entry::parse(field(req, 2)?)?;
        if g.typ != "genesis" || g.seq != 0 || g.prev != [0; 32] {
            return Err(ApiError::bad(
                "genesis_entry is not a genesis entry with seq 0 and zero prev_hash",
            ));
        }
        let pw_env = field(req, 3)?.clone();
        let key_env = field(req, 4)?.clone();
        let k_auth: [u8; 32] = fixed(field(req, 5)?)?;
        let account = g.account;
        let cert = field(&g.payload, 3)?;
        let first_device: Id = fixed(field(cert, 1)?)?;
        if g.has_zero_sig() || g.signer != Some(first_device) {
            return Err(ApiError::new(
                "BadSignature",
                "genesis signer must be the first device",
            ));
        }
        if fixed::<32>(field(&g.payload, 4)?)? != h(&encode(&pw_env))
            || fixed::<32>(field(&g.payload, 5)?)? != h(&encode(&key_env))
        {
            return Err(ApiError::bad(
                "envelope hashes do not match the genesis payload",
            ));
        }
        if fixed::<16>(elem(&pw_env, 2)?)? != account || fixed::<16>(elem(&key_env, 2)?)? != account
        {
            return Err(ApiError::bad(
                "envelope account_id differs from the genesis entry",
            ));
        }
        if uint(elem(&key_env, 3)?)? != 0 {
            return Err(ApiError::bad(
                "key envelope of a new account must have epoch 0",
            ));
        }
        if self.accounts.contains_key(&account) || self.device_index.contains_key(&first_device) {
            return Err(ApiError::bad("account or device id exists"));
        }
        let avg = field(req, 6)?;
        let pvg = field(req, 7)?;
        // Request rule `create-account-genesis` (BadRequest, api.md §1.7
        // step 6, SCR-03): both vault genesis commits name this account, the
        // first device and author_chain_seq 0 (protocol.md §6.2).
        for vg in [avg, pvg] {
            let c = Commit::parse(field(vg, 1)?)?;
            if c.author_account != account
                || c.author_device != first_device
                || c.author_chain_seq != 0
            {
                return Err(ApiError::bad(
                    "a vault genesis commit at account creation names this account, its first \
                     device and author_chain_seq 0",
                ));
            }
        }
        let (ac, arecs) = self.check_vault_genesis(field(avg, 1)?, field(avg, 2)?)?;
        let (pc, precs) = self.check_vault_genesis(field(pvg, 1)?, field(pvg, 2)?)?;
        if ac.vault == pc.vault {
            return Err(ApiError::bad("account and personal vault must differ"));
        }
        if fixed::<16>(field(&g.payload, 6)?)? != ac.vault {
            return Err(ApiError::bad(
                "account vault id differs from the genesis payload",
            ));
        }
        if fixed::<16>(field(&g.payload, 7)?)? != pc.vault {
            return Err(ApiError::bad(
                "personal vault id differs from the genesis payload",
            ));
        }
        if self.vaults.contains_key(&ac.vault) || self.vaults.contains_key(&pc.vault) {
            return Err(ApiError::bad("vault id exists"));
        }
        let device = Device {
            name: text(field(cert, 4)?)?.to_owned(),
            platform: text(field(cert, 5)?)?.to_owned(),
            active: true,
            last_seen: None,
        };
        if let Some(v) = &self.verifier {
            v.verify_chain(&chain_bytes(&[], Some(&g)))
                .map_err(|m| ApiError::new("BadSignature", m))?;
        }
        real_commit_check(self.verifier.as_ref(), std::slice::from_ref(&g), &ac)?;
        real_commit_check(self.verifier.as_ref(), std::slice::from_ref(&g), &pc)?;
        let acc = Account {
            id: account,
            chain: vec![g],
            pw_env,
            key_env,
            recovery_env: None,
            k_auth_verifier: Some(self.verifier(&k_auth)),
            recovery_verifier: None,
            devices: vec![(first_device, device)],
            epoch: 0,
            rotation_open: false,
            grants: HashMap::new(),
            last_rekey: None,
            vaults: vec![ac.vault, pc.vault],
            quota_limit: self.settings.quota_bytes,
            pairing_creates: HashMap::new(),
            restoring: None,
        };
        self.vaults.insert(
            ac.vault,
            Self::new_vault(account, "account", &ac, arecs, ctx.now),
        );
        self.vaults.insert(
            pc.vault,
            Self::new_vault(account, "personal", &pc, precs, ctx.now),
        );
        self.accounts.insert(account, acc);
        self.device_index.insert(first_device, account);
        if let Some(inv) = self.invites.get_mut(&invite) {
            inv.consumed = Some((h(raw), account));
        }
        done(Value::map([(1, Value::bytes(&account))]))
    }

    /// `GET /v1/account/bootstrap`.
    pub fn bootstrap(&self, account: &Id, after: Option<u64>) -> ApiResult<Done> {
        let acc = self
            .accounts
            .get(account)
            .ok_or_else(|| ApiError::bare("NotFound"))?;
        let (head, _) = acc.head();
        // `after` at or beyond `head_seq` gives an empty page with the
        // current envelopes and `head_seq` (api.md §2.4, SCR-03).
        let start = after.map_or(0, |a| a.saturating_add(1));
        let entries = chain_page(acc, start, self.settings.limits.page);
        done(Value::map([
            (1, Value::Array(entries)),
            (2, acc.pw_env.clone()),
            (3, acc.key_env.clone()),
            (4, Value::Uint(head)),
            (5, acc.recovery_env.clone().unwrap_or(Value::Null)),
        ]))
    }

    /// `GET /v1/account`.
    pub fn account(
        &mut self,
        header: Option<&str>,
        stale: &HashMap<Id, u64>,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let acc = self
            .accounts
            .get(&account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        let (seq, hash) = acc.head();
        let mut vaults = Vec::new();
        let mut used = 0u64;
        for vid in &acc.vaults {
            let Some(v) = self.vaults.get(vid) else {
                continue;
            };
            used += v.used_bytes();
            let shown = stale
                .get(vid)
                .and_then(|c| v.commit(*c))
                .or_else(|| v.head());
            let (counter, chash, epoch) = shown
                .map(|c| (c.counter, c.hash, c.epoch))
                .unwrap_or((0, [0; 32], 0));
            vaults.push(Value::map([
                (1, Value::bytes(vid)),
                (2, Value::text(&v.kind)),
                (
                    3,
                    Value::Array(vec![Value::Uint(counter), Value::bytes(&chash)]),
                ),
                (4, Value::Uint(epoch)),
            ]));
        }
        used += self.blob_bytes(&account);
        done(Value::map([
            (1, Value::bytes(&account)),
            (2, Value::Array(vec![Value::Uint(seq), Value::bytes(&hash)])),
            (3, Value::Array(vaults)),
            (
                4,
                Value::map([(1, Value::Uint(used)), (2, Value::Uint(acc.quota_limit))]),
            ),
        ]))
    }

    /// `GET /v1/account/chain`.
    pub fn chain_list(
        &mut self,
        header: Option<&str>,
        after: Option<u64>,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let acc = self
            .accounts
            .get(&account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        let (seq, hash) = acc.head();
        let start = after.map_or(0, |a| a.saturating_add(1));
        let entries = chain_page(acc, start, self.settings.limits.page);
        done(Value::map([
            (1, Value::Array(entries)),
            (2, Value::Array(vec![Value::Uint(seq), Value::bytes(&hash)])),
        ]))
    }

    fn current_heads(&self, acc: &Account) -> BTreeMap<Id, (u64, Hash)> {
        acc.vaults
            .iter()
            .filter_map(|vid| self.vaults.get(vid).map(|v| (*vid, v.head_pair())))
            .collect()
    }

    /// Whether the `vault_heads` of a re-uploaded entry that ends the signing
    /// power of the devices `ended` lie in the history of the vaults here
    /// (`taken` holds those this upload has changed), with nothing by those
    /// devices after them. Otherwise every client would refuse the vault from
    /// then on (protocol.md §6.9, ADR 0777). That goes for a head the server
    /// has not reached as well: whoever holds the commits up to it may never
    /// come back (ADR 0797).
    fn heads_in_history(
        &self,
        acc: &Account,
        taken: &HashMap<Id, Vault>,
        heads: &Value,
        ended: &[Id],
    ) -> ApiResult<Heads> {
        let Value::Map(entries) = heads else {
            return Ok(Heads::Stale);
        };
        let mut out = Heads::Here;
        for vid in &acc.vaults {
            let Some(v) = taken.get(vid).or_else(|| self.vaults.get(vid)) else {
                continue;
            };
            let named = entries.iter().find(|(k, _)| k.as_bytes() == Some(&vid[..]));
            let mut from = 0;
            if let Some((_, head)) = named {
                let (counter, hash): (u64, Hash) = (uint(elem(head, 0)?)?, fixed(elem(head, 1)?)?);
                if v.commit(counter).is_some_and(|c| c.hash != hash) {
                    return Ok(Heads::Stale);
                }
                if counter > v.head_pair().0 {
                    out = Heads::Missing;
                }
                from = counter + 1;
            }
            for c in v.commits.iter().filter(|c| c.counter >= from) {
                if ended.contains(&Commit::parse(&c.signed)?.author_device) {
                    return Ok(Heads::Stale);
                }
            }
        }
        Ok(out)
    }

    /// Appends one entry to `acc` after checking link and signing rules.
    fn apply_entry(&self, acc: &mut Account, e: &Entry, check_heads: bool) -> ApiResult<()> {
        // Defensive (ADR 0503): every caller has refused an entry of
        // another account already (chain append, envelope and recovery
        // updates, rekey: `Forbidden`; restore: one account per upload, and
        // `acc` is that account).
        if e.account != acc.id {
            return Err(ApiError::bad("entry belongs to another account"));
        }
        // Order of protocol.md §5.4: link, chain limit, signing rules,
        // `vault_heads` currency.
        let (head, head_hash) = acc.head();
        if e.seq != head + 1 || e.prev != head_hash {
            return Err(ApiError::new(
                "ChainConflict",
                format!("entry does not extend the head at seq {head}"),
            ));
        }
        // `check_heads` is off only for a restore re-upload.
        if check_heads {
            acc.refuse_while_restoring()?;
        }
        if acc.chain.len() as u64 >= self.settings.limits.chain_entries {
            return Err(ApiError::new("TooLarge", "account chain is full"));
        }
        if e.has_zero_sig() {
            return Err(ApiError::bare("BadSignature"));
        }
        let rule = |m: &str| Err(ApiError::new("BadSignature", m.to_owned()));
        let pending = acc
            .chain
            .last()
            .filter(|l| l.typ == "rotation_begin")
            .cloned();
        if let Some(begin) = &pending {
            let epoch = uint(field(&begin.payload, 1)?)?;
            let ok = e.typ == "identity_rotate"
                && e.signer == begin.signer
                && uint(field(&e.payload, 5)?)? == epoch;
            if !ok {
                return rule(
                    "identity_rotate with the same signer and epoch must follow rotation_begin",
                );
            }
        }
        if let Some(signer) = &e.signer
            && !acc.is_active(signer)
        {
            return rule("signer is not an active device of the account");
        }
        let heads_match = |payload_heads: &Value| -> ApiResult<bool> {
            let Value::Map(entries) = payload_heads else {
                return Ok(false);
            };
            let current = self.current_heads(acc);
            if entries.len() != current.len() {
                return Ok(false);
            }
            for (k, v) in entries {
                let vid: Id = fixed(k)?;
                let counter = uint(elem(v, 0)?)?;
                let hash: Hash = fixed(elem(v, 1)?)?;
                if current.get(&vid) != Some(&(counter, hash)) {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        match e.typ.as_str() {
            // Defensive (ADR 0503): chain append takes only its seven types,
            // the other endpoints check the type first, and restore refuses
            // a genesis with `ChainConflict` before it applies anything.
            "genesis" => return Err(ApiError::bad("genesis is created with POST /v1/accounts")),
            "device_add" | "device_add_recovery" => {
                let id: Id = fixed(field(&e.payload, 1)?)?;
                if acc.device(&id).is_some()
                    || self.device_index.get(&id).is_some_and(|a| *a != acc.id)
                {
                    return rule("device id is already used");
                }
                acc.devices.push((
                    id,
                    Device {
                        name: text(field(&e.payload, 4)?)?.to_owned(),
                        platform: text(field(&e.payload, 5)?)?.to_owned(),
                        active: true,
                        last_seen: None,
                    },
                ));
            }
            "device_revoke" => {
                let target: Id = fixed(field(&e.payload, 1)?)?;
                if !acc.is_active(&target) {
                    return rule("device_revoke must name an active device");
                }
                if check_heads && !heads_match(field(&e.payload, 2)?)? {
                    return Err(ApiError::bare("HeadsStale"));
                }
                if let Some(d) = acc.device_mut(&target) {
                    d.active = false;
                }
                acc.grants.remove(&target);
            }
            // SCR-10: the active signer's new name in `GET /v1/devices`;
            // `Entry::parse` has checked that it names only itself.
            "device_rename" => {
                let name = text(field(&e.payload, 2)?)?;
                if let Some(d) = e.signer.and_then(|s| acc.device_mut(&s)) {
                    name.clone_into(&mut d.name);
                }
            }
            "pw_envelope_hash" | "security_state" | "recovery_set" => {}
            "recovery_revoke" => {
                acc.recovery_env = None;
                acc.recovery_verifier = None;
            }
            "rotation_begin" => {
                let epoch = uint(field(&e.payload, 1)?)?;
                // An open rotation is replaced (protocol.md §5.3 rule 5,
                // SCR-22).
                if epoch != acc.epoch + 1 {
                    return rule("rotation_begin needs the next epoch");
                }
                let remaining = array(field(&e.payload, 2)?)?
                    .iter()
                    .map(fixed::<16>)
                    .collect::<ApiResult<Vec<Id>>>()?;
                if !remaining.windows(2).all(|w| w[0] < w[1]) {
                    return Err(ApiError::bad("remaining devices must be sorted and unique"));
                }
                if !e.signer.is_some_and(|s| remaining.contains(&s))
                    || !remaining.iter().all(|d| acc.is_active(d))
                {
                    return rule("signer must remain and every remaining device must be active");
                }
                if check_heads && !heads_match(field(&e.payload, 3)?)? {
                    return Err(ApiError::bare("HeadsStale"));
                }
                for (id, d) in &mut acc.devices {
                    if !remaining.contains(id) {
                        d.active = false;
                    }
                }
                acc.grants.retain(|d, _| remaining.contains(d));
            }
            "identity_rotate" => {
                if pending.is_none() {
                    return rule("identity_rotate must directly follow rotation_begin");
                }
                acc.epoch = uint(field(&e.payload, 5)?)?;
                acc.rotation_open = true;
                acc.recovery_env = None;
                acc.recovery_verifier = None;
            }
            "rotation_end" => {
                if !acc.rotation_open || uint(field(&e.payload, 1)?)? != acc.epoch {
                    return rule("rotation_end must close the open rotation of the current epoch");
                }
                acc.rotation_open = false;
            }
            // Defensive (ADR 0503): the closed schema of `SignedChainEntry`
            // admits only the types above (body step).
            other => return Err(ApiError::bad(format!("unknown entry type {other}"))),
        }
        if let Some(v) = &self.verifier {
            v.verify_chain(&chain_bytes(&acc.chain, Some(e)))
                .map_err(|m| ApiError::new("BadSignature", m))?;
        }
        acc.chain.push(e.clone());
        Ok(())
    }

    fn commit_account(&mut self, acc: Account) {
        for (id, _) in &acc.devices {
            self.device_index.insert(*id, acc.id);
        }
        // What was kept followed another head. A device removed by now must
        // not go on with it.
        self.kept_chains.remove(&acc.id);
        self.enrolls.retain(|_, e| !e.kept || e.account != acc.id);
        self.accounts.insert(acc.id, acc);
    }

    /// `POST /v1/account/chain` for a `caller` the pipeline authenticated
    /// (api.md §1.7 step 4). The enroll token is checked again here and
    /// spent with the append in the same critical section: a repeat after
    /// the append gets `401` at step 4, a repeat that passed step 4 before
    /// the first was applied (a race) gets `ChainConflict` from the link
    /// check (api.md §1.9, SCR-03 item 15).
    pub fn chain_append(&mut self, caller: Caller, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let e = Entry::parse(field(req, 1)?)?;
        // Step 6, request rules: types with their own endpoint.
        match e.typ.as_str() {
            "device_add"
            | "device_add_recovery"
            | "device_revoke"
            | "security_state"
            | "recovery_revoke"
            | "rotation_end"
            | "device_rename" => {}
            other => {
                return Err(ApiError::bad(format!(
                    "{other} entries are appended by their own endpoint"
                )));
            }
        }
        // Step 7, authorization: token kind and account.
        let (account, device) = match caller {
            Caller::Device { account, device } => {
                if e.typ == "device_add_recovery" {
                    return Err(ApiError::new(
                        "Forbidden",
                        "device_add_recovery needs an enroll token",
                    ));
                }
                (account, Some(device))
            }
            Caller::Enroll { account, .. } => {
                if e.typ != "device_add_recovery" {
                    return Err(ApiError::new(
                        "Forbidden",
                        "an enroll token only appends device_add_recovery",
                    ));
                }
                (account, None)
            }
        };
        if e.account != account {
            return Err(ApiError::new(
                "Forbidden",
                "entry belongs to another account",
            ));
        }
        let mut acc = self
            .accounts
            .get(&account)
            .cloned()
            .ok_or_else(|| ApiError::bare("Internal"))?;
        // Step 8: the link first, so that a racing repeat whose twin was
        // appended meanwhile is `ChainConflict`; then the enroll token must
        // still be unspent and unexpired.
        let (head, head_hash) = acc.head();
        if e.seq != head + 1 || e.prev != head_hash {
            return Err(ApiError::new(
                "ChainConflict",
                format!("entry does not extend the head at seq {head}"),
            ));
        }
        if let Caller::Enroll { token_hash, .. } = caller
            && !self
                .enrolls
                .get(&token_hash)
                .is_some_and(|t| !expired(t.expires, ctx.now))
        {
            return Err(ApiError::new(
                "Unauthorized",
                "missing, unknown or expired token",
            ));
        }
        self.apply_entry(&mut acc, &e, true)?;
        if let Caller::Enroll { token_hash, .. } = caller {
            self.enrolls.remove(&token_hash);
        }
        let seq = e.seq;
        self.commit_account(acc);
        self.record_audit(account, device, "chain.append", ctx);
        Ok(Done {
            body: Value::map([(1, Value::Uint(seq))]),
            events: vec![Event::Chain { account, seq }],
        })
    }

    /// `POST /v1/account/restore` (protocol.md §6.9, ADR 0120, 0122), in
    /// the order of api.md §1.7 and §2.6: more entries than the page size
    /// (`TooLarge`); request rules — one account, entries linked to each
    /// other, no split rotation pair, exactly the envelopes the latest
    /// entries name (`BadRequest`); unknown account (`NotFound`); authorization
    /// (below, `Forbidden`); link to the head (`ChainConflict`); signing rules
    /// (`BadSignature`).
    ///
    /// The upload needs no token, except that a `device_add_recovery` in it
    /// needs the session of a device active at this server's head, or an
    /// enroll token (SCR-14, ADR 0740): that entry is signed by `IK_sig`
    /// alone, which a revoked device keeps, so without the gate of ADR 0118
    /// it could enrol a helper here. Every other entry carries the signature
    /// of a device that is active at its position.
    pub fn restore(&mut self, header: Option<&str>, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let caller = header
            .map(|h| self.authenticate(Some(h), ctx))
            .transpose()?;
        let list = array(field(req, 1)?)?;
        // Defensive: the handler refuses this before the pair limit (api.md
        // §1.7, ADR 0503); kept so the domain never accepts it on its own.
        if list.len() as u64 > self.settings.limits.page {
            return Err(ApiError::new(
                "TooLarge",
                "more entries than the page size (ServerLimits key 8)",
            ));
        }
        let entries = list
            .iter()
            .map(Entry::parse)
            .collect::<ApiResult<Vec<Entry>>>()?;
        // Defensive (ADR 0503): the schema requires at least one entry.
        let first = entries.first().ok_or_else(|| ApiError::bad("no entries"))?;
        let account = first.account;
        // Request rules.
        if entries.iter().any(|e| e.account != account) {
            return Err(ApiError::bad("entries of more than one account"));
        }
        if entries
            .windows(2)
            .any(|w| w[1].seq != w[0].seq + 1 || w[1].prev != w[0].hash)
        {
            return Err(ApiError::bad("the entries do not link to each other"));
        }
        for (i, e) in entries.iter().enumerate() {
            let next_is_rotate = entries
                .get(i + 1)
                .is_some_and(|n| n.typ == "identity_rotate");
            let prev_is_begin = i > 0
                && entries
                    .get(i - 1)
                    .is_some_and(|p| p.typ == "rotation_begin");
            if (e.typ == "rotation_begin" && !next_is_rotate)
                || (e.typ == "identity_rotate" && !prev_is_begin)
            {
                return Err(ApiError::bad("a rotation pair must not be split"));
            }
        }
        // Envelopes named by the latest uploaded entries (ADR 0120).
        let mut pw_named = None;
        let mut key_named = None;
        let mut rec_named = None;
        let mut drops_k_auth = false;
        let mut drops_recovery = false;
        for e in &entries {
            match e.typ.as_str() {
                "pw_envelope_hash" => {
                    pw_named = Some(fixed::<32>(field(&e.payload, 1)?)?);
                    drops_k_auth = true;
                }
                "identity_rotate" => {
                    pw_named = Some(fixed::<32>(field(&e.payload, 3)?)?);
                    key_named = Some(fixed::<32>(field(&e.payload, 4)?)?);
                    rec_named = None;
                    drops_k_auth = true;
                    drops_recovery = true;
                }
                "recovery_set" => {
                    rec_named = Some(fixed::<32>(field(&e.payload, 1)?)?);
                    drops_recovery = true;
                }
                "recovery_revoke" => {
                    rec_named = None;
                    drops_recovery = true;
                }
                _ => {}
            }
        }
        let check_env = |named: Option<Hash>, key: u64| -> ApiResult<Option<Value>> {
            match (named, req.get(key)) {
                (None, None) => Ok(None),
                (Some(_), None) => Err(ApiError::bad(format!(
                    "envelope {key} is named by an entry but missing"
                ))),
                (None, Some(_)) => Err(ApiError::bad(format!(
                    "envelope {key} is named by no uploaded entry"
                ))),
                (Some(hash), Some(env)) => {
                    if h(&encode(env)) != hash {
                        return Err(ApiError::bad(format!(
                            "envelope {key} is not the one the entry names"
                        )));
                    }
                    if fixed::<16>(elem(env, 2)?)? != account {
                        return Err(ApiError::bad("envelope of another account"));
                    }
                    Ok(Some(env.clone()))
                }
            }
        };
        let pw = check_env(pw_named, 2)?;
        let key = check_env(key_named, 3)?;
        let rec = check_env(rec_named, 4)?;
        // A restore never creates an account.
        let mut acc = self
            .accounts
            .get(&account)
            .cloned()
            .ok_or_else(|| ApiError::bare("NotFound"))?;
        match caller {
            Some(Caller::Device { account: a, .. } | Caller::Enroll { account: a, .. }) => {
                if a != account {
                    return Err(ApiError::new(
                        "Forbidden",
                        "entries belong to another account",
                    ));
                }
            }
            None if entries.iter().any(|e| e.typ == "device_add_recovery") => {
                self.keep_chain(&acc, &entries, ctx);
                return Err(ApiError::new(
                    "Forbidden",
                    "device_add_recovery in a restore needs a session or an enroll token",
                ));
            }
            None => {}
        }
        // The vaults with the commits kept aside that this upload brings in.
        let mut taken = HashMap::new();
        for e in &entries {
            if matches!(e.typ.as_str(), "genesis") {
                return Err(ApiError::new(
                    "ChainConflict",
                    "genesis cannot be re-uploaded",
                ));
            }
            let heads = match e.typ.as_str() {
                "device_revoke" => Some(field(&e.payload, 2)?),
                "rotation_begin" => Some(field(&e.payload, 3)?),
                _ => None,
            };
            if let Some(heads) = heads {
                // They were made before this entry.
                self.take_kept(&acc, &mut taken, heads, ctx.now)?;
            }
            let before: Vec<Id> = acc
                .devices
                .iter()
                .filter(|(_, d)| d.active)
                .map(|(id, _)| *id)
                .collect();
            self.apply_entry(&mut acc, e, false)?;
            let ended: Vec<Id> = before.into_iter().filter(|d| !acc.is_active(d)).collect();
            let state = match heads {
                Some(heads) => self.heads_in_history(&acc, &taken, heads, &ended)?,
                None => Heads::Here,
            };
            match state {
                Heads::Here => {}
                Heads::Missing => {
                    if caller.is_none()
                        && let Some(acc) = self.accounts.get(&account).cloned()
                    {
                        self.keep_chain(&acc, &entries, ctx);
                    }
                    return Err(ApiError::new(
                        "Restoring",
                        "the commits an entry names are not here yet",
                    ));
                }
                Heads::Stale => {
                    return Err(ApiError::new(
                        "HeadsStale",
                        "the vaults went on without this entry",
                    ));
                }
            }
        }
        self.check_taken(&account, &taken, ctx)?;
        if let Some(pw) = pw {
            acc.pw_env = pw;
        }
        if let Some(key) = key {
            acc.key_env = key;
        }
        // Verifiers after a restore (api.md §2.6, ADR 0122): an upload with
        // `pw_envelope_hash` or `identity_rotate` deletes the k_auth
        // verifier; with `recovery_set`, `recovery_revoke` or
        // `identity_rotate` the recovery_auth verifier, and the stored
        // recovery envelope becomes the one of field 4 (none if absent).
        // Until `PUT /v1/account/verifiers` the matching login answers
        // BadCredentials. Other uploads leave both unchanged.
        if drops_k_auth {
            acc.k_auth_verifier = None;
        }
        if drops_recovery {
            acc.recovery_verifier = None;
            acc.recovery_env = rec;
        }
        let mut events: Vec<Event> = entries
            .iter()
            .map(|e| Event::Chain {
                account,
                seq: e.seq,
            })
            .collect();
        let (head, _) = acc.head();
        self.commit_account(acc);
        events.extend(self.store_taken(taken));
        // Spent with the append, in the same critical section, and only then.
        let device = match caller {
            Some(Caller::Enroll { token_hash, .. }) => {
                self.enrolls.remove(&token_hash);
                None
            }
            Some(Caller::Device { device, .. }) => Some(device),
            None => None,
        };
        self.record_audit(account, device, "chain.append", ctx);
        events.extend(self.nobody_missing(&account));
        Ok(Done {
            body: Value::map([(1, Value::Uint(head))]),
            events,
        })
    }

    /// `PUT /v1/account/verifiers` (ADR 0122). Each verifier names the
    /// envelope it belongs to and is refused if that is not the stored one:
    /// a late device would else close the login for everybody (SCR-23).
    pub fn verifiers(&mut self, header: Option<&str>, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let k_auth = req.get(1).map(fixed::<32>).transpose()?;
        let rec_auth = req.get(2).map(fixed::<32>).transpose()?;
        if k_auth.is_none() && rec_auth.is_none() {
            return Err(ApiError::bad("at least one verifier is required"));
        }
        let pw_hash = req.get(3).map(fixed::<32>).transpose()?;
        let rec_hash = req.get(4).map(fixed::<32>).transpose()?;
        if k_auth.is_some() != pw_hash.is_some() || rec_auth.is_some() != rec_hash.is_some() {
            return Err(ApiError::bad("a verifier comes with its envelope hash"));
        }
        let kv = k_auth.map(|k| self.verifier(&k));
        let rv = rec_auth.map(|r| self.verifier(&r));
        let acc = self
            .accounts
            .get_mut(&account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        if rv.is_some() && acc.recovery_env.is_none() {
            return Err(ApiError::new("Forbidden", "no valid recovery envelope"));
        }
        let differs =
            |named: Option<Hash>, env: &Value| named.is_some_and(|n| n != h(&encode(env)));
        if differs(pw_hash, &acc.pw_env)
            || acc
                .recovery_env
                .as_ref()
                .is_some_and(|e| differs(rec_hash, e))
        {
            return Err(ApiError::new(
                "ChainConflict",
                "the verifier belongs to another envelope than the current one",
            ));
        }
        if let Some(kv) = kv {
            acc.k_auth_verifier = Some(kv);
        }
        if let Some(rv) = rv {
            acc.recovery_verifier = Some(rv);
        }
        done(empty())
    }

    /// `PUT /v1/account/envelope`.
    pub fn envelope(&mut self, header: Option<&str>, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let env = field(req, 1)?.clone();
        let k_auth: [u8; 32] = fixed(field(req, 2)?)?;
        let e = Entry::parse(field(req, 3)?)?;
        if e.typ != "pw_envelope_hash" || fixed::<32>(field(&e.payload, 1)?)? != h(&encode(&env)) {
            return Err(ApiError::bad(
                "chain_entry must be pw_envelope_hash naming the envelope",
            ));
        }
        if e.account != account || fixed::<16>(elem(&env, 2)?)? != account {
            return Err(ApiError::new(
                "Forbidden",
                "envelope or entry of another account",
            ));
        }
        let mut acc = self
            .accounts
            .get(&account)
            .cloned()
            .ok_or_else(|| ApiError::bare("Internal"))?;
        self.apply_entry(&mut acc, &e, true)?;
        acc.pw_env = env;
        acc.k_auth_verifier = Some(self.verifier(&k_auth));
        let seq = e.seq;
        self.commit_account(acc);
        self.record_audit(account, Some(device), "envelope.update", ctx);
        Ok(Done {
            body: empty(),
            events: vec![Event::Chain { account, seq }],
        })
    }

    /// `PUT /v1/account/recovery`.
    pub fn recovery(&mut self, header: Option<&str>, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let env = field(req, 1)?.clone();
        let e = Entry::parse(field(req, 2)?)?;
        let rec_auth: [u8; 32] = fixed(field(req, 3)?)?;
        if e.typ != "recovery_set" || fixed::<32>(field(&e.payload, 1)?)? != h(&encode(&env)) {
            return Err(ApiError::bad(
                "entry must be recovery_set naming the envelope",
            ));
        }
        if e.account != account || fixed::<16>(elem(&env, 2)?)? != account {
            return Err(ApiError::new(
                "Forbidden",
                "envelope or entry of another account",
            ));
        }
        let mut acc = self
            .accounts
            .get(&account)
            .cloned()
            .ok_or_else(|| ApiError::bare("Internal"))?;
        self.apply_entry(&mut acc, &e, true)?;
        acc.recovery_env = Some(env);
        acc.recovery_verifier = Some(self.verifier(&rec_auth));
        let seq = e.seq;
        self.commit_account(acc);
        self.record_audit(account, Some(device), "chain.append", ctx);
        Ok(Done {
            body: empty(),
            events: vec![Event::Chain { account, seq }],
        })
    }

    /// `PUT /v1/account/rekey` (ADR 0118, 0121, 0122). `raw` is the request
    /// body as received, for the byte-for-byte replay rule.
    pub fn rekey(
        &mut self,
        header: Option<&str>,
        req: &Value,
        raw: &[u8],
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        if self.accounts.get(&account).and_then(|a| a.last_rekey) == Some(h(raw)) {
            return done(empty());
        }
        let begin = Entry::parse(field(req, 1)?)?;
        let rotate = Entry::parse(field(req, 2)?)?;
        let pw_env = field(req, 3)?.clone();
        let key_env = field(req, 4)?.clone();
        let k_auth: [u8; 32] = fixed(field(req, 5)?)?;
        if begin.typ != "rotation_begin" || rotate.typ != "identity_rotate" {
            return Err(ApiError::bad(
                "entries must be rotation_begin and identity_rotate",
            ));
        }
        // Request rules (api.md §1.7 step 6) before authorization (step 7):
        // adjacency, epochs, envelope hashes, the grant set.
        if rotate.seq != begin.seq + 1 || rotate.prev != begin.hash {
            return Err(ApiError::bad(
                "identity_rotate must directly follow rotation_begin",
            ));
        }
        let epoch = uint(field(&begin.payload, 1)?)?;
        if uint(field(&rotate.payload, 5)?)? != epoch || uint(elem(&key_env, 3)?)? != epoch {
            return Err(ApiError::bad(
                "epochs of rotation_begin, identity_rotate and key envelope differ",
            ));
        }
        if fixed::<32>(field(&rotate.payload, 3)?)? != h(&encode(&pw_env))
            || fixed::<32>(field(&rotate.payload, 4)?)? != h(&encode(&key_env))
        {
            return Err(ApiError::bad(
                "envelope hashes do not match identity_rotate",
            ));
        }
        if fixed::<16>(elem(&pw_env, 2)?)? != begin.account
            || fixed::<16>(elem(&key_env, 2)?)? != begin.account
            || rotate.account != begin.account
        {
            return Err(ApiError::bad(
                "entries and envelopes name more than one account",
            ));
        }
        let remaining = array(field(&begin.payload, 2)?)?
            .iter()
            .map(fixed::<16>)
            .collect::<ApiResult<Vec<Id>>>()?;
        let expected: Vec<Id> = remaining
            .into_iter()
            .filter(|d| Some(*d) != begin.signer)
            .collect();
        let grants = array(field(req, 6)?)?;
        let mut got = Vec::new();
        for g in grants {
            got.push((fixed::<16>(field(g, 1)?)?, field(g, 2)?.clone()));
        }
        let ids: Vec<Id> = got.iter().map(|(d, _)| *d).collect();
        if ids != expected {
            return Err(ApiError::bad(
                "exactly one grant per remaining device except the signer, sorted",
            ));
        }
        if begin.account != account {
            return Err(ApiError::new("Forbidden", "entries of another account"));
        }
        let mut acc = self
            .accounts
            .get(&account)
            .cloned()
            .ok_or_else(|| ApiError::bare("Internal"))?;
        self.apply_entry(&mut acc, &begin, true)?;
        self.apply_entry(&mut acc, &rotate, true)?;
        acc.pw_env = pw_env;
        acc.key_env = key_env;
        acc.k_auth_verifier = Some(self.verifier(&k_auth));
        acc.grants.clear();
        for (d, g) in got {
            acc.grants.insert(d, (epoch, g));
        }
        acc.last_rekey = Some(h(raw));
        self.commit_account(acc);
        self.record_audit(account, Some(device), "rekey", ctx);
        Ok(Done {
            body: empty(),
            events: vec![
                Event::Chain {
                    account,
                    seq: begin.seq,
                },
                Event::Chain {
                    account,
                    seq: rotate.seq,
                },
            ],
        })
    }

    /// `GET /v1/account/grants`.
    pub fn grants(&mut self, header: Option<&str>, ctx: &Ctx) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let acc = self
            .accounts
            .get(&account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        let g = match acc.grants.get(&device) {
            Some((epoch, sealed)) => Value::map([(1, Value::Uint(*epoch)), (2, sealed.clone())]),
            None => Value::Null,
        };
        done(Value::map([(1, g)]))
    }

    /// `GET /v1/devices`.
    pub fn devices(&mut self, header: Option<&str>, ctx: &Ctx) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let acc = self
            .accounts
            .get(&account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        let list = acc
            .devices
            .iter()
            .map(|(id, d)| {
                Value::map([
                    (1, Value::bytes(id)),
                    (2, Value::text(&d.name)),
                    (3, Value::text(&d.platform)),
                    (4, d.last_seen.map_or(Value::Null, Value::Uint)),
                    (5, Value::Bool(!d.active)),
                ])
            })
            .collect();
        done(Value::map([(1, Value::Array(list))]))
    }

    // ------------------------------------------------------------- pairing --

    /// `POST /v1/pairing`.
    pub fn pairing_create(
        &mut self,
        header: Option<&str>,
        req: &Value,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let id: Id = fixed(field(req, 1)?)?;
        self.sweep_expired(ctx.now);
        // The new device could not be appended to the chain.
        if let Some(acc) = self.accounts.get(&account) {
            acc.refuse_while_restoring()?;
        }
        // The pairing limit (10/hour) was checked in the pipeline, after
        // authentication and before the body ([`Domain::pairing_limit`]).
        match self.pairings.get(&id) {
            // A repeat by the same device while the mailbox is unexpired:
            // `200 {}`, nothing changes, the lifetime is not extended.
            Some(p) if !expired(p.expires, ctx.now) => {
                if p.creator == device && p.account == account {
                    return done(empty());
                }
                return Err(ApiError::new("AlreadySet", "pairing mailbox exists"));
            }
            // An expired mailbox is deleted; its id may be created again.
            Some(_) => {
                self.pairings.remove(&id);
            }
            None => {}
        }
        self.pairings.insert(
            id,
            Pairing {
                account,
                creator: device,
                expires: ctx.now + PAIRING_SECS,
                hello: None,
                confirm: None,
                handover: None,
            },
        );
        self.record_audit(account, Some(device), "pairing.create", ctx);
        done(empty())
    }

    fn mailbox(&mut self, id: &Id, ctx: &Ctx) -> ApiResult<&mut Pairing> {
        let p = self
            .pairings
            .get_mut(id)
            .ok_or_else(|| ApiError::bare("NotFound"))?;
        if expired(p.expires, ctx.now) {
            return Err(ApiError::bare("Expired"));
        }
        Ok(p)
    }

    /// The `POST /v1/pairing` limit of a device (api.md §1.6, §2.3): a
    /// per-device limit of §1.7 step 4, checked by the pipeline after
    /// authentication and before the body is decoded. Every call counts,
    /// whatever its answer, also a refused or malformed one.
    pub fn pairing_limit(&mut self, account: &Id, device: &Id, now: u64) -> ApiResult<()> {
        let limit = self.settings.pairing_per_hour;
        let acc = self
            .accounts
            .get_mut(account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        let times = acc.pairing_creates.entry(*device).or_default();
        times.retain(|t| *t + 3600 > now);
        let over = times.len() >= limit;
        times.push(now);
        if over {
            // Retry-After: when fewer than `limit` calls are left in the
            // window if the device sends nothing meanwhile.
            let idx = times.len().saturating_sub(limit);
            let free_at = times.get(idx).copied().unwrap_or(now) + 3600;
            let mut e = ApiError::new("RateLimited", "pairing limit per hour reached");
            e.retry_after = Some(free_at.saturating_sub(now).max(1));
            return Err(e);
        }
        Ok(())
    }

    /// `PUT /v1/pairing/{id}/hello`.
    pub fn pairing_hello(&mut self, id: &Id, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let p = self.mailbox(id, ctx)?;
        if let Some(stored) = &p.hello {
            // Byte-identical repeat (bodies are deterministic CBOR, so equal
            // values have equal bytes): `200 {}`; any other: `AlreadySet`.
            if stored == req {
                return done(empty());
            }
            return Err(ApiError::new("AlreadySet", "another hello is stored"));
        }
        p.hello = Some(req.clone());
        done(empty())
    }

    /// `PUT /v1/pairing/{id}/confirm` (api.md §2.3, ADR 0124): the new
    /// device's decision, after the mailbox and its expiry; only once a
    /// hello is stored (`BadRequest` before); stored once (identical repeat
    /// `200 {}`, another decision `AlreadySet`). The mock, like the server,
    /// cannot check the MAC and does not make the hand-over wait for it.
    pub fn pairing_confirm(&mut self, id: &Id, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let p = self.mailbox(id, ctx)?;
        if p.hello.is_none() {
            return Err(ApiError::bad("a decision answers a hello; none is stored"));
        }
        if let Some(stored) = &p.confirm {
            if stored == req {
                return done(empty());
            }
            return Err(ApiError::new("AlreadySet", "another decision is stored"));
        }
        p.confirm = Some(req.clone());
        done(empty())
    }

    /// `GET /v1/pairing/{id}`. Key 3 (the decision) only once stored.
    /// Deletes the mailbox once a hand-over has been delivered.
    pub fn pairing_get(&mut self, id: &Id, ctx: &Ctx) -> ApiResult<Done> {
        let p = self.mailbox(id, ctx)?;
        let mut fields = vec![
            (1, p.hello.clone().unwrap_or(Value::Null)),
            (2, p.handover.clone().unwrap_or(Value::Null)),
        ];
        if let Some(c) = &p.confirm {
            fields.push((3, c.clone()));
        }
        let body = Value::map(fields);
        if p.handover.is_some() {
            self.pairings.remove(id);
        }
        done(body)
    }

    /// `PUT /v1/pairing/{id}/payload`.
    pub fn pairing_payload(
        &mut self,
        header: Option<&str>,
        id: &Id,
        req: &Value,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let existing: Id = fixed(field(req, 1)?)?;
        let p = self.mailbox(id, ctx)?;
        // api.md §2.3: "the caller created it and `existing_device_id` is
        // the caller (`Forbidden`)", after the mailbox and its expiry.
        if p.creator != device || p.account != account {
            return Err(ApiError::new(
                "Forbidden",
                "only the device that created the mailbox",
            ));
        }
        if existing != device {
            return Err(ApiError::new(
                "Forbidden",
                "existing_device_id must be the calling device",
            ));
        }
        if p.hello.is_none() {
            return Err(ApiError::bad("no hello in the mailbox yet"));
        }
        if let Some(stored) = &p.handover {
            if stored == req {
                return done(empty());
            }
            return Err(ApiError::new("AlreadySet", "another hand-over is stored"));
        }
        p.handover = Some(req.clone());
        done(empty())
    }

    // -------------------------------------------------------------- vaults --

    fn owned_vault(&self, account: &Id, vault: &Id) -> ApiResult<&Vault> {
        let v = self
            .vaults
            .get(vault)
            .ok_or_else(|| ApiError::bare("NotFound"))?;
        if v.account != *account {
            return Err(ApiError::new("Forbidden", "vault of another account"));
        }
        Ok(v)
    }

    fn used_bytes(&self, account: &Id) -> u64 {
        let vaults: u64 = self
            .vaults
            .values()
            .filter(|v| v.account == *account)
            .map(Vault::used_bytes)
            .sum();
        vaults + self.blob_bytes(account)
    }

    /// The item limit of a vault (api.md §1.7, protocol.md §2.4, SCR-08): a
    /// commit or vault genesis after which the state would hold more than
    /// `vault_items` entries (tombstones included; purged items are gone) is
    /// `TooLarge`. A state-step check: after `state_root`, before the quota.
    fn check_vault_items(&self, state: &BTreeMap<Id, (u64, Hash)>) -> ApiResult<()> {
        let limit = self.settings.limits.vault_items;
        if state.len() as u64 > limit {
            return Err(ApiError::new(
                "TooLarge",
                format!("a vault holds at most {limit} items, tombstones included"),
            ));
        }
        Ok(())
    }

    fn check_quota(
        &mut self,
        account: &Id,
        extra: u64,
        device: Option<Id>,
        ctx: &Ctx,
    ) -> ApiResult<()> {
        let limit = self
            .accounts
            .get(account)
            .map(|a| a.quota_limit)
            .unwrap_or(0);
        if self.used_bytes(account).saturating_add(extra) > limit {
            self.record_audit(*account, device, "quota.exceeded", ctx);
            return Err(ApiError::bare("QuotaExceeded"));
        }
        Ok(())
    }

    /// `POST /v1/vaults`.
    pub fn vault_create(
        &mut self,
        header: Option<&str>,
        req: &Value,
        raw: &[u8],
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let kind = text(field(req, 1)?)?.to_owned();
        if raw.len() as u64 > self.settings.limits.commit_bytes {
            return Err(ApiError::new(
                "TooLarge",
                "genesis commit with records exceeds the commit limit",
            ));
        }
        let c = Commit::parse(field(req, 2)?)?;
        if let Some(v) = self.vaults.get(&c.vault) {
            // A byte-identical repeat by the same account: `200 {}`; any
            // other request for an existing id: counter 0 is not on its
            // head, `HeadMoved` (api.md §2.7, SCR-03).
            if v.account == account && v.create_hash == Some(h(raw)) {
                return done(empty());
            }
            return Err(ApiError::new("HeadMoved", "the vault exists"));
        }
        let (c, recs) = self.check_vault_genesis(field(req, 2)?, field(req, 3)?)?;
        let acc = self
            .accounts
            .get(&account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        acc.may_upload(&device, &c)?;
        check_author(acc, &c)?;
        real_commit_check(self.verifier.as_ref(), &acc.chain, &c)?;
        if self
            .accounts
            .get(&account)
            .is_some_and(|a| a.vaults.len() >= 1024)
        {
            return Err(ApiError::new(
                "TooLarge",
                "an account has at most 1024 vaults",
            ));
        }
        let size: u64 = recs.iter().map(|r| r.bytes.len() as u64).sum();
        self.check_quota(&account, size, Some(device), ctx)?;
        let mut vault = Self::new_vault(account, &kind, &c, recs, ctx.now);
        vault.create_hash = Some(h(raw));
        self.vaults.insert(c.vault, vault);
        if let Some(acc) = self.accounts.get_mut(&account) {
            acc.vaults.push(c.vault);
        }
        let mut events = vec![Event::Vault {
            account,
            vault: c.vault,
            counter: 0,
        }];
        events.extend(self.nobody_missing(&account));
        Ok(Done {
            body: empty(),
            events,
        })
    }

    /// `GET /v1/vaults/{id}/commits`.
    pub fn commits(
        &mut self,
        header: Option<&str>,
        vault: &Id,
        after: Option<u64>,
        limit: Option<u64>,
        stale: Option<u64>,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let page = self.settings.limits.page;
        let max_records = self.settings.limits.commit_records.min(500) as usize;
        let max_bytes = self.settings.limits.commit_bytes as usize;
        let v = self.owned_vault(&account, vault)?;
        let limit = match limit {
            Some(0) => return Err(ApiError::bad("limit must be at least 1")),
            Some(l) => l.min(page),
            None => page,
        };
        let (real_head, _) = v.head_pair();
        let view_head = stale.map_or(real_head, |s| s.min(real_head));
        let start = after.map_or(0, |a| a.saturating_add(1));
        if start <= view_head && start < v.base {
            return Err(ApiError::new(
                "SnapshotRequired",
                "commits after this counter are no longer retained",
            ));
        }
        let mut commits = Vec::new();
        let mut latest: BTreeMap<Id, Hash> = BTreeMap::new();
        let mut size = 0usize;
        let mut counter = start;
        while counter <= view_head && (commits.len() as u64) < limit {
            let Some(c) = v.commit(counter) else { break };
            let mut next = latest.clone();
            for op in &c.ops {
                next.insert(op.0, op.2);
            }
            for p in &c.purged {
                next.remove(p);
            }
            let rec_bytes: usize = next
                .values()
                .filter_map(|h| v.records.get(h))
                .map(|(_, n)| *n)
                .sum();
            let total = size + c.size + rec_bytes;
            if !commits.is_empty() && (next.len() > max_records || total > max_bytes) {
                break;
            }
            size += c.size;
            latest = next;
            commits.push(c.signed.clone());
            counter += 1;
        }
        // A record this page must carry that is past its retention makes the
        // page impossible: `SnapshotRequired` (api.md §2.7, SCR-03).
        let mut records = Vec::new();
        for hash in latest.values() {
            let (r, _) = v.records.get(hash).ok_or_else(|| {
                ApiError::new(
                    "SnapshotRequired",
                    "a record of this page is no longer retained",
                )
            })?;
            records.push(r.clone());
        }
        let head = v
            .commit(view_head)
            .map(|c| (c.counter, c.hash))
            .unwrap_or((0, [0; 32]));
        done(Value::map([
            (1, Value::Array(commits)),
            (2, Value::Array(records)),
            (
                3,
                Value::Array(vec![Value::Uint(head.0), Value::bytes(&head.1)]),
            ),
        ]))
    }

    /// `GET /v1/vaults/{id}/snapshot`. `after` is an exclusive cursor: the
    /// page holds the records with item_id greater than it (api.md §1.8).
    pub fn snapshot(
        &mut self,
        header: Option<&str>,
        vault: &Id,
        after: Option<Id>,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let size = usize::try_from(self.settings.limits.page).unwrap_or(500);
        let v = self.owned_vault(&account, vault)?;
        let head = v.head().ok_or_else(|| ApiError::bare("Internal"))?;
        let mut records = Vec::new();
        let mut last = None;
        let mut more = false;
        let iter = v
            .state
            .iter()
            .filter(|(item, _)| after.is_none_or(|p| **item > p));
        for (item, (_, hash)) in iter {
            if records.len() == size {
                more = true;
                break;
            }
            let (r, _) = v
                .records
                .get(hash)
                .ok_or_else(|| ApiError::new("Internal", "record missing"))?;
            records.push(r.clone());
            last = Some(*item);
        }
        let next = match (more, last) {
            (true, Some(item)) => Value::bytes(&item),
            _ => Value::Null,
        };
        done(Value::map([
            (1, head.signed.clone()),
            (2, Value::Array(records)),
            (3, next),
        ]))
    }

    /// `POST /v1/vaults/{id}/commits`, in the order of api.md §2.7: request
    /// rules (`BadRequest`); vault of another account (`Forbidden`) or
    /// unknown (`NotFound`); compare-and-swap (`HeadMoved`); author checks
    /// of protocol.md §6.7 (`BadSignature`); revisions and reuse of purged
    /// ids or held revisions (`BadRequest`); `state_root`; quota.
    pub fn commit_push(
        &mut self,
        header: Option<&str>,
        vault: &Id,
        req: &Value,
        raw_len: usize,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        // An enroll token only gets commits kept for the entries it uploads.
        let (account, device) = match self.authenticate(header, ctx)? {
            Caller::Device { account, device } => (account, Some(device)),
            Caller::Enroll { account, .. } => (account, None),
        };
        let limits = self.settings.limits.clone();
        let c = Commit::parse(field(req, 1)?)?;
        let records_v = field(req, 2)?;
        // Body step: limits tied to ServerLimits.
        let n_records = array(records_v)?.len() as u64;
        if n_records > limits.commit_records || c.ops.len() as u64 > limits.commit_records {
            return Err(ApiError::new("TooLarge", "too many records in one commit"));
        }
        if raw_len as u64 > limits.commit_bytes {
            return Err(ApiError::new(
                "TooLarge",
                "commit with records exceeds the commit limit",
            ));
        }
        // Request rules.
        if c.vault != *vault {
            return Err(ApiError::bad("commit names another vault"));
        }
        c.check_shape()?;
        let recs = match_records(&c, records_v)?;
        // Authorization.
        let v = self.owned_vault(&account, vault)?;
        // Compare-and-swap.
        let (head, head_hash) = v.head_pair();
        let next = c.counter == head + 1 && c.parent == head_hash;
        let head_is = |n: u64, hash: &Hash| {
            let head = Value::Array(vec![Value::Uint(n), Value::bytes(hash)]);
            Value::map([(1, head)])
        };
        if device.is_none() && v.commit(c.counter).is_some_and(|h| h.hash == c.hash) {
            // It is here: the answer says where to go on.
            return done(head_is(head, &head_hash));
        }
        if !next && !self.follows_kept(vault, &c) {
            return Err(ApiError::new(
                "HeadMoved",
                format!("head is at counter {head}"),
            ));
        }
        // Author checks against the server's own chain; the author need not
        // be the uploading device (re-uploads, protocol.md §6.9).
        let acc = self
            .accounts
            .get(&v.account)
            .ok_or_else(|| ApiError::bare("Internal"))?;
        if let Some(device) = &device {
            acc.may_upload(device, &c)?;
        }
        if !next || device.is_none() || c.author_chain_seq > acc.head().0 {
            return self.keep_aside(&account, device, c, recs, ctx);
        }
        self.check_commit(acc, v, &c)?;
        let new_bytes: u64 = recs
            .iter()
            .filter(|r| !v.records.contains_key(&r.hash))
            .map(|r| r.bytes.len() as u64)
            .sum();
        self.check_quota(&account, new_bytes, device, ctx)?;
        // Defensive: the vault was found above and nothing in between removes
        // vaults (the domain lock is held). Not reachable through the API.
        let v = self
            .vaults
            .get_mut(vault)
            .ok_or_else(|| ApiError::bare("NotFound"))?;
        push_commit(v, &c, recs, ctx.now);
        self.trim_kept(vault);
        let body = head_is(c.counter, &c.hash);
        let mut events = vec![Event::Vault {
            account,
            vault: *vault,
            counter: c.counter,
        }];
        events.extend(self.nobody_missing(&account));
        Ok(Done { body, events })
    }

    /// `GET /v1/vaults/{id}/records/{item}/{revision}`.
    pub fn record(
        &mut self,
        header: Option<&str>,
        vault: &Id,
        item: &Id,
        rev: u64,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let v = self.owned_vault(&account, vault)?;
        let hash = v
            .by_revision
            .get(&(*item, rev))
            .ok_or_else(|| ApiError::bare("Gone"))?;
        // Defensive: `prune` drops a revision from `by_revision` together
        // with its record, so the record of a listed revision is always
        // there. Not reachable through the API.
        let (r, _) = v.records.get(hash).ok_or_else(|| ApiError::bare("Gone"))?;
        done(Value::map([(1, r.clone())]))
    }

    // --------------------------------------------------------------- blobs --

    /// `POST /v1/blobs`. The size bounds (`TooLarge` above the blob size of
    /// a file of the attachment limit, `BadRequest` below 584) are checked
    /// with the body, before this (api.md §2.8).
    pub fn blob_create(&mut self, header: Option<&str>, req: &Value, ctx: &Ctx) -> ApiResult<Done> {
        let (account, device) = self.device_caller(header, ctx)?;
        let blob: Id = fixed(field(req, 1)?)?;
        let vault: Id = fixed(field(req, 2)?)?;
        let size = uint(field(req, 3)?)?;
        match self.vaults.get(&vault) {
            Some(v) if v.account == account => {}
            _ => {
                return Err(ApiError::new(
                    "Forbidden",
                    "vault of another account or unknown",
                ));
            }
        }
        let chunk = self.settings.limits.chunk;
        self.load_blob(&blob);
        if let Some(b) = self.blobs.get(&blob) {
            // A repeat returns the resume point (`count` once complete);
            // another vault or size for the same id is a client bug.
            if b.vault != vault || b.size != size {
                return Err(ApiError::bad("blob id exists with another vault or size"));
            }
            let resume = if b.complete {
                b.size.div_ceil(chunk)
            } else {
                b.chunks.len() as u64
            };
            return done(Value::map([(1, Value::Uint(resume))]));
        }
        self.check_quota(&account, size, Some(device), ctx)?;
        self.blobs.insert(
            blob,
            Blob {
                account,
                vault,
                size,
                chunks: BTreeMap::new(),
                complete: false,
                touched: ctx.now,
            },
        );
        done(Value::map([(1, Value::Uint(0))]))
    }

    /// A blob a device of `account` may use: unknown → `NotFound`, a blob of
    /// a vault of another account → `Forbidden` (api.md §2.8, §1.7 step 7).
    fn own_blob(&mut self, account: &Id, blob: &Id) -> ApiResult<&mut Blob> {
        self.load_blob(blob);
        match self.blobs.get_mut(blob) {
            Some(b) if b.account == *account => Ok(b),
            Some(_) => Err(ApiError::new(
                "Forbidden",
                "blob of a vault of another account",
            )),
            None => Err(ApiError::bare("NotFound")),
        }
    }

    /// `PUT /v1/blobs/{id}/chunks/{n}`. A body above the chunk size is
    /// `TooLarge` (body step, checked before this).
    pub fn blob_chunk(
        &mut self,
        header: Option<&str>,
        blob: &Id,
        n: u64,
        data: &[u8],
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let chunk = self.settings.limits.chunk;
        let b = self.own_blob(&account, blob)?;
        if b.complete {
            return Err(ApiError::new("AlreadySet", "blob is complete"));
        }
        let count = b.size.div_ceil(chunk);
        let stored = b.chunks.len() as u64;
        if n >= count {
            return Err(ApiError::bad("chunk index beyond the announced size"));
        }
        if n > stored {
            return Err(ApiError::bad(format!(
                "chunks are uploaded in order; {stored} are stored"
            )));
        }
        let expected = if n + 1 == count {
            b.size - chunk * (count - 1)
        } else {
            chunk
        };
        if data.len() as u64 != expected {
            return Err(ApiError::bad(format!("chunk {n} must be {expected} bytes")));
        }
        b.chunks.insert(n, data.to_vec());
        b.touched = ctx.now;
        done(empty())
    }

    /// `POST /v1/blobs/{id}/complete`.
    pub fn blob_complete(
        &mut self,
        header: Option<&str>,
        blob: &Id,
        req: &Value,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let want: [u8; 64] = fixed(field(req, 1)?)?;
        let chunk = self.settings.limits.chunk;
        let complete = self.own_blob(&account, blob)?.complete;
        let all = self.blob_bytes_of(blob).unwrap_or_default();
        let store = self.blob_store.clone();
        let b = self.own_blob(&account, blob)?;
        if complete {
            // Immutable: the same hash again is a repeat, another is a
            // mismatch that leaves the blob as it is.
            if ct_eq(&sha512(&all), &want) {
                return done(empty());
            }
            return Err(ApiError::new("HashMismatch", "the blob is complete"));
        }
        if (b.chunks.len() as u64) < b.size.div_ceil(chunk) {
            return Err(ApiError::bad("chunks are missing"));
        }
        if !ct_eq(&sha512(&all), &want) {
            // The chunks are discarded; the upload starts again at 0.
            b.chunks.clear();
            return Err(ApiError::new(
                "HashMismatch",
                "SHA-512 differs; the chunks were discarded",
            ));
        }
        if let Some(st) = store {
            // Durable first; only then is the blob complete (fail closed:
            // a failed write leaves the upload to be completed again).
            st.put(blob, &b.account, &b.vault, &all)
                .map_err(|_| ApiError::bare("Internal"))?;
            b.chunks.clear();
        }
        b.complete = true;
        done(empty())
    }

    /// `GET /v1/blobs/{id}`: the whole blob, if complete.
    pub fn blob_get(&mut self, header: Option<&str>, blob: &Id, ctx: &Ctx) -> ApiResult<Vec<u8>> {
        let (account, _) = self.device_caller(header, ctx)?;
        let b = self.own_blob(&account, blob)?;
        if !b.complete {
            return Err(ApiError::new("NotFound", "the blob is not complete"));
        }
        self.blob_bytes_of(blob)
            .ok_or_else(|| ApiError::bare("Internal"))
    }

    // --------------------------------------------------------- events, audit --

    /// Authenticates an event-stream subscriber: account, device, token hash
    /// and the last valid second of the session.
    pub fn events_auth(
        &mut self,
        header: Option<&str>,
        ctx: &Ctx,
    ) -> ApiResult<(Id, Id, Hash, u64)> {
        let (account, device) = self.device_caller(header, ctx)?;
        let th = Self::token_hash(header).ok_or_else(|| ApiError::bare("Internal"))?;
        let expires = self.sessions.get(&th).map_or(0, |s| s.expires);
        Ok((account, device, th, expires))
    }

    /// `GET /v1/audit`.
    pub fn audit(
        &mut self,
        header: Option<&str>,
        after: Option<u64>,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        let (account, _) = self.device_caller(header, ctx)?;
        let page = usize::try_from(self.settings.limits.page).unwrap_or(500);
        let after = after.unwrap_or(0);
        let list = self
            .audit
            .get(&account)
            .map(|evs| {
                evs.iter()
                    .filter(|e| e.id > after)
                    .take(page)
                    .map(|e| {
                        Value::map([
                            (1, Value::Uint(e.id)),
                            (2, e.device.map_or(Value::Null, |d| Value::bytes(&d))),
                            (3, Value::text(e.kind)),
                            (
                                4,
                                e.source.as_deref().map_or(Value::Null, |s| {
                                    Value::Text(s.chars().take(64).collect())
                                }),
                            ),
                            (5, Value::Uint(e.time)),
                        ])
                    })
                    .collect()
            })
            .unwrap_or_default();
        done(Value::map([(1, Value::Array(list))]))
    }

    /// Diagnostic summary for the admin endpoint.
    pub fn describe_account(&self, account: &Id) -> Option<String> {
        self.accounts
            .get(account)
            .map(|a| format!("account {} head {}", hex_id(&a.id), a.head().0))
    }
}

fn chain_page(acc: &Account, start: u64, page: u64) -> Vec<Value> {
    let start = usize::try_from(start).unwrap_or(usize::MAX);
    let page = usize::try_from(page).unwrap_or(500);
    acc.chain
        .iter()
        .skip(start)
        .take(page)
        .map(|e| e.signed.clone())
        .collect()
}

/// Checks that `records` are exactly the records of the ops of `c`.
fn match_records(c: &Commit, records: &Value) -> ApiResult<Vec<Record>> {
    let recs = array(records)?
        .iter()
        .map(Record::parse)
        .collect::<ApiResult<Vec<Record>>>()?;
    if recs.len() != c.ops.len() {
        return Err(ApiError::bad(
            "records must be exactly the records of the ops",
        ));
    }
    for (item, rev, hash) in &c.ops {
        let ok = recs.iter().any(|r| {
            r.hash == *hash && r.item == *item && r.revision == *rev && r.vault == c.vault
        });
        if !ok {
            return Err(ApiError::bad(
                "a record is missing or does not match its op",
            ));
        }
    }
    Ok(recs)
}

fn apply_ops(state: &mut BTreeMap<Id, (u64, Hash)>, c: &Commit) {
    for (item, rev, hash) in &c.ops {
        state.insert(*item, (*rev, *hash));
    }
    for p in &c.purged {
        state.remove(p);
    }
}

fn push_commit(v: &mut Vault, c: &Commit, recs: Vec<Record>, now: u64) {
    let replaced = c.ops.iter().map(|o| &o.0).chain(&c.purged);
    for item in replaced {
        if let Some((_, hash)) = v.state.get(item) {
            v.superseded.insert(*hash, now);
        }
    }
    apply_ops(&mut v.state, c);
    for r in recs {
        v.by_revision.insert((r.item, r.revision), r.hash);
        let n = r.bytes.len();
        v.records.insert(r.hash, (r.value, n));
    }
    if v.commits.is_empty() {
        v.base = c.counter;
    }
    v.commits.push(StoredCommit {
        counter: c.counter,
        hash: c.hash,
        signed: c.signed.clone(),
        size: c.size,
        ops: c.ops.clone(),
        purged: c.purged.clone(),
        epoch: c.epoch,
        accepted: now,
    });
}

/// When a device was active in an account chain: added at a seq, and ended
/// by a `device_revoke` or `rotation_begin` at a seq, whose `vault_heads`
/// hold its cut-offs (protocol.md §5.3, §6.4 step 3).
struct Activity<'a> {
    added: u64,
    ended: Option<(u64, &'a Value)>,
}

/// The activity of `device` in the chain of `acc`, `None` if it was never
/// added.
fn activity<'a>(acc: &'a Account, device: &Id) -> Option<Activity<'a>> {
    let mut out: Option<Activity<'a>> = None;
    for e in &acc.chain {
        match e.typ.as_str() {
            "genesis" => {
                let first = field(&e.payload, 3)
                    .and_then(|c| field(c, 1))
                    .and_then(fixed::<16>);
                if first.is_ok_and(|d| d == *device) {
                    out = Some(Activity {
                        added: e.seq,
                        ended: None,
                    });
                }
            }
            "device_add" | "device_add_recovery" => {
                if field(&e.payload, 1)
                    .and_then(fixed::<16>)
                    .is_ok_and(|d| d == *device)
                {
                    out = Some(Activity {
                        added: e.seq,
                        ended: None,
                    });
                }
            }
            "device_revoke" => {
                if let Some(a) = out.as_mut()
                    && a.ended.is_none()
                    && field(&e.payload, 1)
                        .and_then(fixed::<16>)
                        .is_ok_and(|d| d == *device)
                    && let Ok(heads) = field(&e.payload, 2)
                {
                    a.ended = Some((e.seq, heads));
                }
            }
            "rotation_begin" => {
                let stays = field(&e.payload, 2)
                    .and_then(array)
                    .is_ok_and(|r| r.iter().any(|d| fixed::<16>(d).is_ok_and(|d| d == *device)));
                if let Some(a) = out.as_mut()
                    && a.ended.is_none()
                    && !stays
                    && let Ok(heads) = field(&e.payload, 3)
                {
                    a.ended = Some((e.seq, heads));
                }
            }
            _ => {}
        }
    }
    out
}

/// The author checks of protocol.md §6.4 steps 2–3 that the server runs on
/// accept (§6.7, api.md §2.7): the author account is the vault's account,
/// the author device is in its chain, `author_chain_seq` is at most the
/// server's chain head, the device is active at that seq, and a device
/// inactive since then writes only up to the cut-off `[counter, hash]` its
/// ending entry recorded for this vault (none recorded: nothing). Every
/// failure is `BadSignature`, like the (zero-)signature itself.
fn check_author(acc: &Account, c: &Commit) -> ApiResult<()> {
    let bad = |m: &str| Err(ApiError::new("BadSignature", m.to_owned()));
    if is_zero_sig(&c.sig) {
        return bad("commit signature is not valid");
    }
    if c.author_account != acc.id {
        return bad("commit author belongs to another account");
    }
    let (head_seq, _) = acc.head();
    if c.author_chain_seq > head_seq {
        return bad("author_chain_seq is beyond the chain head");
    }
    let Some(a) = activity(acc, &c.author_device) else {
        return bad("commit author is not a device of the account");
    };
    let active_at_seq =
        a.added <= c.author_chain_seq && a.ended.is_none_or(|(e, _)| c.author_chain_seq < e);
    if !active_at_seq {
        return bad("commit author is not active at author_chain_seq");
    }
    if let Some((_, heads)) = a.ended {
        let cut = match heads {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| k.as_bytes() == Some(&c.vault[..]))
                .map(|(_, v)| v),
            _ => None,
        };
        let Some(cut) = cut else {
            return bad("the entry that ended the author records no cut-off for this vault");
        };
        let counter = uint(elem(cut, 0)?)?;
        let hash: Hash = fixed(elem(cut, 1)?)?;
        if c.counter > counter || (c.counter == counter && c.hash != hash) {
            return bad("commit is beyond the author's cut-off");
        }
    }
    Ok(())
}

/// Step 6 of protocol.md §6.4 as the server checks it (§6.7, api.md §2.7):
/// an op of an item in the current state raises its revision; an op never
/// reuses an `item_id` purged by a commit the server still holds, nor a held
/// `(item_id, revision)` with another record hash. From what the vault
/// holds, no extra state. Every failure is `BadRequest`.
fn check_revisions(v: &Vault, c: &Commit) -> ApiResult<()> {
    for (item, rev, hash) in &c.ops {
        if let Some((current, _)) = v.state.get(item)
            && rev <= current
        {
            return Err(ApiError::bad(format!(
                "revision {rev} does not raise the current revision {current}"
            )));
        }
        if v.commits.iter().any(|sc| sc.purged.contains(item)) {
            return Err(ApiError::bad("an op reuses a purged item_id"));
        }
        // Defensive: a held (item_id, revision) belongs to an item in the
        // state (caught by the raise rule) or to a purged one (caught above,
        // the purging commit outlives the records it superseded). Not
        // reachable through the API; kept because the spec states the rule.
        if v.by_revision.get(&(*item, *rev)).is_some_and(|h| h != hash) {
            return Err(ApiError::bad(
                "an op reuses a held (item_id, revision) with another record",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Limits;

    /// The defaults of api.md §1.5, as literals so that a wrong constant
    /// cannot pass. The item limit is not advertised, so no contract test
    /// against a server can read it, and reaching it through the API takes
    /// 200 full commits.
    #[test]
    fn default_limits_are_those_of_api_md() {
        let l = Limits::default();
        assert_eq!(l.vault_items, 100_000);
        assert_eq!(l.commit_records, 500);
        assert_eq!(l.page, 500);
        assert_eq!(l.chain_entries, 10_000);
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::*;

    /// protocol.md §6.7: superseded records go after 90 days, commits after
    /// 400, the current record and the head commit never.
    #[test]
    fn retention_keeps_what_the_protocol_promises() {
        const DAY: u64 = 86_400;
        let settings = Settings {
            limits: Limits::default(),
            quota_bytes: 1 << 20,
            pairing_per_hour: 10,
        };
        let mut d = Domain::new(settings, Rng::from_seed(b"retain"));
        let mut v = Vault {
            account: [1; 16],
            kind: "personal".to_owned(),
            commits: Vec::new(),
            base: 0,
            state: BTreeMap::new(),
            records: HashMap::new(),
            by_revision: HashMap::new(),
            superseded: HashMap::new(),
            create_hash: None,
        };
        // Commit n brings revision n of one item.
        for (n, accepted) in [(1u8, 0), (2, 100 * DAY), (3, 110 * DAY)] {
            let revision = u64::from(n);
            let commit = Commit {
                signed: Value::Uint(0),
                size: 1,
                hash: [n; 32],
                vault: [1; 16],
                counter: revision,
                parent: [0; 32],
                epoch: 0,
                author_account: [1; 16],
                author_device: [1; 16],
                author_chain_seq: 0,
                ops: vec![([9; 16], revision, [n; 32])],
                purged: Vec::new(),
                state_root: [0; 32],
                sig: Vec::new(),
            };
            let record = Record {
                value: Value::Uint(0),
                bytes: vec![0],
                hash: [n; 32],
                vault: [1; 16],
                item: [9; 16],
                revision,
            };
            push_commit(&mut v, &commit, vec![record], accepted);
        }
        let marked = HashMap::from([([1; 32], 100 * DAY), ([2; 32], 110 * DAY)]);
        assert_eq!(v.superseded, marked, "all but the current record");
        // Even a wrong mark does not cost the current record.
        v.superseded.insert([3; 32], 0);
        d.vaults.insert([1; 16], v);
        let left = |d: &Domain| {
            let v = &d.vaults[&[1; 16]];
            assert_eq!(v.by_revision.len(), v.records.len());
            assert_eq!(v.base, v.commits[0].counter);
            (v.records.len(), v.commits.len())
        };
        assert_eq!(d.retain(5_000 * DAY, false), Retained::default());
        assert_eq!(left(&d), (3, 3), "history is kept unless asked for");
        d.retain(190 * DAY, true);
        assert_eq!(left(&d), (3, 3), "ninety days are a floor");
        assert_eq!(d.retain(190 * DAY + 1, true).records, 1);
        assert_eq!(left(&d), (2, 3));
        d.retain(400 * DAY, true);
        assert_eq!(left(&d), (1, 3));
        assert_eq!(d.retain(400 * DAY + 1, true).commits, 1);
        assert_eq!(left(&d), (1, 2));
        d.retain(5_000 * DAY, true);
        assert_eq!(left(&d), (1, 1));
        assert!(d.vaults[&[1; 16]].records.contains_key(&[3; 32]));
        // The wrong mark is not stored: the loader drops it.
        if let Some(v) = d.vaults.get_mut(&[1; 16]) {
            v.superseded.clear();
        }
        assert!(d.snapshot_round_trips());
    }

    /// Expired sessions, enroll tokens and challenges are dropped at the next
    /// login start; a pairing mailbox stays a day longer (to answer
    /// `Expired`), live entries stay.
    #[test]
    fn expired_entries_are_swept() {
        let settings = Settings {
            limits: Limits::default(),
            quota_bytes: 1 << 20,
            pairing_per_hour: 10,
        };
        let mut d = Domain::new(settings, Rng::from_seed(b"sweep"));
        let s = |expires| Session {
            account: [1; 16],
            device: [2; 16],
            expires,
        };
        d.sessions.insert([1; 32], s(100));
        d.sessions.insert([2; 32], s(1_000));
        d.enrolls.insert(
            [3; 32],
            Enroll {
                account: [1; 16],
                expires: 100,
                kept: false,
            },
        );
        d.challenges.insert(
            [4; 32],
            Challenge {
                subject: [2; 16],
                expires: 100,
            },
        );
        let p = |expires| Pairing {
            account: [1; 16],
            creator: [2; 16],
            expires,
            hello: None,
            confirm: None,
            handover: None,
        };
        d.pairings.insert([5; 16], p(100));
        d.pairings.insert([6; 16], p(0));
        d.sweep_expired(500);
        assert_eq!(d.sessions.len(), 1);
        assert!(d.sessions.contains_key(&[2; 32]));
        assert!(d.enrolls.is_empty());
        assert!(d.challenges.is_empty());
        assert_eq!(d.pairings.len(), 2, "expired mailboxes kept for a day");
        d.sweep_expired(100 + PAIRING_SWEEP_GRACE + 1);
        assert!(d.pairings.is_empty());
        // The boundary rule: valid at exactly `expires`.
        d.sessions.insert([7; 32], s(700));
        d.sweep_expired(700);
        assert!(d.sessions.contains_key(&[7; 32]));
    }
}
