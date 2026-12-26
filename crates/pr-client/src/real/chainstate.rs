// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The account chain between this device and the server (`spec/protocol.md`
//! §5.5 and §6.9, ADR 0725 and 0726): which chain a start works with, the
//! copy on disk that an offline start needs, and the re-upload to a server
//! that came back from a backup.
//!
//! Rules kept here:
//! - The chain on disk and the pinned head are written in one transaction,
//!   and before any commit whose author position needs them.
//! - The server's chain replaces the local one only if it contains the
//!   local head. A shorter one that is an ancestor is a server behind; any
//!   other one is a fork, and nothing of it is taken over.

use std::collections::BTreeMap;
use std::sync::Arc;

use pr_account::{ChainState, Composite};
use pr_format::{
    BootstrapResponse, ChainHead, ChainPayload, Hash32, KeyEnvelope, PwEnvelope, ReconcileRequest,
    RecoveryEnvelope, RestoreUploadRequest, SignedChainEntry, Wire,
};
use pr_sync::{Api, SyncError};

use super::gate::Pass;
use super::{AccountState, RealClient, internal, persist, restored, sync_err};
use crate::*;

/// The code of the error a sync gives while the server lacks data that only
/// another device holds (`Restoring`, `spec/errors.md` §2).
pub(super) const RESTORING: &str = "Restoring";

pub(super) fn restoring() -> ClientError {
    ClientError::Server {
        code: RESTORING.to_owned(),
    }
}

pub(super) const fn untrusted(reason: UntrustedReason) -> ClientError {
    ClientError::ServerUntrusted { reason }
}

/// The vaults on the server went on without what this device's chain says
/// about them: a removal or key rotation in it names heads that are not in
/// their history, and uploading it would shut every device out of the vault
/// (ADR 0777). A person has to join the branches.
pub(super) const FORKED: ClientError = untrusted(UntrustedReason::ChainFork);

/// A verified chain with the envelopes current at its head and the pages it
/// was built from.
pub(super) type Boot = (ChainState, PwEnvelope, KeyEnvelope, Vec<Vec<u8>>);

/// [`Boot`] from the pages a server sent.
pub(super) fn boot_of(b: pr_sync::Bootstrap) -> ClientResult<Boot> {
    let pages = b.pages.iter().map(|p| p.encode().map_err(internal));
    let pages = pages.collect::<ClientResult<_>>()?;
    Ok((b.chain, b.pw_envelope, b.key_envelope, pages))
}

/// The chain a start works with.
pub(super) struct Start {
    pub boot: Boot,
    /// The chain came from the server and is newer than the stored one.
    pub from_server: bool,
    pub trust: TrustState,
    /// Something answered, whether or not it is trusted.
    pub online: bool,
}

/// The trust state an error of a server exchange leaves behind, if it says
/// anything about trust.
pub(super) fn trust_after(e: &ClientError) -> Option<TrustState> {
    match e {
        ClientError::ServerUntrusted { reason } => {
            Some(TrustState::ServerUntrusted { reason: *reason })
        }
        ClientError::ServerIdentityMismatch { .. } => Some(TrustState::ServerIdentityMismatch),
        ClientError::Server { code } if code == RESTORING => Some(TrustState::Restoring),
        _ => None,
    }
}

/// Whether both envelopes are the ones the chain names.
pub(super) fn anchored(chain: &ChainState, pw: &PwEnvelope, key: &KeyEnvelope) -> bool {
    pr_account::check_pw_envelope(chain, pw).is_ok()
        && key
            .encode()
            .is_ok_and(|b| pr_crypto::h(&b) == *chain.key_envelope_hash())
}

/// Chooses between the stored chain and what the server answered
/// (`spec/protocol.md` §5.5, §6.9). `pin` is the head this device
/// remembers. The local copy wins unless the server's chain contains it.
///
/// # Errors
/// Only without a usable local copy: the server's error, or `Rollback` for
/// a server chain that does not reach the pinned head.
pub(super) fn choose(
    local: Option<Boot>,
    server: ClientResult<Boot>,
    pin: &ChainHead,
) -> ClientResult<Start> {
    let local = local.filter(|l| l.0.require_at_least(pin).is_ok());
    let server = server.and_then(|s| {
        if anchored(&s.0, &s.1, &s.2) {
            Ok(s)
        } else {
            Err(untrusted(UntrustedReason::EnvelopeNotAnchored))
        }
    });
    let keep = |boot, trust, online| {
        Ok(Start {
            boot,
            from_server: false,
            trust,
            online,
        })
    };
    match (local, server) {
        (None, Err(e)) => Err(e),
        (Some(l), Err(e)) => match trust_after(&e) {
            Some(t) => keep(l, t, true),
            None => keep(l, TrustState::Ok, false),
        },
        (local, Ok(s)) => {
            let contains_local = local
                .as_ref()
                .is_none_or(|l| s.0.require_at_least(&l.0.head()).is_ok());
            if contains_local && s.0.require_at_least(pin).is_ok() {
                return Ok(Start {
                    boot: s,
                    from_server: true,
                    trust: TrustState::Ok,
                    online: true,
                });
            }
            let Some(l) = local else {
                return Err(untrusted(UntrustedReason::Rollback));
            };
            let trust = if l.0.require_at_least(&s.0.head()).is_ok() {
                TrustState::ServerBehind
            } else {
                TrustState::ServerUntrusted {
                    reason: UntrustedReason::ChainFork,
                }
            };
            keep(l, trust, true)
        }
    }
}

/// The restore upload for `entries`, with exactly the envelopes the latest
/// of them name (`spec/api.md` §2.6). `None` if one of those is not among
/// the envelopes this device holds, or if they end within the pair of a key
/// rotation: that no server takes.
fn restore_request(
    entries: Vec<SignedChainEntry>,
    pw: &PwEnvelope,
    key: &KeyEnvelope,
    recovery: Option<&RecoveryEnvelope>,
) -> Option<RestoreUploadRequest> {
    let (mut names_pw, mut names_key, mut names_recovery) = (false, false, false);
    for e in &entries {
        match &e.entry().payload {
            ChainPayload::PwEnvelopeHash(_) => names_pw = true,
            ChainPayload::IdentityRotate(_) => {
                (names_pw, names_key, names_recovery) = (true, true, false);
            }
            ChainPayload::RecoverySet(_) => names_recovery = true,
            ChainPayload::RecoveryRevoke => names_recovery = false,
            _ => {}
        }
    }
    let req = RestoreUploadRequest {
        entries,
        pw_envelope: names_pw.then(|| pw.clone()),
        key_envelope: names_key.then(|| key.clone()),
        recovery_envelope: recovery.filter(|_| names_recovery).cloned(),
    };
    let fits = pr_account::checks::check_restore_upload(&req, &Composite).is_ok();
    // pr-format knows the pair; pr-account takes the entries as a page.
    (fits && req.encode().is_ok()).then_some(req)
}

/// `pages` with a page of the device's own new entries, which `edit` gives
/// the envelopes they replace. The result is verified like a server's.
pub(super) fn with_own_page(
    mut pages: Vec<Vec<u8>>,
    next: &ChainState,
    entries: Vec<SignedChainEntry>,
    edit: impl FnOnce(&mut BootstrapResponse),
) -> ClientResult<Vec<Vec<u8>>> {
    let last = pages.last().ok_or_else(|| internal("no stored chain"))?;
    let mut page = BootstrapResponse::decode(last).map_err(internal)?;
    page.chain = entries;
    page.head_seq = next.head_seq();
    edit(&mut page);
    pages.push(page.encode().map_err(internal)?);
    let (chain, pw, key) = RealClient::chain_from_pages(&pages, next.genesis_hash())?;
    if chain.head() != next.head() || !anchored(&chain, &pw, &key) {
        return Err(internal("own entries do not continue the stored chain"));
    }
    Ok(pages)
}

/// The metadata of `a` as it is stored next to its chain.
pub(super) fn saved_of(a: &AccountState) -> persist::Saved {
    let head = a.chain.head();
    persist::Saved {
        account_id: *a.chain.account_id(),
        device_id: a.device_id,
        server_id: a.server_id,
        genesis_hash: *a.chain.genesis_hash(),
        head_seq: head.seq,
        head_hash: head.entry_hash,
        urls: a.urls.clone(),
    }
}

/// What became of an upload of chain entries.
enum Upload {
    Done,
    /// The entries from the first one on that names vault heads this device
    /// cannot send are still missing (ADR 0797).
    Part,
    /// The server lacks commits an entry names. It may have dropped those it
    /// had kept; a device it does not know has to prove itself first.
    Missing,
    /// `HeadsStale`: the vaults went on without an entry.
    Stale,
}

/// What [`RealClient::server_opens_with`] says.
pub(super) enum OpensWith {
    /// The master password this device knows.
    This,
    /// The one set at this time (Unix seconds).
    Other(u64),
    /// The server has other keys: the kit opens nothing there.
    Nothing,
    Unknown,
}

/// See [`kit_mark`].
pub(super) type KitMark = [u8; 64];

/// What the note of a kit login that this device has set holds: the password
/// envelope, and the chain entry that removed a device last (zeros without
/// one). Until then that device could put a value of its own there, so the
/// note does not outlive it, whoever removed it and wherever that was cut
/// off (ADR 0836).
pub(super) fn kit_mark(envelope: &Hash32, chain: &ChainState) -> KitMark {
    let left = chain.devices().filter_map(|d| d.inactive_from()).max();
    let entry = left.and_then(|seq| chain.entry_hash(seq));
    let mut mark = [0; 64];
    let (of_envelope, of_removal) = mark.split_at_mut(32);
    of_envelope.copy_from_slice(envelope);
    of_removal.copy_from_slice(entry.unwrap_or(&[0; 32]));
    mark
}

impl RealClient {
    pub(super) fn set_trust(&self, t: TrustState) {
        self.lock_inner().trust = t;
    }

    /// Takes the outcome of a server exchange into the status.
    pub(super) fn note_outcome<T>(&self, r: &ClientResult<T>) {
        let mut g = self.lock_inner();
        match r {
            Ok(_) => {
                g.connection = Connection::Online;
                g.trust = TrustState::Ok;
            }
            Err(e) => {
                if let Some(t) = trust_after(e) {
                    g.trust = t;
                    // Judged by what the server answered: it is there, also
                    // if this device could not reach it before (a restore).
                    g.connection = Connection::Online;
                }
                if matches!(e, ClientError::Offline | ClientError::Connection { .. }) {
                    g.connection = Connection::Offline;
                }
            }
        }
    }

    /// Notes whether the server gave no answer in this exchange. What follows
    /// at once need not wait for it a second time ([`Self::set_k_auth`]).
    /// Unlike the connection of the status, the event stream does not change it.
    pub(super) fn note_silence<T>(&self, r: &ClientResult<T>) {
        let silent = matches!(
            r,
            Err(ClientError::Offline | ClientError::Connection { .. })
        );
        self.lock_inner().silent = silent;
    }

    /// The account metadata as it is stored next to the chain.
    pub(super) fn saved_now(&self) -> ClientResult<persist::Saved> {
        self.with_account(|a| Ok(saved_of(a)))
    }

    pub(super) fn set_stored_head(&self, head: Option<ChainHead>) {
        let mut g = self.lock_inner();
        g.stored_head = head;
        g.unsaved_boot = Vec::new();
    }

    /// Whether the chain in memory is the one on disk.
    pub(super) fn chain_is_stored(&self) -> ClientResult<bool> {
        if self.storage.is_none() {
            return Ok(true);
        }
        let g = self.lock_inner();
        let a = g.account.as_ref().ok_or(ClientError::NoAccount)?;
        Ok(g.stored_head.as_ref() == Some(&a.chain.head()))
    }

    /// Logs in if there is no session. A server restored from a backup made
    /// before this device joined does not know it: it gets the missing chain
    /// entries first (`spec/protocol.md` §6.9, ADR 0122).
    pub(super) async fn login(&self) -> ClientResult<()> {
        let (api, server_id, device) = self.with_account(|a| {
            let d = a.device.clone().ok_or(ClientError::Locked)?;
            Ok((a.api.clone(), a.server_id, d))
        })?;
        if api.has_token() {
            return Ok(());
        }
        match api.login_device(&server_id, &device).await {
            Err(SyncError::Api { code, .. }) if code == "UnknownDevice" => {}
            r => return r.map_err(sync_err),
        }
        if let Err(e) = self.upload_missing(&api).await {
            if !restored::is_restoring(&e) {
                return Err(e);
            }
            // The entries cannot go alone. The server has kept them, and takes
            // the commits from the device they let in (ADR 0798).
            let (base, account) = self.with_account(|a| {
                let base = a.urls.first().cloned().unwrap_or_default();
                Ok((base, *a.chain.account_id()))
            })?;
            // Of its own, so that nothing else uses the enrolment token.
            let enroll = Api::new(&base, self.http.clone(), server_id);
            match enroll.login_kept(&server_id, &account, &device).await {
                Ok(()) => self.upload_missing(&enroll).await?,
                Err(SyncError::Api { code, .. }) if code == "BadSignature" => return Err(e),
                Err(e) => return Err(sync_err(e)),
            }
        }
        api.login_device(&server_id, &device)
            .await
            .map_err(sync_err)
    }

    /// The upload of [`Self::login`] by a device the server does not know,
    /// with the token `api` holds, if any.
    ///
    /// # Errors
    /// [`FORKED`] if the server went on without the entries; `Restoring` if
    /// they cannot go there now, or not without a token.
    pub(super) async fn upload_missing(&self, api: &Api) -> ClientResult<()> {
        let mut again = false;
        loop {
            let (local, id) = self.with_account(|a| Ok((a.chain.clone(), a.device_id)))?;
            let (server, ..) =
                Self::bootstrap_chain(api, local.account_id(), local.genesis_hash()).await?;
            if server.require_at_least(&local.head()).is_ok() {
                return Err(ClientError::UnknownDevice);
            }
            if local.require_at_least(&server.head()).is_err() {
                return Err(untrusted(UntrustedReason::ChainFork));
            }
            let known = server.is_active(&id) && api.has_token();
            match self.upload_chain(api, server.head_seq(), known).await? {
                Upload::Done => return Ok(()),
                Upload::Missing if api.has_token() && !again => again = true,
                // Sent twice, and not in the history of the server's vaults.
                Upload::Missing if again => return Err(FORKED),
                Upload::Part | Upload::Missing => return Err(restoring()),
                Upload::Stale => return Err(FORKED),
            }
        }
    }

    /// After an unlock with the master password that ended `Restoring`: if
    /// the server lost the entry of a kit or recovery login, it takes it
    /// back only with a token (SCR-14, ADR 0740). A device it does not know
    /// gets one with the kit login; `k_auth` fits if the password is still
    /// the one of the backup. Best effort: without it any device the server
    /// knows brings the entries back.
    ///
    /// The password of a device that joined with the recovery code is newer
    /// than the backup, but may be the same text: `password` is tried on the
    /// envelope the server has.
    pub(super) async fn restore_with_kit_login(
        &self,
        password: &SecretString,
        k_auth: &pr_crypto::SymmetricKey,
    ) {
        let _pass = self.sync_gate.enter().await;
        let waiting = self.lock_inner().trust == TrustState::Restoring;
        let Ok((api, base, server_id, account_id)) = self.with_account(|a| {
            let base = a.urls.first().cloned().unwrap_or_default();
            Ok((a.api.clone(), base, a.server_id, *a.chain.account_id()))
        }) else {
            return;
        };
        if !waiting || api.has_token() {
            return;
        }
        // Of its own, so that nothing else uses the enrolment token.
        let enroll = Api::new(&base, self.http.clone(), server_id);
        let Ok(server) = self.server_chain(&enroll).await else {
            return;
        };
        let Ok(same) = self.with_account(|a| Ok(a.pw_envelope == server.1)) else {
            return;
        };
        let k_auth = if same {
            pr_crypto::SymmetricKey::from_bytes(k_auth.as_bytes())
        } else {
            match self.open_server_envelope(&server, password).await {
                Ok(u) => u.k_auth,
                Err(_) => return,
            }
        };
        let login = enroll.login_emergency_kit(&account_id, k_auth.as_bytes());
        if login.await.is_ok() && self.upload_missing(&enroll).await.is_ok() {
            let _ = self.sync_in_gate().await;
        }
    }

    /// After a device login and before this device writes anything: tells the
    /// server the heads it has verified (`spec/protocol.md` §6.9, SCR-18,
    /// ADR 0765). `true` if the account is in the restore phase: it takes
    /// what it lost, up to these heads, and nothing new. Asked again until
    /// the server says that the phase is over.
    ///
    /// A server that has something else at one of these positions is not
    /// judged here: the pull that follows proves the fork.
    ///
    /// Also says anew whether this device [`Self::holds_back`]. If so, it
    /// states only what the server has: nobody has to wait for the rest, or
    /// to call this device lost (ADR 0838).
    pub(super) async fn state_heads(&self) -> ClientResult<bool> {
        self.state_heads_as(true).await
    }

    /// [`Self::state_heads`]. `shared: false`: with all this device has, so
    /// that the server takes the commits an entry names.
    async fn state_heads_as(&self, shared: bool) -> ClientResult<bool> {
        let given_up = shared && self.is_given_up().await?;
        let restoring = self.ask_phase(shared, given_up).await?;
        // Looked at again: another process may have noted it just now.
        let given_up = restoring && self.is_given_up().await?;
        self.lock_inner().given_up = given_up;
        Ok(restoring)
    }

    /// The note that the others went on without this device, unless the user
    /// has just decided for its line.
    async fn is_given_up(&self) -> ClientResult<bool> {
        match &self.storage {
            Some(s) if !self.lock_inner().line_counts => Ok(s.given_up().await?.is_some()),
            _ => Ok(false),
        }
    }

    async fn ask_phase(&self, shared: bool, given_up: bool) -> ClientResult<bool> {
        if !self.with_account(|a| Ok(a.api.heads_due()))? {
            return Ok(false);
        }
        self.take_stored_chain().await?;
        let Some((api, mut req)) = self.heads()? else {
            // The server says itself whether it takes a change.
            return Ok(false);
        };
        let owes = shared && self.owes_entries();
        if given_up || owes {
            let server = api.account().await.map_err(sync_err)?;
            // Somebody has to stay on the list as long as entries are owed.
            if !owes || self.waits_for_the_signer(&server)? {
                self.only_shared(&mut req, &server)?;
            }
        }
        match api.reconcile(&req).await {
            Err(SyncError::Api { status: 409, .. }) => Ok(true),
            r => {
                let r = r.map_err(sync_err)?;
                self.note_phase(r.as_ref()).await;
                Ok(r.is_some_and(|r| r.restoring))
            }
        }
    }

    /// The heads this device can vouch for. `None` if it does not know them
    /// all: a head stated too low would end the phase too early.
    pub(super) fn heads(&self) -> ClientResult<Option<(Arc<Api>, ReconcileRequest)>> {
        self.with_vaults(|v, a| {
            let mut vault_heads = BTreeMap::new();
            for personal in [false, true] {
                let (r, _, d) = v.side(personal);
                let Some(head) = d.known_head(r) else {
                    return Ok(None);
                };
                if let Some(h) = head {
                    vault_heads.insert(*r.state().vault_id(), h);
                }
            }
            let req = ReconcileRequest {
                chain_head: a.chain.head(),
                vault_heads: pr_format::VaultHeads(vault_heads),
                finish_without: None,
            };
            Ok(Some((a.api.clone(), req)))
        })
    }

    /// Another process that shares the store may have learned of chain
    /// entries this one has not seen, for example of a device added
    /// meanwhile. Its chain is taken over if it continues this one: stating
    /// the older head would let the server go on without them.
    pub(super) async fn take_stored_chain(&self) -> ClientResult<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let chain = self.with_account(|a| Ok(a.chain.clone()))?;
        if storage.stored_seq().await? <= Some(chain.head_seq()) {
            return Ok(());
        }
        let pages = storage.load_boot().await?;
        let Ok((next, pw, key)) = Self::chain_from_pages(&pages, chain.genesis_hash()) else {
            return Ok(());
        };
        if next.require_at_least(&chain.head()).is_err() || !anchored(&next, &pw, &key) {
            return Ok(());
        }
        let head = next.head();
        self.with_account(|a| {
            a.chain = next;
            a.pw_envelope = pw;
            a.key_envelope = key;
            Ok(())
        })?;
        self.set_stored_head(Some(head));
        Ok(())
    }

    /// Brings the verified chain to the server's head, or the server to
    /// this device's, and the copy on disk to both.
    pub(super) async fn refresh_account_chain(&self) -> ClientResult<()> {
        self.take_stored_chain().await?;
        self.lock_inner().owes_entries = false;
        let mut again = false;
        for _ in 0..4 {
            let (api, chain) = self.with_account(|a| Ok((a.api.clone(), a.chain.clone())))?;
            match pr_sync::refresh_chain(&api, &chain).await {
                Ok(next) => return self.take_chain(next).await,
                Err(SyncError::ServerChainBehind { seq }) => {
                    match self.upload_chain(&api, seq, true).await? {
                        Upload::Done => {}
                        Upload::Missing if !again => again = true,
                        Upload::Missing | Upload::Stale => return Err(FORKED),
                        Upload::Part => {
                            self.lock_inner().owes_entries = true;
                            return Ok(());
                        }
                    }
                }
                Err(e) => return Err(sync_err(e)),
            }
        }
        Err(ClientError::Server {
            code: "ChainConflict".to_owned(),
        })
    }

    /// Takes a verified chain over with the envelopes current at its head,
    /// on disk first: a commit that needs the new chain is stored only
    /// after it, so an offline start can always verify what it finds.
    pub(super) async fn take_chain(&self, next: ChainState) -> ClientResult<()> {
        let current = self.with_account(|a| Ok(a.chain.head()))?;
        if next.head() == current && self.chain_is_stored()? {
            return Ok(());
        }
        self.fetch_chain(&next).await
    }

    /// [`Self::take_chain`] without the shortcut for a chain that is there
    /// already: the server's chain, which must contain `next`, and the
    /// envelopes it names. Needs no session.
    pub(super) async fn fetch_chain(&self, next: &ChainState) -> ClientResult<()> {
        let api = self.with_account(|a| Ok(a.api.clone()))?;
        let mut tries = 0;
        let (chain, pw, key, pages) = loop {
            let b = Self::bootstrap_chain(&api, next.account_id(), next.genesis_hash()).await?;
            b.0.require_at_least(&next.head())
                .map_err(|_| untrusted(UntrustedReason::Rollback))?;
            if anchored(&b.0, &b.1, &b.2) {
                break b;
            }
            // The chain may have grown between two pages.
            tries += 1;
            if tries == 3 {
                return Err(untrusted(UntrustedReason::EnvelopeNotAnchored));
            }
        };
        // Commits only the memory holds so far count as well.
        if self.with_vaults(|_, _| Ok(())).is_ok() {
            let _ = self.flush(false).await;
            let _ = self.flush(true).await;
        }
        let (local, own, branch) =
            self.with_account(|a| Ok((a.chain.clone(), a.device_id, a.branch.clone())))?;
        if let Some(why) = self.cuts_off(&local, &chain, &own, branch).await? {
            return Err(untrusted(why));
        }
        let head = chain.head();
        let mut stored = true;
        if let Some(storage) = &self.storage {
            let mut more = Vec::new();
            if !Self::can_follow(storage, &chain, self.held_epoch().await?).await? {
                // The own grant goes to the disk with the chain that needs
                // it (ADR 0803). Without a session nobody gives it out: then
                // the disk keeps the chain it has.
                stored = api.has_token();
                if stored && let Some(g) = api.grants().await.map_err(sync_err)?.grant {
                    more.extend(persist::Storage::grant_op(&chain, &g)?);
                }
            }
            if stored {
                let mut saved = self.saved_now()?;
                saved.head_seq = head.seq;
                saved.head_hash = head.entry_hash;
                storage.save_chain(&saved, &pages, more).await?;
            }
        }
        self.with_account(|a| {
            a.chain = chain;
            a.pw_envelope = pw;
            a.key_envelope = key;
            Ok(())
        })?;
        if stored {
            self.set_stored_head(Some(head));
        }
        Ok(())
    }

    /// The epoch of the keys this device has taken over.
    async fn held_epoch(&self) -> ClientResult<u32> {
        match (self.with_vaults(|v, _| Ok(v.urk_epoch)), &self.storage) {
            (Ok(epoch), _) => Ok(epoch),
            (_, Some(storage)) => storage.held_epoch().await,
            (_, None) => self.with_account(|a| Ok(a.chain.epoch())),
        }
    }

    /// Whether a device with the keys of `held` has what it takes to follow
    /// `chain` to its epoch, whatever the server answers: the keys, its grant
    /// or the record of its own rotation.
    pub(super) async fn can_follow(
        storage: &persist::Storage,
        chain: &ChainState,
        held: u32,
    ) -> ClientResult<bool> {
        Ok(chain.epoch() <= held
            || storage.load_grant(chain).await?.is_some()
            || storage
                .load_rekey_pending()
                .await?
                .iter()
                .any(|p| p.epoch_in(chain) == Some(chain.epoch())))
    }

    /// Before this device extends the chain: no sync runs until the pass is
    /// dropped, and [`Self::own_ready`].
    pub(super) async fn begin_own(&self) -> ClientResult<(Pass<'_>, Arc<Api>)> {
        let pass = self.sync_gate.enter().await;
        Ok((pass, self.own_ready().await?))
    }

    /// For a caller in the gate that is about to extend the chain: there is
    /// a session, and the stored chain is the current one.
    pub(super) async fn own_ready(&self) -> ClientResult<Arc<Api>> {
        let api = self.ensure_session().await?;
        if !self.chain_is_stored()? {
            let chain = self.with_account(|a| Ok(a.chain.clone()))?;
            let epoch = chain.epoch();
            self.take_chain(chain).await?;
            // The caller may hold keys of the epoch it has just opened.
            if self.with_account(|a| Ok(a.chain.epoch()))? != epoch {
                return Err(ClientError::Server {
                    code: "ChainConflict".to_owned(),
                });
            }
        }
        Ok(api)
    }

    /// The bootstrap pages with `entries` this device is about to send, for
    /// [`Self::take_own`]: made first, so that only the write can still fail
    /// once the server has accepted them. Empty without storage.
    pub(super) async fn own_pages(
        &self,
        next: &ChainState,
        entries: Vec<SignedChainEntry>,
        edit: impl FnOnce(&mut BootstrapResponse),
    ) -> ClientResult<Vec<Vec<u8>>> {
        match &self.storage {
            Some(s) => with_own_page(s.load_boot().await?, next, entries, edit),
            None => Ok(Vec::new()),
        }
    }

    /// Takes over entries of this device that the server accepted, with the
    /// password envelope if they replaced it. They are on disk before the
    /// change is reported as done: a server restored right afterwards gets
    /// them back from here, and a restart does not go back behind them
    /// (`spec/protocol.md` §6.9, ADR 0725). If the disk refuses them, the
    /// caller reports that, and they stay in memory for such a server.
    pub(super) async fn take_own(
        &self,
        next: ChainState,
        pw: Option<PwEnvelope>,
        pages: &[Vec<u8>],
    ) -> ClientResult<()> {
        let head = next.head();
        self.with_account(|a| {
            a.chain = next;
            if let Some(pw) = pw {
                a.pw_envelope = pw;
            }
            Ok(())
        })?;
        if let Some(storage) = &self.storage {
            let saved = storage
                .save_chain(&self.saved_now()?, pages, Vec::new())
                .await;
            if saved.is_err() {
                pages.clone_into(&mut self.lock_inner().unsaved_boot);
            }
            saved?;
            self.set_stored_head(Some(head));
        }
        Ok(())
    }

    /// Re-uploads the chain entries after `server_seq`, a position the
    /// caller has checked to be an ancestor of the local head
    /// (`spec/protocol.md` §6.9). Another device may be doing the same: a
    /// `ChainConflict` is no error, the caller looks again.
    ///
    /// An entry that ends the signing power of devices goes there only with
    /// the commits up to the vault heads it names (ADR 0797). `known`: `api`
    /// has a session of this device, not an enrolment token or nothing.
    ///
    /// # Errors
    /// [`FORKED`] if the vaults on the server went on differently, or the
    /// server lacks such commits for good.
    async fn upload_chain(&self, api: &Api, server_seq: u64, known: bool) -> ClientResult<Upload> {
        self.set_trust(TrustState::ServerBehind);
        let (ends, added) = self.with_account(|a| {
            let mut missing = a.chain.events().iter().filter(|e| e.seq > server_seq);
            let ends = missing
                .clone()
                .any(|e| matches!(e.kind, "device_revoke" | "rotation_begin"));
            let added = missing
                .find(|e| e.subject == Some(a.device_id))
                .map(|e| e.seq);
            Ok((ends, added))
        })?;
        if ends && known && self.vaults_forked(api).await? {
            return Err(FORKED);
        }
        let storage = self.storage.as_ref().ok_or_else(restoring)?;
        let chain = self.with_account(|a| Ok(a.chain.clone()))?;
        let rotates = chain.last_identity_rotate() > Some(server_seq);
        if rotates && !Self::can_follow(storage, &chain, self.held_epoch().await?).await? {
            // The server would forget the grant with which this device
            // could still follow, and take nothing from it any more. One
            // that has the keys brings the rotation back (ADR 0803), but not
            // the grant: with or without a restore phase, waiting gives this
            // device nothing. Only the export is left (ADR 0833).
            return Err(self.keys_missing(chain.epoch()).await);
        }
        let mut entries = Vec::new();
        let mut last = None;
        let mut boot = self.lock_inner().unsaved_boot.clone();
        if boot.is_empty() || self.chain_is_stored()? {
            boot = storage.load_boot().await?;
        }
        for bytes in boot {
            let page = BootstrapResponse::decode(&bytes).map_err(internal)?;
            entries.extend(
                page.chain
                    .iter()
                    .filter(|e| e.entry().seq > server_seq)
                    .cloned(),
            );
            last = Some(page);
        }
        // Only a copy that reaches the head of the chain can be sent.
        let complete = entries.last().is_some_and(|e| {
            chain.entry_hash(e.entry().seq) == Some(&pr_crypto::h(e.hash_input()))
                && e.entry().seq == chain.head_seq()
        });
        let (Some(last), true) = (last, complete) else {
            return Err(restoring());
        };
        let mut end = Upload::Done;
        // Without a session nobody can compare the vaults first: the entry
        // that lets this device log in goes alone, the rest follows then.
        if ends
            && !known
            && let Some(own) = added
        {
            let n = entries.partition_point(|e| e.entry().seq <= own);
            let (pw, key) = (&last.pw_envelope, &last.key_envelope);
            let first = entries.get(..n).unwrap_or_default().to_vec();
            if n <= pr_format::limits::MAX_PAGE
                && restore_request(first, pw, key, last.recovery_envelope.as_ref()).is_some()
            {
                entries.truncate(n);
            }
        }
        if ends && api.has_token() {
            if known {
                // In the restore phase the server takes only stated commits.
                if self.heads()?.is_none() {
                    return Err(restoring());
                }
                self.state_heads_as(false).await?;
            }
            let n = self.send_named_commits(api, &entries, known).await?;
            if n < entries.len() {
                // Outside the phase this is a fork: `check_owes_nothing`.
                entries.truncate(n);
                end = Upload::Part;
            }
        }
        while !entries.is_empty() {
            // As many entries as one upload takes, never a split rotation
            // pair, and only entries whose envelopes are still the current
            // ones (an older envelope is gone).
            let mut n = entries.len().min(pr_format::limits::MAX_PAGE);
            let req = loop {
                if n == 0 && matches!(end, Upload::Part) {
                    return Ok(end);
                }
                if n == 0 {
                    return Err(restoring());
                }
                if let Some(r) = restore_request(
                    entries[..n].to_vec(),
                    &last.pw_envelope,
                    &last.key_envelope,
                    last.recovery_envelope.as_ref(),
                ) {
                    break r;
                }
                n -= 1;
            };
            if req.pw_envelope.is_some() {
                // The server drops the kit login's verifier with this
                // upload; the next unlock with the password sets it again.
                storage.note_k_auth(None).await?;
            }
            match api.restore_upload(&req).await {
                Ok(_) => {}
                Err(SyncError::Api { code, .. }) if code == "HeadsStale" => {
                    return Ok(Upload::Stale);
                }
                Err(SyncError::Api { code, .. }) if code == RESTORING => {
                    return Ok(Upload::Missing);
                }
                Err(SyncError::Api { status: 409, .. }) => return Ok(Upload::Done),
                // The entry of a kit or recovery login, without a session.
                Err(SyncError::Api { code, .. }) if code == "Forbidden" => {
                    return Err(restoring());
                }
                Err(e) => return Err(sync_err(e)),
            }
            entries.drain(..n);
        }
        api.ask_heads_again();
        Ok(end)
    }

    /// Whether the server's history of a vault is another one than this
    /// device's, as far as this device can tell. Needs a session.
    async fn vaults_forked(&self, api: &Api) -> ClientResult<bool> {
        for personal in [false, true] {
            let (vault_id, head) = self.with_vaults(|v, _| {
                let (r, _, _) = v.side(personal);
                Ok((*r.state().vault_id(), r.state().head().cloned()))
            })?;
            let Some(head) = head else {
                continue;
            };
            let page = api.commits_limited(&vault_id, Some(head.counter), Some(1));
            let page = match page.await {
                Ok(p) => p,
                Err(SyncError::Api { status: 404, .. }) => continue,
                Err(SyncError::Api { code, .. }) if code == "SnapshotRequired" => continue,
                Err(e) => return Err(sync_err(e)),
            };
            let forked = if page.head.counter <= head.counter {
                self.with_vaults(|v, _| {
                    let (r, _, _) = v.side(personal);
                    let ours = r.commit_hash_at(page.head.counter);
                    Ok(ours.is_some_and(|h| h != page.head.commit_hash))
                })?
            } else {
                let next = page.commits.first();
                next.is_some_and(|c| c.content.value().parent_hash != head.commit_hash)
            };
            if forked {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whenever the master password has opened the password envelope with the
    /// hash `envelope`: sets the verifier of the emergency-kit login, unless
    /// this device has done so and knows of no reason to repeat it: a restore
    /// upload drops it (ADR 0122), an older version let a late device
    /// overwrite it (ADR 0818), and a device removed since may have put one of
    /// its own there (ADR 0836). A device that does not fit the server may not
    /// hear that the value is gone, so it always sets it. Best effort,
    /// repeated the next time.
    pub(super) async fn renew_k_auth(&self, k_auth: &pr_crypto::SymmetricKey, envelope: &Hash32) {
        if !self.fits_server() || !self.k_auth_noted(envelope).await {
            let _ = self.set_k_auth(k_auth, envelope).await;
        }
    }

    /// Whether this device has set the kit login for the password of this
    /// envelope since the last device was removed. A device that is still
    /// active can have changed it all the same (ADR 0836).
    pub(super) async fn k_auth_noted(&self, envelope: &Hash32) -> bool {
        let Ok(mark) = self.with_account(|a| Ok(kit_mark(envelope, &a.chain))) else {
            return false;
        };
        match &self.storage {
            Some(s) => s.k_auth_noted(&mark).await.unwrap_or(false),
            None => self.lock_inner().k_auth_set == Some(mark),
        }
    }

    /// Sets the verifier of the emergency-kit login, only for the envelope
    /// the server has now. `k_auth` has to come from opening exactly that
    /// envelope: it follows from the same root as the key that opened it, so
    /// all honest devices send the same one. That is why a device that has
    /// forked may do it, and perhaps nobody else is left (ADR 0818). The
    /// request names the envelope, so that the server refuses the value if
    /// another envelope arrives meanwhile (SCR-23). `Offline` at once if the
    /// sync just before got no answer.
    pub(super) async fn set_k_auth(
        &self,
        k_auth: &pr_crypto::SymmetricKey,
        envelope: &Hash32,
    ) -> ClientResult<()> {
        let api = self.with_account(|a| Ok(a.api.clone()))?;
        if !api.has_token() || self.lock_inner().silent {
            return Err(ClientError::Offline);
        }
        let server = self.server_chain(&api).await?.0;
        let r = if server.pw_envelope_hash() == envelope {
            api.put_k_auth(k_auth.as_bytes(), envelope).await
        } else {
            Err(SyncError::Api {
                status: 409,
                code: "ChainConflict".to_owned(),
            })
        };
        let known = match &r {
            Ok(()) => Some(kit_mark(envelope, &server)),
            Err(SyncError::Api { status: 409, .. }) => None,
            Err(_) => return r.map_err(sync_err),
        };
        self.note_k_auth(known.as_ref()).await;
        r.map_err(sync_err)
    }

    /// Notes for what the kit login's verifier is set ([`kit_mark`]).
    /// `None`: it has to be set again when the password is typed next.
    pub(super) async fn note_k_auth(&self, mark: Option<&KitMark>) {
        match &self.storage {
            Some(s) => drop(s.note_k_auth(mark).await),
            None => self.lock_inner().k_auth_set = mark.copied(),
        }
    }

    /// Which password opens the account with the kit of this device, whose
    /// chain names the password envelope `envelope`, as far as the server
    /// answers.
    pub(super) async fn server_opens_with(&self, envelope: &Hash32) -> OpensWith {
        if self.lock_inner().silent {
            return OpensWith::Unknown;
        }
        let Ok(api) = self.with_account(|a| Ok(a.api.clone())) else {
            return OpensWith::Unknown;
        };
        let Ok((server, ..)) = self.server_chain(&api).await else {
            return OpensWith::Unknown;
        };
        let same_keys =
            self.with_account(|a| Ok(a.chain.key_envelope_hash() == server.key_envelope_hash()));
        if server.pw_envelope_hash() == envelope {
            OpensWith::This
        } else if same_keys == Ok(true) {
            // The Account Secret Key changes only with the keys.
            let set = super::recovery::password_change(&server);
            let first = || server.events().first().cloned();
            OpensWith::Other(set.or_else(first).map_or(0, |e| e.time))
        } else {
            OpensWith::Nothing
        }
    }

    /// Whether nothing says that this device and the server have gone
    /// different ways, or that this device lacks the account's keys.
    pub(super) fn fits_server(&self) -> bool {
        matches!(
            self.lock_inner().trust,
            TrustState::Ok | TrustState::ServerBehind | TrustState::Restoring
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test")]
    use super::*;
    use pr_account::{NewAccount, NewAccountInput};
    use pr_format::RecoveryUpdateRequest;

    fn account() -> NewAccount {
        let kdf = pr_crypto::KdfParams::DEFAULT;
        let key = pr_crypto::SymmetricKey::generate().unwrap();
        let pw = pr_account::DerivedPassword::new([1; 32], &kdf, key);
        pr_account::new_account(NewAccountInput {
            device: pr_account::DeviceKeys::generate().unwrap(),
            device_name: "a".into(),
            platform: "cli".into(),
            password: &pw,
            kdf,
            time: 1,
        })
        .unwrap()
    }

    fn grow(a: &NewAccount, on: &ChainState) -> (RecoveryUpdateRequest, ChainState) {
        let code = pr_account::RecoveryCode::generate().unwrap();
        pr_account::set_recovery(on, a.device.signer(), &a.urk, &code, 2, &Composite).unwrap()
    }

    fn boot(a: &NewAccount, c: &ChainState) -> Boot {
        let (pw, key) = (a.pw_envelope.clone(), a.key_envelope.clone());
        (c.clone(), pw, key, Vec::new())
    }

    fn outcome(s: ClientResult<Start>) -> (u64, bool, TrustState) {
        let s = s.ok().unwrap();
        (s.boot.0.head_seq(), s.from_server, s.trust)
    }

    /// `spec/protocol.md` §5.5 and §6.9 at a start (M3, M4, M11).
    #[test]
    fn the_start_never_goes_back_and_never_takes_a_fork() {
        let a = account();
        let c0 = a.state.clone();
        let (_, c1) = grow(&a, &c0);
        let (_, c2) = grow(&a, &c1);
        let (_, fork1) = grow(&a, &c0);
        let (_, fork2) = grow(&a, &fork1);
        let (_, fork3) = grow(&a, &fork2);
        let b = |c: &ChainState| boot(&a, c);
        let pin = c1.head();

        // The server is current or ahead.
        let r = choose(Some(b(&c1)), Ok(b(&c2)), &pin);
        assert_eq!(outcome(r), (2, true, TrustState::Ok));
        // Behind: the local chain stays.
        let r = choose(Some(b(&c1)), Ok(b(&c0)), &pin);
        assert_eq!(outcome(r), (1, false, TrustState::ServerBehind));
        // A fork, shorter, equally long or longer.
        let forked = TrustState::ServerUntrusted {
            reason: UntrustedReason::ChainFork,
        };
        // The last two contain the pinned head, but not the local one.
        let (_, late2) = grow(&a, &c1);
        let (_, late3) = grow(&a, &late2);
        for f in [&fork1, &fork2, &fork3, &late2, &late3] {
            let r = choose(Some(b(&c2)), Ok(b(f)), &pin);
            assert_eq!(outcome(r), (2, false, forked));
        }
        // Without a local copy only a chain that reaches the pin will do.
        let rollback = untrusted(UntrustedReason::Rollback);
        for s in [&c0, &fork1, &fork3] {
            assert_eq!(choose(None, Ok(b(s)), &pin).err(), Some(rollback.clone()));
            // A copy that ends below the pin is none.
            let r = choose(Some(b(&c0)), Ok(b(s)), &pin);
            assert_eq!(r.err(), Some(rollback.clone()));
        }
        assert_eq!(
            outcome(choose(None, Ok(b(&c1)), &pin)),
            (1, true, TrustState::Ok)
        );
        // No answer, or one that does not verify.
        let r = choose(Some(b(&c1)), Err(ClientError::Offline), &pin);
        assert_eq!(outcome(r), (1, false, TrustState::Ok));
        let r = choose(Some(b(&c0)), Err(ClientError::Offline), &pin);
        assert_eq!(r.err(), Some(ClientError::Offline));
        // Envelopes the chain does not name are not taken over.
        let other = account();
        let mut wrong = b(&c2);
        wrong.1 = other.pw_envelope.clone();
        let r = choose(Some(b(&c1)), Ok(wrong), &pin);
        let reason = UntrustedReason::EnvelopeNotAnchored;
        assert_eq!(
            outcome(r),
            (1, false, TrustState::ServerUntrusted { reason })
        );
    }

    /// A server that signs its answers and has one bootstrap page to give.
    struct OnePage {
        key: pr_crypto::SigningKey,
        page: std::sync::Mutex<Vec<u8>>,
    }

    impl pr_sync::Http for OnePage {
        fn send(
            &self,
            req: pr_sync::HttpReq,
        ) -> pr_sync::SyncFuture<'_, Result<pr_sync::HttpResp, SyncError>> {
            let public = self.key.verifying_key().as_bytes().to_vec();
            let body = if req.url.ends_with("/v1/server") {
                pr_format::ServerInfoResponse {
                    server_id: pr_crypto::h(&public),
                    srv_sig_pub: public.as_slice().try_into().unwrap(),
                    version: "test".into(),
                    min_client: "0".into(),
                    capabilities: vec![],
                    limits: pr_format::ServerLimits {
                        max_item_plaintext_bytes: 1,
                        max_commit_records: 1,
                        max_commit_bytes: 1,
                        max_attachment_bytes: 1,
                        max_request_bytes: 1,
                        blob_chunk_bytes: 1,
                        max_chain_entries: 1,
                        max_page_entries: 1,
                    },
                }
                .encode()
                .unwrap()
            } else {
                self.page.lock().unwrap().clone()
            };
            let nonce = req.headers.iter().find(|(k, _)| k == "passreach-nonce");
            let nonce = pr_sync::b64url_decode(&nonce.unwrap().1).unwrap();
            let input = pr_format::ServerResponseSigInput {
                method: pr_format::HttpMethod::Get,
                target: req.url.trim_start_matches("http://srv").to_owned(),
                request_body_hash: pr_crypto::h(&req.body),
                status: 200,
                response_body_hash: pr_crypto::h(&body),
                nonce: nonce.try_into().unwrap(),
            };
            let label = pr_crypto::labels::SERVER_RESPONSE;
            let sig = self.key.sign(label, &input.encode().unwrap()).unwrap();
            let server_sig = Some(pr_sync::b64url(&sig));
            Box::pin(async move {
                Ok(pr_sync::HttpResp {
                    status: 200,
                    body,
                    server_sig,
                })
            })
        }
    }

    /// `take_chain` asks for the envelopes again after the chain was
    /// verified: an answer that ends below that chain or brings envelopes it
    /// does not name changes nothing, in memory and on disk.
    #[tokio::test]
    async fn a_chain_is_taken_over_only_with_its_own_envelopes() {
        let a = account();
        let (r1, c1) = grow(&a, &a.state);
        let (r2, c2) = grow(&a, &c1);
        let entries = [a.genesis.clone(), r1.entry, r2.entry];
        let page = |n: usize, pw: &PwEnvelope, key: &KeyEnvelope| {
            BootstrapResponse {
                chain: entries[..n].to_vec(),
                pw_envelope: pw.clone(),
                key_envelope: key.clone(),
                head_seq: n as u64 - 1,
                recovery_envelope: None,
            }
            .encode()
            .unwrap()
        };
        let http = Arc::new(OnePage {
            key: pr_crypto::SigningKey::generate().unwrap(),
            page: std::sync::Mutex::new(Vec::new()),
        });
        let server_id = pr_crypto::h(http.key.verifying_key().as_bytes());
        let store = Arc::new(pr_store::MemoryStore::new());
        let platform = Arc::new(crate::platform::FixedPlatform::new(1_000, 1));
        let client = RealClient::with_storage(http.clone(), store, platform);
        client.lock_inner().account = Some(super::super::AccountState {
            api: Arc::new(Api::new("http://srv", http.clone(), server_id)),
            urls: vec!["http://srv".to_owned()],
            server_id,
            device_id: a.device.device_id,
            device: None,
            sealed_device: None,
            chain: a.state.clone(),
            ask: pr_account::AccountSecretKey::from_bytes(a.ask.expose()),
            pw_envelope: a.pw_envelope.clone(),
            key_envelope: a.key_envelope.clone(),
            vaults: None,
            last_sync: None,
            branch: None,
        });
        let other = account();
        let refused = [
            (page(2, &a.pw_envelope, &a.key_envelope), "Rollback"),
            (page(3, &other.pw_envelope, &a.key_envelope), "Envelope"),
            (page(3, &a.pw_envelope, &other.key_envelope), "Envelope"),
        ];
        for (bytes, why) in refused {
            *http.page.lock().unwrap() = bytes;
            let reason = match why {
                "Rollback" => UntrustedReason::Rollback,
                _ => UntrustedReason::EnvelopeNotAnchored,
            };
            let r = client.take_chain(c2.clone()).await;
            assert_eq!(r, Err(untrusted(reason)));
            let seq = client.with_account(|a| Ok(a.chain.head_seq()));
            assert_eq!(seq, Ok(0));
            let storage = client.storage.as_ref().unwrap();
            assert!(storage.load_boot().await.unwrap().is_empty());
        }
        *http.page.lock().unwrap() = page(3, &a.pw_envelope, &a.key_envelope);
        client.take_chain(c2.clone()).await.unwrap();
        let head = client.with_account(|a| Ok(a.chain.head()));
        assert_eq!(head, Ok(c2.head()));
        let stored = client.storage.as_ref().unwrap().load_boot().await.unwrap();
        assert_eq!(stored.len(), 1);
    }

    /// An upload carries exactly the envelopes its latest entries name, and
    /// is not built with an envelope that has been replaced since.
    #[test]
    fn a_restore_upload_carries_the_envelopes_its_entries_name() {
        let a = account();
        let (r1, c1) = grow(&a, &a.state);
        let (r2, _) = grow(&a, &c1);
        let entries = [r1.entry.clone(), r2.entry.clone()];
        let build = |n: usize, rec| {
            restore_request(entries[..n].to_vec(), &a.pw_envelope, &a.key_envelope, rec)
        };
        let req = build(2, Some(&r2.recovery_envelope)).unwrap();
        assert!(req.pw_envelope.is_none() && req.key_envelope.is_none());
        assert!(req.recovery_envelope.is_some());
        assert!(build(2, None).is_none());
        assert!(build(1, Some(&r2.recovery_envelope)).is_none());
    }

    /// The keys were rotated twice, and only the first rotation can go to the
    /// server: its envelopes are gone. The cut must not go through the pair,
    /// or the device refuses its own upload at every sync.
    #[test]
    fn a_restore_upload_never_ends_within_a_rotation() {
        let a = account();
        let (r1, c1) = grow(&a, &a.state);
        let kdf = pr_crypto::KdfParams::DEFAULT;
        let key = pr_crypto::SymmetricKey::generate().unwrap();
        let input = pr_account::RekeyInput {
            state: &c1,
            signer: a.device.signer(),
            current_ik: &a.identity_sig,
            old_ask: &a.ask,
            roots: &a.roots,
            remaining: vec![a.device.device_id],
            vault_heads: pr_format::VaultHeads::default(),
            password: &pr_account::DerivedPassword::new([2; 32], &kdf, key),
            kdf,
            envelope_version: 2,
            time: 3,
        };
        let new = pr_account::prepare_rekey(input, &Composite)
            .unwrap()
            .request;
        let entries = [r1.entry, new.rotation_begin, new.identity_rotate];
        let build = |n: usize, pw, key| {
            let rec = Some(&r1.recovery_envelope);
            restore_request(entries[..n].to_vec(), pw, key, rec).is_some()
        };
        assert!(build(3, &new.pw_envelope, &new.key_envelope));
        let newer = account();
        for (n, fits) in [(3, false), (2, false), (1, true)] {
            assert_eq!(
                build(n, &newer.pw_envelope, &newer.key_envelope),
                fits,
                "{n}"
            );
        }
    }
}
