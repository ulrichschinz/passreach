// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! After the server was restored from a backup (`spec/protocol.md` §6.9,
//! SCR-20, ADR 0775 and 0776).
//!
//! The restore phase: which devices the server still waits for, and the
//! person who ends it. The server cannot know a device that was added after
//! the backup; only a person can.
//!
//! A device the others went on without: [`RealClient::reanchor_impl`] joins
//! their state and brings along what only this device has. What changed here
//! since the last commit both sides know is laid on the server's items like
//! any unsent change, with the content both know as the base, so the merge
//! is the one of every other sync. Nothing here changes before the server's
//! side is verified completely, and then in one write.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use pr_account::{ChainState, Composite, Unlocked, Urk};
use pr_format::{CommitsResponse, Id16, ReconcileResponse, Wire};
use pr_store::{StoreOp, Table};
use pr_sync::Api;
use pr_vault::{Keyring, OutboxEntry, RecordContent, Replica};

use super::chainstate::{self, Boot, anchored, restoring, untrusted};
use super::{
    RealClient, Vaults, branch, derive_password, edits, internal, keys, mend, now_secs, outbox,
    persist, reupload, sync_err,
};
use crate::*;

/// Rounds of losing against a change made meanwhile before giving up.
const MAX_ROUNDS: usize = 5;

/// What the reason begins with if the restore phase is over and this device
/// has no way on: it knows of keys nobody brought back ([`super::message_of`]
/// knows it by it, like the next one).
pub(super) const KEYS_GONE: &str = "the account goes on without the newest keys";

/// What the reason begins with if the end of the restore phase was not
/// confirmed, but this device has already sent what it had kept to itself.
pub(super) const MAYBE_SENT: &str =
    "not confirmed, but changes of this device may be on the server";

/// While it lives, the line of this device counts although it still has the
/// note that the others went on without it. Ends also if the call is dropped.
struct LineCounts<'a>(&'a RealClient);

impl<'a> LineCounts<'a> {
    fn begin(client: &'a RealClient) -> Self {
        let mut g = client.lock_inner();
        (g.line_counts, g.sent_again) = (true, false);
        drop(g);
        Self(client)
    }
}

impl Drop for LineCounts<'_> {
    fn drop(&mut self) {
        self.0.lock_inner().line_counts = false;
    }
}

/// The server's side of one vault, verified from its first commit.
struct Side {
    replica: Replica,
    pages: Vec<CommitsResponse>,
}

/// The newest counter at which both have the same commit.
fn fork_of(a: &Replica, b: &Replica) -> Option<u64> {
    let top = a.state().head()?.counter.min(b.state().head()?.counter);
    (0..=top)
        .rev()
        .find(|c| a.commit_hash_at(*c).is_some() && a.commit_hash_at(*c) == b.commit_hash_at(*c))
}

/// What this device has and the server's branch (`server`) does not: every
/// item changed by a commit after `fork` or by an unsent change, with the
/// revision both sides know as its base. `pages` are the local commits. Of an
/// item that is damaged here the last readable revision counts.
///
/// An item nobody can read on the server's branch comes along unchanged, if
/// this device still can: the server gives only the newest revisions, and the
/// older ones go from the disk with the old branch (ADR 0795).
fn own_changes(
    r: &Replica,
    pages: &[CommitsResponse],
    fork: Option<u64>,
    server: &Replica,
) -> Vec<OutboxEntry> {
    let mut base: BTreeMap<Id16, u64> = BTreeMap::new();
    let mut changed: BTreeSet<Id16> = r.pending().map(|(id, _)| *id).collect();
    for c in pages.iter().flat_map(|p| &p.commits) {
        let c = c.content.value();
        let common = fork.is_some_and(|f| c.counter <= f);
        for op in &c.ops {
            if common {
                let at = base.entry(op.item_id).or_insert(op.revision);
                *at = op.revision.max(*at);
            } else {
                changed.insert(op.item_id);
            }
        }
    }
    let unread = |id: &Id16| server.unreadable_by(id).is_some() && server.usable_body(id).is_none();
    changed.extend(server.unreadable().map(|(id, _)| *id).filter(unread));
    let mut out = Vec::new();
    for item_id in changed {
        let usable = || {
            let body = r.usable_body(&item_id)?.clone();
            Some(RecordContent::Item(Box::new(body)))
        };
        let Some(content) = r.current(&item_id).cloned().or_else(usable) else {
            continue;
        };
        let base_revision = base.get(&item_id).copied();
        if base_revision.is_none() && content.body().is_none() {
            // Created and deleted here: the others never saw it.
            continue;
        }
        let kept = || r.item(&item_id).into_iter().flat_map(|i| i.history());
        // Nothing new was written here since the fork: at most a repair or a
        // re-encryption waits.
        let newest = kept().last().map(|(n, _)| n);
        let same = r
            .outbox_entry(&item_id)
            .is_none_or(|e| e.base.as_ref() == Some(&e.content));
        let unchanged = same && content.body().is_some() && newest <= base_revision;
        if let (true, Some(newest)) = (unchanged, newest) {
            if unread(&item_id) {
                out.push(OutboxEntry {
                    item_id,
                    // Whoever can read or has repaired it wins.
                    base_revision: Some(newest),
                    base: Some(content.clone()),
                    content,
                    reseal_to: None,
                    seen: None,
                    lineage: Vec::new(),
                });
            }
            continue;
        }
        let known = base_revision.and_then(|rev| {
            let (_, body) = kept().find(|(n, _)| *n == rev)?;
            Some(RecordContent::Item(Box::new(body.clone())))
        });
        out.push(OutboxEntry {
            item_id,
            base_revision,
            base: known,
            content,
            reseal_to: None,
            seen: None,
            lineage: Vec::new(),
        });
    }
    out
}

/// The devices `own` knows as removed that have signed an entry of `server`
/// after the last one both have, with every device they let in there
/// (`spec/protocol.md` §6.9). Removing them there does not undo that.
fn signed_by_removed(own: &ChainState, server: &ChainState) -> Option<ReanchorBlock> {
    let mut names = BTreeSet::new();
    let mut let_in = BTreeSet::new();
    let mut friends = BTreeSet::new();
    for e in server.events() {
        if own.entry_hash(e.seq) == server.entry_hash(e.seq) {
            continue;
        }
        let Some(signer) = e.signer else {
            continue;
        };
        let removed = own.device(&signer).filter(|d| !d.is_active());
        if let Some(d) = removed {
            names.insert(d.name.clone());
        }
        if (removed.is_some() || friends.contains(&signer))
            && e.kind == "device_add"
            && let Some(d) = e.subject.and_then(|id| server.device(&id))
        {
            friends.insert(d.cert.device_id);
            let_in.insert(d.name.clone());
        }
    }
    (!names.is_empty()).then(|| ReanchorBlock::WrittenByRemoved {
        names: names.into_iter().collect(),
        let_in: let_in.into_iter().collect(),
    })
}

impl RealClient {
    /// Keeps what the server said about the restore phase and its verifiers.
    pub(super) async fn note_phase(&self, r: Option<&ReconcileResponse>) {
        // The backup may hold a wrong one from an older version (ADR 0818).
        let kit_doubtful = r.is_some_and(|r| r.restoring || !r.k_auth_set);
        {
            let mut g = self.lock_inner();
            g.phase = r.and_then(|r| r.phase.clone());
            g.recovery_auth_set = r.map(|r| r.recovery_auth_set);
        }
        if kit_doubtful {
            // Whichever device made the server drop it: every one can set it
            // again when the password is typed there next.
            self.note_k_auth(None).await;
        }
    }

    /// Outside the restore phase: whether the server has everything this
    /// device knows of. If its pages are damaged and the server is behind its
    /// stored head, nobody can tell a restore from a server set back
    /// (`spec/protocol.md` §6.4). During the phase the device waits instead.
    pub(super) fn check_owes_nothing(&self) -> ClientResult<()> {
        if self.owes_entries() {
            // Nobody brings back any more what they depend on.
            return Err(chainstate::FORKED);
        }
        self.with_vaults(|v, _| {
            if v.account_disk.owes() || v.personal_disk.owes() {
                return Err(untrusted(UntrustedReason::Rollback));
            }
            Ok(())
        })
    }

    pub(super) async fn restore_phase_impl(&self) -> ClientResult<Option<RestorePhase>> {
        let _pass = self.sync_gate.enter().await;
        self.phase_in_gate().await
    }

    async fn phase_in_gate(&self) -> ClientResult<Option<RestorePhase>> {
        self.lock_inner().phase = None;
        let r = self.sync_in_gate().await;
        let Some(phase) = self.lock_inner().phase.clone() else {
            return r.map(|_| None);
        };
        match r {
            Ok(_) => return Ok(None),
            Err(ClientError::Server { code }) if code == chainstate::RESTORING => {}
            Err(e) => return Err(e),
        }
        // What this one cannot bring back, or keeps to itself, is no reason to
        // wait for it.
        let owes = self.holds_back();
        self.with_account(|a| {
            let devices = a.chain.devices().filter(|d| d.is_active());
            Ok(Some(RestorePhase {
                head_seq: a.chain.head_seq(),
                backup_at: phase.backup_at,
                devices: devices
                    .map(|d| RestoreDevice {
                        device: super::extras::device_of(d, &a.device_id),
                        missing: phase.waiting.contains(&d.cert.device_id)
                            && !(owes && d.cert.device_id == a.device_id),
                    })
                    .collect(),
            }))
        })
    }

    pub(super) async fn finish_restore_impl(
        &self,
        head_seq: u64,
        lost: Vec<DeviceId>,
    ) -> ClientResult<SyncReport> {
        let _pass = self.sync_gate.enter().await;
        let Some(now) = self.phase_in_gate().await? else {
            // Somebody else has ended it.
            return self.sync_in_gate().await;
        };
        let agreed = |d: &RestoreDevice| !d.missing || lost.contains(&d.device.id);
        if now.head_seq != head_seq || !now.devices.iter().all(agreed) {
            return Err(ClientError::DevicesChanged);
        }
        if now
            .devices
            .iter()
            .any(|d| d.missing && d.device.this_device)
        {
            return Err(restoring());
        }
        let owes = self.owes_entries();
        // Whether this device can join the others afterwards.
        let stuck = owes && {
            let api = self.with_account(|a| Ok(a.api.clone()))?;
            let server = self.server_chain(&api).await?.0;
            self.blocked(&server, true).await? == Some(ReanchorBlock::KeysDiffer)
        };
        let note = match &self.storage {
            Some(s) if self.lock_inner().given_up => s.given_up().await?,
            _ => None,
        };
        if let (Some(storage), Some(note)) = (&self.storage, note) {
            // The user goes on without the devices that had gone on without
            // this one: what it has counts, and goes there now. The note
            // stays until the server has taken the end of the phase (ADR
            // 0838).
            let counts = LineCounts::begin(self);
            let ended = self.send_and_end(&lost, true).await;
            drop(counts);
            if let Err(e) = ended {
                if self.lock_inner().sent_again {
                    return Err(ClientError::InvalidState {
                        reason: format!("{MAYBE_SENT}: {e}"),
                    });
                }
                return Err(e);
            }
            let _ = storage.clear_given_up(note).await;
        } else {
            self.send_and_end(&lost, false).await?;
        }
        match self.sync_in_gate().await {
            // The phase is over, but that is no way on for this device.
            Err(ClientError::ServerUntrusted { .. }) if stuck => Err(ClientError::InvalidState {
                reason: KEYS_GONE.to_owned(),
            }),
            // The status says that this device has to join the others.
            Err(ClientError::ServerUntrusted { .. }) if owes => Ok(SyncReport {
                pulled: 0,
                pushed: 0,
                new_conflicts: 0,
            }),
            r => r,
        }
    }

    /// Ends the restore phase without the devices `lost`. `send`: the commits
    /// this device had kept to itself go there before.
    async fn send_and_end(&self, lost: &[DeviceId], send: bool) -> ClientResult<()> {
        if send {
            match self.sync_in_gate().await {
                Err(e) if !is_restoring(&e) => return Err(e),
                _ => {}
            }
        }
        let Some((api, mut req)) = self.heads()? else {
            return Err(restoring());
        };
        let mut without: BTreeSet<Id16> = lost.iter().map(DeviceId::to_bytes).collect();
        if self.owes_entries() {
            // Whoever could bring back its last entries was given up: the
            // phase ends where the server is. There the devices those entries
            // remove are active and missing; nobody waits for them.
            let waiting = self.lock_inner().phase.clone().map(|p| p.waiting);
            self.with_account(|a| {
                let removed = |id: &Id16| a.chain.device(id).is_some_and(|d| !d.is_active());
                without.extend(waiting.into_iter().flatten().filter(removed));
                Ok(())
            })?;
            // Its own commits stay here as well, and nobody waits for them.
            let server = api.account().await.map_err(sync_err)?;
            self.only_shared(&mut req, &server)?;
        }
        req.finish_without = Some(without.into_iter().collect());
        let answer = api.reconcile(&req).await.map_err(sync_err)?;
        self.note_phase(answer.as_ref()).await;
        if answer.is_some_and(|a| a.restoring) {
            return Err(ClientError::DevicesChanged);
        }
        Ok(())
    }

    /// The server's chain with the envelopes it names, verified from the
    /// pinned Genesis hash. Needs no session.
    pub(super) async fn server_chain(&self, api: &Api) -> ClientResult<Boot> {
        let (account, genesis) =
            self.with_account(|a| Ok((*a.chain.account_id(), *a.chain.genesis_hash())))?;
        let b = Self::bootstrap_chain(api, &account, &genesis).await?;
        if anchored(&b.0, &b.1, &b.2) {
            Ok(b)
        } else {
            Err(untrusted(UntrustedReason::EnvelopeNotAnchored))
        }
    }

    /// Opens the password envelope of the server's chain, which may be an
    /// older or a newer one than this device's.
    pub(super) async fn open_server_envelope(
        &self,
        server: &Boot,
        password: &SecretString,
    ) -> ClientResult<Unlocked> {
        pr_account::check_pw_envelope(&server.0, &server.1).map_err(internal)?;
        let kdf = pr_account::envelope_kdf(&server.1).map_err(internal)?;
        let pw = derive_password(self.platform(), password, server.1.salt, &kdf).await?;
        self.with_account(|a| {
            pr_account::open_pw_envelope(&server.0, &server.1, &server.2, &pw, &a.ask).map_err(
                |e| match e {
                    pr_account::AccountError::Decrypt => ClientError::WrongPassword { attempts: 1 },
                    other => internal(other),
                },
            )
        })
    }

    /// Why this device must not or cannot join the server's branch.
    /// `refused`: the entries the server lacks cannot go there any more
    /// ([`chainstate::FORKED`]).
    async fn blocked(
        &self,
        server: &ChainState,
        refused: bool,
    ) -> ClientResult<Option<ReanchorBlock>> {
        let rotating = match &self.storage {
            Some(s) => !s.load_rekey_pending().await?.is_empty(),
            None => false,
        };
        self.with_account(|a| {
            let own = &a.chain;
            if server.device(&a.device_id).is_some_and(|d| !d.is_active()) {
                return Ok(Some(ReanchorBlock::DeviceRemoved));
            }
            if rotating
                || server.rotation().is_some()
                || own.rotation().is_some()
                || server.key_envelope_hash() != own.key_envelope_hash()
            {
                return Ok(Some(ReanchorBlock::KeysDiffer));
            }
            // The chain may name keys this device never got: no password opens
            // the server's envelope here then (ADR 0819).
            if let Some(v) = &a.vaults
                && pr_account::open_key_envelope(own, &a.key_envelope, &v.urk).is_err()
            {
                return Ok(Some(ReanchorBlock::KeysDiffer));
            }
            if let Some(b) = signed_by_removed(own, server) {
                return Ok(Some(b));
            }
            if !refused && own.require_at_least(&server.head()).is_ok() {
                // It gets this device's entries back, removals included.
                return Ok(None);
            }
            let names: Vec<String> = own
                .devices()
                .filter(|d| !d.is_active() && server.is_active(&d.cert.device_id))
                .map(|d| d.name.clone())
                .collect();
            Ok((!names.is_empty()).then_some(ReanchorBlock::RemovedDevices { names }))
        })
    }

    pub(super) async fn reanchor_preview_impl(&self) -> ClientResult<ReanchorPreview> {
        self.with_vaults(|_, _| Ok(()))?;
        self.follow_branch().await?;
        let api = self.with_account(|a| Ok(a.api.clone()))?;
        let server = self.server_chain(&api).await?.0;
        let trust = self.lock_inner().trust;
        let left = self.with_account(|a| {
            let forked = a.chain.require_at_least(&server.head()).is_err()
                && server.require_at_least(&a.chain.head()).is_err();
            Ok(forked || server.device(&a.device_id).is_none_or(|d| !d.is_active()))
        })?;
        let forked = matches!(
            trust,
            TrustState::ServerUntrusted {
                reason: UntrustedReason::CommitFork
                    | UntrustedReason::ChainFork
                    | UntrustedReason::HeadHash
                    | UntrustedReason::Rollback
                    | UntrustedReason::CommitAfterRevoke
                    | UntrustedReason::DeviceRemoved
            }
        );
        let needed = left || forked;
        let mut block = None;
        if needed {
            block = self.blocked(&server, self.upload_refused()).await?;
            if matches!(block, None | Some(ReanchorBlock::RemovedDevices { .. }))
                && let Some(b) = self.written_by_removed(&api).await?
            {
                block = Some(b);
            }
        }
        Ok(ReanchorPreview {
            local_changes_lost: 0,
            needed,
            block,
        })
    }

    /// The last sync ended with [`chainstate::FORKED`].
    fn upload_refused(&self) -> bool {
        chainstate::trust_after(&chainstate::FORKED) == Some(self.lock_inner().trust)
    }

    /// The devices this one knows as removed that have written commits this
    /// device does not have. Only for the text: [`Self::server_side`] judges
    /// the verified commits. `None` without a session.
    async fn written_by_removed(&self, api: &Api) -> ClientResult<Option<ReanchorBlock>> {
        let removed = self.with_account(|a| {
            let gone = a.chain.devices().filter(|d| !d.is_active());
            Ok(gone
                .map(|d| (d.cert.device_id, d.name.clone()))
                .collect::<BTreeMap<_, _>>())
        })?;
        if removed.is_empty() || !api.has_token() {
            return Ok(None);
        }
        let mut names = BTreeSet::new();
        for personal in [false, true] {
            let vault_id = self.with_vaults(|v, _| Ok(*v.side(personal).0.state().vault_id()))?;
            let mut after = None;
            loop {
                let page = api.commits(&vault_id, after).await.map_err(sync_err)?;
                let last = page.commits.last().map(|c| c.content.value().counter);
                self.with_vaults(|v, _| {
                    let (r, _, _) = v.side(personal);
                    for signed in &page.commits {
                        let c = signed.content.value();
                        if r.commit_hash_at(c.counter) != Some(pr_vault::commit_hash(signed)) {
                            names.extend(removed.get(&c.author_device_id).cloned());
                        }
                    }
                    Ok(())
                })?;
                if last <= after || last >= Some(page.head.counter) {
                    break;
                }
                after = last;
            }
        }
        Ok(
            (!names.is_empty()).then(|| ReanchorBlock::WrittenByRemoved {
                names: names.into_iter().collect(),
                let_in: Vec::new(),
            }),
        )
    }

    pub(super) async fn reanchor_impl(
        &self,
        password: SecretString,
    ) -> ClientResult<ReanchorOutcome> {
        let generation = self.cut.generation();
        let _pass = self.sync_gate.enter().await;
        self.follow_branch().await?;
        // Everything this device has is on its disk first.
        self.flush(false).await?;
        self.flush(true).await?;
        let api = self.with_account(|a| Ok(a.api.clone()))?;
        let mut server = self.server_chain(&api).await?;
        self.refuse_blocked(&server.0, self.upload_refused())
            .await?;
        // Also the proof that the user wants this (never automatic).
        let mut unlocked = self.open_server_envelope(&server, &password).await?;
        let mut opened = server.1.clone();
        let kit = |u: &Unlocked, b: &Boot| {
            let k_auth = pr_crypto::SymmetricKey::from_bytes(u.k_auth.as_bytes());
            (k_auth, *b.0.pw_envelope_hash())
        };
        let mut kit_login = kit(&unlocked, &server);
        server = self.be_known(&api, server, &unlocked).await?;
        let own_chain = self.with_account(|a| Ok(a.chain.clone()))?;
        let carried_over = if server.0.require_at_least(&own_chain.head()).is_ok() {
            // The chain did not fork. Perhaps the vaults did not either.
            match self.sync_in_gate().await {
                Err(ClientError::ServerUntrusted { .. }) => {
                    if server.1 != opened {
                        // The upload brought newer keys back.
                        unlocked = self.open_server_envelope(&server, &password).await?;
                        opened = server.1.clone();
                        kit_login = kit(&unlocked, &server);
                    }
                    self.join(&api, server, unlocked.urk, &own_chain, generation, false)
                        .await?
                }
                Err(e) if !is_restoring(&e) => return Err(e),
                _ => 0,
            }
        } else {
            self.join(&api, server, unlocked.urk, &own_chain, generation, false)
                .await?
        };
        // The password was typed here for this very envelope (ADR 0808).
        self.save_known(&opened).await;
        self.log_local(SecurityEventKind::Reanchored, None);
        let _ = self.flush_security_log().await;
        // Sends what was brought along. If that fails, it waits like every
        // other change, and the status says so.
        let _ = self.sync_in_gate().await;
        self.renew_k_auth(&kit_login.0, &kit_login.1).await;
        Ok(ReanchorOutcome {
            status: self.status_now(),
            safety_export: None,
            carried_over,
        })
    }

    async fn refuse_blocked(&self, server: &ChainState, refused: bool) -> ClientResult<()> {
        match self.blocked(server, refused).await? {
            None => Ok(()),
            Some(b) => Err(ClientError::InvalidState {
                reason: format!("this device cannot take over the server state: {b:?}"),
            }),
        }
    }

    /// Makes this device one of the server's chain and logs it in: it
    /// uploads the entries the server lacks, or, if the chain went on without
    /// them, is enrolled again with its own id and keys. Returns the chain as
    /// it is then.
    async fn be_known(
        &self,
        api: &Arc<Api>,
        server: Boot,
        unlocked: &Unlocked,
    ) -> ClientResult<Boot> {
        let (own, id, server_id, base, device) = self.with_account(|a| {
            Ok((
                a.chain.clone(),
                a.device_id,
                a.server_id,
                a.urls.first().cloned().unwrap_or_default(),
                a.device.clone().ok_or(ClientError::Locked)?,
            ))
        })?;
        let mut server = server;
        let mut refused = false;
        if !server.0.is_active(&id) {
            // Of its own, so that nothing else uses the enrolment token.
            let enroll = Api::new(&base, self.http.clone(), server_id);
            let login = enroll.login_emergency_kit(own.account_id(), unlocked.k_auth.as_bytes());
            login.await.map_err(|e| match sync_err(e) {
                // The password has just opened the envelope: the server
                // dropped the verifier in the restore, and a device it knows
                // sets it again (ADR 0122).
                ClientError::BadCredentials => restoring(),
                e => e,
            })?;
            refused = own.require_at_least(&server.0.head()).is_err()
                || self.upload_or_refused(&enroll).await?;
            if refused {
                // Asked before it is enrolled, not after.
                self.refuse_blocked(&server.0, true).await?;
                let cert = own
                    .device(&id)
                    .ok_or_else(|| internal("own device not in the chain"))?
                    .cert
                    .clone();
                let urk = pr_account::Urk::from_bytes(unlocked.urk.as_bytes());
                let keys =
                    pr_account::unlock_identity(&server.0, &server.2, urk).map_err(internal)?;
                let (entry, _) = pr_account::device_add_recovery(
                    &server.0,
                    &keys.identity_sig,
                    cert,
                    now_secs(),
                    &Composite,
                )
                .map_err(internal)?;
                enroll.chain_append(entry).await.map_err(sync_err)?;
            }
        }
        api.clear_token();
        api.login_device(&server_id, &device)
            .await
            .map_err(sync_err)?;
        for _ in 0..3 {
            server = self.server_chain(api).await?;
            let behind = own.require_at_least(&server.0.head()).is_ok()
                && own.head_seq() > server.0.head_seq();
            if !behind || refused {
                break;
            }
            refused = self.upload_or_refused(api).await?;
        }
        self.refuse_blocked(&server.0, refused).await?;
        if server.0.is_active(&id) {
            Ok(server)
        } else {
            Err(restoring())
        }
    }

    /// [`RealClient::upload_missing`]; `true` if the entries cannot go to the
    /// server any more, so that this device joins its chain without them.
    async fn upload_or_refused(&self, api: &Api) -> ClientResult<bool> {
        match self.upload_missing(api).await {
            Ok(()) => Ok(false),
            Err(e) if e == chainstate::FORKED => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// The server's side of a vault, all of it, verified with its chain. A
    /// commit after `known` by a device that `own` knows as removed is
    /// refused (`spec/protocol.md` §6.9).
    async fn server_side(
        &self,
        api: &Api,
        empty: Replica,
        keys: &Keyring,
        server: &ChainState,
        own: &ChainState,
        personal: bool,
    ) -> ClientResult<Side> {
        let mut side = Side {
            replica: empty,
            pages: Vec::new(),
        };
        let vault_id = *side.replica.state().vault_id();
        let authors = pr_sync::authors(server, &[vault_id]);
        let mut cuts = reupload::Cuts::new();
        loop {
            let after = pr_sync::pull_after(&side.replica);
            let page = reupload::fetch_page(api, &vault_id, after, &mut cuts)
                .await
                .map_err(sync_err)?;
            let (at_head, _, n) = pr_sync::apply_commits(&mut side.replica, &page, &authors, keys)
                .map_err(sync_err)?;
            if n > 0 {
                side.pages.push(page);
            }
            if at_head {
                break;
            }
            if n == 0 {
                return Err(untrusted(UntrustedReason::CommitGap));
            }
        }
        let removed: BTreeSet<Id16> = own
            .devices()
            .filter(|d| !d.is_active())
            .map(|d| d.cert.device_id)
            .collect();
        self.with_vaults(|v, _| {
            let (local, _, d) = v.side(personal);
            // What it had stored it has judged before, even if it lost a page.
            let fork = fork_of(local, &side.replica).max(d.stored_in(&side.replica));
            let commits = side.pages.iter().flat_map(|p| &p.commits);
            let foreign = commits
                .map(|c| c.content.value())
                .filter(|c| fork.is_none_or(|f| c.counter > f))
                .any(|c| removed.contains(&c.author_device_id));
            if foreign {
                return Err(untrusted(UntrustedReason::CommitAfterRevoke));
            }
            Ok(())
        })?;
        Ok(side)
    }

    /// Takes the server's chain and vaults over and lays this device's own
    /// changes on them. Returns how many items those are. `unasked`: nobody
    /// has agreed to it ([`Self::regain`]).
    async fn join(
        &self,
        api: &Api,
        server: Boot,
        urk: Urk,
        own: &ChainState,
        generation: u64,
        unasked: bool,
    ) -> ClientResult<u32> {
        let (chain, pw, key, pages) = server;
        let (device_id, account_id, known) =
            self.with_vaults(|v, a| Ok((a.device_id, *a.chain.account_id(), v.roots.clone())))?;
        // Both branches have the same key envelope, so the same roots.
        let epoch = chain.epoch();
        let (roots, _) = keys::gather(&chain, &key, &urk, epoch, &known)?;
        let (account_keys, personal_keys) = keys::rings(&roots, &chain)?;
        let empty = Replica::account_vault(device_id, *chain.account_vault_id());
        let account = self
            .server_side(api, empty, &account_keys, &chain, own, false)
            .await?;
        let empty = Replica::new(device_id, *chain.personal_vault_id());
        let personal = self
            .server_side(api, empty, &personal_keys, &chain, own, true)
            .await?;
        let fresh = Vaults {
            urk,
            urk_epoch: epoch,
            roots,
            account: account.replica.clone(),
            account_keys,
            personal: personal.replica.clone(),
            personal_keys,
            account_disk: outbox::VaultDisk::new(),
            personal_disk: outbox::VaultDisk::new(),
            told: mend::Told::new(),
            forms: edits::Forms::new()?.on_another_branch(),
            imports: Vec::new(),
        };
        let sides = [account, personal];

        let mut saved = self.saved_now()?;
        let head = chain.head();
        saved.head_seq = head.seq;
        saved.head_hash = head.entry_hash;
        let mut slot = Some((fresh, chain, pw, key));
        let from = self.with_account(|a| Ok(a.branch.clone()))?;
        for _ in 0..MAX_ROUNDS {
            let _write = self.write_gate.enter().await;
            if let Some(n) = self
                .join_once(
                    &sides,
                    &saved,
                    &pages,
                    &account_id,
                    &mut slot,
                    generation,
                    &from,
                    unasked,
                )
                .await?
            {
                return Ok(n);
            }
        }
        Err(internal("the local store is busy"))
    }

    /// For a device whose stored pages do not lead to its stored head and do
    /// not fit the server's either: a version before ADR 0832 could put a
    /// page of another line in the place of one. If the server's history,
    /// verified from its first commit, contains the stored head, nothing the
    /// device has seen is missing there: it takes that history and lays on
    /// it what the pages hold beside it, as [`Self::join`] does. That has to
    /// hold for both vaults, or a fork of the intact one would come along
    /// unasked (ADR 0835). `false` if it is not so; then nothing has changed.
    pub(super) async fn regain(&self) -> ClientResult<bool> {
        let generation = self.cut.generation();
        let (api, own, urk) = self.with_vaults(|v, a| {
            let lost = v.account_disk.owes() || v.personal_disk.owes();
            let urk = (lost && v.follows(&a.chain)).then(|| Urk::from_bytes(v.urk.as_bytes()));
            Ok((a.api.clone(), a.chain.clone(), urk))
        })?;
        let Some(urk) = urk else {
            return Ok(false);
        };
        let server = self.server_chain(&api).await?;
        if server.0.head() != own.head() || self.blocked(&server.0, false).await?.is_some() {
            return Ok(false);
        }
        match self.join(&api, server, urk, &own, generation, true).await {
            Ok(_) => Ok(true),
            Err(ClientError::ServerUntrusted { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// One attempt of [`Self::join`], in the write gate. `None`: something
    /// was changed meanwhile, here or by another process. `from` is the
    /// branch the device leaves: if another process has left it already, this
    /// one has followed, with what only it had, and nothing is left to do.
    #[expect(clippy::too_many_arguments, reason = "one call site")]
    async fn join_once(
        &self,
        sides: &[Side; 2],
        saved: &persist::Saved,
        boot: &[Vec<u8>],
        account_id: &Id16,
        slot: &mut Option<(
            Vaults,
            ChainState,
            pr_format::PwEnvelope,
            pr_format::KeyEnvelope,
        )>,
        generation: u64,
        from: &Option<Vec<u8>>,
        unasked: bool,
    ) -> ClientResult<Option<u32>> {
        let mut name = vec![0u8; 16];
        pr_crypto::random_bytes(&mut name).map_err(internal)?;
        let mut ops = match &self.storage {
            Some(s) => s.replace_chain_ops(saved, boot, &name).await?,
            None => Vec::new(),
        };
        // What another process has written since. First of both: it may set
        // both vaults up anew.
        if self.storage.is_some() {
            self.refresh_in_gate(false).await?;
            self.refresh_in_gate(true).await?;
        }
        let mut carried = 0;
        let mut stamps = Vec::new();
        let mut plans = Vec::new();
        for (personal, side) in [(false, &sides[0]), (true, &sides[1])] {
            let vault_id = *side.replica.state().vault_id();
            let mut local = Vec::new();
            let mut unsent = pr_store::Entries::new();
            if let Some(storage) = &self.storage {
                let rows = storage.store.scan(Table::Outbox, &vault_id).await;
                unsent = rows.map_err(internal)?;
                let rows = storage.store.scan(Table::Commits, &vault_id).await;
                for (key, page) in rows.map_err(internal)? {
                    local.extend(CommitsResponse::decode(&page).ok());
                    let table = Table::Commits;
                    ops.push(StoreOp::Delete { table, key });
                }
            }
            let (plan, replica, disk, stamp, n) = self.with_vaults(|v, a| {
                let device = a.device.as_ref().ok_or(ClientError::Locked)?;
                let (r, _, d) = v.side(personal);
                // Without storage the commits since the fork are not kept.
                if !d.owes_nothing_beyond(&side.replica) || self.storage.is_none() {
                    return Err(untrusted(UntrustedReason::Rollback));
                }
                if unasked && !d.seen_in(r, &side.replica) {
                    return Err(untrusted(UntrustedReason::Rollback));
                }
                local.extend(d.unwritten_pages());
                let mut replica = side.replica.clone();
                let mut lay = |r: &Replica| {
                    let entries = own_changes(r, &local, fork_of(r, &side.replica), &side.replica);
                    let ids: BTreeSet<Id16> = entries.iter().map(|e| e.item_id).collect();
                    let _ = replica.absorb(entries, None);
                    ids
                };
                let laid = if d.owes() {
                    // The disk's unsent changes were made on the server's
                    // branch, perhaps beyond the point up to which this
                    // replica follows it. From the fork on, a deletion or a
                    // value set back would lose against a change the user had
                    // seen: they go with their own base on what the commits
                    // here hold (ADR 0835).
                    let mut waiting = outbox::waiting(&unsent, device, account_id);
                    waiting.retain(|e| !r.is_unsaved(&e.item_id));
                    let mut sent = r.clone();
                    for e in &waiting {
                        sent.forget_pending(&e.item_id);
                    }
                    let mut laid = lay(&sent);
                    laid.extend(waiting.iter().map(|e| e.item_id));
                    let _ = replica.absorb(waiting, None);
                    laid
                } else {
                    lay(r)
                };
                let n = u32::try_from(laid.len()).unwrap_or(u32::MAX);
                let (plan, disk) = outbox::replace(&replica, d, &side.pages, device, account_id)?;
                let stamp: Vec<(Id16, u64)> = r.pending().map(|(id, s)| (*id, s)).collect();
                Ok((plan, replica, disk, stamp, n))
            })?;
            if personal {
                carried = n;
            }
            stamps.push(stamp);
            plans.push((plan, replica, disk));
        }
        if self.with_account(|a| Ok(a.branch != *from))? {
            return Ok(Some(0));
        }
        if let Some(storage) = &self.storage {
            for (plan, _, _) in &mut plans {
                ops.append(&mut plan.take_ops());
            }
            let [(account, ..), (personal, ..)] = plans.as_slice() else {
                return Err(internal("two vaults"));
            };
            // One write takes one guard: the vault of the items. The other
            // one is looked at right before.
            let guard = account.guard();
            let now = storage.store.get(guard.table, &guard.key).await;
            if now.map_err(internal)? != guard.value {
                return Ok(None);
            }
            let written = storage.store.commit_if(personal.guard().clone(), ops).await;
            if !written.map_err(internal)? {
                return Ok(None);
            }
        }
        // The disk is the new state from here on.
        self.set_stored_head(Some(pr_format::ChainHead {
            seq: saved.head_seq,
            entry_hash: saved.head_hash,
        }));
        let mut g = self.lock_inner();
        let a = g.account.as_mut().ok_or(ClientError::NoAccount)?;
        let Some((mut fresh, chain, pw, key)) = slot.take() else {
            return Err(internal("taken over twice"));
        };
        a.chain = chain;
        a.pw_envelope = pw;
        a.key_envelope = key;
        a.branch = Some(name);
        let old = a.vaults.take();
        let Some(old) = old.filter(|_| self.cut.generation() == generation) else {
            // Locked meanwhile: the next unlock finds the new state.
            return Ok(Some(carried));
        };
        for ((r, stamp), (plan, replica, disk)) in [&old.account, &old.personal]
            .into_iter()
            .zip(&stamps)
            .zip(plans)
        {
            let personal = replica.state().vault_id() == fresh.personal.state().vault_id();
            let (new, _, d) = fresh.side(personal);
            (*new, *d) = (replica, disk);
            outbox::done(new, d, plan);
            // Changes made during the write: their own saves wait for this
            // gate and find them here.
            branch::lay_on(new, r, |id, s| stamp.contains(&(*id, s)));
            for (id, _) in stamp {
                if r.current(id).is_none() && new.current(id).is_some() {
                    // A new item that was deleted again.
                    let _ = new.delete(id);
                }
            }
        }
        a.vaults = Some(fresh);
        Ok(Some(carried))
    }
}

pub(super) fn is_restoring(e: &ClientError) -> bool {
    matches!(e, ClientError::Server { code } if code == chainstate::RESTORING)
}
