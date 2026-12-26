// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Two branches of one account (ADR 0777, `spec/protocol.md` §6.9). After a
//! server came back from a backup, the devices may have gone on without one
//! of them, which then holds what nobody else has.
//!
//! - [`RealClient::cuts_off`]: a chain that would make this device refuse
//!   its own stored commits is not taken over.
//! - [`RealClient::holds_more`]: a removed device that may have something of
//!   its own stays readable ([`nothing_left_behind`], ADR 0796).
//! - [`RealClient::follow_branch`]: another process that shares the store
//!   has joined the other branch. What this one holds in memory belongs to
//!   the old one and never reaches the disk as it is.

use pr_account::{ChainState, DeviceRecord};
use pr_format::{CommitsResponse, Id16, VaultHead, Wire};
use pr_vault::{OutboxEntry, RecordContent, Replica, commit_hash};

use super::{RealClient, Vaults, chainstate, internal, keys, mend, outbox};
use crate::*;

/// Rounds of losing against another process before giving up.
const MAX_ROUNDS: usize = 5;

/// The content of an item on the branch `new`, if that is an older revision
/// `old` has as well: the last one both branches share. The user has seen it
/// and changed what came after it, so nothing speaks against the change.
fn shared(new: &Replica, old: &Replica, id: &Id16) -> Option<RecordContent> {
    let now = new.item(id)?.history().last()?;
    let known = old.item(id)?.history().any(|h| h == now);
    let content = RecordContent::Item(Box::new(now.1.clone()));
    (known && new.current(id) == Some(&content)).then_some(content)
}

/// Lays the changes of `old` that `new`, a replica of another branch, does
/// not have (`has` by item and stamp) on it. The base of the merge there is
/// the content both branches share, or else the one each change was made on;
/// its revision number means nothing there.
pub(super) fn lay_on(new: &mut Replica, old: &Replica, has: impl Fn(&Id16, u64) -> bool) {
    let mut entries = Vec::new();
    for (id, _) in old.pending().filter(|(id, stamp)| !has(id, *stamp)) {
        let Some(e) = old.outbox_entry(id) else {
            continue;
        };
        if e.base.as_ref() == Some(&e.content) {
            // At most a repair or a re-encryption, which the branch has of
            // its own.
            continue;
        }
        let waiting = new.outbox_entry(id);
        entries.push(
            match waiting.filter(|w| Some(&w.content) == e.base.as_ref()) {
                // What this one was made on waits there itself: it continues it.
                Some(w) => {
                    new.forget_pending(id);
                    OutboxEntry {
                        content: e.content,
                        ..w
                    }
                }
                None => OutboxEntry {
                    base: shared(new, old, id).or(e.base),
                    base_revision: None,
                    reseal_to: None,
                    seen: None,
                    ..e
                },
            },
        );
    }
    let flight = new.in_flight().cloned();
    let _ = new.absorb(entries, flight);
}

/// The one rule for a device that was removed (ADR 0796): it closes only if
/// `gone`, its record in the server's chain, proves that the others have
/// everything it holds. That is so if the removal names exactly its own vault
/// heads (`heads`). A higher counter there proves nothing: after a restore the
/// vaults may have gone on without the commits of this device, and it cannot
/// ask any more.
fn nothing_left_behind(gone: &DeviceRecord, heads: &[(Id16, VaultHead)]) -> bool {
    gone.cutoff()
        .is_some_and(|cut| heads.iter().all(|(vault, h)| cut.0.get(vault) == Some(h)))
}

impl RealClient {
    /// Why `next`, which continues `local`, is not taken over, if so.
    /// `CommitAfterRevoke`: it ends the signing power of a device before
    /// commits of it that this device has verified and stored. Only a server
    /// that lost those commits can have such a chain. `DeviceRemoved`: it
    /// removes this device, which may hold something of its own
    /// ([`nothing_left_behind`]). Such a refusal is noted on the disk: the
    /// server may lose that chain ([`Self::holds_back`]). `branch` is the one
    /// `local` belongs to.
    pub(super) async fn cuts_off(
        &self,
        local: &ChainState,
        next: &ChainState,
        own: &Id16,
        branch: Option<Vec<u8>>,
    ) -> ClientResult<Option<UntrustedReason>> {
        let why = self.why_cut_off(local, next, own).await?;
        if let (Some(_), Some(storage)) = (why, &self.storage) {
            // A full disk must not keep the device from opening; it is noted
            // the next time then.
            let _ = storage.note_given_up(branch).await;
        }
        Ok(why)
    }

    async fn why_cut_off(
        &self,
        local: &ChainState,
        next: &ChainState,
        own: &Id16,
    ) -> ClientResult<Option<UntrustedReason>> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let ended: Vec<&DeviceRecord> = next
            .devices()
            .filter(|d| !d.is_active() && local.is_active(&d.cert.device_id))
            .collect();
        if ended.is_empty() {
            return Ok(None);
        }
        let gone = ended.iter().find(|d| d.cert.device_id == *own);
        let mut heads: Vec<(Id16, VaultHead)> = Vec::new();
        for vault in [local.account_vault_id(), local.personal_vault_id()] {
            let mut last: Option<VaultHead> = None;
            let pages = storage.load_pages(vault).await?;
            let mut pages: Vec<CommitsResponse> = pages
                .iter()
                .filter_map(|b| CommitsResponse::decode(b).ok())
                .collect();
            // What only the memory has counts as well.
            let _ = self.with_vaults(|v, _| {
                let personal = vault == local.personal_vault_id();
                pages.extend(v.side(personal).2.unwritten_pages());
                Ok(())
            });
            for page in pages {
                for signed in &page.commits {
                    let c = signed.content.value();
                    let hash = commit_hash(signed);
                    let beyond = ended.iter().any(|d| {
                        let author = d.cert.device_id == c.author_device_id;
                        match d.cutoff().and_then(|h| h.0.get(vault)) {
                            None => author,
                            Some(h) if h.counter == c.counter => h.commit_hash != hash,
                            Some(h) => author && c.counter > h.counter,
                        }
                    });
                    if beyond {
                        return Ok(Some(match gone {
                            Some(_) => UntrustedReason::DeviceRemoved,
                            None => UntrustedReason::CommitAfterRevoke,
                        }));
                    }
                    if last.as_ref().is_none_or(|h| h.counter < c.counter) {
                        last = Some(VaultHead {
                            counter: c.counter,
                            commit_hash: hash,
                        });
                    }
                }
            }
            heads.extend(last.map(|h| (*vault, h)));
        }
        let more = gone.is_some_and(|d| !nothing_left_behind(d, &heads));
        Ok(more.then_some(UntrustedReason::DeviceRemoved))
    }

    /// The server says that this device was removed: whether it may hold
    /// something the server does not.
    pub(super) async fn holds_more(&self) -> bool {
        let Ok((api, own, id, heads)) = self.with_vaults(|v, a| {
            let mut heads = Some(Vec::new());
            for personal in [false, true] {
                let (r, _, d) = v.side(personal);
                let known = d.known_head(r).filter(|_| r.pending_count() == 0);
                match (known, &mut heads) {
                    (Some(h), Some(all)) => all.extend(h.map(|h| (*r.state().vault_id(), h))),
                    _ => heads = None,
                }
            }
            Ok((a.api.clone(), a.chain.head(), a.device_id, heads))
        }) else {
            return false;
        };
        let (Some(heads), Ok((server, ..))) = (heads, self.server_chain(&api).await) else {
            return true;
        };
        let gone = server.device(&id);
        server.require_at_least(&own).is_err()
            || gone.is_none_or(|d| !nothing_left_behind(d, &heads))
    }

    /// Takes over the branch another process has joined, if it did.
    pub(super) async fn follow_branch(&self) -> ClientResult<()> {
        // Asked without the gate first: an unlock must not wait for a save
        // of the session before it.
        if self.same_branch().await? {
            return Ok(());
        }
        let _pass = self.write_gate.enter().await;
        self.follow_in_gate().await.map(drop)
    }

    /// Whether the disk still holds the branch of this process.
    pub(super) async fn same_branch(&self) -> ClientResult<bool> {
        let Some(storage) = &self.storage else {
            return Ok(true);
        };
        let now = storage.branch().await?;
        self.with_account(|a| Ok(a.branch == now))
    }

    /// [`Self::follow_branch`] in the write gate. If the disk holds another
    /// branch, the chain and the vaults here are built anew from it, and the
    /// changes it does not have are laid on top, unsaved as they are.
    /// `true` if that happened.
    pub(super) async fn follow_in_gate(&self) -> ClientResult<bool> {
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        for _ in 0..MAX_ROUNDS {
            let now = storage.branch().await?;
            let (known, genesis, account_vault, personal_vault, open) = self.with_account(|a| {
                Ok((
                    a.branch.clone(),
                    *a.chain.genesis_hash(),
                    *a.chain.account_vault_id(),
                    *a.chain.personal_vault_id(),
                    a.vaults.is_some(),
                ))
            })?;
            if known == now {
                return Ok(false);
            }
            let pages = storage.load_boot().await?;
            let (chain, pw, key) = Self::chain_from_pages(&pages, &genesis)?;
            if !chainstate::anchored(&chain, &pw, &key) {
                return Err(internal("stored chain does not verify"));
            }
            let mut disk = None;
            if open {
                let device = self.with_account(|a| a.device.clone().ok_or(ClientError::Locked))?;
                disk = Some((
                    self.stored_roots(&device, &chain).await?,
                    self.read_disk(&account_vault, None).await?,
                    self.read_disk(&personal_vault, None).await?,
                ));
            }
            if storage.branch().await? != now {
                continue;
            }
            let mut g = self.lock_inner();
            let a = g.account.as_mut().ok_or(ClientError::NoAccount)?;
            if a.vaults.is_some() && disk.is_none() {
                // Unlocked meanwhile.
                continue;
            }
            let head = chain.head();
            if let (Some(old), Some((stored, account, personal)), Some(device)) =
                (a.vaults.take(), disk, &a.device)
            {
                let mut roots = old.roots.matching(&chain).map_err(internal)?;
                roots.fill_from(&stored.unwrap_or_default());
                let (account_keys, personal_keys) = keys::rings(&roots, &chain)?;
                let mut v = Vaults {
                    urk: old.urk,
                    urk_epoch: old.urk_epoch,
                    roots,
                    account: Replica::account_vault(a.device_id, account_vault),
                    account_keys,
                    personal: Replica::new(a.device_id, personal_vault),
                    personal_keys,
                    account_disk: outbox::VaultDisk::new(),
                    personal_disk: outbox::VaultDisk::new(),
                    told: mend::Told::new(),
                    forms: old.forms.on_another_branch(),
                    imports: Vec::new(),
                };
                let authors = pr_sync::authors(&chain, &[account_vault, personal_vault]);
                for (personal, snapshot) in [(false, account), (true, personal)] {
                    let (r, k, d) = v.side(personal);
                    // The next unlock marks what is verified (ADR 0828).
                    let _ = outbox::take_over(r, d, k, &authors, device, &chain, snapshot);
                }
                // The first process repairs what is damaged and tells the
                // user.
                v.told = mend::told_before(&v);
                for (new, old, disk) in [
                    (&mut v.account, &old.account, &old.account_disk),
                    (&mut v.personal, &old.personal, &old.personal_disk),
                ] {
                    lay_on(new, old, |id, stamp| disk.holds(id, stamp));
                }
                a.vaults = Some(v);
            }
            a.chain = chain;
            a.pw_envelope = pw;
            a.key_envelope = key;
            a.branch = now;
            g.stored_head = Some(head);
            g.unsaved_boot = Vec::new();
            return Ok(true);
        }
        Err(internal("the local store is busy"))
    }
}
