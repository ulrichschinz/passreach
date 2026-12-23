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
use pr_vault::{Keyring, OutboxEntry, Replica, commit_hash};

use super::{RealClient, Vaults, chainstate, internal, mend, outbox, personal_replica};
use crate::*;

/// Rounds of losing against another process before giving up.
const MAX_ROUNDS: usize = 5;

/// Lays the changes of `old` that `new`, a replica of another branch, does
/// not have (`has` by item and stamp) on it. The content each was made on is
/// the base of the merge there; its revision number means nothing there.
pub(super) fn lay_on(new: &mut Replica, old: &Replica, has: impl Fn(&Id16, u64) -> bool) {
    let mut entries = Vec::new();
    for (id, _) in old.pending().filter(|(id, stamp)| !has(id, *stamp)) {
        let Some(e) = old.outbox_entry(id) else {
            continue;
        };
        let keys = e
            .content
            .body()
            .is_some_and(|b| b.item_type == "vault-keys");
        if keys || e.base.as_ref() == Some(&e.content) {
            // The keys are those of the branch.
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
    /// ([`nothing_left_behind`]).
    pub(super) async fn cuts_off(
        &self,
        local: &ChainState,
        next: &ChainState,
        own: &Id16,
        personal: &Id16,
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
        for vault in [local.account_vault_id(), personal] {
            let mut last: Option<VaultHead> = None;
            for bytes in storage.load_pages(vault).await? {
                let Ok(page) = CommitsResponse::decode(&bytes) else {
                    continue;
                };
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
                    a.personal_vault_id,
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
                disk = Some((
                    self.kept_keys().await?,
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
            if let (Some(mut old), Some((kept, account, personal)), Some(device)) =
                (a.vaults.take(), disk, &a.device)
            {
                let mut v = Vaults {
                    urk: old.urk,
                    account: Replica::account_vault(a.device_id, account_vault),
                    account_keys: old.account_keys,
                    personal: personal_replica(a.device_id, personal_vault),
                    personal_keys: Keyring::new(),
                    personal_beyond: None,
                    account_disk: outbox::VaultDisk::new(),
                    personal_disk: outbox::VaultDisk::new(),
                    told: mend::Told::new(),
                    forms: old.forms.on_another_branch(),
                    imports: Vec::new(),
                };
                let authors = pr_sync::authors(&chain, &[account_vault, personal_vault]);
                let id = *chain.account_id();
                let (r, k, d) = v.side(false);
                outbox::take_over(r, d, k, &authors, device, &id, account);
                // The first process repairs the item with the keys and tells
                // the user; what this one has read stays known here as well.
                v.told = mend::told_before(&v.account);
                let own = mend::kept(&mut old.account, &old.personal, None);
                mend::keep(&mut v.account, &personal_vault, &own);
                mend::keep(&mut v.account, &personal_vault, &kept);
                if Self::load_personal_keys(&mut v, &personal_vault).is_err() {
                    v.personal_keys = old.personal_keys;
                }
                let (r, k, d) = v.side(true);
                outbox::take_over(r, d, k, &authors, device, &id, personal);
                // The items tell which key of an epoch is the right one.
                let _ = Self::load_personal_keys(&mut v, &personal_vault);
                let _ = v.personal.reopen(&v.personal_keys);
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
            return Ok(true);
        }
        Err(internal("the local store is busy"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::key_order_tests::client;
    use super::super::mend::vault_keys_item;
    use super::*;

    /// A change of the item with the vault keys that was made on the old
    /// branch stays there: the keys are those of the new one. Any other
    /// change is laid on.
    #[tokio::test(flavor = "multi_thread")]
    async fn changes_of_the_vault_keys_stay_on_their_branch() {
        let (_mock, _net, c) = client().await;
        let r = c.with_vaults(|v, a| {
            let mut old = v.account.clone();
            let (keys, _) = vault_keys_item(&old, &a.personal_vault_id).expect("the item");
            let body = old.usable_body(&keys).expect("a body").clone();
            let mut other = body.clone();
            other.name = pr_format::SecretString::from("other".to_owned());
            old.edit(&keys, other).expect("edited");
            let login = v.personal.usable().next().expect("an item").1.clone();
            let item = old.create(login).expect("created");
            let mut new = v.account.clone();
            lay_on(&mut new, &old, |_, _| false);
            let pending: Vec<Id16> = new.pending().map(|(id, _)| *id).collect();
            Ok((pending == [item], new.usable_body(&keys) == Some(&body)))
        });
        assert_eq!(r, Ok((true, true)));
    }
}
