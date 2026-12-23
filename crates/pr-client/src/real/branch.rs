// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Two branches of one account (ADR 0777, `spec/protocol.md` §6.9). After a
//! server came back from a backup, the devices may have gone on without one
//! of them, which then holds what nobody else has.
//!
//! - [`RealClient::cuts_off`]: a chain that would make this device refuse
//!   its own stored commits is not taken over.
//! - [`RealClient::holds_more`]: a removed device that has something of its
//!   own stays readable.
//! - [`RealClient::follow_branch`]: another process that shares the store
//!   has joined the other branch. What this one holds in memory belongs to
//!   the old one and never reaches the disk as it is.

use pr_account::{ChainState, DeviceRecord};
use pr_format::{CommitsResponse, Id16, Wire};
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

impl RealClient {
    /// Whether `next`, which continues `local`, ends the signing power of a
    /// device before commits of it that this device has verified and stored.
    /// Only a server that lost those commits can have such a chain. For the
    /// removal of this device itself every commit counts that lies after it.
    pub(super) async fn cuts_off(
        &self,
        local: &ChainState,
        next: &ChainState,
        own: &Id16,
        personal: &Id16,
    ) -> ClientResult<bool> {
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        let ended: Vec<&DeviceRecord> = next
            .devices()
            .filter(|d| !d.is_active() && local.is_active(&d.cert.device_id))
            .collect();
        if ended.is_empty() {
            return Ok(false);
        }
        for vault in [local.account_vault_id(), personal] {
            for bytes in storage.load_pages(vault).await? {
                let Ok(page) = CommitsResponse::decode(&bytes) else {
                    continue;
                };
                for signed in &page.commits {
                    let c = signed.content.value();
                    let beyond = ended.iter().any(|d| {
                        let id = &d.cert.device_id;
                        let concerned = *id == c.author_device_id || id == own;
                        match d.cutoff().and_then(|h| h.0.get(vault)) {
                            None => concerned,
                            Some(h) if h.counter == c.counter => {
                                h.commit_hash != commit_hash(signed)
                            }
                            Some(h) => concerned && c.counter > h.counter,
                        }
                    });
                    if beyond {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// The server says that this device was removed: whether it has
    /// something the server does not, or cannot tell.
    pub(super) async fn holds_more(&self) -> bool {
        let Ok((api, own, id, personal, pending)) = self.with_vaults(|v, a| {
            Ok((
                a.api.clone(),
                a.chain.clone(),
                a.device_id,
                a.personal_vault_id,
                v.account.pending_count() + v.personal.pending_count(),
            ))
        }) else {
            return false;
        };
        if pending > 0 {
            return true;
        }
        match self.server_chain(&api).await {
            Ok((server, ..)) => {
                server.require_at_least(&own.head()).is_err()
                    || self
                        .cuts_off(&own, &server, &id, &personal)
                        .await
                        .unwrap_or(true)
            }
            Err(_) => true,
        }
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
