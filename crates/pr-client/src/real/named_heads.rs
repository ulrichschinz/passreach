// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The commits a removal or key rotation names (`spec/protocol.md` §6.9,
//! ADR 0797).
//!
//! Such an entry says up to which vault heads the ended devices count. A
//! restored server takes it back only once it has those heads, so that no
//! device that goes away in between leaves an account nobody can verify.
//! Before the entry this device therefore sends the commits up to there. Those
//! that need a chain entry the server lacks as well it keeps aside until the
//! upload of the entries.

use std::collections::BTreeMap;

use pr_format::{ChainPayload, Id16, SignedChainEntry, VaultHead, VaultHeads};
use pr_sync::{Api, SyncError};

use super::{RealClient, chainstate, restored, sync_err};
use crate::*;

/// The vault heads `e` names, if it ends devices.
pub(super) fn named(e: &SignedChainEntry) -> Option<&VaultHeads> {
    match &e.entry().payload {
        ChainPayload::DeviceRevoke(p) => Some(&p.vault_heads),
        ChainPayload::RotationBegin(p) => Some(&p.vault_heads),
        _ => None,
    }
}

impl RealClient {
    /// Sends the server the commits up to the vault heads `entries` name.
    /// Returns how many of the entries can follow: those before the first
    /// one with a head this device does not have or cannot send in full.
    pub(super) async fn send_named_commits(
        &self,
        api: &Api,
        entries: &[SignedChainEntry],
    ) -> ClientResult<usize> {
        let mut may = entries.len();
        if entries.iter().all(|e| named(e).is_none()) {
            return Ok(may);
        }
        let main = self.with_account(|a| Ok(std::ptr::eq(api, std::sync::Arc::as_ptr(&a.api))))?;
        let mut heads: BTreeMap<Id16, VaultHead> = BTreeMap::new();
        if main {
            let account = api.account().await.map_err(sync_err)?;
            heads.extend(account.vaults.into_iter().map(|v| (v.vault_id, v.head)));
        }
        for personal in [false, true] {
            let vault_id = self.with_vaults(|v, _| Ok(*v.side(personal).0.state().vault_id()))?;
            let wants: Vec<(usize, VaultHead)> = entries
                .iter()
                .enumerate()
                .take(may)
                .filter_map(|(i, e)| Some((i, named(e)?.0.get(&vault_id)?.clone())))
                .collect();
            let ours = self.with_vaults(|v, _| {
                let (r, _, _) = v.side(personal);
                let ours = |h: &VaultHead| r.commit_hash_at(h.counter) == Some(h.commit_hash);
                Ok(wants.iter().map(|(_, h)| ours(h)).collect::<Vec<_>>())
            })?;
            let mut at = heads.get(&vault_id).map(|h| h.counter);
            let up_to = wants
                .iter()
                .zip(&ours)
                .take_while(|((_, h), ours)| **ours || Some(h.counter) <= at)
                .map(|((_, h), _)| h.counter)
                .max();
            if let Some(up_to) = up_to.filter(|n| Some(*n) > at) {
                at = self.send_up_to(api, personal, at, up_to).await?;
            }
            // Whether a head the server has reached is the right one, it
            // checks itself.
            if let Some((i, _)) = wants.iter().find(|(_, h)| Some(h.counter) > at) {
                may = *i;
            }
        }
        Ok(may)
    }

    /// Sends the commits of a vault after `at` up to `up_to`. `at` is `None`
    /// with an enrolment token, which cannot ask for the server's head: the
    /// answer to a commit the server has tells it. Returns the last one that
    /// is there or kept.
    async fn send_up_to(
        &self,
        api: &Api,
        personal: bool,
        at: Option<u64>,
        up_to: u64,
    ) -> ClientResult<Option<u64>> {
        let vault_id = self.with_vaults(|v, _| Ok(*v.side(personal).0.state().vault_id()))?;
        let from = at.map_or(0, |n| n.saturating_add(1));
        let commits = self.stored_commits(personal, from, up_to).await?;
        let mut at = at;
        if at.is_none() {
            for (_, request) in commits.iter().rev() {
                let Some(request) = request else {
                    continue;
                };
                match api.push(&vault_id, request).await {
                    Ok(r) => {
                        at = Some(r.head.counter);
                        break;
                    }
                    Err(SyncError::Api { status: 409, .. }) => {}
                    Err(e) if kept(&e) => {}
                    Err(e) => return Err(sync_err(e)),
                }
            }
        }
        let there = at;
        for (n, request) in commits.iter().filter(|(n, _)| Some(*n) > there) {
            let Some(request) = request else {
                break;
            };
            match api.push(&vault_id, request).await {
                Ok(_) => {}
                // Another device has sent it.
                Err(SyncError::Api { status: 409, .. }) => {}
                Err(e) if kept(&e) => {}
                Err(e) => return Err(sync_err(e)),
            }
            at = Some(*n);
        }
        Ok(at)
    }

    /// `r`, the end of a pull, does not end the sync if the server cannot
    /// take back the chain entries this device has ([`Self::owes_entries`]):
    /// what does not depend on them still goes there.
    pub(super) fn unless_owed(&self, r: ClientResult<(u32, u32)>) -> ClientResult<(u32, u32)> {
        match r {
            Err(e) if restored::is_restoring(&e) && self.owes_entries() => Ok((0, 0)),
            r => r,
        }
    }

    /// The server lacks chain entries of this device that name commits this
    /// device does not have.
    pub(super) fn owes_entries(&self) -> bool {
        self.lock_inner().owes_entries
    }
}

/// The server keeps the commit until the entries are there.
fn kept(e: &SyncError) -> bool {
    matches!(e, SyncError::Api { code, .. } if code == chainstate::RESTORING)
}
