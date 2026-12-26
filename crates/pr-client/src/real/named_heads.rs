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

use pr_format::{
    AccountResponse, ChainPayload, CommitPushRequest, Id16, ReconcileRequest, SignedChainEntry,
    VaultHead, VaultHeads,
};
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
    /// `known`: with a session. Returns how many of the entries can follow:
    /// those before the first one with a head this device does not have or
    /// cannot send in full.
    pub(super) async fn send_named_commits(
        &self,
        api: &Api,
        entries: &[SignedChainEntry],
        known: bool,
    ) -> ClientResult<usize> {
        let mut may = entries.len();
        if entries.iter().all(|e| named(e).is_none()) {
            return Ok(may);
        }
        let mut heads: BTreeMap<Id16, VaultHead> = BTreeMap::new();
        if known {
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

    /// Sends the commits of a vault after `at`, the server's head, up to
    /// `up_to`. `at` is `None` for an enrolment token, which cannot ask for
    /// that head. Returns the last one sent; whether the server has it, its
    /// answer to the entries tells.
    ///
    /// The server may have kept a part of them before the connection broke or
    /// a limit was reached. It takes what it has and what follows that, so the
    /// first one to send is found with a few uploads.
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
        // Without the head: the newest ones that are all here.
        let skip = commits.iter().rposition(|(_, r)| r.is_none());
        let skip = skip.filter(|_| at.is_none()).map_or(0, |i| i + 1);
        let commits: Vec<(u64, CommitPushRequest)> = commits
            .into_iter()
            .skip(skip)
            .map_while(|(n, r)| Some((n, r?)))
            .collect();
        let (mut sent, mut refused) = (0, commits.len());
        while sent < refused {
            let mid = sent + (refused - sent) / 2;
            let Some((_, request)) = commits.get(mid) else {
                break;
            };
            if takes(api, &vault_id, request).await? {
                sent = mid + 1;
            } else {
                refused = mid;
            }
        }
        if sent == 0 && at.is_none() && commits.first().is_none_or(|(n, _)| *n > 0) {
            // Older ones are missing there, and this device lacks them.
            return Ok(None);
        }
        for (_, request) in commits.iter().skip(sent) {
            // Refused: another device has sent it, or the vault has forked.
            takes(api, &vault_id, request).await?;
        }
        Ok(commits.last().map(|(n, _)| *n).or(at))
    }

    /// `r`, the end of a pull, does not end the sync if this device keeps its
    /// commits to itself ([`Self::holds_back`]): the other vault is still
    /// read, and the end of the sync judges.
    pub(super) fn unless_owed(&self, r: ClientResult<(u32, u32)>) -> ClientResult<(u32, u32)> {
        match r {
            Err(e) if restored::is_restoring(&e) && self.holds_back() => Ok((0, 0)),
            r => r,
        }
    }

    /// The server lacks chain entries of this device that name commits this
    /// device does not have.
    pub(super) fn owes_entries(&self) -> bool {
        self.lock_inner().owes_entries
    }

    /// The others went on without what this device has, or may have done so:
    /// it owes entries and cannot tell, or it has refused their chain before
    /// and the server has lost it since. Sent to a restored server, its
    /// commits would take the place of theirs for good (ADR 0838).
    pub(super) fn holds_back(&self) -> bool {
        let g = self.lock_inner();
        g.owes_entries || g.given_up
    }

    /// `req` with no more than the server has, for a device that keeps the
    /// rest to itself.
    pub(super) fn only_shared(
        &self,
        req: &mut ReconcileRequest,
        server: &AccountResponse,
    ) -> ClientResult<()> {
        self.with_vaults(|v, a| {
            let at = &server.chain_head;
            if a.chain.entry_hash(at.seq) == Some(&at.entry_hash) {
                req.chain_head.clone_from(at);
            }
            for info in &server.vaults {
                if let Some(own) = req.vault_heads.0.get_mut(&info.vault_id) {
                    let personal = info.vault_id == *v.personal.state().vault_id();
                    let (r, _, _) = v.side(personal);
                    lower(own, &info.head, r.commit_hash_at(info.head.counter));
                }
            }
            Ok(())
        })
    }

    /// Whether the server waits for a device that has signed one of the
    /// entries this one owes: the one that can bring them back.
    pub(super) fn waits_for_the_signer(&self, server: &AccountResponse) -> ClientResult<bool> {
        let phase = self.lock_inner().phase.clone();
        let waiting = phase.map(|p| p.waiting).unwrap_or_default();
        self.with_account(|a| {
            let owed = a.chain.events().iter();
            let mut signers = owed
                .filter(|e| e.seq > server.chain_head.seq)
                .filter_map(|e| e.signer);
            Ok(signers.any(|id| id != a.device_id && waiting.contains(&id)))
        })
    }
}

/// `own`, the head this device has verified, becomes the server's if that lies
/// before it on the same line. `there`: the commit of this device at the
/// server's counter, if it knows it.
fn lower(own: &mut VaultHead, server: &VaultHead, there: Option<pr_format::Hash32>) {
    if own.counter > server.counter && there.is_none_or(|h| h == server.commit_hash) {
        own.clone_from(server);
    }
}

/// Sends a commit. `true` if the server has it now, in the vault or kept until
/// the entries are there; `false` if it does not follow what the server has.
async fn takes(api: &Api, vault_id: &Id16, request: &CommitPushRequest) -> ClientResult<bool> {
    match api.push(vault_id, request).await {
        Ok(_) => Ok(true),
        Err(SyncError::Api { code, .. }) if code == chainstate::RESTORING => Ok(true),
        Err(SyncError::Api { status: 409, .. }) => Ok(false),
        Err(e) => Err(sync_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device states a head of the server only if that lies before its own
    /// and not on another line: never one it has not verified.
    #[test]
    fn a_head_is_only_ever_lowered() {
        let head = |counter, n| VaultHead {
            counter,
            commit_hash: [n; 32],
        };
        for (server, there, want) in [
            (head(3, 1), Some([1; 32]), head(3, 1)),
            // Known no longer.
            (head(3, 1), None, head(3, 1)),
            (head(3, 1), Some([2; 32]), head(5, 9)),
            (head(5, 1), Some([9; 32]), head(5, 9)),
            (head(7, 1), None, head(5, 9)),
        ] {
            let mut own = head(5, 9);
            lower(&mut own, &server, there);
            assert_eq!(own, want);
        }
    }
}
