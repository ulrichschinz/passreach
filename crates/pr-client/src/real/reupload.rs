// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A server whose vault is behind this device (`spec/protocol.md` §6.9,
//! ADR 0725): prove that its head is an ancestor of the local one, then
//! send the missing commits again in original form. A head that is not an
//! ancestor is a fork and is refused.
//!
//! The commits come from the stored pages (ADR 0680). The server takes a
//! commit only with every record of its ops, but a page over several
//! commits carries only the latest record of each item. [`fetch_page`]
//! therefore asks for the recent commits in pages that are complete.

use std::collections::BTreeMap;

use pr_format::{CommitPushRequest, CommitsResponse, Id16, SignedCommit, VaultHead, Wire};
use pr_sync::{Api, SyncError};
use pr_vault::{Ancestry, commit_hash, record_hash};

use super::chainstate::{restoring, untrusted};
use super::{RealClient, reason_of, sync_err};
use crate::*;

/// The newest commits of a vault that are fetched with all their records.
const RECENT: u64 = 200;

/// Planned pages of one pull: first counter and number of commits.
pub(super) type Cuts = BTreeMap<u64, u64>;

/// Cuts the commits of `page`, the first of which has the counter `next`,
/// before each one that touches an item again: every part then carries all
/// its records.
fn cut(page: &CommitsResponse, next: u64) -> Cuts {
    let mut cuts = Cuts::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut start = next;
    for c in &page.commits {
        let c = c.content.value();
        let touched: Vec<_> = c
            .ops
            .iter()
            .map(|o| o.item_id)
            .chain(c.purged.iter().copied())
            .collect();
        if touched.iter().any(|id| seen.contains(id)) {
            start = start.saturating_add(cuts.get(&start).copied().unwrap_or(0));
            seen.clear();
        }
        seen.extend(touched);
        *cuts.entry(start).or_insert(0) += 1;
    }
    cuts
}

/// The next page of commits. The newest [`RECENT`] commits come in pages
/// that carry every record, for a later re-upload; what is older than that
/// comes in as few requests as possible. `cuts` keeps the plan between the
/// calls of one pull: at most one request per recent commit.
pub(super) async fn fetch_page(
    api: &Api,
    vault_id: &Id16,
    after: Option<u64>,
    cuts: &mut Cuts,
) -> Result<CommitsResponse, SyncError> {
    let next = after.map_or(0, |a| a.saturating_add(1));
    if let Some(n) = cuts.get(&next) {
        return api.commits_limited(vault_id, after, Some(*n)).await;
    }
    let page = api.commits(vault_id, after).await?;
    let limit = plan(&page, next, cuts);
    if limit >= page.commits.len() as u64 {
        return Ok(page);
    }
    api.commits_limited(vault_id, after, Some(limit)).await
}

/// How many commits of `page` to take in one go.
fn plan(page: &CommitsResponse, next: u64, cuts: &mut Cuts) -> u64 {
    let left = page.head.counter.saturating_add(1).saturating_sub(next);
    if left > RECENT {
        return left - RECENT;
    }
    *cuts = cut(page, next);
    cuts.get(&next).copied().unwrap_or(0)
}

impl RealClient {
    /// The server's head of a vault lies below the local one: sends it what
    /// is missing. Returns when the server has it all, or when another
    /// device got there first (the caller pulls again either way).
    ///
    /// # Errors
    /// `ServerUntrusted` for a head that is not an ancestor; `Restoring` if
    /// this device lacks a record another device may have, or if the others
    /// may have gone on without it ([`Self::holds_back`]).
    pub(super) async fn reupload(&self, personal: bool, server: &VaultHead) -> ClientResult<()> {
        let (api, vault_id, local, ancestry) = self.with_vaults(|v, a| {
            let r = if personal { &v.personal } else { &v.account };
            let local = r.state().head().cloned().ok_or_else(restoring)?;
            let ancestry = pr_vault::check_ancestor(&local, server, |c| r.commit_hash_at(c), None)
                .map_err(|u| untrusted(reason_of(u.code())))?;
            Ok((a.api.clone(), *r.state().vault_id(), local, ancestry))
        })?;
        match ancestry {
            Ancestry::Same => return Ok(()),
            Ancestry::Restoring => return Err(restoring()),
            Ancestry::ServerBehind if self.holds_back() => return Err(restoring()),
            Ancestry::ServerBehind => {}
        }
        self.set_trust(TrustState::ServerBehind);
        let next = server.counter.saturating_add(1);
        for (_, request) in self.stored_commits(personal, next, local.counter).await? {
            let request = request.ok_or_else(restoring)?;
            self.lock_inner().sent_again = true;
            match api.push(&vault_id, &request).await {
                Ok(_) => {}
                Err(SyncError::Api { status: 409, .. }) => return Ok(()),
                Err(e) => return Err(sync_err(e)),
            }
        }
        Ok(())
    }

    /// The commits `from..=to` of a vault as they are sent again, with their
    /// counters; `None` for one whose records are not all here.
    pub(super) async fn stored_commits(
        &self,
        personal: bool,
        from: u64,
        to: u64,
    ) -> ClientResult<Vec<(u64, Option<CommitPushRequest>)>> {
        let storage = self.storage.as_ref().ok_or_else(restoring)?;
        // Pages the disk refused so far are needed there now (ADR 0720).
        let _ = self.flush(personal).await;
        let vault_id = self.with_vaults(|v, _| Ok(*v.side(personal).0.state().vault_id()))?;
        let mut commits: BTreeMap<u64, SignedCommit> = BTreeMap::new();
        let mut records = BTreeMap::new();
        let mut pages: Vec<CommitsResponse> = storage
            .load_pages(&vault_id)
            .await?
            .iter()
            .filter_map(|b| CommitsResponse::decode(b).ok())
            .collect();
        self.with_vaults(|v, _| {
            pages.extend(v.side(personal).2.unwritten_pages());
            Ok(())
        })?;
        for page in pages {
            for r in page.records {
                if let Ok(h) = record_hash(&r) {
                    records.insert(h, r);
                }
            }
            for c in page.commits {
                commits.insert(c.content.value().counter, c);
            }
        }
        self.with_vaults(|v, _| {
            let (r, _, _) = v.side(personal);
            let whole = |commit: SignedCommit| {
                let ops = commit.content.value().ops.iter();
                let records = ops.map(|o| records.get(&o.record_hash).cloned());
                let records = records.collect::<Option<Vec<_>>>()?;
                Some(CommitPushRequest { commit, records })
            };
            Ok((from..=to)
                .map(|n| {
                    let known = r.commit_hash_at(n);
                    let c = commits.remove(&n);
                    let c = c.filter(|c| Some(commit_hash(c)) == known);
                    (n, c.and_then(whole))
                })
                .collect())
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;

    /// Commits `first..` of an account vault that touch the given items.
    fn page(first: u64, items: &[u8], head: u64) -> CommitsResponse {
        let dk = pr_account::DeviceKeys::generate().unwrap();
        let author = pr_vault::Author {
            account_id: [1; 16],
            device_id: dk.device_id,
            chain_seq: 0,
            key: &dk.sig,
        };
        let one = pr_vault::build_commit(
            &pr_vault::VaultState::empty([2; 16]),
            pr_vault::Changes {
                records: Vec::new(),
                purged: Vec::new(),
                epoch: 0,
                time: 1,
                author: &author,
            },
        )
        .unwrap();
        let commits = (first..).zip(items).map(|(counter, item)| {
            let mut c = one.commit.content.value().clone();
            c.counter = counter;
            c.parent_hash = [u8::from(counter > 0); 32];
            c.purged = vec![[*item; 16]];
            SignedCommit {
                content: pr_format::Embedded::new(c).unwrap(),
                signature: one.commit.signature.clone(),
            }
        });
        CommitsResponse {
            commits: commits.collect(),
            records: Vec::new(),
            head: VaultHead {
                counter: head,
                commit_hash: [0; 32],
            },
        }
    }

    /// Every one of the newest commits gets a page with all its records,
    /// however many cuts that takes; the older ones come in one go.
    #[test]
    fn the_newest_commits_are_fetched_complete() {
        let mut cuts = Cuts::new();
        let p = page(10, &[1, 2, 1, 3, 3, 3, 4], 16);
        assert_eq!(plan(&p, 10, &mut cuts), 2);
        assert_eq!(cuts, Cuts::from([(10, 2), (12, 2), (14, 1), (15, 2)]));
        // 100 changes of one item: 100 pages.
        let p = page(0, &[7; 100], 99);
        assert_eq!(plan(&p, 0, &mut cuts), 1);
        assert_eq!(cuts.len(), 100);
        // 200 of the 230 commits are recent: 30 in one page.
        let mut cuts = Cuts::new();
        let p = page(0, &[7; 100], 229);
        assert_eq!(plan(&p, 0, &mut cuts), 30);
        assert!(cuts.is_empty());
        assert_eq!(plan(&page(0, &[], 0), 0, &mut cuts), 0);
    }
}
