// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Commits a restored server cannot check yet (protocol.md §6.9, SCR-20,
//! ADR 0797).
//!
//! An entry that ends a device names the vault heads of its time, and is taken
//! only once the server has them. The commits up to there may in turn need
//! chain entries the server lost as well, and those may go only together with
//! the envelopes of a later entry. So such a commit is kept aside, answered
//! with `Restoring`, and `POST /v1/account/restore` takes entries and commits
//! over in one step. If the device goes away in between, nothing has changed.
//!
//! Kept in memory only and not for long: a commit counts as accepted only once
//! it is in the vault.

use std::collections::HashMap;

use super::{
    Account, Ctx, Domain, Done, Event, Vault, apply_ops, check_author, check_revisions,
    push_commit, real_commit_check,
};
use crate::cbor::Value;
use crate::error::{ApiError, ApiResult};
use crate::parse::{Commit, Id, Record, elem, is_zero_sig, state_root, uint};

/// Seconds after the last one that commits stay kept.
const KEEP_SECS: u64 = 3600;

/// The commits kept for one vault. The first follows its head, each other one
/// the one before it.
#[derive(Clone, Debug)]
pub(super) struct Kept {
    touched: u64,
    commits: Vec<(Commit, Vec<Record>)>,
}

impl Kept {
    pub(super) const fn expired(&self, now: u64) -> bool {
        self.touched.saturating_add(KEEP_SECS) < now
    }

    fn holds(&self, c: &Commit) -> bool {
        self.commits.iter().any(|(k, _)| k.hash == c.hash)
    }
}

fn bytes(records: &[Record]) -> u64 {
    records.iter().map(|r| r.bytes.len() as u64).sum()
}

impl Domain {
    /// Whether `c` is kept for `vault` already or follows the last one kept.
    pub(super) fn follows_kept(&self, vault: &Id, c: &Commit) -> bool {
        self.kept.get(vault).is_some_and(|k| {
            let last = k.commits.last();
            k.holds(c)
                || last.is_some_and(|(l, _)| c.counter == l.counter + 1 && c.parent == l.hash)
        })
    }

    /// Keeps `c`, which follows the head of its vault or the commits kept
    /// for it. What was kept on another branch goes.
    pub(super) fn keep_aside(
        &mut self,
        account: &Id,
        device: Option<Id>,
        c: Commit,
        records: Vec<Record>,
        ctx: &Ctx,
    ) -> ApiResult<Done> {
        if is_zero_sig(&c.sig) || c.author_account != *account {
            return Err(ApiError::bare("BadSignature"));
        }
        let vault = c.vault;
        if !self.follows_kept(&vault, &c) {
            self.kept.remove(&vault);
        }
        let mut kept = self.kept.remove(&vault).unwrap_or(Kept {
            touched: ctx.now,
            commits: Vec::new(),
        });
        kept.touched = ctx.now;
        let mut room = Ok(());
        if !kept.holds(&c) {
            let there = kept.commits.iter().map(|(_, r)| bytes(r)).sum::<u64>();
            let extra = there.saturating_add(bytes(&records));
            room = self.check_quota(account, extra, device, ctx);
            if room.is_ok() {
                kept.commits.push((c, records));
            }
        }
        self.kept.insert(vault, kept);
        room?;
        Err(ApiError::new(
            "Restoring",
            "kept until the chain entries before it are here",
        ))
    }

    /// The checks of a commit that follows the head of `v` (api.md §2.7),
    /// except the quota.
    pub(super) fn check_commit(&self, acc: &Account, v: &Vault, c: &Commit) -> ApiResult<()> {
        check_author(acc, c)?;
        real_commit_check(self.verifier.as_ref(), &acc.chain, c)?;
        check_revisions(v, c)?;
        let mut state = v.state.clone();
        apply_ops(&mut state, c);
        if state_root(&state) != c.state_root {
            return Err(ApiError::bare("StateRootMismatch"));
        }
        self.check_vault_items(&state)
    }

    /// Brings the vaults of `acc` to `heads` with the commits kept for them,
    /// as far as those are valid for the chain of `acc`. The result goes into
    /// `taken`; the state here stays.
    pub(super) fn take_kept(
        &self,
        acc: &Account,
        taken: &mut HashMap<Id, Vault>,
        heads: &Value,
        now: u64,
    ) -> ApiResult<()> {
        let Value::Map(entries) = heads else {
            return Ok(());
        };
        for vid in &acc.vaults {
            let named = entries.iter().find(|(k, _)| k.as_bytes() == Some(&vid[..]));
            let (Some((_, head)), Some(kept)) = (named, self.kept.get(vid)) else {
                continue;
            };
            let up_to = uint(elem(head, 0)?)?;
            for (c, records) in kept.commits.iter().filter(|(c, _)| c.counter <= up_to) {
                let Some(v) = taken.get(vid).or_else(|| self.vaults.get(vid)) else {
                    break;
                };
                let (at, hash) = v.head_pair();
                if c.counter <= at {
                    continue;
                }
                if c.counter != at + 1 || c.parent != hash || self.check_commit(acc, v, c).is_err()
                {
                    break;
                }
                if !taken.contains_key(vid) {
                    let own = v.clone();
                    taken.insert(*vid, own);
                }
                if let Some(v) = taken.get_mut(vid) {
                    push_commit(v, c, records.clone(), now);
                }
            }
        }
        Ok(())
    }

    /// The quota for what [`Self::take_kept`] has taken.
    pub(super) fn check_taken(
        &mut self,
        account: &Id,
        taken: &HashMap<Id, Vault>,
        ctx: &Ctx,
    ) -> ApiResult<()> {
        let mut extra = 0u64;
        for (id, v) in taken {
            let before = self.vaults.get(id).map_or(0, Vault::used_bytes);
            extra = extra.saturating_add(v.used_bytes().saturating_sub(before));
        }
        if extra == 0 {
            return Ok(());
        }
        self.check_quota(account, extra, None, ctx)
    }

    pub(super) fn store_taken(&mut self, taken: HashMap<Id, Vault>) -> Vec<Event> {
        let mut events = Vec::new();
        for (id, v) in taken {
            events.push(Event::Vault {
                account: v.account,
                vault: id,
                counter: v.head_pair().0,
            });
            self.vaults.insert(id, v);
            self.trim_kept(&id);
        }
        events
    }

    /// The head of `vault` has moved: only what still leads on from it stays.
    pub(super) fn trim_kept(&mut self, vault: &Id) {
        let Some((at, hash)) = self.vaults.get(vault).map(Vault::head_pair) else {
            return;
        };
        if let Some(k) = self.kept.get_mut(vault) {
            k.commits.retain(|(c, _)| c.counter > at);
            let first = k.commits.first();
            if first.is_none_or(|(c, _)| c.counter != at + 1 || c.parent != hash) {
                self.kept.remove(vault);
            }
        }
    }
}
