// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The local replica of one vault (`spec/protocol.md` §6.1, §6.3, §6.4,
//! §6.7, §8.1; ADR 0624): verified state, current records and their opened
//! content, the outbox of local changes, the last revisions of each item,
//! and the verified commit hashes for the ancestor check.
//!
//! The replica takes over only what verification produced
//! ([`PageOutcome`], [`verify_snapshot`](crate::verify_snapshot)). Opening
//! a record can fail without stopping the chain: the item is marked
//! [`ItemStatus::Damaged`] (an author error) or [`ItemStatus::Locked`] (the
//! vault key of its epoch is not here yet). Local changes wait in the
//! outbox; when a pull brings a newer revision of an item with a local
//! change, the change is merged three-way against the revision it was based
//! on ([`merge_content`]). Persisting all of this is `pr-store`'s (C-05),
//! transport and retries are `pr-sync`'s (C-06).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use pr_format::{Hash32, Id16, ItemBody, Record, RecordKind, SecretString};

use crate::commit::{Author, BuiltCommit, Changes, build_commit};
use crate::error::{BuildError, Damage, MergeError, OpenError};
use crate::merge::{ContentSide, merge_content};
use crate::record::{Keyring, RecordContent, RecordMeta, VaultKeys, open_record, seal_record};
use crate::state::VaultState;
use crate::verify::{CommitInfo, PageOutcome};

/// A tombstone may be purged 180 days after the commit that created it
/// (`spec/protocol.md` §6.1, commit time).
pub const PURGE_AFTER_SECS: u64 = 180 * 86_400;

/// Revisions kept per item for history and restore (`spec/protocol.md`
/// §6.7: the last 10, configurable).
pub const DEFAULT_HISTORY: usize = 10;

/// Record bytes per commit this replica aims at, below the 8 MiB limit
/// that also counts the commit itself.
const COMMIT_RECORD_BUDGET: usize = 7 * 1024 * 1024;

/// What this device can make of an item's current record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemStatus {
    /// Opened: an item revision or a tombstone.
    Open(RecordContent),
    /// The author wrote a record that does not open: "damaged (by device
    /// X)". The last good revision stays in the item's history and can be
    /// written back ([`Replica::restore_damaged`]).
    Damaged {
        /// The device that wrote it.
        by_device: Id16,
        /// Why.
        damage: Damage,
    },
    /// The vault key of the record's epoch is not here yet; reopen with
    /// [`Replica::reopen`] once it arrives.
    Locked {
        /// Vault epoch of the record.
        epoch: u32,
    },
}

/// One item of the replica.
#[derive(Clone, Debug)]
pub struct LocalItem {
    record: Record,
    status: ItemStatus,
    author_device: Id16,
    since: u64,
    history: VecDeque<(u64, ItemBody)>,
}

impl LocalItem {
    /// The current record.
    #[must_use]
    pub const fn record(&self) -> &Record {
        &self.record
    }

    /// What this device made of it.
    #[must_use]
    pub const fn status(&self) -> &ItemStatus {
        &self.status
    }

    /// The device that wrote the current revision.
    #[must_use]
    pub const fn author_device(&self) -> &Id16 {
        &self.author_device
    }

    /// Time of the commit that wrote the current revision.
    #[must_use]
    pub const fn since(&self) -> u64 {
        self.since
    }

    /// The last opened revisions, oldest first: `(revision, body)`.
    pub fn history(&self) -> impl Iterator<Item = (u64, &ItemBody)> {
        self.history.iter().map(|(r, b)| (*r, b))
    }
}

/// A local change waiting for a commit.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    /// The revision the change is based on; `None` for a new item.
    base_revision: Option<u64>,
    /// The content of that revision, if this device could open it.
    base: Option<RecordContent>,
    /// The new content.
    content: RecordContent,
    /// Re-encryption for a key rotation: keep even if unchanged, until the
    /// item's record is at this epoch or above.
    reseal_to: Option<u32>,
}

/// An operation on the replica failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplicaError {
    /// The verified page does not continue this replica's head.
    Stale,
    /// No such item.
    UnknownItem,
    /// The item cannot be changed in its current state (damaged, locked or
    /// deleted; restore it first).
    NotEditable,
    /// Building records or a commit failed.
    Build(BuildError),
    /// A merge failed.
    Merge,
}

impl fmt::Display for ReplicaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stale => f.write_str("page does not continue the local head"),
            Self::UnknownItem => f.write_str("no such item"),
            Self::NotEditable => f.write_str("item cannot be changed in its current state"),
            Self::Build(e) => write!(f, "{e}"),
            Self::Merge => f.write_str("items cannot be merged"),
        }
    }
}

impl core::error::Error for ReplicaError {}

impl From<BuildError> for ReplicaError {
    fn from(e: BuildError) -> Self {
        Self::Build(e)
    }
}

impl From<MergeError> for ReplicaError {
    fn from(_: MergeError) -> Self {
        Self::Merge
    }
}

/// What a pull changed, for the user and for diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PullReport {
    /// Items whose new record is damaged, with the device that wrote it.
    pub damaged: Vec<(Id16, Id16, Damage)>,
    /// Items whose new record needs a vault key this device lacks.
    pub locked: Vec<Id16>,
    /// Local changes merged with a remote change.
    pub merged: Vec<Id16>,
    /// Conflict entries added by those merges.
    pub conflicts_added: usize,
    /// A local or remote deletion (or trash) lost against a change.
    pub deletion_dropped: Vec<Id16>,
    /// Local changes to items that were purged meanwhile, moved to a new
    /// item: `(old item_id, new item_id)`.
    pub recreated: Vec<(Id16, Id16)>,
    /// Items purged by a commit although they were not a tombstone this
    /// device knew, or a tombstone younger than 180 days (an author error;
    /// the last revision stays in the history of the report's caller).
    pub early_purges: Vec<(Id16, Id16)>,
}

/// The local replica of one vault.
#[derive(Clone, Debug)]
pub struct Replica {
    device_id: Id16,
    state: VaultState,
    items: BTreeMap<Id16, LocalItem>,
    outbox: BTreeMap<Id16, Pending>,
    commits: BTreeMap<u64, Hash32>,
    history_limit: usize,
}

impl Replica {
    /// An empty replica of `vault_id` for this device, before the genesis
    /// commit (apply the verified genesis with [`Replica::apply_page`]).
    #[must_use]
    pub fn new(device_id: Id16, vault_id: Id16) -> Self {
        Self {
            device_id,
            state: VaultState::empty(vault_id),
            items: BTreeMap::new(),
            outbox: BTreeMap::new(),
            commits: BTreeMap::new(),
            history_limit: DEFAULT_HISTORY,
        }
    }

    /// Keep `n` revisions per item (at least 1).
    pub fn set_history_limit(&mut self, n: usize) {
        self.history_limit = n.max(1);
    }

    /// The verified state.
    #[must_use]
    pub const fn state(&self) -> &VaultState {
        &self.state
    }

    /// One item.
    #[must_use]
    pub fn item(&self, item_id: &Id16) -> Option<&LocalItem> {
        self.items.get(item_id)
    }

    /// Every item.
    #[must_use]
    pub const fn items(&self) -> &BTreeMap<Id16, LocalItem> {
        &self.items
    }

    /// Number of local changes waiting for a commit (the "pending (n)" of
    /// the status display).
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.outbox.len()
    }

    /// The hash of the verified commit at `counter`, if kept (for
    /// [`check_ancestor`](crate::check_ancestor)).
    #[must_use]
    pub fn commit_hash_at(&self, counter: u64) -> Option<Hash32> {
        self.commits.get(&counter).copied()
    }

    /// What the user sees for an item: the local change if there is one,
    /// otherwise the opened current revision.
    #[must_use]
    pub fn current(&self, item_id: &Id16) -> Option<&RecordContent> {
        match self.outbox.get(item_id) {
            Some(p) => Some(&p.content),
            None => match &self.items.get(item_id)?.status {
                ItemStatus::Open(c) => Some(c),
                _ => None,
            },
        }
    }

    /// All visible items (not deleted), with their content.
    pub fn visible(&self) -> impl Iterator<Item = (&Id16, &ItemBody)> {
        let ids = self
            .items
            .keys()
            .chain(self.outbox.keys().filter(|k| !self.items.contains_key(*k)));
        ids.filter_map(|id| {
            self.current(id)
                .and_then(RecordContent::body)
                .map(|b| (id, b))
        })
    }

    fn fresh_id(&self) -> Result<Id16, BuildError> {
        loop {
            let mut id = [0u8; 16];
            pr_crypto::random_bytes(&mut id)?;
            if !self.items.contains_key(&id) && !self.outbox.contains_key(&id) {
                return Ok(id);
            }
        }
    }

    /// Add a new item. Returns its fresh random `item_id`.
    ///
    /// # Errors
    /// [`ReplicaError::Build`] if the random source fails.
    pub fn create(&mut self, body: ItemBody) -> Result<Id16, ReplicaError> {
        let id = self.fresh_id()?;
        self.outbox.insert(
            id,
            Pending {
                base_revision: None,
                base: None,
                content: RecordContent::Item(alloc::boxed::Box::new(body)),
                reseal_to: None,
            },
        );
        Ok(id)
    }

    /// Change an item (or a pending new item).
    ///
    /// # Errors
    /// [`ReplicaError::UnknownItem`]; [`ReplicaError::NotEditable`] for a
    /// deleted, damaged or locked item.
    pub fn edit(&mut self, item_id: &Id16, body: ItemBody) -> Result<(), ReplicaError> {
        self.change(item_id, RecordContent::Item(alloc::boxed::Box::new(body)))
    }

    /// Delete an item (a tombstone at the next commit).
    ///
    /// # Errors
    /// As [`Replica::edit`].
    pub fn delete(&mut self, item_id: &Id16) -> Result<(), ReplicaError> {
        if let Some(p) = self.outbox.get(item_id)
            && p.base_revision.is_none()
            && !self.items.contains_key(item_id)
        {
            // Never committed: nothing to delete on the server.
            self.outbox.remove(item_id);
            return Ok(());
        }
        self.change(item_id, RecordContent::Tombstone)
    }

    fn change(&mut self, item_id: &Id16, content: RecordContent) -> Result<(), ReplicaError> {
        if let Some(p) = self.outbox.get_mut(item_id) {
            if matches!(p.content, RecordContent::Tombstone) {
                return Err(ReplicaError::NotEditable);
            }
            p.content = content;
            p.reseal_to = None;
            return Ok(());
        }
        let item = self.items.get(item_id).ok_or(ReplicaError::UnknownItem)?;
        let ItemStatus::Open(base @ RecordContent::Item(_)) = &item.status else {
            return Err(ReplicaError::NotEditable);
        };
        let pending = Pending {
            base_revision: Some(item.record.revision),
            base: Some(base.clone()),
            content,
            reseal_to: None,
        };
        self.outbox.insert(*item_id, pending);
        Ok(())
    }

    /// Write the last good revision of a damaged item back as a new
    /// revision (`spec/protocol.md` §6.4).
    ///
    /// # Errors
    /// [`ReplicaError::UnknownItem`]; [`ReplicaError::NotEditable`] if the
    /// item is not damaged or no good revision is kept.
    pub fn restore_damaged(&mut self, item_id: &Id16) -> Result<(), ReplicaError> {
        let item = self.items.get(item_id).ok_or(ReplicaError::UnknownItem)?;
        if !matches!(item.status, ItemStatus::Damaged { .. }) {
            return Err(ReplicaError::NotEditable);
        }
        let (_, body) = item.history.back().ok_or(ReplicaError::NotEditable)?;
        let pending = Pending {
            base_revision: Some(item.record.revision),
            base: None,
            content: RecordContent::Item(alloc::boxed::Box::new(body.clone())),
            reseal_to: None,
        };
        self.outbox.insert(*item_id, pending);
        Ok(())
    }

    /// Queue every opened item whose record is below `epoch` for
    /// re-encryption under `VK[epoch]` (key rotation, `spec/protocol.md`
    /// §8.1 step 2). Returns how many were queued.
    pub fn queue_reseal(&mut self, epoch: u32) -> usize {
        let mut n = 0;
        for (id, item) in &self.items {
            if item.record.epoch >= epoch || self.outbox.contains_key(id) {
                continue;
            }
            if let ItemStatus::Open(c @ RecordContent::Item(_)) = &item.status {
                self.outbox.insert(
                    *id,
                    Pending {
                        base_revision: Some(item.record.revision),
                        base: Some(c.clone()),
                        content: c.clone(),
                        reseal_to: Some(epoch),
                    },
                );
                n += 1;
            }
        }
        n
    }

    fn open(&self, keys: &impl VaultKeys, record: &Record, author: Id16) -> ItemStatus {
        match open_record(keys, record) {
            Ok(c) => ItemStatus::Open(c),
            Err(OpenError::MissingKey { epoch }) => ItemStatus::Locked { epoch },
            Err(OpenError::Damaged(damage)) => ItemStatus::Damaged {
                by_device: author,
                damage,
            },
        }
    }

    fn set_item(&mut self, record: Record, status: ItemStatus, author: Id16, since: u64) {
        let limit = self.history_limit;
        let id = record.item_id;
        let mut history = self
            .items
            .remove(&id)
            .map(|i| i.history)
            .unwrap_or_default();
        if let ItemStatus::Open(RecordContent::Item(body)) = &status {
            history.push_back((record.revision, (**body).clone()));
            while history.len() > limit {
                history.pop_front();
            }
        }
        self.items.insert(
            id,
            LocalItem {
                record,
                status,
                author_device: author,
                since,
                history,
            },
        );
    }

    /// Take over a verified page of commits (from [`verify_page`](crate::verify_page)
    /// on [`Replica::state`]), open the new records and merge local changes
    /// with remote changes of the same items.
    ///
    /// # Errors
    /// [`ReplicaError::Stale`] if the page was not verified against this
    /// replica's state; [`ReplicaError::Merge`]; [`ReplicaError::Build`] if
    /// the random source fails while re-creating a purged item.
    pub fn apply_page(
        &mut self,
        outcome: PageOutcome,
        keys: &impl VaultKeys,
    ) -> Result<PullReport, ReplicaError> {
        let continues = match (outcome.commits.first(), self.state.head()) {
            (None, head) => outcome.state.head() == head,
            (Some(c), None) => c.counter == 0,
            (Some(c), Some(h)) => Some(c.counter) == h.counter.checked_add(1),
        };
        if !continues || outcome.state.vault_id() != self.state.vault_id() {
            return Err(ReplicaError::Stale);
        }
        let mut report = PullReport::default();
        // Author and time of the latest op of each item in the page.
        let mut writer: BTreeMap<Id16, (Id16, u64)> = BTreeMap::new();
        for c in &outcome.commits {
            self.commits.insert(c.counter, c.commit_hash);
            for op in &c.ops {
                writer.insert(op.item_id, (c.author_device_id, c.time));
            }
            for p in &c.purged {
                let in_page = writer.remove(p).map(|(_, time)| time);
                self.purge_local(p, c, in_page, &mut report);
            }
        }
        for r in outcome.records {
            let (author, time) = writer
                .get(&r.item_id)
                .copied()
                .unwrap_or((self.device_id, 0));
            let status = self.open(keys, &r, author);
            match &status {
                ItemStatus::Damaged { damage, .. } => {
                    report.damaged.push((r.item_id, author, *damage))
                }
                ItemStatus::Locked { .. } => report.locked.push(r.item_id),
                ItemStatus::Open(_) => {}
            }
            self.set_item(r, status, author, time);
        }
        self.state = outcome.state;
        self.rebase(&mut report)?;
        Ok(report)
    }

    /// An item was purged by a commit.
    fn purge_local(
        &mut self,
        item_id: &Id16,
        commit: &CommitInfo,
        in_page: Option<u64>,
        report: &mut PullReport,
    ) {
        let item = self.items.remove(item_id);
        // Written earlier in the same page: its record is not delivered, so
        // only the time can be checked; otherwise the local record tells
        // whether it is a tombstone and since when.
        let (tombstone, since) = match (in_page, &item) {
            (Some(time), _) => (true, time),
            (None, Some(i)) => (
                matches!(i.status, ItemStatus::Open(RecordContent::Tombstone)),
                i.since,
            ),
            (None, None) => return,
        };
        if !tombstone || commit.time < since.saturating_add(PURGE_AFTER_SECS) {
            report
                .early_purges
                .push((*item_id, commit.author_device_id));
        }
    }

    /// Take over a verified snapshot (from
    /// [`verify_snapshot`](crate::verify_snapshot)): replace all items and
    /// merge the outbox into the new state, three-way where the base is
    /// kept, else without base (`spec/protocol.md` §6.7). `head` names the
    /// head commit's author and time.
    ///
    /// # Errors
    /// [`ReplicaError::Merge`]; [`ReplicaError::Build`].
    pub fn load_snapshot(
        &mut self,
        state: VaultState,
        records: Vec<Record>,
        head: &CommitInfo,
        keys: &impl VaultKeys,
    ) -> Result<PullReport, ReplicaError> {
        if state.vault_id() != self.state.vault_id() {
            return Err(ReplicaError::Stale);
        }
        let mut report = PullReport::default();
        let old = core::mem::take(&mut self.items);
        for r in records {
            // The snapshot does not say who wrote older revisions: keep what
            // this device knew if the record is unchanged, else name the
            // head commit's author.
            let (author, since) = match old.get(&r.item_id) {
                Some(i) if i.record == r => (i.author_device, i.since),
                _ => (head.author_device_id, head.time),
            };
            let status = self.open(keys, &r, author);
            match &status {
                ItemStatus::Damaged { damage, .. } => {
                    report.damaged.push((r.item_id, author, *damage))
                }
                ItemStatus::Locked { .. } => report.locked.push(r.item_id),
                ItemStatus::Open(_) => {}
            }
            if let Some(prev) = old.get(&r.item_id) {
                self.items.insert(r.item_id, prev.clone());
            }
            self.set_item(r, status, author, since);
        }
        self.commits.insert(head.counter, head.commit_hash);
        self.state = state;
        self.rebase(&mut report)?;
        Ok(report)
    }

    /// Re-open locked items after a vault key arrived.
    pub fn reopen(&mut self, keys: &impl VaultKeys) -> Result<PullReport, ReplicaError> {
        let mut report = PullReport::default();
        let locked: Vec<Id16> = self
            .items
            .iter()
            .filter(|(_, i)| matches!(i.status, ItemStatus::Locked { .. }))
            .map(|(id, _)| *id)
            .collect();
        for id in locked {
            if let Some(item) = self.items.get(&id) {
                let (record, author, since) = (item.record.clone(), item.author_device, item.since);
                let status = self.open(keys, &record, author);
                match &status {
                    ItemStatus::Damaged { damage, .. } => {
                        report.damaged.push((id, author, *damage))
                    }
                    ItemStatus::Locked { .. } => report.locked.push(id),
                    ItemStatus::Open(_) => {}
                }
                self.set_item(record, status, author, since);
            }
        }
        self.rebase(&mut report)?;
        Ok(report)
    }

    /// Bring every local change onto the current state: merge with remote
    /// changes, re-create changes to purged items under a new id, drop
    /// changes that the state already holds.
    fn rebase(&mut self, report: &mut PullReport) -> Result<(), ReplicaError> {
        let ids: Vec<Id16> = self.outbox.keys().copied().collect();
        for id in ids {
            let Some(p) = self.outbox.remove(&id) else {
                continue;
            };
            let current = self.state.item(&id).map(|s| s.revision);
            if p.base_revision == current {
                // Unchanged remotely (or a new item not yet committed).
                self.outbox.insert(id, p);
                continue;
            }
            match current {
                // The item was purged meanwhile (§6.1 re-creation).
                None => {
                    if let RecordContent::Item(_) = p.content
                        && p.reseal_to.is_none()
                    {
                        let new = self.fresh_id()?;
                        report.recreated.push((id, new));
                        self.outbox.insert(
                            new,
                            Pending {
                                base_revision: None,
                                base: None,
                                content: p.content,
                                reseal_to: None,
                            },
                        );
                    }
                }
                // A remote change: merge three-way against the base.
                Some(rev) => {
                    let Some(item) = self.items.get(&id) else {
                        self.outbox.insert(id, p);
                        continue;
                    };
                    match &item.status {
                        ItemStatus::Open(remote) => {
                            if p.reseal_to.is_some_and(|e| item.record.epoch >= e) {
                                continue;
                            }
                            let merged = merge_content(
                                p.base.as_ref(),
                                ContentSide {
                                    content: &p.content,
                                    device_id: self.device_id,
                                },
                                ContentSide {
                                    content: remote,
                                    device_id: item.author_device,
                                },
                            )?;
                            report.merged.push(id);
                            report.conflicts_added += merged.conflicts_added;
                            if merged.deletion_dropped {
                                report.deletion_dropped.push(id);
                            }
                            if merged.content != *remote || p.reseal_to.is_some() {
                                self.outbox.insert(
                                    id,
                                    Pending {
                                        base_revision: Some(rev),
                                        base: Some(remote.clone()),
                                        content: merged.content,
                                        reseal_to: p.reseal_to,
                                    },
                                );
                            }
                        }
                        // Locked: wait for the key, keep the change as is.
                        ItemStatus::Locked { .. } => {
                            self.outbox.insert(id, p);
                        }
                        // Damaged: the local change replaces the unreadable
                        // revision.
                        ItemStatus::Damaged { .. } => {
                            self.outbox.insert(
                                id,
                                Pending {
                                    base_revision: Some(rev),
                                    ..p
                                },
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Build the next commit from the outbox (at most 500 records and about
    /// 7 MiB of records; call again after it was accepted for the rest),
    /// with purges of tombstones older than 180 days. `None` if there is
    /// nothing to commit.
    ///
    /// Items whose record is locked are left for later: this device cannot
    /// merge with what it cannot read.
    ///
    /// # Errors
    /// [`BuildError::MissingKey`] if `keys` lacks `VK[epoch]`; other
    /// [`BuildError`]s from sealing and signing.
    pub fn prepare_commit(
        &self,
        author: &Author<'_>,
        keys: &Keyring,
        epoch: u32,
        now: u64,
    ) -> Result<Option<BuiltCommit>, BuildError> {
        let vault_key = keys.key(epoch).ok_or(BuildError::MissingKey)?;
        let mut records = Vec::new();
        let mut bytes = 0usize;
        for (id, p) in &self.outbox {
            if records.len() >= pr_format::limits::MAX_OPS || bytes >= COMMIT_RECORD_BUDGET {
                break;
            }
            if self
                .items
                .get(id)
                .is_some_and(|i| matches!(i.status, ItemStatus::Locked { .. }))
            {
                continue;
            }
            let current = self.state.item(id).map(|s| s.revision);
            let revision = current
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(BuildError::Revision)?;
            let meta = RecordMeta {
                vault_id: *self.state.vault_id(),
                item_id: *id,
                revision,
                base_revision: current,
                epoch,
            };
            let record = seal_record(vault_key, &meta, &p.content)?;
            bytes = bytes.saturating_add(record.sealed_body.ct.len() + 512);
            records.push(record);
        }
        let room = pr_format::limits::MAX_OPS.saturating_sub(records.len());
        let purged: Vec<Id16> = self
            .items
            .iter()
            .filter(|(id, i)| {
                matches!(i.status, ItemStatus::Open(RecordContent::Tombstone))
                    && i.record.kind == RecordKind::Tombstone
                    && now >= i.since.saturating_add(PURGE_AFTER_SECS)
                    && !self.outbox.contains_key(*id)
            })
            .map(|(id, _)| *id)
            .take(room.min(pr_format::limits::MAX_OPS))
            .collect();
        if records.is_empty() && purged.is_empty() {
            return Ok(None);
        }
        build_commit(
            &self.state,
            Changes {
                records,
                purged,
                epoch,
                time: now,
                author,
            },
        )
        .map(Some)
    }

    /// The server accepted `built` (built by [`Replica::prepare_commit`] on
    /// this replica's current state): take it over and clear the committed
    /// changes from the outbox.
    ///
    /// # Errors
    /// [`ReplicaError::Stale`] if the commit was not built on the current
    /// head.
    pub fn commit_accepted(
        &mut self,
        built: &BuiltCommit,
        keys: &impl VaultKeys,
    ) -> Result<(), ReplicaError> {
        let c = built.commit.content.value();
        let continues = match self.state.head() {
            None => c.counter == 0,
            Some(h) => {
                Some(c.counter) == h.counter.checked_add(1) && c.parent_hash == h.commit_hash
            }
        };
        if !continues {
            return Err(ReplicaError::Stale);
        }
        let head = built.head();
        self.commits.insert(head.counter, head.commit_hash);
        for p in &c.purged {
            self.items.remove(p);
        }
        for r in &built.records {
            let committed = self.open(keys, r, self.device_id);
            if let Some(p) = self.outbox.remove(&r.item_id) {
                let same = matches!(&committed, ItemStatus::Open(c) if *c == p.content);
                if !same && p.reseal_to.is_none() {
                    // Changed again since the commit was built: keep the
                    // newer change, based on what was committed.
                    let base = match &committed {
                        ItemStatus::Open(c) => Some(c.clone()),
                        _ => None,
                    };
                    self.outbox.insert(
                        r.item_id,
                        Pending {
                            base_revision: Some(r.revision),
                            base,
                            content: p.content,
                            reseal_to: None,
                        },
                    );
                }
            }
            self.set_item(r.clone(), committed, self.device_id, c.time);
        }
        self.state = built.state.clone();
        Ok(())
    }

    /// Create an item from a template and add it (convenience for clients).
    ///
    /// # Errors
    /// As [`Template::instantiate`](crate::Template::instantiate) and
    /// [`Replica::create`].
    pub fn create_from_template(
        &mut self,
        template: &crate::Template,
        name: SecretString,
        lang: crate::Language,
        now: u64,
    ) -> Result<Id16, ReplicaError> {
        let body = template.instantiate(name, lang, now)?;
        self.create(body)
    }
}
