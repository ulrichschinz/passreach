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
//! on ([`merge_content`]). A change that was sent but not yet confirmed is
//! recognised when it comes back ([`InFlight`], ADR 0720). Persisting all of
//! this is `pr-store`'s (C-05), transport and retries are `pr-sync`'s (C-06).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::fmt;
use core::ops::RangeInclusive;
use pr_format::{Hash32, Id16, ItemBody, Record, RecordKind, SecretString};

use crate::commit::{Author, BuiltCommit, Changes, build_commit};
use crate::error::{BuildError, Damage, MergeError, OpenError};
use crate::merge::{ContentSide, merge_content, same_content};
use crate::outbox::{InFlight, MAX_LINEAGE, OutboxEntry, content_hash};
use crate::record::{
    Keyring, RecordContent, RecordMeta, VaultKeys, encode_body, open_by, open_record, seal_record,
};
use crate::seen_keys::{SeenKey, SeenKeys, decode as vault_keys_of};
use crate::state::{VaultState, record_hash};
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
    history: VecDeque<(u64, Id16, ItemBody)>,
    /// The last revision that opened was a tombstone: what `history` still
    /// holds was deleted.
    deleted: bool,
    /// Counter of the commit that wrote the current revision.
    commit: u64,
    /// The vault key that opened it.
    opened_by: Option<Hash32>,
    /// Damaged only because its key cannot come any more
    /// ([`Replica::judge_waiting`]).
    given_up: bool,
}

/// What became of a record: its status and the vault key that opened it.
struct Opened {
    status: ItemStatus,
    by: Option<Hash32>,
}

/// Who wrote a record, when, and in which commit.
#[derive(Clone, Copy)]
struct Origin {
    author: Id16,
    since: u64,
    commit: u64,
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

    fn origin(&self) -> Origin {
        Origin {
            author: self.author_device,
            since: self.since,
            commit: self.commit,
        }
    }

    /// The last opened revisions, oldest first: `(revision, body)`.
    pub fn history(&self) -> impl Iterator<Item = (u64, &ItemBody)> {
        self.history.iter().map(|(r, _, b)| (*r, b))
    }

    /// The last opened revisions with the device that wrote each, oldest
    /// first: `(revision, author device, body)`.
    pub fn history_authored(&self) -> impl Iterator<Item = (u64, &Id16, &ItemBody)> {
        self.history.iter().map(|(r, a, b)| (*r, a, b))
    }
}

/// The last opened revisions of an item that a commit purged although it
/// was live or a tombstone younger than 180 days (an author error, ADR
/// 0627). Kept until the user restores ([`Replica::restore_rescued`]) or
/// discards ([`Replica::discard_rescued`]) it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescuedItem {
    /// The device whose commit purged the item.
    pub purged_by: Id16,
    /// Time of that commit.
    pub purged_at: u64,
    /// The last opened revisions, oldest first: `(revision, body)`.
    pub history: Vec<(u64, ItemBody)>,
}

impl RescuedItem {
    /// The newest kept revision.
    #[must_use]
    pub fn latest(&self) -> Option<&ItemBody> {
        self.history.last().map(|(_, b)| b)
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
    /// The vault head the base was read at ([`OutboxEntry::seen`]).
    seen: Option<u64>,
    /// Earlier contents of this change ([`OutboxEntry::lineage`]).
    lineage: Vec<Hash32>,
    /// Changes whenever anything above changes ([`Replica::pending`]).
    stamp: u64,
    /// The user made this change on this replica and no disk holds it yet
    /// ([`Replica::is_unsaved`]).
    unsaved: bool,
}

impl Pending {
    /// Remembers `old` as an earlier content of this change.
    fn remember(&mut self, old: Hash32) {
        if !self.lineage.contains(&old) {
            if self.lineage.len() >= MAX_LINEAGE {
                self.lineage.remove(0);
            }
            self.lineage.push(old);
        }
    }

    fn descends_from(&self, c: &RecordContent) -> bool {
        content_hash(c).is_some_and(|h| self.lineage.contains(&h))
    }

    /// The deletion of an item that no commit is known to hold.
    fn is_void(&self) -> bool {
        self.base_revision.is_none() && matches!(self.content, RecordContent::Tombstone)
    }
}

/// Whether `content` fits into a record.
fn check_fits(content: &RecordContent) -> Result<(), BuildError> {
    match content {
        RecordContent::Item(b) => encode_body(b).map(|_| ()),
        RecordContent::Tombstone => Ok(()),
    }
}

/// Takes back one change that could not be stored ([`Replica::undo`]).
#[derive(Clone, Debug)]
pub struct Undo {
    item_id: Id16,
    /// The local change the item had before.
    before: Option<Pending>,
    written: RecordContent,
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
    /// The verified page or snapshot handed over does not match its own
    /// state (a record that is not the state's, a missing record): it was
    /// not produced by verification. Nothing was taken over.
    Unverified,
}

impl fmt::Display for ReplicaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stale => f.write_str("page does not continue the local head"),
            Self::UnknownItem => f.write_str("no such item"),
            Self::NotEditable => f.write_str("item cannot be changed in its current state"),
            Self::Build(e) => write!(f, "{e}"),
            Self::Merge => f.write_str("items cannot be merged"),
            Self::Unverified => f.write_str("page does not match its verified state"),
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
    /// device knew, or a tombstone younger than 180 days (an author error):
    /// `(item_id, purging device)`. Their last opened revisions are kept in
    /// [`Replica::rescued`].
    pub early_purges: Vec<(Id16, Id16)>,
    /// Local changes to an account-vault singleton that was purged, merged
    /// into the remaining item of the same kind: `(old, into)` (§6.1).
    pub singleton_merged: Vec<(Id16, Id16)>,
    /// Second copies of an account-vault singleton merged into the copy with
    /// the smaller `item_id` and deleted: `(deleted, kept)` (§6.1).
    pub singleton_deduplicated: Vec<(Id16, Id16)>,
    /// Local changes that could not be merged into the remote revision (the
    /// result would be too large): the item keeps the remote content, the
    /// local content became an item of its own: `(item_id, new item_id)`.
    /// Each also counts as one of `conflicts_added`.
    pub split: Vec<(Id16, Id16)>,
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
    rescued: BTreeMap<Id16, RescuedItem>,
    account_vault: bool,
    in_flight: Option<InFlight>,
    /// Items deleted here before any commit held them: hashes of the
    /// contents the deletion was meant for ([`Replica::repeat_deletions`]).
    discarded: BTreeMap<Id16, Vec<Hash32>>,
    /// The head the disk knows ([`Replica::set_stored_head`]).
    stored_head: Option<u64>,
    /// The last [`Pending::stamp`] given out.
    stamps: u64,
    /// Account vault: every key its `vault-keys` items ever held.
    seen_keys: SeenKeys,
    /// Account vault: who purged the last `vault-keys` item of a vault.
    keys_purged_by: BTreeMap<Id16, Id16>,
    /// The lowest commit counter of a record each vault key opened, by epoch
    /// and hash of the key.
    first_use: BTreeMap<(u32, Hash32), u64>,
    /// [`Replica::doubt_unused_keys`].
    doubts: bool,
}

/// The singleton kinds of the account vault (`spec/protocol.md` §6.1): the
/// item type and the canonical bytes of the key that identifies the copy
/// (key 20 `vault_id`, key 40 `account_id`; none for the settings).
fn singleton_of(content: &RecordContent) -> Option<(&'static str, Vec<u8>)> {
    let body = content.body()?;
    let (kind, key) = match body.item_type.as_str() {
        "vault-keys" => ("vault-keys", Some(20)),
        "contact" => ("contact", Some(40)),
        "account-settings" => ("account-settings", None),
        _ => return None,
    };
    let Some(key) = key else {
        return Some((kind, Vec::new()));
    };
    let bytes = zeroize::Zeroizing::new(pr_format::Wire::encode(body).ok()?);
    let value = crate::raw::map_entries(&bytes)?
        .into_iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.to_vec())?;
    Some((kind, value))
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
            rescued: BTreeMap::new(),
            account_vault: false,
            in_flight: None,
            discarded: BTreeMap::new(),
            stored_head: None,
            stamps: 0,
            seen_keys: SeenKeys::default(),
            keys_purged_by: BTreeMap::new(),
            first_use: BTreeMap::new(),
            doubts: false,
        }
    }

    /// An empty replica of the account vault (`vault_id` from the account
    /// genesis): as [`Replica::new`], and the singleton rule of
    /// `spec/protocol.md` §6.1 applies to `VaultKeysBody`, `ContactBody` and
    /// `AccountSettingsBody` items. In other vaults these item types are
    /// ordinary items.
    #[must_use]
    pub fn account_vault(device_id: Id16, vault_id: Id16) -> Self {
        Self {
            account_vault: true,
            ..Self::new(device_id, vault_id)
        }
    }

    /// Every key of the vault `vault_id` that a `vault-keys` item of this
    /// account vault ever held, by epoch, in the order they were seen (ADR
    /// 0790). Nothing a device writes later takes one away.
    pub fn seen_vault_keys(&self, vault_id: &Id16) -> impl Iterator<Item = (u32, &[SeenKey])> {
        self.seen_keys.of(vault_id)
    }

    /// Counts `key` among the keys of `epoch` that were ever seen for the
    /// vault `vault_id`: this device has read it before its replica was built
    /// anew from another branch of the account (ADR 0795). `used`: the lowest
    /// counter of a commit both branches have with a record it opened.
    pub fn keep_vault_key(
        &mut self,
        vault_id: &Id16,
        epoch: u32,
        key: &pr_format::Secret<32>,
        used: Option<u64>,
    ) {
        self.seen_keys.keep(vault_id, epoch, key, used);
    }

    /// Learns also from the content the waiting changes are based on, where
    /// the server still has that revision and this device has no key for it
    /// any more: after a lock, a client without storage may have no other
    /// copy of the keys.
    pub fn learn_from_bases(&mut self) {
        for (id, p) in &self.outbox {
            let Some(i) = self.items.get(id) else {
                continue;
            };
            if !matches!(i.status, ItemStatus::Open(_))
                && p.base_revision == Some(i.record.revision)
                && let Some(RecordContent::Item(body)) = &p.base
            {
                self.seen_keys.learn(body, i.record.epoch, false, None);
            }
        }
    }

    /// The device that purged a `vault-keys` item of the vault `vault_id`.
    #[must_use]
    pub fn vault_keys_purged_by(&self, vault_id: &Id16) -> Option<&Id16> {
        self.keys_purged_by.get(vault_id)
    }

    /// The lowest counter of a commit with a record that `key` has opened
    /// here as the key of `epoch`; `None` if it never opened one.
    #[must_use]
    pub fn first_use(&self, epoch: u32, key: &[u8; 32]) -> Option<u64> {
        self.first_use.get(&(epoch, pr_crypto::h(key))).copied()
    }

    /// From now on a record that does not open waits as if its key were
    /// missing, as long as no key of its epoch has opened anything: it may be
    /// the key that is wrong (ADR 0790). For vaults whose keys come from a
    /// `vault-keys` item.
    pub fn doubt_unused_keys(&mut self) {
        self.doubts = true;
    }

    /// Items an author purged early, with their last opened revisions.
    #[must_use]
    pub const fn rescued(&self) -> &BTreeMap<Id16, RescuedItem> {
        &self.rescued
    }

    /// Write the newest revision of a rescued item back as a new item
    /// (§6.1 re-creation: a fresh `item_id`; for an account-vault singleton,
    /// merged into the remaining item of its kind if there is one). Returns
    /// the id that holds the content.
    ///
    /// # Errors
    /// [`ReplicaError::UnknownItem`] if nothing is rescued under `item_id`;
    /// [`ReplicaError::Build`] if the random source fails;
    /// [`ReplicaError::Merge`].
    pub fn restore_rescued(&mut self, item_id: &Id16) -> Result<Id16, ReplicaError> {
        let body = self
            .rescued
            .get(item_id)
            .and_then(RescuedItem::latest)
            .ok_or(ReplicaError::UnknownItem)?
            .clone();
        let content = RecordContent::Item(alloc::boxed::Box::new(body));
        let id = match self.merge_into_singleton(None, &content)? {
            Some(into) => into,
            None => {
                let new = self.fresh_id()?;
                self.queue(new, None, content, None);
                new
            }
        };
        self.mark_unsaved(&id);
        self.rescued.remove(item_id);
        Ok(id)
    }

    /// Drop a rescued item. Returns `false` if nothing was rescued under
    /// `item_id`.
    pub fn discard_rescued(&mut self, item_id: &Id16) -> bool {
        self.rescued.remove(item_id).is_some()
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

    /// The device that wrote a current record this device cannot read, if
    /// no local change replaces it: the user sees the item as "damaged (by
    /// device X)" (`spec/protocol.md` §6.4).
    #[must_use]
    pub fn unreadable_by(&self, item_id: &Id16) -> Option<&Id16> {
        if self.outbox.contains_key(item_id) {
            return None;
        }
        let item = self.items.get(item_id)?;
        (!matches!(item.status, ItemStatus::Open(_))).then_some(&item.author_device)
    }

    /// Every item with [`Replica::unreadable_by`], and that device. None of
    /// them may disappear without a word, also not one without a revision
    /// this device ever read.
    pub fn unreadable(&self) -> impl Iterator<Item = (&Id16, &Id16)> {
        self.items
            .keys()
            .filter_map(|id| Some((id, self.unreadable_by(id)?)))
    }

    /// The content the user works with: as [`Replica::current`], but of an
    /// unreadable item the last revision that opened. `None` for a deleted
    /// item, and for an unreadable one of which no revision is kept or that
    /// was deleted before the unreadable record.
    #[must_use]
    pub fn usable_body(&self, item_id: &Id16) -> Option<&ItemBody> {
        if self.unreadable_by(item_id).is_some() {
            let item = self.items.get(item_id)?;
            let (_, _, body) = item.history.back().filter(|_| !item.deleted)?;
            return Some(body);
        }
        self.current(item_id)?.body()
    }

    /// All items with a [`Replica::usable_body`]: [`Replica::visible`] and
    /// the unreadable ones with their previous revision, which stays usable
    /// (`spec/protocol.md` §6.4).
    pub fn usable(&self) -> impl Iterator<Item = (&Id16, &ItemBody)> {
        let ids = self
            .items
            .keys()
            .chain(self.outbox.keys().filter(|k| !self.items.contains_key(*k)));
        ids.filter_map(|id| Some((id, self.usable_body(id)?)))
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

    /// Sets the local change of `id`, based on the current state.
    fn queue(
        &mut self,
        id: Id16,
        base: Option<(u64, Option<RecordContent>)>,
        content: RecordContent,
        reseal_to: Option<u32>,
    ) {
        self.stamps += 1;
        let (base_revision, base) = match base {
            Some((r, b)) => (Some(r), b),
            None => (None, None),
        };
        let pending = Pending {
            base_revision,
            base,
            content,
            reseal_to,
            seen: self.state.head().map(|h| h.counter),
            lineage: Vec::new(),
            stamp: self.stamps,
            unsaved: false,
        };
        self.outbox.insert(id, pending);
    }

    /// The local change of `id` is the user's, made just now.
    fn mark_unsaved(&mut self, id: &Id16) {
        if let Some(p) = self.outbox.get_mut(id) {
            p.unsaved = true;
        }
    }

    /// Replaces the content of an existing local change.
    fn amend(&mut self, id: &Id16, content: RecordContent) {
        if let Some(p) = self.outbox.get_mut(id) {
            if let Some(h) = content_hash(&p.content) {
                p.remember(h);
            }
            p.content = content;
            p.reseal_to = None;
            self.stamps += 1;
            p.stamp = self.stamps;
        }
    }

    /// Add a new item. Returns its fresh random `item_id`.
    ///
    /// # Errors
    /// [`ReplicaError::Build`] if the item does not fit into a record or the
    /// random source fails; nothing is changed then.
    pub fn create(&mut self, body: ItemBody) -> Result<Id16, ReplicaError> {
        let content = RecordContent::Item(alloc::boxed::Box::new(body));
        check_fits(&content)?;
        let id = self.fresh_id()?;
        self.queue(id, None, content, None);
        self.mark_unsaved(&id);
        Ok(id)
    }

    /// Change an item (or a pending new item). The change of a damaged item
    /// replaces the record that does not open.
    ///
    /// # Errors
    /// [`ReplicaError::UnknownItem`]; [`ReplicaError::NotEditable`] for a
    /// deleted or locked item; [`ReplicaError::Build`] if the new
    /// content does not fit into a record. Nothing is changed then.
    pub fn edit(&mut self, item_id: &Id16, body: ItemBody) -> Result<(), ReplicaError> {
        self.change(item_id, RecordContent::Item(alloc::boxed::Box::new(body)))
    }

    /// [`Replica::create`] that can be taken back.
    ///
    /// # Errors
    /// As [`Replica::create`].
    pub fn create_undoable(&mut self, body: ItemBody) -> Result<(Id16, Undo), ReplicaError> {
        let written = RecordContent::Item(alloc::boxed::Box::new(body.clone()));
        let item_id = self.create(body)?;
        let undo = Undo {
            item_id,
            before: None,
            written,
        };
        Ok((item_id, undo))
    }

    /// [`Replica::edit`] that can be taken back.
    ///
    /// # Errors
    /// As [`Replica::edit`].
    pub fn edit_undoable(&mut self, item_id: &Id16, body: ItemBody) -> Result<Undo, ReplicaError> {
        let before = self.outbox.get(item_id).cloned();
        let written = RecordContent::Item(alloc::boxed::Box::new(body.clone()));
        self.edit(item_id, body)?;
        Ok(Undo {
            item_id: *item_id,
            before,
            written,
        })
    }

    /// Takes a change back that could not be stored, so that "not saved"
    /// leaves the item as it was. Does nothing and returns `false` if the
    /// change was sent, merged or changed again meanwhile, or is being sent.
    ///
    /// The change before it counts as a new state ([`Replica::pending`]): a
    /// write whose outcome is unknown may have replaced its row on disk.
    pub fn undo(&mut self, undo: Undo) -> bool {
        let Some(p) = self.outbox.get(&undo.item_id) else {
            return false;
        };
        let sending = self.in_flight.as_ref().is_some_and(|f| {
            f.sent
                .iter()
                .any(|(id, _, c)| *id == undo.item_id && *c == undo.written)
        });
        if p.content != undo.written || sending {
            return false;
        }
        match undo.before {
            Some(mut b) if b.base_revision == p.base_revision => {
                self.stamps += 1;
                b.stamp = self.stamps;
                self.outbox.insert(undo.item_id, b);
            }
            // The change before this one was sent meanwhile and is the base.
            Some(b) if p.base.as_ref() == Some(&b.content) => {
                self.outbox.remove(&undo.item_id);
            }
            Some(_) => return false,
            None => {
                self.outbox.remove(&undo.item_id);
            }
        }
        true
    }

    /// Delete an item (a tombstone at the next commit).
    ///
    /// # Errors
    /// As [`Replica::edit`].
    pub fn delete(&mut self, item_id: &Id16) -> Result<(), ReplicaError> {
        if let Some(p) = self.outbox.get(item_id)
            && p.base_revision.is_none()
            && !self.items.contains_key(item_id)
            && !self.in_flight.as_ref().is_some_and(|f| f.covers(item_id))
            && self.behind().is_none()
        {
            // Never sent: nothing to delete on the server.
            self.discard(item_id);
            return Ok(());
        }
        self.change(item_id, RecordContent::Tombstone)?;
        self.hold_void(item_id);
        Ok(())
    }

    /// The stored head, if this replica has not reached it: whether a
    /// commit up to there holds an item is not known.
    fn behind(&self) -> Option<u64> {
        self.stored_head
            .filter(|s| self.state.head().is_none_or(|h| h.counter < *s))
    }

    /// The deletion of an item that a commit up to the stored head may hold
    /// waits for that head.
    fn hold_void(&mut self, item_id: &Id16) {
        if let Some(head) = self.behind()
            && let Some(p) = self.outbox.get_mut(item_id)
            && p.is_void()
        {
            p.seen = Some(head);
        }
    }

    /// Tells the replica the newest head that is known on this device. The
    /// stored pages may not lead there yet, for example because an author's
    /// chain entry is missing.
    pub fn set_stored_head(&mut self, counter: Option<u64>) {
        self.stored_head = counter;
    }

    /// Drops the change of an item that no commit holds, and remembers what
    /// was deleted.
    fn discard(&mut self, item_id: &Id16) {
        if let Some(mut p) = self.outbox.remove(item_id) {
            if !p.is_void()
                && let Some(h) = content_hash(&p.content)
            {
                p.remember(h);
            }
            self.discarded.insert(*item_id, p.lineage);
        }
    }

    fn change(&mut self, item_id: &Id16, content: RecordContent) -> Result<(), ReplicaError> {
        self.set_change(item_id, content)?;
        self.mark_unsaved(item_id);
        Ok(())
    }

    fn set_change(&mut self, item_id: &Id16, content: RecordContent) -> Result<(), ReplicaError> {
        check_fits(&content)?;
        if let Some(p) = self.outbox.get(item_id) {
            if matches!(p.content, RecordContent::Tombstone) {
                return Err(ReplicaError::NotEditable);
            }
            self.amend(item_id, content);
            return Ok(());
        }
        let item = self.items.get(item_id).ok_or(ReplicaError::UnknownItem)?;
        let base = match &item.status {
            ItemStatus::Open(base @ RecordContent::Item(_)) => Some(base.clone()),
            // As `restore_damaged`: what the record held is not known.
            ItemStatus::Damaged { .. } => None,
            ItemStatus::Open(_) | ItemStatus::Locked { .. } => {
                return Err(ReplicaError::NotEditable);
            }
        };
        let base = (item.record.revision, base);
        self.queue(*item_id, Some(base), content, None);
        Ok(())
    }

    /// Write the last good revision of a damaged item back as a new
    /// revision (`spec/protocol.md` §6.4). It changes nothing the user
    /// wrote: whatever another device writes there first wins.
    ///
    /// # Errors
    /// [`ReplicaError::UnknownItem`]; [`ReplicaError::NotEditable`] if the
    /// item is not damaged, a local change replaces it already, or it has no
    /// [`Replica::usable_body`].
    pub fn restore_damaged(&mut self, item_id: &Id16) -> Result<(), ReplicaError> {
        let item = self.items.get(item_id).ok_or(ReplicaError::UnknownItem)?;
        if !matches!(item.status, ItemStatus::Damaged { .. }) || self.outbox.contains_key(item_id) {
            return Err(ReplicaError::NotEditable);
        }
        let body = self.usable_body(item_id).ok_or(ReplicaError::NotEditable)?;
        let content = RecordContent::Item(alloc::boxed::Box::new(body.clone()));
        let base = (item.record.revision, Some(content.clone()));
        self.queue(*item_id, Some(base), content, None);
        self.mark_unsaved(item_id);
        Ok(())
    }

    /// Decides which of the records whose key is not here still wait for it:
    /// those under one of `epochs`. For any other nobody can have the key any
    /// more, so it is damaged like a record that does not open, and what was
    /// readable before can be used and written back. Call it with the
    /// replica at the server's head. A later call may decide otherwise, and a
    /// key that arrives after all opens the record ([`Replica::reopen`]).
    /// Returns how many were given up.
    pub fn judge_waiting(&mut self, epochs: Option<RangeInclusive<u32>>) -> usize {
        let mut n = 0;
        for i in self.items.values_mut() {
            let epoch = i.record.epoch;
            let waits = epochs.as_ref().is_some_and(|w| w.contains(&epoch));
            if matches!(i.status, ItemStatus::Locked { .. }) && !waits {
                i.given_up = true;
                i.status = ItemStatus::Damaged {
                    by_device: i.author_device,
                    damage: Damage::ItemKey,
                };
                n += 1;
            } else if i.given_up && waits {
                i.given_up = false;
                i.status = ItemStatus::Locked { epoch };
            }
        }
        if n > 0 {
            // A local change that waited for the key replaces the record.
            self.rebase(&mut PullReport::default());
        }
        n
    }

    /// Local changes no commit can take as things are, after a pull to the
    /// server's head: they wait for a key, or could not be merged.
    #[must_use]
    pub fn held_back(&self) -> usize {
        let waits = |(id, p): &(&Id16, &Pending)| {
            !p.is_void()
                && (self.held(p) || p.base_revision != self.state.item(id).map(|s| s.revision))
        };
        self.outbox.iter().filter(waits).count()
    }

    /// Queue every item whose record is below `epoch` for re-encryption
    /// under `VK[epoch]` (key rotation, `spec/protocol.md` §8.1 step 2), a
    /// damaged one with its [`Replica::usable_body`]. Returns how many were
    /// queued.
    pub fn queue_reseal(&mut self, epoch: u32) -> usize {
        let below: Vec<(Id16, u64, RecordContent)> = self
            .items
            .iter()
            .filter(|(id, i)| i.record.epoch < epoch && !self.outbox.contains_key(*id))
            .filter_map(|(id, i)| match &i.status {
                ItemStatus::Open(c @ RecordContent::Item(_)) => {
                    Some((*id, i.record.revision, c.clone()))
                }
                ItemStatus::Damaged { .. } => {
                    let body = alloc::boxed::Box::new(self.usable_body(id)?.clone());
                    Some((*id, i.record.revision, RecordContent::Item(body)))
                }
                _ => None,
            })
            .collect();
        let n = below.len();
        for (id, revision, c) in below {
            self.queue(id, Some((revision, Some(c.clone()))), c, Some(epoch));
        }
        n
    }

    /// Queue the items of `epoch` that opened with another key than `key`,
    /// the one of that epoch: only devices that know the other key can read
    /// them ([`VaultKeys::others`]). Returns how many were queued.
    pub fn queue_rekey(&mut self, epoch: u32, key: &[u8; 32]) -> usize {
        let right = Some(pr_crypto::h(key));
        let other: Vec<(Id16, u64, RecordContent)> = self
            .items
            .iter()
            .filter(|(id, i)| {
                i.record.epoch == epoch && i.opened_by != right && !self.outbox.contains_key(*id)
            })
            .filter_map(|(id, i)| match &i.status {
                ItemStatus::Open(c @ RecordContent::Item(_)) => {
                    Some((*id, i.record.revision, c.clone()))
                }
                _ => None,
            })
            .collect();
        let n = other.len();
        for (id, revision, c) in other {
            self.queue(id, Some((revision, Some(c.clone()))), c, Some(epoch));
        }
        n
    }

    fn open(&self, keys: &impl VaultKeys, record: &Record, author: Id16) -> Opened {
        let epoch = record.epoch;
        let unproven = || {
            let mut used = self.first_use.range((epoch, [0; 32])..=(epoch, [0xff; 32]));
            self.doubts && used.next().is_none()
        };
        let (status, by) = match open_by(keys, record) {
            Ok((c, by)) => (ItemStatus::Open(c), by),
            Err(OpenError::MissingKey { epoch }) => (ItemStatus::Locked { epoch }, None),
            Err(OpenError::Damaged(Damage::ItemKey)) if unproven() => {
                (ItemStatus::Locked { epoch }, None)
            }
            Err(OpenError::Damaged(damage)) => {
                let by_device = author;
                (ItemStatus::Damaged { by_device, damage }, None)
            }
        };
        Opened { status, by }
    }

    fn set_item(&mut self, record: Record, opened: Opened, origin: Origin) {
        let Opened { status, by } = opened;
        let Origin {
            author,
            since,
            commit,
        } = origin;
        if let Some(key) = by {
            let first = self.first_use.entry((record.epoch, key)).or_insert(commit);
            *first = commit.min(*first);
        }
        if self.account_vault
            && let ItemStatus::Open(RecordContent::Item(body)) = &status
        {
            let before = self.items.get(&record.item_id);
            let before = before.and_then(|i| i.history.back()).map(|(_, _, b)| b);
            let first = record.revision == 1;
            self.seen_keys.learn(body, record.epoch, first, before);
        }
        let limit = self.history_limit;
        let id = record.item_id;
        let (mut history, before) = self
            .items
            .remove(&id)
            .map(|i| (i.history, i.deleted))
            .unwrap_or_default();
        let deleted = match &status {
            ItemStatus::Open(c) => matches!(c, RecordContent::Tombstone),
            _ => before,
        };
        if let ItemStatus::Open(RecordContent::Item(body)) = &status {
            history.push_back((record.revision, author, (**body).clone()));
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
                deleted,
                commit,
                opened_by: by,
                given_up: false,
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
        // Author and time of the latest op of each item in the page that no
        // later commit of the page purges.
        let mut writer: BTreeMap<Id16, Origin> = BTreeMap::new();
        for c in &outcome.commits {
            for op in &c.ops {
                let origin = Origin {
                    author: c.author_device_id,
                    since: c.time,
                    commit: c.counter,
                };
                writer.insert(op.item_id, origin);
            }
            for p in &c.purged {
                writer.remove(p);
            }
        }
        // Exactly one record per such item, each the state's (ADR 0627):
        // never install a record the verified state does not hold.
        if outcome.records.len() != writer.len() {
            return Err(ReplicaError::Unverified);
        }
        let mut seen = BTreeSet::new();
        for r in &outcome.records {
            let hash = record_hash(r).map_err(|_| ReplicaError::Unverified)?;
            let matches = outcome
                .state
                .item(&r.item_id)
                .is_some_and(|s| s.revision == r.revision && s.record_hash == hash);
            if !matches || !writer.contains_key(&r.item_id) || !seen.insert(r.item_id) {
                return Err(ReplicaError::Unverified);
            }
        }
        let mut report = PullReport::default();
        let mut in_page: BTreeMap<Id16, u64> = BTreeMap::new();
        for c in &outcome.commits {
            self.commits.insert(c.counter, c.commit_hash);
            for op in &c.ops {
                in_page.insert(op.item_id, c.time);
            }
            for p in &c.purged {
                let written = in_page.remove(p);
                self.purge_local(p, c, written, &mut report);
            }
        }
        for r in outcome.records {
            let origin = writer
                .get(&r.item_id)
                .copied()
                .ok_or(ReplicaError::Unverified)?;
            let author = origin.author;
            let opened = self.open(keys, &r, author);
            match &opened.status {
                ItemStatus::Damaged { damage, .. } => {
                    report.damaged.push((r.item_id, author, *damage))
                }
                ItemStatus::Locked { .. } => report.locked.push(r.item_id),
                ItemStatus::Open(_) => {}
            }
            self.set_item(r, opened, origin);
        }
        self.state = outcome.state;
        self.settle();
        self.rebase(&mut report);
        self.drop_voids();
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
        if self.account_vault
            && let Some(keys) = item.as_ref().and_then(|i| {
                i.history
                    .iter()
                    .rev()
                    .find_map(|(_, _, b)| vault_keys_of(b))
            })
        {
            self.keys_purged_by
                .insert(keys.vault_id, commit.author_device_id);
        }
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
            // Data preservation (ADR 0627): the purge is applied, but the
            // last opened revisions stay restorable.
            if let Some(i) = item
                && !i.history.is_empty()
            {
                self.rescued.insert(
                    *item_id,
                    RescuedItem {
                        purged_by: commit.author_device_id,
                        purged_at: commit.time,
                        history: i.history.into_iter().map(|(r, _, b)| (r, b)).collect(),
                    },
                );
            }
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
        // The records are exactly the state's items (ADR 0627).
        if records.len() != state.items().len() {
            return Err(ReplicaError::Unverified);
        }
        for (r, (id, s)) in records.iter().zip(state.items()) {
            let hash = record_hash(r).map_err(|_| ReplicaError::Unverified)?;
            if r.item_id != *id || r.revision != s.revision || hash != s.record_hash {
                return Err(ReplicaError::Unverified);
            }
        }
        let mut report = PullReport::default();
        let old = core::mem::take(&mut self.items);
        for r in records {
            // The snapshot does not say who wrote older revisions: keep what
            // this device knew if the record is unchanged, else name the
            // head commit's author.
            let origin = match old.get(&r.item_id) {
                Some(i) if i.record == r => i.origin(),
                _ => Origin {
                    author: head.author_device_id,
                    since: head.time,
                    commit: head.counter,
                },
            };
            let author = origin.author;
            let opened = self.open(keys, &r, author);
            match &opened.status {
                ItemStatus::Damaged { damage, .. } => {
                    report.damaged.push((r.item_id, author, *damage))
                }
                ItemStatus::Locked { .. } => report.locked.push(r.item_id),
                ItemStatus::Open(_) => {}
            }
            if let Some(prev) = old.get(&r.item_id) {
                self.items.insert(r.item_id, prev.clone());
            }
            self.set_item(r, opened, origin);
        }
        self.commits.insert(head.counter, head.commit_hash);
        self.state = state;
        self.settle();
        self.rebase(&mut report);
        Ok(report)
    }

    /// Tries the records again that did not open, after a vault key arrived:
    /// the locked ones, and the damaged ones that failed at the vault key.
    pub fn reopen(&mut self, keys: &impl VaultKeys) -> Result<PullReport, ReplicaError> {
        let mut report = PullReport::default();
        let closed: Vec<Id16> = self
            .items
            .iter()
            .filter(|(_, i)| match i.status {
                ItemStatus::Locked { .. } => true,
                ItemStatus::Damaged { damage, .. } => damage == Damage::ItemKey,
                ItemStatus::Open(_) => false,
            })
            .map(|(id, _)| *id)
            .collect();
        // Twice: what opens in the first round proves the key of its epoch,
        // which decides about the others.
        for last in [false, true] {
            for id in &closed {
                let Some(item) = self.items.get(id) else {
                    continue;
                };
                if matches!(item.status, ItemStatus::Open(_)) {
                    continue;
                }
                let was_locked = matches!(item.status, ItemStatus::Locked { .. });
                let (record, origin) = (item.record.clone(), item.origin());
                let opened = self.open(keys, &record, origin.author);
                match &opened.status {
                    ItemStatus::Open(_) => {}
                    ItemStatus::Damaged { damage, .. } if last && was_locked => {
                        report.damaged.push((*id, origin.author, *damage));
                    }
                    ItemStatus::Locked { .. } if last && was_locked => {
                        report.locked.push(*id);
                        continue;
                    }
                    // Whether a record waits after all is judged apart.
                    _ => continue,
                }
                self.set_item(record, opened, origin);
            }
        }
        self.settle();
        self.rebase(&mut report);
        Ok(report)
    }

    /// Whether the replica has not reached the head this change was made
    /// at: a stale copy cannot tell a purged item from one it does not know
    /// yet, nor an older revision from a newer one.
    fn held(&self, p: &Pending) -> bool {
        p.seen
            .is_some_and(|s| self.state.head().is_none_or(|h| h.counter < s))
    }

    /// The commit in flight has its answer once a commit with its counter
    /// is known: if it is that commit, what it holds is the base of the
    /// changes made since; if not, it can never be accepted any more.
    fn settle(&mut self) {
        let Some(f) = &self.in_flight else { return };
        let counter = f.head.counter;
        let Some(hash) = self.commits.get(&counter) else {
            // A snapshot jumped over it: the lineage has to do.
            if self.state.head().is_some_and(|h| h.counter >= counter) {
                self.abandon_send();
            }
            return;
        };
        if *hash == f.head.commit_hash {
            for (id, revision, sent) in f.sent.clone() {
                self.rebase_onto_own(&id, revision, sent, counter);
            }
        }
        self.abandon_send();
    }

    /// This device's commit at `counter` holds `sent` for the item: the
    /// local change is done, or continues from there.
    fn rebase_onto_own(&mut self, id: &Id16, revision: u64, sent: RecordContent, counter: u64) {
        let Some(p) = self.outbox.get_mut(id) else {
            return;
        };
        if p.seen.is_some_and(|s| s >= counter) {
            return;
        }
        if p.content == sent {
            self.outbox.remove(id);
            return;
        }
        p.base_revision = Some(revision);
        p.base = Some(sent);
        p.seen = Some(counter);
        self.stamps += 1;
        p.stamp = self.stamps;
    }

    /// Forgets deletions of items that never reached a commit.
    fn drop_voids(&mut self) {
        let void: Vec<Id16> = self
            .outbox
            .iter()
            .filter(|(id, p)| {
                p.is_void()
                    && !self.held(p)
                    && self.state.item(id).is_none()
                    && !self.in_flight.as_ref().is_some_and(|f| f.covers(id))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in void {
            self.discard(&id);
        }
    }

    /// Bring every local change onto the current state: merge with remote
    /// changes, re-create changes to purged items under a new id, drop
    /// changes that the state already holds. A change that cannot be merged
    /// is never dropped (ADR 0720).
    fn rebase(&mut self, report: &mut PullReport) {
        let ids: Vec<Id16> = self.outbox.keys().copied().collect();
        for id in ids {
            let Some(mut p) = self.outbox.remove(&id) else {
                continue;
            };
            let current = self.state.item(&id).map(|s| s.revision);
            if !self.held(&p) && p.base_revision != current {
                match self.rebase_one(id, p, current, report) {
                    Some(kept) => p = kept,
                    None => continue,
                }
            } else if p.base.is_none()
                && let Some(ItemStatus::Open(c)) = self.items.get(&id).map(|i| &i.status)
                && !self.held(&p)
            {
                p.base = Some(c.clone());
            }
            self.outbox.insert(id, p);
        }
        self.deduplicate_singletons(report);
    }

    /// The change `p` of an item whose revision is no longer the one it is
    /// based on. Returns what stays pending under the item's id.
    fn rebase_one(
        &mut self,
        id: Id16,
        mut p: Pending,
        current: Option<u64>,
        report: &mut PullReport,
    ) -> Option<Pending> {
        let seen = self.state.head().map(|h| h.counter);
        let Some(rev) = current else {
            // The item was purged meanwhile (§6.1 re-creation).
            if !matches!(p.content, RecordContent::Item(_)) || p.reseal_to.is_some() {
                return None;
            }
            match self.merge_into_singleton(p.base.as_ref(), &p.content) {
                Ok(Some(into)) => report.singleton_merged.push((id, into)),
                Ok(None) => match self.fresh_id() {
                    Ok(new) => {
                        report.recreated.push((id, new));
                        self.queue(new, None, p.content, None);
                    }
                    Err(_) => return Some(p),
                },
                Err(_) => return Some(p),
            }
            return None;
        };
        let Some(item) = self.items.get(&id) else {
            return Some(p);
        };
        let remote = match &item.status {
            ItemStatus::Open(c) => c.clone(),
            // Locked: wait for the key, keep the change as is.
            ItemStatus::Locked { .. } => return Some(p),
            // Damaged: the local change replaces the unreadable revision.
            ItemStatus::Damaged { .. } => {
                p.base_revision = Some(rev);
                p.seen = seen;
                self.stamps += 1;
                p.stamp = self.stamps;
                return Some(p);
            }
        };
        if p.reseal_to.is_some_and(|e| item.record.epoch >= e) {
            return None;
        }
        let author = item.author_device;
        // An earlier content of this very change, uploaded by this device
        // (another process that shares the store): nothing to merge.
        let content = if author == self.device_id && p.descends_from(&remote) {
            p.content.clone()
        } else {
            let merged = merge_content(
                p.base.as_ref(),
                ContentSide {
                    content: &p.content,
                    device_id: self.device_id,
                },
                ContentSide {
                    content: &remote,
                    device_id: author,
                },
            )
            .ok()
            .filter(|m| check_fits(&m.content).is_ok());
            let Some(merged) = merged else {
                return self.split(id, p, report);
            };
            report.merged.push(id);
            report.conflicts_added += merged.conflicts_added;
            if merged.deletion_dropped {
                report.deletion_dropped.push(id);
            }
            merged.content
        };
        if same_content(&content, &remote) && p.reseal_to.is_none() {
            return None;
        }
        if let Some(h) = content_hash(&p.content)
            && content != p.content
        {
            p.remember(h);
        }
        self.stamps += 1;
        Some(Pending {
            base_revision: Some(rev),
            base: Some(remote),
            content,
            reseal_to: p.reseal_to,
            seen,
            lineage: p.lineage,
            stamp: self.stamps,
            unsaved: p.unsaved,
        })
    }

    /// The merge of `p` failed or is too large: the item keeps the remote
    /// content, the local content becomes a new item. An account-vault
    /// singleton must not get a second copy: its change stays pending and
    /// is not sent.
    fn split(&mut self, id: Id16, p: Pending, report: &mut PullReport) -> Option<Pending> {
        if !matches!(p.content, RecordContent::Item(_))
            || (self.account_vault && singleton_of(&p.content).is_some())
        {
            return Some(p);
        }
        let Ok(new) = self.fresh_id() else {
            return Some(p);
        };
        self.queue(new, None, p.content, None);
        report.split.push((id, new));
        report.conflicts_added += 1;
        None
    }

    /// For an account-vault singleton `content`: merge it (three-way if
    /// `base` is kept, else without base) into the item of the same kind and
    /// key that the state holds, as a local change of that item. Returns
    /// that item's id, or `None` if `content` is no singleton or the state
    /// holds no such item (`spec/protocol.md` §6.1).
    fn merge_into_singleton(
        &mut self,
        base: Option<&RecordContent>,
        content: &RecordContent,
    ) -> Result<Option<Id16>, ReplicaError> {
        if !self.account_vault {
            return Ok(None);
        }
        let Some(kind) = singleton_of(content) else {
            return Ok(None);
        };
        let target = self.items.iter().find_map(|(id, i)| match &i.status {
            ItemStatus::Open(c) if singleton_of(c).as_ref() == Some(&kind) => Some(*id),
            _ => None,
        });
        let Some(target) = target else {
            return Ok(None);
        };
        self.merge_change_into(target, base, content, self.device_id)?;
        Ok(Some(target))
    }

    /// Merge `content` into the current content of `target` (its local
    /// change if there is one) and keep the result as `target`'s local
    /// change.
    fn merge_change_into(
        &mut self,
        target: Id16,
        base: Option<&RecordContent>,
        content: &RecordContent,
        content_device: Id16,
    ) -> Result<(), ReplicaError> {
        let item = self.items.get(&target).ok_or(ReplicaError::UnknownItem)?;
        let ItemStatus::Open(committed) = &item.status else {
            return Err(ReplicaError::NotEditable);
        };
        let (current, current_device) = match self.outbox.get(&target) {
            Some(p) => (&p.content, self.device_id),
            None => (committed, item.author_device),
        };
        let merged = merge_content(
            base,
            ContentSide {
                content,
                device_id: content_device,
            },
            ContentSide {
                content: current,
                device_id: current_device,
            },
        )?;
        check_fits(&merged.content)?;
        if self.outbox.contains_key(&target) {
            self.amend(&target, merged.content);
        } else if !same_content(&merged.content, committed) {
            let base = (item.record.revision, Some(committed.clone()));
            self.queue(target, Some(base), merged.content, None);
        }
        Ok(())
    }

    /// Two copies of one account-vault singleton in the state: merge each
    /// later copy into the one with the smallest `item_id` and delete it
    /// (`spec/protocol.md` §6.1). Every device does the same, so their
    /// commits converge.
    /// Copies that do not merge stay as they are.
    fn deduplicate_singletons(&mut self, report: &mut PullReport) {
        if !self.account_vault {
            return;
        }
        let mut first: BTreeMap<(&'static str, Vec<u8>), Id16> = BTreeMap::new();
        let mut copies: Vec<(Id16, Id16)> = Vec::new();
        // `items` iterates in ascending `item_id` order.
        for (id, i) in &self.items {
            let ItemStatus::Open(c) = &i.status else {
                continue;
            };
            if self
                .outbox
                .get(id)
                .is_some_and(|p| matches!(p.content, RecordContent::Tombstone))
            {
                continue;
            }
            if let Some(kind) = singleton_of(c) {
                match first.get(&kind) {
                    Some(keep) => copies.push((*id, *keep)),
                    None => {
                        first.insert(kind, *id);
                    }
                }
            }
        }
        for (copy, keep) in copies {
            let Some(content) = self.current(&copy).cloned() else {
                continue;
            };
            let device = match self.outbox.get(&copy) {
                Some(_) => self.device_id,
                None => self
                    .items
                    .get(&copy)
                    .map_or(self.device_id, |i| i.author_device),
            };
            if self.merge_change_into(keep, None, &content, device).is_ok()
                && self.set_change(&copy, RecordContent::Tombstone).is_ok()
            {
                report.singleton_deduplicated.push((copy, keep));
            }
        }
    }

    /// Build the next commit from the outbox (at most 500 records and about
    /// 7 MiB of records; call again after it was accepted for the rest),
    /// with purges of tombstones older than 180 days. `None` if there is
    /// nothing to commit.
    ///
    /// Only changes based on the state's current revision are taken (a locked
    /// item's too: the change was made on that very revision). Others are
    /// left for later: they wait for a key or for the rest of a pull.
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
            if self.held(p) {
                continue;
            }
            // The change was based on the local record; it must be the
            // state's, or the commit would overwrite content this device
            // never saw (ADR 0627).
            let state_item = self.state.item(id);
            let consistent = match (self.items.get(id), state_item) {
                (Some(i), Some(s)) => {
                    i.record.revision == s.revision
                        && record_hash(&i.record).map_err(|_| BuildError::Encode)? == s.record_hash
                }
                (None, None) => true,
                _ => false,
            };
            if !consistent {
                return Err(BuildError::StateMismatch);
            }
            let current = state_item.map(|s| s.revision);
            if p.base_revision != current || (p.is_void() && current.is_none()) {
                continue;
            }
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
            let origin = Origin {
                author: self.device_id,
                since: c.time,
                commit: head.counter,
            };
            // Changed again since the commit was built: the newer change
            // stays, based on what was committed.
            if let ItemStatus::Open(c) = &committed.status {
                self.rebase_onto_own(&r.item_id, r.revision, c.clone(), head.counter);
            }
            self.set_item(r.clone(), committed, origin);
        }
        self.state = built.state.clone();
        if self
            .in_flight
            .as_ref()
            .is_some_and(|f| f.head.counter <= head.counter)
        {
            self.abandon_send();
        }
        Ok(())
    }

    /// The local changes with a stamp that differs whenever a change does,
    /// so a client can tell what its disk does not hold yet.
    pub fn pending(&self) -> impl Iterator<Item = (&Id16, u64)> {
        self.outbox.iter().map(|(id, p)| (id, p.stamp))
    }

    /// Whether the user changed the item here and the disk does not hold
    /// that yet ([`Replica::mark_saved`]). Such a change is later than what
    /// another process has written. Anything else pending came from the disk
    /// or was only merged with a pull.
    #[must_use]
    pub fn is_unsaved(&self, item_id: &Id16) -> bool {
        self.outbox.get(item_id).is_some_and(|p| p.unsaved)
    }

    /// The disk holds the change of `item_id` as it was at `stamp`.
    pub fn mark_saved(&mut self, item_id: &Id16, stamp: u64) {
        if let Some(p) = self.outbox.get_mut(item_id)
            && p.stamp == stamp
        {
            p.unsaved = false;
        }
    }

    /// The local change of an item as it goes to disk.
    #[must_use]
    pub fn outbox_entry(&self, item_id: &Id16) -> Option<OutboxEntry> {
        let p = self.outbox.get(item_id)?;
        Some(OutboxEntry {
            item_id: *item_id,
            base_revision: p.base_revision,
            base: p.base.clone(),
            content: p.content.clone(),
            reseal_to: p.reseal_to,
            seen: p.seen,
            lineage: p.lineage.clone(),
        })
    }

    /// The commit whose fate is not known, if any.
    #[must_use]
    pub const fn in_flight(&self) -> Option<&InFlight> {
        self.in_flight.as_ref()
    }

    /// `built` (from [`Replica::prepare_commit`] on the current state) is
    /// about to be sent. Until a commit with its counter is known, it is
    /// the only commit to send ([`Replica::in_flight`]).
    pub fn begin_send(&mut self, built: &BuiltCommit) {
        let sent = built
            .records
            .iter()
            .filter_map(|r| {
                let p = self.outbox.get(&r.item_id)?;
                Some((r.item_id, r.revision, p.content.clone()))
            })
            .collect();
        self.in_flight = Some(InFlight {
            request: pr_format::CommitPushRequest {
                commit: built.commit.clone(),
                records: built.records.clone(),
            },
            head: built.head(),
            sent,
        });
    }

    /// The commit in flight was not and will not be accepted.
    pub fn abandon_send(&mut self) {
        self.in_flight = None;
        self.drop_voids();
    }

    /// Another process that shares the store has dealt with the change of
    /// `item_id`: it is gone from the disk.
    pub fn forget_pending(&mut self, item_id: &Id16) {
        self.outbox.remove(item_id);
    }

    /// Deletes items again that were deleted here before any commit held
    /// them, and that another process sharing the store has kept or sent
    /// since. As in a merge, a deletion only applies to what the user
    /// deleted: an item that was changed by the other process stays.
    /// Returns those. Call it after [`Replica::absorb`].
    pub fn repeat_deletions(&mut self) -> Vec<Id16> {
        let mut kept = Vec::new();
        for (id, deleted) in core::mem::take(&mut self.discarded) {
            let known = |c: &RecordContent| content_hash(c).is_some_and(|h| deleted.contains(&h));
            if let Some(content) = self.current(&id) {
                if matches!(content, RecordContent::Tombstone) {
                    continue;
                }
                if !known(content) || self.delete(&id).is_err() {
                    kept.push(id);
                }
            } else if self.items.contains_key(&id) {
                // Not readable here, so not known to be what was deleted.
                kept.push(id);
            } else {
                let sending = self
                    .in_flight
                    .as_ref()
                    .and_then(|f| f.sent.iter().find(|(i, _, _)| *i == id));
                match sending {
                    Some((_, _, content)) if !known(content) => kept.push(id),
                    // A commit this replica has not reached may hold it.
                    None if self.behind().is_none() => {
                        self.discarded.insert(id, deleted);
                    }
                    _ => {
                        self.queue(id, None, RecordContent::Tombstone, None);
                        self.mark_unsaved(&id);
                        self.hold_void(&id);
                        if let Some(p) = self.outbox.get_mut(&id) {
                            p.lineage = deleted;
                        }
                    }
                }
            }
        }
        kept
    }

    /// Forgets the deletions of never-sent items for which `open` is false:
    /// the disk does not hold the item any more either.
    pub fn retain_discarded(&mut self, open: impl Fn(&Id16) -> bool) {
        self.discarded.retain(|id, _| open(id));
    }

    /// Takes over what the disk holds: the entries, oldest first, and the
    /// commit in flight (which replaces this replica's). An entry is later
    /// than what is already here of the same item, unless the user has made
    /// that change here since ([`Replica::is_unsaved`]). Call it after the
    /// stored pages were replayed; changes whose head is not reached yet
    /// wait for the next pull.
    pub fn absorb(&mut self, entries: Vec<OutboxEntry>, in_flight: Option<InFlight>) -> PullReport {
        let mut report = PullReport::default();
        for e in entries {
            self.absorb_entry(e, &mut report);
        }
        self.in_flight = in_flight;
        self.settle();
        self.drop_voids();
        self.rebase(&mut report);
        report
    }

    fn absorb_entry(&mut self, e: OutboxEntry, report: &mut PullReport) {
        self.stamps += 1;
        let id = e.item_id;
        let theirs = Pending {
            base_revision: e.base_revision,
            base: e.base,
            content: e.content,
            reseal_to: e.reseal_to,
            seen: e.seen,
            lineage: e.lineage,
            stamp: self.stamps,
            unsaved: false,
        };
        let Some(ours) = self.outbox.remove(&id) else {
            self.outbox.insert(id, theirs);
            return;
        };
        let unsaved = ours.unsaved;
        let (old, new) = if unsaved {
            (theirs, ours)
        } else {
            (ours, theirs)
        };
        // One of them continues the other.
        if new.content == old.content || new.descends_from(&old.content) {
            self.outbox.insert(id, new);
            return;
        }
        if old.descends_from(&new.content) {
            self.outbox.insert(id, old);
            return;
        }
        // Two changes of one item by this device: the base both know, the
        // later one wins. The result continues from the later base.
        let (first, last) = if old.seen <= new.seen {
            (&old, &new)
        } else {
            (&new, &old)
        };
        let merged = merge_content(
            first.base.as_ref(),
            ContentSide {
                content: &old.content,
                device_id: self.device_id,
            },
            ContentSide {
                content: &new.content,
                device_id: self.device_id,
            },
        )
        .ok()
        .filter(|m| check_fits(&m.content).is_ok());
        let Some(merged) = merged else {
            if let Some(kept) = self.split(id, old, report) {
                // No second copy possible: the later one stays.
                self.outbox.insert(id, kept);
            }
            self.outbox.insert(id, new);
            return;
        };
        report.merged.push(id);
        report.conflicts_added += merged.conflicts_added;
        let mut p = Pending {
            base_revision: last.base_revision,
            base: last.base.clone(),
            content: merged.content,
            reseal_to: None,
            seen: last.seen,
            lineage: new.lineage.clone(),
            stamp: self.stamps,
            unsaved,
        };
        for h in old.lineage.iter().copied().chain(
            [&old.content, &new.content]
                .into_iter()
                .filter_map(content_hash),
        ) {
            p.remember(h);
        }
        self.outbox.insert(id, p);
    }

    /// Takes the records of an outbox row of format version 1 back as local
    /// changes (ADR 0720, migration). Version 1 stored prepared commits:
    /// records sealed under the vault key, without base content. `seen` is
    /// the head the row's commit was built on.
    ///
    /// A record whose base is still the state's revision of its item
    /// becomes the pending change of that item. A record whose base no
    /// longer matches (the state moved on before the restart) never
    /// overwrites: item content is kept as a new item, a deletion is
    /// dropped. If the state has not reached `seen`, the change waits for
    /// the pull. Returns how many changes were taken back.
    ///
    /// # Errors
    /// [`ReplicaError::Unverified`] if a record is of another vault or does
    /// not open under `keys`: nothing is taken over.
    pub fn restore_pending(
        &mut self,
        records: &[Record],
        seen: Option<u64>,
        keys: &impl VaultKeys,
    ) -> Result<usize, ReplicaError> {
        let mut opened = Vec::with_capacity(records.len());
        for r in records {
            if r.vault_id != *self.state.vault_id() {
                return Err(ReplicaError::Unverified);
            }
            let content = open_record(keys, r).map_err(|_| ReplicaError::Unverified)?;
            opened.push((r.item_id, r.base_revision, content));
        }
        let behind = seen.is_some_and(|s| self.state.head().is_none_or(|h| h.counter < s));
        let mut report = PullReport::default();
        let mut n = 0;
        for (id, base_revision, content) in opened {
            let current = self.state.item(&id).map(|s| s.revision);
            let tombstone = matches!(content, RecordContent::Tombstone);
            let local = match self.items.get(&id).map(|i| &i.status) {
                Some(ItemStatus::Open(c)) => Some(c.clone()),
                _ => None,
            };
            let (item_id, base_revision, base) = if behind {
                (id, base_revision, None)
            } else if base_revision == current {
                if tombstone && current.is_none() {
                    continue;
                }
                (id, base_revision, local)
            } else if tombstone || local.as_ref() == Some(&content) {
                continue;
            } else {
                (self.fresh_id()?, None, None)
            };
            let entry = OutboxEntry {
                item_id,
                base_revision,
                base,
                content,
                reseal_to: None,
                seen,
                lineage: Vec::new(),
            };
            self.absorb_entry(entry, &mut report);
            n += 1;
        }
        Ok(n)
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
