// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The local outbox on disk (ADR 0720, 0721): every unsent change of a
//! vault, the commit in flight, and the verified pages they build on.
//!
//! Memory and disk meet in two places only. [`RealClient::flush`] brings
//! the disk to what the replica holds, in one transaction; a change counts
//! as saved when it returned. [`RealClient::refresh`] brings the replica to
//! what the disk holds: at unlock, and whenever another process or browser
//! context wrote to the same store meanwhile. Every write names the
//! generation of the vault's rows it was computed from and is refused if
//! another writer was faster, so nobody overwrites what they have not seen.
//!
//! Rows of the `outbox` table (keys start with the vault id):
//! - `vault ‖ order (u64) ‖ random (16)`: one change of one item
//!   ([`OutboxEntry`]), written once and never altered;
//! - `vault ‖ ff×8 ‖ 00×16`: the commit in flight ([`InFlight`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

use pr_account::{ChainState, DeviceKeys};
use pr_format::{CommitsResponse, Hash32, Id16, VaultHead, Wire};
use pr_store::{Entries, Guard, StoreOp, Table};
use pr_vault::{AuthorTable, InFlight, Keyring, OutboxEntry, Replica};

use super::{AccountState, RealClient, internal, local_seal, verified};
use crate::*;

/// `meta`: number of the last write to a vault's outbox (ADR 0721).
const META_GENERATION: &[u8] = b"outbox-generation/";
/// `meta`: the newest verified head whose page was stored.
const META_HEAD: &[u8] = b"vault-head/";
const ROW_LEN: usize = 40;
const PAGE_LEN: usize = 24;
/// Rounds of losing against another writer before giving up.
const MAX_ROUNDS: usize = 50;

fn meta_key(prefix: &[u8], vault_id: &Id16) -> Vec<u8> {
    [prefix, vault_id].concat()
}

fn marker_key(vault_id: &Id16) -> Vec<u8> {
    [&vault_id[..], &[0xff; 8], &[0; 16]].concat()
}

fn page_key(vault_id: &Id16, counter: u64) -> Vec<u8> {
    [&vault_id[..], &counter.to_be_bytes()].concat()
}

fn encode_head(h: &VaultHead) -> Vec<u8> {
    [&[1u8][..], &h.counter.to_be_bytes(), &h.commit_hash].concat()
}

fn decode_head(b: &[u8]) -> Option<VaultHead> {
    let (counter, hash) = b.strip_prefix(&[1])?.split_first_chunk::<8>()?;
    Some(VaultHead {
        counter: u64::from_be_bytes(*counter),
        commit_hash: hash.try_into().ok()?,
    })
}

/// The writes that store the first page of a new vault.
pub(super) fn first_page_ops(vault_id: &Id16, head: &VaultHead, page: Vec<u8>) -> Vec<StoreOp> {
    page_ops(vault_id, vec![(head.clone(), page)], None)
}

/// `stored` is the head on disk: it never moves back. A page below it (one
/// that waited for a disk that refused it) may still fill a gap.
fn page_ops(
    vault_id: &Id16,
    pages: Vec<(VaultHead, Vec<u8>)>,
    stored: Option<&VaultHead>,
) -> Vec<StoreOp> {
    let last = pages
        .last()
        .filter(|(h, _)| stored.is_none_or(|s| h.counter > s.counter))
        .map(|(h, _)| encode_head(h));
    let mut ops: Vec<StoreOp> = pages
        .into_iter()
        .map(|(h, value)| StoreOp::Put {
            table: Table::Commits,
            key: page_key(vault_id, h.counter),
            value,
        })
        .collect();
    if let Some(value) = last {
        ops.push(StoreOp::Put {
            table: Table::Meta,
            key: meta_key(META_HEAD, vault_id),
            value,
        });
    }
    ops
}

/// What this client knows about one vault's rows on disk.
pub(super) struct VaultDisk {
    /// Tells one unlock from the next: a write that ends after a lock and
    /// a new unlock must not touch the new state.
    session: u64,
    /// The disk was read; before that nothing may be written.
    loaded: bool,
    /// The generation all of this was read at or written with.
    generation: Option<Vec<u8>>,
    /// The change rows known, with their item. Rows of a write whose
    /// outcome is unknown are in here as well.
    rows: BTreeMap<Vec<u8>, Id16>,
    /// The stamp of each change as its row holds it; 0 if the row on disk
    /// holds an earlier state of the change.
    saved: BTreeMap<Id16, u64>,
    /// Changes another process has dealt with in a commit the replica has
    /// not reached, with their stamp: still shown, but no longer on disk.
    passed_on: BTreeMap<Id16, u64>,
    marker: Option<Hash32>,
    /// Rows that do not open. They stay on disk and are reported
    /// (`Diagnostics`), never deleted.
    unreadable: BTreeSet<Vec<u8>>,
    /// Verified pages the replica has taken over but the disk not yet.
    pages: Vec<(VaultHead, Vec<u8>)>,
    /// With those pages the replica is on another line than the disk: the
    /// server gave them before a restore, and another process has stored
    /// what came after it ([`RealClient::refresh_in_gate`]).
    astray: bool,
    /// Order of the newest row.
    order: u64,
    /// The stored head of `generation`.
    head: Option<VaultHead>,
    /// The stored pages did not lead to this stored head; the next complete
    /// pull must.
    owed: Option<VaultHead>,
}

impl VaultDisk {
    /// The disk has had this vault at some commit, also if it lost it.
    pub(super) fn has_head(&self) -> bool {
        self.head.is_some()
    }

    pub(super) fn new() -> Self {
        static SESSIONS: AtomicU64 = AtomicU64::new(0);
        Self {
            session: SESSIONS.fetch_add(1, Ordering::Relaxed),
            loaded: false,
            generation: None,
            rows: BTreeMap::new(),
            saved: BTreeMap::new(),
            passed_on: BTreeMap::new(),
            marker: None,
            unreadable: BTreeSet::new(),
            pages: Vec::new(),
            astray: false,
            order: 0,
            head: None,
            owed: None,
        }
    }

    pub(super) fn unreadable(&self) -> usize {
        self.unreadable.len()
    }

    /// The newest head of the vault this device can vouch for: the
    /// replica's, or the stored one the pages did not lead to. `None` if the
    /// disk was not read, so there may be a newer one.
    pub(super) fn known_head(&self, r: &Replica) -> Option<Option<VaultHead>> {
        self.loaded
            .then(|| self.owed.clone().or_else(|| r.state().head().cloned()))
    }

    /// The stored head has not been reached.
    pub(super) const fn owes(&self) -> bool {
        self.owed.is_some()
    }

    /// The replica has every commit up to the stored head, so its pages may
    /// go to the disk. Else they could take the place of commits the stored
    /// head builds on.
    fn leads_to_stored(&self, r: &Replica) -> bool {
        self.head
            .as_ref()
            .is_none_or(|h| r.commit_hash_at(h.counter) == Some(h.commit_hash))
    }

    /// The disk was read, and what it owes, if anything, is part of `line`:
    /// nothing this device has seen is missing there.
    pub(super) fn owes_nothing_beyond(&self, line: &Replica) -> bool {
        self.loaded
            && self
                .owed
                .as_ref()
                .is_none_or(|h| line.commit_hash_at(h.counter) == Some(h.commit_hash))
    }

    /// All this device has seen of the vault is part of `line`: what its
    /// replica `r` holds, or the stored head that one does not reach.
    pub(super) fn seen_in(&self, r: &Replica, line: &Replica) -> bool {
        self.known_head(r).is_some_and(|head| {
            head.is_none_or(|h| line.commit_hash_at(h.counter) == Some(h.commit_hash))
        })
    }

    /// The counter of the stored head if `line` has it.
    pub(super) fn stored_in(&self, line: &Replica) -> Option<u64> {
        self.head
            .as_ref()
            .filter(|h| line.commit_hash_at(h.counter) == Some(h.commit_hash))
            .map(|h| h.counter)
    }

    /// The disk holds the change of `id` as it was at `stamp`, or another
    /// process has dealt with it.
    pub(super) fn holds(&self, id: &Id16, stamp: u64) -> bool {
        [&self.saved, &self.passed_on]
            .iter()
            .any(|m| m.get(id) == Some(&stamp))
    }

    /// Pages the replica has taken over and the disk not yet.
    pub(super) fn unwritten_pages(&self) -> impl Iterator<Item = CommitsResponse> {
        self.pages
            .iter()
            .filter_map(|(_, b)| CommitsResponse::decode(b).ok())
    }

    /// Queues a page the replica has just taken over.
    pub(super) fn add_page(&mut self, r: &Replica, page: &CommitsResponse) -> ClientResult<()> {
        if let Some(h) = r.state().head() {
            self.pages
                .push((h.clone(), page.encode().map_err(internal)?));
        }
        Ok(())
    }

    /// The replica is at the server's head: a head this device had stored
    /// before must be part of its history (`spec/protocol.md` §6.4). A server
    /// that has not got so far may have lost it in a restore: the head stays
    /// owed, and `check_owes_nothing` judges it once the server has said
    /// whether it is in the restore phase (§6.9).
    pub(super) fn check_owed(&mut self, r: &Replica) -> ClientResult<()> {
        if let Some(h) = &self.owed {
            if r.state().head().is_none_or(|now| now.counter < h.counter) {
                return Ok(());
            }
            if r.commit_hash_at(h.counter) != Some(h.commit_hash) {
                return Err(ClientError::ServerUntrusted {
                    reason: UntrustedReason::Rollback,
                });
            }
            self.owed = None;
        }
        Ok(())
    }
}

/// One transaction that brings the disk to the state of the replica.
pub(super) struct Plan {
    session: u64,
    guard: Guard,
    ops: Vec<StoreOp>,
    generation: Vec<u8>,
    written: Vec<(Id16, u64, Vec<u8>)>,
    deleted: Vec<Vec<u8>>,
    marker: Option<Hash32>,
    pages: usize,
}

impl Plan {
    pub(super) fn take_ops(&mut self) -> Vec<StoreOp> {
        core::mem::take(&mut self.ops)
    }

    pub(super) const fn guard(&self) -> &Guard {
        &self.guard
    }
}

/// The writes that put `r`, built from `pages`, in the place of everything
/// `old` knows of the vault's rows, and what is known of them afterwards.
/// Rows that do not open stay. The caller removes the old pages.
pub(super) fn replace(
    r: &Replica,
    old: &VaultDisk,
    pages: &[CommitsResponse],
    device: &DeviceKeys,
    account_id: &Id16,
) -> ClientResult<(Plan, VaultDisk)> {
    let mut d = VaultDisk::new();
    d.loaded = true;
    d.generation.clone_from(&old.generation);
    d.rows.clone_from(&old.rows);
    d.marker = old.marker;
    d.unreadable.clone_from(&old.unreadable);
    d.order = old.order;
    for page in pages {
        let last = page.commits.last();
        let last = last.ok_or_else(|| internal("an empty page"))?;
        let head = VaultHead {
            counter: last.content.value().counter,
            commit_hash: pr_vault::commit_hash(last),
        };
        d.pages.push((head, page.encode().map_err(internal)?));
    }
    let plan = plan(r, &mut d, device, account_id)?;
    Ok((plan.ok_or_else(|| internal("nothing to write"))?, d))
}

/// A consistent copy of what the disk holds of a vault.
pub(super) struct Snapshot {
    generation: Option<Vec<u8>>,
    rows: Entries,
    pub(super) pages: Entries,
    head: Option<VaultHead>,
    /// The sealed [`verified::Mark`], if all pages were read.
    pub(super) mark: Option<Vec<u8>>,
}

fn plan(
    r: &Replica,
    d: &mut VaultDisk,
    device: &DeviceKeys,
    account_id: &Id16,
) -> ClientResult<Option<Plan>> {
    let vault_id = r.state().vault_id();
    let mut ops = Vec::new();
    let mut written = Vec::new();
    let mut fresh = BTreeMap::new();
    let mut pending = BTreeSet::new();
    let mut order = d.order;
    for (id, stamp) in r.pending() {
        pending.insert(*id);
        if d.holds(id, stamp) {
            continue;
        }
        let entry = r
            .outbox_entry(id)
            .and_then(|e| e.encode())
            .ok_or_else(|| internal("local change does not encode"))?;
        let mut random = [0u8; 16];
        pr_crypto::random_bytes(&mut random).map_err(internal)?;
        order = order.saturating_add(1);
        let key = [&vault_id[..], &order.to_be_bytes(), &random].concat();
        ops.push(StoreOp::Put {
            table: Table::Outbox,
            value: local_seal::seal(device, account_id, &key, &entry)?,
            key: key.clone(),
        });
        fresh.insert(key.clone(), *id);
        written.push((*id, stamp, key));
    }
    // What the replica has pulled or sent beside the stored head stays off
    // the disk, and so the rows of changes that are done only there.
    let settled = d.leads_to_stored(r);
    // The rows a newer row replaces, and those of changes that are done.
    let rewritten: BTreeSet<&Id16> = written.iter().map(|(id, _, _)| id).collect();
    let deleted: Vec<Vec<u8>> = d
        .rows
        .iter()
        .filter(|(_, id)| rewritten.contains(id) || (settled && !pending.contains(*id)))
        .map(|(k, _)| k.clone())
        .collect();
    ops.extend(deleted.iter().map(|key| StoreOp::Delete {
        table: Table::Outbox,
        key: key.clone(),
    }));
    let mut marker = r.in_flight().map(|f| f.head().commit_hash);
    if marker.is_none() && !settled {
        marker = d.marker;
    }
    if marker != d.marker {
        let key = marker_key(vault_id);
        ops.push(match r.in_flight() {
            Some(f) => StoreOp::Put {
                table: Table::Outbox,
                value: local_seal::seal(
                    device,
                    account_id,
                    &key,
                    &f.encode()
                        .ok_or_else(|| internal("commit does not encode"))?,
                )?,
                key,
            },
            None => StoreOp::Delete {
                table: Table::Outbox,
                key,
            },
        });
    }
    let pages = if settled { d.pages.clone() } else { Vec::new() };
    let written_pages = pages.len();
    ops.extend(page_ops(vault_id, pages, d.head.as_ref()));
    if ops.is_empty() {
        return Ok(None);
    }
    let next = d
        .generation
        .as_deref()
        .and_then(|g| g.try_into().ok())
        .map_or(0, u64::from_be_bytes)
        .wrapping_add(1);
    let generation = next.to_be_bytes().to_vec();
    let key = meta_key(META_GENERATION, vault_id);
    ops.push(StoreOp::Put {
        table: Table::Meta,
        key: key.clone(),
        value: generation.clone(),
    });
    // From here on the rows may be on disk, whatever the store reports.
    d.rows.extend(fresh);
    d.order = order;
    Ok(Some(Plan {
        session: d.session,
        guard: Guard {
            table: Table::Meta,
            key,
            value: d.generation.clone(),
        },
        ops,
        generation,
        written,
        deleted,
        marker,
        pages: written_pages,
    }))
}

/// The plan is on disk.
pub(super) fn done(r: &mut Replica, d: &mut VaultDisk, p: Plan) {
    if d.session != p.session {
        return;
    }
    d.generation = Some(p.generation);
    for key in &p.deleted {
        d.rows.remove(key);
    }
    for (id, stamp, _) in p.written {
        r.mark_saved(&id, stamp);
        d.saved.insert(id, stamp);
    }
    let live: BTreeSet<Id16> = d.rows.values().copied().collect();
    d.saved.retain(|id, _| live.contains(id));
    r.retain_discarded(|id| live.contains(id));
    d.marker = p.marker;
    if let Some((h, _)) = d.pages.drain(..p.pages).next_back()
        && d.head.as_ref().is_none_or(|s| h.counter > s.counter)
    {
        d.head = Some(h);
    }
}

/// The part of a stored page after `head`. Two processes store the same
/// commits in different portions, so a page may begin before the head.
pub(super) fn after(mut page: CommitsResponse, head: Option<u64>) -> CommitsResponse {
    if let Some(h) = head {
        cut(&mut page, h);
    }
    // A stored page never proves to be the newest: whether a revoked
    // device's cut-off head was reached is checked at the next pull.
    page.head = VaultHead {
        counter: u64::MAX,
        commit_hash: [0; 32],
    };
    page
}

/// Removes the commits up to counter `head` and the records only they wrote.
fn cut(page: &mut CommitsResponse, head: u64) {
    page.commits.retain(|c| c.content.value().counter > head);
    let touched: BTreeSet<Id16> = page
        .commits
        .iter()
        .flat_map(|c| c.content.value().ops.iter().map(|o| o.item_id))
        .collect();
    page.records.retain(|r| touched.contains(&r.item_id));
}

/// A pulled page, with this device's own commit in flight on its own if the
/// page begins with it. The server delivers only the newest record of an
/// item: if another device has changed it since, the page does not tell what
/// this device had sent. Stored on its own, the commit tells every process
/// that shares the store, however late it looks (ADR 0721).
pub(super) fn portions(r: &Replica, mut page: CommitsResponse) -> Vec<CommitsResponse> {
    let own = r
        .in_flight()
        .filter(|f| page.commits.len() > 1 && page.commits.first() == Some(&f.request().commit));
    let Some(flight) = own else {
        return vec![page];
    };
    let mut first = flight.page();
    // Not the server's head: the rest of the page follows.
    first.head = page.head.clone();
    cut(&mut page, flight.head().counter);
    vec![first, page]
}

/// Replays stored pages through the same verification as a pull. A page
/// that does not verify or does not connect is left out; whatever is missing
/// comes with the next pull.
fn replay(r: &mut Replica, keys: &Keyring, authors: &AuthorTable, pages: Vec<CommitsResponse>) {
    for page in pages {
        let page = after(page, pr_sync::pull_after(r));
        if !page.commits.is_empty() {
            let _ = pr_sync::apply_commits(r, &page, authors, keys);
        }
    }
}

/// [`replay`] of all pages into an empty replica, without the checks that
/// `mark` says this device has done before (ADR 0828). Returns the mark to
/// store if it changed.
fn replay_all(
    r: &mut Replica,
    keys: &Keyring,
    authors: &AuthorTable,
    pages: Vec<CommitsResponse>,
    mark: Option<&verified::Mark>,
    chain: &ChainState,
) -> Option<verified::Mark> {
    let commits = verified::Commits::of(&pages);
    let covered = commits
        .as_ref()
        .zip(mark)
        .and_then(|(c, m)| c.covered_by(m));
    if let Some(covered) = covered {
        let mut authors = authors.clone();
        authors.set_verified(covered);
        replay(r, keys, &authors, pages);
    } else {
        replay(r, keys, authors, pages);
    }
    commits?
        .mark(r.state().head()?.counter, chain)
        .filter(|new| Some(new) != mark)
}

/// The changes in `rows`, the stored outbox of a vault, oldest first. Rows
/// that do not open and the commit in flight are left out.
pub(super) fn waiting(rows: &Entries, device: &DeviceKeys, account_id: &Id16) -> Vec<OutboxEntry> {
    rows.iter()
        .filter(|(key, _)| key.len() == ROW_LEN)
        .filter_map(|(key, value)| local_seal::open(device, account_id, key, value))
        .filter_map(|plain| OutboxEntry::decode(plain.expose()))
        .collect()
}

/// Brings the replica to what the disk holds. Returns a write that spares
/// the next unlock work; nothing depends on it.
pub(super) fn take_over(
    r: &mut Replica,
    d: &mut VaultDisk,
    keys: &Keyring,
    authors: &AuthorTable,
    device: &DeviceKeys,
    chain: &ChainState,
    s: Snapshot,
) -> Option<StoreOp> {
    let vault_id = *r.state().vault_id();
    let account_id = chain.account_id();
    let marker_at = marker_key(&vault_id);
    let on_disk: BTreeSet<&Vec<u8>> = s.rows.iter().map(|(k, _)| k).collect();
    // Another process has replaced, sent or removed a change that this one
    // has not touched since: what it wrote instead counts.
    let left: BTreeSet<Id16> = d
        .rows
        .iter()
        .filter(|(k, _)| on_disk.contains(k))
        .map(|(_, id)| *id)
        .collect();
    let unchanged: Vec<Id16> = r
        .pending()
        .map(|(id, _)| *id)
        .filter(|id| d.saved.contains_key(id) || d.passed_on.contains_key(id))
        .filter(|id| !left.contains(id) && !r.is_unsaved(id))
        .collect();
    let mut passed_on = Vec::new();
    for id in unchanged {
        passed_on.extend(r.outbox_entry(&id));
        r.forget_pending(&id);
        d.saved.remove(&id);
    }
    d.passed_on.clear();
    d.rows.retain(|k, _| on_disk.contains(k));

    let pages = s.pages.into_iter().filter(|(k, _)| k.len() == PAGE_LEN);
    let pages = pages.filter_map(|(_, bytes)| CommitsResponse::decode(&bytes).ok());
    let pages: Vec<CommitsResponse> = pages.collect();
    // Which commit each stored one follows, if this process has pages the
    // disk does not.
    let follows: BTreeMap<u64, Hash32> = pages
        .iter()
        .filter(|_| !d.pages.is_empty())
        .flat_map(|p| &p.commits)
        .map(|c| (c.content.value().counter, c.content.value().parent_hash))
        .collect();
    let mark = if r.state().head().is_none() {
        let known = s
            .mark
            .and_then(|row| verified::Mark::open(&row, &vault_id, device, chain));
        replay_all(r, keys, authors, pages, known.as_ref(), chain)
    } else {
        replay(r, keys, authors, pages);
        None
    };
    d.owed = s
        .head
        .clone()
        .filter(|h| r.commit_hash_at(h.counter) != Some(h.commit_hash));
    d.astray = !d.pages.is_empty()
        && d.owed
            .as_ref()
            .zip(r.state().head())
            .is_some_and(|(h, now)| {
                let next = follows.get(&now.counter.saturating_add(1));
                now.counter >= h.counter || next.is_some_and(|p| *p != now.commit_hash)
            });
    d.head = s.head;
    let stored = d.head.as_ref().map(|h| h.counter);
    r.set_stored_head(stored);
    let behind = pr_sync::pull_after(r) < stored;

    let mut entries = Vec::new();
    let mut flight = None;
    d.unreadable.clear();
    for (key, value) in &s.rows {
        if d.rows.contains_key(key) {
            continue;
        }
        let plain = (key.len() == ROW_LEN)
            .then(|| local_seal::open(device, account_id, key, value))
            .flatten();
        if *key == marker_at {
            flight = plain.and_then(|p| InFlight::decode(p.expose()));
        } else if let Some(e) = plain.and_then(|p| OutboxEntry::decode(p.expose())) {
            if let Some(order) = key[16..].first_chunk::<8>() {
                d.order = d.order.max(u64::from_be_bytes(*order));
            }
            d.rows.insert(key.clone(), e.item_id);
            entries.push(e);
        } else {
            d.unreadable.insert(key.clone());
        }
    }
    let known_marker = d.marker;
    d.marker = flight.as_ref().map(|f| f.head().commit_hash);
    // This process has nothing in flight on disk, but is about to send.
    if flight.is_none()
        && let Some(f) = r.in_flight()
        && Some(f.head().commit_hash) != known_marker
    {
        flight = Some(f.clone());
    }
    // What the other process did with a change is only visible once the
    // replica is where that process was. Until then the change stays, or the
    // user would see, and build on, the content before it.
    passed_on.retain(|p| behind && !entries.iter().any(|e| e.item_id == p.item_id));
    let kept: Vec<Id16> = passed_on.iter().map(|p| p.item_id).collect();
    passed_on.extend(entries.iter().cloned());
    r.absorb(passed_on, flight);
    // The user deleted an item here that another process has sent or is
    // sending.
    r.repeat_deletions();
    // Changes that came through as they are on disk need no new row.
    let stamps: Vec<(Id16, u64)> = r.pending().map(|(id, s)| (*id, s)).collect();
    for (id, stamp) in stamps {
        let mut same = entries.iter().filter(|e| e.item_id == id);
        if let (Some(e), None) = (same.next(), same.next())
            && d.rows.values().filter(|i| **i == id).count() == 1
            && r.outbox_entry(&id).as_ref() == Some(e)
        {
            d.saved.insert(id, stamp);
        } else if d.rows.values().any(|i| *i == id) {
            // There is a row, but it has to be written anew.
            d.saved.entry(id).or_insert(0);
        } else if kept.contains(&id) && !r.is_unsaved(&id) {
            d.passed_on.insert(id, stamp);
        }
    }
    d.generation = s.generation;
    d.loaded = true;
    mark.and_then(|m| m.row(&vault_id, device, account_id))
}

/// A client without storage locks: its unsent changes, sealed as they would
/// be on disk, go to `kept`, from where the next unlock takes them back
/// ([`RealClient::refresh`]). If this lock cuts an unlock that has not done
/// so yet, what is there stays.
pub(super) fn keep(a: &mut AccountState, kept: &mut HashMap<Id16, Entries>) {
    let (Some(v), Some(device)) = (&mut a.vaults, &a.device) else {
        return;
    };
    let account_id = *a.chain.account_id();
    for personal in [false, true] {
        let (r, _, d) = v.side(personal);
        let taken_back = d.loaded;
        // Nothing of it counts as written.
        let Ok(p) = plan(r, &mut VaultDisk::new(), device, &account_id) else {
            continue;
        };
        let rows = p.into_iter().flat_map(|p| p.ops).filter_map(|op| match op {
            StoreOp::Put {
                table: Table::Outbox,
                key,
                value,
            } => Some((key, value)),
            _ => None,
        });
        let all = kept.entry(*r.state().vault_id()).or_default();
        if taken_back {
            all.clear();
        }
        all.extend(rows);
    }
}

impl RealClient {
    /// Brings the disk to what the replica holds: unsent changes, the
    /// commit in flight, verified pages. A change is reported as saved only
    /// after this. Writes happen one after the other, each with the state
    /// of the moment, so a later one never carries older content. Without
    /// storage everything lives in memory only.
    pub(super) async fn flush(&self, personal: bool) -> ClientResult<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let _pass = self.write_gate.enter().await;
        for _ in 0..MAX_ROUNDS {
            let plan = self.with_vaults(|v, a| {
                let device = a.device.as_ref().ok_or(ClientError::Locked)?;
                let (r, _, d) = v.side(personal);
                if !d.loaded {
                    return Ok(None);
                }
                plan(r, d, device, a.chain.account_id()).map(Some)
            })?;
            let Some(plan) = plan else {
                self.refresh_in_gate(personal).await?;
                continue;
            };
            let Some(mut plan) = plan else {
                return Ok(());
            };
            let ops = core::mem::take(&mut plan.ops);
            if storage
                .store
                .commit_if(plan.guard.clone(), ops)
                .await
                .map_err(internal)?
            {
                // Locked meanwhile: on disk all the same.
                let _ = self.with_vaults(|v, _| {
                    let (r, _, d) = v.side(personal);
                    done(r, d, plan);
                    Ok(())
                });
                return Ok(());
            }
            self.refresh_in_gate(personal).await?;
        }
        Err(internal("the local store is busy"))
    }

    /// Takes over what other processes wrote since the last look (at
    /// unlock: everything).
    pub(super) async fn refresh(&self, personal: bool) -> ClientResult<()> {
        let Some(storage) = &self.storage else {
            return self.take_back(personal);
        };
        let _pass = self.write_gate.enter().await;
        let known = self.with_vaults(|v, _| {
            let (r, _, d) = v.side(personal);
            let key = meta_key(META_GENERATION, r.state().vault_id());
            // Behind the stored head: pages that did not verify before may
            // do so now.
            let settled = d.loaded && d.owed.is_none();
            Ok(settled.then(|| (key, d.generation.clone())))
        })?;
        if let Some((key, generation)) = known {
            let now = storage
                .store
                .get(Table::Meta, &key)
                .await
                .map_err(internal)?;
            if now == generation {
                return Ok(());
            }
        }
        self.refresh_in_gate(personal).await
    }

    /// Without storage: what the last lock kept ([`keep`]), once.
    fn take_back(&self, personal: bool) -> ClientResult<()> {
        let kept = self.lock_inner().kept_outbox.clone();
        self.with_vaults(|v, a| {
            let device = a.device.as_ref().ok_or(ClientError::Locked)?;
            let (r, k, d) = v.side(personal);
            if d.loaded {
                return Ok(());
            }
            let snapshot = Snapshot {
                generation: None,
                rows: kept.get(r.state().vault_id()).cloned().unwrap_or_default(),
                pages: Entries::new(),
                head: None,
                mark: None,
            };
            let authors = pr_sync::authors(&a.chain, &[*r.state().vault_id()]);
            take_over(r, d, k, &authors, device, &a.chain, snapshot);
            Ok(())
        })
    }

    pub(super) async fn refresh_in_gate(&self, personal: bool) -> ClientResult<()> {
        let (vault_id, session, snapshot) = loop {
            if self.follow_in_gate().await? {
                // Both vaults are as on disk now.
                return Ok(());
            }
            let (vault_id, head, session) = self.with_vaults(|v, _| {
                let (r, _, d) = v.side(personal);
                Ok((*r.state().vault_id(), pr_sync::pull_after(r), d.session))
            })?;
            let snapshot = self.read_disk(&vault_id, head).await?;
            // Another process joined another branch meanwhile (ADR 0777).
            if self.same_branch().await? {
                break (vault_id, session, snapshot);
            }
        };
        let (mark, astray) = self.with_vaults(|v, a| {
            let device = a.device.as_ref().ok_or(ClientError::Locked)?;
            let authors = pr_sync::authors(&a.chain, &[vault_id]);
            let (r, k, d) = v.side(personal);
            if d.session != session {
                return Err(ClientError::Locked);
            }
            let mark = take_over(r, d, k, &authors, device, &a.chain, snapshot);
            Ok((mark, d.astray))
        })?;
        if astray && self.chain_is_stored()? {
            // The server lost what only the memory here has, and the disk is
            // further. Whoever made those commits has them. Both vaults are
            // read anew, as if another process had joined another branch.
            self.with_account(|a| {
                a.branch = Some(Vec::new());
                Ok(())
            })?;
            self.follow_in_gate().await?;
            return Ok(());
        }
        if let (Some(mark), Some(storage)) = (mark, &self.storage) {
            // If this fails, the next unlock checks everything again.
            let _ = storage.store.commit(vec![mark]).await;
        }
        Ok(())
    }

    /// Reads the rows of a vault and the pages after `head`, all of one
    /// generation.
    pub(super) async fn read_disk(
        &self,
        vault_id: &Id16,
        head: Option<u64>,
    ) -> ClientResult<Snapshot> {
        let Some(storage) = &self.storage else {
            return Err(internal("no storage"));
        };
        let store = &storage.store;
        let generation_at = meta_key(META_GENERATION, vault_id);
        let mut generation = store
            .get(Table::Meta, &generation_at)
            .await
            .map_err(internal)?;
        for _ in 0..MAX_ROUNDS {
            let stored = store
                .get(Table::Meta, &meta_key(META_HEAD, vault_id))
                .await
                .map_err(internal)?
                .and_then(|b| decode_head(&b));
            let rows = store
                .scan(Table::Outbox, vault_id)
                .await
                .map_err(internal)?;
            let mark = match head {
                None => store
                    .get(Table::Meta, &verified::key(vault_id))
                    .await
                    .unwrap_or_default(),
                Some(_) => None,
            };
            let mut pages = Vec::new();
            match (head, &stored) {
                (None, _) | (_, None) => {
                    pages = store
                        .scan(Table::Commits, vault_id)
                        .await
                        .map_err(internal)?;
                }
                // Blocks of 256 counters, from the replica's head on.
                (Some(from), Some(to)) => {
                    for block in (from.saturating_add(1) >> 8)..=(to.counter >> 8) {
                        let prefix = [&vault_id[..], &(block << 8).to_be_bytes()[..7]].concat();
                        let part = store.scan(Table::Commits, &prefix).await;
                        pages.extend(part.map_err(internal)?);
                    }
                }
            }
            let now = store
                .get(Table::Meta, &generation_at)
                .await
                .map_err(internal)?;
            if now == generation {
                return Ok(Snapshot {
                    generation,
                    rows,
                    pages,
                    head: stored,
                    mark,
                });
            }
            generation = now;
        }
        Err(internal("the local store is busy"))
    }

    /// Local changes on disk that this device cannot read (ADR 0720).
    pub(super) fn set_aside(&self) -> usize {
        self.with_vaults(|v, _| Ok(v.account_disk.unreadable() + v.personal_disk.unreadable()))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_sort_changes_by_order_and_the_marker_last() {
        let v = [7; 16];
        let row = |o: u64| [&v[..], &o.to_be_bytes(), &[9; 16]].concat();
        assert!(row(1) < row(2) && row(2) < row(256) && row(256) < marker_key(&v));
        assert_eq!(marker_key(&v).len(), ROW_LEN);
        assert_eq!(page_key(&v, 3).len(), PAGE_LEN);
        let h = VaultHead {
            counter: 5,
            commit_hash: [6; 32],
        };
        assert_eq!(decode_head(&encode_head(&h)), Some(h));
        assert_eq!(decode_head(&[2; 41]), None);
    }

    /// A page that waited for the disk while another process stored newer
    /// ones is written, but the stored head stays: it is the proof of what
    /// this device has seen (`spec/protocol.md` §6.4).
    #[test]
    fn a_late_page_does_not_move_the_stored_head_back() {
        let head = |counter| VaultHead {
            counter,
            commit_hash: [6; 32],
        };
        let write = |stored: Option<VaultHead>| {
            let ops = page_ops(&[7; 16], vec![(head(5), vec![1])], stored.as_ref());
            let count = |t: Table| {
                let puts = ops
                    .iter()
                    .filter(|op| matches!(op, StoreOp::Put { table, .. } if *table == t));
                puts.count()
            };
            (count(Table::Commits), count(Table::Meta))
        };
        assert_eq!(write(Some(head(8))), (1, 0));
        assert_eq!(write(Some(head(5))), (1, 0));
        assert_eq!(write(Some(head(4))), (1, 1));
        assert_eq!(write(None), (1, 1));
    }
}
