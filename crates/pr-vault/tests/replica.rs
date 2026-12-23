// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The local replica against a simple in-memory server: outbox, merge on
//! pull, deletions, purge and re-creation, damaged and locked items, mixed
//! epochs, snapshots, and the convergence property (`spec/protocol.md`
//! §7.2: equal `state_root` on every device after a full sync).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use std::collections::BTreeMap;

use common::*;
use pr_crypto::SymmetricKey;
use pr_format::{CommitsResponse, Id16, ItemBody, Record, SignedCommit, VaultHead};
use pr_vault::{
    BuildError, BuiltCommit, CommitInfo, Damage, InFlight, ItemStatus, Keyring, OutboxEntry,
    PURGE_AFTER_SECS, RecordContent, Replica, ReplicaError, VaultState, commit_hash, verify_page,
    verify_snapshot,
};
use proptest::prelude::*;

/// An honest server: a commit chain, compare-and-swap on push.
#[derive(Default)]
struct Server {
    chain: Vec<(SignedCommit, Vec<Record>)>,
}

impl Server {
    fn head(&self) -> Option<VaultHead> {
        self.chain.last().map(|(c, _)| head_of(c))
    }

    /// Commits after `after` with the latest record of each item.
    fn page(&self, after: Option<u64>) -> CommitsResponse {
        let start = after.map_or(0, |a| a as usize + 1);
        let mut latest: BTreeMap<Id16, Record> = BTreeMap::new();
        let commits: Vec<_> = self.chain[start.min(self.chain.len())..].to_vec();
        for (c, rs) in &commits {
            for p in &c.content.value().purged {
                latest.remove(p);
            }
            for r in rs {
                latest.insert(r.item_id, r.clone());
            }
        }
        CommitsResponse {
            commits: commits.iter().map(|(c, _)| c.clone()).collect(),
            records: latest.into_values().collect(),
            head: self.head().unwrap(),
        }
    }

    fn push(&mut self, b: &BuiltCommit) -> bool {
        let c = b.commit.content.value();
        let ok = match self.head() {
            None => c.counter == 0,
            Some(h) => c.counter == h.counter + 1 && c.parent_hash == h.commit_hash,
        };
        if ok {
            self.chain.push((b.commit.clone(), b.records.clone()));
        }
        ok
    }

    /// All current records (for a snapshot).
    fn snapshot(&self) -> (SignedCommit, Vec<Record>) {
        let mut latest: BTreeMap<Id16, Record> = BTreeMap::new();
        for (c, rs) in &self.chain {
            for p in &c.content.value().purged {
                latest.remove(p);
            }
            for r in rs {
                latest.insert(r.item_id, r.clone());
            }
        }
        (
            self.chain.last().unwrap().0.clone(),
            latest.into_values().collect(),
        )
    }
}

struct Device {
    n: u8,
    replica: Replica,
    keys: Keyring,
    epoch: u32,
}

impl Device {
    fn new(n: u8) -> Self {
        Self {
            n,
            replica: Replica::new(device(n), VAULT),
            keys: keyring(&[0]),
            epoch: 0,
        }
    }

    fn pull(&mut self, fx: &Fixture, server: &Server) -> pr_vault::PullReport {
        let after = self.replica.state().head().map(|h| h.counter);
        let page = server.page(after);
        let out = verify_page(self.replica.state(), &page, &fx.table).expect("honest server");
        self.replica.apply_page(out, &self.keys).unwrap()
    }

    /// Pull, then push the outbox until it is empty (CAS retries).
    fn sync(&mut self, fx: &Fixture, server: &mut Server, now: u64) {
        for _ in 0..10 {
            if server.head().is_some() {
                self.pull(fx, server);
            }
            let author = fx.author(self.n, u64::from(self.n));
            let Some(built) = self
                .replica
                .prepare_commit(&author, &self.keys, self.epoch, now)
                .unwrap()
            else {
                return;
            };
            if server.push(&built) {
                self.replica.commit_accepted(&built, &self.keys).unwrap();
                if self.replica.pending_count() == 0 {
                    return;
                }
            }
        }
        panic!("sync did not finish");
    }

    fn body(&self, id: &Id16) -> Option<ItemBody> {
        self.replica
            .current(id)
            .and_then(RecordContent::body)
            .cloned()
    }
}

fn setup() -> (Fixture, Server, Device, Device) {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let b = Device::new(1);
    // Device 0 creates the vault with one item.
    a.replica.create(login("Mail", "pw-1", T0)).unwrap();
    a.sync(&fx, &mut server, T0);
    (fx, server, a, b)
}

fn only_item(d: &Device) -> Id16 {
    let ids: Vec<_> = d.replica.visible().map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
    ids[0]
}

#[test]
fn create_sync_and_read_on_another_device() {
    let (fx, mut server, a, mut b) = setup();
    assert_eq!(a.replica.pending_count(), 0);
    b.sync(&fx, &mut server, T0);
    let id = only_item(&b);
    assert_eq!(b.body(&id).unwrap().name.expose(), "Mail");
    assert_eq!(b.replica.item(&id).unwrap().author_device(), &device(0));
    assert_eq!(b.replica.state(), a.replica.state());
    assert_eq!(
        b.replica.commit_hash_at(0),
        Some(commit_hash(&server.chain[0].0))
    );
    // An empty pull at the head is fine.
    let r = b.pull(&fx, &server);
    assert_eq!(r, pr_vault::PullReport::default());
}

#[test]
fn concurrent_edits_merge_with_a_conflict() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    let mut la = a.body(&id).unwrap();
    la.name = text("Mail A");
    la.modified_at = T0 + 5;
    a.replica.edit(&id, la).unwrap();
    let mut lb = b.body(&id).unwrap();
    lb.name = text("Mail B");
    lb.notes = Some(text("from B"));
    lb.modified_at = T0 + 6;
    b.replica.edit(&id, lb).unwrap();
    a.sync(&fx, &mut server, T0 + 10);
    // B pulls A's change, merges its own change into it, commits.
    b.sync(&fx, &mut server, T0 + 11);
    a.sync(&fx, &mut server, T0 + 12);
    assert_eq!(a.replica.state(), b.replica.state());
    let m = a.body(&id).unwrap();
    assert_eq!(m.name.expose(), "Mail A", "R (the server's) wins");
    assert_eq!(m.notes.as_ref().unwrap().expose(), "from B");
    let c = m.conflicts.as_ref().unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].device_id, device(1));
    // History holds the revisions this device saw.
    let revs: Vec<_> = a
        .replica
        .item(&id)
        .unwrap()
        .history()
        .map(|(r, _)| r)
        .collect();
    assert_eq!(revs, vec![1, 2, 3]);
}

#[test]
fn delete_against_edit_keeps_the_edit() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    a.replica.delete(&id).unwrap();
    assert_eq!(
        a.replica.edit(&id, login("x", "y", T0)),
        Err(ReplicaError::NotEditable)
    );
    let mut lb = b.body(&id).unwrap();
    lb.notes = Some(text("keep me"));
    b.replica.edit(&id, lb).unwrap();
    a.sync(&fx, &mut server, T0 + 1);
    let report = {
        let r = b.pull(&fx, &server);
        b.sync(&fx, &mut server, T0 + 2);
        r
    };
    assert_eq!(report.deletion_dropped, vec![id]);
    a.sync(&fx, &mut server, T0 + 3);
    assert_eq!(a.replica.state(), b.replica.state());
    assert_eq!(a.body(&id).unwrap().notes.unwrap().expose(), "keep me");
    // A deletion against no change applies.
    b.replica.delete(&id).unwrap();
    b.sync(&fx, &mut server, T0 + 4);
    a.sync(&fx, &mut server, T0 + 5);
    assert!(a.replica.visible().next().is_none());
    assert!(matches!(
        a.replica.item(&id).unwrap().status(),
        ItemStatus::Open(RecordContent::Tombstone)
    ));
}

#[test]
fn tombstones_are_purged_after_180_days_and_offline_edits_come_back() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    // B edits offline; A deletes.
    let mut lb = b.body(&id).unwrap();
    lb.notes = Some(text("offline"));
    b.replica.edit(&id, lb).unwrap();
    a.replica.delete(&id).unwrap();
    a.sync(&fx, &mut server, T0 + DAY);
    // Not yet purged before 180 days.
    a.sync(&fx, &mut server, T0 + 100 * DAY);
    assert_eq!(server.chain.len(), 2);
    let author = fx.author(0, 0);
    let built = a
        .replica
        .prepare_commit(&author, &a.keys, 0, T0 + DAY + PURGE_AFTER_SECS)
        .unwrap()
        .unwrap();
    assert_eq!(built.commit.content.value().purged, vec![id]);
    assert!(server.push(&built));
    a.replica.commit_accepted(&built, &a.keys).unwrap();
    assert!(a.replica.item(&id).is_none());
    // B comes back: its edit is re-created under a new id.
    let report = b.pull(&fx, &server);
    assert_eq!(report.recreated.len(), 1);
    assert_eq!(report.recreated[0].0, id);
    assert!(report.early_purges.is_empty());
    b.sync(&fx, &mut server, T0 + 200 * DAY);
    a.sync(&fx, &mut server, T0 + 200 * DAY);
    let new = only_item(&a);
    assert_ne!(new, id);
    assert_eq!(a.body(&new).unwrap().notes.unwrap().expose(), "offline");
    assert_eq!(a.replica.state(), b.replica.state());
}

#[test]
fn early_purge_is_reported_as_an_author_error() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    // Device 0 purges a live item directly (a faulty author).
    let built = pr_vault::build_commit(
        a.replica.state(),
        pr_vault::Changes {
            records: vec![],
            purged: vec![id],
            epoch: 0,
            time: T0 + 1,
            author: &fx.author(0, 0),
        },
    )
    .unwrap();
    assert!(server.push(&built));
    let report = b.pull(&fx, &server);
    assert_eq!(report.early_purges, vec![(id, device(0))]);
    assert!(b.replica.item(&id).is_none());
    a.pull(&fx, &server);
}

#[test]
fn deleting_an_uncommitted_item_drops_it() {
    let mut d = Device::new(0);
    let id = d.replica.create(login("x", "y", T0)).unwrap();
    assert_eq!(d.replica.pending_count(), 1);
    d.replica.delete(&id).unwrap();
    assert_eq!(d.replica.pending_count(), 0);
    assert_eq!(d.replica.delete(&id), Err(ReplicaError::UnknownItem));
    assert_eq!(
        d.replica.restore_damaged(&id),
        Err(ReplicaError::UnknownItem)
    );
    // Edit a pending new item in place.
    let id = d.replica.create(login("x", "y", T0)).unwrap();
    d.replica.edit(&id, login("x2", "y", T0)).unwrap();
    assert_eq!(d.body(&id).unwrap().name.expose(), "x2");
    let tpl = pr_vault::template("note").unwrap();
    let n = d
        .replica
        .create_from_template(tpl, text("Note"), pr_vault::Language::En, T0)
        .unwrap();
    assert_eq!(d.body(&n).unwrap().item_type, "note");
    assert!(ReplicaError::Stale.to_string().contains("head"));
}

#[test]
fn damaged_records_mark_only_the_item_and_can_be_restored() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    // Device 1 writes with a wrong vault key for epoch 0 (faulty author).
    let mut lb = b.body(&id).unwrap();
    lb.name = text("unreadable");
    b.replica.edit(&id, lb).unwrap();
    let good_keys = std::mem::replace(&mut b.keys, {
        let mut k = Keyring::new();
        k.insert(0, SymmetricKey::from_bytes(&[0xee; 32]));
        k
    });
    b.sync(&fx, &mut server, T0 + 1);
    b.keys = good_keys;
    let report = a.pull(&fx, &server);
    assert_eq!(report.damaged, vec![(id, device(1), Damage::ItemKey)]);
    assert!(matches!(
        a.replica.item(&id).unwrap().status(),
        ItemStatus::Damaged { by_device, .. } if *by_device == device(1)
    ));
    // It is marked, not gone: the previous revision stays usable.
    assert!(a.replica.current(&id).is_none());
    assert_eq!(a.replica.unreadable_by(&id), Some(&device(1)));
    let unreadable: Vec<_> = a.replica.unreadable().collect();
    assert_eq!(unreadable, [(&id, &device(1))]);
    let usable: Vec<_> = a
        .replica
        .usable()
        .map(|(i, b)| (*i, b.name.expose()))
        .collect();
    assert_eq!(usable, [(id, "Mail")]);
    // A change replaces the unreadable record, and can be taken back.
    let undo = a.replica.edit_undoable(&id, login("x", "y", T0)).unwrap();
    assert_eq!(a.replica.unreadable_by(&id), None);
    assert_eq!(a.replica.usable_body(&id), a.body(&id).as_ref());
    assert!(a.replica.undo(undo));
    assert_eq!(a.replica.unreadable_by(&id), Some(&device(1)));
    // The chain continues: another item from device 1 is fine.
    b.replica.create(login("Other", "p", T0)).unwrap();
    b.sync(&fx, &mut server, T0 + 2);
    a.pull(&fx, &server);
    assert_eq!(a.replica.visible().count(), 1);
    // Restore the last good revision as a new revision.
    a.replica.restore_damaged(&id).unwrap();
    a.sync(&fx, &mut server, T0 + 3);
    assert_eq!(a.body(&id).unwrap().name.expose(), "Mail");
    b.sync(&fx, &mut server, T0 + 4);
    assert_eq!(b.body(&id).unwrap().name.expose(), "Mail");
    assert_eq!(
        a.replica.restore_damaged(&id),
        Err(ReplicaError::NotEditable)
    );
}

/// `d` writes a record over the item that no other device can open.
fn write_badly(fx: &Fixture, server: &mut Server, d: &mut Device, now: u64) {
    let (id, mut body) = d.replica.items().iter().next().map_or_else(
        || panic!("no item"),
        |(id, i)| (*id, i.history().last().unwrap().1.clone()),
    );
    // Before the pull: a change here goes over a deletion there.
    body.name = text(&format!("Written at {now}"));
    d.replica.edit(&id, body).unwrap();
    d.pull(fx, server);
    let mut bad = Keyring::new();
    bad.insert(d.epoch, SymmetricKey::from_bytes(&[0xee; 32]));
    let good = std::mem::replace(&mut d.keys, bad);
    d.sync(fx, server, now);
    d.keys = good;
}

/// The repair of a damaged record holds nothing new: a revision another
/// device wrote meanwhile wins as a whole, without a conflict.
#[test]
fn a_repair_gives_way_to_a_newer_revision() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    write_badly(&fx, &mut server, &mut b, T0 + 1);
    a.pull(&fx, &server);
    a.replica.restore_damaged(&id).unwrap();
    assert_eq!(
        a.replica.restore_damaged(&id),
        Err(ReplicaError::NotEditable),
        "queued already"
    );
    let newer = login("Newer", "pw-2", T0 + 2);
    b.replica.edit(&id, newer).unwrap();
    b.sync(&fx, &mut server, T0 + 2);
    a.sync(&fx, &mut server, T0 + 3);
    let body = a.body(&id).unwrap();
    assert_eq!(body.name.expose(), "Newer");
    assert!(body.conflicts.is_none());
}

/// A rotation re-encrypts what is readable of a damaged item.
#[test]
fn a_damaged_item_is_resealed() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    write_badly(&fx, &mut server, &mut b, T0 + 1);
    a.pull(&fx, &server);
    a.keys.insert(1, vault_key(1));
    a.epoch = 1;
    assert_eq!(a.replica.queue_reseal(1), 1);
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(a.body(&id).unwrap().name.expose(), "Mail");
    assert_eq!(a.replica.item(&id).unwrap().record().epoch, 1);
}

/// What was deleted before the unreadable record stays deleted: its old
/// content is not offered again.
#[test]
fn damage_does_not_bring_a_deleted_item_back() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    a.replica.delete(&id).unwrap();
    a.sync(&fx, &mut server, T0 + 1);
    write_badly(&fx, &mut server, &mut b, T0 + 2);
    a.pull(&fx, &server);
    assert_eq!(a.replica.unreadable_by(&id), Some(&device(1)));
    assert_eq!(a.replica.usable_body(&id), None);
    assert_eq!(a.replica.usable().count(), 0);
    assert_eq!(
        a.replica.restore_damaged(&id),
        Err(ReplicaError::NotEditable)
    );
    a.keys.insert(1, vault_key(1));
    assert_eq!(a.replica.queue_reseal(1), 0);
    // A second unreadable record changes nothing about that.
    write_badly(&fx, &mut server, &mut b, T0 + 3);
    a.pull(&fx, &server);
    assert_eq!(a.replica.usable_body(&id), None);
}

/// Device 1 writes `body` into `id` under `epoch` as if the account had it.
fn write_ahead_of_time(fx: &Fixture, server: &mut Server, b: &mut Device, id: &Id16, epoch: u32) {
    b.keys.insert(epoch, vault_key(epoch));
    b.epoch = epoch;
    b.replica.edit(id, login("Later", "pw", T0 + 1)).unwrap();
    b.sync(fx, server, T0 + 1);
}

/// A record under an epoch the account did not have when it was written is
/// damaged and waits for no key (ADR 0802).
#[test]
fn an_impossible_epoch_is_damage() {
    let (mut fx, mut server, mut a, mut b) = setup();
    fx.table.add_epoch(ACCOUNT, 0, 0);
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    write_ahead_of_time(&fx, &mut server, &mut b, &id, 7);
    a.replica.edit(&id, login("Mine", "pw", T0 + 1)).unwrap();
    let report = a.pull(&fx, &server);
    assert_eq!(report.damaged, vec![(id, device(1), Damage::Epoch)]);
    assert_eq!(a.replica.held_back(), 0);
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(a.body(&id).unwrap().name.expose(), "Mine");
}

/// Also when the account reaches that epoch and its key is here: nobody can
/// plant a record for the time after the next rotation (ADR 0802).
#[test]
fn a_record_of_a_later_epoch_stays_damaged_after_the_rotation() {
    let (mut fx, mut server, mut a, mut b) = setup();
    fx.table.add_epoch(ACCOUNT, 0, 0);
    fx.table.add_epoch(ACCOUNT, 5, 1);
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    write_ahead_of_time(&fx, &mut server, &mut b, &id, 1);
    a.keys.insert(1, vault_key(1));
    a.pull(&fx, &server);
    let damaged = ItemStatus::Damaged {
        by_device: device(1),
        damage: Damage::Epoch,
    };
    assert_eq!(a.replica.item(&id).unwrap().status(), &damaged);
    a.replica.reopen(&a.keys).unwrap();
    assert_eq!(a.replica.item(&id).unwrap().status(), &damaged);
    // The last good revision can be written back.
    a.epoch = 1;
    a.replica.restore_damaged(&id).unwrap();
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(a.body(&id).unwrap().name.expose(), "Mail");
}

/// A record of an epoch the account had, whose key is not here: it waits,
/// and nothing of this device replaces it (ADR 0802).
#[test]
fn a_record_whose_key_is_missing_waits() {
    let (mut fx, mut server, mut a, mut b) = setup();
    fx.table.add_epoch(ACCOUNT, 0, 1);
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    write_ahead_of_time(&fx, &mut server, &mut b, &id, 1);
    a.replica.edit(&id, login("Mine", "pw", T0 + 1)).unwrap();
    assert_eq!(a.pull(&fx, &server).locked, vec![id]);
    assert_eq!(a.replica.held_back(), 1);
    a.keys.insert(2, vault_key(2));
    assert_eq!(a.replica.queue_reseal(2), 0);
    let author = fx.author(0, 0);
    let commit = a.replica.prepare_commit(&author, &a.keys, 2, T0 + 2);
    assert!(commit.unwrap().is_none());
    // The key arrives.
    a.keys.insert(1, vault_key(1));
    a.replica.reopen(&a.keys).unwrap();
    assert_eq!(a.replica.held_back(), 0);
    a.sync(&fx, &mut server, T0 + 3);
    b.sync(&fx, &mut server, T0 + 3);
    assert_eq!(a.replica.state(), b.replica.state());
}

/// An item whose revision cannot grow any more holds up no other item, and
/// no change of it is lost (ADR 0803).
#[test]
fn an_item_at_the_last_revision_blocks_nothing() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    let other = a.replica.create(login("Bank", "pw", T0)).unwrap();
    a.sync(&fx, &mut server, T0);
    b.sync(&fx, &mut server, T0);
    b.replica.edit(&id, login("Mine", "pw", T0 + 1)).unwrap();
    let r = record(id, u64::MAX, None, &content(login("Last", "pw", T0 + 1)));
    faulty(&fx, &mut server, &a, vec![r], vec![], T0 + 1);
    // The change made meanwhile becomes an item of its own.
    let report = b.pull(&fx, &server);
    assert_eq!(report.split.len(), 1);
    b.sync(&fx, &mut server, T0 + 2);
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(a.replica.exhausted().collect::<Vec<_>>(), vec![&id]);
    assert_eq!(a.body(&id).unwrap().name.expose(), "Last");
    assert_eq!(
        a.replica.edit(&id, login("No", "pw", T0 + 3)),
        Err(ReplicaError::NotEditable)
    );
    // The rotation takes everything else.
    a.keys.insert(1, vault_key(1));
    a.epoch = 1;
    assert_eq!(a.replica.queue_reseal(1), 2);
    a.sync(&fx, &mut server, T0 + 4);
    let epoch = |i: &Id16| a.replica.item(i).unwrap().record().epoch;
    assert_eq!((epoch(&id), epoch(&other)), (0, 1));
}

#[test]
fn a_local_change_replaces_a_damaged_remote_revision() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    let mut la = a.body(&id).unwrap();
    la.notes = Some(text("A's change"));
    a.replica.edit(&id, la).unwrap();
    let mut lb = b.body(&id).unwrap();
    lb.name = text("bad");
    b.replica.edit(&id, lb).unwrap();
    let good = std::mem::replace(&mut b.keys, keyring(&[]));
    b.keys.insert(0, SymmetricKey::from_bytes(&[0xee; 32]));
    b.sync(&fx, &mut server, T0 + 1);
    b.keys = good;
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(a.body(&id).unwrap().notes.unwrap().expose(), "A's change");
}

#[test]
fn locked_items_wait_for_their_key_then_open() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    // Device 0 rotates to epoch 1; device 1 has no VK[1] yet.
    a.keys.insert(1, vault_key(1));
    a.epoch = 1;
    assert_eq!(a.replica.queue_reseal(1), 1);
    assert_eq!(a.replica.queue_reseal(1), 0, "already queued");
    a.sync(&fx, &mut server, T0 + 1);
    assert_eq!(a.replica.item(&id).unwrap().record().epoch, 1);
    assert_eq!(a.replica.queue_reseal(1), 0, "already at epoch 1");
    // B has a local change to the same item.
    let mut lb = b.body(&id).unwrap();
    lb.notes = Some(text("B"));
    b.replica.edit(&id, lb).unwrap();
    let report = b.pull(&fx, &server);
    assert_eq!(report.locked, vec![id]);
    assert!(matches!(
        b.replica.item(&id).unwrap().status(),
        ItemStatus::Locked { epoch: 1 }
    ));
    // Nothing to commit while the item is locked.
    let author = fx.author(1, 1);
    assert!(
        b.replica
            .prepare_commit(&author, &b.keys, 0, T0 + 2)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        b.replica
            .prepare_commit(&author, &b.keys, 1, T0 + 2)
            .unwrap_err(),
        pr_vault::BuildError::MissingKey
    );
    // The key arrives: the item opens and B's change merges.
    b.keys.insert(1, vault_key(1));
    b.epoch = 1;
    let report = b.replica.reopen(&b.keys).unwrap();
    assert!(report.locked.is_empty());
    assert_eq!(report.merged, vec![id]);
    b.sync(&fx, &mut server, T0 + 3);
    a.sync(&fx, &mut server, T0 + 4);
    assert_eq!(a.body(&id).unwrap().notes.unwrap().expose(), "B");
    assert_eq!(a.replica.state(), b.replica.state());
}

#[test]
fn reseal_gives_way_to_a_newer_remote_revision() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    a.keys.insert(1, vault_key(1));
    b.keys.insert(1, vault_key(1));
    a.epoch = 1;
    b.epoch = 1;
    assert_eq!(a.replica.queue_reseal(1), 1);
    b.replica.queue_reseal(1);
    b.sync(&fx, &mut server, T0 + 1);
    // A's reseal is obsolete: the item is at epoch 1 now.
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(server.chain.len(), 2);
    assert_eq!(a.replica.pending_count(), 0);
    assert_eq!(a.replica.item(&id).unwrap().record().epoch, 1);
    // A reseal over an older remote change keeps the remote content.
    let mut lb = b.body(&id).unwrap();
    lb.notes = Some(text("B"));
    b.replica.edit(&id, lb).unwrap();
    b.epoch = 1;
    b.sync(&fx, &mut server, T0 + 3);
}

#[test]
fn stale_pages_and_commits_are_refused() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    a.replica.create(login("Two", "p", T0)).unwrap();
    a.sync(&fx, &mut server, T0 + 1);
    // A page verified against an older state.
    let out = verify_page(&VaultState::empty(VAULT), &server.page(None), &fx.table).unwrap();
    assert_eq!(
        b.replica.apply_page(out, &b.keys).unwrap_err(),
        ReplicaError::Stale
    );
    // A commit built on an old head.
    b.replica.create(login("Three", "p", T0)).unwrap();
    let author = fx.author(1, 1);
    let built = b
        .replica
        .prepare_commit(&author, &b.keys, 0, T0 + 2)
        .unwrap()
        .unwrap();
    assert!(!server.push(&built));
    b.pull(&fx, &server);
    assert_eq!(
        b.replica.commit_accepted(&built, &b.keys),
        Err(ReplicaError::Stale)
    );
    // Another vault's outcome.
    let mut other = Replica::new(device(1), OTHER_VAULT);
    let out = verify_page(
        b.replica.state(),
        &CommitsResponse {
            commits: vec![],
            records: vec![],
            head: server.head().unwrap(),
        },
        &fx.table,
    )
    .unwrap();
    assert_eq!(
        other.apply_page(out, &b.keys).unwrap_err(),
        ReplicaError::Stale
    );
}

#[test]
fn a_change_made_while_a_commit_is_in_flight_stays_pending() {
    let (fx, mut server, mut a, _) = setup();
    let id = only_item(&a);
    let mut v1 = a.body(&id).unwrap();
    v1.notes = Some(text("v1"));
    a.replica.edit(&id, v1).unwrap();
    let author = fx.author(0, 0);
    let built = a
        .replica
        .prepare_commit(&author, &a.keys, 0, T0 + 1)
        .unwrap()
        .unwrap();
    let mut v2 = a.body(&id).unwrap();
    v2.notes = Some(text("v2"));
    a.replica.edit(&id, v2).unwrap();
    assert!(server.push(&built));
    a.replica.commit_accepted(&built, &a.keys).unwrap();
    assert_eq!(a.replica.pending_count(), 1);
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(a.replica.pending_count(), 0);
    assert_eq!(a.body(&id).unwrap().notes.unwrap().expose(), "v2");
}

#[test]
fn snapshot_load_merges_the_outbox() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    // B changes the item offline and deletes nothing; A changes it too and
    // adds an item; B then loads a snapshot instead of commits.
    let mut lb = b.body(&id).unwrap();
    lb.notes = Some(text("B offline"));
    b.replica.edit(&id, lb).unwrap();
    let mut la = a.body(&id).unwrap();
    la.name = text("A online");
    a.replica.edit(&id, la).unwrap();
    a.replica.create(login("New", "p", T0)).unwrap();
    a.sync(&fx, &mut server, T0 + 1);
    let (head, records) = server.snapshot();
    let (state, records) = verify_snapshot(b.replica.state(), &head, &records, &fx.table).unwrap();
    let info = CommitInfo {
        account_epoch: None,
        counter: head.content.value().counter,
        commit_hash: commit_hash(&head),
        epoch: 0,
        author_account_id: ACCOUNT,
        author_device_id: device(0),
        time: T0 + 1,
        ops: head.content.value().ops.clone(),
        purged: vec![],
    };
    let report = b
        .replica
        .load_snapshot(state, records, &info, &b.keys)
        .unwrap();
    assert_eq!(report.merged, vec![id]);
    b.sync(&fx, &mut server, T0 + 2);
    a.sync(&fx, &mut server, T0 + 3);
    assert_eq!(a.replica.state(), b.replica.state());
    let m = a.body(&id).unwrap();
    assert_eq!(
        (m.name.expose(), m.notes.as_ref().unwrap().expose()),
        ("A online", "B offline")
    );
    let mut wrong = Replica::new(device(1), OTHER_VAULT);
    assert_eq!(
        wrong
            .load_snapshot(a.replica.state().clone(), vec![], &info, &b.keys)
            .unwrap_err(),
        ReplicaError::Stale
    );
}

#[test]
fn large_outboxes_split_into_commits_of_500() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    for i in 0..520u32 {
        let mut b = ItemBody::new("note".into(), text(&format!("n{i}")), T0, T0);
        b.notes = Some(text("x"));
        a.replica.create(b).unwrap();
    }
    a.sync(&fx, &mut server, T0);
    assert_eq!(server.chain.len(), 2);
    assert_eq!(server.chain[0].0.content.value().ops.len(), 500);
    assert_eq!(a.replica.visible().count(), 520);
    let mut b = Device::new(1);
    b.sync(&fx, &mut server, T0);
    assert_eq!(b.replica.state(), a.replica.state());
}

// ------------------------------------------------- persistent outbox --

fn note(name: &str) -> ItemBody {
    ItemBody::new("note".into(), text(name), T0, T0)
}

fn names(r: &Replica) -> Vec<String> {
    let mut v: Vec<String> = r
        .visible()
        .map(|(_, b)| b.name.expose().to_owned())
        .collect();
    v.sort();
    v
}

fn records_of(built: &[BuiltCommit]) -> Vec<Record> {
    built.iter().flat_map(|b| b.records.clone()).collect()
}

/// What format version 1 wrote to the outbox: every commit the outbox
/// needs, each built on the state the previous one leaves.
fn prepare_all(r: &Replica, author: &pr_vault::Author<'_>, keys: &Keyring) -> Vec<BuiltCommit> {
    let mut work = r.clone();
    let mut out = Vec::new();
    while work.pending_count() > 0 {
        let built = work.prepare_commit(author, keys, 0, T0).unwrap().unwrap();
        work.commit_accepted(&built, keys).unwrap();
        out.push(built);
    }
    out
}

#[test]
fn prepare_all_chains_every_commit_of_the_outbox() {
    let fx = fixture();
    let mut a = Device::new(0);
    for i in 0..520u32 {
        a.replica.create(note(&format!("n{i}"))).unwrap();
    }
    let author = fx.author(0, 0);
    let built = prepare_all(&a.replica, &author, &a.keys);
    assert_eq!(built.len(), 2);
    let (c0, c1) = (
        built[0].commit.content.value(),
        built[1].commit.content.value(),
    );
    assert_eq!(c1.counter, c0.counter + 1);
    assert_eq!(c1.parent_hash, built[0].head().commit_hash);
    // The replica itself is unchanged.
    assert_eq!(a.replica.pending_count(), 520);
    assert!(a.replica.state().head().is_none());
    // An honest server takes the chain as it is.
    let mut server = Server::default();
    assert!(built.iter().all(|b| server.push(b)));
    let mut b = Device::new(1);
    b.pull(&fx, &server);
    assert_eq!(b.replica.visible().count(), 520);
    // Nothing pending: nothing prepared.
    assert!(prepare_all(&b.replica, &fx.author(1, 1), &b.keys).is_empty());
}

#[test]
fn restored_outbox_after_a_restart_is_pushed_as_edits() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let x = a.replica.create(note("x")).unwrap();
    a.sync(&fx, &mut server, T0);
    a.replica.edit(&x, note("x2")).unwrap();
    a.replica.create(note("y")).unwrap();
    let stored = prepare_all(&a.replica, &fx.author(0, 0), &a.keys);
    // Restart: a fresh replica, the verified pages, then the stored outbox.
    let mut a2 = Device::new(0);
    a2.pull(&fx, &server);
    assert_eq!(
        a2.replica
            .restore_pending(&records_of(&stored), None, &a2.keys),
        Ok(2)
    );
    assert_eq!(names(&a2.replica), ["x2", "y"]);
    a2.sync(&fx, &mut server, T0);
    let mut b = Device::new(1);
    b.sync(&fx, &mut server, T0);
    assert_eq!(names(&b.replica), ["x2", "y"]);
    assert_eq!(b.replica.state(), a2.replica.state());
}

#[test]
fn restored_outbox_never_overwrites_a_newer_revision() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let x = a.replica.create(note("x")).unwrap();
    a.sync(&fx, &mut server, T0);
    let mut b = Device::new(1);
    b.sync(&fx, &mut server, T0);
    a.replica.edit(&x, note("from-a")).unwrap();
    let stored = prepare_all(&a.replica, &fx.author(0, 0), &a.keys);
    b.replica.edit(&x, note("from-b")).unwrap();
    b.sync(&fx, &mut server, T0);
    // A restarts after it had already pulled B's change.
    let mut a2 = Device::new(0);
    a2.pull(&fx, &server);
    assert_eq!(
        a2.replica
            .restore_pending(&records_of(&stored), None, &a2.keys),
        Ok(1)
    );
    assert_eq!(names(&a2.replica), ["from-a", "from-b"]);
    a2.sync(&fx, &mut server, T0);
    b.sync(&fx, &mut server, T0);
    assert_eq!(names(&b.replica), ["from-a", "from-b"]);
}

#[test]
fn restore_fails_closed_on_a_foreign_or_damaged_record() {
    let fx = fixture();
    let mut a = Device::new(0);
    a.replica.create(note("x")).unwrap();
    let stored = prepare_all(&a.replica, &fx.author(0, 0), &a.keys);
    let mut recs = records_of(&stored);
    let mut a2 = Device::new(0);
    // Wrong vault key.
    assert_eq!(
        a2.replica.restore_pending(&recs, None, &keyring(&[1])),
        Err(ReplicaError::Unverified)
    );
    // Damaged ciphertext.
    recs[0].sealed_body.ct[0] ^= 1;
    assert_eq!(
        a2.replica.restore_pending(&recs, None, &a2.keys),
        Err(ReplicaError::Unverified)
    );
    assert_eq!(a2.replica.pending_count(), 0);
}

// ------------------------------------------- commit in flight, disk rows --

/// The state of a device as its disk has it, read into a fresh replica
/// after `pages` of the server's commits were replayed.
fn restart(d: &Device, fx: &Fixture, server: &Server, pull: bool) -> Device {
    let entries: Vec<OutboxEntry> = d
        .replica
        .pending()
        .map(|(id, _)| {
            let e = d.replica.outbox_entry(id).unwrap();
            let bytes = e.encode().unwrap();
            // Padding is allowed, anything else is not.
            let mut padded = bytes.to_vec();
            padded.extend_from_slice(&[0; 40]);
            assert_eq!(OutboxEntry::decode(&padded).as_ref(), Some(&e));
            padded.push(1);
            assert_eq!(OutboxEntry::decode(&padded), None);
            assert_eq!(OutboxEntry::decode(&bytes[..bytes.len() - 1]), None);
            assert!(InFlight::decode(&bytes).is_none());
            e
        })
        .collect();
    let flight = d.replica.in_flight().map(|f| {
        let bytes = f.encode().unwrap();
        assert!(OutboxEntry::decode(&bytes).is_none());
        let back = InFlight::decode(&bytes).unwrap();
        assert_eq!(&back, f);
        back
    });
    let mut new = Device::new(0);
    if pull {
        new.pull(fx, server);
    }
    new.replica.absorb(entries, flight);
    new
}

fn sent_note(d: &mut Device, fx: &Fixture) -> BuiltCommit {
    let built = d
        .replica
        .prepare_commit(&fx.author(0, 0), &d.keys, 0, T0)
        .unwrap()
        .unwrap();
    d.replica.begin_send(&built);
    built
}

fn name_of(d: &Device, id: &Id16) -> Option<String> {
    d.replica
        .current(id)
        .and_then(pr_vault::RecordContent::body)
        .map(|b| b.name.expose().to_owned())
}

/// The upload arrived, its answer did not, the user edited again, another
/// device edited on top of the upload. Own commit: base, not a rival.
#[test]
fn an_own_commit_that_comes_back_is_the_base_of_later_edits() {
    for kill in [false, true] {
        for foreign in [false, true] {
            let fx = fixture();
            let mut server = Server::default();
            let mut a = Device::new(0);
            let id = a.replica.create(note("v0")).unwrap();
            a.sync(&fx, &mut server, T0);
            a.replica.edit(&id, note("v1")).unwrap();
            let built = sent_note(&mut a, &fx);
            assert!(server.push(&built));
            a.replica.edit(&id, note("v2")).unwrap();
            if foreign {
                let mut b = Device::new(1);
                b.sync(&fx, &mut server, T0);
                let mut n = note("v1");
                n.notes = Some(text("from b"));
                b.replica.edit(&id, n).unwrap();
                b.sync(&fx, &mut server, T0);
            }
            if kill {
                a = restart(&a, &fx, &server, false);
            }
            let report = a.pull(&fx, &server);
            assert_eq!(report.conflicts_added, 0, "kill {kill}, foreign {foreign}");
            assert!(a.replica.in_flight().is_none());
            a.sync(&fx, &mut server, T0);
            let mut b = Device::new(1);
            b.sync(&fx, &mut server, T0);
            assert_eq!(name_of(&b, &id).as_deref(), Some("v2"));
            let notes = b.body(&id).unwrap().notes.clone();
            assert_eq!(notes.is_some(), foreign);
        }
    }
}

/// Another process of the same device uploaded an earlier content of this
/// change: no marker here, but the change remembers where it came from.
#[test]
fn an_earlier_content_uploaded_by_another_process_is_no_conflict() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let id = a.replica.create(note("v0")).unwrap();
    let mut other = restart(&a, &fx, &server, false);
    a.replica.edit(&id, note("v1")).unwrap();
    other.sync(&fx, &mut server, T0);
    assert_eq!(a.pull(&fx, &server).conflicts_added, 0);
    a.sync(&fx, &mut server, T0);
    other.pull(&fx, &server);
    assert_eq!(name_of(&other, &id).as_deref(), Some("v1"));
}

/// M6: an item deleted while its first upload is under way.
#[test]
fn a_deletion_during_the_first_upload_is_kept_until_the_answer() {
    for arrives in [false, true] {
        for kill in [false, true] {
            let fx = fixture();
            let mut server = Server::default();
            let mut a = Device::new(0);
            a.replica.create(note("other")).unwrap();
            a.sync(&fx, &mut server, T0);
            let id = a.replica.create(note("oops")).unwrap();
            let built = sent_note(&mut a, &fx);
            a.replica.delete(&id).unwrap();
            assert_eq!(name_of(&a, &id), None);
            assert_eq!(a.replica.pending_count(), 1);
            if arrives {
                assert!(server.push(&built));
            }
            if kill {
                a = restart(&a, &fx, &server, true);
            }
            a.pull(&fx, &server);
            if !arrives {
                a.replica.abandon_send();
            }
            assert_eq!(a.replica.pending_count(), usize::from(arrives));
            a.sync(&fx, &mut server, T0);
            let mut b = Device::new(1);
            b.sync(&fx, &mut server, T0);
            assert_eq!(names(&b.replica), ["other"]);
        }
    }
}

/// A change waits while the replica is behind the head it was made at: it
/// is visible, not merged with older revisions, not sent.
#[test]
fn changes_wait_for_the_head_they_were_made_at() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let id = a.replica.create(note("v0")).unwrap();
    let gone = a.replica.create(note("gone")).unwrap();
    a.sync(&fx, &mut server, T0);
    a.replica.edit(&id, note("v1")).unwrap();
    a.sync(&fx, &mut server, T0);
    a.replica.edit(&id, note("v2")).unwrap();
    a.replica.delete(&gone).unwrap();
    let mut new = restart(&a, &fx, &server, false);
    assert_eq!(names(&new.replica), ["v2"]);
    assert!(
        new.replica
            .prepare_commit(&fx.author(0, 0), &new.keys, 0, T0)
            .unwrap()
            .is_none()
    );
    assert_eq!(new.pull(&fx, &server).conflicts_added, 0);
    assert_eq!(names(&new.replica), ["v2"]);
    assert_eq!(new.replica.pending_count(), 2);
    new.sync(&fx, &mut server, T0);
    let mut b = Device::new(1);
    b.sync(&fx, &mut server, T0);
    assert_eq!(names(&b.replica), ["v2"]);
}

/// B1: the change of an item this device can no longer read is sent if it
/// was made on exactly that revision.
#[test]
fn a_change_of_a_locked_item_is_sent_when_nothing_newer_is_there() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let id = a.replica.create(note("v0")).unwrap();
    a.sync(&fx, &mut server, T0);
    a.replica.edit(&id, note("v1")).unwrap();
    let e = a.replica.outbox_entry(&id).unwrap();
    // The key of epoch 0 is gone.
    let mut new = Device::new(0);
    new.keys = keyring(&[1]);
    new.pull(&fx, &server);
    assert!(matches!(
        new.replica.item(&id).unwrap().status(),
        ItemStatus::Locked { epoch: 0 }
    ));
    new.replica.absorb(vec![e], None);
    let built = new
        .replica
        .prepare_commit(&fx.author(0, 0), &new.keys, 1, T0)
        .unwrap()
        .expect("the change is sent");
    assert_eq!(built.records.len(), 1);
    assert!(server.push(&built));
    new.pull(&fx, &server);
    assert_eq!(names(&new.replica), ["v1"]);
}

fn big_note(name: &str, c: &str) -> ItemBody {
    let mut b = note(name);
    b.notes = Some(text(&c.repeat(150 * 1024)));
    b
}

/// B6: a merge above the size limit keeps both sides.
#[test]
fn a_merge_that_does_not_fit_splits_the_item() {
    let fx = fixture();
    let mut server = Server::default();
    let (mut a, mut b) = (Device::new(0), Device::new(1));
    let id = a.replica.create(note("doc")).unwrap();
    a.sync(&fx, &mut server, T0);
    b.sync(&fx, &mut server, T0);
    a.replica.edit(&id, big_note("doc", "a")).unwrap();
    b.replica.edit(&id, big_note("doc", "b")).unwrap();
    b.sync(&fx, &mut server, T0);
    let report = a.pull(&fx, &server);
    assert_eq!((report.split.len(), report.conflicts_added), (1, 1));
    a.sync(&fx, &mut server, T0);
    b.sync(&fx, &mut server, T0);
    let mut first: Vec<char> = b
        .replica
        .visible()
        .map(|(_, i)| i.notes.as_ref().unwrap().expose().chars().next().unwrap())
        .collect();
    first.sort_unstable();
    assert_eq!(first, ['a', 'b']);
}

/// M5: an item that does not fit changes nothing.
#[test]
fn a_refused_item_leaves_no_trace() {
    let mut a = Device::new(0);
    let mut big = note("big");
    big.notes = Some(text(&"x".repeat(300 * 1024)));
    let refused = Err(ReplicaError::Build(BuildError::ItemTooLarge));
    assert_eq!(a.replica.create(big.clone()).map(|_| ()), refused);
    let id = a.replica.create(note("small")).unwrap();
    assert_eq!(a.replica.edit(&id, big), refused);
    assert_eq!(names(&a.replica), ["small"]);
    assert_eq!(a.replica.pending_count(), 1);
}

/// Two processes changed one item: the later change wins, the earlier one
/// is a conflict entry, changes of different parts are combined.
#[test]
fn two_entries_of_one_item_merge() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let id = a.replica.create(note("v0")).unwrap();
    a.sync(&fx, &mut server, T0);
    let mut p = restart(&a, &fx, &server, true);
    let mut n = note("v0");
    n.notes = Some(text("kept"));
    p.replica.edit(&id, n).unwrap();
    a.replica.edit(&id, note("later")).unwrap();
    let entry = p.replica.outbox_entry(&id).unwrap();
    let r = a.replica.absorb(vec![entry], None);
    assert_eq!(r.conflicts_added, 0);
    let body = a.body(&id).unwrap();
    assert_eq!(body.name.expose(), "later");
    assert_eq!(body.notes.as_ref().unwrap().expose(), "kept");
}

/// Two rows of one item on the disk, oldest first: neither was made in this
/// process, so the later row wins.
#[test]
fn of_two_rows_of_one_item_the_later_one_wins() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let id = a.replica.create(note("v0")).unwrap();
    a.sync(&fx, &mut server, T0);
    let mut entries = Vec::new();
    for name in ["older", "newer"] {
        let mut p = restart(&a, &fx, &server, true);
        p.replica.edit(&id, note(name)).unwrap();
        entries.push(p.replica.outbox_entry(&id).unwrap());
    }
    a.replica.absorb(entries, None);
    assert_eq!(name_of(&a, &id).as_deref(), Some("newer"));
}

/// The disk knows a newer head than this replica, so another process may
/// have sent the item that is deleted here: the deletion waits for it.
#[test]
fn a_deletion_behind_the_stored_head_waits_for_it() {
    for sent in [false, true] {
        let fx = fixture();
        let mut server = Server::default();
        let mut a = Device::new(0);
        a.replica.create(note("other")).unwrap();
        a.sync(&fx, &mut server, T0);
        let id = a.replica.create(note("oops")).unwrap();
        let mut process = restart(&a, &fx, &server, true);
        let known = server.head().unwrap().counter;
        a.replica.set_stored_head(Some(known + 2));
        a.replica.delete(&id).unwrap();

        let mut b = Device::new(1);
        b.pull(&fx, &server);
        b.replica.create(note("from b")).unwrap();
        b.sync(&fx, &mut server, T0);
        a.pull(&fx, &server);
        assert_eq!(a.replica.pending_count(), 1, "not at the stored head yet");
        if !sent {
            process.replica.delete(&id).unwrap();
            process.replica.create(note("instead")).unwrap();
        }
        process.sync(&fx, &mut server, T0);
        a.pull(&fx, &server);
        assert_eq!(a.replica.pending_count(), usize::from(sent));
        a.sync(&fx, &mut server, T0);
        b.sync(&fx, &mut server, T0);
        assert!(!names(&b.replica).contains(&"oops".to_owned()));
        assert!(names(&b.replica).contains(&"from b".to_owned()));
    }
}

// ---------------------------------------------------------- convergence --

#[derive(Clone, Debug)]
enum Op {
    Create(usize, u8),
    Edit(usize, usize, u8),
    Delete(usize, usize),
    Sync(usize),
    Later(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => (0usize..3, any::<u8>()).prop_map(|(d, v)| Op::Create(d, v)),
        3 => (0usize..3, any::<usize>(), any::<u8>()).prop_map(|(d, i, v)| Op::Edit(d, i, v)),
        1 => (0usize..3, any::<usize>()).prop_map(|(d, i)| Op::Delete(d, i)),
        3 => (0usize..3).prop_map(Op::Sync),
        1 => (1u8..120).prop_map(Op::Later),
    ]
}

fn edit_body(b: &mut ItemBody, v: u8, now: u64) {
    match v % 4 {
        0 => b.name = text(&format!("name{v}")),
        1 => b.notes = Some(text(&format!("notes{v}"))),
        2 => {
            if let Some(f) = b.fields.as_mut().and_then(|f| f.get_mut(1)) {
                f.value = pr_format::FieldValue::Text(text(&format!("pw{v}")));
            }
        }
        _ => b
            .tags
            .get_or_insert_with(Vec::new)
            .push(text(&format!("t{v}"))),
    }
    b.modified_at = now;
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Convergence: after random offline work on three devices and a full
    /// sync, every device has the same state root and the same items.
    #[test]
    fn devices_converge(ops in proptest::collection::vec(op(), 1..40)) {
        let fx = fixture();
        let mut server = Server::default();
        let mut devs: Vec<Device> = (0..3).map(Device::new).collect();
        let mut now = T0;
        devs[0].replica.create(login("seed", "pw", now)).unwrap();
        devs[0].sync(&fx, &mut server, now);
        for op in &ops {
            match op {
                Op::Create(d, v) => {
                    devs[*d].replica.create(login(&format!("i{v}"), "pw", now)).unwrap();
                }
                Op::Edit(d, i, _) | Op::Delete(d, i) if devs[*d].replica.visible().count() > 0 => {
                    let ids: Vec<Id16> = devs[*d].replica.visible().map(|(id, _)| *id).collect();
                    let id = ids[i % ids.len()];
                    if let Op::Edit(_, _, v) = op {
                        let mut b = devs[*d].body(&id).unwrap();
                        edit_body(&mut b, *v, now);
                        devs[*d].replica.edit(&id, b).unwrap();
                    } else {
                        devs[*d].replica.delete(&id).unwrap();
                    }
                }
                Op::Edit(..) | Op::Delete(..) => {}
                Op::Sync(d) => devs[*d].sync(&fx, &mut server, now),
                Op::Later(days) => now += u64::from(*days) * DAY,
            }
        }
        // Full sync: everyone pushes, then everyone pulls.
        for d in &mut devs {
            d.sync(&fx, &mut server, now);
        }
        for d in &mut devs {
            d.sync(&fx, &mut server, now);
        }
        let root = devs[0].replica.state().state_root().unwrap();
        let head = devs[0].replica.state().head().cloned();
        let view = |d: &Device| -> BTreeMap<Id16, ItemBody> {
            d.replica.visible().map(|(id, b)| (*id, b.clone())).collect()
        };
        for d in &devs {
            prop_assert_eq!(d.replica.pending_count(), 0);
            prop_assert_eq!(d.replica.state().state_root().unwrap(), root);
            prop_assert_eq!(d.replica.state().head().cloned(), head.clone());
            prop_assert_eq!(view(d), view(&devs[0]));
        }
    }
}

// ------------------------------------------------- fix round 1 (ADR 0627) --

/// Item 1 edited twice by device 0 (pw-2, pw-3) after device 1 synced.
fn two_edits() -> (Fixture, Server, Device, Device, Id16) {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    a.replica.edit(&id, login("Mail", "pw-2", T0 + 10)).unwrap();
    a.sync(&fx, &mut server, T0 + 10);
    a.replica.edit(&id, login("Mail", "pw-3", T0 + 20)).unwrap();
    a.sync(&fx, &mut server, T0 + 20);
    (fx, server, a, b, id)
}

fn password(body: &ItemBody) -> String {
    match &body.fields.as_ref().unwrap()[1].value {
        pr_format::FieldValue::Text(t) => t.expose().to_owned(),
        v => format!("{v:?}"),
    }
}

/// B1: a server that adds the superseded record after the latest one is
/// caught by verification, and a forged outcome never reaches the items.
#[test]
fn a_superseded_record_never_replaces_the_verified_one() {
    let (fx, server, _a, mut b, id) = two_edits();
    let after = b.replica.state().head().map(|h| h.counter);
    let mut page = server.page(after);
    page.records
        .push(server.chain[server.chain.len() - 2].1[0].clone());
    assert_eq!(
        verify_page(b.replica.state(), &page, &fx.table).unwrap_err(),
        pr_vault::VerifyError::Untrusted(pr_vault::Untrusted::RecordHashMismatch)
    );
    // The replica refuses the same records handed over without verification.
    let honest = verify_page(b.replica.state(), &server.page(after), &fx.table).unwrap();
    let before = b.replica.state().clone();
    let mut forged = honest.clone();
    forged
        .records
        .push(server.chain[server.chain.len() - 2].1[0].clone());
    assert_eq!(
        b.replica.apply_page(forged, &b.keys).unwrap_err(),
        ReplicaError::Unverified
    );
    let mut older = honest.clone();
    older.records = vec![server.chain[server.chain.len() - 2].1[0].clone()];
    assert_eq!(
        b.replica.apply_page(older, &b.keys).unwrap_err(),
        ReplicaError::Unverified
    );
    let mut missing = honest.clone();
    missing.records.clear();
    assert_eq!(
        b.replica.apply_page(missing, &b.keys).unwrap_err(),
        ReplicaError::Unverified
    );
    let mut twice = honest.clone();
    twice.records.push(honest.records[0].clone());
    assert_eq!(
        b.replica.apply_page(twice, &b.keys).unwrap_err(),
        ReplicaError::Unverified
    );
    assert_eq!(b.replica.state(), &before);
    // The honest page shows pw-3, and an edit on it keeps pw-3.
    b.replica.apply_page(honest, &b.keys).unwrap();
    assert_eq!(b.replica.item(&id).unwrap().record().revision, 3);
    assert_eq!(password(&b.body(&id).unwrap()), "pw-3");
}

/// B1: the tombstone of an item that a later commit of the page purged does
/// not bring the item back.
#[test]
fn a_purged_items_record_does_not_resurrect_it() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    a.replica.delete(&id).unwrap();
    a.sync(&fx, &mut server, T0 + 10);
    let tomb = server.chain.last().unwrap().1[0].clone();
    a.sync(&fx, &mut server, T0 + 10 + PURGE_AFTER_SECS);
    let after = b.replica.state().head().map(|h| h.counter);
    let mut page = server.page(after);
    page.records.push(tomb.clone());
    assert_eq!(
        verify_page(b.replica.state(), &page, &fx.table).unwrap_err(),
        pr_vault::VerifyError::Untrusted(pr_vault::Untrusted::RecordHashMismatch)
    );
    let mut forged = verify_page(b.replica.state(), &server.page(after), &fx.table).unwrap();
    forged.records.push(tomb);
    assert_eq!(
        b.replica.apply_page(forged, &b.keys).unwrap_err(),
        ReplicaError::Unverified
    );
    b.pull(&fx, &server);
    assert!(b.replica.item(&id).is_none() && b.replica.state().item(&id).is_none());
}

/// B1 (defence in depth): a commit handed to `commit_accepted` whose
/// records are not its state's leaves the replica unable to build on them.
#[test]
fn records_that_differ_from_the_state_are_never_built_on() {
    let (fx, mut server, mut a, _b) = setup();
    let id = only_item(&a);
    a.replica.edit(&id, login("Mail", "pw-2", T0 + 10)).unwrap();
    let author = fx.author(0, 0);
    let mut built = a
        .replica
        .prepare_commit(&author, &a.keys, 0, T0 + 10)
        .unwrap()
        .unwrap();
    assert!(server.push(&built));
    // A caller swaps in an older record of the item.
    built.records[0] = server.chain[0].1[0].clone();
    a.replica.commit_accepted(&built, &a.keys).unwrap();
    a.replica.edit(&id, login("Mail", "pw-3", T0 + 20)).unwrap();
    assert_eq!(
        a.replica
            .prepare_commit(&author, &a.keys, 0, T0 + 20)
            .unwrap_err(),
        pr_vault::BuildError::StateMismatch
    );
}

/// M1: an early purge by a valid author is applied, the content stays
/// restorable, and restoring it brings it back on every device.
#[test]
fn an_early_purge_keeps_a_restorable_copy() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    let built = pr_vault::build_commit(
        a.replica.state(),
        pr_vault::Changes {
            records: vec![],
            purged: vec![id],
            epoch: 0,
            time: T0 + 1,
            author: &fx.author(0, 0),
        },
    )
    .unwrap();
    assert!(server.push(&built));
    let report = b.pull(&fx, &server);
    assert_eq!(report.early_purges, vec![(id, device(0))]);
    assert!(b.replica.item(&id).is_none());
    let rescued = &b.replica.rescued()[&id];
    assert_eq!(rescued.purged_by, device(0));
    assert_eq!(rescued.purged_at, T0 + 1);
    assert_eq!(rescued.latest().unwrap().name.expose(), "Mail");
    assert!(b.replica.clone().discard_rescued(&id));
    let new = b.replica.restore_rescued(&id).unwrap();
    assert_ne!(new, id);
    assert!(b.replica.rescued().is_empty());
    assert_eq!(
        b.replica.restore_rescued(&id),
        Err(ReplicaError::UnknownItem)
    );
    assert!(!b.replica.discard_rescued(&id));
    b.sync(&fx, &mut server, T0 + 2);
    a.sync(&fx, &mut server, T0 + 2);
    assert_eq!(password(&a.body(&new).unwrap()), "pw-1");
    assert_eq!(a.replica.state(), b.replica.state());
}

/// The 180-day boundary: a tombstone may be purged exactly 180 days after
/// the commit that wrote it, not a second earlier (building and reporting).
#[test]
fn the_purge_boundary_is_exactly_180_days() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    a.replica.delete(&id).unwrap();
    a.sync(&fx, &mut server, T0 + 10);
    b.pull(&fx, &server);
    let author = fx.author(0, 0);
    let due = T0 + 10 + PURGE_AFTER_SECS;
    assert!(
        a.replica
            .prepare_commit(&author, &a.keys, 0, due - 1)
            .unwrap()
            .is_none()
    );
    let built = a
        .replica
        .prepare_commit(&author, &a.keys, 0, due)
        .unwrap()
        .unwrap();
    assert_eq!(built.commit.content.value().purged, vec![id]);
    // Reported by the reader: at `due` fine, one second earlier early.
    let early = pr_vault::build_commit(
        a.replica.state(),
        pr_vault::Changes {
            records: vec![],
            purged: vec![id],
            epoch: 0,
            time: due - 1,
            author: &author,
        },
    )
    .unwrap();
    let mut early_server = Server {
        chain: server.chain.clone(),
    };
    assert!(early_server.push(&early));
    let mut b2 = Device::new(1);
    b2.replica = b.replica.clone();
    assert_eq!(
        b2.pull(&fx, &early_server).early_purges,
        vec![(id, device(0))]
    );
    // An early purge of a tombstone keeps the item's last live revision.
    assert!(b2.replica.rescued().contains_key(&id));
    assert!(server.push(&built));
    assert!(b.pull(&fx, &server).early_purges.is_empty());
    assert!(b.replica.rescued().is_empty());
}

// ---- account-vault singletons (spec/protocol.md §6.1, ADR 0627) ----

fn account_device(n: u8) -> Device {
    Device {
        n,
        replica: Replica::account_vault(device(n), VAULT),
        keys: keyring(&[0]),
        epoch: 0,
    }
}

/// A `ContactBody` of account `v` as the replica sees it (key 40 unknown to
/// `ItemBody`).
fn contact(name: &str, v: u8, time: u64) -> ItemBody {
    let mut b = ItemBody::new("contact".into(), text(name), time, time);
    let mut id = vec![0x50];
    id.extend_from_slice(&[v; 16]);
    b.unknown.insert(40, pr_format::RawCbor::new(&id).unwrap());
    b
}

fn kinds(d: &Device, kind: &str) -> Vec<Id16> {
    d.replica
        .visible()
        .filter(|(_, b)| b.item_type == kind)
        .map(|(id, _)| *id)
        .collect()
}

/// Commit by a faulty device 0: `records` and `purged` on the server head.
fn faulty(
    fx: &Fixture,
    server: &mut Server,
    a: &Device,
    records: Vec<Record>,
    purged: Vec<Id16>,
    t: u64,
) {
    let built = pr_vault::build_commit(
        a.replica.state(),
        pr_vault::Changes {
            records,
            purged,
            epoch: 0,
            time: t,
            author: &fx.author(0, 0),
        },
    )
    .unwrap();
    assert!(server.push(&built));
}

#[test]
fn a_change_to_a_purged_singleton_merges_into_the_remaining_copy() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = account_device(0);
    let mut b = account_device(1);
    let k = a.replica.create(contact("Ada", 7, T0)).unwrap();
    a.sync(&fx, &mut server, T0);
    b.sync(&fx, &mut server, T0);
    // B renames the contact offline.
    b.replica.edit(&k, contact("Ada L.", 7, T0 + 5)).unwrap();
    // A faulty author writes a second copy and purges the first.
    let k2 = [0xee; 16];
    let r = record(k2, 1, None, &content(contact("Ada", 7, T0 + 1)));
    faulty(&fx, &mut server, &a, vec![r], vec![k], T0 + 1);
    let report = b.pull(&fx, &server);
    assert_eq!(report.singleton_merged, vec![(k, k2)]);
    assert!(report.recreated.is_empty());
    b.sync(&fx, &mut server, T0 + 6);
    a.sync(&fx, &mut server, T0 + 6);
    assert_eq!(kinds(&a, "contact"), vec![k2]);
    assert_eq!(a.body(&k2).unwrap().name.expose(), "Ada L.");
    assert_eq!(a.replica.state(), b.replica.state());
}

#[test]
fn a_change_to_a_purged_singleton_without_a_copy_is_recreated() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = account_device(0);
    let mut b = account_device(1);
    let k = a.replica.create(contact("Ada", 7, T0)).unwrap();
    a.sync(&fx, &mut server, T0);
    b.sync(&fx, &mut server, T0);
    b.replica.edit(&k, contact("Ada L.", 7, T0 + 5)).unwrap();
    faulty(&fx, &mut server, &a, vec![], vec![k], T0 + 1);
    let report = b.pull(&fx, &server);
    assert!(report.singleton_merged.is_empty());
    assert_eq!(report.recreated.len(), 1);
    // The early purge also left B a rescued copy; restoring it merges into
    // the re-created item instead of adding a second one.
    b.sync(&fx, &mut server, T0 + 6);
    let new = report.recreated[0].1;
    assert_eq!(b.replica.restore_rescued(&k).unwrap(), new);
    b.sync(&fx, &mut server, T0 + 7);
    a.sync(&fx, &mut server, T0 + 7);
    assert_eq!(kinds(&a, "contact"), vec![new]);
}

#[test]
fn two_copies_of_a_singleton_merge_into_the_smaller_id() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = account_device(0);
    let mut b = account_device(1);
    let k = a.replica.create(contact("Ada", 7, T0)).unwrap();
    let other = a.replica.create(contact("Bob", 8, T0)).unwrap();
    a.sync(&fx, &mut server, T0);
    b.sync(&fx, &mut server, T0);
    // A faulty author adds a second copy for account 7 (and one under an id
    // below and above the first, to cover both orders).
    let (low, high) = ([0x00; 16], [0xff; 16]);
    let mut renamed = contact("Ada", 7, T0 + 1);
    renamed.notes = Some(text("from the copy"));
    let rl = record(low, 1, None, &content(renamed));
    let rh = record(high, 1, None, &content(contact("Ada", 7, T0 + 1)));
    faulty(&fx, &mut server, &a, vec![rl, rh], vec![], T0 + 1);
    let report = b.pull(&fx, &server);
    let mut dedup = report.singleton_deduplicated.clone();
    dedup.sort();
    let mut want = vec![(k, low), (high, low)];
    want.sort();
    assert_eq!(dedup, want);
    // Both devices do the same; their commits converge.
    a.pull(&fx, &server);
    a.sync(&fx, &mut server, T0 + 2);
    b.sync(&fx, &mut server, T0 + 2);
    a.sync(&fx, &mut server, T0 + 2);
    let mut keys = kinds(&a, "contact");
    keys.sort();
    let mut want = vec![low, other];
    want.sort();
    assert_eq!(keys, want);
    assert_eq!(
        a.body(&low).unwrap().notes.unwrap().expose(),
        "from the copy"
    );
    assert_eq!(a.replica.state(), b.replica.state());
    assert_eq!(a.replica.pending_count() + b.replica.pending_count(), 0);
}

#[test]
fn outside_the_account_vault_singleton_types_are_ordinary_items() {
    let fx = fixture();
    let mut server = Server::default();
    let mut a = Device::new(0);
    let mut b = Device::new(1);
    a.replica.create(contact("One", 7, T0)).unwrap();
    a.replica.create(contact("Two", 7, T0)).unwrap();
    a.sync(&fx, &mut server, T0);
    let report = b.pull(&fx, &server);
    assert!(report.singleton_deduplicated.is_empty());
    assert_eq!(kinds(&b, "contact").len(), 2);
}

/// A change that could not be stored is taken back, unless something else
/// happened to it meanwhile.
#[test]
fn undo_takes_back_only_its_own_change() {
    let (fx, mut server, mut a, mut b) = setup();
    b.sync(&fx, &mut server, T0);
    let id = only_item(&a);
    let start = a.body(&id).unwrap();
    let named = |name: &str| {
        let mut b = start.clone();
        b.name = text(name);
        b
    };
    // No change before: the item is unchanged again.
    let u = a.replica.edit_undoable(&id, named("1")).unwrap();
    assert!(a.replica.undo(u));
    assert_eq!(a.body(&id).as_ref(), Some(&start));
    assert_eq!(a.replica.pending_count(), 0);
    // A new item.
    let (new, u) = a.replica.create_undoable(named("new")).unwrap();
    assert!(a.replica.undo(u));
    assert!(a.replica.current(&new).is_none());
    // Over an unsent change; not over a later one.
    a.replica.edit(&id, named("1")).unwrap();
    let u = a.replica.edit_undoable(&id, named("2")).unwrap();
    assert!(a.replica.undo(u.clone()));
    assert_eq!(a.body(&id), Some(named("1")));
    a.replica.edit(&id, named("3")).unwrap();
    assert!(!a.replica.undo(u));
    assert_eq!(a.body(&id), Some(named("3")));

    // The change before was sent in between: it is the content now.
    let u = {
        let author = fx.author(0, 0);
        let built = a
            .replica
            .prepare_commit(&author, &a.keys, 0, T0 + 1)
            .unwrap()
            .unwrap();
        assert!(server.push(&built));
        let u = a.replica.edit_undoable(&id, named("4")).unwrap();
        a.replica.commit_accepted(&built, &a.keys).unwrap();
        u
    };
    assert!(a.replica.undo(u));
    assert_eq!(a.body(&id), Some(named("3")));
    assert_eq!(a.replica.pending_count(), 0);

    // Merged with a remote change: that change must not be reverted.
    a.replica.edit(&id, named("5")).unwrap();
    let u = a.replica.edit_undoable(&id, named("6")).unwrap();
    b.pull(&fx, &server);
    b.replica.edit(&id, named("6")).unwrap();
    b.sync(&fx, &mut server, T0 + 2);
    a.pull(&fx, &server);
    a.replica.undo(u);
    assert_eq!(a.body(&id), Some(named("6")));

    // Being sent: the server may hold it, so it stays.
    a.sync(&fx, &mut server, T0 + 3);
    let u = a.replica.edit_undoable(&id, named("sent")).unwrap();
    let built = {
        let author = fx.author(0, 0);
        let built = a.replica.prepare_commit(&author, &a.keys, 0, T0 + 3);
        built.unwrap().unwrap()
    };
    a.replica.begin_send(&built);
    assert!(!a.replica.undo(u));
    assert_eq!(a.body(&id), Some(named("sent")));
    assert!(server.push(&built));
    a.replica.commit_accepted(&built, &a.keys).unwrap();

    // Sent: nothing to take back.
    let u = a.replica.edit_undoable(&id, named("7")).unwrap();
    a.sync(&fx, &mut server, T0 + 3);
    assert!(!a.replica.undo(u));
    assert_eq!(a.body(&id), Some(named("7")));
}

/// The change before the one taken back is a new state: the row of the
/// failed one may have reached the disk, so the older one is written again.
#[test]
fn an_undone_change_is_written_again() {
    let (_fx, _server, mut a, _b) = setup();
    let id = only_item(&a);
    let named = |name: &str| {
        let mut b = a.body(&id).unwrap();
        b.name = text(name);
        b
    };
    let (one, two) = (named("1"), named("2"));
    let stamp = |r: &Replica| r.pending().find(|(i, _)| **i == id).unwrap().1;
    a.replica.edit(&id, one.clone()).unwrap();
    let first = stamp(&a.replica);
    a.replica.mark_saved(&id, first);
    let u = a.replica.edit_undoable(&id, two).unwrap();
    let second = stamp(&a.replica);
    assert!(a.replica.undo(u));
    assert_eq!(a.body(&id), Some(one));
    let now = stamp(&a.replica);
    assert!(now != first && now != second);
}
