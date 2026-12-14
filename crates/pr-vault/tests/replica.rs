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
    BuiltCommit, CommitInfo, Damage, ItemStatus, Keyring, PURGE_AFTER_SECS, RecordContent, Replica,
    ReplicaError, VaultState, commit_hash, verify_page, verify_snapshot,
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
    assert!(a.replica.current(&id).is_none());
    assert_eq!(
        a.replica.edit(&id, login("x", "y", T0)),
        Err(ReplicaError::NotEditable)
    );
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
    // After rotation_end the old key goes; everything still opens.
    a.keys.remove(0);
    let report = a.replica.reopen(&a.keys).unwrap();
    assert!(report.locked.is_empty() && report.damaged.is_empty());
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
