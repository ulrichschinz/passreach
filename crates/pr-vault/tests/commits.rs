// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Building and verifying commits, pages, genesis bundles and snapshots
//! (`spec/protocol.md` §6.2–6.9): every manipulation ends in its typed error.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use std::collections::BTreeMap;

use common::*;
use pr_format::{CommitsResponse, SnapshotResponse, VaultHead};
use pr_vault::{
    Ancestry, AuthorTable, BuildError, Changes, Cutoff, SNAPSHOT_GRACE_SECS, SnapshotPages,
    Untrusted, VaultState, VerifyError, build_commit, check_ancestor, commit_hash,
    snapshot_allowed, verify_genesis, verify_page, verify_snapshot,
};

fn untrusted(u: Untrusted) -> VerifyError {
    VerifyError::Untrusted(u)
}

/// Genesis, then commit 1 (item 1 changed by device 0) and commit 2
/// (item 3 added by device 1).
struct Chain {
    fx: Fixture,
    g: pr_vault::BuiltCommit,
    c1: pr_vault::BuiltCommit,
    c2: pr_vault::BuiltCommit,
}

fn chain() -> Chain {
    let fx = fixture();
    let g = genesis(&fx);
    let r = record(
        item(1),
        2,
        Some(1),
        &content(login("Mail", "pw-1b", T0 + 10)),
    );
    let c1 = commit(&g.state, vec![r], vec![], T0 + 10, &fx.author(0, 1));
    let r = record(item(3), 1, None, &content(login("Shop", "pw-3", T0 + 20)));
    let c2 = commit(&c1.state, vec![r], vec![], T0 + 20, &fx.author(1, 2));
    Chain { fx, g, c1, c2 }
}

#[test]
fn genesis_and_pages_verify_to_the_built_state() {
    let ch = chain();
    let g = verify_genesis(VAULT, &ch.g.commit, &ch.g.records, &ch.fx.table).unwrap();
    assert_eq!(g.state, ch.g.state);
    assert!(g.at_head);
    let p = verify_page(&g.state, &page(&[&ch.c1, &ch.c2]), &ch.fx.table).unwrap();
    assert_eq!(p.state, ch.c2.state);
    assert_eq!(p.commits.len(), 2);
    assert_eq!(p.commits[1].author_device_id, device(1));
    assert_eq!(p.commits[0].commit_hash, commit_hash(&ch.c1.commit));
    assert_eq!(p.records.len(), 2);
    // One by one gives the same.
    let a = verify_page(&g.state, &page(&[&ch.c1]), &ch.fx.table).unwrap();
    let b = verify_page(&a.state, &page(&[&ch.c2]), &ch.fx.table).unwrap();
    assert_eq!(b.state, p.state);
    assert_eq!(
        b.state.state_root().unwrap(),
        ch.c2.commit.content.value().state_root
    );
    // A page from an empty state starting at the genesis commit.
    let all = verify_page(
        &VaultState::empty(VAULT),
        &page(&[&ch.g, &ch.c1]),
        &ch.fx.table,
    )
    .unwrap();
    assert_eq!(all.state, ch.c1.state);
}

#[test]
fn a_page_that_ends_before_the_head_is_not_at_head() {
    let ch = chain();
    let mut p = page(&[&ch.c1]);
    p.head = ch.c2.head();
    let out = verify_page(&ch.g.state, &p, &ch.fx.table).unwrap();
    assert!(!out.at_head);
}

#[test]
fn gap_and_rollback_are_commit_gaps() {
    let ch = chain();
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&ch.c2]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
    // Old commits again after the head.
    assert_eq!(
        verify_page(&ch.c1.state, &page(&[&ch.c1]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
    // A page from an empty state must start at the genesis commit.
    assert_eq!(
        verify_page(&VaultState::empty(VAULT), &page(&[&ch.c1]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
    // Counters inside a page that are not consecutive.
    let mut p = page(&[&ch.c1, &ch.c2]);
    p.commits.swap(0, 1);
    p.commits.insert(0, ch.c1.commit.clone());
    p.commits.truncate(2);
    p.commits[1] = ch.c1.commit.clone();
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
}

#[test]
fn wrong_parent_is_a_fork() {
    let ch = chain();
    // A second genesis (other content) and a commit on top of it.
    let r = record(item(1), 1, None, &content(login("Other", "x", T0)));
    let g2 = commit(
        &VaultState::empty(VAULT),
        vec![r],
        vec![],
        T0,
        &ch.fx.author(0, 0),
    );
    let r = record(item(1), 2, Some(1), &content(login("Other", "y", T0 + 1)));
    let fork = commit(&g2.state, vec![r], vec![], T0 + 1, &ch.fx.author(0, 0));
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&fork]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
    // Inside a page: commit 2 re-signed with a parent over the signed wrapper.
    let mut p = page(&[&ch.c1, &ch.c2]);
    p.commits[1] = resign(&ch.c2.commit, &ch.fx.keys[1], |c| {
        c.parent_hash = pr_crypto::h(&pr_format::Wire::encode(&ch.c1.commit).unwrap());
    });
    p.head = head_of(&p.commits[1]);
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
}

#[test]
fn commit_of_another_vault_is_a_fork() {
    let ch = chain();
    let p = page(&[&ch.c1]);
    let state = VaultState::from_stored(
        OTHER_VAULT,
        ch.g.state.head().cloned(),
        ch.g.state.items().clone(),
        BTreeMap::new(),
    );
    assert_eq!(
        verify_page(&state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
}

#[test]
fn wrong_state_root_is_detected() {
    let ch = chain();
    let mut p = page(&[&ch.c1]);
    p.commits[0] = resign(&ch.c1.commit, &ch.fx.keys[0], |c| c.state_root[0] ^= 1);
    p.head = head_of(&p.commits[0]);
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    // A purge the state root does not reflect.
    let mut p = page(&[&ch.c1]);
    p.commits[0] = resign(&ch.c1.commit, &ch.fx.keys[0], |c| c.purged = vec![item(2)]);
    p.head = head_of(&p.commits[0]);
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
}

#[test]
fn swapped_foreign_and_missing_records() {
    let ch = chain();
    // Another valid record of the same item and revision.
    let other = record(item(1), 2, Some(1), &content(login("Evil", "x", T0)));
    let mut p = page(&[&ch.c1]);
    p.records[0] = other;
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    // A record no op names.
    let mut p = page(&[&ch.c1]);
    p.records.push(ch.g.records[1].clone());
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    // The record of an item's latest op is missing.
    let mut p = page(&[&ch.c1]);
    p.records.clear();
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordMissing)
    );
    // A record of another vault with the op's hash cannot exist; one with
    // the item and revision of an op is a mismatch.
    let mut p = page(&[&ch.c1]);
    p.records[0] = record_in(
        OTHER_VAULT,
        item(1),
        2,
        Some(1),
        0,
        &content(login("M", "p", T0)),
    );
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
}

#[test]
fn bad_signatures() {
    let ch = chain();
    // Signed by device 1's key, but naming device 0 as author.
    let mut p = page(&[&ch.c1]);
    p.commits[0] = resign(&ch.c1.commit, &ch.fx.keys[1], |_| {});
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitSignature)
    );
    // The signature of another commit.
    let mut p = page(&[&ch.c1]);
    p.commits[0].signature = ch.g.commit.signature.clone();
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitSignature)
    );
}

/// ADR 0828: a commit this device has verified before is spared the
/// signature and the `state_root`, and nothing else.
#[test]
fn a_verified_commit_is_spared_its_signature_only() {
    let ch = chain();
    let mut p = page(&[&ch.c1, &ch.c2]);
    p.commits[0].signature = ch.g.commit.signature.clone();
    let verified = |c: &pr_vault::BuiltCommit| [commit_hash(&c.commit)].into();
    let mut fx = fixture();
    assert_eq!(
        verify_page(&ch.g.state, &p, &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitSignature)
    );
    fx.table.set_verified(verified(&ch.c1));
    let done = verify_page(&ch.g.state, &p, &fx.table).unwrap();
    assert_eq!(done.state, ch.c2.state);
    // It says nothing about any other commit.
    fx.table.set_verified(verified(&ch.c2));
    assert_eq!(
        verify_page(&ch.g.state, &p, &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitSignature)
    );
    // Its place in the chain, its records and its author still count.
    fx.table.set_verified(verified(&ch.c1));
    let c1 = page(&[&ch.c1]);
    assert_eq!(
        verify_page(&ch.c1.state, &c1, &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
    let mut other = c1.clone();
    other.records = ch.c2.records.clone();
    assert_eq!(
        verify_page(&ch.g.state, &other, &fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    revoke(&mut fx, 0, 1, &[]);
    assert_eq!(
        verify_page(&ch.g.state, &c1, &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
}

#[test]
fn unauthorised_authors() {
    let ch = chain();
    // A device of another account writes this personal vault.
    let r = record(item(1), 2, Some(1), &content(login("X", "y", T0)));
    let foreign = commit(
        &ch.g.state,
        vec![r.clone()],
        vec![],
        T0,
        &ch.fx.author(3, 0),
    );
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&foreign]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAuthor)
    );
    // A device id that is not in the chain (signed with a real key).
    let mut p = page(&[&ch.c1]);
    p.commits[0] = resign(&ch.c1.commit, &ch.fx.keys[0], |c| {
        c.author_device_id = device(9)
    });
    p.head = head_of(&p.commits[0]);
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAuthor)
    );
    // Device 2 was added at seq 2 but claims seq 1.
    let early = commit(
        &ch.g.state,
        vec![r.clone()],
        vec![],
        T0,
        &ch.fx.author(2, 1),
    );
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&early]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAuthor)
    );
    // An account unknown to the table.
    let mut table = AuthorTable::new();
    table.allow_writer(VAULT, ACCOUNT);
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&ch.c1]), &table).unwrap_err(),
        untrusted(Untrusted::CommitAuthor)
    );
    // The chain is not verified far enough: load it first.
    let late = commit(&ch.g.state, vec![r], vec![], T0, &ch.fx.author(0, 11));
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&late]), &ch.fx.table).unwrap_err(),
        VerifyError::ChainBehind {
            account_id: ACCOUNT,
            seq: 11
        }
    );
}

/// `state` without its pins, to build the commits an attacker would.
fn unpinned(state: &VaultState) -> VaultState {
    VaultState::from_stored(
        *state.vault_id(),
        state.head().cloned(),
        state.items().clone(),
        BTreeMap::new(),
    )
}

/// A page that ends before the server head `head`.
fn partial(commits: &[&pr_vault::BuiltCommit], head: VaultHead) -> CommitsResponse {
    let mut p = page(commits);
    p.head = head;
    p
}

fn revoke(fx: &mut Fixture, n: u8, seq: u64, heads: &[(pr_format::Id16, VaultHead)]) {
    assert!(
        fx.table
            .end_device(&ACCOUNT, &device(n), seq, heads.iter().cloned().collect())
    );
}

#[test]
fn revoked_device_commits_only_up_to_its_cutoff() {
    // Device 1 revoked at seq 5, cut-off = genesis.
    let mut ch = chain();
    let gh = ch.g.head();
    revoke(&mut ch.fx, 1, 5, &[(VAULT, gh.clone())]);
    assert!(
        !ch.fx
            .table
            .end_device(&ACCOUNT, &device(1), 6, BTreeMap::new())
    );
    assert!(
        !ch.fx
            .table
            .end_device(&ACCOUNT, &device(9), 6, BTreeMap::new())
    );
    let r = record(item(1), 2, Some(1), &content(login("X", "y", T0)));
    let after = commit(
        &ch.g.state,
        vec![r.clone()],
        vec![],
        T0,
        &ch.fx.author(1, 3),
    );
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&after]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    // Claiming a chain position at or after the revocation.
    let inactive = commit(
        &ch.g.state,
        vec![r.clone()],
        vec![],
        T0,
        &ch.fx.author(1, 5),
    );
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&inactive]), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    // The revocation names no head for this vault.
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[(OTHER_VAULT, gh.clone())]);
    let c = commit(&ch.g.state, vec![r], vec![], T0, &fx.author(1, 3));
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&c]), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    // The genesis itself (at the cut-off) is fine for its author device 0.
    assert!(verify_genesis(VAULT, &ch.g.commit, &ch.g.records, &fx.table).is_ok());
}

#[test]
fn a_cutoff_ahead_pins_the_chain() {
    let ch = chain();
    // Device 1 wrote commit 2 and was revoked with the head at commit 2.
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[(VAULT, ch.c2.head())]);
    // Commit 1 by device 1 (before the cut-off) is accepted and pins 2
    // while the server head lies above it.
    let r = record(item(1), 2, Some(1), &content(login("Mail", "z", T0 + 10)));
    let d1 = commit(&ch.g.state, vec![r], vec![], T0 + 10, &fx.author(1, 2));
    let a = verify_page(&ch.g.state, &partial(&[&d1], ch.c2.head()), &fx.table).unwrap();
    assert!(!a.at_head);
    assert_eq!(a.state.pins().get(&2), Some(&ch.c2.head().commit_hash));
    // No commit can be built on it: the commit at counter 2 is fixed.
    let r = record(item(4), 1, None, &content(login("Y", "z", T0 + 20)));
    assert!(matches!(
        build_commit(
            &a.state,
            Changes {
                records: vec![r],
                purged: vec![],
                epoch: 0,
                time: T0 + 20,
                author: &fx.author(0, 3),
            }
        ),
        Err(BuildError::PinAhead)
    ));
    // The real commit 2 does not follow d1; any other commit 2 breaks the pin.
    let r = record(item(4), 1, None, &content(login("Y", "z", T0 + 20)));
    // (Built on the state without its pin: an honest builder refuses.)
    let other = commit(
        &unpinned(&a.state),
        vec![r],
        vec![],
        T0 + 20,
        &fx.author(0, 3),
    );
    assert_eq!(
        verify_page(&a.state, &page(&[&other]), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    // On the real chain the pin is passed: commit 1 (device 0), commit 2
    // (device 1, at the cut-off), then a commit by device 1 beyond it fails.
    let b = verify_page(&ch.g.state, &page(&[&ch.c1, &ch.c2]), &fx.table).unwrap();
    assert!(b.state.pins().is_empty());
    let r = record(item(4), 1, None, &content(login("Y", "z", T0 + 30)));
    let beyond = commit(&b.state, vec![r], vec![], T0 + 30, &fx.author(1, 3));
    assert_eq!(
        verify_page(&b.state, &page(&[&beyond]), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    // At the cut-off counter with another hash.
    let r = record(item(4), 1, None, &content(login("Q", "z", T0 + 20)));
    let twin = commit(&ch.c1.state, vec![r], vec![], T0 + 20, &fx.author(1, 3));
    assert_eq!(
        verify_page(&ch.c1.state, &page(&[&twin]), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
}

#[test]
fn disagreeing_cutoffs_are_a_fork() {
    let ch = chain();
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[(VAULT, ch.c2.head())]);
    revoke(
        &mut fx,
        2,
        6,
        &[(
            VAULT,
            VaultHead {
                counter: 2,
                commit_hash: [7; 32],
            },
        )],
    );
    // Device 1 writes commit 1, which pins counter 2 to c2.
    let r = record(item(1), 2, Some(1), &content(login("Mail", "z", T0 + 10)));
    let d1 = commit(&ch.g.state, vec![r], vec![], T0 + 10, &fx.author(1, 2));
    let a = verify_page(&ch.g.state, &partial(&[&d1], ch.c2.head()), &fx.table).unwrap();
    let r = record(item(7), 1, None, &content(login("Y", "z", T0 + 11)));
    // Device 2 at counter 2 equal to its own cut-off would need hash [7;32];
    // any real commit differs, so device 2's commit at counter 2 fails first
    // on its own cut-off.
    let d2 = commit(
        &unpinned(&a.state),
        vec![r],
        vec![],
        T0 + 11,
        &fx.author(2, 3),
    );
    assert_eq!(
        verify_page(&a.state, &page(&[&d2]), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    // A commit at counter 1 by device 2 adds pin 2 → [7;32] where device 1's
    // pin says c2: a fork.
    let r = record(item(8), 1, None, &content(login("Y", "z", T0 + 12)));
    let d2_first = commit(&ch.g.state, vec![r], vec![], T0 + 12, &fx.author(2, 3));
    let pinned = VaultState::from_stored(
        VAULT,
        ch.g.state.head().cloned(),
        ch.g.state.items().clone(),
        a.state.pins().clone(),
    );
    assert_eq!(
        verify_page(&pinned, &page(&[&d2_first]), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
}

#[test]
fn revision_must_rise() {
    let ch = chain();
    let mut p = page(&[&ch.c1]);
    // Re-sign commit 1 with the op at revision 1 (the current one) and the
    // state root that results; the record says 2, so build a matching one.
    let r = record(item(1), 1, None, &content(login("Mail", "again", T0)));
    let hash = pr_vault::record_hash(&r).unwrap();
    let mut items = ch.g.state.items().clone();
    items.insert(
        item(1),
        pr_vault::ItemState {
            revision: 1,
            record_hash: hash,
        },
    );
    let root = VaultState::from_stored(VAULT, None, items, BTreeMap::new())
        .state_root()
        .unwrap();
    p.commits[0] = resign(&ch.c1.commit, &ch.fx.keys[0], |c| {
        c.ops[0].revision = 1;
        c.ops[0].record_hash = hash;
        c.state_root = root;
    });
    p.records = vec![r];
    p.head = head_of(&p.commits[0]);
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitRevision)
    );
}

#[test]
fn head_checks() {
    let ch = chain();
    let mut p = page(&[&ch.c1]);
    p.head.commit_hash[0] ^= 1;
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::HeadHash)
    );
    let mut p = page(&[&ch.c1, &ch.c2]);
    p.head = ch.c1.head();
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::HeadHash)
    );
    // Empty pages.
    let empty = |head: VaultHead| CommitsResponse {
        commits: vec![],
        records: vec![],
        head,
    };
    let at = verify_page(&ch.c1.state, &empty(ch.c1.head()), &ch.fx.table).unwrap();
    assert!(at.at_head && at.commits.is_empty());
    assert_eq!(
        verify_page(&ch.c1.state, &empty(ch.c2.head()), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
    let mut forked = ch.c1.head();
    forked.commit_hash[0] ^= 1;
    assert_eq!(
        verify_page(&ch.c1.state, &empty(forked), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
    assert_eq!(
        verify_page(&ch.c1.state, &empty(ch.g.head()), &ch.fx.table).unwrap_err(),
        VerifyError::HeadBelow(ch.g.head())
    );
    assert_eq!(
        verify_page(&VaultState::empty(VAULT), &empty(ch.g.head()), &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
}

#[test]
fn genesis_bundles() {
    let ch = chain();
    assert_eq!(
        verify_genesis(OTHER_VAULT, &ch.g.commit, &ch.g.records, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
    assert_eq!(
        verify_genesis(VAULT, &ch.g.commit, &ch.g.records[..1], &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordMissing)
    );
    assert_eq!(
        verify_genesis(VAULT, &ch.c1.commit, &ch.c1.records, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitGap)
    );
}

#[test]
fn build_errors() {
    let fx = fixture();
    let g = genesis(&fx);
    let a = fx.author(0, 1);
    let build = |records, purged| {
        build_commit(
            &g.state,
            Changes {
                records,
                purged,
                epoch: 0,
                time: T0,
                author: &a,
            },
        )
    };
    let rec = |n, rev, base| record(item(n), rev, base, &content(login("N", "p", T0)));
    assert_eq!(
        build(vec![rec(1, 1, None)], vec![]).unwrap_err(),
        BuildError::Revision
    );
    assert_eq!(
        build(vec![rec(5, 1, None), rec(5, 2, Some(1))], vec![]).unwrap_err(),
        BuildError::InvalidChange
    );
    let foreign = record_in(
        OTHER_VAULT,
        item(5),
        1,
        None,
        0,
        &content(login("N", "p", T0)),
    );
    assert_eq!(
        build(vec![foreign], vec![]).unwrap_err(),
        BuildError::InvalidChange
    );
    assert_eq!(
        build(vec![], vec![item(9)]).unwrap_err(),
        BuildError::InvalidPurge
    );
    assert_eq!(
        build(vec![rec(1, 2, Some(1))], vec![item(1)]).unwrap_err(),
        BuildError::InvalidPurge
    );
    assert_eq!(
        build(vec![], vec![item(1), item(1)]).unwrap_err(),
        BuildError::InvalidPurge
    );
    assert_eq!(
        build(vec![], vec![[0; 16]; 501]).unwrap_err(),
        BuildError::CommitTooLarge
    );
    // A purge alone is a commit.
    let p = build(vec![], vec![item(2)]).unwrap();
    assert!(p.state.item(&item(2)).is_none());
    // 501 records.
    let many: Vec<_> = (0..501u16)
        .map(|n| {
            let mut id = [0x77; 16];
            id[14..].copy_from_slice(&n.to_be_bytes());
            record(id, 1, None, &pr_vault::RecordContent::Tombstone)
        })
        .collect();
    assert_eq!(build(many, vec![]).unwrap_err(), BuildError::CommitTooLarge);
    // More than 8 MiB of records: 34 bodies of 250 KiB.
    let big: Vec<_> = (0..34u8)
        .map(|n| {
            let mut b = login("Big", "p", T0);
            b.notes = Some(text(&"x".repeat(250 * 1024)));
            record([0x60 + n; 16], 1, None, &content(b))
        })
        .collect();
    assert_eq!(build(big, vec![]).unwrap_err(), BuildError::CommitTooLarge);
    // author_chain_seq above the chain limit cannot be encoded.
    let bad = fx.author(0, 10_000);
    assert_eq!(
        build_commit(
            &g.state,
            Changes {
                records: vec![rec(6, 1, None)],
                purged: vec![],
                epoch: 0,
                time: T0,
                author: &bad,
            }
        )
        .unwrap_err(),
        BuildError::Encode
    );
}

// ------------------------------------------------------------- snapshots --

fn snapshot_of(b: &pr_vault::BuiltCommit, all: &[pr_format::Record]) -> Vec<pr_format::Record> {
    let mut v: Vec<_> = all
        .iter()
        .filter(|r| {
            b.state
                .item(&r.item_id)
                .is_some_and(|s| s.revision == r.revision)
        })
        .cloned()
        .collect();
    v.sort_by_key(|r| r.item_id);
    v.dedup_by_key(|r| r.item_id);
    v
}

fn all_records(ch: &Chain) -> Vec<pr_format::Record> {
    [&ch.g, &ch.c1, &ch.c2]
        .iter()
        .flat_map(|c| c.records.clone())
        .collect()
}

#[test]
fn snapshot_verifies_and_relates_to_the_known_head() {
    let ch = chain();
    let recs = snapshot_of(&ch.c2, &all_records(&ch));
    assert_eq!(recs.len(), 3);
    // A new device (no known head).
    let (s, r) = verify_snapshot(
        &VaultState::empty(VAULT),
        &ch.c2.commit,
        &recs,
        &ch.fx.table,
    )
    .unwrap();
    assert_eq!(s.items(), ch.c2.state.items());
    assert_eq!(s.head(), Some(&ch.c2.head()));
    assert_eq!(r.len(), 3);
    // Above the known head: accepted on trust.
    assert!(verify_snapshot(&ch.g.state, &ch.c2.commit, &recs, &ch.fx.table).is_ok());
    // Equal to the known head.
    assert_eq!(
        verify_snapshot(&ch.c2.state, &ch.c2.commit, &recs, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::SnapshotUnexpected)
    );
    // Known counter, other hash.
    let r = record(item(3), 1, None, &content(login("Other", "x", T0)));
    let twin = commit(
        &ch.c1.state,
        vec![r.clone()],
        vec![],
        T0,
        &ch.fx.author(0, 3),
    );
    let mut twin_recs = snapshot_of(&ch.c1, &all_records(&ch));
    twin_recs.push(r);
    twin_recs.sort_by_key(|r| r.item_id);
    assert_eq!(
        verify_snapshot(&ch.c2.state, &twin.commit, &twin_recs, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
    // Below the known head.
    let low = snapshot_of(&ch.c1, &all_records(&ch));
    assert_eq!(
        verify_snapshot(&ch.c2.state, &ch.c1.commit, &low, &ch.fx.table).unwrap_err(),
        VerifyError::HeadBelow(ch.c1.head())
    );
    // Another vault.
    assert_eq!(
        verify_snapshot(
            &VaultState::empty(OTHER_VAULT),
            &ch.c2.commit,
            &recs,
            &ch.fx.table
        )
        .unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
}

#[test]
fn snapshot_manipulations() {
    let ch = chain();
    let recs = snapshot_of(&ch.c2, &all_records(&ch));
    let empty = VaultState::empty(VAULT);
    // A record left out.
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &recs[1..], &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    // An older revision instead of the current one.
    let mut old = recs.clone();
    old[0] = ch.g.records[0].clone();
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &old, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    // Unsorted, duplicated.
    let mut unsorted = recs.clone();
    unsorted.swap(0, 1);
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &unsorted, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    // A record of another vault.
    let mut foreign = recs.clone();
    foreign[0].vault_id = OTHER_VAULT;
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &foreign, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    // Head commit by a foreign account / signature of another key.
    let r = record(item(3), 1, None, &content(login("Shop", "pw-3", T0 + 20)));
    let foreign_head = commit(&ch.c1.state, vec![r], vec![], T0, &ch.fx.author(3, 0));
    let mut fr = snapshot_of(&ch.c1, &all_records(&ch));
    fr.extend(foreign_head.records.clone());
    fr.sort_by_key(|r| r.item_id);
    assert_eq!(
        verify_snapshot(&empty, &foreign_head.commit, &fr, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::SnapshotAuthor)
    );
    let mut forged = ch.c2.commit.clone();
    forged.signature = ch.c1.commit.signature.clone();
    assert_eq!(
        verify_snapshot(&empty, &forged, &recs, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitSignature)
    );
    // Head commit by a device revoked before it, or with no head here.
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[(VAULT, ch.c1.head())]);
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &recs, &fx.table).unwrap_err(),
        untrusted(Untrusted::SnapshotAuthor)
    );
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[]);
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &recs, &fx.table).unwrap_err(),
        untrusted(Untrusted::SnapshotAuthor)
    );
    // Revoked later with a cut-off above the snapshot head: the chain saw
    // the vault at a higher head, so the server is behind (ADR 0627).
    let mut fx = fixture();
    let far = VaultHead {
        counter: 9,
        commit_hash: [9; 32],
    };
    revoke(&mut fx, 1, 5, &[(VAULT, far.clone())]);
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &recs, &fx.table).unwrap_err(),
        VerifyError::CutoffAhead(far)
    );
    // A cut-off exactly at the snapshot head is met.
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[(VAULT, ch.c2.head())]);
    let (s, _) = verify_snapshot(&empty, &ch.c2.commit, &recs, &fx.table).unwrap();
    assert!(s.pins().is_empty());
    // Chain not verified far enough.
    let mut fx = fixture();
    fx.table.set_verified_seq(ACCOUNT, 1);
    assert!(matches!(
        verify_snapshot(&empty, &ch.c2.commit, &recs, &fx.table).unwrap_err(),
        VerifyError::ChainBehind { seq: 2, .. }
    ));
    // A pin at the snapshot head must match it.
    let pinned = VaultState::from_stored(
        VAULT,
        ch.g.state.head().cloned(),
        ch.g.state.items().clone(),
        [(2, [1; 32]), (1, [2; 32])].into_iter().collect(),
    );
    assert_eq!(
        verify_snapshot(&pinned, &ch.c2.commit, &recs, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
}

#[test]
fn snapshot_pages_assemble() {
    let ch = chain();
    let recs = snapshot_of(&ch.c2, &all_records(&ch));
    let p1 = SnapshotResponse {
        head_commit: ch.c2.commit.clone(),
        records: recs[..2].to_vec(),
        next: Some(recs[1].item_id),
    };
    let p2 = SnapshotResponse {
        head_commit: ch.c2.commit.clone(),
        records: recs[2..].to_vec(),
        next: None,
    };
    let mut pages = SnapshotPages::new();
    assert_eq!(pages.add(&p1).unwrap(), Some(recs[1].item_id));
    assert!(pages.clone().finish().is_none());
    assert_eq!(pages.add(&p2).unwrap(), None);
    assert_eq!(
        pages.clone().add(&p2).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    let (head, all) = pages.finish().unwrap();
    assert_eq!(all, recs);
    assert_eq!(commit_hash(&head), commit_hash(&ch.c2.commit));
    // The head moved between pages.
    let mut pages = SnapshotPages::new();
    pages.add(&p1).unwrap();
    let moved = SnapshotResponse {
        head_commit: ch.c1.commit.clone(),
        ..p2.clone()
    };
    assert_eq!(pages.add(&moved).unwrap_err(), VerifyError::SnapshotMoved);
    // Records that do not continue in order.
    let mut pages = SnapshotPages::new();
    pages.add(&p1).unwrap();
    assert_eq!(
        pages.add(&p1).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
}

#[test]
fn snapshot_only_after_89_days() {
    assert_eq!(snapshot_allowed(None, T0), Ok(()));
    assert_eq!(snapshot_allowed(Some(T0), T0 + SNAPSHOT_GRACE_SECS), Ok(()));
    assert_eq!(
        snapshot_allowed(Some(T0), T0 + SNAPSHOT_GRACE_SECS - 1),
        Err(Untrusted::SnapshotUnexpected)
    );
    // A clock that went backwards counts as "recent".
    assert_eq!(
        snapshot_allowed(Some(T0), T0 - 10),
        Err(Untrusted::SnapshotUnexpected)
    );
}

#[test]
fn ancestor_check() {
    let ch = chain();
    let local = ch.c2.head();
    let kept = |c: u64| match c {
        0 => Some(ch.g.head().commit_hash),
        1 => Some(ch.c1.head().commit_hash),
        _ => None,
    };
    assert_eq!(
        check_ancestor(&local, &local, kept, None),
        Ok(Ancestry::Same)
    );
    assert_eq!(
        check_ancestor(&local, &ch.c1.head(), kept, None),
        Ok(Ancestry::ServerBehind)
    );
    let mut other = ch.c1.head();
    other.commit_hash[0] ^= 1;
    assert_eq!(
        check_ancestor(&local, &other, kept, None),
        Err(Untrusted::Rollback)
    );
    // Not kept any more.
    let unknown = VaultHead {
        counter: 1,
        commit_hash: [3; 32],
    };
    assert_eq!(
        check_ancestor(&local, &unknown, |_| None, None),
        Err(Untrusted::Rollback)
    );
    // Inside the gap a snapshot left: wait.
    assert_eq!(
        check_ancestor(&local, &unknown, |_| None, Some((0, 2))),
        Ok(Ancestry::Restoring)
    );
    let mut fork = local.clone();
    fork.commit_hash[0] ^= 1;
    assert_eq!(
        check_ancestor(&local, &fork, kept, None),
        Err(Untrusted::CommitFork)
    );
    let above = VaultHead {
        counter: 3,
        commit_hash: [0; 32],
    };
    assert_eq!(
        check_ancestor(&local, &above, kept, None),
        Err(Untrusted::CommitGap)
    );
}

#[test]
fn cutoff_values() {
    let fx = fixture();
    let k = <AuthorTable as pr_vault::Authors>::author(&fx.table, &VAULT, &ACCOUNT, &device(0), 3)
        .unwrap();
    assert_eq!(k.cutoff, Cutoff::Active);
}

// ------------------------------------------------- fix round 1 (ADR 0627) --

/// Item 1 changed twice in one page (revisions 2 and 3), and item 2 deleted
/// in commit 1 and purged in commit 3, 180 days later.
struct TwoEdits {
    fx: Fixture,
    g: pr_vault::BuiltCommit,
    e1: pr_vault::BuiltCommit,
    e2: pr_vault::BuiltCommit,
    purge: pr_vault::BuiltCommit,
}

fn two_edits() -> TwoEdits {
    let fx = fixture();
    let g = genesis(&fx);
    let tomb = record(item(2), 2, Some(1), &pr_vault::RecordContent::Tombstone);
    let r2 = record(
        item(1),
        2,
        Some(1),
        &content(login("Mail", "pw-2", T0 + 10)),
    );
    let e1 = commit(&g.state, vec![r2, tomb], vec![], T0 + 10, &fx.author(0, 1));
    let r3 = record(
        item(1),
        3,
        Some(2),
        &content(login("Mail", "pw-3", T0 + 20)),
    );
    let e2 = commit(&e1.state, vec![r3], vec![], T0 + 20, &fx.author(0, 1));
    let later = T0 + 10 + pr_vault::PURGE_AFTER_SECS;
    let purge = commit(&e2.state, vec![], vec![item(2)], later, &fx.author(0, 1));
    TwoEdits {
        fx,
        g,
        e1,
        e2,
        purge,
    }
}

#[test]
fn only_the_latest_unpurged_records_may_be_delivered() {
    let t = two_edits();
    let honest = page(&[&t.e1, &t.e2, &t.purge]);
    assert_eq!(honest.records.len(), 1);
    let ok = verify_page(&t.g.state, &honest, &t.fx.table).unwrap();
    assert_eq!(ok.records[0].revision, 3);
    // The record of the superseded revision 2 next to revision 3 (B1).
    let mut extra = honest.clone();
    extra.records.push(t.e1.records[0].clone());
    assert_eq!(
        verify_page(&t.g.state, &extra, &t.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    // Revision 2 instead of revision 3.
    let mut older = honest.clone();
    older.records = vec![t.e1.records[0].clone()];
    assert_eq!(
        verify_page(&t.g.state, &older, &t.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    // The tombstone of item 2, which commit 3 purged.
    let mut purged = honest.clone();
    purged.records.push(t.e1.records[1].clone());
    purged.records.sort_by_key(|r| r.item_id);
    assert_eq!(
        verify_page(&t.g.state, &purged, &t.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    // The latest record twice.
    let mut twice = honest.clone();
    twice.records.push(honest.records[0].clone());
    assert_eq!(
        verify_page(&t.g.state, &twice, &t.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    // The same through the hash check alone.
    assert_eq!(
        pr_vault::check_page_hashes(&extra).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
    assert!(pr_vault::check_page_hashes(&honest).is_ok());
}

#[test]
fn commits_of_one_page_belong_to_one_vault() {
    let ch = chain();
    // Commit 2 re-signed for another vault, still linked to commit 1.
    let mut p = page(&[&ch.c1, &ch.c2]);
    p.commits[1] = resign(&ch.c2.commit, &ch.fx.keys[1], |c| c.vault_id = OTHER_VAULT);
    p.head = head_of(&p.commits[1]);
    assert_eq!(
        verify_page(&ch.g.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitFork)
    );
}

#[test]
fn a_signed_op_naming_a_record_of_another_vault_is_rejected() {
    let ch = chain();
    // Commit 2's op names a record of OTHER_VAULT; hash and state_root fit.
    let foreign = record_in(
        OTHER_VAULT,
        item(3),
        1,
        None,
        0,
        &content(login("Shop", "pw-3", T0 + 20)),
    );
    let hash = pr_vault::record_hash(&foreign).unwrap();
    let mut items = ch.c1.state.items().clone();
    items.insert(
        item(3),
        pr_vault::ItemState {
            revision: 1,
            record_hash: hash,
        },
    );
    let root = VaultState::from_stored(VAULT, None, items, BTreeMap::new())
        .state_root()
        .unwrap();
    let mut p = page(&[&ch.c2]);
    p.commits[0] = resign(&ch.c2.commit, &ch.fx.keys[1], |c| {
        c.ops[0].record_hash = hash;
        c.state_root = root;
    });
    p.records = vec![foreign];
    p.head = head_of(&p.commits[0]);
    assert_eq!(
        verify_page(&ch.c1.state, &p, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::RecordHashMismatch)
    );
}

#[test]
fn a_page_at_the_head_below_a_cutoff_is_cutoff_ahead() {
    let ch = chain();
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[(VAULT, ch.c2.head())]);
    let r = record(item(1), 2, Some(1), &content(login("Mail", "z", T0 + 10)));
    let d1 = commit(&ch.g.state, vec![r], vec![], T0 + 10, &fx.author(1, 2));
    // The server says its head is d1, below the cut-off c2 the chain saw.
    assert_eq!(
        verify_page(&ch.g.state, &page(&[&d1]), &fx.table).unwrap_err(),
        VerifyError::CutoffAhead(ch.c2.head())
    );
    // Taken over while the head was above, then an empty page at d1.
    let a = verify_page(&ch.g.state, &partial(&[&d1], ch.c2.head()), &fx.table).unwrap();
    let mut empty = page(&[]);
    empty.head = head_of(&d1.commit);
    assert_eq!(
        verify_page(&a.state, &empty, &fx.table).unwrap_err(),
        VerifyError::CutoffAhead(ch.c2.head())
    );
    // A pin exactly at the head of an empty page is not "ahead".
    let at = VaultState::from_stored(
        VAULT,
        Some(ch.c2.head()),
        ch.c2.state.items().clone(),
        BTreeMap::new(),
    );
    let mut same = page(&[]);
    same.head = ch.c2.head();
    assert!(verify_page(&at, &same, &fx.table).unwrap().at_head);
}

#[test]
fn a_device_is_inactive_from_its_end_seq_on() {
    let ch = chain();
    let mut fx = fixture();
    // Revoked at seq 5 with a cut-off above: a commit claiming seq 5 is
    // after the revocation, whatever the cut-off says.
    revoke(&mut fx, 1, 5, &[(VAULT, ch.c2.head())]);
    let r = record(item(1), 2, Some(1), &content(login("Mail", "z", T0 + 10)));
    let at_end = commit(
        &ch.g.state,
        vec![r.clone()],
        vec![],
        T0 + 10,
        &fx.author(1, 5),
    );
    assert_eq!(
        verify_page(&ch.g.state, &partial(&[&at_end], ch.c2.head()), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    let before = commit(&ch.g.state, vec![r], vec![], T0 + 10, &fx.author(1, 4));
    assert!(verify_page(&ch.g.state, &partial(&[&before], ch.c2.head()), &fx.table).is_ok());
}

#[test]
fn adding_a_known_device_again_changes_nothing() {
    let ch = chain();
    let mut fx = fixture();
    revoke(&mut fx, 1, 5, &[]);
    let key = fx.keys[1].verifying_key().clone();
    assert!(!fx.table.add_device(ACCOUNT, device(1), key, 1));
    // Still revoked: its commit 2 has no head for this vault.
    assert_eq!(
        verify_page(&ch.c1.state, &page(&[&ch.c2]), &fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    let key = fx.keys[2].verifying_key().clone();
    assert!(fx.table.add_device(ACCOUNT, device(9), key, 3));
}

#[test]
fn snapshot_boundaries() {
    let ch = chain();
    let recs = snapshot_of(&ch.c2, &all_records(&ch));
    let empty = VaultState::empty(VAULT);
    // One item twice: same state_root over the map, but not ascending.
    let mut twice = recs.clone();
    twice.insert(1, recs[1].clone());
    assert_eq!(
        verify_snapshot(&empty, &ch.c2.commit, &twice, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    // A pin exactly at the snapshot head: checked and passed, not dropped.
    let pinned = |h: [u8; 32]| {
        VaultState::from_stored(
            VAULT,
            ch.g.state.head().cloned(),
            ch.g.state.items().clone(),
            [(2, h)].into_iter().collect(),
        )
    };
    let (s, _) = verify_snapshot(
        &pinned(ch.c2.head().commit_hash),
        &ch.c2.commit,
        &recs,
        &ch.fx.table,
    )
    .unwrap();
    assert!(s.pins().is_empty());
    assert_eq!(
        verify_snapshot(&pinned([1; 32]), &ch.c2.commit, &recs, &ch.fx.table).unwrap_err(),
        untrusted(Untrusted::CommitAfterRevoke)
    );
    // Pages: the next page repeats the last id of the previous one.
    let p1 = SnapshotResponse {
        head_commit: ch.c2.commit.clone(),
        records: recs[..2].to_vec(),
        next: Some(recs[1].item_id),
    };
    let overlap = SnapshotResponse {
        head_commit: ch.c2.commit.clone(),
        records: recs[1..].to_vec(),
        next: None,
    };
    let mut pages = SnapshotPages::new();
    pages.add(&p1).unwrap();
    assert_eq!(
        pages.add(&overlap).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    // A cursor on an empty page, or a cursor that is not the last id.
    let looping = SnapshotResponse {
        head_commit: ch.c2.commit.clone(),
        records: vec![],
        next: Some(recs[0].item_id),
    };
    assert_eq!(
        SnapshotPages::new().add(&looping).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
    let wrong_cursor = SnapshotResponse {
        next: Some(recs[0].item_id),
        ..p1.clone()
    };
    assert_eq!(
        SnapshotPages::new().add(&wrong_cursor).unwrap_err(),
        untrusted(Untrusted::StateRootMismatch)
    );
}
