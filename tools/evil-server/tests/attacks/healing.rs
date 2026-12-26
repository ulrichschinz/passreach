// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A damaged disk is no way around the fork check: healing by itself (ADR
//! 0832) asks nobody, so it takes over nothing that lacks what this device
//! has seen, in either vault (ADR 0835).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pr_client::{Client, SecretString, SyncApi, TrustState, UntrustedReason, Vault};
use pr_evil_server::{Attack, History, Reply, Request, attacks};
use pr_format::{
    CommitPushRequest, CommitPushResponse, CommitsResponse, Id16, Record, SignedCommit, VaultHead,
    Wire,
};
use pr_store::{Store, StoreOp, Table};
use pr_vault::{BuiltCommit, RecordContent, commit_hash, record_hash};

use crate::rogue::{NOW, Rogue};
use crate::vault_keys::settings;
use crate::world::{PW, Refusal, World, login};

/// The server shows `vault` as if `branch` had followed the first `keep`
/// commits of the genuine history, consistently for every request.
async fn show_branch(w: &World, r: &Rogue, vault: Id16, keep: usize, branch: &[&BuiltCommit]) {
    let genuine = r.api.commits(&vault, None).await.unwrap();
    let mut commits: Vec<SignedCommit> = genuine.commits[..keep].to_vec();
    let mut pool: Vec<Record> = genuine.records.clone();
    for b in branch {
        commits.push(b.commit.clone());
        pool.extend(b.records.clone());
    }
    let last = commits.last().unwrap();
    let head = VaultHead {
        counter: last.content.value().counter,
        commit_hash: commit_hash(last),
    };
    w.evil.attack(Arc::new(Branch {
        vault: pr_sync::hex(&vault),
        line: Mutex::new((commits, pool, head)),
    }));
}

/// A server that really goes on with the branch: it also takes commits.
struct Branch {
    vault: String,
    line: Mutex<(Vec<SignedCommit>, Vec<Record>, VaultHead)>,
}

impl Attack for Branch {
    fn before(&self, req: &Request, _: &History) -> Option<Reply> {
        if !req.path().contains(&self.vault) || !req.path().ends_with("/commits") {
            return None;
        }
        let mut line = self.line.lock().unwrap();
        if req.method == "POST" {
            let push = CommitPushRequest::decode(&req.body).ok()?;
            let head = VaultHead {
                counter: push.commit.content.value().counter,
                commit_hash: commit_hash(&push.commit),
            };
            assert_eq!(push.commit.content.value().parent_hash, line.2.commit_hash);
            line.0.push(push.commit);
            line.1.extend(push.records);
            line.2 = head.clone();
            let r = CommitPushResponse { head };
            return Some(Reply::new(200, r.encode().ok()?));
        }
        let page = page_after(&line.0, &line.1, attacks::after_param(req), line.2.clone());
        Some(Reply::new(200, page.encode().ok()?))
    }
}

fn page_after(
    commits: &[SignedCommit],
    pool: &[Record],
    after: Option<u64>,
    head: VaultHead,
) -> CommitsResponse {
    let commits: Vec<SignedCommit> = commits
        .iter()
        .filter(|c| after.is_none_or(|a| c.content.value().counter > a))
        .cloned()
        .collect();
    let mut latest = BTreeMap::new();
    for o in commits.iter().flat_map(|c| &c.content.value().ops) {
        latest.insert(o.item_id, o.record_hash);
    }
    let records = latest
        .values()
        .map(|h| {
            let hit = pool.iter().find(|r| record_hash(r).unwrap() == *h);
            hit.expect("record").clone()
        })
        .collect();
    CommitsResponse {
        commits,
        records,
        head,
    }
}

async fn start(w: &mut World) {
    w.victim.restart();
    w.victim.load().await.unwrap();
    w.victim.unlock().await.unwrap();
}

/// Every sync names the fork and takes nothing over, and so says the status.
async fn refused(w: &World) {
    w.refuse_sync(Refusal::Untrusted).await;
    let reason = UntrustedReason::CommitFork;
    let trust = TrustState::ServerUntrusted { reason };
    assert_eq!(w.victim.client.status().trust, trust);
}

fn text(r: &Rogue, name: &str) -> RecordContent {
    RecordContent::Item(Box::new(r.sample(name)))
}

/// Stored pages of a vault: key, page.
async fn pages(w: &World, vault: &Id16) -> Vec<(Vec<u8>, CommitsResponse)> {
    let rows = w.victim.store.scan(Table::Commits, vault).await.unwrap();
    rows.into_iter()
        .map(|(k, v)| (k, CommitsResponse::decode(&v).unwrap()))
        .collect()
}

/// The server forks the ACCOUNT vault. With an intact disk that is refused;
/// if one page of the PERSONAL vault is missing on the disk as well, the
/// same fork must be refused too.
async fn account_fork(lose_a_page: bool) {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    r.pull_account().await;
    let base = r.account.state().clone();
    let keep = usize::try_from(base.head().unwrap().counter).unwrap() + 1;
    let e = r.epoch();
    let rec = r.sealed(true, [0x51; 16], e, None, &text(&r, "Other"));
    let other = r.build_on(&base, vec![rec], NOW + 1);
    let rec = r.sealed(true, [0x52; 16], e, None, &text(&r, "Next"));
    let next = r.build_on(&other.state, vec![rec], NOW + 2);
    settings(&w, &mut r).await;
    start(&mut w).await;
    w.victim.sync().await.unwrap();
    let account = *r.account.state().vault_id();
    show_branch(&w, &r, account, keep, &[&other, &next]).await;
    if lose_a_page {
        let (key, _) = pages(&w, &r.vault_id()).await.pop().unwrap();
        let table = Table::Commits;
        let lost = vec![StoreOp::Delete { table, key }];
        w.victim.store.commit(lost).await.unwrap();
    }
    start(&mut w).await;
    refused(&w).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_fork_is_refused() {
    account_fork(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_fork_is_refused_with_a_lost_page_in_the_other_vault() {
    account_fork(true).await;
}

/// A commit of the account vault that is not in the server's history, beside
/// others the victim has seen.
async fn stray(w: &World, r: &mut Rogue) -> BuiltCommit {
    r.pull_account().await;
    let e = r.epoch();
    let rec = r.sealed(true, [0x51; 16], e, None, &text(r, "Other line"));
    let stray = r.build_on(&r.account.state().clone(), vec![rec], NOW + 1);
    settings(w, r).await;
    let more = text(r, "More");
    r.write(true, [0x53; 16], e, None, &more).await;
    w.victim.sync().await.unwrap();
    stray
}

/// The disk ADR 0832 describes: `stray` in the place of a page of the account
/// vault.
async fn damage(w: &World, r: &Rogue, stray: &BuiltCommit) {
    let account = *r.account.state().vault_id();
    let at = stray.head().counter;
    let mut done = false;
    for (key, page) in pages(w, &account).await {
        let has = |c: &SignedCommit| c.content.value().counter == at;
        if !page.commits.iter().any(has) {
            continue;
        }
        assert_ne!(commit_hash(&page.commits[0]), stray.head().commit_hash);
        let wrong = CommitsResponse {
            commits: vec![stray.commit.clone()],
            records: stray.records.clone(),
            head: stray.head(),
        };
        let put = StoreOp::Put {
            table: Table::Commits,
            key,
            value: wrong.encode().unwrap(),
        };
        w.victim.store.commit(vec![put]).await.unwrap();
        done = true;
    }
    assert!(done);
}

/// A server that forks the personal vault, with and without a damaged account
/// vault.
async fn personal_fork(broken_disk: bool) {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let stray = stray(&w, &mut r).await;
    r.pull().await;
    let base = r.personal.state().clone();
    let keep = usize::try_from(base.head().unwrap().counter).unwrap() + 1;
    let other = r.build_on(&base, vec![r.record([0x61; 16], 1, "Bank", None)], NOW + 1);
    let next = r.build_on(
        &other.state,
        vec![r.record([0x62; 16], 1, "Bank", None)],
        NOW + 2,
    );
    r.copy("Bank", "Seen by the victim").await;
    w.victim.sync().await.unwrap();
    start(&mut w).await;
    w.victim.sync().await.unwrap();
    show_branch(&w, &r, r.vault_id(), keep, &[&other, &next]).await;
    if broken_disk {
        damage(&w, &r, &stray).await;
    }
    start(&mut w).await;
    refused(&w).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_personal_fork_is_refused() {
    personal_fork(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_personal_fork_is_refused_with_a_damaged_account_vault() {
    personal_fork(true).await;
}

/// An honest server that came back from a copy without a restore phase lacks
/// the newest commit of the personal vault, and the account vault is damaged.
/// Nothing is taken over unasked, because something this device has seen is
/// missing there; the owner gets out with "Bring changes over", and nothing
/// is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_vault_and_one_ahead_leave_a_way_out() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let stray = stray(&w, &mut r).await;
    let vault = w.victim.client.vault();
    vault.create(login("Ahead")).await.unwrap();
    w.victim.sync().await.unwrap();
    let all = r.api.commits(&r.vault_id(), None).await.unwrap().commits;
    show_branch(&w, &r, r.vault_id(), all.len() - 1, &[]).await;
    damage(&w, &r, &stray).await;
    start(&mut w).await;
    let names = async |w: &World| -> Vec<String> {
        w.victim.items().await.into_iter().map(|i| i.0).collect()
    };
    let before = names(&w).await;
    assert!(before.iter().any(|n| n == "Ahead"));
    w.refuse_sync(Refusal::Untrusted).await;
    let sync = w.victim.client.sync();
    let p = sync.reanchor_preview().await.unwrap();
    assert_eq!((p.needed, p.block), (true, None));
    sync.reanchor(SecretString::from(PW)).await.unwrap();
    w.victim.sync().await.unwrap();
    assert_eq!(w.victim.client.status().pending_writes, 0);
    assert_eq!(names(&w).await, before);
    start(&mut w).await;
    assert_eq!(names(&w).await, before);
}
