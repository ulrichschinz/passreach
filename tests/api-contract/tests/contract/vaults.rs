// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Vaults: create, push with compare-and-swap, pull with paging, snapshot,
//! base records, retention, server behind.

use std::sync::Arc;

use pr_mock_server::Config;
use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::domain::Limits;

use crate::fixtures::{
    Account, Ids, VaultModel, b, content, hexs, record, record_sized, signed_commit, u, zero_signed,
};
use crate::harness::{Cap, Env, join_all};
use crate::require;
use crate::sample::{Sample, id16, vb, vv};

fn commits_path(vault: &[u8; 16]) -> String {
    format!("/v1/vaults/{}/commits", hexs(vault))
}

/// Pushes commits 1 and 2 of the vectors onto the sample personal vault.
/// They are made at chain seq 1 (`author_chain_seq`, protocol.md §6.2), so
/// the chain gets entry 1 first.
async fn push_vector_commits(s: &Sample) {
    s.add_device_2().await;
    let r = s
        .client
        .post(&commits_path(&s.vid), &vb("CommitPushRequest", "basic"))
        .await;
    r.ok("CommitPushResponse");
    assert_eq!(r.body, vb("CommitPushResponse", "basic"));
    let two = vv("CommitsResponse", "two-commits");
    let sc2 = two.get(1).and_then(|c| c.at(1)).cloned().unwrap();
    let rec_big = two.get(2).and_then(|r| r.at(2)).cloned().unwrap();
    let body = Value::map([(1, sc2), (2, Value::Array(vec![rec_big]))]);
    s.client
        .post_v(&commits_path(&s.vid), &body)
        .await
        .ok("CommitPushResponse");
}

#[tokio::test]
async fn commits_snapshot_and_records_match_the_vectors() {
    let config = Config {
        limits: Limits {
            page: 2,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    push_vector_commits(&s).await;
    let vid = hexs(&s.vid);
    let r = s
        .client
        .get(&format!("/v1/vaults/{vid}/commits?after=0"))
        .await;
    r.ok("CommitsResponse");
    assert_eq!(r.body, vb("CommitsResponse", "two-commits"));
    let r = s
        .client
        .get(&format!("/v1/vaults/{vid}/commits?after=2"))
        .await;
    assert_eq!(r.body, vb("CommitsResponse", "up-to-date"));
    // Snapshot pages of 2 (on a server with a larger page size, one page):
    // the vector's first page, then the rest.
    let last = vv("SnapshotResponse", "last-page");
    let mut records: Vec<Value> = Vec::new();
    let mut page: Option<String> = None;
    let mut head: Option<Value>;
    loop {
        let path = match &page {
            Some(p) => format!("/v1/vaults/{vid}/snapshot?after={p}"),
            None => format!("/v1/vaults/{vid}/snapshot"),
        };
        let r = s.client.get(&path).await;
        let v = r.ok("SnapshotResponse");
        if page.is_none() && env.has(Cap::Config) {
            assert_eq!(r.body, vb("SnapshotResponse", "first-page"));
        }
        records.extend(v.get(2).and_then(Value::as_array).unwrap().iter().cloned());
        head = v.get(1).cloned();
        match v.get(3).and_then(Value::as_bytes) {
            Some(next) => page = Some(hexs(next)),
            None => break,
        }
    }
    assert_eq!(
        Some(&Value::Array(records)),
        last.get(2),
        "pages concatenate to the whole state"
    );
    assert_eq!(head.as_ref(), last.get(1), "head commit");
    // Base record fetch.
    let rec = vv("RecordResponse", "basic");
    let item = hexs(&id16(rec.get(1).and_then(|r| r.at(3)).unwrap()));
    let r = s
        .client
        .get(&format!("/v1/vaults/{vid}/records/{item}/1"))
        .await;
    r.ok("RecordResponse");
    assert_eq!(r.body, vb("RecordResponse", "basic"));
    s.client
        .get(&format!("/v1/vaults/{vid}/records/{item}/9"))
        .await
        .err("Gone");
}

#[tokio::test]
async fn whole_snapshot_in_one_page() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    push_vector_commits(&s).await;
    let r = s
        .client
        .get(&format!("/v1/vaults/{}/snapshot", hexs(&s.vid)))
        .await;
    r.ok("SnapshotResponse");
    assert_eq!(r.body, vb("SnapshotResponse", "last-page"));
}

#[tokio::test]
async fn push_errors() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let path = commits_path(&s.vid);
    // The vector commit names author_chain_seq 1, beyond the server's chain
    // head (seq 0): only kept until that entry is here (protocol.md §6.9,
    // ADR 0797).
    s.client
        .post(&path, &vb("CommitPushRequest", "basic"))
        .await
        .err("Restoring");
    s.add_device_2().await;
    for id in [
        "record-not-in-ops",
        "record-missing",
        "record-hash-mismatch",
    ] {
        s.client
            .post(&path, &vb("CommitPushRequest", id))
            .await
            .err("BadRequest");
    }
    let mut zero = vv("CommitPushRequest", "basic");
    if let Value::Map(e) = &mut zero {
        e[0].1 = zero_signed(&e[0].1);
    }
    s.client.post_v(&path, &zero).await.err("BadSignature");
    s.client
        .post(&path, &vb("CommitPushRequest", "basic"))
        .await
        .ok("CommitPushResponse");
    // The same commit again: the head has moved.
    s.client
        .post(&path, &vb("CommitPushRequest", "basic"))
        .await
        .err("HeadMoved");
    // Another account may not write here.
    let (_other, oc) = Account::create(&env).await;
    oc.post(&path, &vb("CommitPushRequest", "basic"))
        .await
        .err("Forbidden");
    oc.get(&format!("{path}?after=0")).await.err("Forbidden");
    oc.get(&format!("/v1/vaults/{}/snapshot", hexs(&s.vid)))
        .await
        .err("Forbidden");
    oc.get(&format!(
        "/v1/vaults/{}/records/{}/1",
        hexs(&s.vid),
        hexs(&[0; 16])
    ))
    .await
    .err("Forbidden");
    // Unknown vault.
    let unknown = hexs(&Ids::new().id());
    s.client
        .get(&format!("/v1/vaults/{unknown}/commits"))
        .await
        .err("NotFound");
    s.client
        .get(&format!("/v1/vaults/{unknown}/snapshot"))
        .await
        .err("NotFound");
    // A commit for another vault than the path.
    s.client
        .post(&commits_path(&s.avid), &vb("CommitPushRequest", "basic"))
        .await
        .err("BadRequest");
}

#[tokio::test]
async fn state_root_and_limits_are_checked() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let path = commits_path(&acc.personal.id);
    let rec = record(&acc.personal.id, &Ids::new().id(), 1, None, 0, 1);
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    let mut fields = content(&c).as_array().unwrap().to_vec();
    fields[11] = b(&[0x33; 32]);
    let wrong = signed_commit(Value::Array(fields));
    client
        .post_v(
            &path,
            &VaultModel::push_body(&wrong, std::slice::from_ref(&rec)),
        )
        .await
        .err("StateRootMismatch");
    // More records than allowed in one commit.
    let n = env.limit(2) as usize + 1;
    let mut ids = Ids::new();
    let recs: Vec<Value> = (0..n)
        .map(|_| record(&acc.personal.id, &ids.id(), 1, None, 0, 2))
        .collect();
    let c = acc.personal.next(&recs, &[]);
    let r = client
        .post(&path, &encode(&VaultModel::push_body(&c, &recs)))
        .await;
    r.err("TooLarge");
    // A correct commit still goes through afterwards.
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(
            &path,
            &VaultModel::push_body(&c, std::slice::from_ref(&rec)),
        )
        .await
        .ok("CommitPushResponse");
    acc.personal.apply(c, vec![rec]);
}

#[tokio::test]
async fn commit_byte_limit_is_too_large() {
    let config = Config {
        limits: Limits {
            commit_bytes: 20_000,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (acc, client) = Account::create(&env).await;
    let rec = record_sized(&acc.personal.id, &Ids::new().id(), 1, None, 0, 1, 32_768);
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(
            &commits_path(&acc.personal.id),
            &VaultModel::push_body(&c, &[rec]),
        )
        .await
        .err("TooLarge");
}

#[tokio::test]
async fn quota_is_enforced() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let used = client
        .get("/v1/account")
        .await
        .ok("AccountResponse")
        .get(4)
        .and_then(|q| q.get(1))
        .and_then(Value::as_uint)
        .unwrap();
    env.quota(&acc.id, used + 1000).await;
    let rec = record_sized(&acc.personal.id, &Ids::new().id(), 1, None, 0, 1, 2048);
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(
            &commits_path(&acc.personal.id),
            &VaultModel::push_body(&c, &[rec]),
        )
        .await
        .err("QuotaExceeded");
    // A new vault is refused as well.
    let mut ids = Ids::new();
    let vid = ids.id();
    let recs = vec![record_sized(&vid, &ids.id(), 1, None, 0, 1, 2048)];
    let v = VaultModel::genesis(vid, acc.id, acc.device, recs);
    let req = Value::map([
        (1, Value::text("personal")),
        (2, v.commits[0].clone()),
        (3, Value::Array(v.records[0].clone())),
    ]);
    client.post_v("/v1/vaults", &req).await.err("QuotaExceeded");
    // Within the quota it works.
    acc.personal.push_new_items(&client, 1, 1).await;
}

#[tokio::test]
async fn create_vault_over_the_record_limit_is_too_large() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    let vid = ids.id();
    let n = env.limit(2) as usize + 1;
    let recs: Vec<Value> = (0..n)
        .map(|_| record(&vid, &ids.id(), 1, None, 0, 1))
        .collect();
    let v = VaultModel::genesis(vid, acc.id, acc.device, recs.clone());
    let req = Value::map([
        (1, Value::text("personal")),
        (2, v.commits[0].clone()),
        (3, Value::Array(recs)),
    ]);
    client
        .post("/v1/vaults", &encode(&req))
        .await
        .err("TooLarge");
}

#[tokio::test]
async fn create_vault() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let vid = Ids::new().id();
    let mut v = VaultModel::genesis(vid, acc.id, acc.device, Vec::new());
    let req = Value::map([
        (1, Value::text("shared")),
        (2, v.commits[0].clone()),
        (3, Value::Array(vec![])),
    ]);
    client.post_v("/v1/vaults", &req).await.ok_empty();
    // A retry of the identical request is accepted.
    client.post_v("/v1/vaults", &req).await.ok_empty();
    // Any other request for an existing vault id: HeadMoved (SCR-03), also
    // the same genesis commit under another kind, and the vaults of
    // account creation, which have no POST /v1/vaults to repeat.
    let mut kind = req.clone();
    if let Value::Map(e) = &mut kind {
        e[0].1 = Value::text("personal");
    }
    client.post_v("/v1/vaults", &kind).await.err("HeadMoved");
    let personal = Value::map([
        (1, Value::text("personal")),
        (2, acc.personal.commits[0].clone()),
        (3, Value::Array(vec![])),
    ]);
    client
        .post_v("/v1/vaults", &personal)
        .await
        .err("HeadMoved");
    let (_other, oc) = Account::create(&env).await;
    oc.post_v("/v1/vaults", &req).await.err("HeadMoved");
    let account = client.get("/v1/account").await.ok("AccountResponse");
    let vaults = account.get(3).and_then(Value::as_array).unwrap();
    assert_eq!(vaults.len(), 3);
    assert_eq!(vaults[2].get(2).and_then(Value::as_text), Some("shared"));
    v.push_new_items(&client, 2, 1).await;
    // The vector creates a vault id that does not belong to this account.
    client
        .post("/v1/vaults", &vb("CreateVaultRequest", "not-genesis"))
        .await
        .err("BadRequest");
    let mut zero = req.clone();
    let other = VaultModel::genesis(Ids::new().id(), acc.id, acc.device, Vec::new());
    if let Value::Map(e) = &mut zero {
        e[1].1 = zero_signed(&other.commits[0]);
    }
    client.post_v("/v1/vaults", &zero).await.err("BadSignature");
}

/// Page boundaries of `GET …/commits`: `limit`, the page size, `after` at
/// and beyond the head, and the record bound that ends a page early.
#[tokio::test]
async fn commit_paging_boundaries() {
    let config = Config {
        limits: Limits {
            page: 4,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let page = env.limit(8);
    let (mut acc, client) = Account::create(&env).await;
    let n = 2 * page + 1;
    for i in 0..n {
        acc.personal.push_new_items(&client, 1, i as u8).await;
    }
    let path = commits_path(&acc.personal.id);
    let counters = |v: &Value| -> Vec<u64> {
        v.get(1)
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|c| content(c).at(3).and_then(Value::as_uint).unwrap())
            .collect()
    };
    let v = client
        .get(&format!("{path}?after=0&limit=1"))
        .await
        .ok("CommitsResponse");
    assert_eq!(counters(&v), vec![1]);
    assert_eq!(
        v.get(3).and_then(|h| h.at(0)).and_then(Value::as_uint),
        Some(n),
        "head is the vault head"
    );
    let v = client
        .get(&format!("{path}?after=0&limit={}", page + 10))
        .await
        .ok("CommitsResponse");
    assert_eq!(
        counters(&v),
        (1..=page).collect::<Vec<_>>(),
        "limit is capped at the page size"
    );
    let v = client
        .get(&format!("{path}?after=0"))
        .await
        .ok("CommitsResponse");
    assert_eq!(counters(&v).len() as u64, page);
    let v = client
        .get(&format!("{path}?after={}", n - 1))
        .await
        .ok("CommitsResponse");
    assert_eq!(counters(&v), vec![n]);
    let v = client
        .get(&format!("{path}?after={n}"))
        .await
        .ok("CommitsResponse");
    assert!(counters(&v).is_empty());
    let v = client
        .get(&format!("{path}?after={}", n + 5))
        .await
        .ok("CommitsResponse");
    assert!(
        counters(&v).is_empty(),
        "a client ahead of the server sees the lower head"
    );
    assert_eq!(
        v.get(3).and_then(|h| h.at(0)).and_then(Value::as_uint),
        Some(n)
    );
    client
        .get(&format!("{path}?after=0&limit=0"))
        .await
        .err("BadRequest");
    // Without `after`, from the genesis commit.
    let v = client.get(&path).await.ok("CommitsResponse");
    assert_eq!(counters(&v)[0], 0);
    // Pull everything page by page; each record matches its op.
    let mut after = 0;
    let mut all = Vec::new();
    loop {
        let v = client
            .get(&format!("{path}?after={after}"))
            .await
            .ok("CommitsResponse");
        let cs = counters(&v);
        if cs.is_empty() {
            break;
        }
        assert_eq!(cs[0], after + 1, "gap-free");
        after = *cs.last().unwrap();
        all.extend(cs);
    }
    assert_eq!(all, (1..=n).collect::<Vec<_>>());
}

#[tokio::test]
async fn commits_page_ends_early_at_500_records() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    acc.personal.push_new_items(&client, 300, 1).await;
    acc.personal.push_new_items(&client, 300, 2).await;
    let path = commits_path(&acc.personal.id);
    let v = client
        .get(&format!("{path}?after=0"))
        .await
        .ok("CommitsResponse");
    assert_eq!(
        v.get(1).and_then(Value::as_array).unwrap().len(),
        1,
        "600 records would exceed 500"
    );
    assert_eq!(v.get(2).and_then(Value::as_array).unwrap().len(), 300);
    let v = client
        .get(&format!("{path}?after=1"))
        .await
        .ok("CommitsResponse");
    assert_eq!(v.get(1).and_then(Value::as_array).unwrap().len(), 1);
    // A purge later in the page removes the item's record.
    let item = *acc.personal.state.keys().next().unwrap();
    let rev = acc.personal.state[&item].0;
    let tomb = record(&acc.personal.id, &item, rev + 1, Some(rev), 1, 3);
    let c = acc.personal.next(std::slice::from_ref(&tomb), &[]);
    client
        .post_v(
            &path,
            &VaultModel::push_body(&c, std::slice::from_ref(&tomb)),
        )
        .await
        .ok("CommitPushResponse");
    acc.personal.apply(c, vec![tomb]);
    let c = acc.personal.next(&[], &[item]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &[]))
        .await
        .ok("CommitPushResponse");
    acc.personal.apply(c, vec![]);
    let v = client
        .get(&format!("{path}?after=2"))
        .await
        .ok("CommitsResponse");
    assert_eq!(v.get(1).and_then(Value::as_array).unwrap().len(), 2);
    assert!(
        v.get(2).and_then(Value::as_array).unwrap().is_empty(),
        "purged in the page: no record"
    );
}

/// At least 20 concurrent commits on the same head; exactly one wins per
/// round, the others get `HeadMoved`, and the chain stays gap-free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compare_and_swap_race() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let client = Arc::new(client);
    let path = commits_path(&acc.personal.id);
    const WRITERS: usize = 24;
    const ROUNDS: usize = 5;
    let mut ids = Ids::new();
    for round in 0..ROUNDS {
        let mut futs = Vec::new();
        let mut bodies = Vec::new();
        for w in 0..WRITERS {
            let rec = record(&acc.personal.id, &ids.id(), 1, None, 0, w as u8);
            let c = acc
                .personal
                .next_salted(std::slice::from_ref(&rec), &[], w as u64);
            bodies.push((c.clone(), rec.clone()));
            let client = client.clone();
            let path = path.clone();
            let body = encode(&VaultModel::push_body(&c, &[rec]));
            futs.push(async move { client.post(&path, &body).await });
        }
        let results = join_all(futs).await;
        let winners: Vec<usize> = results
            .iter()
            .enumerate()
            .filter(|(_, r)| r.status == 200)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(winners.len(), 1, "round {round}: exactly one winner");
        for (i, r) in results.iter().enumerate() {
            if i != winners[0] {
                r.err("HeadMoved");
            }
        }
        let (c, rec) = bodies.swap_remove(winners[0]);
        acc.personal.apply(c, vec![rec]);
    }
    let v = client
        .get(&format!("{path}?after=0"))
        .await
        .ok("CommitsResponse");
    let cs: Vec<u64> = v
        .get(1)
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|c| content(c).at(3).and_then(Value::as_uint).unwrap())
        .collect();
    assert_eq!(cs, (1..=ROUNDS as u64).collect::<Vec<_>>());
}

#[tokio::test]
async fn snapshot_required_after_retention() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    for i in 0..4 {
        acc.personal.push_new_items(&client, 1, i).await;
    }
    // Supersede item of commit 1 so that its old record can be dropped.
    let item: [u8; 16] = acc.personal.records[1][0]
        .at(3)
        .and_then(Value::as_bytes)
        .unwrap()
        .try_into()
        .unwrap();
    let rev = acc.personal.state[&item].0;
    let upd = record(&acc.personal.id, &item, rev + 1, Some(rev), 0, 7);
    let c = acc.personal.next(std::slice::from_ref(&upd), &[]);
    client
        .post_v(
            &commits_path(&acc.personal.id),
            &VaultModel::push_body(&c, std::slice::from_ref(&upd)),
        )
        .await
        .ok("CommitPushResponse");
    acc.personal.apply(c, vec![upd]);
    env.prune(&acc.personal.id, 3).await;
    let path = commits_path(&acc.personal.id);
    client
        .get(&format!("{path}?after=0"))
        .await
        .err("SnapshotRequired");
    client
        .get(&format!("{path}?after=1"))
        .await
        .err("SnapshotRequired");
    client
        .get(&format!("{path}?after=2"))
        .await
        .ok("CommitsResponse");
    // The superseded base record is gone; the current one is there.
    let vid = hexs(&acc.personal.id);
    client
        .get(&format!("/v1/vaults/{vid}/records/{}/{rev}", hexs(&item)))
        .await
        .err("Gone");
    client
        .get(&format!(
            "/v1/vaults/{vid}/records/{}/{}",
            hexs(&item),
            rev + 1
        ))
        .await
        .ok("RecordResponse");
    // The snapshot still has every current record.
    let snap = client
        .get(&format!("/v1/vaults/{vid}/snapshot"))
        .await
        .ok("SnapshotResponse");
    assert_eq!(
        snap.get(2).and_then(Value::as_array).unwrap().len(),
        acc.personal.state.len()
    );
}

/// A server restored from a backup is behind: its head is an ancestor of
/// the client's; the client re-uploads the missing commits with their
/// records (protocol.md §6.9).
#[tokio::test]
async fn server_behind_vault_accepts_reuploaded_commits() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    acc.personal.push_new_items(&client, 2, 1).await;
    let backup = env.backup().await;
    acc.personal.push_new_items(&client, 2, 2).await;
    acc.personal.push_new_items(&client, 2, 3).await;
    env.restore(backup).await;
    let path = commits_path(&acc.personal.id);
    let v = client
        .get(&format!("{path}?after=3"))
        .await
        .ok("CommitsResponse");
    let head = v.get(3).unwrap();
    assert_eq!(
        head.at(0).and_then(Value::as_uint),
        Some(1),
        "server head is behind the client's (3)"
    );
    assert_eq!(
        head.at(1).and_then(Value::as_bytes),
        Some(&crate::fixtures::content_hash(&acc.personal.commits[1])[..])
    );
    for i in 2..=3 {
        let body = VaultModel::push_body(&acc.personal.commits[i], &acc.personal.records[i]);
        client.post_v(&path, &body).await.ok("CommitPushResponse");
    }
    let v = client
        .get(&format!("{path}?after=1"))
        .await
        .ok("CommitsResponse");
    assert_eq!(
        v.get(3).and_then(|h| h.at(0)).and_then(Value::as_uint),
        Some(3)
    );
    assert_eq!(
        v.get(1).and_then(Value::as_array).unwrap(),
        &acc.personal.commits[2..4]
    );
}

/// Stale-head fault: reads show an older head, a push built on it fails
/// with `HeadMoved`.
#[tokio::test]
async fn stale_head_fault() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    acc.personal.push_new_items(&client, 1, 1).await;
    let stale = acc.personal.clone();
    acc.personal.push_new_items(&client, 1, 2).await;
    env.fault(&format!(
        "stale-head?vault={}&counter=1",
        hexs(&acc.personal.id)
    ))
    .await;
    let account = client.get("/v1/account").await.ok("AccountResponse");
    let personal = account.get(3).and_then(Value::as_array).unwrap()[1].clone();
    assert_eq!(
        personal.get(3),
        Some(&Value::Array(vec![u(1), b(&stale.hash)]))
    );
    let path = commits_path(&acc.personal.id);
    let v = client
        .get(&format!("{path}?after=0"))
        .await
        .ok("CommitsResponse");
    assert_eq!(v.get(1).and_then(Value::as_array).unwrap().len(), 1);
    let rec = record(&stale.id, &Ids::new().id(), 1, None, 0, 9);
    let c = stale.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &[rec]))
        .await
        .err("HeadMoved");
    env.fault(&format!("stale-head?vault={}", hexs(&acc.personal.id)))
        .await;
    let v = client
        .get(&format!("{path}?after=0"))
        .await
        .ok("CommitsResponse");
    assert_eq!(v.get(1).and_then(Value::as_array).unwrap().len(), 2);
}

#[tokio::test]
async fn forced_head_moved_and_snapshot_required() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let path = commits_path(&acc.personal.id);
    env.fault(&format!(
        "error?code=HeadMoved&count=1&method=POST&path={path}"
    ))
    .await;
    let rec = record(&acc.personal.id, &Ids::new().id(), 1, None, 0, 1);
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    let body = VaultModel::push_body(&c, std::slice::from_ref(&rec));
    client.post_v(&path, &body).await.err("HeadMoved");
    client.post_v(&path, &body).await.ok("CommitPushResponse");
    acc.personal.apply(c, vec![rec]);
    env.fault(&format!(
        "error?code=SnapshotRequired&count=1&method=GET&path={path}"
    ))
    .await;
    client
        .get(&format!("{path}?after=0"))
        .await
        .err("SnapshotRequired");
    client
        .get(&format!("{path}?after=0"))
        .await
        .ok("CommitsResponse");
}

/// `SnapshotRequired` also when a record the page must carry is past its
/// retention, although every commit is still held; a record superseded or
/// purged later in the same page is not needed (api.md §2.7, SCR-03).
#[tokio::test]
async fn snapshot_required_when_a_needed_record_is_gone() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let path = commits_path(&acc.personal.id);
    // Commit 1: item A rev 1; commit 2: A rev 2; commit 3: item B rev 1;
    // commit 4: B purged.
    let a: [u8; 16] = Ids::new().id();
    let bb: [u8; 16] = Ids::new().id();
    let vid = acc.personal.id;
    let push = async |acc: &mut Account, recs: Vec<Value>, purged: &[[u8; 16]]| {
        let c = acc.personal.next(&recs, purged);
        client
            .post_v(&path, &VaultModel::push_body(&c, &recs))
            .await
            .ok("CommitPushResponse");
        acc.personal.apply(c, recs);
    };
    push(&mut acc, vec![record(&vid, &a, 1, None, 0, 1)], &[]).await;
    push(&mut acc, vec![record(&vid, &a, 2, Some(1), 0, 2)], &[]).await;
    push(&mut acc, vec![record(&vid, &bb, 1, None, 0, 3)], &[]).await;
    push(&mut acc, vec![], &[bb]).await;
    env.prune_records(&acc.personal.id).await;
    // Commit 1 alone must carry A rev 1, which is gone.
    client
        .get(&format!("{path}?after=0&limit=1"))
        .await
        .err("SnapshotRequired");
    // Commit 3 alone must carry B rev 1, which is gone too.
    client
        .get(&format!("{path}?after=2&limit=1"))
        .await
        .err("SnapshotRequired");
    // Commits 1–4: A's latest op is rev 2 (current), B is purged later in
    // the page, so nothing missing is needed.
    let v = client
        .get(&format!("{path}?after=0"))
        .await
        .ok("CommitsResponse");
    assert_eq!(
        v.get(1).and_then(Value::as_array).map(<[Value]>::len),
        Some(4)
    );
    assert_eq!(
        v.get(2).and_then(Value::as_array).map(<[Value]>::len),
        Some(1)
    );
    // Commits 3–4 likewise; at the head an empty page, never SnapshotRequired.
    client
        .get(&format!("{path}?after=2"))
        .await
        .ok("CommitsResponse");
    client
        .get(&format!("{path}?after=4"))
        .await
        .ok("CommitsResponse");
    client
        .get(&format!("{path}?after=9"))
        .await
        .ok("CommitsResponse");
    // The dropped base records are Gone; the current one is held.
    let base = format!("/v1/vaults/{}/records", hexs(&vid));
    client
        .get(&format!("{base}/{}/1", hexs(&a)))
        .await
        .err("Gone");
    client
        .get(&format!("{base}/{}/1", hexs(&bb)))
        .await
        .err("Gone");
    client
        .get(&format!("{base}/{}/2", hexs(&a)))
        .await
        .ok("RecordResponse");
}

/// The snapshot cursor is `after` (SCR-03 renamed it from `page`) and
/// exclusive: a page holds the records with a larger item id.
#[tokio::test]
async fn snapshot_cursor_is_exclusive_and_named_after() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let base = format!("/v1/vaults/{}/snapshot", hexs(&acc.personal.id));
    // A vault without records: one empty page, `next` null.
    let v = client.get(&base).await.ok("SnapshotResponse");
    assert_eq!(
        v.get(2).and_then(Value::as_array).map(<[Value]>::len),
        Some(0)
    );
    assert_eq!(v.get(3), Some(&Value::Null));
    acc.personal.push_new_items(&client, 3, 1).await;
    let ids: Vec<[u8; 16]> = acc.personal.state.keys().copied().collect();
    client
        .get(&format!("{base}?page={}", hexs(&ids[0])))
        .await
        .err("BadRequest");
    for (i, after) in ids.iter().enumerate() {
        let v = client
            .get(&format!("{base}?after={}", hexs(after)))
            .await
            .ok("SnapshotResponse");
        let got: Vec<&[u8]> = v
            .get(2)
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|r| r.at(3).and_then(Value::as_bytes).unwrap())
            .collect();
        let want: Vec<&[u8]> = ids[i + 1..].iter().map(|x| &x[..]).collect();
        assert_eq!(got, want, "records after item {i}");
        assert_eq!(v.get(3), Some(&Value::Null));
    }
    // A cursor below every id: the whole state.
    let v = client
        .get(&format!("{base}?after={}", hexs(&[0u8; 16])))
        .await
        .ok("SnapshotResponse");
    assert_eq!(
        v.get(2).and_then(Value::as_array).map(<[Value]>::len),
        Some(3)
    );
}

/// `sealed_body`: the server checks only the protocol maximum of 278 544
/// bytes of ciphertext (`TooLarge` above it), never the configured item
/// plaintext limit (key 1), which it cannot see (api.md §1.7, SCR-03).
#[tokio::test]
async fn sealed_body_is_bounded_by_the_protocol_maximum_only() {
    let config = Config {
        limits: Limits {
            item_plaintext: 1000,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    assert_eq!(env.limit(1), 1000);
    let (mut acc, client) = Account::create(&env).await;
    let path = commits_path(&acc.personal.id);
    let vid = acc.personal.id;
    // Ciphertext = padded + 16: 278 545 bytes is one above the maximum.
    let over = record_sized(&vid, &Ids::new().id(), 1, None, 0, 1, 278_529);
    let c = acc.personal.next(std::slice::from_ref(&over), &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &[over]))
        .await
        .err("TooLarge");
    // At the maximum, far above key 1: accepted.
    let max = record_sized(&vid, &Ids::new().id(), 1, None, 0, 2, 278_528);
    let c = acc.personal.next(std::slice::from_ref(&max), &[]);
    client
        .post_v(
            &path,
            &VaultModel::push_body(&c, std::slice::from_ref(&max)),
        )
        .await
        .ok("CommitPushResponse");
    acc.personal.apply(c, vec![max]);
}

/// Every commits and snapshot page and the head it carries come from one
/// consistent read (api.md §1.8, SCR-03 item 19): while another client
/// pushes, a commits page from `after = 0` holds exactly the commits up to
/// the head it names, and a snapshot page holds exactly the state of its
/// `head_commit` (its records give that commit's `state_root`).
#[tokio::test]
async fn pages_and_their_heads_come_from_one_read() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let path = commits_path(&acc.personal.id);
    let snap = format!("/v1/vaults/{}/snapshot", hexs(&acc.personal.id));
    const PUSHES: u8 = 40;
    let writer = {
        let client = client.clone();
        let mut model = acc.personal.clone();
        tokio::spawn(async move {
            for i in 0..PUSHES {
                model.push_new_items(&client, 1, i).await;
            }
        })
    };
    let mut reads = 0;
    let mut last_head = 0;
    while !writer.is_finished() || reads < 3 {
        let v = client
            .get(&format!("{path}?after=0"))
            .await
            .ok("CommitsResponse");
        let head = v.get(3).unwrap();
        let counter = head.at(0).and_then(Value::as_uint).unwrap();
        let commits = v.get(1).and_then(Value::as_array).unwrap();
        assert_eq!(
            commits.len() as u64,
            counter,
            "page up to the head it names"
        );
        if let Some(last) = commits.last() {
            assert_eq!(
                head.at(1).and_then(Value::as_bytes),
                Some(&crate::fixtures::content_hash(last)[..])
            );
        }
        assert_eq!(
            v.get(2).and_then(Value::as_array).unwrap().len() as u64,
            counter,
            "one record per item pushed so far"
        );
        let s = client.get(&snap).await.ok("SnapshotResponse");
        let hc = content(s.get(1).unwrap());
        let mut state = std::collections::BTreeMap::new();
        for r in s.get(2).and_then(Value::as_array).unwrap() {
            let item: [u8; 16] = r
                .at(3)
                .and_then(Value::as_bytes)
                .unwrap()
                .try_into()
                .unwrap();
            let rev = r.at(4).and_then(Value::as_uint).unwrap();
            state.insert(item, (rev, pr_mock_server::util::h(&encode(r))));
        }
        assert_eq!(
            hc.at(11).and_then(Value::as_bytes),
            Some(&crate::fixtures::state_root(&state)[..]),
            "snapshot records are the state of its head_commit"
        );
        assert!(counter >= last_head, "heads never go back");
        last_head = counter;
        reads += 1;
    }
    writer.await.unwrap();
    assert!(reads >= 3);
}

/// The retention of protocol.md §6.7, from the commits that supersede and
/// purge to what is left: exactly the superseded and purged records go after
/// 90 days and the old commits after 400, and the snapshot returns every
/// current record all the time.
#[tokio::test]
async fn retention_deletes_exactly_the_superseded_records() {
    const DAY: u64 = 86_400;
    // In this process: no shared mock runs the retention.
    let mock = pr_mock_server::MockServer::start(Config {
        retention_every: Some(std::time::Duration::from_millis(20)),
        retain_history: true,
        ..Config::default()
    })
    .await
    .unwrap();
    let env = Env::with_mock(mock).await;
    let (mut acc, client) = Account::create(&env).await;
    let vid = acc.personal.id;
    let path = commits_path(&vid);
    let mut ids = Ids::new();
    let [edited, purged, kept] = [ids.id(), ids.id(), ids.id()];
    let push = async |acc: &mut Account, recs: Vec<Value>, purge: &[[u8; 16]]| {
        let c = acc.personal.next(&recs, purge);
        client
            .post_v(&path, &VaultModel::push_body(&c, &recs))
            .await
            .ok("CommitPushResponse");
        acc.personal.apply(c, recs);
    };
    let first = [edited, purged, kept].map(|i| record(&vid, &i, 1, None, 0, 1));
    let current = [
        record(&vid, &edited, 2, Some(1), 0, 2),
        first[2].clone(),
        record(&vid, &ids.id(), 1, None, 0, 3),
    ];
    push(&mut acc, first.to_vec(), &[]).await;
    push(&mut acc, vec![current[0].clone()], &[]).await;
    push(&mut acc, vec![current[2].clone()], &[purged]).await;

    // After so many days: which of (edited 1, purged 1) are still held, and
    // whether commit 1 is.
    let mut passed = 0;
    for (days, held, commits) in [(89, true, true), (91, false, true), (401, false, false)] {
        env.advance_clock((days - passed) * DAY).await;
        passed = days;
        let token = crate::fixtures::login(&env, &acc.device).await;
        let client = env.client().with_token(&token);
        let get = async |item: &[u8; 16], rev: u64| {
            let p = format!("/v1/vaults/{}/records/{}/{rev}", hexs(&vid), hexs(item));
            client.get(&p).await.status == 200
        };
        let from_start = async || client.get(&format!("{path}?after=0")).await.status == 200;
        // The retention runs beside the requests: wait for what must go,
        // or give it time for what must not.
        for _ in 0..if held { 10 } else { 250 } {
            let gone = !get(&edited, 1).await && !get(&purged, 1).await;
            if !held && gone && (commits || !from_start().await) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(get(&edited, 1).await, held, "day {days}");
        assert_eq!(get(&purged, 1).await, held, "day {days}");
        for (item, rev) in [(&edited, 2), (&kept, 1)] {
            assert!(get(item, rev).await, "current record, day {days}");
        }
        assert_eq!(from_start().await, commits, "day {days}");
        let snap = client
            .get(&format!("/v1/vaults/{}/snapshot", hexs(&vid)))
            .await
            .ok("SnapshotResponse");
        let got = snap.get(2).and_then(Value::as_array).unwrap();
        assert_eq!(got.len(), current.len(), "day {days}");
        assert!(current.iter().all(|r| got.contains(r)), "day {days}");
    }
}
