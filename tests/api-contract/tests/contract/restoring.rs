// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The restore phase of an account (protocol.md §6.9, SCR-18, SCR-20):
//! `POST /v1/account/reconcile` and what the server refuses until every
//! active device has stated its heads, the server holds them and a person
//! has said that no device is missing.

use pr_mock_server::cbor::Value;

use crate::fixtures::{Account, Ids, VaultModel, b, content_hash, hexs, login, pw_env, u};
use crate::harness::{Cap, Client, Env};
use crate::rekey_restore::rekey_request;
use crate::require;

fn head_value((n, hash): (u64, [u8; 32])) -> Value {
    Value::Array(vec![u(n), b(&hash)])
}

fn commits_path(acc: &Account) -> String {
    format!("/v1/vaults/{}/commits", hexs(&acc.personal.id))
}

/// The head of the personal vault when it had the commits `..=n`.
fn personal_at(acc: &Account, n: usize) -> Value {
    head_value((n as u64, content_hash(&acc.personal.commits[n])))
}

/// `ReconcileRequest` with this chain length and personal vault head.
fn heads(acc: &Account, seq: usize, personal: Value) -> Value {
    let chain = head_value((seq as u64, content_hash(&acc.chain[seq])));
    let vaults = Value::Map(vec![(b(&acc.personal.id), personal)]);
    Value::map([(1, chain), (2, vaults)])
}

async fn reconcile(c: &Client, req: &Value) -> bool {
    let v = c
        .post_v("/v1/account/reconcile", req)
        .await
        .ok("ReconcileResponse");
    let on = v.get(1) == Some(&Value::Bool(true));
    assert_eq!(
        on,
        v.get(4).is_some(),
        "the phase and its state go together"
    );
    on
}

/// The devices the phase waits for, as the answer to `req` says.
async fn waiting(c: &Client, req: &Value) -> Vec<Vec<u8>> {
    let v = c
        .post_v("/v1/account/reconcile", req)
        .await
        .ok("ReconcileResponse");
    let Some(Value::Array(ids)) = v.get(4).and_then(|p| p.get(1)) else {
        panic!("not in the phase: {v:?}")
    };
    ids.iter().map(|i| i.as_bytes().unwrap().to_vec()).collect()
}

/// The same statement, by a person who ends the phase without `lost`.
fn finish(req: &Value, lost: &[&[u8]]) -> Value {
    let mut req = req.clone();
    if let Value::Map(fields) = &mut req {
        fields.push((u(3), Value::Array(lost.iter().map(|id| b(id)).collect())));
    }
    req
}

/// Pushes commit `n` of the personal vault as it was.
async fn upload(c: &Client, acc: &Account, n: usize) -> crate::harness::Resp {
    let body = VaultModel::push_body(&acc.personal.commits[n], &acc.personal.records[n]);
    c.post_v(&commits_path(acc), &body).await
}

/// Outside the phase the answer is `false` and nothing is compared.
#[tokio::test]
async fn without_a_restore_there_is_nothing_to_reconcile() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let wrong = heads(&acc, 0, head_value((0, [7; 32])));
    assert!(!reconcile(&client, &wrong).await);
    acc.personal.push_new_items(&client, 1, 1).await;
}

/// The device that lacks the lost commit must not write first; the one that
/// has it brings it back; then both may write.
#[tokio::test]
async fn nothing_new_is_taken_until_every_device_has_reconciled() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, first) = Account::create(&env).await;
    let d2 = acc.add_device(&first).await;
    let second = env.client().with_token(&login(&env, &d2).await);
    acc.personal.push_new_items(&first, 1, 1).await;
    let behind = acc.personal.clone();
    let backup = env.backup().await;
    acc.personal.push_new_items(&first, 1, 2).await;
    acc.personal.push_new_items(&first, 1, 3).await;
    env.restore_with_phase(backup).await;

    // The second device saw commit 1 only. Whatever it writes on it would be
    // a fork for the first one.
    let r = crate::fixtures::record(&acc.personal.id, &[9; 16], 1, None, 1, 9);
    let fork = behind.next(std::slice::from_ref(&r), &[]);
    let fork = VaultModel::push_body(&fork, &[r]);
    let path = commits_path(&acc);
    second.post_v(&path, &fork).await.err("Restoring");
    let own = heads(&acc, 1, personal_at(&acc, 1));
    assert!(
        reconcile(&second, &own).await,
        "the first device is missing"
    );
    second.post_v(&path, &fork).await.err("Restoring");

    // Commit 2 is what the first device has, but it has not said so.
    upload(&first, &acc, 2).await.err("Restoring");
    let own = heads(&acc, 1, personal_at(&acc, 3));
    assert!(reconcile(&first, &own).await);
    // Said by the first device, not by the second.
    upload(&second, &acc, 2).await.err("Restoring");
    upload(&first, &acc, 2).await.ok("CommitPushResponse");
    second.post_v(&path, &fork).await.err("HeadMoved");
    assert!(reconcile(&first, &own).await, "commit 3 is missing");
    upload(&first, &acc, 3).await.ok("CommitPushResponse");
    // That was all the server knows of. Nobody has said that there is no
    // other device, so the phase goes on (ADR 0775).
    let own = heads(&acc, 1, personal_at(&acc, 1));
    assert!(waiting(&second, &own).await.is_empty());
    second.post_v(&path, &fork).await.err("HeadMoved");
    let r = crate::fixtures::record(&acc.personal.id, &[9; 16], 1, None, 1, 9);
    let new = acc.personal.next(std::slice::from_ref(&r), &[]);
    let new = VaultModel::push_body(&new, &[r]);
    second.post_v(&path, &new).await.err("Restoring");
    let pairing = Value::map([(1, b(&Ids::new().id()))]);
    second
        .post_v("/v1/pairing", &pairing)
        .await
        .err("Restoring");
    assert!(!reconcile(&second, &finish(&own, &[])).await);
    acc.personal.push_new_items(&second, 1, 4).await;
}

/// Chain changes and new pairings wait, too; a restore upload does not, and
/// the devices it brings back or removes count from then on.
#[tokio::test]
async fn the_chain_takes_only_restore_uploads() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, first) = Account::create(&env).await;
    let backup = env.backup().await;
    let d2 = acc.add_device(&first).await;
    env.restore_with_phase(backup).await;

    // On the head of the restored server, as another device would send them.
    let me = acc.device;
    let old = acc.chain.split_off(1);
    let security = acc.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&me),
    );
    first
        .post_v("/v1/account/chain", &Value::map([(1, security)]))
        .await
        .err("Restoring");
    let (rekey, _, _) = rekey_request(&acc, &[me], Ids::new().key());
    first
        .put_v("/v1/account/rekey", &rekey)
        .await
        .err("Restoring");
    let pairing = Value::map([(1, b(&Ids::new().id()))]);
    first.post_v("/v1/pairing", &pairing).await.err("Restoring");
    acc.chain.extend(old);

    // Reading and the login work as always.
    first.get("/v1/account").await.ok("AccountResponse");
    let first = env.client().with_token(&login(&env, &me).await);

    let own = heads(&acc, 1, personal_at(&acc, 0));
    assert!(reconcile(&first, &own).await, "its entry 1 is missing");
    let lost = Value::map([(1, Value::Array(acc.chain[1..].to_vec()))]);
    env.client()
        .post_v("/v1/account/restore", &lost)
        .await
        .ok("ChainAppendResponse");
    // The device that came back with the entry has not stated its heads.
    assert!(reconcile(&first, &own).await);
    let second = env.client().with_token(&login(&env, &d2).await);
    assert!(waiting(&second, &own).await.is_empty());
    assert!(!reconcile(&second, &finish(&own, &[])).await);
    first.post_v("/v1/pairing", &pairing).await.ok_empty();
}

/// A stated head the server has differently is refused and not stored.
#[tokio::test]
async fn heads_of_another_history_are_refused() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let (other, _) = Account::create(&env).await;
    let backup = env.backup().await;
    env.restore_with_phase(backup).await;
    let path = "/v1/account/reconcile";
    let fork = heads(&acc, 0, head_value((0, [7; 32])));
    client.post_v(path, &fork).await.err("HeadMoved");
    let good = heads(&acc, 0, personal_at(&acc, 0));
    let vaults = good.get(2).cloned().unwrap();
    let chain = Value::map([(1, head_value((0, [7; 32]))), (2, vaults)]);
    client.post_v(path, &chain).await.err("ChainConflict");
    let mut foreign = good.clone();
    if let Value::Map(fields) = &mut foreign {
        let head = personal_at(&other, 0);
        fields[1].1 = Value::Map(vec![(b(&other.personal.id), head)]);
    }
    client.post_v(path, &foreign).await.err("Forbidden");
    // Still in the phase; a person can end it after an honest statement.
    client
        .post_v(path, &finish(&fork, &[]))
        .await
        .err("HeadMoved");
    let pw = pw_env(&acc.id, 5);
    let entry = acc.entry(
        "pw_envelope_hash",
        Value::map([(
            1,
            b(&pr_mock_server::util::h(&pr_mock_server::cbor::encode(&pw))),
        )]),
        Some(&acc.device),
    );
    let change = Value::map([(1, pw), (2, b(&[1; 32])), (3, entry)]);
    client
        .put_v("/v1/account/envelope", &change)
        .await
        .err("Restoring");
    assert!(!reconcile(&client, &finish(&good, &[])).await);
    client
        .put_v("/v1/account/envelope", &change)
        .await
        .ok_empty();
}

/// A person ends the phase only for what they have seen: devices that are
/// missing must be named, the device list must be the server's, and the
/// device itself must have brought back what it holds.
#[tokio::test]
async fn the_phase_ends_only_without_the_devices_a_person_names() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, first) = Account::create(&env).await;
    let d2 = acc.add_device(&first).await;
    let d3 = acc.add_device(&first).await;
    let backup = env.backup().await;
    acc.personal.push_new_items(&first, 1, 1).await;
    env.restore_with_phase(backup).await;
    let second = env.client().with_token(&login(&env, &d2).await);

    let behind = heads(&acc, 2, personal_at(&acc, 0));
    let own = heads(&acc, 2, personal_at(&acc, 1));
    let me = acc.device;
    // Nobody named, a wrong one named, itself named while a commit is missing.
    assert!(reconcile(&second, &finish(&behind, &[])).await);
    assert!(reconcile(&second, &finish(&behind, &[&d3])).await);
    assert!(reconcile(&first, &finish(&own, &[&me, &d3])).await);
    assert_eq!(waiting(&first, &own).await, [me.to_vec(), d3.to_vec()]);
    upload(&first, &acc, 1).await.ok("CommitPushResponse");
    assert_eq!(waiting(&first, &own).await, [d3.to_vec()]);
    // An older device list than the server's.
    let old = heads(&acc, 1, personal_at(&acc, 1));
    assert!(reconcile(&first, &finish(&old, &[&d3])).await);
    assert!(!reconcile(&first, &finish(&own, &[&d3])).await);
    // The one left behind may come back later.
    let third = env.client().with_token(&login(&env, &d3).await);
    assert!(!reconcile(&third, &own).await);
    acc.personal.push_new_items(&third, 1, 2).await;
}

/// Commits a lost removal names, one of them by a device that was added after
/// the backup: they are kept until the entries come, and both count from the
/// same moment on (protocol.md §6.9, ADR 0797).
#[tokio::test]
async fn a_lost_removal_comes_back_together_with_the_commits_it_names() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, first) = Account::create(&env).await;
    let me = acc.device;
    let d2 = acc.add_device(&first).await;
    let backup = env.backup().await;
    let before = acc.clone();
    let d3 = acc.add_device(&first).await;
    acc.personal.push_new_items(&first, 1, 1).await;
    (acc.personal.device, acc.personal.chain_seq) = (d3, 2);
    acc.personal.push_new_items(&first, 1, 2).await;
    acc.personal.push_new_items(&first, 1, 3).await;
    let removal = acc.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, acc.vault_heads())]),
        Some(&me),
    );
    let lost = Value::map([(1, Value::Array(vec![acc.chain[2].clone(), removal]))]);
    let path = "/v1/account/restore";
    let head = async || {
        let v = first.get("/v1/account").await.ok("AccountResponse");
        let vaults = v.get(3).and_then(Value::as_array).unwrap();
        let personal = vaults[1].get(3).cloned().unwrap();
        (v.get(2).and_then(|h| h.at(0)?.as_uint()), personal)
    };

    // With a session, and with the token of a kit login.
    for enrolls in [false, true] {
        env.restore(backup).await;
        let client = if enrolls {
            let kit = Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]);
            let r = env
                .client()
                .post_v("/v1/auth/emergency-kit", &kit)
                .await
                .ok("AuthEmergencyKitResponse");
            let token = r.get(1).and_then(Value::as_bytes).unwrap().to_vec();
            env.client().with_token(&token)
        } else {
            env.client().with_token(&login(&env, &me).await)
        };
        env.client().post_v(path, &lost).await.err("Restoring");
        // Commit 2 follows nothing yet.
        upload(&client, &acc, 2).await.err("HeadMoved");
        if enrolls {
            upload(&client, &acc, 1).await.err("Restoring");
            // What is here already says where to go on.
            let v = upload(&client, &acc, 0).await.ok("CommitPushResponse");
            assert_eq!(v.get(1), Some(&personal_at(&acc, 0)));
        } else {
            upload(&client, &acc, 1).await.ok("CommitPushResponse");
        }
        upload(&client, &acc, 2).await.err("Restoring");
        // The entries before the last commit is here, and that one twice.
        env.client().post_v(path, &lost).await.err("Restoring");
        upload(&client, &acc, 3).await.err("Restoring");
        upload(&client, &acc, 3).await.err("Restoring");
        let there = if enrolls { 0 } else { 1 };
        assert_eq!(head().await, (Some(1), personal_at(&acc, there)));
        client.post_v(path, &lost).await.ok("ChainAppendResponse");
        assert_eq!(head().await, (Some(3), personal_at(&acc, 3)));
    }

    // No kept commit stands in the way of what another device writes.
    env.restore(backup).await;
    let client = env.client().with_token(&login(&env, &me).await);
    upload(&client, &acc, 1).await.ok("CommitPushResponse");
    upload(&client, &acc, 2).await.err("Restoring");
    let mut other = before.personal.clone();
    other.apply(
        acc.personal.commits[1].clone(),
        acc.personal.records[1].clone(),
    );
    other.push_new_items(&client, 1, 9).await;
    upload(&client, &acc, 3).await.err("HeadMoved");
    env.client().post_v(path, &lost).await.err("Restoring");
}

/// A kept commit that the entries do not make valid brings nothing back.
#[tokio::test]
async fn a_kept_commit_is_checked_before_it_counts() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, _) = Account::create(&env).await;
    let me = acc.device;
    let client = env.client().with_token(&login(&env, &me).await);
    let d2 = acc.add_device(&client).await;
    // By a device nobody has added, after an entry the server lacks.
    let mut ahead = acc.clone();
    ahead.chain.push(ahead.entry(
        "device_add",
        crate::fixtures::cert(&[8; 16], "x"),
        Some(&me),
    ));
    ahead.personal.device = [9; 16];
    ahead.personal.chain_seq = 2;
    let r = crate::fixtures::record(&ahead.personal.id, &[5; 16], 1, None, 0, 1);
    let c = ahead.personal.next(std::slice::from_ref(&r), &[]);
    ahead.personal.apply(c, vec![r]);
    upload(&client, &ahead, 1).await.err("Restoring");
    let removal = ahead.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, ahead.vault_heads())]),
        Some(&me),
    );
    let lost = Value::map([(1, Value::Array(vec![ahead.chain[2].clone(), removal]))]);
    client
        .post_v("/v1/account/restore", &lost)
        .await
        .err("Restoring");
    assert_eq!(crate::rekey_restore::head_seq(&client).await, 1);
    acc.personal.push_new_items(&client, 1, 2).await;
}

const RESTORE: &str = "/v1/account/restore";

/// An account after a restore that lost the entry of `d3`, a commit by it and
/// the removal of `d2`, which names that commit. `acc` has all of it.
struct Lost {
    env: Env,
    acc: Account,
    d2: [u8; 16],
    d3: [u8; 16],
    entries: Vec<Value>,
}

impl Lost {
    /// `more` commits after the one the removal names.
    async fn new(more: usize) -> Option<Lost> {
        let env = Env::start().await;
        if !(env.has(Cap::Control) && env.has(Cap::PlaceholderSigs)) {
            return None;
        }
        let (mut acc, first) = Account::create(&env).await;
        let me = acc.device;
        let d2 = acc.add_device(&first).await;
        let backup = env.backup().await;
        let d3 = acc.add_device(&first).await;
        (acc.personal.device, acc.personal.chain_seq) = (d3, 2);
        acc.personal.push_new_items(&first, 1, 1).await;
        let payload = Value::map([(1, b(&d2)), (2, acc.vault_heads())]);
        let removal = acc.entry("device_revoke", payload, Some(&me));
        for n in 0..more {
            acc.personal.push_new_items(&first, 1, 2 + n as u8).await;
        }
        let entries = vec![acc.chain[2].clone(), removal];
        env.restore(backup).await;
        Some(Lost {
            env,
            acc,
            d2,
            d3,
            entries,
        })
    }
    async fn restore(&self, c: &Client, entries: &[Value]) -> crate::harness::Resp {
        let body = Value::map([(1, Value::Array(entries.to_vec()))]);
        c.post_v(RESTORE, &body).await
    }
    /// `device` proves its key against the entries the server has kept.
    async fn prove(&self, device: &[u8; 16]) -> crate::harness::Resp {
        let c = self.env.client();
        let ch = c
            .post_v(
                "/v1/auth/identity-challenge",
                &Value::map([(1, b(&self.acc.id))]),
            )
            .await
            .ok("AuthChallengeResponse");
        let nonce = ch.get(1).cloned().unwrap();
        let sig = b(&crate::fixtures::sig(device));
        let req = Value::map([(1, b(device)), (2, nonce), (3, sig)]);
        c.post_v("/v1/auth/device", &req).await
    }
    async fn proven(&self, device: &[u8; 16]) -> Client {
        let v = self.prove(device).await.ok("AuthDeviceResponse");
        assert_eq!(v.get(2), Some(&u(300)));
        let token = v.get(1).and_then(Value::as_bytes).unwrap();
        self.env.client().with_token(token)
    }
    async fn session(&self) -> Client {
        let token = login(&self.env, &self.acc.device).await;
        self.env.client().with_token(&token)
    }
}

/// The only device that has the commits is one the server lost, and its entry
/// cannot go alone. It proves its key against the entries it uploaded, gets an
/// enrolment token and brings all of it back (ADR 0798).
#[tokio::test]
async fn a_device_in_kept_entries_brings_its_commits_back() {
    let Some(l) = Lost::new(0).await else {
        return crate::harness::skip(Cap::Control);
    };
    let nobody = l.env.client();
    l.prove(&l.d3).await.err("BadSignature");
    l.restore(&nobody, &l.entries).await.err("Restoring");
    // Still unknown to every other endpoint.
    let ask = Value::map([(1, b(&l.d3))]);
    nobody
        .post_v("/v1/auth/challenge", &ask)
        .await
        .err("UnknownDevice");
    // Neither the device that is removed there nor a stranger.
    l.prove(&l.d2).await.err("BadSignature");
    l.prove(&[7; 16]).await.err("BadSignature");
    let c = l.proven(&l.d3).await;
    c.get("/v1/account").await.err("Unauthorized");
    l.restore(&c, &l.entries).await.err("Restoring");
    upload(&c, &l.acc, 1).await.err("Restoring");
    l.restore(&c, &l.entries).await.ok("ChainAppendResponse");
    // Spent, and the device is one of the account now.
    l.restore(&c, &l.entries).await.err("Unauthorized");
    l.prove(&l.d3).await.err("BadSignature");
    let d3 = l.env.client().with_token(&login(&l.env, &l.d3).await);
    assert_eq!(crate::rekey_restore::head_seq(&d3).await, 3);
}

/// The proof counts only as long as the chain is the one the entries follow:
/// a device removed meanwhile gets nowhere with it.
#[tokio::test]
async fn a_proof_ends_when_the_chain_changes() {
    let Some(l) = Lost::new(0).await else {
        return crate::harness::skip(Cap::Control);
    };
    l.restore(&l.env.client(), &l.entries)
        .await
        .err("Restoring");
    let c = l.proven(&l.d3).await;
    let first = l.session().await;
    let mut now = l.acc.clone();
    now.chain.truncate(2);
    let payload = Value::map([(1, u(0)), (2, u(0))]);
    let other = now.entry("security_state", payload, Some(&l.acc.device));
    first
        .post_v("/v1/account/chain", &Value::map([(1, other)]))
        .await
        .ok("ChainAppendResponse");
    upload(&c, &l.acc, 1).await.err("Unauthorized");
    l.prove(&l.d3).await.err("BadSignature");
}

/// An entry signed by the identity key alone lets nobody in without a token
/// (ADR 0740), also not here. A device a known one has let in before it can
/// prove itself and bring it back.
#[tokio::test]
async fn a_kept_chain_ends_before_a_recovery_device() {
    let Some(l) = Lost::new(0).await else {
        return crate::harness::skip(Cap::Control);
    };
    let mut acc = l.acc.clone();
    acc.chain.truncate(3);
    let d4 = [4; 16];
    let cert = crate::fixtures::cert(&d4, "kit");
    acc.chain.push(acc.entry("device_add_recovery", cert, None));
    let nobody = l.env.client();
    l.restore(&nobody, &acc.chain[2..]).await.err("Forbidden");
    l.prove(&d4).await.err("BadSignature");
    let c = l.proven(&l.d3).await;
    l.restore(&c, &acc.chain[2..])
        .await
        .ok("ChainAppendResponse");
    login(&l.env, &d4).await;
}

/// Commits and entries stay kept for an hour, not longer.
#[tokio::test]
async fn what_is_kept_goes_after_an_hour() {
    let Some(l) = Lost::new(0).await else {
        return crate::harness::skip(Cap::Control);
    };
    l.env.freeze_clock().await;
    let nobody = l.env.client();
    l.restore(&nobody, &l.entries).await.err("Restoring");
    upload(&l.session().await, &l.acc, 1).await.err("Restoring");
    l.env.advance_clock(3601).await;
    l.prove(&l.d3).await.err("BadSignature");
    // The commits are gone as well.
    l.restore(&nobody, &l.entries).await.err("Restoring");
    upload(&l.session().await, &l.acc, 1).await.err("Restoring");
    l.env.advance_clock(3600).await;
    l.proven(&l.d3).await;
    l.restore(&nobody, &l.entries)
        .await
        .ok("ChainAppendResponse");
}

/// Kept commits need room like any other, when they are kept and when they
/// become part of the vault.
#[tokio::test]
async fn kept_commits_count_against_the_quota() {
    let Some(l) = Lost::new(0).await else {
        return crate::harness::skip(Cap::Control);
    };
    let c = l.session().await;
    l.env.quota(&l.acc.id, 0).await;
    upload(&c, &l.acc, 1).await.err("QuotaExceeded");
    l.env.quota(&l.acc.id, 1 << 30).await;
    // The refused one was not kept.
    l.restore(&c, &l.entries).await.err("Restoring");
    upload(&c, &l.acc, 1).await.err("Restoring");
    l.env.quota(&l.acc.id, 0).await;
    l.restore(&c, &l.entries).await.err("QuotaExceeded");
    assert_eq!(crate::rekey_restore::head_seq(&c).await, 1);
    l.env.quota(&l.acc.id, 1 << 30).await;
    l.restore(&c, &l.entries).await.ok("ChainAppendResponse");
}

/// A commit without a signature or of another account is not even kept.
#[tokio::test]
async fn only_commits_of_the_account_are_kept() {
    let Some(l) = Lost::new(0).await else {
        return crate::harness::skip(Cap::Control);
    };
    let c = l.session().await;
    let path = commits_path(&l.acc);
    let zero = crate::fixtures::zero_signed(&l.acc.personal.commits[1]);
    let body = VaultModel::push_body(&zero, &l.acc.personal.records[1]);
    c.post_v(&path, &body).await.err("BadSignature");
    let mut other = l.acc.personal.clone();
    other.commits.truncate(1);
    other.counter = 0;
    other.hash = content_hash(&other.commits[0]);
    other.state.clear();
    other.account = [6; 16];
    let r = crate::fixtures::record(&other.id, &[9; 16], 1, None, 0, 1);
    let foreign = other.next(std::slice::from_ref(&r), &[]);
    let body = VaultModel::push_body(&foreign, &[r]);
    c.post_v(&path, &body).await.err("BadSignature");
}

/// The entries bring in the commits up to the heads they name and no more:
/// what follows is uploaded again and checked as always.
#[tokio::test]
async fn only_the_named_commits_come_with_the_entries() {
    let Some(l) = Lost::new(1).await else {
        return crate::harness::skip(Cap::Control);
    };
    let c = l.session().await;
    upload(&c, &l.acc, 1).await.err("Restoring");
    upload(&c, &l.acc, 2).await.err("Restoring");
    l.restore(&c, &l.entries).await.ok("ChainAppendResponse");
    let v = c.get("/v1/account").await.ok("AccountResponse");
    let vaults = v.get(3).and_then(Value::as_array).unwrap();
    assert_eq!(vaults[1].get(3), Some(&personal_at(&l.acc, 1)));
    upload(&c, &l.acc, 2).await.ok("CommitPushResponse");
}
