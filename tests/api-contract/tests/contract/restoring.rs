// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The restore phase of an account (protocol.md §6.9, SCR-18):
//! `POST /v1/account/reconcile` and what the server refuses until every
//! active device has stated its heads and the server holds them.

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
    v.get(1) == Some(&Value::Bool(true))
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
    // That was all: the phase ended with this commit.
    assert!(!reconcile(&second, &heads(&acc, 1, personal_at(&acc, 1))).await);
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
    assert!(!reconcile(&second, &own).await);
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
    // Still in the phase; an honest statement ends it for this account.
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
    assert!(!reconcile(&client, &good).await);
    client
        .put_v("/v1/account/envelope", &change)
        .await
        .ok_empty();
}
