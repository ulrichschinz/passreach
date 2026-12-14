// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Error cases of api.md §2 and ADR 0503 that the endpoint tests do not
//! reach: foreign-account data, author rules of vault genesis commits, the
//! compare-and-swap on the parent hash, genesis re-uploads and the vault
//! limits.

use pr_mock_server::Config;
use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::domain::Limits;
use pr_mock_server::util::h;

use crate::fixtures::{Account, Ids, VaultModel, b, hexs, pw_env, rec_env, record, record_sized};
use crate::harness::{Cap, Env};
use crate::rekey_restore::rekey_request;
use crate::require;

fn commits_path(vault: &[u8; 16]) -> String {
    format!("/v1/vaults/{}/commits", hexs(vault))
}

fn create_vault_request(v: &VaultModel) -> Value {
    Value::map([
        (1, Value::text("personal")),
        (2, v.commits[0].clone()),
        (3, Value::Array(v.records[0].clone())),
    ])
}

/// `HeadMoved` (errors.md): the CAS fails if `parent_hash` is not the head
/// hash, even when `counter` is right.
#[tokio::test]
async fn commit_with_the_right_counter_and_a_wrong_parent_is_head_moved() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    acc.personal.push_new_items(&client, 1, 1).await;
    let mut forked = acc.personal.clone();
    forked.hash = [0x77; 32];
    let rec = record(&acc.personal.id, &Ids::new().id(), 1, None, 0, 2);
    let c = forked.next(std::slice::from_ref(&rec), &[]);
    let path = commits_path(&acc.personal.id);
    client
        .post_v(
            &path,
            &VaultModel::push_body(&c, std::slice::from_ref(&rec)),
        )
        .await
        .err("HeadMoved");
    // The same records on the real head go through.
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &[rec]))
        .await
        .ok("CommitPushResponse");
}

#[tokio::test]
async fn push_to_an_unknown_vault_is_not_found() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let unknown = Ids::new().id();
    let mut model = acc.personal.clone();
    model.id = unknown;
    let rec = record(&unknown, &Ids::new().id(), 1, None, 0, 1);
    let c = model.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(&commits_path(&unknown), &VaultModel::push_body(&c, &[rec]))
        .await
        .err("NotFound");
    // A commit naming another vault than the path is a request rule,
    // checked first: BadRequest (api.md §2.7).
    let rec = record(&acc.personal.id, &Ids::new().id(), 1, None, 0, 1);
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(&commits_path(&unknown), &VaultModel::push_body(&c, &[rec]))
        .await
        .err("BadRequest");
}

/// A commit whose `author_account` is another account is `BadSignature`
/// (an author check, protocol.md §6.7, SCR-03), even in the caller's own
/// vault.
#[tokio::test]
async fn commit_by_an_author_of_another_account_is_bad_signature() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let (other, _) = Account::create(&env).await;
    let mut foreign = acc.personal.clone();
    foreign.account = other.id;
    foreign.device = other.device;
    let rec = record(&acc.personal.id, &Ids::new().id(), 1, None, 0, 1);
    let c = foreign.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(
            &commits_path(&acc.personal.id),
            &VaultModel::push_body(&c, &[rec]),
        )
        .await
        .err("BadSignature");
}

/// `POST /v1/accounts`: both vault genesis commits must name the account,
/// its first device and `author_chain_seq` 0: a request rule
/// (`create-account-genesis`), so `BadRequest` (api.md §1.7 step 6, SCR-03).
#[tokio::test]
async fn account_vault_genesis_must_be_by_the_first_device_of_the_account() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let mut ids = Ids::new();
    // Author account is another account.
    let mut acc = Account::build();
    acc.personal = VaultModel::genesis(acc.personal.id, ids.id(), acc.device, Vec::new());
    let invite = env.invite(None).await;
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&invite))
        .await
        .err("BadRequest");
    // Same account, but a device other than the first one.
    let mut acc = Account::build();
    acc.personal = VaultModel::genesis(acc.personal.id, acc.id, ids.id(), Vec::new());
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&invite))
        .await
        .err("BadRequest");
    // The account vault is checked the same way.
    let mut acc = Account::build();
    let recs = acc.account_vault.records[0].clone();
    acc.account_vault = VaultModel::genesis(acc.account_vault.id, acc.id, ids.id(), recs);
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&invite))
        .await
        .err("BadRequest");
    // author_chain_seq 1 although the chain is only the genesis entry.
    let mut acc = Account::build();
    let mut pv = VaultModel {
        chain_seq: 1,
        ..acc.personal.clone()
    };
    pv.commits.clear();
    pv.records.clear();
    acc.personal = VaultModel::genesis_at(pv, Vec::new());
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&invite))
        .await
        .err("BadRequest");
    // The vectors of the same two rules.
    for id in ["vault-genesis-chain-seq-1", "vault-genesis-other-device"] {
        let mut v = crate::sample::vv("CreateAccountRequest", id);
        if let Value::Map(e) = &mut v {
            e[0].1 = b(&invite);
        }
        env.client()
            .post_v("/v1/accounts", &v)
            .await
            .err("BadRequest");
    }
    // Nothing was created; the invitation is still unused.
    let acc = Account::build();
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&invite))
        .await
        .ok("CreateAccountResponse");
}

/// `PUT /v1/account/envelope`, `…/recovery` and `…/rekey` with entries or
/// envelopes of another account are `Forbidden`.
#[tokio::test]
async fn account_updates_with_data_of_another_account_are_forbidden() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let (other, _) = Account::create(&env).await;
    let k = Ids::new().key();
    // Envelope: entry and envelope of the other account, then only the
    // envelope.
    for (owner, env_owner) in [(&other, &other), (&acc, &other)] {
        let pw = pw_env(&env_owner.id, 2);
        let e = owner.entry(
            "pw_envelope_hash",
            Value::map([(1, b(&h(&encode(&pw))))]),
            Some(&owner.device),
        );
        let req = Value::map([(1, pw), (2, b(&k)), (3, e)]);
        client
            .put_v("/v1/account/envelope", &req)
            .await
            .err("Forbidden");
    }
    // Recovery: the same two cases.
    for (owner, env_owner) in [(&other, &other), (&acc, &other)] {
        let rec = rec_env(&env_owner.id, 1);
        let e = owner.entry(
            "recovery_set",
            Value::map([(1, b(&h(&encode(&rec))))]),
            Some(&owner.device),
        );
        let req = Value::map([(1, rec), (2, e), (3, b(&k))]);
        client
            .put_v("/v1/account/recovery", &req)
            .await
            .err("Forbidden");
    }
    // Rekey built on the other account.
    let (req, _, _) = rekey_request(&other, &[other.device], k);
    client
        .put_v("/v1/account/rekey", &req)
        .await
        .err("Forbidden");
    // Nothing changed: our own chain is still at genesis.
    let v = client.get("/v1/account").await.ok("AccountResponse");
    assert_eq!(
        v.get(2).and_then(|h| h.at(0)).and_then(Value::as_uint),
        Some(0)
    );
}

/// The genesis entry is never re-uploaded: `ChainConflict` through restore
/// (it cannot extend any head), `BadRequest` on `POST /v1/account/chain`
/// (it has its own endpoint, ADR 0503).
#[tokio::test]
async fn genesis_cannot_be_re_uploaded() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let body = Value::map([(1, Value::Array(vec![acc.chain[0].clone()]))]);
    env.client()
        .post_v("/v1/account/restore", &body)
        .await
        .err("ChainConflict");
    client
        .post_v(
            "/v1/account/chain",
            &Value::map([(1, acc.chain[0].clone())]),
        )
        .await
        .err("BadRequest");
}

/// `POST /v1/vaults` by a device that is not active in the account is
/// `BadSignature`.
#[tokio::test]
async fn vault_genesis_by_an_unknown_device_is_bad_signature() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    let v = VaultModel::genesis(ids.id(), acc.id, ids.id(), Vec::new());
    client
        .post_v("/v1/vaults", &create_vault_request(&v))
        .await
        .err("BadSignature");
}

/// `POST /v1/vaults` whose genesis commit with records exceeds the commit
/// limit (`ServerLimits` key 3) is `TooLarge`.
#[tokio::test]
async fn vault_genesis_over_the_commit_byte_limit_is_too_large() {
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
    let mut ids = Ids::new();
    let vid = ids.id();
    let recs = vec![record_sized(&vid, &ids.id(), 1, None, 0, 1, 32_768)];
    let v = VaultModel::genesis(vid, acc.id, acc.device, recs);
    client
        .post_v("/v1/vaults", &create_vault_request(&v))
        .await
        .err("TooLarge");
}

/// `ServerLimits` key 2 below 500: a push with more records than the
/// advertised limit is `TooLarge` (the schema bound of 500 is not reached).
#[tokio::test]
async fn push_over_a_lowered_record_limit_is_too_large() {
    let config = Config {
        limits: Limits {
            commit_records: 2,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (mut acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    let recs: Vec<Value> = (0..3)
        .map(|_| record(&acc.personal.id, &ids.id(), 1, None, 0, 1))
        .collect();
    let c = acc.personal.next(&recs, &[]);
    client
        .post_v(
            &commits_path(&acc.personal.id),
            &VaultModel::push_body(&c, &recs),
        )
        .await
        .err("TooLarge");
    acc.personal.push_new_items(&client, 2, 2).await;
}

/// An account has at most 1024 vaults (`AccountResponse` field 3).
#[tokio::test]
async fn the_1025th_vault_is_too_large() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    let mut last = None;
    for _ in 2..1024 {
        let v = VaultModel::genesis(ids.id(), acc.id, acc.device, Vec::new());
        let req = create_vault_request(&v);
        client.post_v("/v1/vaults", &req).await.ok_empty();
        last = Some(req);
    }
    let v = client.get("/v1/account").await.ok("AccountResponse");
    assert_eq!(
        v.get(3).and_then(Value::as_array).map(<[Value]>::len),
        Some(1024)
    );
    let v = VaultModel::genesis(ids.id(), acc.id, acc.device, Vec::new());
    client
        .post_v("/v1/vaults", &create_vault_request(&v))
        .await
        .err("TooLarge");
    // A retry of an existing vault is still accepted at the limit.
    client.post_v("/v1/vaults", &last.unwrap()).await.ok_empty();
}

/// A blob id is bound to its first upload: the same id with another size or
/// vault is `BadRequest` (api.md §2.8, SCR-03; was `Forbidden`).
#[tokio::test]
async fn blob_id_of_another_upload_is_a_bad_request() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let blob = Ids::new().id();
    let create = |vault: &[u8; 16], size: u64| {
        Value::map([(1, b(&blob)), (2, b(vault)), (3, Value::Uint(size))])
    };
    client
        .post_v("/v1/blobs", &create(&acc.personal.id, 4096))
        .await
        .ok("BlobCreateResponse");
    client
        .post_v("/v1/blobs", &create(&acc.personal.id, 4096))
        .await
        .ok("BlobCreateResponse");
    client
        .post_v("/v1/blobs", &create(&acc.personal.id, 4097))
        .await
        .err("BadRequest");
    client
        .post_v("/v1/blobs", &create(&acc.account_vault.id, 4096))
        .await
        .err("BadRequest");
    // Another account naming the same id for its own vault: also another
    // vault, BadRequest; for this account's vault: Forbidden (step 7).
    let (other, oc) = Account::create(&env).await;
    oc.post_v("/v1/blobs", &create(&other.personal.id, 4096))
        .await
        .err("BadRequest");
    oc.post_v("/v1/blobs", &create(&acc.personal.id, 4096))
        .await
        .err("Forbidden");
}

/// A vault holds at most 100 000 items, tombstones included (api.md §1.5,
/// §1.7; protocol.md §2.4; SCR-08). The default is not advertised; the mock
/// lowers it through `/mock/config?vault_items=` so that the boundary is
/// cheap to reach. A commit after which the state would hold more entries
/// is `413 TooLarge`, checked after `state_root` and before the quota;
/// replacing an item by a tombstone keeps its entry, a purge frees it.
#[tokio::test]
async fn vault_item_limit_counts_tombstones_and_frees_on_purge() {
    let config = Config {
        limits: Limits {
            vault_items: 3,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (mut acc, client) = Account::create(&env).await;
    let vid = acc.personal.id;
    let path = commits_path(&vid);
    let mut ids = Ids::new();
    let new_items = |ids: &mut Ids, n: usize, tag: u8| -> Vec<Value> {
        (0..n)
            .map(|_| record(&vid, &ids.id(), 1, None, 0, tag))
            .collect()
    };
    acc.personal.push_new_items(&client, 2, 1).await;
    // 2 + 2 > 3: TooLarge, nothing changes.
    let recs = new_items(&mut ids, 2, 2);
    let c = acc.personal.next(&recs, &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &recs))
        .await
        .err("TooLarge");
    // The order: a wrong state_root is reported first …
    let mut wrong = acc.personal.clone();
    wrong.state.insert([0x99; 16], (1, [0x99; 32]));
    let c = wrong.next(&recs, &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &recs))
        .await
        .err("StateRootMismatch");
    // … and the item limit before the quota.
    env.quota(&acc.id, 0).await;
    let c = acc.personal.next(&recs, &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &recs))
        .await
        .err("TooLarge");
    env.quota(&acc.id, 1 << 30).await;
    // Exactly at the limit: accepted.
    acc.personal.push_new_items(&client, 1, 3).await;
    assert_eq!(acc.personal.state.len(), 3);
    // A tombstone keeps the item's entry: accepted, still 3.
    let item = *acc.personal.state.keys().next().unwrap();
    let rev = acc.personal.state[&item].0;
    let tomb = record(&vid, &item, rev + 1, Some(rev), 1, 4);
    let c = acc.personal.next(std::slice::from_ref(&tomb), &[]);
    client
        .post_v(
            &path,
            &VaultModel::push_body(&c, std::slice::from_ref(&tomb)),
        )
        .await
        .ok("CommitPushResponse");
    acc.personal.apply(c, vec![tomb]);
    let recs = new_items(&mut ids, 1, 5);
    let c = acc.personal.next(&recs, &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &recs))
        .await
        .err("TooLarge");
    // A purge frees the entry: then one new item fits again.
    let c = acc.personal.next(&[], &[item]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &[]))
        .await
        .ok("CommitPushResponse");
    acc.personal.apply(c, vec![]);
    acc.personal.push_new_items(&client, 1, 6).await;
    assert_eq!(acc.personal.state.len(), 3);
}

/// The item limit also bounds a vault genesis: on `POST /v1/vaults` and in
/// account creation (api.md §1.7: "a commit (also a vault genesis)").
#[tokio::test]
async fn vault_item_limit_bounds_vault_genesis_commits() {
    let config = Config {
        limits: Limits {
            vault_items: 2,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    let genesis = |ids: &mut Ids, n: usize| {
        let vid = ids.id();
        let recs = (0..n)
            .map(|_| record(&vid, &ids.id(), 1, None, 0, 1))
            .collect();
        VaultModel::genesis(vid, acc.id, acc.device, recs)
    };
    let v = genesis(&mut ids, 3);
    client
        .post_v("/v1/vaults", &create_vault_request(&v))
        .await
        .err("TooLarge");
    let v = genesis(&mut ids, 2);
    client
        .post_v("/v1/vaults", &create_vault_request(&v))
        .await
        .ok_empty();
    // Account creation with an account vault genesis of three items.
    let mut other = Account::build();
    let avid = other.account_vault.id;
    let recs = (0..3)
        .map(|_| record(&avid, &ids.id(), 1, None, 0, 1))
        .collect();
    other.account_vault = VaultModel::genesis(avid, other.id, other.device, recs);
    let invite = env.invite(None).await;
    env.client()
        .post_v("/v1/accounts", &other.create_request(&invite))
        .await
        .err("TooLarge");
}
