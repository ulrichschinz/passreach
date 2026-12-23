// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Commit authors, revisions and KDF floors as the server checks them on
//! accept (protocol.md §6.7, api.md §2.7, SCR-03 F-05 item 11).

use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::util::h;

use crate::fixtures::{Account, Ids, VaultModel, b, content_hash, hexs, login, record, u};
use crate::harness::{Cap, Client, Env};
use crate::rekey_restore::{head_seq, rekey_request};
use crate::require;

fn commits_path(vault: &[u8; 16]) -> String {
    format!("/v1/vaults/{}/commits", hexs(vault))
}

/// Pushes the next commit of `model` with one new item, authored by
/// `device` at `chain_seq`, uploaded by `client`; returns the response and
/// the commit (the model is advanced only on success).
async fn push_as(
    client: &Client,
    model: &mut VaultModel,
    device: [u8; 16],
    chain_seq: u64,
    tag: u8,
) -> (crate::harness::Resp, Value) {
    let mut m = model.clone();
    m.device = device;
    m.chain_seq = chain_seq;
    let rec = record(&m.id, &Ids::new().id(), 1, None, 0, tag);
    let c = m.next(std::slice::from_ref(&rec), &[]);
    let r = client
        .post_v(
            &commits_path(&m.id),
            &VaultModel::push_body(&c, std::slice::from_ref(&rec)),
        )
        .await;
    if r.status == 200 {
        model.apply(c.clone(), vec![rec]);
    }
    (r, c)
}

/// `author_chain_seq` at most the server's chain head; the author active at
/// that seq; any active device of the account may be the author of a
/// commit another device uploads (re-uploads, protocol.md §6.9).
#[tokio::test]
async fn author_must_be_active_at_its_chain_seq_and_may_differ_from_the_uploader() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let mut pv = acc.personal.clone();
    // Beyond the chain head (seq 0): only kept, until entry 1 is here.
    let (r, _) = push_as(&client, &mut pv, me, 1, 1).await;
    r.err("Restoring");
    let d2 = acc.add_device(&client).await;
    // Device 2 was added at seq 1: not active at seq 0.
    let (r, _) = push_as(&client, &mut pv, d2, 0, 2).await;
    r.err("BadSignature");
    // A device that is not in the chain at all.
    let (r, _) = push_as(&client, &mut pv, Ids::new().id(), 1, 3).await;
    r.err("BadSignature");
    // Device 2 at seq 1, uploaded by device 1: accepted.
    let (r, _) = push_as(&client, &mut pv, d2, 1, 4).await;
    r.ok("CommitPushResponse");
    // Device 1 at seq 0 is still fine (active since genesis).
    let (r, _) = push_as(&client, &mut pv, me, 0, 5).await;
    r.ok("CommitPushResponse");
}

/// The author account of a commit is the vault's account (protocol.md
/// §6.7, api.md §2.7): a commit from the account's own active device that
/// names another `author_account_id` is `BadSignature`. Named mutation
/// found this check untested (F-05 critique round 3, M-A).
#[tokio::test]
async fn author_account_must_be_the_vaults_account() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    let foreign = ids.id();
    // A push to the personal vault, authored "by" another account.
    let mut pv = acc.personal.clone();
    pv.account = foreign;
    let (r, _) = push_as(&client, &mut pv, acc.device, 0, 1).await;
    r.err("BadSignature");
    // The same commit under the right account is accepted.
    let (r, _) = push_as(&client, &mut acc.personal, acc.device, 0, 1).await;
    r.ok("CommitPushResponse");
}

/// The same rule on `POST /v1/vaults`: a genesis commit naming another
/// `author_account_id` is `BadSignature` (protocol.md §6.7, api.md §2.7).
#[tokio::test]
async fn genesis_author_account_must_be_the_callers_account() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    let foreign = ids.id();
    let vid = ids.id();
    let v = VaultModel::genesis(vid, foreign, acc.device, Vec::new());
    let req = Value::map([
        (1, Value::text("shared")),
        (2, v.commits[0].clone()),
        (3, Value::Array(vec![])),
    ]);
    client.post_v("/v1/vaults", &req).await.err("BadSignature");
    let v = VaultModel::genesis(vid, acc.id, acc.device, Vec::new());
    let req = Value::map([
        (1, Value::text("shared")),
        (2, v.commits[0].clone()),
        (3, Value::Array(vec![])),
    ]);
    client.post_v("/v1/vaults", &req).await.ok_empty();
}

/// A device that became inactive writes only up to the cut-off its
/// `device_revoke` recorded for the vault; a vault without a cut-off in
/// that entry takes nothing more of it. A server restored from a backup
/// accepts the re-upload of a commit at the cut-off with the recorded
/// hash, and refuses another commit there (protocol.md §6.4 step 3, §6.7).
#[tokio::test]
async fn revoked_author_writes_only_up_to_its_cut_off() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let backup = env.backup().await;
    let mut pv = acc.personal.clone();
    let (r, c1) = push_as(&client, &mut pv, d2, 1, 1).await;
    r.ok("CommitPushResponse");
    acc.personal = pv.clone();
    // Revoke device 2; the cut-off of the personal vault is commit 1, the
    // account vault keeps none (its entry is dropped from vault_heads).
    let mut heads = acc.vault_heads();
    if let Value::Map(m) = &mut heads {
        m.retain(|(k, _)| k.as_bytes() == Some(&acc.personal.id[..]));
    }
    let revoke = acc.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, heads)]),
        Some(&acc.device.clone()),
    );
    // vault_heads must name every vault for the append (HeadsStale) ...
    client
        .post_v("/v1/account/chain", &Value::map([(1, revoke.clone())]))
        .await
        .err("HeadsStale");
    // ... but a restore upload may name fewer, if the removed device has
    // written nothing there.
    env.client()
        .post_v(
            "/v1/account/restore",
            &Value::map([(1, Value::Array(vec![revoke.clone()]))]),
        )
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(revoke.clone());
    // Beyond the cut-off, signed before the revocation: refused.
    let (r, _) = push_as(&client, &mut pv, d2, 1, 2).await;
    r.err("BadSignature");
    // Signed at the revocation seq: not active there.
    let (r, _) = push_as(&client, &mut pv, d2, 2, 3).await;
    r.err("BadSignature");
    // The account vault has no cut-off in that entry: nothing of device 2.
    let mut av = acc.account_vault.clone();
    let (r, _) = push_as(&client, &mut av, d2, 1, 4).await;
    r.err("BadSignature");
    // Server restored to before commit 1: the removal is refused until
    // commit 1 (the cut-off, with the recorded hash) is back from device 1.
    env.restore(backup).await;
    let body = Value::map([(1, Value::Array(vec![revoke]))]);
    client
        .post_v("/v1/account/restore", &body)
        .await
        .err("HeadsStale");
    let recs = acc.personal.records[1].clone();
    client
        .post_v(
            &commits_path(&acc.personal.id),
            &VaultModel::push_body(&c1, &recs),
        )
        .await
        .ok("CommitPushResponse");
    client
        .post_v("/v1/account/restore", &body)
        .await
        .ok("ChainAppendResponse");
    // With another commit 1 of device 2 the same removal is refused.
    env.restore(backup).await;
    let mut old = acc.personal.clone();
    old.counter = 0;
    old.hash = content_hash(&old.commits[0]);
    old.state.clear();
    old.commits.truncate(1);
    old.records.truncate(1);
    let (r, other) = push_as(&client, &mut old, d2, 1, 9).await;
    r.ok("CommitPushResponse");
    assert_ne!(content_hash(&other), content_hash(&c1));
    client
        .post_v("/v1/account/restore", &body)
        .await
        .err("HeadsStale");
}

/// An entry that ends a device is put back only if its vault heads lie in the
/// history the server has, with nothing by that device after them: otherwise
/// every client would refuse the vault for good (protocol.md §6.9, ADR 0777).
#[tokio::test]
async fn a_lost_removal_is_refused_once_the_vaults_went_on() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let d2 = acc.add_device(&client).await;
    let second = env.client().with_token(&login(&env, &d2).await);
    let backup = env.backup().await;
    // Lost: a commit of device 1, and the removal of device 2 after it.
    let mut lost = acc.clone();
    let (r, _) = push_as(&client, &mut lost.personal, me, 1, 1).await;
    r.ok("CommitPushResponse");
    let removal = |heads: Value| {
        let entry = acc.entry(
            "device_revoke",
            Value::map([(1, b(&d2)), (2, heads)]),
            Some(&me),
        );
        Value::map([(1, Value::Array(vec![entry]))])
    };
    let path = "/v1/account/restore";
    let (before, after) = (removal(acc.vault_heads()), removal(lost.vault_heads()));
    env.restore(backup).await;
    // The server has not reached the heads: nobody may put the entry back
    // without the commits, a device with a session neither (ADR 0797).
    env.client().post_v(path, &after).await.err("HeadsStale");
    client.post_v(path, &after).await.err("HeadsStale");
    // Another commit there.
    let mut pv = acc.personal.clone();
    push_as(&second, &mut pv, d2, 1, 2)
        .await
        .0
        .ok("CommitPushResponse");
    client.post_v(path, &after).await.err("HeadsStale");
    // The heads are in the history, but the removed device wrote after them.
    client.post_v(path, &before).await.err("HeadsStale");
    assert_eq!(head_seq(&client).await, 1);
    // Up to where it wrote the removal is taken.
    let mut now = acc.clone();
    now.personal = pv.clone();
    push_as(&client, &mut pv, me, 1, 3)
        .await
        .0
        .ok("CommitPushResponse");
    let last = removal(now.vault_heads());
    env.client()
        .post_v(path, &last)
        .await
        .ok("ChainAppendResponse");
}

/// A device left out of a rotation (`rotation_begin`) is cut off like a
/// revoked one, at the heads that entry recorded.
#[tokio::test]
async fn author_left_out_of_a_rotation_is_cut_off() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let (req, begin, rotate) = rekey_request(&acc, &[acc.device], Ids::new().key());
    client.put_v("/v1/account/rekey", &req).await.ok_empty();
    acc.chain.push(begin);
    acc.chain.push(rotate);
    let mut pv = acc.personal.clone();
    // Signed at seq 1 (before the rotation), beyond the cut-off (counter 0).
    let (r, _) = push_as(&client, &mut pv, d2, 1, 1).await;
    r.err("BadSignature");
    // Device 1 stays.
    let (r, _) = push_as(&client, &mut pv, acc.device, 3, 2).await;
    r.ok("CommitPushResponse");
}

/// Revisions (protocol.md §6.4 step 6, §6.7): an op of an item in the
/// state raises its revision; a new item may start at any revision >= 1; an
/// op never reuses an item id purged by a commit the server holds. All
/// `BadRequest`, after the author checks and before `state_root`.
#[tokio::test]
async fn revisions_rise_and_purged_ids_are_never_reused() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let path = commits_path(&acc.personal.id);
    let vid = acc.personal.id;
    let item = Ids::new().id();
    let push = async |acc: &mut Account, recs: Vec<Value>, purged: &[[u8; 16]]| {
        let c = acc.personal.next(&recs, purged);
        let r = client
            .post_v(&path, &VaultModel::push_body(&c, &recs))
            .await;
        if r.status == 200 {
            acc.personal.apply(c, recs);
        }
        r
    };
    // A new item at revision 7: any revision >= 1 is fine.
    push(&mut acc, vec![record(&vid, &item, 7, None, 0, 1)], &[])
        .await
        .ok("CommitPushResponse");
    // The same record again (same revision, same hash) does not raise the
    // revision: BadRequest from the raise rule alone, since the held
    // (item_id, revision) carries this very hash.
    push(&mut acc, vec![record(&vid, &item, 7, None, 0, 1)], &[])
        .await
        .err("BadRequest");
    // The same or a lower revision of an item in the state: BadRequest.
    for rev in [7, 3] {
        push(&mut acc, vec![record(&vid, &item, rev, Some(1), 0, 2)], &[])
            .await
            .err("BadRequest");
    }
    push(&mut acc, vec![record(&vid, &item, 8, Some(7), 0, 3)], &[])
        .await
        .ok("CommitPushResponse");
    // Purge it; then any op on that id is BadRequest, whatever revision.
    push(&mut acc, vec![], &[item])
        .await
        .ok("CommitPushResponse");
    for rev in [1, 9] {
        push(&mut acc, vec![record(&vid, &item, rev, None, 0, 4)], &[])
            .await
            .err("BadRequest");
    }
    // A wrong state_root with a revision error: the revision error wins.
    let mut bad = acc.personal.clone();
    bad.state.insert(Ids::new().id(), (1, [1; 32]));
    let rec = record(&vid, &item, 10, None, 0, 5);
    let c = bad.next(std::slice::from_ref(&rec), &[]);
    client
        .post_v(&path, &VaultModel::push_body(&c, &[rec]))
        .await
        .err("BadRequest");
    // Once the purging commit is past retention the server holds nothing
    // about the id, and accepts it (no state beyond what it holds).
    push(
        &mut acc,
        vec![record(&vid, &Ids::new().id(), 1, None, 0, 6)],
        &[],
    )
    .await
    .ok("CommitPushResponse");
    let head = acc.personal.counter;
    env.prune(&vid, head).await;
    push(&mut acc, vec![record(&vid, &item, 1, None, 0, 7)], &[])
        .await
        .ok("CommitPushResponse");
}

/// KDF floors are part of the closed schema (`KdfParams`): an envelope
/// below them, or above the ranges, is `BadRequest` (protocol.md §6.7).
#[tokio::test]
async fn envelopes_outside_the_kdf_ranges_are_bad_requests() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let with_kdf = |m: u64, t: u64| {
        let mut pw = crate::fixtures::pw_env(&acc.id, 2);
        if let Value::Array(a) = &mut pw {
            a[3] = Value::Array(vec![Value::text("argon2id-v13"), u(m), u(t), u(1)]);
        }
        pw
    };
    let envelope_request = |pw: Value| {
        let e = acc.entry(
            "pw_envelope_hash",
            Value::map([(1, b(&h(&encode(&pw))))]),
            Some(&acc.device),
        );
        Value::map([(1, pw), (2, b(&[3; 32])), (3, e)])
    };
    for (m, t) in [(65_535, 3), (131_072, 2), (262_145, 3), (131_072, 17)] {
        client
            .put_v("/v1/account/envelope", &envelope_request(with_kdf(m, t)))
            .await
            .err("BadRequest");
    }
    // At the floors and ceilings: accepted (the last one becomes current).
    let mut model = acc.clone();
    for (m, t) in [(65_536, 3), (262_144, 16)] {
        let pw = with_kdf(m, t);
        let e = model.entry(
            "pw_envelope_hash",
            Value::map([(1, b(&h(&encode(&pw))))]),
            Some(&acc.device),
        );
        client
            .put_v(
                "/v1/account/envelope",
                &Value::map([(1, pw), (2, b(&[3; 32])), (3, e.clone())]),
            )
            .await
            .ok_empty();
        model.chain.push(e);
    }
    // Account creation with a weak envelope.
    let mut fresh = Account::build();
    let invite = env.invite(None).await;
    if let Value::Array(a) = &mut fresh.pw_env {
        a[3] = Value::Array(vec![Value::text("argon2id-v13"), u(4096), u(3), u(1)]);
    }
    env.client()
        .post_v("/v1/accounts", &fresh.create_request(&invite))
        .await
        .err("BadRequest");
}
