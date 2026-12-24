// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `PUT /v1/account/rekey` (atomic, replay rule) and
//! `POST /v1/account/restore` (server behind).

use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::util::h;

use crate::fixtures::{
    Account, Ids, b, filler, hexs, key_env, login, pw_env, rec_env, sealed_to, u, zero_signed,
};
use crate::harness::{Cap, Client, Env};
use crate::require;
use crate::sample::{Sample, vb};

/// A rotation of `acc` keeping `remaining` (sorted), signed by the first
/// device. Returns the request and the two entries.
pub fn rekey_request(
    acc: &Account,
    remaining: &[[u8; 16]],
    k_auth: [u8; 32],
) -> (Value, Value, Value) {
    let pw = pw_env(&acc.id, 2);
    let key = key_env(&acc.id, acc.epoch + 1);
    rekey_request_with(acc, remaining, k_auth, pw, key, &acc.id)
}

/// Like [`rekey_request`] with these envelopes (named by their hashes in
/// `identity_rotate`) and `rotate_account` as the account of
/// `identity_rotate`.
pub fn rekey_request_with(
    acc: &Account,
    remaining: &[[u8; 16]],
    k_auth: [u8; 32],
    pw: Value,
    key: Value,
    rotate_account: &[u8; 16],
) -> (Value, Value, Value) {
    let me = acc.device;
    let mut model = acc.clone();
    let begin = model.entry(
        "rotation_begin",
        Value::map([
            (1, u(acc.epoch + 1)),
            (2, Value::Array(remaining.iter().map(|d| b(d)).collect())),
            (3, acc.vault_heads()),
        ]),
        Some(&me),
    );
    model.chain.push(begin.clone());
    model.id = *rotate_account;
    let rotate = model.entry(
        "identity_rotate",
        Value::map([
            (1, b(&filler(2689, b"ik-new"))),
            (2, b(&filler(1665, b"ik-kem-new"))),
            (3, b(&h(&encode(&pw)))),
            (4, b(&h(&encode(&key)))),
            (5, u(acc.epoch + 1)),
            (6, b(&filler(32, b"vault-root-new"))),
        ]),
        Some(&me),
    );
    let grants: Vec<Value> = remaining
        .iter()
        .filter(|d| **d != me)
        .map(|d| Value::map([(1, b(d)), (2, sealed_to(d))]))
        .collect();
    let req = Value::map([
        (1, begin.clone()),
        (2, rotate.clone()),
        (3, pw),
        (4, key),
        (5, b(&k_auth)),
        (6, Value::Array(grants)),
    ]);
    (req, begin, rotate)
}

pub async fn head_seq(client: &Client) -> u64 {
    let v = client.get("/v1/account").await.ok("AccountResponse");
    v.get(2)
        .and_then(|h| h.at(0))
        .and_then(Value::as_uint)
        .unwrap()
}

#[tokio::test]
async fn rekey_is_atomic_and_replays_identically() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let d2 = acc.add_device(&client).await;
    let d3 = acc.add_device(&client).await;
    let c2 = env.client().with_token(&login(&env, &d2).await);
    let c3 = env.client().with_token(&login(&env, &d3).await);
    let mut remaining = vec![me, d2];
    remaining.sort();
    let new_k = Ids::new().key();
    let (req, begin, rotate) = rekey_request(&acc, &remaining, new_k);
    let raw = encode(&req);
    let before = head_seq(&client).await;
    client.put("/v1/account/rekey", &raw).await.ok_empty();
    assert_eq!(head_seq(&client).await, before + 2, "both entries appended");
    // Replay of the identical bytes: 200 {} and no change.
    client.put("/v1/account/rekey", &raw).await.ok_empty();
    assert_eq!(head_seq(&client).await, before + 2);
    // Any difference, even only k_auth: ChainConflict, no change.
    let mut other = req.clone();
    if let Value::Map(e) = &mut other {
        e[4].1 = b(&[0x42; 32]);
    }
    client
        .put_v("/v1/account/rekey", &other)
        .await
        .err("ChainConflict");
    assert_eq!(head_seq(&client).await, before + 2);
    // The excluded device is out; the remaining one has its grant.
    c3.get("/v1/account").await.err("DeviceRevoked");
    let g = c2.get("/v1/account/grants").await.ok("GrantsResponse");
    let grant = g.get(1).unwrap();
    assert_eq!(grant.get(1).and_then(Value::as_uint), Some(1));
    assert_eq!(grant.get(2), Some(&sealed_to(&d2)));
    let mine = client.get("/v1/account/grants").await;
    assert_eq!(
        mine.body,
        vb("GrantsResponse", "none"),
        "the signer gets no grant"
    );
    // Bootstrap serves the new envelopes.
    let boot = env
        .client()
        .get(&format!(
            "/v1/account/bootstrap?account_id={}",
            hexs(&acc.id)
        ))
        .await
        .ok("BootstrapResponse");
    assert_eq!(boot.get(2), req.get(3));
    assert_eq!(boot.get(3), req.get(4));
    // The new k_auth opens the kit login.
    env.client()
        .post_v(
            "/v1/auth/emergency-kit",
            &Value::map([(1, b(&acc.id)), (2, b(&new_k))]),
        )
        .await
        .ok("AuthEmergencyKitResponse");
    // rotation_end closes the rotation; the replay is still answered 200 {}.
    acc.chain.push(begin);
    acc.chain.push(rotate);
    acc.epoch = 1;
    let end = acc.entry("rotation_end", Value::map([(1, u(1))]), Some(&me));
    client
        .post_v("/v1/account/chain", &Value::map([(1, end)]))
        .await
        .ok("ChainAppendResponse");
    client.put("/v1/account/rekey", &raw).await.ok_empty();
    let audit = client.get("/v1/audit").await.ok("AuditResponse");
    let kinds: Vec<&str> = audit
        .get(1)
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|e| e.get(3).and_then(Value::as_text))
        .collect();
    assert!(kinds.contains(&"rekey"));
}

#[tokio::test]
async fn rekey_errors_change_nothing() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let d2 = acc.add_device(&client).await;
    let d3 = acc.add_device(&client).await;
    let mut remaining = vec![me, d2];
    remaining.sort();
    let before = head_seq(&client).await;
    let k = Ids::new().key();
    let (req, _, _) = rekey_request(&acc, &remaining, k);
    let set = |i: usize, v: Value| {
        let mut r = req.clone();
        if let Value::Map(e) = &mut r {
            e[i].1 = v;
        }
        r
    };
    // Grants: missing, for an excluded device, unsorted.
    client
        .put_v("/v1/account/rekey", &set(5, Value::Array(vec![])))
        .await
        .err("BadRequest");
    let excluded = Value::Array(vec![Value::map([(1, b(&d3)), (2, sealed_to(&d3))])]);
    client
        .put_v("/v1/account/rekey", &set(5, excluded))
        .await
        .err("BadRequest");
    // Key envelope of another epoch.
    client
        .put_v("/v1/account/rekey", &set(3, key_env(&acc.id, 7)))
        .await
        .err("BadRequest");
    // Zero signatures.
    client
        .put_v(
            "/v1/account/rekey",
            &set(0, zero_signed(req.get(1).unwrap())),
        )
        .await
        .err("BadSignature");
    // A signer that is not in remaining.
    let (bad, _, _) = rekey_request(&acc, &[d2], k);
    client
        .put_v("/v1/account/rekey", &bad)
        .await
        .err("BadSignature");
    assert_eq!(head_seq(&client).await, before, "nothing was appended");
    // Vault heads moved after the request was built: HeadsStale.
    acc.personal.push_new_items(&client, 1, 9).await;
    client
        .put_v("/v1/account/rekey", &req)
        .await
        .err("HeadsStale");
    assert_eq!(head_seq(&client).await, before);
    // A rotation_begin alone through the chain endpoint is refused.
    client
        .post_v(
            "/v1/account/chain",
            &Value::map([(1, req.get(1).cloned().unwrap())]),
        )
        .await
        .err("BadRequest");
}

/// The grants of a `RekeyRequest` carry `sealed-rekey-grant`: a sealed
/// `RekeyGrant` of 116 … 120 bytes (protocol.md §2.4, SCR-07 item 3), not
/// the generic `SealedTo` bound. Outside it the body fails its schema:
/// `400 BadRequest`, and nothing is appended; 116 bytes (the lower bound) are
/// accepted and served back unchanged as the remaining device's grant.
#[tokio::test]
async fn rekey_grants_carry_the_rekey_grant_bound() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let d2 = acc.add_device(&client).await;
    let c2 = env.client().with_token(&login(&env, &d2).await);
    let mut remaining = vec![me, d2];
    remaining.sort();
    let (req, _, _) = rekey_request(&acc, &remaining, Ids::new().key());
    let with_sealed = |len: usize| {
        let mut r = req.clone();
        let grant = Value::Array(vec![b(&filler(1665, b"kem")), b(&filler(len, b"grant"))]);
        if let Value::Map(e) = &mut r
            && let Value::Array(grants) = &mut e[5].1
            && let Value::Map(g) = &mut grants[0]
        {
            g[1].1 = grant.clone();
        }
        (r, grant)
    };
    let before = head_seq(&client).await;
    for len in [0, 15, 115, 121, 4096] {
        let (r, _) = with_sealed(len);
        client
            .put_v("/v1/account/rekey", &r)
            .await
            .err("BadRequest");
    }
    assert_eq!(head_seq(&client).await, before, "nothing appended");
    let (r, grant) = with_sealed(116);
    client.put_v("/v1/account/rekey", &r).await.ok_empty();
    let g = c2.get("/v1/account/grants").await.ok("GrantsResponse");
    assert_eq!(g.get(1).and_then(|s| s.get(2)), Some(&grant));
}

#[tokio::test]
async fn rekey_vectors() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    for id in ["entries-swapped", "not-adjacent", "epoch-mismatch"] {
        s.client
            .put("/v1/account/rekey", &vb("RekeyRequest", id))
            .await
            .err("BadRequest");
    }
    // The vector's vault heads are not this server's: HeadsStale.
    s.client
        .put("/v1/account/rekey", &vb("RekeyRequest", "basic"))
        .await
        .err("HeadsStale");
}

#[tokio::test]
async fn rekey_vector_only_signer_remains_at_seq_5() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.to_seq_4(&env).await;
    s.client
        .put(
            "/v1/account/rekey",
            &vb("RekeyRequest", "only-signer-remains"),
        )
        .await
        .err("HeadsStale");
}

#[tokio::test]
async fn restore_rule_vectors() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    let c = env.client();
    // Entries 2 and 4 do not link to each other: a request rule, 400
    // (api.md §2.6, SCR-03); nothing is applied.
    c.post(
        "/v1/account/restore",
        &vb("RestoreUploadRequest", "entries-not-consecutive"),
    )
    .await
    .err("BadRequest");
    assert_eq!(head_seq(&s.client).await, 1);
    // An upload that does not link to the head.
    c.post(
        "/v1/account/restore",
        &vb("RestoreUploadRequest", "no-envelopes"),
    )
    .await
    .err("ChainConflict");
    c.post(
        "/v1/account/restore",
        &vb("RestoreUploadRequest", "password-change"),
    )
    .await
    .ok("ChainAppendResponse");
    // A password envelope that no entry names.
    c.post(
        "/v1/account/restore",
        &vb("RestoreUploadRequest", "unnamed-envelope"),
    )
    .await
    .err("BadRequest");
    c.post(
        "/v1/account/restore",
        &vb("RestoreUploadRequest", "no-envelopes"),
    )
    .await
    .ok("ChainAppendResponse");
    let body = Value::map([(1, Value::Array(vec![s.full[4].clone()]))]);
    // Zero signatures.
    let zero = Value::map([(1, Value::Array(vec![zero_signed(&s.full[4])]))]);
    c.post_v("/v1/account/restore", &zero)
        .await
        .err("BadSignature");
    // Heads the server has not reached (ADR 0797).
    for c in [&c, &s.client] {
        c.post_v("/v1/account/restore", &body)
            .await
            .err("Restoring");
    }
    s.reach_heads(&env).await;
    c.post_v("/v1/account/restore", &body)
        .await
        .ok("ChainAppendResponse");
    for id in [
        "pair-split",
        "rotate-without-begin",
        "key-envelope-mismatch",
        "key-envelope-missing",
    ] {
        c.post("/v1/account/restore", &vb("RestoreUploadRequest", id))
            .await
            .err("BadRequest");
    }
    assert_eq!(head_seq(&s.client).await, 4);
    s.client
        .post(
            "/v1/account/restore",
            &vb("RestoreUploadRequest", "rotation-pair"),
        )
        .await
        .ok("ChainAppendResponse");
    assert_eq!(head_seq(&s.client).await, 7);
    // An unknown account.
    let unknown = Account::build();
    let e = unknown.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&unknown.device),
    );
    c.post_v(
        "/v1/account/restore",
        &Value::map([(1, Value::Array(vec![e]))]),
    )
    .await
    .err("NotFound");
}

#[tokio::test]
async fn restore_is_rate_limited() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.fault("error?code=RateLimited&count=1&path=/v1/account/restore")
        .await;
    env.client()
        .post(
            "/v1/account/restore",
            &vb("RestoreUploadRequest", "no-envelopes"),
        )
        .await
        .err("RateLimited");
}

/// A server restored from an older backup is behind: the client re-uploads
/// the missing chain entries with the envelopes they name, then sets the
/// verifiers again (protocol.md §6.9, ADR 0120, 0122).
#[tokio::test]
async fn server_behind_chain_is_repaired_by_restore_upload() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let backup = env.backup().await;
    // Password change and a new device after the backup.
    let pw = pw_env(&acc.id, 5);
    let new_k = Ids::new().key();
    let e = acc.entry(
        "pw_envelope_hash",
        Value::map([(1, b(&h(&encode(&pw))))]),
        Some(&acc.device.clone()),
    );
    let req = Value::map([(1, pw.clone()), (2, b(&new_k)), (3, e.clone())]);
    client.put_v("/v1/account/envelope", &req).await.ok_empty();
    acc.chain.push(e);
    let d2 = acc.add_device(&client).await;
    assert_eq!(head_seq(&client).await, 2);
    // Disaster: the server comes back from the backup.
    env.restore(backup).await;
    assert_eq!(head_seq(&client).await, 0, "server is behind");
    // The new device is unknown to the restored server.
    env.client()
        .post_v("/v1/auth/challenge", &Value::map([(1, b(&d2))]))
        .await
        .err("UnknownDevice");
    // Re-upload without a token; the pw envelope named by the entry is required.
    let upload = Value::map([(1, Value::Array(acc.chain[1..].to_vec()))]);
    env.client()
        .post_v("/v1/account/restore", &upload)
        .await
        .err("BadRequest");
    let upload = Value::map([(1, Value::Array(acc.chain[1..].to_vec())), (2, pw.clone())]);
    let v = env
        .client()
        .post_v("/v1/account/restore", &upload)
        .await
        .ok("ChainAppendResponse");
    assert_eq!(v.get(1).and_then(Value::as_uint), Some(2));
    // A second identical upload no longer links to the head.
    env.client()
        .post_v("/v1/account/restore", &upload)
        .await
        .err("ChainConflict");
    // Kit login stays closed (old and new k_auth) until the verifier is set.
    for k in [acc.k_auth, new_k] {
        env.client()
            .post_v(
                "/v1/auth/emergency-kit",
                &Value::map([(1, b(&acc.id)), (2, b(&k))]),
            )
            .await
            .err("BadCredentials");
    }
    let c2 = env.client().with_token(&login(&env, &d2).await);
    // A device that kept another branch names the envelope it opened: its
    // value would close the kit login for everybody (SCR-23).
    let verifiers = |k: &[u8; 32], env: &Value| Value::map([(1, b(k)), (3, b(&h(&encode(env))))]);
    c2.put_v("/v1/account/verifiers", &verifiers(&new_k, &pw))
        .await
        .ok_empty();
    let late = verifiers(&[9; 32], &pw_env(&acc.id, 9));
    c2.put_v("/v1/account/verifiers", &late)
        .await
        .err("ChainConflict");
    env.client()
        .post_v(
            "/v1/auth/emergency-kit",
            &Value::map([(1, b(&acc.id)), (2, b(&new_k))]),
        )
        .await
        .ok("AuthEmergencyKitResponse");
    let boot = env
        .client()
        .get(&format!(
            "/v1/account/bootstrap?account_id={}",
            hexs(&acc.id)
        ))
        .await
        .ok("BootstrapResponse");
    assert_eq!(boot.get(2), Some(&pw));
}

/// Login helpers for the verifier tests: emergency kit and identity login.
async fn kit_login(env: &Env, acc: &Account) -> u16 {
    let req = Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]);
    env.client()
        .post_v("/v1/auth/emergency-kit", &req)
        .await
        .status
}

async fn identity_login(env: &Env, acc: &Account, recovery_auth: [u8; 32]) -> u16 {
    let c = env.client();
    let n = c
        .post_v(
            "/v1/auth/identity-challenge",
            &Value::map([(1, b(&acc.id))]),
        )
        .await
        .ok("AuthChallengeResponse")
        .get(1)
        .cloned()
        .unwrap();
    let req = Value::map([
        (1, b(&acc.id)),
        (2, n),
        (3, b(&crate::fixtures::sig(b"ik"))),
        (4, b(&recovery_auth)),
    ]);
    c.post_v("/v1/auth/identity", &req).await.status
}

/// Verifiers after a restore upload (api.md §2.6, ADR 0122, SCR-03 item 12):
/// `pw_envelope_hash` deletes the k_auth verifier; `recovery_set` and
/// `recovery_revoke` delete the recovery_auth verifier and set the stored
/// recovery envelope to field 4 (none if absent); other uploads change
/// neither. The matching login answers `BadCredentials` until
/// `PUT /v1/account/verifiers`.
#[tokio::test]
async fn restore_deletes_exactly_the_matching_verifiers() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let ra = [5u8; 32];
    let restore = async |body: Value| {
        env.client()
            .post_v("/v1/account/restore", &body)
            .await
            .ok("ChainAppendResponse");
    };
    // A recovery code through the normal endpoint: both logins work.
    let rec1 = rec_env(&acc.id, 1);
    let e = acc.entry(
        "recovery_set",
        Value::map([(1, b(&h(&encode(&rec1))))]),
        Some(&me),
    );
    client
        .put_v(
            "/v1/account/recovery",
            &Value::map([(1, rec1), (2, e.clone()), (3, b(&ra))]),
        )
        .await
        .ok_empty();
    acc.chain.push(e);
    assert_eq!(kit_login(&env, &acc).await, 200);
    assert_eq!(identity_login(&env, &acc, ra).await, 200);
    // An upload without those types (security_state) changes neither.
    let e = acc.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&me),
    );
    restore(Value::map([(1, Value::Array(vec![e.clone()]))])).await;
    acc.chain.push(e);
    assert_eq!(kit_login(&env, &acc).await, 200);
    assert_eq!(identity_login(&env, &acc, ra).await, 200);
    // recovery_set with field 4: the recovery verifier goes, kit stays.
    let rec2 = rec_env(&acc.id, 2);
    let e = acc.entry(
        "recovery_set",
        Value::map([(1, b(&h(&encode(&rec2))))]),
        Some(&me),
    );
    restore(Value::map([
        (1, Value::Array(vec![e.clone()])),
        (4, rec2.clone()),
    ]))
    .await;
    acc.chain.push(e);
    assert_eq!(identity_login(&env, &acc, ra).await, 403);
    assert_eq!(kit_login(&env, &acc).await, 200);
    let aid = hexs(&acc.id);
    let boot = env
        .client()
        .get(&format!("/v1/account/bootstrap?account_id={aid}"))
        .await
        .ok("BootstrapResponse");
    assert_eq!(boot.get(5), Some(&rec2), "the stored envelope is field 4");
    let named = |env: &Value| Value::map([(2, b(&ra)), (4, b(&h(&encode(env))))]);
    client
        .put_v("/v1/account/verifiers", &named(&rec_env(&acc.id, 1)))
        .await
        .err("ChainConflict");
    client
        .put_v("/v1/account/verifiers", &named(&rec2))
        .await
        .ok_empty();
    assert_eq!(identity_login(&env, &acc, ra).await, 200);
    // pw_envelope_hash: the k_auth verifier goes, the recovery one stays.
    let pw = pw_env(&acc.id, 7);
    let e = acc.entry(
        "pw_envelope_hash",
        Value::map([(1, b(&h(&encode(&pw))))]),
        Some(&me),
    );
    restore(Value::map([(1, Value::Array(vec![e.clone()])), (2, pw)])).await;
    acc.chain.push(e);
    assert_eq!(kit_login(&env, &acc).await, 403);
    assert_eq!(identity_login(&env, &acc, ra).await, 200);
    // recovery_revoke: the envelope and the recovery verifier go.
    let e = acc.entry("recovery_revoke", Value::map([]), Some(&me));
    restore(Value::map([(1, Value::Array(vec![e.clone()]))])).await;
    acc.chain.push(e);
    assert_eq!(identity_login(&env, &acc, ra).await, 403);
    let boot = env
        .client()
        .get(&format!("/v1/account/bootstrap?account_id={aid}"))
        .await
        .ok("BootstrapResponse");
    assert_eq!(boot.get(5), Some(&Value::Null));
    // A new recovery verifier needs a valid recovery envelope.
    client
        .put_v("/v1/account/verifiers", &named(&rec2))
        .await
        .err("Forbidden");
}

/// SCR-14: `device_add_recovery` is signed by `IK_sig` alone, which a revoked
/// device keeps. So an upload that contains one needs a session of a device
/// active at the server's head, or an enroll token, which it spends.
#[tokio::test]
async fn a_recovery_entry_in_a_restore_needs_a_token() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let (_, stranger) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let revoked = env.client().with_token(&login(&env, &d2).await);
    let gone = acc.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, acc.vault_heads())]),
        Some(&acc.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, gone.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(gone);

    let helper = |acc: &Account| {
        acc.entry(
            "device_add_recovery",
            crate::fixtures::cert(&Ids::new().id(), "Helper"),
            None,
        )
    };
    let upload = |e: &Value| Value::map([(1, Value::Array(vec![e.clone()]))]);
    let path = "/v1/account/restore";
    let e = helper(&acc);
    env.client()
        .post_v(path, &upload(&e))
        .await
        .err("Forbidden");
    stranger.post_v(path, &upload(&e)).await.err("Forbidden");
    revoked.post_v(path, &upload(&e)).await.err("DeviceRevoked");
    env.client()
        .with_token(&[7; 32])
        .post_v(path, &upload(&e))
        .await
        .err("Unauthorized");
    // An active device puts its account's history back.
    client
        .post_v(path, &upload(&e))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(e);

    // The kit login: a refused upload keeps the token, an accepted one
    // spends it.
    let v = env
        .client()
        .post_v(
            "/v1/auth/emergency-kit",
            &Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]),
        )
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(v.get(1).and_then(Value::as_bytes).unwrap());
    let e = helper(&acc);
    let mut ahead = acc.clone();
    ahead.chain.push(e.clone());
    enroll
        .post_v(path, &upload(&helper(&ahead)))
        .await
        .err("ChainConflict");
    enroll
        .post_v(path, &upload(&e))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(e);
    enroll
        .post_v(path, &upload(&helper(&acc)))
        .await
        .err("Unauthorized");
}

/// Order of the restore checks (api.md §1.7, §2.6): more entries than the
/// page size is `TooLarge`; request rules (`BadRequest`) come before the
/// unknown account (`NotFound`), which comes before the link.
#[tokio::test]
async fn restore_checks_run_in_the_specified_order() {
    let config = pr_mock_server::Config {
        limits: pr_mock_server::domain::Limits {
            page: 2,
            ..pr_mock_server::domain::Limits::default()
        },
        ..pr_mock_server::Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (acc, _client) = Account::create(&env).await;
    let me = acc.device;
    let mut model = acc.clone();
    let mut entries = Vec::new();
    for i in 0..3 {
        let e = model.entry(
            "security_state",
            Value::map([(1, u(0)), (2, u(i))]),
            Some(&me),
        );
        model.chain.push(e.clone());
        entries.push(e);
    }
    let c = env.client();
    c.post_v(
        "/v1/account/restore",
        &Value::map([(1, Value::Array(entries.clone()))]),
    )
    .await
    .err("TooLarge");
    // An unknown account: an envelope no entry names is still BadRequest,
    // a well-formed upload NotFound.
    let ghost = Account::build();
    let e = ghost.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&ghost.device),
    );
    c.post_v(
        "/v1/account/restore",
        &Value::map([
            (1, Value::Array(vec![e.clone()])),
            (2, ghost.pw_env.clone()),
        ]),
    )
    .await
    .err("BadRequest");
    c.post_v(
        "/v1/account/restore",
        &Value::map([(1, Value::Array(vec![e]))]),
    )
    .await
    .err("NotFound");
    // Entries 1 and 3 do not link to each other: BadRequest, not the
    // ChainConflict of a stale first entry.
    c.post_v(
        "/v1/account/restore",
        &Value::map([(
            1,
            Value::Array(vec![entries[0].clone(), entries[2].clone()]),
        )]),
    )
    .await
    .err("BadRequest");
    // Within the page size and linked: applied.
    c.post_v(
        "/v1/account/restore",
        &Value::map([(1, Value::Array(entries[..2].to_vec()))]),
    )
    .await
    .ok("ChainAppendResponse");
}

/// Request rules of a rekey (api.md §1.7 step 6, §2.6): the envelopes are
/// the ones `identity_rotate` names, and entries and envelopes name one
/// account. Each request is consistent except for the rule it breaks; each
/// is `400` and appends nothing.
#[tokio::test]
async fn rekey_envelope_and_account_rules_are_bad_requests() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let before = head_seq(&client).await;
    let k = Ids::new().key();
    let me = [acc.device];
    let other = Ids::new().id();
    let next = acc.epoch + 1;
    let (good, _, _) = rekey_request(&acc, &me, k);
    // Envelopes that are not the ones identity_rotate names.
    for (i, env_v) in [(2usize, pw_env(&acc.id, 3)), (3, key_env(&other, next))] {
        let mut r = good.clone();
        if let Value::Map(e) = &mut r {
            e[i].1 = env_v;
        }
        client
            .put_v("/v1/account/rekey", &r)
            .await
            .err("BadRequest");
    }
    // Named correctly, but of another account; or an identity_rotate of
    // another account.
    let cases = [
        (pw_env(&other, 2), key_env(&acc.id, next), acc.id),
        (pw_env(&acc.id, 2), key_env(&other, next), acc.id),
        (pw_env(&acc.id, 2), key_env(&acc.id, next), other),
    ];
    for (pw, key, rotate_account) in cases {
        let (r, _, _) = rekey_request_with(&acc, &me, k, pw, key, &rotate_account);
        client
            .put_v("/v1/account/rekey", &r)
            .await
            .err("BadRequest");
    }
    assert_eq!(head_seq(&client).await, before, "nothing was appended");
    client.put_v("/v1/account/rekey", &good).await.ok_empty();
}

/// `remaining` of `rotation_begin` is sorted and unique (protocol.md §5.4,
/// a request rule): an unsorted or repeated list is `400` even when the
/// grants follow the same order.
#[tokio::test]
async fn rekey_with_unsorted_or_repeated_remaining_is_a_bad_request() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let d2 = acc.add_device(&client).await;
    let d3 = acc.add_device(&client).await;
    let before = head_seq(&client).await;
    let k = Ids::new().key();
    let mut sorted = vec![me, d2, d3];
    sorted.sort();
    let mut unsorted = sorted.clone();
    unsorted.reverse();
    let other = if d2 == me { d3 } else { d2 };
    let mut repeated = vec![me, other, other];
    repeated.sort();
    for remaining in [unsorted, repeated] {
        let (r, _, _) = rekey_request(&acc, &remaining, k);
        client
            .put_v("/v1/account/rekey", &r)
            .await
            .err("BadRequest");
    }
    assert_eq!(head_seq(&client).await, before, "nothing was appended");
}

/// Restore request rule (api.md §2.6): an envelope named by an uploaded
/// entry must be of the entries' account, else `400`, and nothing is
/// applied.
#[tokio::test]
async fn restore_envelope_of_another_account_is_a_bad_request() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let pw = pw_env(&Ids::new().id(), 5);
    let e = acc.entry(
        "pw_envelope_hash",
        Value::map([(1, b(&h(&encode(&pw))))]),
        Some(&acc.device.clone()),
    );
    let upload = Value::map([(1, Value::Array(vec![e])), (2, pw)]);
    env.client()
        .post_v("/v1/account/restore", &upload)
        .await
        .err("BadRequest");
    assert_eq!(head_seq(&client).await, 0, "nothing was applied");
}
