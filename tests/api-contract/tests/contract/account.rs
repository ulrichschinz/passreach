// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Account endpoints: bootstrap, account, chain, envelope, verifiers,
//! recovery, grants, devices, audit.

use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::util::h;

use crate::fixtures::{Account, Ids, b, cert, content_hash, hexs, login, u, zero_signed};
use crate::harness::{Cap, Env};
use crate::require;
use crate::sample::{Sample, vb, vv};
use pr_mock_server::Config;
use pr_mock_server::domain::Limits;

#[tokio::test]
async fn bootstrap_and_chain_match_the_vectors() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    env.client()
        .post(
            "/v1/account/restore",
            &vb("RestoreUploadRequest", "password-change"),
        )
        .await
        .ok("ChainAppendResponse");
    let aid = hexs(&s.aid);
    let r = env
        .client()
        .get(&format!("/v1/account/bootstrap?account_id={aid}"))
        .await;
    r.ok("BootstrapResponse");
    assert_eq!(
        r.body,
        vb("BootstrapResponse", "basic"),
        "BootstrapResponse/basic"
    );
    // `after` at and beyond head_seq: an empty page with the current
    // envelopes and head_seq, not an error (api.md §2.4, SCR-03).
    for after in [2, 3, 1000] {
        let r = env
            .client()
            .get(&format!(
                "/v1/account/bootstrap?account_id={aid}&after={after}"
            ))
            .await;
        r.ok("BootstrapResponse");
        assert_eq!(
            r.body,
            vb("BootstrapResponse", "up-to-date"),
            "BootstrapResponse/up-to-date at after={after}"
        );
    }
    let r = s.client.get("/v1/account/chain?after=0").await;
    r.ok("ChainListResponse");
    assert_eq!(r.body, vb("ChainListResponse", "two-entries"));
    let r = s.client.get("/v1/account/chain?after=2").await;
    assert_eq!(r.body, vb("ChainListResponse", "up-to-date"));
    let r = s.client.get("/v1/account/chain?after=9").await;
    assert_eq!(
        r.body,
        vb("ChainListResponse", "up-to-date"),
        "after beyond the head: empty page"
    );
}

#[tokio::test]
async fn whole_sample_chain_through_restore_and_enroll() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.to_seq_4(&env).await;
    let c = env.client();
    s.client
        .post(
            "/v1/account/restore",
            &vb("RestoreUploadRequest", "rotation-pair"),
        )
        .await
        .ok("ChainAppendResponse");
    c.post(
        "/v1/account/restore",
        &vb("RestoreUploadRequest", "recovery-set"),
    )
    .await
    .ok("ChainAppendResponse");
    let aid = hexs(&s.aid);
    let r = c
        .get(&format!("/v1/account/bootstrap?account_id={aid}"))
        .await;
    r.ok("BootstrapResponse");
    assert_eq!(
        r.body,
        vb("BootstrapResponse", "with-recovery"),
        "BootstrapResponse/with-recovery"
    );
    // recovery_revoke (seq 9) as a normal append by device 1.
    s.client
        .post_v("/v1/account/chain", &Value::map([(1, s.full[9].clone())]))
        .await
        .ok("ChainAppendResponse");
    // The restore uploaded a new password envelope: kit login is closed
    // until an active device sets the verifier again (ADR 0122).
    let kit = vb("AuthEmergencyKitRequest", "basic");
    c.post("/v1/auth/emergency-kit", &kit)
        .await
        .err("BadCredentials");
    s.client
        .put(
            "/v1/account/verifiers",
            &vb("VerifierUpdateRequest", "k-auth"),
        )
        .await
        .ok_empty();
    let k_auth = vv("VerifierUpdateRequest", "k-auth")
        .get(1)
        .cloned()
        .unwrap();
    let kit = Value::map([(1, b(&s.aid)), (2, k_auth)]);
    let v = c
        .post_v("/v1/auth/emergency-kit", &kit)
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(v.get(1).and_then(Value::as_bytes).unwrap());
    let r = enroll
        .post("/v1/account/chain", &vb("ChainAppendRequest", "recovery"))
        .await;
    let v = r.ok("ChainAppendResponse");
    assert_eq!(v.get(1).and_then(Value::as_uint), Some(10));
    let r = s.client.get("/v1/account/chain").await;
    r.ok("ChainListResponse");
    assert_eq!(
        r.body,
        vb("ChainListResponse", "full-chain"),
        "ChainListResponse/full-chain"
    );
    // AccountResponse/basic up to the quota (the mock counts its own bytes).
    let acc = s.client.get("/v1/account").await.ok("AccountResponse");
    let want = vv("AccountResponse", "basic");
    assert_eq!(acc.get(1), want.get(1));
    assert_eq!(acc.get(2), want.get(2), "chain head [10, H(entry 10)]");
}

#[tokio::test]
async fn bootstrap_errors() {
    let env = Env::start().await;
    let c = env.client();
    let unknown = hexs(&Ids::new().id());
    c.get(&format!("/v1/account/bootstrap?account_id={unknown}"))
        .await
        .err("NotFound");
    c.get("/v1/account/bootstrap").await.err("BadRequest");
    if env.has(Cap::Control) {
        env.fault("error?code=RateLimited&count=1&path=/v1/account/bootstrap")
            .await;
        c.get(&format!("/v1/account/bootstrap?account_id={unknown}"))
            .await
            .err("RateLimited");
    }
    if env.has(Cap::Control) && env.has(Cap::PlaceholderSigs) {
        // After the head: not an error any more (SCR-03), an empty page.
        let (acc, _) = Account::create(&env).await;
        let v = c
            .get(&format!(
                "/v1/account/bootstrap?account_id={}&after=0",
                hexs(&acc.id)
            ))
            .await
            .ok("BootstrapResponse");
        assert_eq!(
            v.get(1).and_then(Value::as_array).map(<[Value]>::len),
            Some(0)
        );
        assert_eq!(v.get(4).and_then(Value::as_uint), Some(0));
        assert_eq!(v.get(2), Some(&acc.pw_env));
        assert_eq!(v.get(3), Some(&acc.key_env));
    }
}

/// Paging of chain and bootstrap at the page size: page boundaries,
/// `after` at the head, ascending order without gaps.
#[tokio::test]
async fn chain_paging_boundaries() {
    let config = Config {
        limits: Limits {
            page: 5,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let page = env.limit(8);
    let (mut acc, client) = Account::create(&env).await;
    // genesis + 2 pages + 1: 2 * page + 2 entries.
    for _ in 0..(2 * page + 1) {
        let e = acc.entry(
            "security_state",
            Value::map([(1, u(0)), (2, u(0))]),
            Some(&acc.device.clone()),
        );
        client
            .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
            .await
            .ok("ChainAppendResponse");
        acc.chain.push(e);
    }
    let head = acc.chain.len() as u64 - 1;
    let mut got = Vec::new();
    let mut after: Option<u64> = None;
    loop {
        let path = match after {
            Some(a) => format!("/v1/account/chain?after={a}"),
            None => "/v1/account/chain".to_owned(),
        };
        let v = client.get(&path).await.ok("ChainListResponse");
        let entries = v.get(1).and_then(Value::as_array).unwrap().to_vec();
        assert!(entries.len() as u64 <= page);
        assert_eq!(
            v.get(2).and_then(|h| h.at(0)).and_then(Value::as_uint),
            Some(head)
        );
        if entries.is_empty() {
            break;
        }
        got.extend(entries);
        after = Some(got.len() as u64 - 1);
    }
    assert_eq!(got, acc.chain, "pages concatenate to the whole chain");
    // Bootstrap pages the same way until head_seq.
    let aid = hexs(&acc.id);
    let mut boot = Vec::new();
    let mut after: Option<u64> = None;
    loop {
        let path = match after {
            Some(a) => format!("/v1/account/bootstrap?account_id={aid}&after={a}"),
            None => format!("/v1/account/bootstrap?account_id={aid}"),
        };
        let v = env.client().get(&path).await.ok("BootstrapResponse");
        let entries = v.get(1).and_then(Value::as_array).unwrap().to_vec();
        assert!(!entries.is_empty() && entries.len() as u64 <= page);
        boot.extend(entries);
        if boot.len() as u64 - 1 == v.get(4).and_then(Value::as_uint).unwrap() {
            break;
        }
        after = Some(boot.len() as u64 - 1);
    }
    assert_eq!(boot, acc.chain);
}

#[tokio::test]
async fn chain_append_errors() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    // The same entry again: seq is taken.
    s.client
        .post("/v1/account/chain", &vb("ChainAppendRequest", "device-add"))
        .await
        .err("ChainConflict");
    // device_revoke (vector) whose vault heads are not the current ones.
    env.client()
        .post(
            "/v1/account/restore",
            &vb("RestoreUploadRequest", "password-change"),
        )
        .await
        .ok("ChainAppendResponse");
    env.client()
        .post(
            "/v1/account/restore",
            &vb("RestoreUploadRequest", "no-envelopes"),
        )
        .await
        .ok("ChainAppendResponse");
    s.client
        .post_v("/v1/account/chain", &Value::map([(1, s.full[4].clone())]))
        .await
        .err("HeadsStale");
    // A zero signature.
    s.client
        .post_v(
            "/v1/account/chain",
            &Value::map([(1, zero_signed(&s.full[4]))]),
        )
        .await
        .err("BadSignature");
    // Entry types that have their own endpoint.
    s.client
        .post_v("/v1/account/chain", &Value::map([(1, s.full[5].clone())]))
        .await
        .err("BadRequest");
}

#[tokio::test]
async fn chain_signing_rules_are_enforced() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    // A signer that is not a device of the account.
    let stranger = Ids::new().id();
    let e = acc.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&stranger),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("BadSignature");
    // Adding an existing device id again.
    let e = acc.entry("device_add", cert(&me, "Again"), Some(&me));
    client
        .post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("BadSignature");
    // rotation_end without a rotation.
    let e = acc.entry("rotation_end", Value::map([(1, u(0))]), Some(&me));
    client
        .post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("BadSignature");
    // A revoked device signs nothing any more.
    let d2 = acc.add_device(&client).await;
    let c2 = env.client().with_token(&login(&env, &d2).await);
    let e = acc.entry(
        "device_revoke",
        Value::map([(1, b(&me)), (2, acc.vault_heads())]),
        Some(&d2),
    );
    c2.post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(e);
    let e = acc.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&me),
    );
    c2.post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("BadSignature");
    // device_revoke naming a device that is already revoked.
    let e = acc.entry(
        "device_revoke",
        Value::map([(1, b(&me)), (2, acc.vault_heads())]),
        Some(&d2),
    );
    c2.post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("BadSignature");
    // An entry of another account.
    let other = Account::build();
    let e = other.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&other.device),
    );
    c2.post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("Forbidden");
}

/// `device_rename` (SCR-10): the active signer renames itself, `GET
/// /v1/devices` shows the new name; another device cannot relabel it.
#[tokio::test]
async fn device_rename() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let me = acc.device;
    let d2 = acc.add_device(&client).await;
    let c2 = env.client().with_token(&login(&env, &d2).await);
    let rename =
        |id: &[u8; 16], name: &str| Value::map([(1, b(id)), (2, Value::Text(name.to_owned()))]);
    let names = |v: Value| -> Vec<(Vec<u8>, String)> {
        let list = v.get(1).and_then(Value::as_array).unwrap();
        list.iter()
            .map(|d| {
                (
                    d.get(1).and_then(Value::as_bytes).unwrap().to_vec(),
                    d.get(2).and_then(Value::as_text).unwrap().to_owned(),
                )
            })
            .collect()
    };
    let before = names(client.get("/v1/devices").await.ok("DevicesResponse"));
    let e = acc.entry("device_rename", rename(&d2, "Work laptop"), Some(&d2));
    c2.post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(e);
    let after = names(client.get("/v1/devices").await.ok("DevicesResponse"));
    for ((id, old), (id2, new)) in before.iter().zip(&after) {
        assert_eq!(id, id2);
        if *id == d2 {
            assert_eq!(new, "Work laptop");
        } else {
            assert_eq!(new, old, "the other device keeps its name");
        }
    }
    // Another device's id is a request rule (`chain-rename-self`), the name
    // bounds are the CDDL's, its characters rule `device-name-text`.
    for payload in [
        rename(&d2, "decoy"),
        rename(&me, ""),
        rename(&me, &"x".repeat(65)),
        rename(&me, "x\n00000000  Phone"),
        rename(&me, "x\u{1b}[2K"),
        rename(&me, "x\u{202e}"),
    ] {
        let e = acc.entry("device_rename", payload, Some(&me));
        client
            .post_v("/v1/account/chain", &Value::map([(1, e)]))
            .await
            .err("BadRequest");
    }
    // A revoked device renames nothing.
    let e = acc.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, acc.vault_heads())]),
        Some(&me),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(e);
    let e = acc.entry("device_rename", rename(&d2, "ghost"), Some(&d2));
    client
        .post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("BadSignature");
}

#[tokio::test]
async fn chain_limit_is_too_large() {
    let config = Config {
        limits: Limits {
            chain_entries: 3,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (mut acc, client) = Account::create(&env).await;
    for _ in 0..2 {
        let e = acc.entry(
            "security_state",
            Value::map([(1, u(0)), (2, u(0))]),
            Some(&acc.device.clone()),
        );
        client
            .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
            .await
            .ok("ChainAppendResponse");
        acc.chain.push(e);
    }
    let e = acc.entry(
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&acc.device.clone()),
    );
    // Order (protocol.md §5.4): the link comes before the chain limit, so an
    // entry that does not extend the head is ChainConflict even on a full
    // chain; one that does is TooLarge.
    let stale = acc.entry_at(
        2,
        "security_state",
        Value::map([(1, u(0)), (2, u(1))]),
        Some(&acc.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, stale)]))
        .await
        .err("ChainConflict");
    client
        .post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("TooLarge");
}

/// The order of api.md §1.7 and protocol.md §5.4 on `POST /v1/account/chain`:
/// authentication (step 4) before the body (step 5); request rules (step 6)
/// before authorization (step 7); the link before the signing rules before
/// `vault_heads` currency (step 8).
#[tokio::test]
async fn chain_append_checks_run_in_the_specified_order() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let (other, _) = Account::create(&env).await;
    // No token and a body that is not CBOR: 401, not 400.
    env.client()
        .post("/v1/account/chain", b"not cbor")
        .await
        .err("Unauthorized");
    client
        .post("/v1/account/chain", b"not cbor")
        .await
        .err("BadRequest");
    // A type with its own endpoint, of another account: 400 before 403.
    let foreign = other.entry(
        "pw_envelope_hash",
        Value::map([(1, b(&[1; 32]))]),
        Some(&other.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, foreign)]))
        .await
        .err("BadRequest");
    // ... and with an enroll token: still 400, before the token-kind 403.
    let kit = Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]);
    let v = env
        .client()
        .post_v("/v1/auth/emergency-kit", &kit)
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(v.get(1).and_then(Value::as_bytes).unwrap());
    let own_endpoint = acc.entry(
        "recovery_set",
        Value::map([(1, b(&[2; 32]))]),
        Some(&acc.device.clone()),
    );
    enroll
        .post_v("/v1/account/chain", &Value::map([(1, own_endpoint)]))
        .await
        .err("BadRequest");
    // Link before signing rules: a zero-signed entry on a stale seq is
    // ChainConflict; on the head it is BadSignature.
    let d2 = acc.add_device(&client).await;
    let stale = zero_signed(&acc.entry_at(
        1,
        "security_state",
        Value::map([(1, u(0)), (2, u(0))]),
        Some(&acc.device.clone()),
    ));
    client
        .post_v("/v1/account/chain", &Value::map([(1, stale)]))
        .await
        .err("ChainConflict");
    // Signing rules before vault_heads currency: revoking a device that is
    // not active, with stale heads, is BadSignature, not HeadsStale.
    let mut heads = acc.vault_heads();
    if let Value::Map(m) = &mut heads {
        m[0].1 = Value::Array(vec![u(7), b(&[7; 32])]);
    }
    let never = Ids::new().id();
    let revoke = acc.entry(
        "device_revoke",
        Value::map([(1, b(&never)), (2, heads.clone())]),
        Some(&acc.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, revoke)]))
        .await
        .err("BadSignature");
    // An active target with stale heads: HeadsStale.
    let revoke = acc.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, heads)]),
        Some(&acc.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, revoke)]))
        .await
        .err("HeadsStale");
}

#[tokio::test]
async fn envelope_update_from_the_vector() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    s.client
        .put(
            "/v1/account/envelope",
            &vb("EnvelopeUpdateRequest", "wrong-entry-type"),
        )
        .await
        .err("BadRequest");
    s.client
        .put(
            "/v1/account/envelope",
            &vb("EnvelopeUpdateRequest", "hash-mismatch"),
        )
        .await
        .err("BadRequest");
    let mut zero = vv("EnvelopeUpdateRequest", "basic");
    if let Value::Map(e) = &mut zero {
        e[2].1 = zero_signed(&e[2].1);
    }
    s.client
        .put_v("/v1/account/envelope", &zero)
        .await
        .err("BadSignature");
    s.client
        .put(
            "/v1/account/envelope",
            &vb("EnvelopeUpdateRequest", "basic"),
        )
        .await
        .ok_empty();
    s.client
        .put(
            "/v1/account/envelope",
            &vb("EnvelopeUpdateRequest", "basic"),
        )
        .await
        .err("ChainConflict");
    // The new k_auth opens the kit login, the old one does not.
    let new_k = vv("EnvelopeUpdateRequest", "basic")
        .get(2)
        .cloned()
        .unwrap();
    env.client()
        .post(
            "/v1/auth/emergency-kit",
            &vb("AuthEmergencyKitRequest", "basic"),
        )
        .await
        .err("BadCredentials");
    env.client()
        .post_v(
            "/v1/auth/emergency-kit",
            &Value::map([(1, b(&s.aid)), (2, new_k)]),
        )
        .await
        .ok("AuthEmergencyKitResponse");
    let audit = s.client.get("/v1/audit").await.ok("AuditResponse");
    let kinds: Vec<&str> = audit
        .get(1)
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|e| e.get(3).and_then(Value::as_text))
        .collect();
    assert!(kinds.contains(&"envelope.update"), "{kinds:?}");
}

#[tokio::test]
async fn verifier_update_rules() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    client
        .put(
            "/v1/account/verifiers",
            &vb("VerifierUpdateRequest", "empty"),
        )
        .await
        .err("BadRequest");
    client
        .put(
            "/v1/account/verifiers",
            &vb("VerifierUpdateRequest", "no-envelope"),
        )
        .await
        .err("BadRequest");
    // recovery_auth needs a valid recovery envelope.
    client
        .put(
            "/v1/account/verifiers",
            &vb("VerifierUpdateRequest", "both"),
        )
        .await
        .err("Forbidden");
    // The vector names another envelope than this account has (SCR-23).
    client
        .put(
            "/v1/account/verifiers",
            &vb("VerifierUpdateRequest", "k-auth"),
        )
        .await
        .err("ChainConflict");
    let kit = |k: &[u8; 32]| Value::map([(1, b(&acc.id)), (2, b(k))]);
    env.client()
        .post_v("/v1/auth/emergency-kit", &kit(&acc.k_auth))
        .await
        .ok("AuthEmergencyKitResponse");
    let aid = hexs(&acc.id);
    let boot = env
        .client()
        .get(&format!("/v1/account/bootstrap?account_id={aid}"))
        .await
        .ok("BootstrapResponse");
    let current = h(&encode(boot.get(2).unwrap()));
    client
        .put_v(
            "/v1/account/verifiers",
            &Value::map([(1, b(&[7; 32])), (3, b(&current))]),
        )
        .await
        .ok_empty();
    env.client()
        .post_v("/v1/auth/emergency-kit", &kit(&[7; 32]))
        .await
        .ok("AuthEmergencyKitResponse");
}

#[tokio::test]
async fn recovery_update_from_the_vector() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.to_seq_4(&env).await;
    s.client
        .post(
            "/v1/account/restore",
            &vb("RestoreUploadRequest", "rotation-pair"),
        )
        .await
        .ok("ChainAppendResponse");
    s.client
        .put(
            "/v1/account/recovery",
            &vb("RecoveryUpdateRequest", "wrong-entry-type"),
        )
        .await
        .err("BadRequest");
    s.client
        .put(
            "/v1/account/recovery",
            &vb("RecoveryUpdateRequest", "hash-mismatch"),
        )
        .await
        .err("BadRequest");
    let mut zero = vv("RecoveryUpdateRequest", "basic");
    if let Value::Map(e) = &mut zero {
        e[1].1 = zero_signed(&e[1].1);
    }
    s.client
        .put_v("/v1/account/recovery", &zero)
        .await
        .err("BadSignature");
    s.client
        .put(
            "/v1/account/recovery",
            &vb("RecoveryUpdateRequest", "basic"),
        )
        .await
        .ok_empty();
    s.client
        .put(
            "/v1/account/recovery",
            &vb("RecoveryUpdateRequest", "basic"),
        )
        .await
        .err("ChainConflict");
    let boot = env
        .client()
        .get(&format!(
            "/v1/account/bootstrap?account_id={}",
            hexs(&s.aid)
        ))
        .await
        .ok("BootstrapResponse");
    let rec = vv("RecoveryUpdateRequest", "basic")
        .get(1)
        .cloned()
        .unwrap();
    assert_eq!(boot.get(5), Some(&rec));
}

#[tokio::test]
async fn grants_are_empty_without_rotation() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    let r = client.get("/v1/account/grants").await;
    r.ok("GrantsResponse");
    assert_eq!(r.body, vb("GrantsResponse", "none"));
}

#[tokio::test]
async fn account_and_devices_describe_the_account() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let v = client.get("/v1/account").await.ok("AccountResponse");
    assert_eq!(v.get(1).and_then(Value::as_bytes), Some(&acc.id[..]));
    let (seq, hash) = acc.head();
    assert_eq!(v.get(2), Some(&Value::Array(vec![u(seq), b(&hash)])));
    let vaults = v.get(3).and_then(Value::as_array).unwrap();
    assert_eq!(
        vaults[0].get(3),
        Some(&Value::Array(vec![u(0), b(&acc.account_vault.hash)]))
    );
    assert_eq!(
        vaults[1].get(3),
        Some(&Value::Array(vec![u(0), b(&acc.personal.hash)]))
    );
    let quota = v.get(4).unwrap();
    assert!(
        quota.get(1).and_then(Value::as_uint).unwrap()
            <= quota.get(2).and_then(Value::as_uint).unwrap()
    );
    let devs = client.get("/v1/devices").await.ok("DevicesResponse");
    let list = devs.get(1).and_then(Value::as_array).unwrap();
    let ids: Vec<&[u8]> = list
        .iter()
        .filter_map(|d| d.get(1).and_then(Value::as_bytes))
        .collect();
    assert_eq!(ids, vec![&acc.device[..], &d2[..]]);
    // last_seen is set for the device that made requests.
    assert!(list[0].get(4).and_then(Value::as_uint).is_some());
    assert_eq!(list[1].get(4), Some(&Value::Null));
    let _ = content_hash;
    let _ = h(&encode(&Value::Null));
}

#[tokio::test]
async fn audit_lists_events_in_order_and_pages() {
    let config = Config {
        limits: Limits {
            page: 3,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    // Fail one login, then log in again and add a device.
    let c = env.client();
    let nonce = c
        .post_v("/v1/auth/challenge", &Value::map([(1, b(&acc.device))]))
        .await
        .ok("AuthChallengeResponse");
    let req = Value::map([
        (1, b(&acc.device)),
        (2, nonce.get(1).cloned().unwrap()),
        (3, b(&crate::fixtures::zero_sig())),
    ]);
    c.post_v("/v1/auth/device", &req).await.err("BadSignature");
    acc.add_device(&client).await;
    client
        .post_v("/v1/pairing", &Value::map([(1, b(&Ids::new().id()))]))
        .await
        .ok_empty();
    // A second account's events interleave with these, so the ids of this
    // account have gaps; pages must still be full (api.md §1.8, SCR-03).
    let (_other, oc) = Account::create(&env).await;
    oc.post_v("/v1/pairing", &Value::map([(1, b(&Ids::new().id()))]))
        .await
        .ok_empty();
    login(&env, &acc.device).await;
    let page = env.limit(8) as usize;
    let mut all = Vec::new();
    let mut after = 0u64;
    // Every page but the last is full; a shorter page ends the listing.
    loop {
        let v = client
            .get(&format!("/v1/audit?after={after}"))
            .await
            .ok("AuditResponse");
        let list = v.get(1).and_then(Value::as_array).unwrap().to_vec();
        assert!(list.len() <= page);
        let last_page = list.len() < page;
        if let Some(l) = list.last() {
            after = l.get(1).and_then(Value::as_uint).unwrap();
        }
        all.extend(list);
        if last_page {
            break;
        }
    }
    assert!(
        all.len() > page,
        "{} events need more than one page",
        all.len()
    );
    // Without `after` the listing starts at the oldest event.
    let first = client.get("/v1/audit").await.ok("AuditResponse");
    assert_eq!(
        first.get(1).and_then(Value::as_array).unwrap()[..],
        all[..page]
    );
    let ids: Vec<u64> = all
        .iter()
        .filter_map(|e| e.get(1).and_then(Value::as_uint))
        .collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "ascending ids");
    let kinds: Vec<&str> = all
        .iter()
        .filter_map(|e| e.get(3).and_then(Value::as_text))
        .collect();
    for k in [
        "auth.device.ok",
        "auth.device.fail",
        "chain.append",
        "pairing.create",
    ] {
        assert!(kinds.contains(&k), "{k} missing in {kinds:?}");
    }
}
