// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `auth/*`: device login, emergency kit, identity login, logout.

use pr_mock_server::cbor::Value;

use crate::fixtures::{Account, Ids, b, login, sig, zero_sig};
use crate::harness::{Cap, Env, join_all};
use crate::require;
use crate::sample::{Sample, vb, vv};

#[tokio::test]
async fn device_login_issues_a_900_second_token() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    client.get("/v1/account").await.ok("AccountResponse");
    // The token expires after 900 s.
    env.advance_clock(901).await;
    client.get("/v1/account").await.err("Unauthorized");
    let token = login(&env, &acc.device).await;
    env.client()
        .with_token(&token)
        .get("/v1/account")
        .await
        .ok("AccountResponse");
}

#[tokio::test]
async fn challenge_for_unknown_device() {
    let env = Env::start().await;
    env.client()
        .post("/v1/auth/challenge", &vb("AuthChallengeRequest", "basic"))
        .await
        .err("UnknownDevice");
}

#[tokio::test]
async fn nonce_is_single_use_and_expires() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _) = Account::create(&env).await;
    let c = env.client();
    // A nonce the server never issued (the vector's).
    let mut req = vv("AuthDeviceRequest", "basic");
    if let Value::Map(e) = &mut req {
        e[0].1 = b(&acc.device);
    }
    c.post_v("/v1/auth/device", &req)
        .await
        .err("ChallengeExpired");
    // Used twice.
    let nonce = c
        .post_v("/v1/auth/challenge", &Value::map([(1, b(&acc.device))]))
        .await
        .ok("AuthChallengeResponse");
    let req = Value::map([
        (1, b(&acc.device)),
        (2, nonce.get(1).cloned().unwrap()),
        (3, b(&sig(b"x"))),
    ]);
    c.post_v("/v1/auth/device", &req)
        .await
        .ok("AuthDeviceResponse");
    c.post_v("/v1/auth/device", &req)
        .await
        .err("ChallengeExpired");
    // Older than 60 s.
    let nonce = c
        .post_v("/v1/auth/challenge", &Value::map([(1, b(&acc.device))]))
        .await
        .ok("AuthChallengeResponse");
    env.advance_clock(61).await;
    let req = Value::map([
        (1, b(&acc.device)),
        (2, nonce.get(1).cloned().unwrap()),
        (3, b(&sig(b"x"))),
    ]);
    c.post_v("/v1/auth/device", &req)
        .await
        .err("ChallengeExpired");
}

#[tokio::test]
async fn invalid_device_signature() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _) = Account::create(&env).await;
    let c = env.client();
    let nonce = c
        .post_v("/v1/auth/challenge", &Value::map([(1, b(&acc.device))]))
        .await
        .ok("AuthChallengeResponse");
    let req = Value::map([
        (1, b(&acc.device)),
        (2, nonce.get(1).cloned().unwrap()),
        (3, b(&zero_sig())),
    ]);
    c.post_v("/v1/auth/device", &req).await.err("BadSignature");
}

#[tokio::test]
async fn revoked_device_cannot_log_in_and_its_sessions_end() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let c2 = env.client().with_token(&login(&env, &d2).await);
    c2.get("/v1/account").await.ok("AccountResponse");
    let e = acc.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, acc.vault_heads())]),
        Some(&acc.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(e);
    c2.get("/v1/account").await.err("DeviceRevoked");
    let c = env.client();
    let nonce = c
        .post_v("/v1/auth/challenge", &Value::map([(1, b(&d2))]))
        .await
        .ok("AuthChallengeResponse");
    let req = Value::map([
        (1, b(&d2)),
        (2, nonce.get(1).cloned().unwrap()),
        (3, b(&sig(b"x"))),
    ]);
    c.post_v("/v1/auth/device", &req).await.err("DeviceRevoked");
    // The device list shows it revoked.
    let devs = client.get("/v1/devices").await.ok("DevicesResponse");
    let list = devs.get(1).and_then(Value::as_array).unwrap();
    let revoked: Vec<bool> = list
        .iter()
        .map(|d| d.get(5) == Some(&Value::Bool(true)))
        .collect();
    assert_eq!(revoked, vec![false, true]);
}

#[tokio::test]
async fn emergency_kit_login() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let _ = s;
    let r = env
        .client()
        .post(
            "/v1/auth/emergency-kit",
            &vb("AuthEmergencyKitRequest", "basic"),
        )
        .await;
    let v = r.ok("AuthEmergencyKitResponse");
    assert_eq!(v.get(2).and_then(Value::as_uint), Some(300));
    // Wrong k_auth and unknown account answer the same.
    let mut wrong = vv("AuthEmergencyKitRequest", "basic");
    if let Value::Map(e) = &mut wrong {
        e[1].1 = b(&[1; 32]);
    }
    env.client()
        .post_v("/v1/auth/emergency-kit", &wrong)
        .await
        .err("BadCredentials");
    let unknown = Value::map([(1, b(&Ids::new().id())), (2, b(&[1; 32]))]);
    env.client()
        .post_v("/v1/auth/emergency-kit", &unknown)
        .await
        .err("BadCredentials");
}

#[tokio::test]
async fn enroll_token_appends_exactly_one_recovery_device() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let req = Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]);
    let v = env
        .client()
        .post_v("/v1/auth/emergency-kit", &req)
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(v.get(1).and_then(Value::as_bytes).unwrap());
    // Not a session: every endpoint but POST /v1/account/chain refuses it
    // with 401 (api.md §1.7 step 4, SCR-03).
    enroll.get("/v1/account").await.err("Unauthorized");
    enroll.get("/v1/events").await.err("Unauthorized");
    enroll.get("/v1/audit").await.err("Unauthorized");
    enroll
        .post("/v1/auth/logout", &[])
        .await
        .err("Unauthorized");
    enroll
        .post_v("/v1/pairing", &Value::map([(1, b(&Ids::new().id()))]))
        .await
        .err("Unauthorized");
    enroll
        .put(
            "/v1/account/verifiers",
            &vb("VerifierUpdateRequest", "k-auth"),
        )
        .await
        .err("Unauthorized");
    // Only device_add_recovery.
    let d = Ids::new().id();
    let wrong = acc.entry(
        "security_state",
        Value::map([(1, Value::Uint(0)), (2, Value::Uint(0))]),
        Some(&acc.device.clone()),
    );
    enroll
        .post_v("/v1/account/chain", &Value::map([(1, wrong)]))
        .await
        .err("Forbidden");
    let e = acc.entry(
        "device_add_recovery",
        crate::fixtures::cert(&d, "Rescue"),
        None,
    );
    // A session token cannot append it.
    client
        .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
        .await
        .err("Forbidden");
    enroll
        .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(e);
    // Used up.
    let e2 = acc.entry(
        "device_add_recovery",
        crate::fixtures::cert(&Ids::new().id(), "Rescue 2"),
        None,
    );
    enroll
        .post_v("/v1/account/chain", &Value::map([(1, e2)]))
        .await
        .err("Unauthorized");
    // The new device logs in normally.
    login(&env, &d).await;
}

#[tokio::test]
async fn enroll_token_expires_after_300_seconds() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _client) = Account::create(&env).await;
    let req = Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]);
    let v = env
        .client()
        .post_v("/v1/auth/emergency-kit", &req)
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(v.get(1).and_then(Value::as_bytes).unwrap());
    env.advance_clock(301).await;
    let e = acc.entry(
        "device_add_recovery",
        crate::fixtures::cert(&Ids::new().id(), "Rescue"),
        None,
    );
    enroll
        .post_v("/v1/account/chain", &Value::map([(1, e)]))
        .await
        .err("Unauthorized");
}

#[tokio::test]
async fn identity_login_is_gated_by_the_recovery_verifier() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let c = env.client();
    let challenge = |c: crate::harness::Client, id: [u8; 16]| async move {
        c.post_v("/v1/auth/identity-challenge", &Value::map([(1, b(&id))]))
            .await
            .ok("AuthChallengeResponse")
            .get(1)
            .cloned()
            .unwrap()
    };
    // An unknown account gets a nonce too (no oracle).
    challenge(c.clone(), Ids::new().id()).await;
    let recovery_auth = [5u8; 32];
    let aid = acc.id;
    let ident = move |nonce: Value, ra: [u8; 32], s: Vec<u8>| {
        Value::map([(1, b(&aid)), (2, nonce), (3, b(&s)), (4, b(&ra))])
    };
    // No recovery envelope yet.
    let n = challenge(c.clone(), acc.id).await;
    c.post_v("/v1/auth/identity", &ident(n, recovery_auth, sig(b"ik")))
        .await
        .err("BadCredentials");
    // Set the recovery code.
    let env_r = crate::fixtures::rec_env(&acc.id, 1);
    let e = acc.entry(
        "recovery_set",
        Value::map([(
            1,
            b(&pr_mock_server::util::h(&pr_mock_server::cbor::encode(
                &env_r,
            ))),
        )]),
        Some(&acc.device.clone()),
    );
    let req = Value::map([(1, env_r), (2, e.clone()), (3, b(&recovery_auth))]);
    client.put_v("/v1/account/recovery", &req).await.ok_empty();
    acc.chain.push(e);
    // Wrong recovery_auth.
    let n = challenge(c.clone(), acc.id).await;
    c.post_v("/v1/auth/identity", &ident(n, [6; 32], sig(b"ik")))
        .await
        .err("BadCredentials");
    // Invalid signature.
    let n = challenge(c.clone(), acc.id).await;
    c.post_v("/v1/auth/identity", &ident(n, recovery_auth, zero_sig()))
        .await
        .err("BadCredentials");
    // Unknown nonce.
    c.post_v(
        "/v1/auth/identity",
        &ident(b(&[0; 32]), recovery_auth, sig(b"ik")),
    )
    .await
    .err("ChallengeExpired");
    // The vector body names a nonce the server never issued.
    c.post("/v1/auth/identity", &vb("AuthIdentityRequest", "basic"))
        .await
        .err("ChallengeExpired");
    // Correct.
    let n = challenge(c.clone(), acc.id).await;
    let v = c
        .post_v("/v1/auth/identity", &ident(n, recovery_auth, sig(b"ik")))
        .await
        .ok("AuthEmergencyKitResponse");
    assert_eq!(v.get(2).and_then(Value::as_uint), Some(300));
    // The owner sees this sign-in and the refused ones before it.
    let audit = client.get("/v1/audit").await.ok("AuditResponse");
    let kinds = |kind: &str| {
        let events = audit.get(1).and_then(Value::as_array).unwrap();
        let of_kind = |e: &&Value| e.get(3).and_then(Value::as_text) == Some(kind);
        events.iter().filter(of_kind).count()
    };
    assert_eq!(kinds("auth.identity.ok"), 1);
    assert!(kinds("auth.identity.fail") > 0);
    // Nonce reuse.
    let n = challenge(c.clone(), acc.id).await;
    c.post_v(
        "/v1/auth/identity",
        &ident(n.clone(), recovery_auth, sig(b"ik")),
    )
    .await
    .ok("AuthEmergencyKitResponse");
    c.post_v("/v1/auth/identity", &ident(n, recovery_auth, sig(b"ik")))
        .await
        .err("ChallengeExpired");
    // After recovery_revoke the gate is closed.
    let e = acc.entry("recovery_revoke", Value::map([]), Some(&acc.device.clone()));
    client
        .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
        .await
        .ok("ChainAppendResponse");
    let n = challenge(c.clone(), acc.id).await;
    c.post_v("/v1/auth/identity", &ident(n, recovery_auth, sig(b"ik")))
        .await
        .err("BadCredentials");
    // The identity challenge request vector is accepted for any account.
    c.post(
        "/v1/auth/identity-challenge",
        &vb("AuthIdentityChallengeRequest", "basic"),
    )
    .await
    .ok("AuthChallengeResponse");
}

#[tokio::test]
async fn logout_ends_the_session() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    // The body of a logout is empty (api.md §1.1): `{}` is a body where
    // none is taken, `BadRequest` before authentication.
    client
        .post("/v1/auth/logout", &[0xa0])
        .await
        .err("BadRequest");
    client.post("/v1/auth/logout", &[]).await.ok_empty();
    client.get("/v1/account").await.err("Unauthorized");
    client
        .post("/v1/auth/logout", &[])
        .await
        .err("Unauthorized");
}

#[tokio::test]
async fn auth_endpoints_answer_rate_limited_with_retry_after() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.fault("error?code=RateLimited&count=5&path=/v1/auth/&retry_after=7")
        .await;
    let c = env.client();
    for path in [
        "/v1/auth/challenge",
        "/v1/auth/device",
        "/v1/auth/emergency-kit",
        "/v1/auth/identity-challenge",
        "/v1/auth/identity",
    ] {
        let r = c.post(path, &[0xa0]).await;
        r.err("RateLimited");
        assert_eq!(
            r.headers.get("retry-after").and_then(|v| v.to_str().ok()),
            Some("7")
        );
    }
    // Only five: the next one is handled normally.
    c.post("/v1/auth/challenge", &vb("AuthChallengeRequest", "basic"))
        .await
        .err("UnknownDevice");
}

/// The enroll token is spent with its append: a repeat after a lost
/// response gets `401`; a repeat that passed authentication before the
/// first was applied (a race) gets `ChainConflict` (api.md §1.9, SCR-03).
/// `/mock/faults/auth-gap` holds both requests between authentication and
/// the state check so that the race happens every time.
#[tokio::test]
async fn racing_enroll_appends_get_chain_conflict_and_late_repeats_401() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _client) = Account::create(&env).await;
    let kit = Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]);
    let v = env
        .client()
        .post_v("/v1/auth/emergency-kit", &kit)
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(v.get(1).and_then(Value::as_bytes).unwrap());
    let e = acc.entry(
        "device_add_recovery",
        crate::fixtures::cert(&Ids::new().id(), "Rescue"),
        None,
    );
    let body = Value::map([(1, e)]);
    env.fault("auth-gap?ms=500").await;
    let futs = (0..2)
        .map(|_| {
            let c = enroll.clone();
            let body = body.clone();
            async move { c.post_v("/v1/account/chain", &body).await }
        })
        .collect();
    let mut rs = join_all(futs).await;
    rs.sort_by_key(|r| r.status);
    rs[0].ok("ChainAppendResponse");
    rs[1].err("ChainConflict");
    // A later repeat: the token is spent, 401 at step 4.
    enroll
        .post_v("/v1/account/chain", &body)
        .await
        .err("Unauthorized");
    // One token, one entry: a second, different entry that would extend
    // the first, sent while the first is held between authentication and
    // the append, is refused once the first has spent the token.
    let v = env
        .client()
        .post_v("/v1/auth/emergency-kit", &kit)
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(v.get(1).and_then(Value::as_bytes).unwrap());
    let mut model = acc.clone();
    model.chain.push(body.get(1).cloned().unwrap());
    let first = model.entry(
        "device_add_recovery",
        crate::fixtures::cert(&Ids::new().id(), "Rescue 2"),
        None,
    );
    model.chain.push(first.clone());
    let second = model.entry(
        "device_add_recovery",
        crate::fixtures::cert(&Ids::new().id(), "Rescue 3"),
        None,
    );
    let a = {
        let c = enroll.clone();
        tokio::spawn(async move {
            c.post_v("/v1/account/chain", &Value::map([(1, first)]))
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let b2 = {
        let c = enroll.clone();
        tokio::spawn(async move {
            c.post_v("/v1/account/chain", &Value::map([(1, second)]))
                .await
        })
    };
    a.await.unwrap().ok("ChainAppendResponse");
    b2.await.unwrap().err("Unauthorized");
    env.fault("auth-gap?ms=0").await;
}
