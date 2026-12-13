// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Boundaries to the unit: lifetimes (valid at exactly L seconds, expired at
//! L + 1, ADR 0503), the quota at and one byte over the limit, and the page
//! size of 500 for snapshot and audit.

use pr_mock_server::cbor::{Value, encode};

use crate::fixtures::{Account, Ids, VaultModel, b, hexs, login, record_sized, sig};
use crate::harness::{Cap, Client, Env};
use crate::require;

async fn challenge(env: &Env, device: &[u8; 16]) -> Value {
    env.client()
        .post_v("/v1/auth/challenge", &Value::map([(1, b(device))]))
        .await
        .ok("AuthChallengeResponse")
        .get(1)
        .cloned()
        .unwrap()
}

fn device_login(device: &[u8; 16], nonce: Value) -> Value {
    Value::map([(1, b(device)), (2, nonce), (3, b(&sig(device)))])
}

#[tokio::test]
async fn challenge_is_valid_for_exactly_60_seconds() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _) = Account::create(&env).await;
    env.freeze_clock().await;
    let nonce = challenge(&env, &acc.device).await;
    env.advance_clock(60).await;
    env.client()
        .post_v("/v1/auth/device", &device_login(&acc.device, nonce))
        .await
        .ok("AuthDeviceResponse");
    let nonce = challenge(&env, &acc.device).await;
    env.advance_clock(61).await;
    env.client()
        .post_v("/v1/auth/device", &device_login(&acc.device, nonce))
        .await
        .err("ChallengeExpired");
}

#[tokio::test]
async fn session_is_valid_for_exactly_900_seconds() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _) = Account::create(&env).await;
    env.freeze_clock().await;
    let token = login(&env, &acc.device).await;
    let client = env.client().with_token(&token);
    env.advance_clock(900).await;
    client.get("/v1/account").await.ok("AccountResponse");
    env.advance_clock(1).await;
    client.get("/v1/account").await.err("Unauthorized");
}

#[tokio::test]
async fn enroll_token_is_valid_for_exactly_300_seconds() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, _) = Account::create(&env).await;
    env.freeze_clock().await;
    let kit = Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]);
    let enroll_client = |v: Value| {
        env.client()
            .with_token(v.get(1).and_then(Value::as_bytes).unwrap())
    };
    let e1 = enroll_client(
        env.client()
            .post_v("/v1/auth/emergency-kit", &kit)
            .await
            .ok("AuthEmergencyKitResponse"),
    );
    let e2 = enroll_client(
        env.client()
            .post_v("/v1/auth/emergency-kit", &kit)
            .await
            .ok("AuthEmergencyKitResponse"),
    );
    env.advance_clock(300).await;
    let entry = acc.entry(
        "device_add_recovery",
        crate::fixtures::cert(&Ids::new().id(), "Rescue"),
        None,
    );
    e1.post_v("/v1/account/chain", &Value::map([(1, entry.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(entry);
    env.advance_clock(1).await;
    let entry = acc.entry(
        "device_add_recovery",
        crate::fixtures::cert(&Ids::new().id(), "Rescue 2"),
        None,
    );
    e2.post_v("/v1/account/chain", &Value::map([(1, entry)]))
        .await
        .err("Unauthorized");
}

#[tokio::test]
async fn pairing_mailbox_lives_exactly_600_seconds() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    env.freeze_clock().await;
    let pid = Ids::new().id();
    client
        .post_v("/v1/pairing", &Value::map([(1, b(&pid))]))
        .await
        .ok_empty();
    let path = format!("/v1/pairing/{}", hexs(&pid));
    env.advance_clock(600).await;
    env.client().get(&path).await.ok("PairingStatusResponse");
    env.advance_clock(1).await;
    env.client().get(&path).await.err("Expired");
}

async fn used_bytes(client: &Client) -> u64 {
    client
        .get("/v1/account")
        .await
        .ok("AccountResponse")
        .get(4)
        .and_then(|q| q.get(1))
        .and_then(Value::as_uint)
        .unwrap()
}

/// A commit that fills the quota exactly is accepted; one byte more is
/// `QuotaExceeded`.
#[tokio::test]
async fn quota_exactly_at_the_limit_and_one_byte_over() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let used = used_bytes(&client).await;
    let rec = record_sized(&acc.personal.id, &Ids::new().id(), 1, None, 0, 1, 1024);
    let size = encode(&rec).len() as u64;
    let path = format!("/v1/vaults/{}/commits", hexs(&acc.personal.id));
    let c = acc.personal.next(std::slice::from_ref(&rec), &[]);
    let body = VaultModel::push_body(&c, std::slice::from_ref(&rec));
    env.quota(&acc.id, used + size - 1).await;
    client.post_v(&path, &body).await.err("QuotaExceeded");
    env.quota(&acc.id, used + size).await;
    client.post_v(&path, &body).await.ok("CommitPushResponse");
    acc.personal.apply(c, vec![rec]);
    assert_eq!(used_bytes(&client).await, used + size);
}

/// 501 records: the first snapshot page holds 500 and names the last one as
/// `next`, the second holds the remaining one.
#[tokio::test]
async fn snapshot_pages_hold_500_records() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    assert_eq!(env.limit(8), 500, "needs the default page size");
    let (mut acc, client) = Account::create(&env).await;
    acc.personal.push_new_items(&client, 300, 1).await;
    acc.personal.push_new_items(&client, 201, 2).await;
    let base = format!("/v1/vaults/{}/snapshot", hexs(&acc.personal.id));
    let v = client.get(&base).await.ok("SnapshotResponse");
    let first = v.get(2).and_then(Value::as_array).unwrap();
    assert_eq!(first.len(), 500);
    let next = v.get(3).and_then(Value::as_bytes).expect("next").to_vec();
    assert_eq!(Some(&next[..]), first[499].at(3).and_then(Value::as_bytes));
    let v = client
        .get(&format!("{base}?after={}", hexs(&next)))
        .await
        .ok("SnapshotResponse");
    assert_eq!(v.get(2).and_then(Value::as_array).unwrap().len(), 1);
    assert_eq!(v.get(3), Some(&Value::Null));
}

/// 501 audit events: a page of 500, then one.
#[tokio::test]
async fn audit_pages_hold_500_events() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    assert_eq!(env.limit(8), 500, "needs the default page size");
    let (acc, client) = Account::create(&env).await;
    // One `auth.device.ok` from the login, 500 `auth.device.fail`.
    let anon = env.client();
    let mut ids = Ids::new();
    for _ in 0..500 {
        let req = device_login(&acc.device, b(&ids.key()));
        anon.post_v("/v1/auth/device", &req)
            .await
            .err("ChallengeExpired");
    }
    let v = client.get("/v1/audit").await.ok("AuditResponse");
    let list = v.get(1).and_then(Value::as_array).unwrap();
    assert_eq!(list.len(), 500);
    let last = list[499].get(1).and_then(Value::as_uint).unwrap();
    let v = client
        .get(&format!("/v1/audit?after={last}"))
        .await
        .ok("AuditResponse");
    assert_eq!(v.get(1).and_then(Value::as_array).unwrap().len(), 1);
}

/// `POST /v1/auth/logout` takes an empty body; anything else is
/// `BadRequest` and the session survives.
#[tokio::test]
async fn logout_with_a_body_is_bad_request() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    client
        .post("/v1/auth/logout", &[0xa1, 0x01, 0x01])
        .await
        .err("BadRequest");
    client.get("/v1/account").await.ok("AccountResponse");
    client.post("/v1/auth/logout", &[]).await.ok_empty();
    client.get("/v1/account").await.err("Unauthorized");
}

/// A mock configured with a page size above 500 advertises and serves 500
/// (api.md §1.5); 0 becomes 1.
#[tokio::test]
async fn configured_page_size_is_clamped_to_1_to_500() {
    for (asked, served) in [(1000, 500), (501, 500), (0, 1)] {
        let config = pr_mock_server::Config {
            limits: pr_mock_server::domain::Limits {
                page: asked,
                ..pr_mock_server::domain::Limits::default()
            },
            ..pr_mock_server::Config::default()
        };
        let env = Env::start_with(config).await;
        require!(env, Cap::Config);
        assert_eq!(env.limit(8), served, "page size {asked}");
    }
}
