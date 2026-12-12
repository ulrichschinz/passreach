// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Pairing mailbox: `POST /v1/pairing`, `PUT …/hello`, `GET …`, `PUT …/payload`.

use pr_mock_server::cbor::Value;

use crate::fixtures::{Account, Ids, b, hexs, login};
use crate::harness::{Cap, Env};
use crate::require;
use crate::sample::{Sample, id16, vb, vv};

fn pairing_id() -> String {
    hexs(&id16(vv("PairingCreateRequest", "basic").get(1).unwrap()))
}

#[tokio::test]
async fn full_pairing_flow_with_the_vectors() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let anon = env.client();
    let r = anon.get(&format!("/v1/pairing/{pid}")).await;
    r.ok("PairingStatusResponse");
    assert_eq!(r.body, vb("PairingStatusResponse", "empty"));
    anon.put(
        &format!("/v1/pairing/{pid}/hello"),
        &vb("PairingHello", "basic"),
    )
    .await
    .ok_empty();
    let r = anon.get(&format!("/v1/pairing/{pid}")).await;
    assert_eq!(r.body, vb("PairingStatusResponse", "hello"));
    s.client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .ok_empty();
    let r = anon.get(&format!("/v1/pairing/{pid}")).await;
    r.ok("PairingStatusResponse");
    assert_eq!(r.body, vb("PairingStatusResponse", "complete"));
    // Deleted after the hand-over was fetched.
    anon.get(&format!("/v1/pairing/{pid}"))
        .await
        .err("NotFound");
}

#[tokio::test]
async fn hello_is_accepted_once_and_payload_twice_is_rejected() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    // Payload before any hello.
    s.client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .err("BadRequest");
    let anon = env.client();
    anon.put(
        &format!("/v1/pairing/{pid}/hello"),
        &vb("PairingHello", "basic"),
    )
    .await
    .ok_empty();
    anon.put(
        &format!("/v1/pairing/{pid}/hello"),
        &vb("PairingHello", "basic"),
    )
    .await
    .err("AlreadySet");
    s.client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .ok_empty();
    s.client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .err("AlreadySet");
    // The same mailbox id cannot be opened twice.
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .err("AlreadySet");
}

#[tokio::test]
async fn unknown_mailbox_is_not_found() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    let pid = hexs(&Ids::new().id());
    let anon = env.client();
    anon.get(&format!("/v1/pairing/{pid}"))
        .await
        .err("NotFound");
    anon.put(
        &format!("/v1/pairing/{pid}/hello"),
        &vb("PairingHello", "basic"),
    )
    .await
    .err("NotFound");
    client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .err("NotFound");
}

#[tokio::test]
async fn mailbox_expires_after_600_seconds() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    env.advance_clock(599).await;
    env.client()
        .get(&format!("/v1/pairing/{pid}"))
        .await
        .ok("PairingStatusResponse");
    env.advance_clock(2).await;
    // The session of 900 s is still valid; the mailbox is not.
    env.client()
        .get(&format!("/v1/pairing/{pid}"))
        .await
        .err("Expired");
    env.client()
        .put(
            &format!("/v1/pairing/{pid}/hello"),
            &vb("PairingHello", "basic"),
        )
        .await
        .err("Expired");
    s.client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .err("Expired");
}

#[tokio::test]
async fn only_the_creating_device_deposits_the_payload() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    let other = env.client().with_token(&login(&env, &s.did2).await);
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    env.client()
        .put(
            &format!("/v1/pairing/{pid}/hello"),
            &vb("PairingHello", "basic"),
        )
        .await
        .ok_empty();
    other
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .err("Forbidden");
}

#[tokio::test]
async fn pairing_creation_is_limited_to_ten_per_hour() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let mut ids = Ids::new();
    for _ in 0..10 {
        client
            .post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
            .await
            .ok_empty();
    }
    client
        .post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
        .await
        .err("RateLimited");
    env.advance_clock(3601).await;
    // The session expired meanwhile; log in again. The window has passed.
    let client2 = env.client().with_token(&login(&env, &acc.device).await);
    client2
        .post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
        .await
        .ok_empty();
}
