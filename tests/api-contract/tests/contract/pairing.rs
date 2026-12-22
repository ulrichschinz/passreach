// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Pairing mailbox: `POST /v1/pairing`, `PUT …/hello`, `GET …`, `PUT …/payload`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pr_mock_server::cbor::Value;
use pr_mock_server::{Config, MockServer, StateStore};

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

/// Repeats are idempotent (api.md §1.9, §2.3, SCR-03): a byte-identical
/// hello or hand-over again is `200 {}`, a different one once one is stored
/// `AlreadySet`; a hand-over before any hello is `BadRequest`.
#[tokio::test]
async fn hello_and_handover_repeats_are_idempotent() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let payload = format!("/v1/pairing/{pid}/payload");
    let hello = format!("/v1/pairing/{pid}/hello");
    // Payload before any hello.
    s.client
        .put(&payload, &vb("PairingHandover", "basic"))
        .await
        .err("BadRequest");
    let anon = env.client();
    anon.put(&hello, &vb("PairingHello", "basic"))
        .await
        .ok_empty();
    anon.put(&hello, &vb("PairingHello", "basic"))
        .await
        .ok_empty();
    let mut other_hello = vv("PairingHello", "basic");
    if let Value::Map(m) = &mut other_hello {
        m[3].1 = Value::text("Another name");
    }
    anon.put_v(&hello, &other_hello).await.err("AlreadySet");
    s.client
        .put(&payload, &vb("PairingHandover", "basic"))
        .await
        .ok_empty();
    s.client
        .put(&payload, &vb("PairingHandover", "basic"))
        .await
        .ok_empty();
    let mut other = vv("PairingHandover", "basic");
    if let Value::Map(m) = &mut other {
        m[1].1 = b(&[7; 1665]);
    }
    s.client.put_v(&payload, &other).await.err("AlreadySet");
    // The status still holds the first hello and hand-over.
    let r = anon.get(&format!("/v1/pairing/{pid}")).await;
    assert_eq!(r.body, vb("PairingStatusResponse", "complete"));
    // Once fetched the mailbox is gone: a repeat of the GET is NotFound,
    // and so is a repeat of the hand-over.
    anon.get(&format!("/v1/pairing/{pid}"))
        .await
        .err("NotFound");
    s.client
        .put(&payload, &vb("PairingHandover", "basic"))
        .await
        .err("NotFound");
}

/// `POST /v1/pairing` by the same device for its unexpired mailbox is
/// `200 {}` without extending the lifetime; the id of another device's
/// mailbox is `AlreadySet`; an expired id may be created again (api.md
/// §2.3, SCR-03).
#[tokio::test]
async fn pairing_create_repeats_and_reuse_of_expired_ids() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    let pid = pairing_id();
    let create = vb("PairingCreateRequest", "basic");
    s.client.post("/v1/pairing", &create).await.ok_empty();
    env.advance_clock(300).await;
    s.client.post("/v1/pairing", &create).await.ok_empty();
    let other = env.client().with_token(&login(&env, &s.did2).await);
    other.post("/v1/pairing", &create).await.err("AlreadySet");
    // The lifetime runs from the first creation: expired at 601 s.
    env.advance_clock(301).await;
    env.client()
        .get(&format!("/v1/pairing/{pid}"))
        .await
        .err("Expired");
    // Now any device may create the id again, as a fresh mailbox.
    other.post("/v1/pairing", &create).await.ok_empty();
    let r = env.client().get(&format!("/v1/pairing/{pid}")).await;
    assert_eq!(r.body, vb("PairingStatusResponse", "empty"));
    // It belongs to device 2 now: device 1 cannot deposit the payload.
    env.client()
        .put(
            &format!("/v1/pairing/{pid}/hello"),
            &vb("PairingHello", "basic"),
        )
        .await
        .ok_empty();
    let s1 = env.client().with_token(
        &login(
            &env,
            &crate::sample::id16(vv("AuthChallengeRequest", "basic").get(1).unwrap()),
        )
        .await,
    );
    s1.put(
        &format!("/v1/pairing/{pid}/payload"),
        &vb("PairingHandover", "basic"),
    )
    .await
    .err("Forbidden");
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
    env.freeze_clock().await;
    for _ in 0..10 {
        client
            .post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
            .await
            .ok_empty();
    }
    // Every call counts, also a refused one, and the limit comes before
    // the mailbox lookup: a repeat for an existing id is refused too.
    let r = client
        .post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
        .await;
    r.err("RateLimited");
    let retry: u64 = r
        .headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap();
    assert_eq!(retry, 3600, "all calls in the same second");
    // Refused calls count as well: ten more refusals half an hour later
    // keep the device over the limit after the first ten have left.
    // (Sessions last 900 s, so the device logs in again after each jump.)
    env.advance_clock(1800).await;
    let c = env.client().with_token(&login(&env, &acc.device).await);
    for _ in 0..10 {
        c.post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
            .await
            .err("RateLimited");
    }
    env.advance_clock(1800).await;
    let c = env.client().with_token(&login(&env, &acc.device).await);
    c.post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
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

/// api.md §1.6: the pairing limit is kept per device, not per account: a
/// second device of the same account still has its own ten calls after the
/// first device spent its hour (F-05 critique round 3, m-A).
#[tokio::test]
async fn pairing_limit_is_per_device() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    env.freeze_clock().await;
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
    let c2 = env.client().with_token(&login(&env, &d2).await);
    for _ in 0..10 {
        c2.post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
            .await
            .ok_empty();
    }
    c2.post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
        .await
        .err("RateLimited");
}

/// api.md §2.3: "the caller created it and `existing_device_id` is the
/// caller (`Forbidden`)". A hand-over from the creating device that names
/// another device (unknown, or a second device of the same account) as
/// `existing_device_id` is refused, and this check comes before the
/// "hello stored" check (`BadRequest`).
#[tokio::test]
async fn handover_naming_another_existing_device_is_forbidden() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    s.add_device_2().await;
    let pid = pairing_id();
    let payload = format!("/v1/pairing/{pid}/payload");
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let with_existing = |id: &[u8]| {
        let mut h = vv("PairingHandover", "basic");
        if let Value::Map(m) = &mut h {
            m[0].1 = b(id);
        }
        h
    };
    // Before any hello: Forbidden, not BadRequest.
    s.client
        .put_v(&payload, &with_existing(&[0x5a; 16]))
        .await
        .err("Forbidden");
    env.client()
        .put(
            &format!("/v1/pairing/{pid}/hello"),
            &vb("PairingHello", "basic"),
        )
        .await
        .ok_empty();
    s.client
        .put_v(&payload, &with_existing(&[0x5a; 16]))
        .await
        .err("Forbidden");
    s.client
        .put_v(&payload, &with_existing(&s.did2))
        .await
        .err("Forbidden");
    // Nothing was stored: the correct hand-over still goes through.
    s.client
        .put(&payload, &vb("PairingHandover", "basic"))
        .await
        .ok_empty();
}

/// api.md §1.7 step 4 and §2.3: the pairing limit (10/hour per device) is
/// a per-device limit, checked after authentication and before the body
/// (step 5), and every call counts: ten calls with a malformed body use up
/// the hour, and the eleventh is `429` whatever its body.
#[tokio::test]
async fn pairing_limit_counts_malformed_calls_and_precedes_the_body() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    env.freeze_clock().await;
    let bad = pr_mock_server::cbor::encode(&Value::map([(1, b(&[1; 3]))]));
    for _ in 0..10 {
        client.post("/v1/pairing", &bad).await.err("BadRequest");
    }
    // Malformed again: the limit decides before the body.
    client.post("/v1/pairing", &bad).await.err("RateLimited");
    let mut ids = Ids::new();
    client
        .post_v("/v1/pairing", &Value::map([(1, b(&ids.id()))]))
        .await
        .err("RateLimited");
}

/// `PUT /v1/pairing/{id}/confirm` (api.md §2.3, ADR 0124, SCR-08): the new
/// device's decision. Before a hello it is `BadRequest`; once stored it is
/// key 3 of `PairingStatusResponse`; a byte-identical repeat is `200 {}`,
/// another decision `AlreadySet`; it stays in the status until the
/// hand-over is fetched, and then the mailbox is gone.
#[tokio::test]
async fn confirm_is_stored_once_and_served_as_key_3() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let anon = env.client();
    let status = format!("/v1/pairing/{pid}");
    let confirm = format!("/v1/pairing/{pid}/confirm");
    // A decision answers a hello: none stored yet.
    anon.put(&confirm, &vb("PairingConfirm", "accept"))
        .await
        .err("BadRequest");
    let r = anon.get(&status).await;
    assert_eq!(
        r.body,
        vb("PairingStatusResponse", "empty"),
        "nothing stored"
    );
    anon.put(
        &format!("/v1/pairing/{pid}/hello"),
        &vb("PairingHello", "basic"),
    )
    .await
    .ok_empty();
    // Key 3 is absent until the new device has decided.
    let r = anon.get(&status).await;
    r.ok("PairingStatusResponse");
    assert_eq!(r.body, vb("PairingStatusResponse", "hello"));
    anon.put(&confirm, &vb("PairingConfirm", "accept"))
        .await
        .ok_empty();
    let r = anon.get(&status).await;
    r.ok("PairingStatusResponse");
    assert_eq!(r.body, vb("PairingStatusResponse", "confirmed"));
    // Identical repeat: 200 {}; another decision: AlreadySet, nothing changes.
    anon.put(&confirm, &vb("PairingConfirm", "accept"))
        .await
        .ok_empty();
    anon.put(&confirm, &vb("PairingConfirm", "reject"))
        .await
        .err("AlreadySet");
    let mut other_mac = vv("PairingConfirm", "accept");
    if let Value::Map(m) = &mut other_mac {
        m[1].1 = b(&[0x33; 64]);
    }
    anon.put_v(&confirm, &other_mac).await.err("AlreadySet");
    let r = anon.get(&status).await;
    assert_eq!(r.body, vb("PairingStatusResponse", "confirmed"));
    // The hand-over joins the decision; fetching it deletes the mailbox.
    s.client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .ok_empty();
    let r = anon.get(&status).await;
    r.ok("PairingStatusResponse");
    assert_eq!(r.body, vb("PairingStatusResponse", "complete-confirmed"));
    anon.get(&status).await.err("NotFound");
    anon.put(&confirm, &vb("PairingConfirm", "accept"))
        .await
        .err("NotFound");
}

/// A rejection is stored and served like an acceptance (the `rejected`
/// vector). The server does not make the hand-over wait for a decision
/// (api.md §2.3, ADR 0124): the existing device enforces the order, so a
/// hand-over is accepted without a decision and after a rejection alike.
#[tokio::test]
async fn rejection_is_served_and_the_server_does_not_order_the_handover() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let anon = env.client();
    let status = format!("/v1/pairing/{pid}");
    let confirm = format!("/v1/pairing/{pid}/confirm");
    anon.put(
        &format!("/v1/pairing/{pid}/hello"),
        &vb("PairingHello", "basic"),
    )
    .await
    .ok_empty();
    anon.put(&confirm, &vb("PairingConfirm", "reject"))
        .await
        .ok_empty();
    anon.put(&confirm, &vb("PairingConfirm", "accept"))
        .await
        .err("AlreadySet");
    let r = anon.get(&status).await;
    r.ok("PairingStatusResponse");
    assert_eq!(r.body, vb("PairingStatusResponse", "rejected"));
    s.client
        .put(
            &format!("/v1/pairing/{pid}/payload"),
            &vb("PairingHandover", "basic"),
        )
        .await
        .ok_empty();
    // The decision stays in the status next to the hand-over.
    let r = anon.get(&status).await;
    let v = r.ok("PairingStatusResponse");
    assert_eq!(v.get(3), Some(&vv("PairingConfirm", "reject")));
    assert_eq!(v.get(2), Some(&vv("PairingHandover", "basic")));
}

/// `confirm` on an unknown mailbox is `NotFound`, on an expired one
/// `Expired` (before the hello check: an expired mailbox without a hello is
/// `Expired`, not `BadRequest`); the body is checked before the mailbox
/// (api.md §1.7 step 5 before step 8). It takes no token: one sent anyway
/// is ignored (§1.7 step 4).
#[tokio::test]
async fn confirm_on_unknown_or_expired_mailboxes() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let anon = env.client();
    let unknown = hexs(&Ids::new().id());
    anon.put(
        &format!("/v1/pairing/{unknown}/confirm"),
        &vb("PairingConfirm", "accept"),
    )
    .await
    .err("NotFound");
    anon.put(
        &format!("/v1/pairing/{unknown}/confirm"),
        &vb("PairingConfirm", "no-mac"),
    )
    .await
    .err("BadRequest");
    let pid = pairing_id();
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let confirm = format!("/v1/pairing/{pid}/confirm");
    env.advance_clock(601).await;
    anon.put(&confirm, &vb("PairingConfirm", "accept"))
        .await
        .err("Expired");
    // A fresh mailbox: a session token on the request changes nothing.
    let s2 = env.client().with_token(&login(&env, &s.did).await);
    s2.post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    anon.put(
        &format!("/v1/pairing/{pid}/hello"),
        &vb("PairingHello", "basic"),
    )
    .await
    .ok_empty();
    s2.put(&confirm, &vb("PairingConfirm", "accept"))
        .await
        .ok_empty();
    let r = anon.get(&format!("/v1/pairing/{pid}")).await;
    assert_eq!(r.body, vb("PairingStatusResponse", "confirmed"));
}

/// Keeps the stored state in memory; refuses to store while `broken`.
#[derive(Debug, Default)]
struct Kept {
    state: Mutex<Option<Vec<u8>>>,
    broken: AtomicBool,
}

impl StateStore for Kept {
    fn save(&self, snapshot: &[u8]) -> Result<(), String> {
        if self.broken.load(Ordering::SeqCst) {
            return Err("broken".to_owned());
        }
        *self.state.lock().unwrap() = Some(snapshot.to_vec());
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.state.lock().unwrap().clone())
    }
}

/// A hand-over is delivered once, across a restart too: that it is gone is
/// stored before it is delivered (ADR 0735). If that cannot be stored it is
/// not delivered, and the next request gets it.
#[tokio::test]
async fn a_delivered_handover_stays_delivered_after_a_restart() {
    let kept = Arc::new(Kept::default());
    // In this process: the test holds the storage.
    let start = async || {
        let config = Config {
            persist: Some(kept.clone()),
            initial_snapshot: kept.load().unwrap(),
            ..Config::default()
        };
        Env::with_mock(MockServer::start(config).await.unwrap()).await
    };
    let env = start().await;
    let s = Sample::create(&env).await;
    let mailbox = format!("/v1/pairing/{}", pairing_id());
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let anon = env.client();
    let hello = vb("PairingHello", "basic");
    anon.put(&format!("{mailbox}/hello"), &hello)
        .await
        .ok_empty();
    let handover = vb("PairingHandover", "basic");
    s.client
        .put(&format!("{mailbox}/payload"), &handover)
        .await
        .ok_empty();

    kept.broken.store(true, Ordering::SeqCst);
    anon.get(&mailbox).await.err("Unavailable");
    kept.broken.store(false, Ordering::SeqCst);
    let r = anon.get(&mailbox).await;
    assert_eq!(r.body, vb("PairingStatusResponse", "complete"));

    // What is stored now is all that a killed server comes back with.
    let env = start().await;
    env.client().get(&mailbox).await.err("NotFound");
}
