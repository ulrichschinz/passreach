// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `GET /v1/events`: server-sent events within 1 s, pings.

use std::time::{Duration, Instant};

use http_body_util::BodyExt;
use pr_mock_server::Config;
use pr_mock_server::cbor::{Value, decode};
use pr_mock_server::util::unhex;

use crate::fixtures::{Account, b, hexs, u};
use crate::harness::{Cap, Env};
use crate::require;

/// Reads SSE messages until `pred` matches one or the deadline passes.
async fn wait_for(
    body: &mut hyper::body::Incoming,
    buf: &mut String,
    deadline: Duration,
    pred: impl Fn(&str, &str) -> bool,
) -> Option<(String, String)> {
    let end = Instant::now() + deadline;
    loop {
        while let Some(pos) = buf.find("\n\n") {
            let msg: String = buf.drain(..pos + 2).collect();
            let mut event = String::new();
            let mut data = String::new();
            for line in msg.lines() {
                if let Some(v) = line.strip_prefix("event: ") {
                    event = v.to_owned();
                } else if let Some(v) = line.strip_prefix("data: ") {
                    data = v.to_owned();
                } else if line.starts_with("data:") {
                    data.clear();
                }
            }
            if pred(&event, &data) {
                return Some((event, data));
            }
        }
        let left = end.checked_duration_since(Instant::now())?;
        let frame = tokio::time::timeout(left, body.frame()).await.ok()??.ok()?;
        if let Ok(d) = frame.into_data() {
            buf.push_str(&String::from_utf8_lossy(&d));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_and_chain_events_arrive_within_one_second() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let resp = client.events().await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    assert!(
        resp.headers().get("passreach-server-sig").is_none(),
        "the event stream is not signed"
    );
    let mut body = resp.into_body();
    let mut buf = String::new();
    let start = Instant::now();
    acc.personal.push_new_items(&client, 1, 1).await;
    let (_, data) = wait_for(&mut body, &mut buf, Duration::from_secs(1), |e, _| {
        e == "vault"
    })
    .await
    .expect("vault event within 1 s");
    assert!(start.elapsed() < Duration::from_secs(1));
    let v = decode(&unhex(&data).expect("lowercase hex")).expect("VaultEvent");
    crate::harness::check_schema("VaultEvent", &v);
    assert_eq!(v, Value::map([(1, b(&acc.personal.id)), (2, u(1))]));
    let start = Instant::now();
    acc.add_device(&client).await;
    let (_, data) = wait_for(&mut body, &mut buf, Duration::from_secs(1), |e, _| {
        e == "chain"
    })
    .await
    .expect("chain event within 1 s");
    assert!(start.elapsed() < Duration::from_secs(1));
    let v = decode(&unhex(&data).unwrap()).unwrap();
    crate::harness::check_schema("ChainEvent", &v);
    assert_eq!(v, Value::map([(1, u(1))]));
    let _ = hexs;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_are_per_account() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut a, ca) = Account::create(&env).await;
    let (_b, cb) = Account::create(&env).await;
    let mut body = cb.events().await.into_body();
    let mut buf = String::new();
    a.personal.push_new_items(&ca, 1, 1).await;
    let got = wait_for(&mut body, &mut buf, Duration::from_millis(500), |e, _| {
        e == "vault"
    })
    .await;
    assert!(
        got.is_none(),
        "another account's events must not be delivered"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pings_keep_the_stream_alive() {
    let config = Config {
        ping_interval: Duration::from_millis(200),
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (_acc, client) = Account::create(&env).await;
    let mut body = client.events().await.into_body();
    let mut buf = String::new();
    let got = wait_for(&mut body, &mut buf, Duration::from_secs(2), |e, _| {
        e == "ping"
    })
    .await;
    assert!(got.is_some(), "event: ping");
}

/// Only the `200` stream of `GET /v1/events` is unsigned; every error is a
/// signed `ErrorBody` (api.md §1.3, §2.9, SCR-03 item 14). The harness
/// verifies each signature (it exempts only 2xx answers of this endpoint).
#[tokio::test]
async fn event_stream_errors_are_signed() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let check = |r: crate::harness::Resp, code: &str| {
        r.err(code);
        assert!(!r.unsigned, "{code} on /v1/events must be signed");
    };
    check(env.client().get("/v1/events").await, "Unauthorized");
    check(
        env.client().with_token(&[3; 32]).get("/v1/events").await,
        "Unauthorized",
    );
    check(client.get("/v1/events?x=1").await, "BadRequest");
    env.fault("error?code=RateLimited&count=1&path=/v1/events")
        .await;
    check(client.get("/v1/events").await, "RateLimited");
    // A revoked device: 403 DeviceRevoked, signed.
    let d2 = acc.add_device(&client).await;
    let t2 = crate::fixtures::login(&env, &d2).await;
    let revoke = acc.entry(
        "device_revoke",
        Value::map([(1, crate::fixtures::b(&d2)), (2, acc.vault_heads())]),
        Some(&acc.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, revoke)]))
        .await
        .ok("ChainAppendResponse");
    check(
        env.client().with_token(&t2).get("/v1/events").await,
        "DeviceRevoked",
    );
}

/// `08` §8 (S-07): at most five event streams per device; the sixth gets a
/// signed `RateLimited`; a closed stream frees its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_most_five_event_streams_per_device() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    let mut open = Vec::new();
    for _ in 0..5 {
        let r = client.events().await;
        assert_eq!(r.status(), 200);
        open.push(r);
    }
    let sixth = tokio::time::timeout(Duration::from_secs(10), client.get("/v1/events"));
    let r = sixth.await.expect("the sixth stream was opened");
    r.err("RateLimited");
    assert!(!r.unsigned, "the sixth stream's error must be signed");
    drop(open.pop());
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        let r = client.events().await;
        if r.status() == 200 {
            break;
        }
        assert!(Instant::now() < end, "a closed stream must free its place");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Reads the stream to its end; `None` if it is still open after `limit`.
async fn until_end(mut body: hyper::body::Incoming, limit: Duration) -> Option<String> {
    let mut got = String::new();
    tokio::time::timeout(limit, async {
        while let Some(Ok(frame)) = body.frame().await {
            if let Ok(d) = frame.into_data() {
                got.push_str(&String::from_utf8_lossy(&d));
            }
        }
    })
    .await
    .ok()?;
    Some(got)
}

/// An event stream ends when its device is revoked, and delivers nothing of
/// what happens from then on; the stream of the revoking device goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_stream_ends_when_its_device_is_revoked() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let t2 = crate::fixtures::login(&env, &d2).await;
    let gone = env.client().with_token(&t2).events().await;
    assert_eq!(gone.status(), 200);
    let mut stays = client.events().await.into_body();
    let revoke = acc.entry(
        "device_revoke",
        Value::map([(1, b(&d2)), (2, acc.vault_heads())]),
        Some(&acc.device.clone()),
    );
    client
        .post_v("/v1/account/chain", &Value::map([(1, revoke.clone())]))
        .await
        .ok("ChainAppendResponse");
    acc.chain.push(revoke);
    acc.personal.push_new_items(&client, 1, 1).await;
    let got = until_end(gone.into_body(), Duration::from_secs(5))
        .await
        .expect("the stream of the revoked device ends");
    assert!(!got.contains("event: "), "{got}");
    let mut buf = String::new();
    wait_for(&mut stays, &mut buf, Duration::from_secs(5), |e, _| {
        e == "vault"
    })
    .await
    .expect("the other stream goes on");
}

/// An event stream ends with its session: by itself once the session has
/// expired, and at the latest instead of the next event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_stream_ends_when_its_session_expires() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    // Nothing happens in the account: the stream ends by itself. A session
    // lasts 900 s; the stream opens when about 5 s of it are left.
    env.advance_clock(895).await;
    let r = client.events().await;
    assert_eq!(r.status(), 200);
    let got = until_end(r.into_body(), Duration::from_secs(15))
        .await
        .expect("the stream ends with its session");
    assert!(!got.contains("event: vault"), "{got}");
    client.get("/v1/account").await.err("Unauthorized");

    // The clock jumps past the end of the session, and a commit follows from
    // a session that began later. No sign-in in between: that would drop
    // the expired session.
    let token = crate::fixtures::login(&env, &acc.device).await;
    let r = env.client().with_token(&token).events().await;
    assert_eq!(r.status(), 200);
    env.advance_clock(600).await;
    let token = crate::fixtures::login(&env, &acc.device).await;
    let client = env.client().with_token(&token);
    env.advance_clock(301).await;
    acc.personal.push_new_items(&client, 1, 1).await;
    let got = until_end(r.into_body(), Duration::from_secs(5))
        .await
        .expect("the stream ends instead of the event");
    assert!(!got.contains("event: "), "{got}");
}
