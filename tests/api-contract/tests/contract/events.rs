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
