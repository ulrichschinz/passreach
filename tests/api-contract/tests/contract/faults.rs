// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Fault switches of the mock (ADR 0504), through the control endpoint and
//! through the Rust API.

use std::time::{Duration, Instant};

use http::Method;
use pr_mock_server::{ForcedError, MockServer};

use crate::fixtures::Account;
use crate::harness::{Cap, Env};
use crate::require;

#[tokio::test]
async fn latency() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.fault("latency?ms=300").await;
    let start = Instant::now();
    env.client().get("/v1/health").await.ok("HealthResponse");
    assert!(start.elapsed() >= Duration::from_millis(300));
    env.fault("latency?ms=0").await;
}

#[tokio::test]
async fn dropped_connection_then_recovery() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.fault("drop?count=1").await;
    let r = env
        .client()
        .send(Method::GET, "/v1/health", None, &[])
        .await;
    assert!(r.is_err(), "connection dropped: {r:?}");
    env.client().get("/v1/health").await.ok("HealthResponse");
}

#[tokio::test]
async fn abort_mid_body() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.fault("abort?count=1").await;
    let r = env
        .client()
        .send(Method::GET, "/v1/server", None, &[])
        .await;
    let e = r.expect_err("body cut off");
    assert!(e.starts_with("body:") || e.starts_with("transport:"), "{e}");
    env.client()
        .get("/v1/server")
        .await
        .ok("ServerInfoResponse");
}

#[tokio::test]
async fn forced_errors_are_signed_and_counted() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.fault("error?code=Unavailable&count=2").await;
    let c = env.client();
    for _ in 0..2 {
        let r = c.get("/v1/health").await;
        r.err("Unavailable");
        assert!(!r.unsigned);
    }
    c.get("/v1/health").await.ok("HealthResponse");
    env.fault("error?code=Internal&count=1&method=POST").await;
    c.get("/v1/health").await.ok("HealthResponse");
    c.post("/v1/auth/challenge", &[0xa0]).await.err("Internal");
}

/// The unsigned 503 of api.md §1.3: acceptable only for a request without
/// Authorization; to an authenticated request it is a mismatch.
#[tokio::test]
async fn unsigned_503_only_for_unauthenticated_requests() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    env.fault("error?code=Unavailable&count=1&unsigned=1").await;
    let r = env
        .client()
        .send(Method::GET, "/v1/health", None, &[])
        .await
        .expect("accepted unsigned 503");
    assert_eq!(r.status, 503);
    assert!(r.unsigned);
    let (_acc, client) = Account::create(&env).await;
    env.fault("error?code=Unavailable&count=1&unsigned=1").await;
    let r = client.send(Method::GET, "/v1/account", None, &[]).await;
    assert!(
        r.is_err_and(|e| e.contains("unsigned")),
        "an authenticated client must reject it"
    );
}

#[tokio::test]
async fn rust_control_api() {
    let server = MockServer::start(pr_mock_server::Config::default())
        .await
        .unwrap();
    server.faults(|f| {
        f.forced.push(ForcedError {
            code: "SnapshotRequired",
            count: 1,
            path_prefix: Some("/v1/health".into()),
            method: None,
            unsigned: false,
            retry_after: None,
        })
    });
    let token = server.add_invite(None);
    let id = server.backup();
    let env = Env::with_mock(server).await;
    env.client().get("/v1/health").await.err("SnapshotRequired");
    env.client().get("/v1/health").await.ok("HealthResponse");
    let mock = env.mock().unwrap();
    // The invite exists until the backup is restored... and after it, as
    // it was taken before the backup.
    mock.restore(id).unwrap();
    assert!(mock.restore(id + 1).is_err());
    let acc = Account::build();
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&token))
        .await
        .ok("CreateAccountResponse");
    mock.advance_clock(10);
    mock.faults(|f| f.latency = Duration::from_millis(50));
    let start = Instant::now();
    env.client().get("/v1/health").await.ok("HealthResponse");
    assert!(start.elapsed() >= Duration::from_millis(50));
}
