// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The `/mock/*` control surface answers only local tools (ADR 0504): a
//! loopback `Host`, the `PassReach-Mock-Control` header, no CORS.

use http::Method;
use pr_mock_server::cbor::{Value, decode};

use crate::harness::{Cap, Env, control_headers};
use crate::require;

fn error_code(body: &[u8]) -> String {
    decode(body)
        .ok()
        .and_then(|v| v.get(1).and_then(Value::as_text).map(str::to_owned))
        .unwrap_or_default()
}

#[tokio::test]
async fn control_needs_the_control_header() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    let c = env.client();
    let r = c
        .send(Method::POST, "/mock/invites", None, &[])
        .await
        .unwrap();
    assert_eq!(r.status, 403, "{}", r.describe());
    assert_eq!(error_code(&r.body), "Forbidden");
    let r = c
        .send(
            Method::POST,
            "/mock/invites",
            None,
            &[("passreach-mock-control", "yes".to_owned())],
        )
        .await
        .unwrap();
    assert_eq!(r.status, 403, "only the value 1 counts");
    let r = c
        .send(Method::POST, "/mock/invites", None, &control_headers())
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.describe());
}

#[tokio::test]
async fn control_needs_a_loopback_host() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    let c = env.client();
    let port = env.base.rsplit(':').next().unwrap().to_owned();
    for host in [
        "evil.example".to_owned(),
        format!("evil.example:{port}"),
        format!("192.168.1.10:{port}"),
        format!("127.0.0.1.evil.example:{port}"),
    ] {
        let mut h = control_headers();
        h.push(("host", host.clone()));
        let r = c
            .send(Method::POST, "/mock/clock?advance=0", None, &h)
            .await
            .unwrap();
        assert_eq!(r.status, 421, "Host {host}: {}", r.describe());
        assert_eq!(error_code(&r.body), "MisdirectedRequest");
    }
    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ] {
        let mut h = control_headers();
        h.push(("host", host.clone()));
        let r = c
            .send(Method::POST, "/mock/clock?advance=0", None, &h)
            .await
            .unwrap();
        assert_eq!(r.status, 200, "Host {host}: {}", r.describe());
    }
    // The API itself is not restricted by Host.
    let r = c
        .send(
            Method::GET,
            "/v1/health",
            None,
            &[("host", "passreach.example".to_owned())],
        )
        .await
        .unwrap();
    r.ok("HealthResponse");
}

/// A browser must preflight a request with the control header; the mock
/// grants no preflight and sends no CORS header at all.
#[tokio::test]
async fn control_grants_no_cors() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    let c = env.client();
    let preflight = [
        ("origin", "http://evil.example".to_owned()),
        ("access-control-request-method", "POST".to_owned()),
        (
            "access-control-request-headers",
            "passreach-mock-control".to_owned(),
        ),
    ];
    let r = c
        .send(Method::OPTIONS, "/mock/reset", None, &preflight)
        .await
        .unwrap();
    assert!(!(200..300).contains(&r.status), "{}", r.describe());
    let mut h = control_headers();
    h.push(("origin", "http://evil.example".to_owned()));
    let r = c
        .send(Method::POST, "/mock/clock?advance=0", None, &h)
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.describe());
    for name in r.headers.keys() {
        assert!(
            !name.as_str().starts_with("access-control-"),
            "CORS header {name}"
        );
    }
}

/// Control endpoints naming an unknown account or vault answer `404`.
#[tokio::test]
async fn control_on_unknown_ids_is_not_found() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    let c = env.client();
    let unknown = "00112233445566778899aabbccddeeff";
    for path in [
        format!("/mock/quota?account={unknown}&limit=1"),
        format!("/mock/prune?vault={unknown}&before=1"),
        "/mock/restore?id=99".to_owned(),
    ] {
        let r = c
            .send(Method::POST, &path, None, &control_headers())
            .await
            .unwrap();
        assert_eq!(r.status, 404, "{path}: {}", r.describe());
        assert_eq!(error_code(&r.body), "NotFound");
    }
}

/// `clock?freeze=` takes 0 or 1 (its effect is used by `boundaries`).
#[tokio::test]
async fn clock_freeze_is_validated() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    let r = env
        .client()
        .send(
            Method::POST,
            "/mock/clock?freeze=2",
            None,
            &control_headers(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 400, "{}", r.describe());
}
