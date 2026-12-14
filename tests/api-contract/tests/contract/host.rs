// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The target-host rule on `/v1/*` for HTTP/1.1 (api.md §1.1, ADR 0127,
//! SCR-08): exactly one `Host` field; an absolute-form target's authority
//! replaces it but the field is still required. Otherwise `400 BadRequest`
//! at §1.7 step 3, signed like every response. The mock speaks only
//! HTTP/1.1; the HTTP/2 half is tested against `passreachd` (T-01).

use pr_mock_server::cbor::decode;
use pr_mock_server::sign::{response_sig_input, verify_mock};
use pr_mock_server::util::{b64url, unb64url};

use crate::harness::{Cap, Env, raw_exchange};
use crate::require;
use crate::sample::vb;

/// One raw HTTP/1.x exchange: the status, the error code of a CBOR error
/// body (if any), and whether the signature verifies.
struct Answer {
    status: u16,
    code: Option<String>,
    signed: bool,
}

/// Sends `method target` with these `Host` fields and extra header lines,
/// a fresh nonce and `body`, and reads the answer.
async fn send(
    env: &Env,
    version: &str,
    method: &str,
    target: &str,
    hosts: &[&str],
    extra: &str,
    body: &[u8],
) -> Answer {
    let nonce = [0x2a; 16];
    let mut head = format!("{method} {target} {version}\r\n");
    for h in hosts {
        head.push_str(&format!("Host: {h}\r\n"));
    }
    head.push_str(&format!("PassReach-Nonce: {}\r\n", b64url(&nonce)));
    head.push_str(extra);
    if !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let raw = raw_exchange(&env.base, head, body.to_vec()).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no answer to {method} {target} {hosts:?}"));
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let resp_body = &raw[split + 4..];
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("status line: {head}"));
    let sig = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("passreach-server-sig")
            .then(|| unb64url(v.trim()))
            .flatten()
    });
    let signed = sig.is_some_and(|sig| {
        !env.has(Cap::MockSignature)
            || verify_mock(
                &env.server_pub,
                &response_sig_input(method, target, body, status, resp_body, &nonce),
                &sig,
            )
    });
    let code = decode(resp_body).ok().and_then(|v| {
        v.get(1)
            .and_then(pr_mock_server::cbor::Value::as_text)
            .map(str::to_owned)
    });
    Answer {
        status,
        code,
        signed,
    }
}

#[track_caller]
fn bad_request(a: &Answer, what: &str) {
    assert_eq!(a.status, 400, "{what}");
    assert_eq!(a.code.as_deref(), Some("BadRequest"), "{what}");
    assert!(a.signed, "{what}: the 400 is signed");
}

/// Exactly one `Host` field: no field, or two (equal or not, in either
/// order), is `400 BadRequest`, signed; one is answered normally.
#[tokio::test]
async fn v1_requests_need_exactly_one_host_field() {
    let env = Env::start().await;
    let host = env.base.trim_start_matches("http://").to_owned();
    let v11 = "HTTP/1.1";
    let one = send(&env, v11, "GET", "/v1/health", &[&host], "", &[]).await;
    assert_eq!(one.status, 200);
    assert!(one.signed);
    for hosts in [
        vec![],
        vec![host.as_str(), host.as_str()],
        vec![host.as_str(), "evil.example"],
        vec!["evil.example", host.as_str()],
        vec![host.as_str(), host.as_str(), host.as_str()],
    ] {
        for (method, target) in [("GET", "/v1/health"), ("GET", "/v1/server")] {
            let a = send(&env, v11, method, target, &hosts, "", &[]).await;
            bad_request(&a, &format!("{target} {hosts:?}"));
        }
    }
    // Also on an endpoint with a body.
    let a = send(
        &env,
        v11,
        "PUT",
        "/v1/pairing/00112233445566778899aabbccddeeff/hello",
        &[],
        "Content-Type: application/cbor\r\n",
        &vb("PairingHello", "basic"),
    )
    .await;
    bad_request(&a, "hello without Host");
}

/// An absolute-form target's authority replaces `Host` (RFC 9112 §3.2.2),
/// but the request still needs exactly one `Host` field: none or two is
/// `400`; one, even with another value, is answered.
#[tokio::test]
async fn absolute_form_targets_still_need_one_host_field() {
    let env = Env::start().await;
    let host = env.base.trim_start_matches("http://").to_owned();
    let target = format!("http://{host}/v1/health");
    let v11 = "HTTP/1.1";
    let a = send(&env, v11, "GET", &target, &[&host], "", &[]).await;
    assert_eq!(a.status, 200);
    let a = send(&env, v11, "GET", &target, &["other.example"], "", &[]).await;
    assert_eq!(a.status, 200, "the target's authority is used");
    let a = send(&env, v11, "GET", &target, &[], "", &[]).await;
    bad_request(&a, "absolute form without Host");
    let a = send(&env, v11, "GET", &target, &[&host, &host], "", &[]).await;
    bad_request(&a, "absolute form with two Host fields");
}

/// The `Host` check is part of §1.7 step 3: after the nonce (step 2) and
/// the path (`404` for a path that names no endpoint), before the
/// authentication of a Token endpoint (step 4: `400`, not `401`), and
/// before the configured body limit (`400`, not `413`).
#[tokio::test]
async fn host_check_sits_at_step_3() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    let host = env.base.trim_start_matches("http://").to_owned();
    let v11 = "HTTP/1.1";
    let two = [host.as_str(), host.as_str()];
    let a = send(&env, v11, "GET", "/v1/no-such-endpoint", &two, "", &[]).await;
    assert_eq!(a.status, 404, "the path comes first");
    assert_eq!(a.code.as_deref(), Some("NotFound"));
    let a = send(&env, v11, "GET", "/v1/account", &two, "", &[]).await;
    bad_request(&a, "token endpoint without a token");
    let a = send(
        &env,
        v11,
        "GET",
        "/v1/account",
        &two,
        &format!("Authorization: PassReach {}\r\n", b64url(&[7; 32])),
        &[],
    )
    .await;
    bad_request(&a, "token endpoint with an unknown token");
    env.control_raw("/mock/config?request=64").await;
    let big = vec![0u8; 65];
    let a = send(
        &env,
        v11,
        "POST",
        "/v1/auth/challenge",
        &[],
        "Content-Type: application/cbor\r\n",
        &big,
    )
    .await;
    bad_request(&a, "body above the configured limit without Host");
    let a = send(
        &env,
        v11,
        "POST",
        "/v1/auth/challenge",
        &[&host],
        "Content-Type: application/cbor\r\n",
        &big,
    )
    .await;
    assert_eq!(a.status, 413, "with one Host the body limit decides");
}

/// The rule covers every HTTP/1.x request: an HTTP/1.0 request, which
/// RFC 9112 does not oblige to send `Host`, still needs exactly one under
/// `/v1/` (ADR 0503 amendment of 2026-12-14: no request names no host).
#[tokio::test]
async fn http_1_0_requests_need_one_host_field_too() {
    let env = Env::start().await;
    let host = env.base.trim_start_matches("http://").to_owned();
    let a = send(&env, "HTTP/1.0", "GET", "/v1/health", &[], "", &[]).await;
    bad_request(&a, "HTTP/1.0 without Host");
    let a = send(&env, "HTTP/1.0", "GET", "/v1/health", &[&host], "", &[]).await;
    assert_eq!(a.status, 200);
}
