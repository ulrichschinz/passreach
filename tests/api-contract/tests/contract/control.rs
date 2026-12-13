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

/// An absolute-form target (`POST http://evil.example/mock/...`): its
/// authority replaces `Host` (RFC 9112 §3.2.2), so a non-loopback
/// authority is `421` even with a loopback `Host`, and a loopback one is
/// served. The API answers absolute-form as well and signs over the target
/// exactly as sent (api.md §1.3).
#[tokio::test]
async fn control_judges_the_authority_of_an_absolute_form_target() {
    use pr_mock_server::sign::{response_sig_input, verify_mock};
    use pr_mock_server::util::{b64url, unb64url};

    use crate::harness::{raw_exchange, raw_head};

    let env = Env::start().await;
    require!(env, Cap::Control, Cap::MockSignature);
    let host = env.base.trim_start_matches("http://").to_owned();
    let send = async |target: &str, host_header: &str| {
        let head = format!(
            "POST {target} HTTP/1.1\r\nhost: {host_header}\r\n\
             passreach-nonce: {}\r\npassreach-mock-control: 1\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n",
            b64url(&[5; 16])
        );
        raw_head(&raw_exchange(&env.base, head, Vec::new()).await)
    };
    for target in [
        "http://evil.example/mock/clock?advance=0".to_owned(),
        format!(
            "http://evil.example:{}/mock/clock?advance=0",
            host.rsplit(':').next().unwrap()
        ),
    ] {
        let h = send(&target, &host).await;
        assert!(h.starts_with("http/1.1 421"), "{target}: {h}");
    }
    let h = send(
        &format!("http://{host}/mock/clock?advance=0"),
        "evil.example",
    )
    .await;
    assert!(h.starts_with("http/1.1 200"), "loopback authority: {h}");

    // The API: signed over the absolute target as sent.
    let target = format!("http://{host}/v1/health");
    let nonce = [6u8; 16];
    let head = format!(
        "GET {target} HTTP/1.1\r\nhost: {host}\r\npassreach-nonce: {}\r\n\
         connection: close\r\n\r\n",
        b64url(&nonce)
    );
    let raw = raw_exchange(&env.base, head, Vec::new()).await;
    let h = raw_head(&raw);
    assert!(h.starts_with("http/1.1 200"), "{h}");
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let body = &raw[split + 4..];
    // Header values as sent (raw_head lower-cases them).
    let sig = String::from_utf8_lossy(&raw[..split])
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("passreach-server-sig")
                .then(|| v.trim().to_owned())
        })
        .and_then(|v| unb64url(&v))
        .expect("signed");
    let input = response_sig_input("GET", &target, &[], 200, body, &nonce);
    assert!(
        verify_mock(&env.server_pub, &input, &sig),
        "signature over {target}"
    );
}

/// A `/mock/*` request with more than one `Host` field is `400 BadRequest`
/// (RFC 9112 §3.2), whichever comes first, also with a loopback
/// absolute-form authority; the guard never picks one of them (F-05
/// critique round 3, m-B).
#[tokio::test]
async fn control_refuses_more_than_one_host() {
    use crate::harness::{raw_exchange, raw_head};

    let env = Env::start().await;
    require!(env, Cap::Control);
    let host = env.base.trim_start_matches("http://").to_owned();
    let send = async |target: &str, hosts: &[&str]| {
        let mut head = format!("POST {target} HTTP/1.1\r\n");
        for h in hosts {
            head.push_str(&format!("host: {h}\r\n"));
        }
        head.push_str(
            "passreach-mock-control: 1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        );
        raw_exchange(&env.base, head, Vec::new()).await
    };
    let absolute = format!("http://{host}/mock/clock?advance=0");
    for (target, hosts) in [
        ("/mock/clock?advance=0", [host.as_str(), "evil.example"]),
        ("/mock/clock?advance=0", ["evil.example", host.as_str()]),
        ("/mock/clock?advance=0", [host.as_str(), host.as_str()]),
        (absolute.as_str(), [host.as_str(), host.as_str()]),
    ] {
        let raw = send(target, &hosts).await;
        let h = raw_head(&raw);
        assert!(h.starts_with("http/1.1 400"), "{target} {hosts:?}: {h}");
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(error_code(&raw[split + 4..]), "BadRequest", "{hosts:?}");
    }
    // One loopback Host is still served.
    let h = raw_head(&send("/mock/clock?advance=0", &[host.as_str()]).await);
    assert!(h.starts_with("http/1.1 200"), "{h}");
}

/// The control endpoints validate their own parameters (`400`), and a body
/// above the configured request limit is a signed `413` there as well.
/// Error-site mutation found these refusals untested (F-05 fix round 2).
#[tokio::test]
async fn control_parameters_are_validated() {
    let mut config = pr_mock_server::Config::default();
    config.limits.request = 4096;
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::Config);
    let c = env.client();
    for path in [
        "/mock/invites?token=abcd",
        "/mock/faults/error?code=NoSuchCode",
        "/mock/faults/stale-head?counter=1",
        "/mock/prune?before=1",
        "/mock/prune?vault=00112233445566778899aabbccddeeff&records=2",
        "/mock/config?page=0",
        "/mock/rate-limits?on=2",
        "/mock/rate-limits?pair=0",
        "/mock/quota?limit=1",
    ] {
        let r = c
            .send(Method::POST, path, None, &control_headers())
            .await
            .unwrap();
        assert_eq!(r.status, 400, "{path}: {}", r.describe());
        assert_eq!(error_code(&r.body), "BadRequest", "{path}");
    }
    let r = c
        .send(
            Method::POST,
            "/mock/clock?advance=0",
            Some(&[0u8; 4097]),
            &control_headers(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 413, "{}", r.describe());
    assert_eq!(error_code(&r.body), "TooLarge");
    assert!(!r.unsigned);
}
