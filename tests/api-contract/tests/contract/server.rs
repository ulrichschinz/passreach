// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `GET /v1/server`, `GET /v1/health` and the general rules of api.md §1:
//! signatures on every response, nonce, error bodies, limits, ids, queries,
//! authentication of token endpoints.

use http::Method;
use pr_mock_server::cbor::Value;
use pr_mock_server::util::{b64url, h};

use pr_mock_server::Config;
use pr_mock_server::server::PROTOCOL_MAX_BODY;

use crate::harness::{Cap, Env, raw_exchange, raw_head};
use crate::require;
use crate::sample::vb;

#[tokio::test]
async fn server_info_names_identity_limits_and_capabilities() {
    let env = Env::start().await;
    let v = env
        .client()
        .get("/v1/server")
        .await
        .ok("ServerInfoResponse");
    let public = v.get(2).and_then(Value::as_bytes).unwrap();
    assert_eq!(public.len(), 2689);
    assert_eq!(v.get(1).and_then(Value::as_bytes).unwrap(), &h(public)[..]);
    // Defaults of api.md §1.5 unless the operator lowered them.
    for (k, max) in [
        (1, 262_144),
        (2, 500),
        (3, 8_388_608),
        (4, 104_857_600),
        (5, 9_437_184),
        (6, 4_194_304),
        (7, 10_000),
        (8, 500),
    ] {
        let got = env.limit(k);
        assert!(got >= 1 && got <= max, "limit {k} = {got}");
    }
}

#[tokio::test]
async fn health_is_ok_primary() {
    let env = Env::start().await;
    let r = env.client().get("/v1/health").await;
    r.ok("HealthResponse");
    assert_eq!(r.body, vb("HealthResponse", "primary"));
}

#[tokio::test]
async fn missing_nonce_is_bad_request_and_signed() {
    let env = Env::start().await;
    // An empty or short nonce is invalid; the error is still signed.
    for bad in ["", "AAAA", "not base64!"] {
        let r = env
            .client()
            .send(
                Method::GET,
                "/v1/health",
                None,
                &[("passreach-nonce", bad.to_owned())],
            )
            .await;
        let r = r.unwrap_or_else(|e| panic!("nonce {bad:?}: {e}"));
        r.err("BadRequest");
        assert!(!r.unsigned);
    }
}

#[tokio::test]
async fn unknown_endpoint_is_not_found_with_error_body() {
    let env = Env::start().await;
    env.client().get("/v1/nothing-here").await.err("NotFound");
    env.client().get("/v2/server").await.err("NotFound");
}

#[tokio::test]
async fn wrong_method_is_rejected_with_error_body() {
    let env = Env::start().await;
    let r = env
        .client()
        .send(Method::DELETE, "/v1/health", None, &[])
        .await
        .unwrap();
    assert!(r.status >= 400 && r.status < 500, "{}", r.describe());
}

#[tokio::test]
async fn unknown_query_parameter_and_bad_ids_are_bad_requests() {
    let env = Env::start().await;
    let c = env.client();
    c.get("/v1/health?x=1").await.err("BadRequest");
    let aid = "e925e19216b213b4c2e8e88780af1379";
    c.get(&format!(
        "/v1/account/bootstrap?account_id={}",
        aid.to_uppercase()
    ))
    .await
    .err("BadRequest");
    c.get("/v1/account/bootstrap?account_id=e925")
        .await
        .err("BadRequest");
    c.get(&format!("/v1/account/bootstrap?account_id={aid}&after=01"))
        .await
        .err("BadRequest");
    c.get(&format!("/v1/account/bootstrap?account_id={aid}&after=-1"))
        .await
        .err("BadRequest");
    c.get(&format!(
        "/v1/account/bootstrap?account_id={aid}&account_id={aid}"
    ))
    .await
    .err("BadRequest");
    c.get("/v1/pairing/ZZ").await.err("BadRequest");
}

/// A body above the configured limit but within the protocol ceiling is
/// read to its end and answered `413 TooLarge`, signed over `H(body as
/// sent)` (api.md §1.7; the client verifies with the body it sent).
#[tokio::test]
async fn body_over_the_configured_limit_is_a_signed_too_large() {
    let mut config = Config::default();
    config.limits.request = 4096;
    let env = Env::start_with(config).await;
    require!(env, Cap::Config);
    assert_eq!(env.limit(5), 4096);
    let c = env.client();
    let r = c.post("/v1/accounts", &vec![0u8; 4097]).await;
    r.err("TooLarge");
    assert!(!r.unsigned);
    // At the limit the body is read and judged by its content.
    c.post("/v1/accounts", &vec![0u8; 4096])
        .await
        .err("BadRequest");
    // Order (§1.7): nonce, then path, then the body limit.
    let big = vec![0u8; 4097];
    c.send(
        Method::POST,
        "/v1/accounts",
        Some(&big),
        &[("passreach-nonce", "AAAA".to_owned())],
    )
    .await
    .unwrap()
    .err("BadRequest");
    c.post("/v1/no-such-endpoint", &big).await.err("NotFound");
}

/// A body above the protocol ceiling (9 437 184 bytes) gets an unsigned
/// `413` without body and `Connection: close`; with such a
/// `Content-Length` the server reads nothing (api.md §1.7).
#[tokio::test]
async fn body_over_the_protocol_ceiling_is_unsigned_and_closes() {
    let env = Env::start().await;
    let host = env.base.trim_start_matches("http://").to_owned();
    // Declared above the ceiling, nothing sent: answered at once.
    let head = format!(
        "POST /v1/accounts HTTP/1.1\r\nhost: {host}\r\npassreach-nonce: {}\r\n\
         content-type: application/cbor\r\ncontent-length: {}\r\n\r\n",
        b64url(&[9; 16]),
        PROTOCOL_MAX_BODY + 1
    );
    let started = std::time::Instant::now();
    let resp = raw_exchange(&env.base, head, Vec::new()).await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the server waited for the body"
    );
    let h = raw_head(&resp);
    assert!(h.starts_with("http/1.1 413"), "{h}");
    assert!(h.contains("connection: close"), "{h}");
    assert!(!h.contains("passreach-server-sig"), "{h}");
    assert!(h.contains("content-length: 0"), "{h}");
    // Chunked, without a declared length: reading stops at the ceiling.
    let head = format!(
        "POST /v1/accounts HTTP/1.1\r\nhost: {host}\r\npassreach-nonce: {}\r\n\
         content-type: application/cbor\r\ntransfer-encoding: chunked\r\n\r\n",
        b64url(&[9; 16])
    );
    let n = PROTOCOL_MAX_BODY + 1;
    let mut body = format!("{n:x}\r\n").into_bytes();
    body.extend(std::iter::repeat_n(0u8, n));
    body.extend_from_slice(b"\r\n0\r\n\r\n");
    let h = raw_head(&raw_exchange(&env.base, head, body).await);
    assert!(h.starts_with("http/1.1 413"), "{h}");
    assert!(h.contains("connection: close"), "{h}");
    assert!(!h.contains("passreach-server-sig"), "{h}");
}

/// The protocol ceiling exactly (api.md §1.7, `protocol.md` §2.4): a body
/// of 9 437 184 bytes is read and gets a signed answer; one byte more gets
/// the unsigned `413` with `Connection: close`. The numbers are literals on
/// purpose, so a wrong constant in the server cannot pass.
#[tokio::test]
async fn body_exactly_at_the_protocol_ceiling_is_signed_one_more_is_not() {
    let env = Env::start().await;
    let host = env.base.trim_start_matches("http://").to_owned();
    for (n, signed) in [(9_437_184usize, true), (9_437_185, false)] {
        let head = format!(
            "POST /v1/accounts HTTP/1.1\r\nhost: {host}\r\npassreach-nonce: {}\r\n\
             content-type: application/cbor\r\ncontent-length: {n}\r\n\
             connection: close\r\n\r\n",
            b64url(&[9; 16])
        );
        let h = raw_head(&raw_exchange(&env.base, head, vec![0u8; n]).await);
        if signed {
            // Judged by its content (or the configured limit): signed.
            assert!(
                h.starts_with("http/1.1 400") || h.starts_with("http/1.1 413"),
                "{n}: {h}"
            );
            assert!(
                h.contains("passreach-server-sig"),
                "{n} must be signed: {h}"
            );
        } else {
            assert!(h.starts_with("http/1.1 413"), "{n}: {h}");
            assert!(
                !h.contains("passreach-server-sig"),
                "{n} must be unsigned: {h}"
            );
            assert!(h.contains("connection: close"), "{n}: {h}");
        }
    }
}

/// Methods outside `GET/POST/PUT/DELETE` get an unsigned `400`, targets
/// above 2048 bytes an unsigned `414`, both with `Connection: close`; a
/// target of exactly 2048 bytes is still answered and signed (api.md §1.7).
#[tokio::test]
async fn unsignable_methods_and_targets_get_unsigned_answers() {
    let env = Env::start().await;
    let c = env.client();
    for m in ["PATCH", "OPTIONS", "TRACE", "FOO"] {
        let method = Method::from_bytes(m.as_bytes()).unwrap();
        let r = c
            .send_unchecked(method, "/v1/health", None, &[])
            .await
            .unwrap();
        assert_eq!(r.status, 400, "{m}");
        assert!(r.unsigned, "{m} must be unsigned");
        assert!(r.body.is_empty(), "{m}: no body");
        assert_eq!(
            r.headers.get("connection").and_then(|v| v.to_str().ok()),
            Some("close"),
            "{m}"
        );
    }
    let at = |len: usize| {
        let base = "/v1/health?x=";
        format!("{base}{}", "a".repeat(len - base.len()))
    };
    let r = c
        .send_unchecked(Method::GET, &at(2049), None, &[])
        .await
        .unwrap();
    assert_eq!(r.status, 414);
    assert!(r.unsigned && r.body.is_empty());
    assert_eq!(
        r.headers.get("connection").and_then(|v| v.to_str().ok()),
        Some("close")
    );
    // 2048 bytes: a signed answer (here: the unknown parameter).
    c.get(&at(2048)).await.err("BadRequest");
}

/// api.md §1.7: a repeated nonce header, padding and the all-zero nonce are
/// invalid; the `400` is signed over 16 zero bytes (the harness verifies
/// it so). Fault switches with codes other than `429`/`503` do not apply to
/// such a request, because only `400`, `429` and `503` carry the zero nonce.
#[tokio::test]
async fn repeated_padded_and_zero_nonces_are_bad_requests() {
    let env = Env::start().await;
    let c = env.client();
    let good = b64url(&[5; 16]);
    let cases: Vec<Vec<(&str, String)>> = vec![
        vec![("passreach-nonce", b64url(&[0; 16]))],
        vec![("passreach-nonce", format!("{good}=="))],
        vec![
            ("passreach-nonce", good.clone()),
            ("passreach-nonce", b64url(&[6; 16])),
        ],
        vec![
            ("passreach-nonce", good.clone()),
            ("passreach-nonce", good.clone()),
        ],
    ];
    for h in &cases {
        let r = c
            .send(Method::GET, "/v1/health", None, h)
            .await
            .unwrap_or_else(|e| panic!("{h:?}: {e}"));
        r.err("BadRequest");
        assert!(!r.unsigned);
    }
    if env.has(Cap::Control) {
        env.fault("error?code=HeadMoved&count=1&path=/v1/health")
            .await;
        c.send(Method::GET, "/v1/health", None, &cases[0])
            .await
            .unwrap()
            .err("BadRequest");
        c.get("/v1/health").await.err("HeadMoved");
        env.fault("error?code=RateLimited&count=1&path=/v1/health")
            .await;
        c.send(Method::GET, "/v1/health", None, &cases[0])
            .await
            .unwrap()
            .err("RateLimited");
    }
}

/// Any query string, also a bare `?`, on an endpoint without parameters is
/// `BadRequest`, for `POST` endpoints as well (api.md §1.1).
#[tokio::test]
async fn query_on_an_endpoint_without_parameters_is_a_bad_request() {
    let env = Env::start().await;
    let c = env.client();
    c.get("/v1/health?").await.err("BadRequest");
    c.get("/v1/server?a=1").await.err("BadRequest");
    c.post("/v1/accounts?x=1", &vb("CreateAccountRequest", "basic"))
        .await
        .err("BadRequest");
    c.post("/v1/auth/challenge?", &vb("AuthChallengeRequest", "basic"))
        .await
        .err("BadRequest");
    c.get("/v1/account?x=1").await.err("BadRequest");
}

/// Path ids, number segments and query parameters are step 3 of api.md
/// §1.7, before authentication (step 4): a malformed target on a Token
/// endpoint is `400` without a token as well as with an unknown one, never
/// `401` (§1.1: 32 lowercase hex digits; canonical decimals; only the
/// listed parameters, each once).
#[tokio::test]
async fn malformed_targets_are_bad_requests_before_authentication() {
    let env = Env::start().await;
    let x = "00112233445566778899aabbccddeeff";
    let upper = x.to_uppercase();
    let targets: Vec<(Method, String, Option<Vec<u8>>)> = vec![
        (Method::GET, format!("/v1/vaults/{upper}/commits"), None),
        (Method::GET, "/v1/vaults/zz/snapshot".into(), None),
        (Method::GET, "/v1/blobs/xyz".into(), None),
        (Method::GET, format!("/v1/vaults/{x}/records/{x}/01"), None),
        (
            Method::GET,
            format!("/v1/vaults/{x}/records/{upper}/1"),
            None,
        ),
        (Method::GET, format!("/v1/vaults/{x}/records/{x}/-1"), None),
        (
            Method::GET,
            format!("/v1/vaults/{x}/records/{x}/18446744073709551616"),
            None,
        ),
        (
            Method::PUT,
            format!("/v1/blobs/{x}/chunks/x"),
            Some(vec![1]),
        ),
        (
            Method::PUT,
            format!("/v1/pairing/{upper}/payload"),
            Some(vb("PairingHandover", "basic")),
        ),
        (Method::GET, "/v1/account/chain?bogus=1".into(), None),
        (Method::GET, "/v1/account/chain?after=01".into(), None),
        (
            Method::GET,
            "/v1/account/chain?after=0&after=1".into(),
            None,
        ),
        (Method::GET, "/v1/account/chain?after".into(), None),
        (Method::GET, format!("/v1/vaults/{x}/commits?limit=x"), None),
        (
            Method::GET,
            format!("/v1/vaults/{x}/snapshot?after=1"),
            None,
        ),
        (Method::GET, "/v1/audit?after=+1".into(), None),
    ];
    let anonymous = env.client();
    let unknown = env.client().with_token(&[7u8; 32]);
    for (m, path, body) in &targets {
        for c in [&anonymous, &unknown] {
            let r = c
                .send(m.clone(), path, body.as_deref(), &[])
                .await
                .unwrap_or_else(|e| panic!("{m} {path}: {e}"));
            assert_eq!(r.status, 400, "{m} {path}: {}", r.describe());
            r.err("BadRequest");
        }
    }
    // Well-formed targets without a token still get 401.
    anonymous
        .get(&format!("/v1/vaults/{x}/records/{x}/0"))
        .await
        .err("Unauthorized");
    anonymous
        .get(&format!("/v1/vaults/{x}/snapshot?after={x}"))
        .await
        .err("Unauthorized");
}

#[tokio::test]
async fn empty_and_non_cbor_bodies_are_bad_requests() {
    let env = Env::start().await;
    let c = env.client();
    c.post("/v1/auth/challenge", b"").await.err("BadRequest");
    c.post("/v1/auth/challenge", b"{\"device\": 1}")
        .await
        .err("BadRequest");
    c.post("/v1/auth/challenge", &[0xa0])
        .await
        .err("BadRequest");
}

/// Every token endpoint answers `Unauthorized` without a token and with an
/// unknown one. Bodies are valid vectors so that only authentication fails.
#[tokio::test]
async fn token_endpoints_require_a_session() {
    let env = Env::start().await;
    let vid = "6d8b4dc56cfb441f8323d89e55117488";
    let x = "00112233445566778899aabbccddeeff";
    let cases: Vec<(Method, String, Option<Vec<u8>>)> = vec![
        (
            Method::POST,
            "/v1/pairing".into(),
            Some(vb("PairingCreateRequest", "basic")),
        ),
        (
            Method::PUT,
            format!("/v1/pairing/{x}/payload"),
            Some(vb("PairingHandover", "basic")),
        ),
        (Method::POST, "/v1/auth/logout".into(), None),
        (Method::GET, "/v1/account".into(), None),
        (Method::GET, "/v1/account/chain".into(), None),
        (
            Method::POST,
            "/v1/account/chain".into(),
            Some(vb("ChainAppendRequest", "device-add")),
        ),
        (
            Method::PUT,
            "/v1/account/verifiers".into(),
            Some(vb("VerifierUpdateRequest", "k-auth")),
        ),
        (
            Method::POST,
            "/v1/account/reconcile".into(),
            Some(vb("ReconcileRequest", "basic")),
        ),
        (
            Method::PUT,
            "/v1/account/envelope".into(),
            Some(vb("EnvelopeUpdateRequest", "basic")),
        ),
        (
            Method::PUT,
            "/v1/account/rekey".into(),
            Some(vb("RekeyRequest", "basic")),
        ),
        (
            Method::PUT,
            "/v1/account/recovery".into(),
            Some(vb("RecoveryUpdateRequest", "basic")),
        ),
        (Method::GET, "/v1/account/grants".into(), None),
        (Method::GET, "/v1/devices".into(), None),
        (
            Method::POST,
            "/v1/vaults".into(),
            Some(vb("CreateVaultRequest", "basic")),
        ),
        (
            Method::GET,
            format!("/v1/vaults/{vid}/commits?after=0"),
            None,
        ),
        (
            Method::POST,
            format!("/v1/vaults/{vid}/commits"),
            Some(vb("CommitPushRequest", "basic")),
        ),
        (Method::GET, format!("/v1/vaults/{vid}/snapshot"), None),
        (Method::GET, format!("/v1/vaults/{vid}/records/{x}/1"), None),
        (
            Method::POST,
            "/v1/blobs".into(),
            Some(vb("BlobCreateRequest", "basic")),
        ),
        (
            Method::PUT,
            format!("/v1/blobs/{x}/chunks/0"),
            Some(vec![1, 2, 3]),
        ),
        (
            Method::POST,
            format!("/v1/blobs/{x}/complete"),
            Some(vb("BlobCompleteRequest", "basic")),
        ),
        (Method::GET, format!("/v1/blobs/{x}"), None),
        (Method::GET, "/v1/events".into(), None),
        (Method::GET, "/v1/audit".into(), None),
    ];
    let anonymous = env.client();
    let unknown = env.client().with_token(&[7u8; 32]);
    for (m, path, body) in &cases {
        for c in [&anonymous, &unknown] {
            let r = c
                .send(m.clone(), path, body.as_deref(), &[])
                .await
                .unwrap_or_else(|e| panic!("{m} {path}: {e}"));
            assert_eq!(r.status, 401, "{m} {path}: {}", r.describe());
            r.err("Unauthorized");
        }
    }
    // A malformed Authorization header is also Unauthorized.
    let r = env
        .client()
        .send(
            Method::GET,
            "/v1/account",
            None,
            &[("authorization", format!("Bearer {}", b64url(&[1; 32])))],
        )
        .await
        .unwrap();
    r.err("Unauthorized");
}

#[tokio::test]
async fn response_signature_binds_the_nonce_and_status() {
    let env = Env::start().await;
    require!(env, Cap::MockSignature);
    // The client verifies every response; a second server identity must not
    // verify the first one's responses.
    let other = pr_mock_server::sign::MockSigner::from_seed(b"another server");
    assert_ne!(other.server_id(), env.server_id);
    let input =
        pr_mock_server::sign::response_sig_input("GET", "/v1/health", b"", 200, &[0xa0], &[1; 16]);
    let sig = other.sign(&input);
    assert!(!pr_mock_server::sign::verify_mock(
        &env.server_pub,
        &input,
        &sig
    ));
}

/// api.md §1.1: CBOR bodies are `application/cbor`, blob chunks
/// `application/octet-stream`; a missing or wrong type is `BadRequest`
/// (ADR 0503) and is checked before authentication.
#[tokio::test]
async fn request_content_type_is_enforced() {
    let env = Env::start().await;
    let c = env.client();
    let ct = |v: &str| vec![("content-type", v.to_owned())];
    let body = vb("AuthChallengeRequest", "basic");
    for bad in [
        "",
        "application/json",
        "application/octet-stream",
        "text/plain",
    ] {
        let r = c
            .send(Method::POST, "/v1/auth/challenge", Some(&body), &ct(bad))
            .await
            .unwrap();
        r.err("BadRequest");
    }
    // Exactly the media type, no parameters, no other spelling (SCR-03).
    for bad in [
        "Application/CBOR",
        "application/cbor; charset=utf-8",
        "application/cbor;",
        "application/cbor, application/cbor",
    ] {
        c.send(Method::POST, "/v1/auth/challenge", Some(&body), &ct(bad))
            .await
            .unwrap()
            .err("BadRequest");
    }
    c.send(
        Method::POST,
        "/v1/auth/challenge",
        Some(&body),
        &ct("application/cbor"),
    )
    .await
    .unwrap()
    .err("UnknownDevice");
    // PUT endpoints with CBOR bodies.
    let envelope = vb("EnvelopeUpdateRequest", "basic");
    c.send(
        Method::PUT,
        "/v1/account/envelope",
        Some(&envelope),
        &ct("application/octet-stream"),
    )
    .await
    .unwrap()
    .err("BadRequest");
    c.send(Method::PUT, "/v1/account/envelope", Some(&envelope), &[])
        .await
        .unwrap()
        .err("Unauthorized");
    // Blob chunks are raw bytes.
    let chunk = "/v1/blobs/00112233445566778899aabbccddeeff/chunks/0";
    for bad in ["", "application/cbor"] {
        c.send(Method::PUT, chunk, Some(&[1, 2, 3]), &ct(bad))
            .await
            .unwrap()
            .err("BadRequest");
    }
    c.send(Method::PUT, chunk, Some(&[1, 2, 3]), &[])
        .await
        .unwrap()
        .err("Unauthorized");
    // A request without a body (logout, every GET) ignores the type; a body
    // where none is taken is `BadRequest` (api.md §1.1).
    for t in ["", "text/plain"] {
        c.send(Method::POST, "/v1/auth/logout", Some(&[]), &ct(t))
            .await
            .unwrap()
            .err("Unauthorized");
    }
    c.send(Method::POST, "/v1/auth/logout", Some(&[0xa0]), &[])
        .await
        .unwrap()
        .err("BadRequest");
    c.send(Method::GET, "/v1/health", Some(&[0xa0]), &[])
        .await
        .unwrap()
        .err("BadRequest");
    c.send(Method::GET, "/v1/health", Some(&[]), &ct("text/plain"))
        .await
        .unwrap()
        .ok("HealthResponse");
}

/// The body of a request whose token is unknown is hashed but not held: it
/// is refused like any other, and it takes no room from signed-in devices
/// (ADR 0738).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bodies_with_unknown_tokens_take_no_room() {
    use tokio::io::AsyncWriteExt;
    let mut config = Config::default();
    // Beside the 64 KiB that every body may have.
    config.conn.token_bodies = 256 << 10;
    // In this process: the control endpoints cannot change this limit.
    let mock = pr_mock_server::MockServer::start(config).await.unwrap();
    let env = Env::with_mock(mock).await;
    let (acc, client) = crate::fixtures::Account::create(&env).await;
    let path = format!(
        "/v1/vaults/{}/commits",
        crate::fixtures::hexs(&acc.personal.id)
    );
    let unknown = env.client().with_token(&[9; 32]);
    unknown
        .post(&path, &vec![0; 1 << 20])
        .await
        .err("Unauthorized");

    // A client that sends 300 KiB of 1 MiB and then nothing more.
    let stall = async |token: &[u8]| {
        let addr = env.base.strip_prefix("http://").unwrap();
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\npassreach-nonce: {}\r\n\
             Authorization: PassReach {}\r\nContent-Type: application/cbor\r\n\
             Content-Length: 1048576\r\n\r\n",
            b64url(&[7; 16]),
            b64url(token)
        );
        s.write_all(head.as_bytes()).await.unwrap();
        s.write_all(&vec![0; 300 << 10]).await.unwrap();
        s
    };
    let pause = || tokio::time::sleep(std::time::Duration::from_millis(50));
    let body = vec![0; 200 << 10];
    let _a = stall(&[9; 32]).await;
    let _b = stall(&[8; 32]).await;
    for _ in 0..10 {
        // Held, read and only then found malformed.
        client.post(&path, &body).await.err("BadRequest");
        pause().await;
    }
    // The same from a signed-in device does take the room. Again each time:
    // one that arrives beside a post finds no room and holds nothing.
    let token = crate::fixtures::login(&env, &acc.device).await;
    let mut open = Vec::new();
    loop {
        open.push(stall(&token).await);
        pause().await;
        if client.post(&path, &body).await.status == 503 {
            break;
        }
        assert!(open.len() < 100, "the pool is never used up");
    }
}
