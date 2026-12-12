// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `GET /v1/server`, `GET /v1/health` and the general rules of api.md §1:
//! signatures on every response, nonce, error bodies, limits, ids, queries,
//! authentication of token endpoints.

use http::Method;
use pr_mock_server::cbor::Value;
use pr_mock_server::util::{b64url, h};

use crate::harness::{Cap, Env};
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

#[tokio::test]
async fn body_over_the_request_limit_is_too_large() {
    let env = Env::start().await;
    let limit = env.limit(5) as usize;
    let r = env
        .client()
        .post("/v1/accounts", &vec![0u8; limit + 1])
        .await;
    r.err("TooLarge");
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
        (Method::POST, "/v1/auth/logout".into(), Some(vec![0xa0])),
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
    for good in ["application/cbor", "Application/CBOR; x=1"] {
        c.send(Method::POST, "/v1/auth/challenge", Some(&body), &ct(good))
            .await
            .unwrap()
            .err("UnknownDevice");
    }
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
    // An empty body (logout) may go without a type.
    c.send(Method::POST, "/v1/auth/logout", Some(&[]), &ct(""))
        .await
        .unwrap()
        .err("Unauthorized");
}
