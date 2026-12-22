// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Rate limits of api.md §1.6 and the signing budget of §1.3 (SCR-03 F-05
//! item 17). The mock enforces them only when switched on through
//! `/mock/rate-limits`; these tests set small values and freeze the clock.

use http::Method;
use pr_mock_server::cbor::Value;

use crate::fixtures::{Account, Ids, b, hexs};
use crate::harness::{Cap, Client, Env};
use crate::require;
use crate::sample::vb;

/// A header that moves a request to another source (the mock trusts it
/// only with `xff=1`, standing in for `trusted_proxy`). The header carries
/// addresses, so a name becomes one.
fn from(source: &str) -> Vec<(&'static str, String)> {
    let n = source
        .bytes()
        .fold(0u32, |n, b| n.wrapping_mul(31).wrapping_add(b.into()));
    let [_, a, b, c] = n.to_be_bytes();
    vec![("x-forwarded-for", format!("10.{a}.{b}.{c}"))]
}

async fn status(c: &Client, m: Method, path: &str, body: Option<&[u8]>, src: &str) -> u16 {
    c.send(m, path, body, &from(src))
        .await
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .status
}

fn retry_after(r: &crate::harness::Resp) -> u64 {
    r.headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .expect("Retry-After")
}

/// 30/min per source (here 4) for unauthenticated endpoints and unknown
/// paths; never for `auth/*`, restore or a valid token; another source has
/// its own count; refused requests count too.
#[tokio::test]
async fn per_source_limit_covers_unauthenticated_endpoints_only() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    env.control_raw("/mock/rate-limits?on=1&source=4&xff=1")
        .await;
    env.freeze_clock().await;
    let c = env.client();
    let src = "10.0.0.1";
    let aid = hexs(&acc.id);
    let pid = hexs(&Ids::new().id());
    assert_eq!(status(&c, Method::GET, "/v1/health", None, src).await, 200);
    assert_eq!(status(&c, Method::GET, "/v1/server", None, src).await, 200);
    assert_eq!(status(&c, Method::GET, "/v1/nothing", None, src).await, 404);
    let boot = format!("/v1/account/bootstrap?account_id={aid}");
    assert_eq!(status(&c, Method::GET, &boot, None, src).await, 200);
    // The fifth: 429, signed, with Retry-After; checked before the mailbox
    // lookup (an unknown mailbox would be 404).
    let r = c
        .send(
            Method::PUT,
            &format!("/v1/pairing/{pid}/hello"),
            Some(&vb("PairingHello", "basic")),
            &from(src),
        )
        .await
        .unwrap();
    r.err("RateLimited");
    assert!(!r.unsigned);
    assert_eq!(retry_after(&r), 60);
    // Not limited per source: auth/*, restore, a valid token.
    let ch = vb("AuthChallengeRequest", "basic");
    assert_eq!(
        status(&c, Method::POST, "/v1/auth/challenge", Some(&ch), src).await,
        403,
        "UnknownDevice, not 429"
    );
    let restore = Value::map([(1, Value::Array(vec![acc.chain[0].clone()]))]);
    assert_eq!(
        status(
            &c,
            Method::POST,
            "/v1/account/restore",
            Some(&pr_mock_server::cbor::encode(&restore)),
            src
        )
        .await,
        409
    );
    assert_eq!(
        status(&client, Method::GET, "/v1/account", None, src).await,
        200
    );
    // Another source has its own count.
    assert_eq!(
        status(&c, Method::GET, "/v1/health", None, "10.0.0.2").await,
        200
    );
    // Every request counts, also the refused one: after 59 s still 429,
    // after 60 s the window is empty.
    env.advance_clock(59).await;
    assert_eq!(status(&c, Method::GET, "/v1/health", None, src).await, 429);
    env.advance_clock(1).await;
    assert_eq!(status(&c, Method::GET, "/v1/health", None, src).await, 200);
}

/// `auth/*` and restore: only per (device or account, source) pair, here 3
/// a minute; the limit comes before anything that reveals existence; then
/// a lock-out that grows while the pair keeps going over.
#[tokio::test]
async fn pair_limit_locks_out_one_key_at_one_source() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _client) = Account::create(&env).await;
    env.control_raw("/mock/rate-limits?on=1&pair=3&lockout=300&xff=1")
        .await;
    env.freeze_clock().await;
    let c = env.client();
    let challenge = |d: [u8; 16]| pr_mock_server::cbor::encode(&Value::map([(1, b(&d))]));
    let me = challenge(acc.device);
    let ghost = challenge(Ids::new().id());
    for _ in 0..3 {
        assert_eq!(
            status(&c, Method::POST, "/v1/auth/challenge", Some(&me), "a").await,
            200
        );
        assert_eq!(
            status(&c, Method::POST, "/v1/auth/challenge", Some(&ghost), "a").await,
            403
        );
    }
    // The fourth: 429 for the known and the unknown device alike.
    for body in [&me, &ghost] {
        let r = c
            .send(Method::POST, "/v1/auth/challenge", Some(body), &from("a"))
            .await
            .unwrap();
        r.err("RateLimited");
        assert_eq!(retry_after(&r), 60);
    }
    // The same device from another source, and the kit login of its
    // account (another key), are not affected.
    assert_eq!(
        status(&c, Method::POST, "/v1/auth/challenge", Some(&me), "b").await,
        200
    );
    let kit = pr_mock_server::cbor::encode(&Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]));
    assert_eq!(
        status(&c, Method::POST, "/v1/auth/emergency-kit", Some(&kit), "a").await,
        200
    );
    // Sending on during the lock-out grows it: 120 s next time.
    env.advance_clock(30).await;
    for _ in 0..3 {
        assert_eq!(
            status(&c, Method::POST, "/v1/auth/challenge", Some(&me), "a").await,
            429
        );
    }
    env.advance_clock(30).await;
    let r = c
        .send(Method::POST, "/v1/auth/challenge", Some(&me), &from("a"))
        .await
        .unwrap();
    r.err("RateLimited");
    assert_eq!(retry_after(&r), 120);
    // Waiting it out without sending: through.
    env.advance_clock(120).await;
    assert_eq!(
        status(&c, Method::POST, "/v1/auth/challenge", Some(&me), "a").await,
        200
    );
    // Restore is keyed by the account of its first entry.
    let restore =
        pr_mock_server::cbor::encode(&Value::map([(1, Value::Array(vec![acc.chain[0].clone()]))]));
    for _ in 0..3 {
        assert_eq!(
            status(&c, Method::POST, "/v1/account/restore", Some(&restore), "a").await,
            409
        );
    }
    assert_eq!(
        status(&c, Method::POST, "/v1/account/restore", Some(&restore), "a").await,
        429
    );
}

/// The pair table is bounded: a new pair evicts an entry without lock-out,
/// never one with; if every entry carries one, the new pair gets `429`.
#[tokio::test]
async fn pair_table_is_bounded_without_resetting_lockouts() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.control_raw("/mock/rate-limits?on=1&pair=1&pairs=2")
        .await;
    env.freeze_clock().await;
    let c = env.client();
    let ch = |d: u8| pr_mock_server::cbor::encode(&Value::map([(1, b(&[d; 16]))]));
    let send = async |d: u8| c.post("/v1/auth/challenge", &ch(d)).await.status;
    assert_eq!(send(1).await, 403);
    assert_eq!(send(1).await, 429, "device 1 locked out");
    assert_eq!(send(2).await, 403);
    assert_eq!(send(3).await, 403, "evicts 2, which has no lock-out");
    assert_eq!(send(1).await, 429, "1 kept its lock-out");
    assert_eq!(send(3).await, 429, "3 locked out too");
    assert_eq!(
        send(4).await,
        429,
        "table full of lock-outs: a new pair waits"
    );
}

/// Failed token authentications fill the source's failure bucket (here 3);
/// while it is full a failing token gets `429` instead of `401`; a valid
/// token is never refused by it; `auth/*` is not affected.
#[tokio::test]
async fn failure_bucket_refuses_only_failing_tokens() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    env.control_raw("/mock/rate-limits?on=1&failures=3&xff=1")
        .await;
    env.freeze_clock().await;
    let bad = env.client().with_token(&[9; 32]);
    let kit = pr_mock_server::cbor::encode(&Value::map([(1, b(&acc.id)), (2, b(&acc.k_auth))]));
    let enroll = env
        .client()
        .post("/v1/auth/emergency-kit", &kit)
        .await
        .ok("AuthEmergencyKitResponse");
    let enroll = env
        .client()
        .with_token(enroll.get(1).and_then(Value::as_bytes).unwrap());
    assert_eq!(
        status(&bad, Method::GET, "/v1/account", None, "s").await,
        401
    );
    assert_eq!(
        status(&env.client(), Method::GET, "/v1/devices", None, "s").await,
        401
    );
    // An enroll token where a session is needed is a failure too.
    assert_eq!(
        status(&enroll, Method::GET, "/v1/account", None, "s").await,
        401
    );
    let r = bad
        .send(Method::GET, "/v1/account", None, &from("s"))
        .await
        .unwrap();
    r.err("RateLimited");
    assert!(!r.unsigned);
    assert_eq!(
        status(&client, Method::GET, "/v1/account", None, "s").await,
        200
    );
    assert_eq!(
        status(
            &env.client(),
            Method::POST,
            "/v1/auth/challenge",
            Some(&vb("AuthChallengeRequest", "basic")),
            "s"
        )
        .await,
        403
    );
    assert_eq!(
        status(&bad, Method::GET, "/v1/account", None, "t").await,
        401
    );
    env.advance_clock(60).await;
    assert_eq!(
        status(&bad, Method::GET, "/v1/account", None, "s").await,
        401
    );
}

/// 600/min per authenticated device (here 3); another device is not
/// affected.
#[tokio::test]
async fn per_device_limit_after_authentication() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let c2 = env
        .client()
        .with_token(&crate::fixtures::login(&env, &d2).await);
    env.control_raw("/mock/rate-limits?on=1&device=3").await;
    env.freeze_clock().await;
    for _ in 0..3 {
        client.get("/v1/account").await.ok("AccountResponse");
    }
    client.get("/v1/devices").await.err("RateLimited");
    c2.get("/v1/account").await.ok("AccountResponse");
    env.advance_clock(60).await;
    client.get("/v1/account").await.ok("AccountResponse");
}

/// The global signing budget (here 3 a minute) covers responses signed
/// before a token authenticated: above it an unauthenticated endpoint gets
/// an unsigned `503`, a failing token request no answer at all; a valid
/// token is neither counted nor affected (api.md §1.3, §1.7 step 1).
#[tokio::test]
async fn signing_budget_bounds_unauthenticated_signing() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (_acc, client) = Account::create(&env).await;
    env.control_raw("/mock/rate-limits?on=1&budget=3").await;
    env.freeze_clock().await;
    let c = env.client();
    c.get("/v1/health").await.ok("HealthResponse");
    for _ in 0..5 {
        client.get("/v1/account").await.ok("AccountResponse");
    }
    // A failing token below the budget: a signed 401, counted.
    env.client()
        .with_token(&[4; 32])
        .get("/v1/account")
        .await
        .err("Unauthorized");
    c.get("/v1/server").await.ok("ServerInfoResponse");
    // Spent: unsigned 503 for an unauthenticated endpoint.
    let r = c.get("/v1/health").await;
    assert_eq!(r.status, 503);
    assert!(r.unsigned, "the budget's 503 is unsigned");
    // A failing token: the connection is closed without an answer.
    let r = env
        .client()
        .with_token(&[4; 32])
        .send(Method::GET, "/v1/account", None, &[])
        .await;
    assert!(r.is_err(), "expected a closed connection, got {r:?}");
    // A valid token: answered.
    client.get("/v1/account").await.ok("AccountResponse");
    env.advance_clock(60).await;
    c.get("/v1/health").await.ok("HealthResponse");
}

/// Restore with more entries than key 8 is a step-5 bound (`413`), and the
/// pair limit is checked "after step 5" (api.md §1.7): with the pair spent,
/// an oversized upload is still `TooLarge`, a fitting one `429`.
#[tokio::test]
async fn restore_too_large_precedes_the_pair_limit() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _client) = Account::create(&env).await;
    env.control_raw("/mock/rate-limits?on=1&pair=1").await;
    env.control_raw("/mock/config?page=2").await;
    env.freeze_clock().await;
    let upload = |n: usize| {
        pr_mock_server::cbor::encode(&Value::map([(
            1,
            Value::Array(vec![acc.chain[0].clone(); n]),
        )]))
    };
    let c = env.client();
    let r = c.post("/v1/account/restore", &upload(1)).await;
    assert_eq!(r.status, 409, "{}", r.describe());
    c.post("/v1/account/restore", &upload(3))
        .await
        .err("TooLarge");
    c.post("/v1/account/restore", &upload(1))
        .await
        .err("RateLimited");
}

/// The mock's answer to ADR 0503 R6 (api.md leaves it open): a failing
/// token request above the signing budget is closed without an answer and
/// does not count toward the source's failure bucket. Budget 2 spent at
/// t=0; three closed failures at t=30; at t=60 the budget is free again
/// and a failing token gets `401`, not `429` (failure bucket 2).
#[tokio::test]
async fn closed_failures_above_the_budget_do_not_fill_the_failure_bucket() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.control_raw("/mock/rate-limits?on=1&budget=2&failures=2")
        .await;
    env.freeze_clock().await;
    let c = env.client();
    c.get("/v1/health").await.ok("HealthResponse");
    c.get("/v1/health").await.ok("HealthResponse");
    env.advance_clock(30).await;
    let bad = env.client().with_token(&[4; 32]);
    for _ in 0..3 {
        let r = bad.send(Method::GET, "/v1/account", None, &[]).await;
        assert!(r.is_err(), "expected a closed connection, got {r:?}");
    }
    env.advance_clock(30).await;
    bad.get("/v1/account").await.err("Unauthorized");
}

/// `PUT /v1/pairing/{id}/confirm` is rate-limited like `hello` (api.md
/// §1.6, §2.3): the per-source limit, checked before the mailbox lookup, so
/// an unknown mailbox over the limit is `429`, not `404`.
#[tokio::test]
async fn confirm_is_limited_per_source_before_the_mailbox_lookup() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = crate::sample::Sample::create(&env).await;
    s.client
        .post("/v1/pairing", &vb("PairingCreateRequest", "basic"))
        .await
        .ok_empty();
    let pid = hexs(&crate::sample::id16(
        crate::sample::vv("PairingCreateRequest", "basic")
            .get(1)
            .unwrap(),
    ));
    env.control_raw("/mock/rate-limits?on=1&source=2&xff=1")
        .await;
    env.freeze_clock().await;
    let c = env.client();
    let known = format!("/v1/pairing/{pid}/confirm");
    let unknown = format!("/v1/pairing/{}/confirm", hexs(&Ids::new().id()));
    let body = vb("PairingConfirm", "accept");
    // The endpoint is reached: no hello in the mailbox yet.
    for _ in 0..2 {
        assert_eq!(
            status(&c, Method::PUT, &known, Some(&body), "10.0.0.7").await,
            400
        );
    }
    let r = c
        .send(Method::PUT, &unknown, Some(&body), &from("10.0.0.7"))
        .await
        .unwrap();
    r.err("RateLimited");
    assert_eq!(retry_after(&r), 60);
    assert_eq!(
        status(&c, Method::PUT, &unknown, Some(&body), "10.0.0.8").await,
        404,
        "another source has its own count"
    );
}

/// The lock-out level of a pair returns to zero 15 minutes after the last
/// request that was over the limit **or fell into a lock-out** (api.md
/// §1.6, SCR-08): a request during a lock-out does not lengthen the running
/// lock-out, but it delays the reset of the level. Three sources lock the
/// same device out at t = 0 (level 1, 60 s); sources "a" and "c" send once
/// more during the lock-out (t = 30). At t = 920 the level of "b" is back
/// at zero (next lock-out 60 s), the level of "a" is not (120 s); at
/// t = 930, 15 minutes after its last request, "c" is back at zero too.
#[tokio::test]
async fn requests_during_a_lockout_delay_the_level_reset() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, _client) = Account::create(&env).await;
    env.control_raw("/mock/rate-limits?on=1&pair=3&lockout=900&xff=1")
        .await;
    env.freeze_clock().await;
    let c = env.client();
    let me = pr_mock_server::cbor::encode(&Value::map([(1, b(&acc.device))]));
    // Fills the window of `src` and returns the Retry-After of the excess.
    let overrun = async |src: &str| -> u64 {
        for _ in 0..3 {
            assert_eq!(
                status(&c, Method::POST, "/v1/auth/challenge", Some(&me), src).await,
                200,
                "{src}: within the limit"
            );
        }
        let r = c
            .send(Method::POST, "/v1/auth/challenge", Some(&me), &from(src))
            .await
            .unwrap();
        r.err("RateLimited");
        retry_after(&r)
    };
    for src in ["a", "b", "c"] {
        assert_eq!(overrun(src).await, 60, "{src}: first lock-out");
    }
    env.advance_clock(30).await;
    for src in ["a", "c"] {
        let r = c
            .send(Method::POST, "/v1/auth/challenge", Some(&me), &from(src))
            .await
            .unwrap();
        r.err("RateLimited");
        assert_eq!(
            retry_after(&r),
            30,
            "{src}: the running lock-out is not lengthened"
        );
    }
    env.advance_clock(890).await; // t = 920
    assert_eq!(overrun("b").await, 60, "b: level back at zero after 900 s");
    assert_eq!(
        overrun("a").await,
        120,
        "a: the request at t = 30 moved the reset to t = 930"
    );
    env.advance_clock(10).await; // t = 930
    assert_eq!(overrun("c").await, 60, "c: level back at zero at t = 930");
}
