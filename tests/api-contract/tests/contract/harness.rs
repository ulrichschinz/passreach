// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Target selection, HTTP client with response-signature checks, mock
//! control and assertion helpers (ADR 0506).

use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client as HClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use pr_mock_server::cbor::{Value, decode, encode};
use pr_mock_server::error::status_of;
use pr_mock_server::schema;
use pr_mock_server::server::CONTROL_HEADER;
use pr_mock_server::sign::{response_sig_input, verify_mock};
use pr_mock_server::util::{Rng, b64url, h, hex, unb64url};
use pr_mock_server::{Config, MockServer};

/// What a target can do beyond the plain API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cap {
    /// `/mock/*` control endpoints: invites, faults, clock, backups, retention, quota.
    Control,
    /// Accepts placeholder signatures (every fixture and spec vector uses
    /// them until a real signer exists; `passreachd` will not).
    PlaceholderSigs,
    /// Responses are signed by the mock signer and can be verified here.
    MockSignature,
    /// The target was started with the configuration the test asked for.
    Config,
}

/// The header every `/mock/*` request needs (ADR 0504).
pub fn control_headers() -> Vec<(&'static str, String)> {
    vec![(CONTROL_HEADER, "1".to_owned())]
}

/// One target server for one test.
pub struct Env {
    /// Base URL without trailing slash.
    pub base: String,
    /// Pinned server id.
    pub server_id: [u8; 32],
    /// `srv_sig_pub`.
    pub server_pub: Vec<u8>,
    /// `ServerLimits` as advertised.
    pub limits: Value,
    caps: Vec<Cap>,
    mock: Option<MockServer>,
}

/// Skips the rest of a test if the target lacks a capability.
///
/// A skip is never silent (ADR 0506): it is recorded for the summary of
/// `just contract` and it fails the test unless
/// `PASSREACH_CONTRACT_ALLOW_SKIP` is set, so that a run against a server
/// that cannot do what the suite needs is not reported green.
#[macro_export]
macro_rules! require {
    ($env:expr, $($cap:expr),+) => {
        $(
            if !$env.has($cap) {
                $crate::harness::skip($cap);
                return;
            }
        )+
    };
}

/// Environment variable that turns a skipped test from a failure into a pass.
pub const ALLOW_SKIP_VAR: &str = "PASSREACH_CONTRACT_ALLOW_SKIP";
/// Environment variable naming a directory that receives one marker file per
/// skipped test (`just contract` counts them for its summary).
pub const SKIP_DIR_VAR: &str = "PASSREACH_CONTRACT_SKIP_DIR";

/// What a skip does, given the two environment variables.
#[derive(Debug, PartialEq, Eq)]
pub enum SkipAction {
    /// Fail the test.
    Fail,
    /// Let the test pass (the skip is still recorded and printed).
    Pass,
}

/// Decides how a skip ends: a failure unless skips are explicitly allowed.
/// An empty or `0` value does not allow skips.
pub fn skip_action(allow: Option<&str>) -> SkipAction {
    match allow.map(str::trim) {
        Some(v) if !v.is_empty() && v != "0" => SkipAction::Pass,
        _ => SkipAction::Fail,
    }
}

/// Records and reports a skip; panics unless skips are allowed.
#[track_caller]
pub fn skip(cap: Cap) {
    let test = std::thread::current()
        .name()
        .unwrap_or("unknown-test")
        .to_owned();
    if let Ok(dir) = std::env::var(SKIP_DIR_VAR)
        && !dir.is_empty()
    {
        let file = std::path::Path::new(&dir).join(test.replace("::", "__"));
        // The summary is best effort; the panic below does not depend on it.
        let _ = std::fs::write(file, format!("{test}: {cap:?}\n"));
    }
    eprintln!("SKIPPED: {test}: target lacks capability {cap:?}");
    let allow = std::env::var(ALLOW_SKIP_VAR).ok();
    if skip_action(allow.as_deref()) == SkipAction::Fail {
        panic!(
            "SKIPPED: {test}: target lacks capability {cap:?}; a skipped contract test \
             fails the run unless {ALLOW_SKIP_VAR}=1 is set (ADR 0506)"
        );
    }
}

impl Env {
    /// Starts the default target.
    pub async fn start() -> Env {
        Env::start_with(Config::default()).await
    }

    /// Starts an in-process mock with `config`, or connects to
    /// `PASSREACH_CONTRACT_URL`. On a shared mock with control endpoints the
    /// limits and the ping interval of `config` are applied through
    /// `/mock/config` and [`Cap::Config`] is present; any other setting, or
    /// a server without control endpoints, leaves it missing.
    pub async fn start_with(config: Config) -> Env {
        match std::env::var("PASSREACH_CONTRACT_URL") {
            Ok(url) => {
                let mut env = Env::attach(url.trim_end_matches('/').to_owned(), None).await;
                env.apply_remote_config(&config).await;
                env
            }
            Err(_) => Env::with_mock(MockServer::start(config).await.expect("start mock")).await,
        }
    }

    async fn apply_remote_config(&mut self, config: &Config) {
        let d = Config::default();
        let only_limits = config.quota_bytes == d.quota_bytes
            && config.pairing_per_hour == d.pairing_per_hour
            && config.identity_seed == d.identity_seed
            && config.rng_seed == d.rng_seed
            && config.admin == d.admin;
        let custom = config.limits != d.limits || config.ping_interval != d.ping_interval;
        if !custom || !only_limits || !self.has(Cap::Control) {
            return;
        }
        let l = &config.limits;
        let path = format!(
            "/mock/config?item_plaintext={}&commit_records={}&commit_bytes={}&attachment={}\
             &request={}&chunk={}&chain_entries={}&page={}&vault_items={}&ping_ms={}",
            l.item_plaintext,
            l.commit_records,
            l.commit_bytes,
            l.attachment,
            l.request,
            l.chunk,
            l.chain_entries,
            l.page.clamp(1, 500),
            l.vault_items,
            config.ping_interval.as_millis().max(1),
        );
        self.control(&path).await;
        let info = self
            .client()
            .get("/v1/server")
            .await
            .ok("ServerInfoResponse");
        self.limits = info.get(6).cloned().expect("limits");
        self.caps.push(Cap::Config);
    }

    /// Wraps an in-process mock that the test configured itself.
    pub async fn with_mock(mock: MockServer) -> Env {
        Env::attach(mock.base_url(), Some(mock)).await
    }

    async fn attach(base: String, mock: Option<MockServer>) -> Env {
        let custom = mock.is_some();
        let probe = Client::raw(&base);
        let r = probe
            .send(Method::GET, "/v1/server", None, &[])
            .await
            .expect("GET /v1/server");
        assert_eq!(r.status, 200, "GET /v1/server");
        let info = decode(&r.body).expect("ServerInfoResponse is CBOR");
        check_schema("ServerInfoResponse", &info);
        let server_pub = info
            .get(2)
            .and_then(Value::as_bytes)
            .expect("srv_sig_pub")
            .to_vec();
        let server_id: [u8; 32] = info
            .get(1)
            .and_then(Value::as_bytes)
            .expect("server_id")
            .try_into()
            .expect("32");
        assert_eq!(
            h(&server_pub),
            server_id,
            "server_id must be H(srv_sig_pub)"
        );
        let capabilities: Vec<&str> = info
            .get(5)
            .and_then(Value::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(Value::as_text)
            .collect();
        let is_mock = capabilities.contains(&"mock");
        let mut caps = Vec::new();
        if is_mock {
            caps.push(Cap::PlaceholderSigs);
        }
        if capabilities.contains(&"mock-signature") {
            caps.push(Cap::MockSignature);
        }
        if custom {
            caps.push(Cap::Config);
        }
        let mut env = Env {
            base,
            server_id,
            server_pub,
            limits: info.get(6).cloned().expect("limits"),
            caps,
            mock,
        };
        // The control endpoints exist only on a mock with admin enabled.
        if is_mock {
            let c = env.client();
            if let Ok(r) = c
                .send(
                    Method::POST,
                    "/mock/clock?advance=0",
                    None,
                    &control_headers(),
                )
                .await
                && r.status == 200
            {
                env.caps.push(Cap::Control);
                // A shared mock (`just mock`) is reset so that every test
                // starts from an empty server; such suites run serially.
                if env.mock.is_none() {
                    env.control("/mock/reset").await;
                }
            }
        }
        // The first response must verify too.
        if env.has(Cap::MockSignature) {
            let c = env.client();
            c.get("/v1/server").await.ok("ServerInfoResponse");
        }
        env
    }

    /// `true` if the target has `cap`.
    pub fn has(&self, cap: Cap) -> bool {
        self.caps.contains(&cap)
    }

    /// A limit from `ServerLimits` (key 1–8).
    pub fn limit(&self, key: u64) -> u64 {
        self.limits
            .get(key)
            .and_then(Value::as_uint)
            .expect("limit")
    }

    /// A client without token.
    pub fn client(&self) -> Client {
        let mut c = Client::raw(&self.base);
        c.server_pub = Some(self.server_pub.clone());
        c.verify = self.has(Cap::MockSignature);
        c
    }

    /// The in-process mock, if any (Rust control API).
    pub fn mock(&self) -> Option<&MockServer> {
        self.mock.as_ref()
    }

    async fn control(&self, path_and_query: &str) -> Value {
        assert!(
            self.has(Cap::Control),
            "control endpoint used without Cap::Control"
        );
        let r = self
            .client()
            .send(Method::POST, path_and_query, None, &control_headers())
            .await
            .expect("control request");
        assert_eq!(r.status, 200, "control {path_and_query}: {}", r.describe());
        decode(&r.body).expect("control response")
    }

    /// Calls a control endpoint (`/mock/...`) and expects `200`.
    pub async fn control_raw(&self, path_and_query: &str) {
        self.control(path_and_query).await;
    }

    /// Registers an invitation token through the control endpoint.
    pub async fn invite(&self, token: Option<[u8; 32]>) -> [u8; 32] {
        let path = match token {
            Some(t) => format!("/mock/invites?token={}", hex(&t)),
            None => "/mock/invites".to_owned(),
        };
        let v = self.control(&path).await;
        v.get(1)
            .and_then(Value::as_bytes)
            .expect("token")
            .try_into()
            .expect("32 bytes")
    }

    /// Registers an invitation token valid for `ttl` seconds of mock time.
    pub async fn invite_ttl(&self, token: [u8; 32], ttl: u64) {
        self.control(&format!("/mock/invites?token={}&ttl={ttl}", hex(&token)))
            .await;
    }

    /// Sets a fault switch: `fault("error?code=HeadMoved&count=1")`.
    pub async fn fault(&self, spec: &str) {
        self.control(&format!("/mock/faults/{spec}")).await;
    }

    /// Takes a backup of the server state.
    pub async fn backup(&self) -> u64 {
        self.control("/mock/backup")
            .await
            .get(1)
            .and_then(Value::as_uint)
            .expect("backup id")
    }

    /// Restores a backup: the server is behind afterwards.
    pub async fn restore(&self, id: u64) {
        self.control(&format!("/mock/restore?id={id}")).await;
    }

    /// [`Env::restore`] as `passreachd restore` does it: every account is in
    /// the restore phase afterwards (protocol.md §6.9).
    pub async fn restore_with_phase(&self, id: u64) {
        self.control(&format!("/mock/restore?id={id}&phase=1"))
            .await;
    }

    /// Moves the server clock forward.
    pub async fn advance_clock(&self, secs: u64) {
        self.control(&format!("/mock/clock?advance={secs}")).await;
    }

    /// Stops the server clock, so that lifetimes can be tested to the second.
    pub async fn freeze_clock(&self) {
        self.control("/mock/clock?freeze=1").await;
    }

    /// Simulates retention below `before`.
    pub async fn prune(&self, vault: &[u8; 16], before: u64) {
        self.control(&format!("/mock/prune?vault={}&before={before}", hex(vault)))
            .await;
    }

    /// Simulates the end of the record retention: every record of the vault
    /// that is no longer current is dropped (protocol.md §6.7).
    pub async fn prune_records(&self, vault: &[u8; 16]) {
        self.control(&format!("/mock/prune?vault={}&records=1", hex(vault)))
            .await;
    }

    /// Sets an account quota.
    pub async fn quota(&self, account: &[u8; 16], limit: u64) {
        self.control(&format!(
            "/mock/quota?account={}&limit={limit}",
            hex(account)
        ))
        .await;
    }
}

/// HTTP client of the contract tests.
#[derive(Clone)]
pub struct Client {
    http: HClient<HttpConnector, Full<Bytes>>,
    base: String,
    /// Session or enroll token.
    pub token: Option<Vec<u8>>,
    server_pub: Option<Vec<u8>>,
    verify: bool,
}

/// A response.
#[derive(Clone, Debug)]
pub struct Resp {
    /// Status code.
    pub status: u16,
    /// Headers.
    pub headers: HeaderMap,
    /// Body bytes.
    pub body: Vec<u8>,
    /// `true` if the response carried no signature.
    pub unsigned: bool,
}

fn nonce() -> [u8; 16] {
    Rng::from_entropy().array()
}

/// Endpoints whose responses are not signed (api.md §1.3).
pub fn is_exempt(method: &Method, path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path);
    method == Method::GET
        && (p == "/v1/events"
            || p.strip_prefix("/v1/blobs/")
                .is_some_and(|r| !r.is_empty() && !r.contains('/')))
}

impl Client {
    fn raw(base: &str) -> Client {
        let http = HClient::builder(TokioExecutor::new()).build_http();
        Client {
            http,
            base: base.to_owned(),
            token: None,
            server_pub: None,
            verify: false,
        }
    }

    /// The same client with a token.
    pub fn with_token(&self, token: &[u8]) -> Client {
        let mut c = self.clone();
        c.token = Some(token.to_vec());
        c
    }

    /// Sends a request; checks the response signature per api.md §1.3.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: &[(&str, String)],
    ) -> Result<Resp, String> {
        self.send_inner(method, path, body, headers, true).await
    }

    /// Sends a request and returns the response without checking its
    /// signature: for the unsigned answers of api.md §1.7 (the test asserts
    /// `unsigned` itself).
    pub async fn send_unchecked(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: &[(&str, String)],
    ) -> Result<Resp, String> {
        self.send_inner(method, path, body, headers, false).await
    }

    async fn send_inner(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        headers: &[(&str, String)],
        check: bool,
    ) -> Result<Resp, String> {
        // A caller-supplied nonce header replaces the generated one (tests of
        // the nonce rule); the server signs over 16 zero bytes if it is
        // invalid: not 16 bytes, all zero, or given more than once.
        let mut customs = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("passreach-nonce"));
        let custom = customs.next();
        let repeated = customs.next().is_some();
        let n: [u8; 16] = match custom {
            Some(_) if repeated => [0; 16],
            Some((_, v)) => unb64url(v)
                .and_then(|b| b.try_into().ok())
                .unwrap_or([0; 16]),
            None => nonce(),
        };
        let mut b = http::Request::builder()
            .method(method.clone())
            .uri(format!("{}{}", self.base, path));
        if custom.is_none() {
            b = b.header("passreach-nonce", b64url(&n));
        }
        if let Some(t) = &self.token {
            b = b.header("authorization", format!("PassReach {}", b64url(t)));
        }
        // A caller-supplied Content-Type replaces the default; an empty value
        // sends none (tests of api.md §1.1).
        let custom_ct = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        if body.is_some() && !custom_ct {
            let ct = if path.contains("/chunks/") {
                "application/octet-stream"
            } else {
                "application/cbor"
            };
            b = b.header("content-type", ct);
        }
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-type") && v.is_empty() {
                continue;
            }
            b = b.header(*k, v);
        }
        let req_body = body.unwrap_or_default().to_vec();
        let req = b
            .body(Full::new(Bytes::from(req_body.clone())))
            .map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(30), self.http.request(req))
            .await
            .map_err(|_| "timeout".to_owned())?
            .map_err(|e| format!("transport: {e}"))?;
        let (parts, body) = resp.into_parts();
        let bytes = body
            .collect()
            .await
            .map_err(|e| format!("body: {e}"))?
            .to_bytes()
            .to_vec();
        let status = parts.status.as_u16();
        let sig = parts
            .headers
            .get("passreach-server-sig")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut r = Resp {
            status,
            headers: parts.headers,
            body: bytes,
            unsigned: sig.is_none(),
        };
        if !check
            || path.starts_with("/mock/")
            || (is_exempt(&method, path) && (200..300).contains(&status))
        {
            return Ok(r);
        }
        match sig {
            None => {
                // Unsigned 503 rule: only for a request without Authorization.
                if !(status == 503 && self.token.is_none()) {
                    return Err(format!("unsigned response {status} to {method} {path}"));
                }
            }
            Some(sig) => {
                let sig = unb64url(&sig).ok_or("signature is not base64url")?;
                if !(4635..=4730).contains(&sig.len()) {
                    return Err(format!("signature length {}", sig.len()));
                }
                if self.verify {
                    let public = self.server_pub.as_deref().unwrap_or_default();
                    let input =
                        response_sig_input(method.as_str(), path, &req_body, status, &r.body, &n);
                    if !verify_mock(public, &input, &sig) {
                        return Err(format!("bad response signature on {method} {path}"));
                    }
                }
                r.unsigned = false;
            }
        }
        Ok(r)
    }

    /// GET; panics on transport or signature failure.
    pub async fn get(&self, path: &str) -> Resp {
        self.send(Method::GET, path, None, &[])
            .await
            .unwrap_or_else(|e| panic!("GET {path}: {e}"))
    }

    /// POST with a body.
    pub async fn post(&self, path: &str, body: &[u8]) -> Resp {
        self.send(Method::POST, path, Some(body), &[])
            .await
            .unwrap_or_else(|e| panic!("POST {path}: {e}"))
    }

    /// PUT with a body.
    pub async fn put(&self, path: &str, body: &[u8]) -> Resp {
        self.send(Method::PUT, path, Some(body), &[])
            .await
            .unwrap_or_else(|e| panic!("PUT {path}: {e}"))
    }

    /// POST of a CBOR value.
    pub async fn post_v(&self, path: &str, v: &Value) -> Resp {
        self.post(path, &encode(v)).await
    }

    /// PUT of a CBOR value.
    pub async fn put_v(&self, path: &str, v: &Value) -> Resp {
        self.put(path, &encode(v)).await
    }

    /// Opens the event stream; returns the response with a live body.
    pub async fn events(&self) -> http::Response<hyper::body::Incoming> {
        let mut b = http::Request::builder()
            .method(Method::GET)
            .uri(format!("{}/v1/events", self.base))
            .header("passreach-nonce", b64url(&nonce()));
        if let Some(t) = &self.token {
            b = b.header("authorization", format!("PassReach {}", b64url(t)));
        }
        let req = b.body(Full::new(Bytes::new())).expect("request");
        self.http.request(req).await.expect("events request")
    }
}

/// Writes `head` (and then `body`, if any) to a fresh TCP connection to
/// the target and returns everything the server sends until it closes the
/// connection (or 10 s pass). Write errors are ignored: a server may answer
/// and close before it has read the whole request (api.md §1.7).
pub async fn raw_exchange(base: &str, head: String, body: Vec<u8>) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = base
        .strip_prefix("http://")
        .unwrap_or(base)
        .trim_end_matches('/')
        .to_owned();
    let stream = tokio::net::TcpStream::connect(&addr)
        .await
        .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    let (mut rd, mut wr) = stream.into_split();
    let writer = tokio::spawn(async move {
        if wr.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        for piece in body.chunks(64 * 1024) {
            if wr.write_all(piece).await.is_err() {
                return;
            }
        }
        let _ = wr.flush().await;
        // Keep the write half open: closing it could end the exchange early.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut out)).await;
    writer.abort();
    out
}

/// The status line and headers of a raw HTTP/1.1 response, lower-cased.
pub fn raw_head(resp: &[u8]) -> String {
    let text = String::from_utf8_lossy(resp);
    text.split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Checks `v` against the closed schema of `structure`.
pub fn check_schema(structure: &str, v: &Value) {
    let ty = schema::by_name(structure).unwrap_or_else(|| panic!("no schema for {structure}"));
    if let Err(e) = schema::check(&ty, v) {
        panic!("{structure} does not match its schema: {e}");
    }
}

impl Resp {
    /// Status and body for failure messages.
    pub fn describe(&self) -> String {
        let body = decode(&self.body)
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|_| hex(&self.body));
        let body: String = body.chars().take(300).collect();
        format!("status {} body {body}", self.status)
    }

    /// Asserts 200 and a body of `structure`; returns the decoded body.
    #[track_caller]
    pub fn ok(&self, structure: &str) -> Value {
        assert_eq!(
            self.status,
            200,
            "expected 200 {structure}, got {}",
            self.describe()
        );
        let v = decode(&self.body).unwrap_or_else(|e| panic!("{structure}: {e}"));
        check_schema(structure, &v);
        v
    }

    /// Asserts 200 with the empty body `{}`.
    #[track_caller]
    pub fn ok_empty(&self) {
        assert_eq!(
            self.status,
            200,
            "expected 200 {{}}, got {}",
            self.describe()
        );
        assert_eq!(self.body, vec![0xa0], "EmptyBody is the single byte 0xa0");
    }

    /// Asserts an `ErrorBody` with `code` and its status.
    #[track_caller]
    pub fn err(&self, code: &str) {
        let v = decode(&self.body).unwrap_or_else(|e| {
            panic!(
                "expected {code}, body is not CBOR ({e}): {}",
                self.describe()
            )
        });
        check_schema("ErrorBody", &v);
        let got = v.get(1).and_then(Value::as_text).unwrap_or_default();
        assert_eq!(got, code, "expected error {code}, got {}", self.describe());
        assert_eq!(self.status, status_of(code), "status of {code}");
        if code == "RateLimited" || code == "Unavailable" {
            assert!(
                self.headers.get("retry-after").is_some(),
                "{code} needs Retry-After"
            );
        }
    }
}

/// Runs `n` futures concurrently and returns their outputs in order.
pub async fn join_all<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let handles: Vec<_> = futs.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.expect("task"));
    }
    out
}

#[test]
fn a_skip_fails_unless_explicitly_allowed() {
    assert_eq!(skip_action(None), SkipAction::Fail);
    assert_eq!(skip_action(Some("")), SkipAction::Fail);
    assert_eq!(skip_action(Some("0")), SkipAction::Fail);
    assert_eq!(skip_action(Some("1")), SkipAction::Pass);
    assert_eq!(skip_action(Some("yes")), SkipAction::Pass);
}
