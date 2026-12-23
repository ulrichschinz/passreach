// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared parts of the pr-server fuzz targets: a recorded account (state
//! snapshot, session tokens, honest requests), requests built from fuzzer
//! input, and the checks every answer must pass.
//!
//! The server runs in process ([`InProcess`]): the whole request pipeline of
//! passreachd without a socket, with its clock stopped at the time of the
//! recording and a seeded generator, so that an input always does the same.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "fuzz harness, not shipped: a broken harness must stop the run"
)]

pub mod oracle;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use pr_format::Wire;
use pr_fuzz_support::Cursor;
use pr_mock_server::cbor::{Value, decode, encode};
use pr_mock_server::domain::BlobStore;
use pr_mock_server::error::CODES;
use pr_mock_server::parse::Id;
use pr_mock_server::routes::{BodyKind, ENDPOINTS, Endpoint, Route, classify};
use pr_mock_server::util::{b64url, hex, unb64url};
use pr_mock_server::{Config, InProcess};
use pr_server::verify::RealVerifier;

use oracle::{Outcome, State, Table, collect, unchanged};

/// Session of the account's first device; its place in [`Fixture::tokens`].
pub const FIRST: usize = 0;
/// Session of its second device.
pub const SECOND: usize = 1;
/// Enroll token of the account.
pub const ENROLL: usize = 2;
/// Session of the other account.
pub const OTHER: usize = 3;
/// Stored session of a device the other account has revoked.
pub const REVOKED: usize = 4;
/// Expired session of the account's first device.
pub const EXPIRED: usize = 5;
/// Enroll token of the other account.
pub const OTHER_ENROLL: usize = 6;

/// One recorded request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recorded {
    /// HTTP method.
    pub method: String,
    /// Path and query.
    pub target: String,
    /// Body.
    pub body: Vec<u8>,
}

/// The recorded accounts (`fixture/server.bin`, written by the `fixture`
/// binary): keys of two made-up accounts that exist nowhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixture {
    /// Unix time of the recording.
    pub now: u64,
    /// The server's identity (its placeholder signer signs for it here).
    pub server_id: [u8; 32],
    /// The tokens, at [`FIRST`] to [`OTHER_ENROLL`].
    pub tokens: Vec<Vec<u8>>,
    /// The state before the first recorded request.
    pub snapshot: Vec<u8>,
    /// Honest requests from that state on, in order.
    pub requests: Vec<Recorded>,
}

impl Fixture {
    /// The fixture as CBOR.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode(&Value::Array(vec![
            Value::Uint(self.now),
            Value::bytes(&self.server_id),
            Value::Array(self.tokens.iter().map(|t| Value::bytes(t)).collect()),
            Value::bytes(&self.snapshot),
            Value::Array(
                self.requests
                    .iter()
                    .map(|r| {
                        Value::Array(vec![
                            Value::text(&r.method),
                            Value::text(&r.target),
                            Value::bytes(&r.body),
                        ])
                    })
                    .collect(),
            ),
        ]))
    }

    /// Reads [`Fixture::encode`].
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Self {
        let v = decode(bytes).unwrap();
        let part = |i: usize| v.at(i).unwrap();
        let bytes = |v: &Value| v.as_bytes().unwrap().to_vec();
        Self {
            now: part(0).as_uint().unwrap(),
            server_id: bytes(part(1)).try_into().unwrap(),
            tokens: part(2).as_array().unwrap().iter().map(bytes).collect(),
            snapshot: bytes(part(3)),
            requests: part(4)
                .as_array()
                .unwrap()
                .iter()
                .map(|r| Recorded {
                    method: r.at(0).unwrap().as_text().unwrap().to_owned(),
                    target: r.at(1).unwrap().as_text().unwrap().to_owned(),
                    body: bytes(r.at(2).unwrap()),
                })
                .collect(),
        }
    }
}

/// The committed fixture.
#[must_use]
pub fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| Fixture::decode(include_bytes!("../fixture/server.bin")))
}

/// Blobs by id, with their account and vault.
type BlobMap = BTreeMap<Id, (Id, Id, Vec<u8>)>;

/// Completed blobs, as passreachd's database keeps them.
#[derive(Debug)]
struct Blobs(Mutex<BlobMap>);

impl BlobStore for Blobs {
    fn put(&self, blob: &Id, account: &Id, vault: &Id, data: &[u8]) -> Result<(), String> {
        let entry = (*account, *vault, data.to_vec());
        self.0.lock().unwrap().insert(*blob, entry);
        Ok(())
    }
    fn meta(&self, blob: &Id) -> Option<(Id, Id, u64)> {
        let all = self.0.lock().unwrap();
        all.get(blob).map(|(a, v, d)| (*a, *v, d.len() as u64))
    }
    fn get(&self, blob: &Id) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(blob).map(|b| b.2.clone())
    }
    fn used(&self, account: &Id) -> u64 {
        let all = self.0.lock().unwrap();
        all.values()
            .filter(|b| b.0 == *account)
            .map(|b| b.2.len() as u64)
            .sum()
    }
}

/// A finished blob of the account, one of the other account, and an upload
/// the other account has begun ([`Session::begin_upload`]).
const BLOB: Id = [0xa1; 16];
const OTHER_BLOB: Id = [0xb1; 16];
const OTHER_UPLOAD: Id = [0xb2; 16];
/// The size of each: one chunk, above the smallest blob the server takes.
const BLOB_SIZE: usize = 600;

/// The account of a fixture token and one of its vaults.
fn home(token: usize) -> (Id, Id) {
    static H: OnceLock<[(Id, Id); 2]> = OnceLock::new();
    H.get_or_init(|| {
        let state = State::read(fixture().snapshot.clone(), fixture().now);
        [FIRST, OTHER].map(|t| {
            let account = state.principal(&fixture().tokens[t]).unwrap().account;
            let vault = state
                .table(Table::Vaults)
                .iter()
                .find(|v| v.at(1).unwrap().as_bytes() == Some(&account[..]))
                .unwrap();
            let vault = vault.at(0).unwrap().as_bytes().unwrap();
            (account.try_into().unwrap(), vault.try_into().unwrap())
        })
    })[usize::from(token != FIRST)]
}

fn blobs() -> BlobMap {
    [(BLOB, FIRST), (OTHER_BLOB, OTHER)]
        .into_iter()
        .map(|(id, token)| {
            let (account, vault) = home(token);
            (id, (account, vault, vec![id[0]; BLOB_SIZE]))
        })
        .collect()
}

/// A server in the state `snapshot`, with passreachd's client-signature
/// checks (`verify`) or without them, so that edited requests get further.
#[must_use]
pub fn server(snapshot: &[u8], verify: bool, rate_limits: bool) -> Option<InProcess> {
    let f = fixture();
    let mut config = Config {
        initial_snapshot: Some(snapshot.to_vec()),
        rng_seed: Some(b"fuzz".to_vec()),
        admin: false,
        capabilities: Some(vec!["events"]),
        blob_store: Some(Arc::new(Blobs(Mutex::new(blobs())))),
        ..Config::default()
    };
    if verify {
        config.client_verifier = Some(Arc::new(RealVerifier {
            server_id: f.server_id,
        }));
    }
    config.rate_limits.enabled = rate_limits;
    let s = InProcess::new(config).ok()?;
    s.freeze_clock_at(f.now);
    Some(s)
}

/// Every 16-byte id the recorded requests name in their targets, of both
/// accounts, their vaults, mailboxes and blobs, as hex.
#[must_use]
pub fn ids() -> &'static [String] {
    static I: OnceLock<Vec<String>> = OnceLock::new();
    I.get_or_init(|| {
        let mut ids: Vec<String> = fixture()
            .requests
            .iter()
            .flat_map(|r| r.target.split(['/', '?', '=', '&']))
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(str::to_owned)
            .collect();
        let state = State::read(fixture().snapshot.clone(), fixture().now);
        let mut found = [BLOB, OTHER_BLOB, OTHER_UPLOAD].map(Vec::from).to_vec();
        for v in state.table(Table::Vaults) {
            collect(v, &mut found);
        }
        for t in [Table::Accounts, Table::Pairings] {
            for e in state.table(t) {
                found.push(e.at(0).unwrap().as_bytes().unwrap().to_vec());
            }
        }
        ids.extend(found.iter().map(|b| hex(b)));
        ids.sort();
        ids.dedup();
        ids
    })
}

/// Edits one node of a CBOR tree: walks down as the input says, then
/// replaces, resizes, drops, repeats or swaps what is there.
pub fn mutate(v: &mut Value, c: &mut Cursor<'_>) {
    let step = c.byte();
    // Odd: go down one level, if there is one.
    if step & 1 == 1 {
        let pick = usize::from(step >> 1);
        match v {
            Value::Array(a) if !a.is_empty() => {
                let i = pick % a.len();
                return mutate(&mut a[i], c);
            }
            Value::Map(m) if !m.is_empty() => {
                let i = pick % m.len();
                return mutate(&mut m[i].1, c);
            }
            Value::Embedded { bytes, inner } => {
                mutate(inner, c);
                *bytes = encode(inner);
                return;
            }
            _ => {}
        }
    }
    let at = usize::from(c.u16());
    match (c.byte() % 10, v) {
        (0, v) => *v = Value::Null,
        (1, v) => *v = Value::Uint(c.u64()),
        (2, v) => *v = Value::Bytes(c.bytes().to_vec()),
        (3, v) => *v = Value::Text(c.text()),
        (4, v) => *v = Value::Bool(true),
        (5, Value::Array(a)) if !a.is_empty() => {
            a.remove(at % a.len());
        }
        (5, Value::Map(m)) if !m.is_empty() => {
            m.remove(at % m.len());
        }
        (6, Value::Array(a)) if !a.is_empty() => {
            let i = at % a.len();
            a.insert(i, a[i].clone());
        }
        (7, Value::Array(a)) if !a.is_empty() => {
            let (i, j) = (at % a.len(), usize::from(c.byte()) % a.len());
            a.swap(i, j);
        }
        (8, Value::Uint(n)) => *n = n.wrapping_add(u64::from(c.byte())).wrapping_sub(2),
        (_, Value::Bytes(b)) if !b.is_empty() => {
            let i = at % b.len();
            match c.byte() % 4 {
                0 => b.truncate(i),
                1 => b.extend_from_slice(c.bytes()),
                _ => b[i] ^= c.byte().max(1),
            }
        }
        (_, Value::Uint(n)) => *n ^= 1 << (at % 64),
        (_, Value::Map(m)) => {
            m.push((Value::Uint(u64::from(c.byte())), Value::Null));
        }
        (_, v) => *v = Value::Array(vec![v.clone()]),
    }
}

/// What the harness remembers between the requests of one input.
#[derive(Default)]
pub struct Session {
    /// Whether the server checks signatures.
    pub verify: bool,
    /// Whether the caller has no tokens. A token it gets for a valid
    /// recorded login is not offered to it: everything else it learns is.
    pub open: bool,
    /// The last 32-byte value an answer carried (a token or nonce).
    token: Option<Vec<u8>>,
    /// The last nonce of a login challenge.
    nonce: Option<Vec<u8>>,
    /// Unused nonces: for an identity login or not, and for whom.
    challenges: BTreeMap<Vec<u8>, (bool, Vec<u8>)>,
    /// The last 16-byte value an answer carried (a blob or vault id).
    id: Option<String>,
    /// The accounts the blobs belong to.
    blobs: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Whether the last request was a login with a valid secret.
    valid_login: bool,
    /// Whether the other account's upload is as [`Session::begin_upload`]
    /// left it, as far as its own requests go.
    upload: bool,
    /// The server's state after the last request.
    state: Option<State>,
}

impl Session {
    /// The session of a caller with (`open` = false) or without tokens, on a
    /// server that checks signatures or does not.
    #[must_use]
    pub fn new(open: bool, verify: bool) -> Self {
        Self {
            verify,
            open,
            blobs: blobs()
                .into_iter()
                .map(|(id, (account, ..))| (id.to_vec(), account.to_vec()))
                .collect(),
            ..Self::default()
        }
    }

    fn learn(&mut self, v: &Value) {
        let secret = self.open && std::mem::take(&mut self.valid_login);
        if let Value::Map(m) = v {
            for (_, v) in m {
                match v.as_bytes() {
                    Some(b) if b.len() == 32 && !secret => self.token = Some(b.to_vec()),
                    Some(b) if b.len() == 16 => self.id = Some(hex(b)),
                    _ => {}
                }
            }
        }
    }

    /// Whether the other account's upload is still stored in full: blobs are
    /// not in the snapshot, so the state comparison does not see them.
    ///
    /// # Panics
    /// If a request of somebody else changed it.
    pub async fn check_upload(&mut self, server: &InProcess) {
        if !std::mem::take(&mut self.upload) {
            return;
        }
        // May be refused: the other account can have logged out.
        let (status, v) = self.upload_request(server).await;
        assert!(
            status != 200 || v.unwrap().get(1) == Some(&Value::Uint(1)),
            "somebody changed the upload of another account"
        );
    }

    async fn upload_request(&mut self, server: &InProcess) -> (u16, Option<Value>) {
        let body = Value::map([
            (1, Value::bytes(&OTHER_UPLOAD)),
            (2, Value::bytes(&home(OTHER).1)),
            (3, Value::Uint(BLOB_SIZE as u64)),
        ]);
        let r = Req::plain("POST", "/v1/blobs", OTHER, encode(&body));
        exchange(server, self, &r, true).await
    }

    /// The other account begins an upload and sends its only chunk.
    ///
    /// # Panics
    /// If the server refuses.
    pub async fn begin_upload(&mut self, server: &InProcess) {
        assert_eq!(self.upload_request(server).await.0, 200);
        let target = format!("/v1/blobs/{}/chunks/0", hex(&OTHER_UPLOAD));
        let r = Req::plain("PUT", &target, OTHER, vec![0xb2; BLOB_SIZE]);
        assert_eq!(send(server, self, &r, true).await, 200);
        self.upload = true;
    }
}

/// One request from fuzzer input.
pub struct Req {
    /// HTTP method.
    pub method: String,
    /// Request target.
    pub target: String,
    /// `Authorization`, if any.
    pub auth: Option<String>,
    /// Bits: 1 no nonce, 2 no host, 4 other content type, 8 `Range`,
    /// 16 nonce from the input.
    pub faults: u8,
    /// Body.
    pub body: Vec<u8>,
    nonce: String,
}

/// The `Authorization` value of a token.
fn bearer(token: &[u8]) -> String {
    format!("PassReach {}", b64url(token))
}

fn segment(c: &mut Cursor<'_>, s: &Session) -> String {
    let b = c.byte();
    match b % 8 {
        0 => c.text(),
        1 => u64::from(c.byte()).to_string(),
        2 => c.u64().to_string(),
        3 => s.id.clone().unwrap_or_else(|| "0".repeat(32)),
        _ => ids()[usize::from(c.byte()) % ids().len()].clone(),
    }
}

/// Characters a request target cannot carry are dropped.
fn target_text(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() && !"\"<>\\^`{}|#".contains(*c))
        .collect()
}

impl Req {
    /// An honest request with a fixture token.
    fn plain(method: &str, target: &str, token: usize, body: Vec<u8>) -> Self {
        Self {
            method: method.to_owned(),
            target: target.to_owned(),
            auth: Some(bearer(&fixture().tokens[token])),
            faults: 0,
            body,
            nonce: b64url(&[0x11; 16]),
        }
    }

    /// Reads one request: a recorded one with edits, or a free one. The
    /// fixture's tokens are offered unless the session is `open`.
    #[must_use]
    pub fn read(c: &mut Cursor<'_>, s: &Session) -> Self {
        let kind = c.byte();
        let (mut r, faults) = if kind & 3 == 0 {
            let e = &ENDPOINTS[usize::from(c.byte()) % ENDPOINTS.len()];
            (free(e, c, s), kind >> 2)
        } else {
            let all = &fixture().requests;
            let mut r = all[usize::from(c.byte()) % all.len()].clone();
            for _ in 0..(kind >> 2) & 3 {
                if let Ok(mut v) = decode(&r.body) {
                    mutate(&mut v, c);
                    r.body = encode(&v);
                }
            }
            if kind & 16 != 0 {
                // The same endpoint with other ids.
                if let Route::Endpoint(e) = classify(
                    &r.method.parse().unwrap(),
                    r.target.split('?').next().unwrap(),
                ) {
                    r.target = path(e, c, s);
                }
            }
            (r, if kind & 32 != 0 { c.byte() } else { 0 })
        };
        if let (true, Some(nonce), Ok(mut v)) = (
            matches!(r.target.as_str(), "/v1/auth/device" | "/v1/auth/identity"),
            &s.nonce,
            decode(&r.body),
        ) {
            // The recorded login answers a challenge of the recording: take
            // the one this server gave.
            if let Value::Map(m) = &mut v
                && let Some((_, n)) = m.get_mut(1)
            {
                *n = Value::bytes(nonce);
                r.body = encode(&v);
            }
        }
        r.target = target_text(&r.target);
        if !r.target.starts_with('/') {
            r.target.insert(0, '/');
        }
        let token = c.byte();
        let known = &fixture().tokens;
        let auth = match token % 8 {
            7 => None,
            6 => Some(target_text(&c.text())),
            5 => Some(bearer(c.take(32))),
            4 => s.token.as_ref().map(|t| bearer(t)),
            _ if s.open => None,
            n => {
                // From 64 on: tokens that must not work here, or only for
                // the other account.
                let pick = if token < 64 {
                    [FIRST, FIRST, SECOND, ENROLL]
                } else {
                    [OTHER, REVOKED, EXPIRED, OTHER_ENROLL]
                };
                Some(bearer(&known[pick[usize::from(n)]]))
            }
        };
        let nonce = if faults & 16 == 0 {
            b64url(&[0x11; 16])
        } else {
            target_text(&c.text())
        };
        Self {
            method: r.method,
            target: r.target,
            auth,
            faults,
            body: r.body,
            nonce,
        }
    }

    fn build(&self) -> http::Request<Body> {
        let kind = self.endpoint().map_or(BodyKind::Cbor, |e| e.body);
        let mut b = http::Request::builder()
            .method(self.method.as_str())
            .uri(&self.target);
        if self.faults & 1 == 0 {
            b = b.header("passreach-nonce", &self.nonce);
        }
        if self.faults & 2 == 0 {
            b = b.header("host", "127.0.0.1:1");
        }
        if self.faults & 4 != 0 {
            b = b.header("content-type", "text/plain");
        } else if let Some(t) = kind.media_type() {
            b = b.header("content-type", t);
        }
        if self.faults & 8 != 0 {
            b = b.header("range", "bytes=1-3");
        }
        if let Some(a) = &self.auth {
            b = b.header("authorization", a);
        }
        b.body(Body::from(self.body.clone())).unwrap()
    }

    /// The endpoint the request names.
    #[must_use]
    pub fn endpoint(&self) -> Option<&'static Endpoint> {
        let path = self.target.split('?').next().unwrap();
        match classify(&self.method.parse().ok()?, path) {
            Route::Endpoint(e) => Some(e),
            _ => None,
        }
    }
}

fn path(e: &Endpoint, c: &mut Cursor<'_>, s: &Session) -> String {
    let segments: Vec<String> = e
        .pattern
        .split('/')
        .map(|p| {
            if p == "*" {
                segment(c, s)
            } else {
                p.to_owned()
            }
        })
        .collect();
    let mut target = segments.join("/");
    for (i, p) in e.params.iter().enumerate() {
        let b = c.byte();
        if b & 1 == 0 {
            continue;
        }
        target.push(if i == 0 { '?' } else { '&' });
        target.push_str(p);
        target.push('=');
        target.push_str(&segment(c, s));
    }
    target
}

fn free(e: &Endpoint, c: &mut Cursor<'_>, s: &Session) -> Recorded {
    let target = path(e, c, s);
    let n = usize::from(c.u16());
    Recorded {
        method: e.method.to_owned(),
        target,
        body: c.take(n).to_vec(),
    }
}

/// Whether pr-format's strict decoder takes the answer of an endpoint.
fn decodes(e: &Endpoint, body: &[u8]) -> bool {
    use pr_format as f;
    fn ok<T: Wire>(b: &[u8]) -> bool {
        T::decode(b).is_ok()
    }
    match (e.method, e.pattern) {
        ("GET", "/v1/server") => ok::<f::ServerInfoResponse>(body),
        ("GET", "/v1/health") => ok::<f::HealthResponse>(body),
        ("POST", "/v1/accounts") => ok::<f::CreateAccountResponse>(body),
        ("GET", "/v1/pairing/*") => ok::<f::PairingStatusResponse>(body),
        ("GET", "/v1/account/bootstrap") => ok::<f::BootstrapResponse>(body),
        ("POST", "/v1/auth/challenge") => ok::<f::AuthChallengeResponse>(body),
        ("POST", "/v1/auth/device") => ok::<f::AuthDeviceResponse>(body),
        ("POST", "/v1/auth/emergency-kit") => ok::<f::AuthEmergencyKitResponse>(body),
        ("GET", "/v1/account") => ok::<f::AccountResponse>(body),
        ("GET", "/v1/account/chain") => ok::<f::ChainListResponse>(body),
        ("POST", "/v1/account/chain") => ok::<f::ChainAppendResponse>(body),
        ("POST", "/v1/account/reconcile") => ok::<f::ReconcileResponse>(body),
        ("GET", "/v1/account/grants") => ok::<f::GrantsResponse>(body),
        ("GET", "/v1/devices") => ok::<f::DevicesResponse>(body),
        ("GET", "/v1/vaults/*/commits") => ok::<f::CommitsResponse>(body),
        ("POST", "/v1/vaults/*/commits") => ok::<f::CommitPushResponse>(body),
        ("GET", "/v1/vaults/*/snapshot") => ok::<f::SnapshotResponse>(body),
        ("GET", "/v1/vaults/*/records/*/*") => ok::<f::RecordResponse>(body),
        ("POST", "/v1/blobs") => ok::<f::BlobCreateResponse>(body),
        ("GET", "/v1/audit") => ok::<f::AuditResponse>(body),
        ("GET", "/v1/blobs/*" | "/v1/events") => true,
        _ => decode(body).is_ok(),
    }
}

/// Sends one request and checks the answer; returns the status, or 0 for a
/// connection closed without one.
pub async fn send(server: &InProcess, s: &mut Session, r: &Req, honest_state: bool) -> u16 {
    exchange(server, s, r, honest_state).await.0
}

async fn exchange(
    server: &InProcess,
    s: &mut Session,
    r: &Req,
    honest_state: bool,
) -> (u16, Option<Value>) {
    let endpoint = r.endpoint();
    let state = s.state.take();
    let before = state.unwrap_or_else(|| State::read(server.snapshot(), fixture().now));
    let owner = home(OTHER).0;
    let other_account = r
        .auth
        .as_deref()
        .and_then(|a| unb64url(a.strip_prefix("PassReach ")?))
        .and_then(|t| before.principal(&t))
        .is_some_and(|p| p.account == owner);
    if other_account && r.target.contains(&hex(&OTHER_UPLOAD)) {
        s.upload = false;
    }
    let resp = server.call(r.build()).await;
    let bytes = server.snapshot();
    let after = if bytes == before.bytes {
        None
    } else {
        Some(State::read(bytes, fixture().now))
    };
    let now = after.as_ref().unwrap_or(&before);
    let Some(resp) = resp else {
        assert!(unchanged(&before, now), "changed without an answer");
        return (0, None);
    };
    let (parts, body) = resp.into_parts();
    let status = parts.status.as_u16();
    let name = format!("{} {} -> {status}", r.method, r.target);
    // An endless stream: open it, never read it.
    let stream = status < 400 && endpoint.is_some_and(|e| e.pattern == "/v1/events");
    let body = if stream {
        None
    } else {
        Some(axum::body::to_bytes(body, usize::MAX).await.unwrap())
    };
    let answer = body.as_ref().and_then(|b| decode(b).ok());
    Outcome {
        endpoint,
        status,
        answer: answer.as_ref(),
        before: &before,
        after: now,
    }
    .check(s, r);
    s.state = Some(after.unwrap_or(before));
    let Some(body) = body else {
        return (status, None);
    };
    if status >= 400 {
        // 413 and 414 from outside the protocol have no body (api.md §1.7).
        if !(body.is_empty() && matches!(status, 400 | 413 | 414)) {
            let v = answer.as_ref().expect("error body is CBOR");
            let code = v.get(1).and_then(Value::as_text).expect("error code");
            assert!(CODES.contains(&(code, status)), "{name}: {code}");
            assert!(pr_format::ErrorBody::decode(&body).is_ok(), "{name}");
            assert!(code != "Internal" || !honest_state, "{name}: Internal");
        }
        return (status, answer);
    }
    assert!((200..300).contains(&status), "{name}");
    let e = endpoint.expect("success only on an endpoint");
    if honest_state {
        assert!(decodes(e, &body), "{name}: pr-format refuses the answer");
    }
    if let Some(v) = &answer {
        s.learn(v);
    }
    (status, answer)
}

/// Runs a future on a runtime with a timer (the event stream needs one).
pub fn run<F: Future>(f: F) -> F::Output {
    thread_local! {
        static RT: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
    }
    RT.with(|rt| rt.block_on(f))
}
