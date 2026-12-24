// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach sync engine: the HTTP server client of `spec/api.md` and
//! push/pull of vault commits (work package C-06, sprint cut).
//!
//! Sprint version (owner decision 2026-12-14): what works is the account
//! creation, the device and emergency-kit logins, chain reads and appends,
//! paged commit pulls verified with `pr-vault` and commit pushes. Left out
//! for now (each is a feature left out, the wire formats are the spec's):
//! snapshots, blobs, events, rate-limit back-off,
//! failover between server URLs and TLS in the native transport.
//!
//! Every response is checked against `PassReach-Server-Sig`
//! (`spec/api.md` §1.3, ADR 0691): the [`Api`] is pinned to the `server_id`
//! of the invitation or kit, learns `srv_sig_pub` from a signed
//! `GET /v1/server` whose key hashes to that id, and refuses every response
//! whose signature, nonce, status, target or bodies do not match
//! ([`SyncError::ServerIdentityMismatch`]).

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use pr_account::{ChainRule, ChainState, DeviceKeys};
use pr_format::{
    AccountResponse, AuthChallengeRequest, AuthChallengeResponse, AuthDeviceRequest,
    AuthDeviceResponse, AuthEmergencyKitRequest, AuthEmergencyKitResponse,
    AuthIdentityChallengeRequest, AuthIdentityRequest, AuthSigInput, BootstrapResponse,
    ChainAppendRequest, ChainAppendResponse, ChainListResponse, CommitPushRequest,
    CommitPushResponse, CommitsResponse, CreateAccountRequest, CreateAccountResponse,
    DevicesResponse, EnvelopeUpdateRequest, ErrorBody, GrantsResponse, Hash32, HttpMethod, Id16,
    IdentityAuthSigInput, Key32, KeyEnvelope, PairingConfirm, PairingCreateRequest,
    PairingHandover, PairingHello, PairingStatusResponse, PwEnvelope, ReconcileRequest,
    ReconcileResponse, RecoveryEnvelope, RecoveryUpdateRequest, RekeyRequest, RestoreUploadRequest,
    Secret, ServerInfoResponse, ServerResponseSigInput, Signature, SignedChainEntry, VaultHead,
    VerifierUpdateRequest, Wire,
};
use pr_vault::{AuthorTable, Keyring, PullReport, Replica, VerifyError};

#[cfg(feature = "native")]
pub mod native;

/// The error for a `429` that could not be verified (no pinned key yet, or
/// unsigned): only the status is used, never the body.
fn rate_limited() -> SyncError {
    SyncError::Api {
        status: 429,
        code: "RateLimited".to_owned(),
    }
}

/// Detail of the [`SyncError::ServerIdentityMismatch`] for an unsigned
/// `502`, `503` or `504`: what a reverse proxy without backend sends. The
/// response is discarded like any other unsigned one; the caller may treat
/// it as "server not reachable" (ADR 0726).
pub const UNSIGNED_GATEWAY: &str = "unsigned gateway error";

#[cfg(test)]
mod answer_tests;
#[cfg(test)]
mod trust_tests;

/// A boxed future, `Send` except on wasm32 (as `pr-client`'s).
#[cfg(not(target_arch = "wasm32"))]
pub type SyncFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// A boxed future, `Send` except on wasm32 (as `pr-client`'s).
#[cfg(target_arch = "wasm32")]
pub type SyncFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// `Send + Sync` except on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSendSync: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}
/// `Send + Sync` except on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSendSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSendSync for T {}

/// One HTTP request.
#[derive(Clone, Debug)]
pub struct HttpReq {
    /// `GET`, `POST`, `PUT`.
    pub method: &'static str,
    /// Full URL.
    pub url: String,
    /// Header names and values.
    pub headers: Vec<(String, String)>,
    /// Body (empty for `GET`).
    pub body: Vec<u8>,
    /// Longest body of the answer: what the protocol allows for this
    /// request. The transport reads no further ([`Answer`]).
    pub max_answer: usize,
}

/// Every answer may be this long, whatever was asked: more than any
/// `ErrorBody` and than the error page of a reverse proxy, which is
/// discarded for its missing signature, not for its length.
pub const MIN_MAX_ANSWER: usize = 64 * 1024;

/// The body of an answer while it arrives. Each transport collects it
/// here, so that a server cannot fill the memory of the device.
#[derive(Debug)]
pub struct AnswerBody {
    data: Vec<u8>,
    limit: usize,
}

impl AnswerBody {
    /// Empty; `limit` is the request's [`HttpReq::max_answer`].
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            limit,
        }
    }

    /// Bytes so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether nothing has arrived yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Adds the next part.
    ///
    /// # Errors
    /// [`SyncError::Decode`] once the body is longer than allowed. The
    /// transport then drops the connection: no such answer decodes.
    pub fn push(&mut self, part: &[u8]) -> Result<(), SyncError> {
        if part.len() > self.limit.saturating_sub(self.data.len()) {
            return Err(SyncError::Decode(format!(
                "answer longer than {} bytes",
                self.limit
            )));
        }
        self.data.extend_from_slice(part);
        Ok(())
    }

    /// The complete body.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.data
    }
}

/// One HTTP response.
#[derive(Clone, Debug)]
pub struct HttpResp {
    /// Status.
    pub status: u16,
    /// Body.
    pub body: Vec<u8>,
    /// The raw `PassReach-Server-Sig` header, if present.
    pub server_sig: Option<String>,
}

/// The HTTP layer the sync engine runs on (native: [`native::HyperHttp`];
/// browser: `fetch` in `pr-wasm`; `pr-client` adapts its
/// `platform::Transport`).
pub trait Http: MaybeSendSync {
    /// Sends one request.
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>>;

    /// Opens a streaming `GET` (the event stream, S-07). The default
    /// refuses: a platform without streaming falls back to manual sync.
    /// Only the body of a `200` is a stream. Any other answer is read like
    /// one of [`Http::send`], with the same limits, and comes as one part.
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        let _ = req;
        Box::pin(async { Err(SyncError::Transport("streaming unsupported".into())) })
    }

    /// Runs `task` on its own, best effort: nobody waits for it, and it may
    /// never run (ADR 0710: the end of a session is announced to the server
    /// without holding up the lock). The default drops it.
    fn detach(&self, task: SyncFuture<'static, ()>) {
        drop(task);
    }
}

/// Longest wait, in ms, for the answer to begin after a request with
/// `body_len` bytes was started: 20 s, plus the time the body takes on a
/// slow line (32 KiB/s). Also the longest silence within a normal answer.
/// The event stream has only the first of the two limits (ADR 0711).
#[must_use]
pub fn answer_timeout_ms(body_len: usize) -> u32 {
    let extra = u32::try_from(body_len / 32).unwrap_or(u32::MAX);
    20_000u32.saturating_add(extra)
}

/// Longest wait, in ms, for the next part of a normal answer whose head came
/// `elapsed_ms` ago and of which `received` bytes are there: a silence of
/// [`answer_timeout_ms`], and in all 5 min plus the time what has arrived
/// takes at 32 KiB/s. A large answer on a slow line gets through; a server
/// that sends a byte now and then does not hold a sync (ADR 0711). 0: the
/// time is up.
#[must_use]
pub fn body_timeout_ms(received: usize, elapsed_ms: u64) -> u32 {
    let all = 300_000u64.saturating_add((received / 32) as u64);
    let left = u32::try_from(all.saturating_sub(elapsed_ms)).unwrap_or(u32::MAX);
    left.min(answer_timeout_ms(0))
}

/// The body chunks of a streaming response.
pub trait ByteStream: MaybeSend {
    /// The next chunk; `None` when the connection closed.
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>>;
}

/// `Send` except on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: ?Sized + Send> MaybeSend for T {}
/// `Send` except on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// A streaming response: status, signature header and the body chunks.
pub struct HttpStream {
    /// Status.
    pub status: u16,
    /// The raw `PassReach-Server-Sig` header, if present.
    pub server_sig: Option<String>,
    /// Body.
    pub body: Box<dyn ByteStream>,
}

/// A hint from the event stream (`spec/api.md` §2.9). Hints are never
/// trusted: the client answers one with a normal, verified sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventHint {
    /// A vault got a commit.
    Vault,
    /// The account chain grew.
    Chain,
}

/// Splits SSE text into complete messages and returns the hint of the
/// first `vault` or `chain` message, consuming what it read. Pings,
/// comments and unknown events are skipped.
pub fn sse_take_hint(buf: &mut String) -> Option<EventHint> {
    while let Some(end) = buf.find("\n\n") {
        let msg: String = buf.drain(..end + 2).collect();
        let mut event = "";
        for line in msg.lines() {
            if let Some(v) = line.strip_prefix("event:") {
                event = v.trim();
            }
        }
        match event {
            "vault" => return Some(EventHint::Vault),
            "chain" => return Some(EventHint::Chain),
            _ => {}
        }
    }
    None
}

/// Longest SSE text kept without a complete message (fail closed against
/// a stream that never ends a message).
const SSE_MAX_PENDING: usize = 64 * 1024;

/// Errors of the sync engine. Details never contain secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// No connection, or no answer in time.
    Offline,
    /// The caller locked meanwhile; the outcome at the server is unknown.
    Cancelled,
    /// Transport failure.
    Transport(String),
    /// The server answered with an error body (`spec/errors.md`).
    Api {
        /// HTTP status.
        status: u16,
        /// Error code.
        code: String,
    },
    /// A response did not decode.
    Decode(String),
    /// The pinned genesis entry was made by a test version before SCR-22
    /// (`spec/protocol.md` §5.2, ADR 0804).
    AccountFormatOld,
    /// A request did not encode.
    Encode(String),
    /// The server broke a rule (chain or commit verification).
    Untrusted(String),
    /// The server's account chain ends at `seq`, an ancestor of the verified
    /// chain (`spec/protocol.md` §6.9): re-upload what is missing.
    ServerChainBehind {
        /// The server's chain head.
        seq: u64,
    },
    /// The server's vault head lies below the local one: run the ancestor
    /// check (`spec/protocol.md` §6.9).
    HeadBelow(VaultHead),
    /// A commit names an author chain position the verified chain does not
    /// reach yet: load the chain and verify again (`spec/protocol.md` §6.4
    /// step 3).
    AuthorChainBehind,
    /// The server lacks vault commits that the account chain names: wait
    /// for a device that holds them (`Restoring`, `spec/protocol.md` §6.9).
    Restoring,
    /// Local vault error.
    Vault(String),
    /// Not logged in.
    NoSession,
    /// A response was not signed by the pinned server identity (missing,
    /// malformed or invalid `PassReach-Server-Sig`, or a `srv_sig_pub` that
    /// does not hash to the pinned `server_id`). The response was discarded.
    ServerIdentityMismatch {
        /// The pinned `server_id`.
        expected: [u8; 32],
        /// What failed (no secrets).
        detail: &'static str,
    },
}

impl core::fmt::Display for SyncError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SyncError {}

/// The error a verified answer reports.
fn api_error(resp: &HttpResp) -> SyncError {
    SyncError::Api {
        status: resp.status,
        code: ErrorBody::decode(&resp.body)
            .map_or_else(|_| format!("HTTP{}", resp.status), |e| e.code),
    }
}

/// Lowercase hex (ids in paths, `spec/api.md` §1).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[usize::from(b >> 4)] as char);
        s.push(D[usize::from(b & 15)] as char);
    }
    s
}

/// base64url without padding (headers).
#[must_use]
pub fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = match chunk {
            [a, b, c] => (u32::from(*a) << 16) | (u32::from(*b) << 8) | u32::from(*c),
            [a, b] => (u32::from(*a) << 16) | (u32::from(*b) << 8),
            [a] => u32::from(*a) << 16,
            _ => 0,
        };
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let idx = (n >> (18 - 6 * i)) & 63;
            out.push(A[idx as usize] as char);
        }
    }
    out
}

/// Decodes base64url without padding; `None` on any non-canonical input.
#[must_use]
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // A length of 1 mod 4 or non-zero trailing bits is not canonical.
    if bits >= 6 || acc != 0 {
        return None;
    }
    Some(out)
}

fn decode<T: Wire>(bytes: &[u8]) -> Result<T, SyncError> {
    T::decode(bytes).map_err(|e| SyncError::Decode(format!("{e:?}")))
}

/// What a request is answered with, and how long that can be.
trait Answer: Sized {
    /// Longest encoding, derived from the structure's CDDL.
    const MAX_BYTES: usize;
    fn read(bytes: &[u8]) -> Result<Self, SyncError>;
}

impl<T: Wire> Answer for T {
    const MAX_BYTES: usize = <T as Wire>::MAX_BYTES;
    fn read(bytes: &[u8]) -> Result<Self, SyncError> {
        decode(bytes)
    }
}

/// The answer `{}`: the status says it all.
#[derive(Debug, PartialEq, Eq)]
struct Done;

impl Answer for Done {
    const MAX_BYTES: usize = 0;
    fn read(_: &[u8]) -> Result<Self, SyncError> {
        Ok(Self)
    }
}

/// The [`HttpReq::max_answer`] of a request answered with `T`.
fn max_answer<T: Answer>() -> usize {
    T::MAX_BYTES.max(MIN_MAX_ANSWER)
}

/// Largest blob (`spec/api.md` §2.8: an attachment of 100 MiB, sealed).
const MAX_BLOB: u64 = 104_989_256;

/// One request of [`Api::call_once`].
struct Call<'a> {
    method: &'static str,
    target: &'a str,
    /// The body and its content type.
    body: Option<(Vec<u8>, &'static str)>,
    token: Option<[u8; 32]>,
    /// A blob download, whole (empty) or a `Range`. It accepts an unsigned
    /// `200`/`206` (only `GET /v1/blobs/{id}`, `spec/api.md` §1.3: integrity
    /// comes from `H(blob)` in the item).
    blob_range: Option<String>,
    max_answer: usize,
}

fn encode<T: Wire>(v: &T) -> Result<Vec<u8>, SyncError> {
    v.encode().map_err(|e| SyncError::Encode(format!("{e:?}")))
}

/// The server API of one endpoint, with the session token.
pub struct Api {
    base: String,
    http: Arc<dyn Http>,
    token: Mutex<Option<[u8; 32]>>,
    /// Logged in, and the server has not yet said that the account is out of
    /// the restore phase ([`Self::reconcile`]).
    heads_due: AtomicBool,
    server_id: [u8; 32],
    server_key: Mutex<Option<Arc<pr_crypto::VerifyingKey>>>,
}

impl core::fmt::Debug for Api {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Api")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// An API client for `base` (`https://host[:port]`, or `http://` on
    /// loopback for the mock), pinned to `server_id` from the invitation or
    /// kit. Until a signed `GET /v1/server` has delivered a `srv_sig_pub`
    /// with `H(srv_sig_pub) == server_id`, every other response is refused.
    #[must_use]
    pub fn new(base: &str, http: Arc<dyn Http>, server_id: [u8; 32]) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            http,
            token: Mutex::new(None),
            heads_due: AtomicBool::new(false),
            server_id,
            server_key: Mutex::new(None),
        }
    }

    /// The pinned `server_id`.
    #[must_use]
    pub fn server_id(&self) -> [u8; 32] {
        self.server_id
    }

    fn mismatch(&self, detail: &'static str) -> SyncError {
        SyncError::ServerIdentityMismatch {
            expected: self.server_id,
            detail,
        }
    }

    /// Checks `PassReach-Server-Sig` of one response (`spec/api.md` §1.3).
    /// `Ok(())` only for a valid signature by the pinned identity; the
    /// unsigned-503 case is returned as `Api { 503, "Unavailable" }`
    /// without looking at the body.
    fn verify_response(
        &self,
        method: &'static str,
        target: &str,
        request_body_hash: [u8; 32],
        nonce: [u8; 16],
        authorized: bool,
        resp: &HttpResp,
    ) -> Result<(), SyncError> {
        let Some(header) = resp.server_sig.as_deref() else {
            if resp.status == 503 && !authorized {
                return Err(SyncError::Api {
                    status: 503,
                    code: "Unavailable".to_owned(),
                });
            }
            if matches!(resp.status, 502..=504) {
                return Err(self.mismatch(UNSIGNED_GATEWAY));
            }
            return Err(self.mismatch("unsigned response"));
        };
        let sig =
            b64url_decode(header.trim()).ok_or_else(|| self.mismatch("malformed signature"))?;
        let method = match method {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            "DELETE" => HttpMethod::Delete,
            _ => return Err(self.mismatch("unsupported method")),
        };
        let known = self.server_key.lock().ok().and_then(|k| k.clone());
        let (key, learned) = match known {
            Some(k) => (k, false),
            None => {
                // The key is learned only from a 2xx `GET /v1/server` whose
                // `srv_sig_pub` hashes to the pinned id.
                if !(matches!(method, HttpMethod::Get)
                    && target == "/v1/server"
                    && (200..300).contains(&resp.status))
                {
                    // A rate-limited `GET /v1/server` (or any request
                    // before the key is known) carries nothing to trust;
                    // report the limit instead of a scary identity
                    // mismatch. Still an error: fail closed.
                    if resp.status == 429 {
                        return Err(rate_limited());
                    }
                    return Err(self.mismatch("server key not yet verified"));
                }
                let info = ServerInfoResponse::decode(&resp.body)
                    .map_err(|_| self.mismatch("server info does not decode"))?;
                if pr_crypto::h(&info.srv_sig_pub[..]) != self.server_id
                    || info.server_id != self.server_id
                {
                    return Err(self.mismatch("srv_sig_pub does not match the pinned server_id"));
                }
                let k = pr_crypto::VerifyingKey::from_bytes(&info.srv_sig_pub[..])
                    .map_err(|_| self.mismatch("srv_sig_pub invalid"))?;
                (Arc::new(k), true)
            }
        };
        let input = ServerResponseSigInput {
            method,
            target: target.to_owned(),
            request_body_hash,
            status: u64::from(resp.status),
            response_body_hash: pr_crypto::h(&resp.body),
            nonce,
        }
        .encode()
        .map_err(|_| self.mismatch("response does not form a signature input"))?;
        key.verify(pr_crypto::labels::SERVER_RESPONSE, &input, &sig)
            .map_err(|_| self.mismatch("invalid response signature"))?;
        if learned && let Ok(mut k) = self.server_key.lock() {
            *k = Some(key);
        }
        Ok(())
    }

    /// The endpoint.
    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Forgets the session token.
    pub fn clear_token(&self) {
        if let Ok(mut t) = self.token.lock() {
            *t = None;
        }
    }

    fn set_token(&self, token: [u8; 32]) {
        if let Ok(mut t) = self.token.lock() {
            *t = Some(token);
        }
    }

    /// Whether a session token is held.
    #[must_use]
    pub fn has_token(&self) -> bool {
        self.token.lock().map(|t| t.is_some()).unwrap_or(false)
    }

    async fn call_with<T: Answer>(
        &self,
        method: &'static str,
        target: &str,
        body: Option<Vec<u8>>,
        token: Option<[u8; 32]>,
    ) -> Result<T, SyncError> {
        let body = self
            .call_raw(Call {
                method,
                target,
                body: body.map(|b| (b, "application/cbor")),
                token,
                blob_range: None,
                max_answer: max_answer::<T>(),
            })
            .await?;
        T::read(&body)
    }

    /// [`Api::call_once`], after a signed `GET /v1/server` if the server key
    /// is not known yet (a client that started without a connection).
    async fn call_raw(&self, call: Call<'_>) -> Result<Vec<u8>, SyncError> {
        let known = self.server_key.lock().is_ok_and(|k| k.is_some());
        if !known && call.target != "/v1/server" {
            self.call_once(Call {
                method: "GET",
                target: "/v1/server",
                body: None,
                token: None,
                blob_range: None,
                max_answer: max_answer::<ServerInfoResponse>(),
            })
            .await?;
        }
        self.call_once(call).await
    }

    /// One request. Every response but a blob is verified, and discarded
    /// when unsigned.
    async fn call_once(&self, call: Call<'_>) -> Result<Vec<u8>, SyncError> {
        let Call {
            method,
            target,
            body,
            token,
            blob_range,
            max_answer,
        } = call;
        let blob_download = blob_range.is_some();
        let mut nonce = [0u8; 16];
        pr_crypto::random_bytes(&mut nonce).map_err(|_| SyncError::Transport("rng".into()))?;
        let mut headers = vec![("passreach-nonce".to_owned(), b64url(&nonce))];
        if let Some(t) = token {
            headers.push((
                "authorization".to_owned(),
                format!("PassReach {}", b64url(&t)),
            ));
        }
        if let Some((_, content_type)) = &body {
            headers.push(("content-type".to_owned(), (*content_type).to_owned()));
        }
        if let Some(r) = blob_range.filter(|r| !r.is_empty()) {
            headers.push(("range".to_owned(), r));
        }
        let body = body.map(|(b, _)| b).unwrap_or_default();
        let request_body_hash = pr_crypto::h(&body);
        let resp = self
            .http
            .send(HttpReq {
                method,
                url: format!("{}{}", self.base, target),
                headers,
                body,
                max_answer,
            })
            .await?;
        if blob_download && matches!(resp.status, 200 | 206) {
            return Ok(resp.body);
        }
        // Fail closed: nothing of an unverified response is used.
        self.verify_response(
            method,
            target,
            request_body_hash,
            nonce,
            token.is_some(),
            &resp,
        )?;
        if (200..300).contains(&resp.status) {
            Ok(resp.body)
        } else {
            Err(api_error(&resp))
        }
    }

    /// Waits on `GET /v1/events` for the next change hint (S-07).
    /// `Ok(None)`: the stream ended without a hint (reconnect). Errors:
    /// `NoSession` without a token, `Api` for a signed non-200 answer
    /// (`spec/api.md` §2.9: only the `200` stream comes unsigned), transport
    /// errors as usual.
    pub async fn wait_change(&self) -> Result<Option<EventHint>, SyncError> {
        let token = self
            .token
            .lock()
            .ok()
            .and_then(|t| *t)
            .ok_or(SyncError::NoSession)?;
        let mut nonce = [0u8; 16];
        pr_crypto::random_bytes(&mut nonce).map_err(|_| SyncError::Transport("rng".into()))?;
        let headers = vec![
            ("passreach-nonce".to_owned(), b64url(&nonce)),
            (
                "authorization".to_owned(),
                format!("PassReach {}", b64url(&token)),
            ),
            ("accept".to_owned(), "text/event-stream".to_owned()),
        ];
        let mut resp = self
            .http
            .stream(HttpReq {
                method: "GET",
                url: format!("{}/v1/events", self.base),
                headers,
                body: Vec::new(),
                max_answer: MIN_MAX_ANSWER,
            })
            .await?;
        if resp.status != 200 {
            let mut body = AnswerBody::new(MIN_MAX_ANSWER);
            while let Some(part) = resp.body.next().await {
                body.push(&part?)?;
            }
            let resp = HttpResp {
                status: resp.status,
                body: body.into_vec(),
                server_sig: resp.server_sig,
            };
            let no_body = pr_crypto::h(&[]);
            self.verify_response("GET", "/v1/events", no_body, nonce, true, &resp)?;
            return Err(api_error(&resp));
        }
        let mut buf = String::new();
        while let Some(chunk) = resp.body.next().await {
            let chunk = chunk?;
            buf.push_str(&String::from_utf8_lossy(&chunk));
            if let Some(h) = sse_take_hint(&mut buf) {
                return Ok(Some(h));
            }
            if buf.len() > SSE_MAX_PENDING {
                return Err(SyncError::Decode("event stream message too long".into()));
            }
        }
        Ok(None)
    }

    async fn call<T: Answer>(
        &self,
        method: &'static str,
        target: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, SyncError> {
        let token = self.token.lock().ok().and_then(|t| *t);
        self.call_with(method, target, body, token).await
    }

    async fn call_auth<T: Answer>(
        &self,
        method: &'static str,
        target: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, SyncError> {
        let token = self.token.lock().ok().and_then(|t| *t);
        if token.is_none() {
            return Err(SyncError::NoSession);
        }
        self.call_with(method, target, body, token).await
    }

    /// `GET /v1/server`.
    pub async fn server_info(&self) -> Result<ServerInfoResponse, SyncError> {
        self.call("GET", "/v1/server", None).await
    }

    /// `POST /v1/accounts`.
    pub async fn create_account(
        &self,
        req: &CreateAccountRequest,
    ) -> Result<CreateAccountResponse, SyncError> {
        self.call("POST", "/v1/accounts", Some(encode(req)?)).await
    }

    /// `GET /v1/account/bootstrap`.
    pub async fn bootstrap(
        &self,
        account_id: &Id16,
        after: Option<u64>,
    ) -> Result<BootstrapResponse, SyncError> {
        let mut target = format!("/v1/account/bootstrap?account_id={}", hex(account_id));
        if let Some(a) = after {
            target.push_str(&format!("&after={a}"));
        }
        self.call_with("GET", &target, None, None).await
    }

    /// [`Api::bootstrap`] from the start. An account of the format before
    /// SCR-22 is told apart only if its genesis is the pinned one: otherwise
    /// a server could claim it of any account (ADR 0804).
    async fn first_bootstrap(
        &self,
        account_id: &Id16,
        genesis_hash: &Hash32,
    ) -> Result<BootstrapResponse, SyncError> {
        let target = format!("/v1/account/bootstrap?account_id={}", hex(account_id));
        let body = self
            .call_raw(Call {
                method: "GET",
                target: &target,
                body: None,
                token: None,
                blob_range: None,
                max_answer: max_answer::<BootstrapResponse>(),
            })
            .await?;
        match pr_format::genesis_before_scr22(&body) {
            Some(g) if pr_crypto::h(g) == *genesis_hash => Err(SyncError::AccountFormatOld),
            Some(_) => Err(SyncError::Untrusted("GenesisMismatch".into())),
            None => BootstrapResponse::read(&body),
        }
    }

    /// Device login (`auth/challenge` + `auth/device`); keeps the token.
    pub async fn login_device(
        &self,
        server_id: &Hash32,
        device: &DeviceKeys,
    ) -> Result<(), SyncError> {
        let req = AuthChallengeRequest {
            device_id: device.device_id,
        };
        let ch: AuthChallengeResponse = self
            .call_with("POST", "/v1/auth/challenge", Some(encode(&req)?), None)
            .await?;
        self.prove_device(server_id, device, ch.nonce).await?;
        self.heads_due.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// For a device a restored server does not know, right after it refused
    /// the chain entries of this device with `Restoring` or `Forbidden`: the
    /// device proves the key it has in them and gets an enrolment token, which
    /// is kept as the token (`spec/protocol.md` §6.9, SCR-20, ADR 0798).
    pub async fn login_kept(
        &self,
        server_id: &Hash32,
        account_id: &Id16,
        device: &DeviceKeys,
    ) -> Result<(), SyncError> {
        let req = AuthIdentityChallengeRequest {
            account_id: *account_id,
        };
        let path = "/v1/auth/identity-challenge";
        let ch: AuthChallengeResponse = self
            .call_with("POST", path, Some(encode(&req)?), None)
            .await?;
        self.prove_device(server_id, device, ch.nonce).await
    }

    /// `POST /v1/auth/device`; keeps the token.
    async fn prove_device(
        &self,
        server_id: &Hash32,
        device: &DeviceKeys,
        nonce: [u8; 32],
    ) -> Result<(), SyncError> {
        let input = AuthSigInput {
            server_id: *server_id,
            device_id: device.device_id,
            nonce,
        };
        let msg = encode(&input)?;
        let sig = pr_crypto::sign(&device.sig, pr_crypto::labels::AUTH, &msg)
            .map_err(|_| SyncError::Encode("sign".into()))?;
        let req = AuthDeviceRequest {
            device_id: device.device_id,
            nonce,
            signature: Signature(sig),
        };
        let resp: AuthDeviceResponse = self
            .call_with("POST", "/v1/auth/device", Some(encode(&req)?), None)
            .await?;
        self.set_token(*resp.token.expose());
        Ok(())
    }

    /// Whether this session still owes the server the heads this device has
    /// verified: from a device login until an answer that the account is not
    /// in the restore phase (`spec/protocol.md` §6.9, SCR-18).
    #[must_use]
    pub fn heads_due(&self) -> bool {
        self.heads_due.load(Ordering::SeqCst)
    }

    /// The server is behind this device although the session goes on: it was
    /// set back without a restore phase. Its next answer to the heads also
    /// says which login verifiers it lacks now (SCR-20).
    pub fn ask_heads_again(&self) {
        self.heads_due.store(true, Ordering::SeqCst);
    }

    /// `POST /v1/account/reconcile`: states the heads this device has
    /// verified itself, or ends the restore phase in the user's name (SCR-20).
    /// With a `phase` in the answer the account takes only what the server
    /// lost. `None`: a server without this endpoint, which has no phase.
    pub async fn reconcile(
        &self,
        req: &ReconcileRequest,
    ) -> Result<Option<ReconcileResponse>, SyncError> {
        let r = self
            .call_auth::<ReconcileResponse>("POST", "/v1/account/reconcile", Some(encode(req)?))
            .await;
        let answer = match r {
            Ok(answer) => Some(answer),
            Err(SyncError::Api { status: 404, .. }) => None,
            Err(e) => return Err(e),
        };
        let restoring = answer.as_ref().is_some_and(|a| a.restoring);
        self.heads_due.store(restoring, Ordering::SeqCst);
        Ok(answer)
    }

    /// `POST /v1/auth/emergency-kit`: the enrolment token, kept as the
    /// token for the following `POST /v1/account/chain`.
    pub async fn login_emergency_kit(
        &self,
        account_id: &Id16,
        k_auth: &[u8; 32],
    ) -> Result<(), SyncError> {
        let resp: AuthEmergencyKitResponse = self
            .call_with(
                "POST",
                "/v1/auth/emergency-kit",
                Some(encode(&AuthEmergencyKitRequest {
                    account_id: *account_id,
                    k_auth: Key32::new(*k_auth),
                })?),
                None,
            )
            .await?;
        self.set_token(*resp.enroll_token.expose());
        Ok(())
    }

    /// Recovery login (`spec/protocol.md` §4.4, R-01):
    /// `POST /v1/auth/identity-challenge` and `POST /v1/auth/identity`
    /// signed by the current `IK_sig` with `recovery_auth`; keeps the
    /// enrolment token for the following `device_add_recovery`.
    pub async fn login_identity(
        &self,
        server_id: &Hash32,
        account_id: &Id16,
        identity_sig: &pr_crypto::SigningKey,
        recovery_auth: &[u8; 32],
    ) -> Result<(), SyncError> {
        let ch: AuthChallengeResponse = self
            .call_with(
                "POST",
                "/v1/auth/identity-challenge",
                Some(encode(&AuthIdentityChallengeRequest {
                    account_id: *account_id,
                })?),
                None,
            )
            .await?;
        let msg = encode(&IdentityAuthSigInput {
            server_id: *server_id,
            account_id: *account_id,
            nonce: ch.nonce,
        })?;
        let sig = pr_crypto::sign(identity_sig, pr_crypto::labels::RECOVERY_LOGIN, &msg)
            .map_err(|_| SyncError::Encode("sign".into()))?;
        let resp: AuthEmergencyKitResponse = self
            .call_with(
                "POST",
                "/v1/auth/identity",
                Some(encode(&AuthIdentityRequest {
                    account_id: *account_id,
                    nonce: ch.nonce,
                    signature: Signature(sig),
                    recovery_auth: Key32::new(*recovery_auth),
                })?),
                None,
            )
            .await?;
        self.set_token(*resp.enroll_token.expose());
        Ok(())
    }

    /// `PUT /v1/account/envelope`: a new password envelope with its
    /// `pw_envelope_hash` entry and `k_auth`.
    pub async fn put_envelope(&self, req: &EnvelopeUpdateRequest) -> Result<(), SyncError> {
        self.call_auth::<Done>("PUT", "/v1/account/envelope", Some(encode(req)?))
            .await?;
        Ok(())
    }

    /// `POST /v1/account/chain`.
    pub async fn chain_append(&self, entry: SignedChainEntry) -> Result<u64, SyncError> {
        let r: ChainAppendResponse = self
            .call_auth(
                "POST",
                "/v1/account/chain",
                Some(encode(&ChainAppendRequest { entry })?),
            )
            .await?;
        Ok(r.seq)
    }

    /// `POST /v1/account/restore` (`spec/protocol.md` §6.9): chain entries a
    /// server restored from a backup lacks, in original form. With the
    /// session or enrolment token if one is held: the server demands one if
    /// a `device_add_recovery` is among them (SCR-14, ADR 0740).
    pub async fn restore_upload(&self, req: &RestoreUploadRequest) -> Result<u64, SyncError> {
        let token = self.token.lock().ok().and_then(|t| *t);
        let r: ChainAppendResponse = self
            .call_with("POST", "/v1/account/restore", Some(encode(req)?), token)
            .await?;
        Ok(r.seq)
    }

    /// `PUT /v1/account/verifiers` (ADR 0122): a fresh `k_auth` after a
    /// restore, so that the emergency-kit login works again. `envelope` is
    /// the hash of the password envelope whose opening gave it: the server
    /// refuses the value if it holds another one (SCR-23).
    pub async fn put_k_auth(&self, k_auth: &[u8; 32], envelope: &Hash32) -> Result<(), SyncError> {
        let req = VerifierUpdateRequest {
            k_auth: Some(Key32::new(*k_auth)),
            recovery_auth: None,
            pw_envelope_hash: Some(*envelope),
            recovery_envelope_hash: None,
        };
        self.call_auth::<Done>("PUT", "/v1/account/verifiers", Some(encode(&req)?))
            .await?;
        Ok(())
    }

    /// `PUT /v1/account/rekey` (R-02, `spec/protocol.md` §8.1 step 1): the
    /// atomic rotation step. The server answers an identical replay with
    /// `200 {}` and anything else with `ChainConflict` (ADR 0121).
    pub async fn rekey(&self, req: &RekeyRequest) -> Result<(), SyncError> {
        self.call_auth::<Done>("PUT", "/v1/account/rekey", Some(encode(req)?))
            .await?;
        Ok(())
    }

    /// `GET /v1/account/grants` (R-02, `spec/protocol.md` §8.2): this
    /// device's rotation grant of the latest epoch, if any. Unauthenticated
    /// content: the caller checks it with `pr_account::accept_rekey_grant`.
    pub async fn grants(&self) -> Result<GrantsResponse, SyncError> {
        self.call_auth("GET", "/v1/account/grants", None).await
    }

    /// `PUT /v1/account/recovery` (R-01): set or replace the recovery
    /// envelope with its `recovery_set` entry and `recovery_auth`.
    pub async fn put_recovery(&self, req: &RecoveryUpdateRequest) -> Result<(), SyncError> {
        self.call_auth::<Done>("PUT", "/v1/account/recovery", Some(encode(req)?))
            .await?;
        Ok(())
    }

    /// `GET /v1/devices` (`spec/api.md`): the server's view of the
    /// account's devices; clients take only `last_seen` from it, names and
    /// status come from the verified chain.
    pub async fn devices(&self) -> Result<DevicesResponse, SyncError> {
        self.call_auth("GET", "/v1/devices", None).await
    }

    /// `GET /v1/account/chain`.
    pub async fn chain(&self, after: Option<u64>) -> Result<ChainListResponse, SyncError> {
        let target = match after {
            Some(a) => format!("/v1/account/chain?after={a}"),
            None => "/v1/account/chain".to_owned(),
        };
        self.call_auth("GET", &target, None).await
    }

    /// `GET /v1/account`.
    pub async fn account(&self) -> Result<AccountResponse, SyncError> {
        self.call_auth("GET", "/v1/account", None).await
    }

    /// `GET /v1/vaults/{id}/commits`.
    pub async fn commits(
        &self,
        vault_id: &Id16,
        after: Option<u64>,
    ) -> Result<CommitsResponse, SyncError> {
        self.commits_limited(vault_id, after, None).await
    }

    /// [`Api::commits`] with at most `limit` commits.
    pub async fn commits_limited(
        &self,
        vault_id: &Id16,
        after: Option<u64>,
        limit: Option<u64>,
    ) -> Result<CommitsResponse, SyncError> {
        let mut target = format!("/v1/vaults/{}/commits", hex(vault_id));
        let mut sep = '?';
        for (k, v) in [("after", after), ("limit", limit)] {
            if let Some(v) = v {
                target.push_str(&format!("{sep}{k}={v}"));
                sep = '&';
            }
        }
        self.call_auth("GET", &target, None).await
    }

    /// `POST /v1/vaults/{id}/commits`.
    pub async fn push(
        &self,
        vault_id: &Id16,
        req: &CommitPushRequest,
    ) -> Result<CommitPushResponse, SyncError> {
        let target = format!("/v1/vaults/{}/commits", hex(vault_id));
        self.call_auth("POST", &target, Some(encode(req)?)).await
    }

    /// `POST /v1/blobs`: announces a blob of `size` bytes in `vault_id`;
    /// returns the resume point `chunks_stored` (`spec/api.md` §2.8).
    pub async fn blob_create(
        &self,
        blob_id: &Id16,
        vault_id: &Id16,
        size: u64,
    ) -> Result<u64, SyncError> {
        let req = pr_format::BlobCreateRequest {
            blob_id: *blob_id,
            vault_id: *vault_id,
            size,
        };
        let r: pr_format::BlobCreateResponse = self
            .call_auth("POST", "/v1/blobs", Some(encode(&req)?))
            .await?;
        Ok(r.chunks_stored)
    }

    /// `PUT /v1/blobs/{id}/chunks/{n}` with raw bytes.
    pub async fn blob_chunk(&self, blob_id: &Id16, n: u64, data: Vec<u8>) -> Result<(), SyncError> {
        let token = self.token.lock().ok().and_then(|t| *t);
        if token.is_none() {
            return Err(SyncError::NoSession);
        }
        let target = format!("/v1/blobs/{}/chunks/{n}", hex(blob_id));
        self.call_raw(Call {
            method: "PUT",
            target: &target,
            body: Some((data, "application/octet-stream")),
            token,
            blob_range: None,
            max_answer: max_answer::<Done>(),
        })
        .await
        .map(|_| ())
    }

    /// `POST /v1/blobs/{id}/complete` with the SHA-512 of the whole blob.
    pub async fn blob_complete(&self, blob_id: &Id16, sha512: [u8; 64]) -> Result<(), SyncError> {
        let req = pr_format::BlobCompleteRequest { sha512 };
        let target = format!("/v1/blobs/{}/complete", hex(blob_id));
        self.call_auth::<Done>("POST", &target, Some(encode(&req)?))
            .await
            .map(|_| ())
    }

    /// `GET /v1/blobs/{id}`: the whole blob, or with `range` = `(a, b)`
    /// the bytes `a ..= b` (`Range: bytes=a-b`). Unsigned: the caller
    /// checks the whole blob against `H(blob)` in the item before using
    /// any byte.
    pub async fn blob_get(
        &self,
        blob_id: &Id16,
        range: Option<(u64, u64)>,
    ) -> Result<Vec<u8>, SyncError> {
        let token = self.token.lock().ok().and_then(|t| *t);
        if token.is_none() {
            return Err(SyncError::NoSession);
        }
        let target = format!("/v1/blobs/{}", hex(blob_id));
        let r = range.map_or_else(String::new, |(a, b)| format!("bytes={a}-{b}"));
        // A server that ignores the range may send no more than the range.
        let asked = range.map_or(MAX_BLOB, |(a, b)| b.saturating_sub(a).saturating_add(1));
        let max_answer = usize::try_from(asked.min(MAX_BLOB)).unwrap_or(usize::MAX);
        self.call_raw(Call {
            method: "GET",
            target: &target,
            body: None,
            token,
            blob_range: Some(r),
            max_answer: max_answer.max(MIN_MAX_ANSWER),
        })
        .await
    }

    /// `POST /v1/pairing` (existing device, authenticated): opens the
    /// mailbox `pairing_id` for 10 minutes (`spec/protocol.md` §9.1 step 1).
    pub async fn pairing_create(&self, pairing_id: &Id16) -> Result<(), SyncError> {
        let req = PairingCreateRequest {
            pairing_id: *pairing_id,
        };
        self.call_auth::<Done>("POST", "/v1/pairing", Some(encode(&req)?))
            .await
            .map(|_| ())
    }

    /// `PUT /v1/pairing/{id}/hello` (new device, no session).
    pub async fn pairing_hello(
        &self,
        pairing_id: &Id16,
        hello: &PairingHello,
    ) -> Result<(), SyncError> {
        let target = format!("/v1/pairing/{}/hello", hex(pairing_id));
        self.call_with::<Done>("PUT", &target, Some(encode(hello)?), None)
            .await
            .map(|_| ())
    }

    /// `PUT /v1/pairing/{id}/confirm` (new device, no session; ADR 0124).
    pub async fn pairing_confirm(
        &self,
        pairing_id: &Id16,
        confirm: &PairingConfirm,
    ) -> Result<(), SyncError> {
        let target = format!("/v1/pairing/{}/confirm", hex(pairing_id));
        self.call_with::<Done>("PUT", &target, Some(encode(confirm)?), None)
            .await
            .map(|_| ())
    }

    /// `GET /v1/pairing/{id}` (either device, no session needed).
    pub async fn pairing_get(&self, pairing_id: &Id16) -> Result<PairingStatusResponse, SyncError> {
        let target = format!("/v1/pairing/{}", hex(pairing_id));
        self.call_with("GET", &target, None, None).await
    }

    /// `PUT /v1/pairing/{id}/payload` (existing device, authenticated).
    pub async fn pairing_payload(
        &self,
        pairing_id: &Id16,
        handover: &PairingHandover,
    ) -> Result<(), SyncError> {
        let target = format!("/v1/pairing/{}/payload", hex(pairing_id));
        self.call_auth::<Done>("PUT", &target, Some(encode(handover)?))
            .await
            .map(|_| ())
    }

    /// Takes the session token out, for [`Api::end_session`].
    #[must_use]
    pub fn take_token(&self) -> Option<[u8; 32]> {
        self.token.lock().ok().and_then(|mut t| t.take())
    }

    /// `POST /v1/auth/logout` for a token this object no longer holds; a
    /// `401` counts as success.
    pub async fn end_session(&self, token: [u8; 32]) -> Result<(), SyncError> {
        let r = self
            .call_with::<Done>("POST", "/v1/auth/logout", None, Some(token))
            .await;
        match r {
            Ok(_) | Err(SyncError::Api { status: 401, .. }) | Err(SyncError::NoSession) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// The sub-code of `ServerUntrusted` (`spec/errors.md` §2) of a chain rule.
const fn chain_code(rule: ChainRule) -> &'static str {
    match rule {
        ChainRule::Signature => "ChainSignature",
        ChainRule::CurrentIk => "ChainCurrentIk",
        ChainRule::DeviceUnique => "ChainDeviceReused",
        ChainRule::RotationOrder => "ChainRotationOrder",
        ChainRule::HeadHash => "HeadHash",
        ChainRule::Fork => "ChainFork",
        ChainRule::PageLinked | ChainRule::Gap => "ChainGap",
        ChainRule::Rollback => "Rollback",
        ChainRule::MinSuite => "MinSuite",
        ChainRule::NotGenesis | ChainRule::GenesisMismatch => "GenesisMismatch",
        _ => "ChainSigner",
    }
}

/// The one rule for every page of the account chain (`spec/api.md` §1.8):
/// `next`, verified as the continuation of `now`, must bring something new
/// while the caller still needs entries. A server that repeats what the
/// client has, or answers with an empty page below its head, would keep it
/// asking for ever. As the chain is bounded (10 000 entries), so is every
/// loop that takes its pages through here.
fn progress(now: &ChainState, next: ChainState) -> Result<ChainState, SyncError> {
    if next.head_seq() > now.head_seq() {
        Ok(next)
    } else {
        Err(SyncError::Untrusted("ChainGap".into()))
    }
}

fn chain_error(e: pr_account::ChainError) -> SyncError {
    SyncError::Untrusted(chain_code(e.rule).to_owned())
}

/// Reads the whole account chain after `state` (or from genesis, pinned)
/// and verifies it.
pub async fn refresh_chain(api: &Api, state: &ChainState) -> Result<ChainState, SyncError> {
    let mut st = state.clone();
    loop {
        let page = api.chain(Some(st.head_seq())).await?;
        if page.entries.is_empty() {
            let (seq, hash) = (page.head.seq, &page.head.entry_hash);
            return match st.entry_hash(seq) {
                None => Err(SyncError::Untrusted("ChainGap".into())),
                Some(h) if h != hash => Err(SyncError::Untrusted("ChainFork".into())),
                Some(_) if seq < st.head_seq() => Err(SyncError::ServerChainBehind { seq }),
                Some(_) => Ok(st),
            };
        }
        let (next, _) = st
            .verify_page(&page.entries, &page.head, &pr_account::Composite)
            .map_err(chain_error)?;
        st = progress(&st, next)?;
    }
}

/// The account chain read through `GET /v1/account/bootstrap`, up to the
/// server's head, and the envelopes of the last page. The envelopes are as
/// received: the caller checks them against the chain.
#[derive(Clone, Debug)]
pub struct Bootstrap {
    /// The verified chain.
    pub chain: ChainState,
    /// The password envelope.
    pub pw_envelope: PwEnvelope,
    /// The key envelope.
    pub key_envelope: KeyEnvelope,
    /// The recovery envelope, if the server says there is one.
    pub recovery_envelope: Option<RecoveryEnvelope>,
    /// The pages that brought entries.
    pub pages: Vec<BootstrapResponse>,
}

/// Reads the chain of `account_id` from its pinned genesis, or only what
/// follows `known`, and verifies it page by page. Needs no session.
///
/// # Errors
/// [`SyncError::Untrusted`] with the sub-code of the rule a page broke.
pub async fn fetch_bootstrap(
    api: &Api,
    account_id: &Id16,
    genesis_hash: &Hash32,
    known: Option<&ChainState>,
) -> Result<Bootstrap, SyncError> {
    let sig = &pr_account::Composite;
    let mut page = match known {
        Some(c) => api.bootstrap(account_id, Some(c.head_seq())).await?,
        None => api.first_bootstrap(account_id, genesis_hash).await?,
    };
    let mut chain = match known {
        Some(c) => c.extend(&page.chain, sig).map_err(chain_error)?,
        None => {
            let (c, _) =
                ChainState::verify_bootstrap(&page, genesis_hash, sig).map_err(chain_error)?;
            c
        }
    };
    let mut pages = Vec::new();
    // Up to the head of the latest page: its envelopes belong to that head.
    while chain.head_seq() < page.head_seq {
        let next = api.bootstrap(account_id, Some(chain.head_seq())).await?;
        let longer = chain.extend(&next.chain, sig).map_err(chain_error)?;
        chain = progress(&chain, longer)?;
        let done = core::mem::replace(&mut page, next);
        pages.extend((!done.chain.is_empty()).then_some(done));
    }
    let (pw_envelope, key_envelope) = (page.pw_envelope.clone(), page.key_envelope.clone());
    let recovery_envelope = page.recovery_envelope.clone();
    pages.extend((!page.chain.is_empty()).then_some(page));
    Ok(Bootstrap {
        chain,
        pw_envelope,
        key_envelope,
        recovery_envelope,
        pages,
    })
}

/// The author table of the account's own vaults from its verified chain.
#[must_use]
pub fn authors(chain: &ChainState, vaults: &[Id16]) -> AuthorTable {
    let account = *chain.account_id();
    let mut t = AuthorTable::new();
    t.set_verified_seq(account, chain.head_seq());
    for (seq, epoch) in chain.epoch_starts() {
        t.add_epoch(account, seq, epoch);
    }
    for d in chain.devices() {
        let Ok(key) = pr_crypto::VerifyingKey::from_bytes(&d.cert.sig_pub) else {
            continue;
        };
        t.add_device(account, d.cert.device_id, key, d.added_seq);
        if let (Some(seq), Some(heads)) = (d.inactive_from(), d.cutoff()) {
            t.end_device(&account, &d.cert.device_id, seq, heads.0.clone());
        }
    }
    for v in vaults {
        t.allow_writer(*v, account);
    }
    t
}

/// Verifies a pulled page against `state` and changes nothing.
///
/// # Errors
/// As [`apply_commits`], without [`SyncError::Vault`].
pub fn verify_commits(
    state: &pr_vault::VaultState,
    page: &CommitsResponse,
    authors: &AuthorTable,
) -> Result<pr_vault::PageOutcome, SyncError> {
    pr_vault::verify_page(state, page, authors).map_err(|e| match e {
        VerifyError::HeadBelow(h) => SyncError::HeadBelow(h),
        VerifyError::ChainBehind { .. } => SyncError::AuthorChainBehind,
        VerifyError::CutoffAhead(_) => SyncError::Restoring,
        e => SyncError::Untrusted(e.code().to_owned()),
    })
}

/// Applies one pulled page to a replica after verifying it. Returns
/// whether the page reached the server head and the merge report.
///
/// # Errors
/// [`SyncError::Untrusted`] with the sub-code if verification fails;
/// [`SyncError::HeadBelow`], [`SyncError::AuthorChainBehind`] and
/// [`SyncError::Restoring`], which are no fault of the server by
/// themselves; [`SyncError::Vault`].
pub fn apply_commits(
    replica: &mut Replica,
    page: &CommitsResponse,
    authors: &AuthorTable,
    keys: &Keyring,
) -> Result<(bool, PullReport, usize), SyncError> {
    let outcome = verify_commits(replica.state(), page, authors)?;
    let at_head = outcome.at_head;
    let n = outcome.commits.len();
    let report = replica
        .apply_page(outcome, keys)
        .map_err(|e| SyncError::Vault(format!("{e:?}")))?;
    Ok((at_head, report, n))
}

/// The `after` value for the next pull of `replica`.
#[must_use]
pub fn pull_after(replica: &Replica) -> Option<u64> {
    replica.state().head().map(|h| h.counter)
}

/// Wraps an id or token as the closed `Secret` type.
#[must_use]
pub fn secret32(bytes: [u8; 32]) -> Secret<32> {
    Secret::new(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64url_matches_rfc4648() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn hex_lowercase() {
        assert_eq!(hex(&[0x0a, 0xff]), "0aff");
    }
}

#[cfg(test)]
mod sse_tests {
    use super::{EventHint, sse_take_hint};

    #[test]
    fn hints_are_taken_from_complete_messages_only() {
        let mut buf = String::from(": hello\n\nevent: ping\ndata: \n\nevent: vau");
        assert_eq!(sse_take_hint(&mut buf), None);
        assert_eq!(buf, "event: vau");
        buf.push_str("lt\ndata: a2\n\nevent: chain\ndata: a1\n\n");
        assert_eq!(sse_take_hint(&mut buf), Some(EventHint::Vault));
        assert_eq!(sse_take_hint(&mut buf), Some(EventHint::Chain));
        assert!(buf.is_empty());
        let mut unknown = String::from("event: other\ndata: x\n\n");
        assert_eq!(sse_take_hint(&mut unknown), None);
    }
}
