// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! HTTP layer: router, signing middleware, fault switches, accept loop.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::routing::{get, post, put};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body::Frame;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::cbor::{Value, decode, encode};
use crate::domain::{Caller, Ctx, Domain, Done, Event, Limits, Retained, Settings};
use crate::error::{ApiError, ApiResult, code_by_name};
use crate::parse::{Entry, Id};
use crate::ratelimit::{Limiter, RateLimits};
use crate::routes;
use crate::schema;
use crate::sign::{MockSigner, response_sig_input_hashed};
use crate::util::{Rng, b64url, h, hex, log_line, unb64url, unhex, unix_now};

/// Response header carrying the server signature.
pub const SIG_HEADER: &str = "passreach-server-sig";
/// Request header carrying the client nonce.
pub const NONCE_HEADER: &str = "passreach-nonce";
/// Request header every `/mock/*` request must carry (value `1`). It is not
/// a CORS-safelisted header, so a browser page cannot send it without a
/// preflight, and the mock answers no preflight (ADR 0504).
pub const CONTROL_HEADER: &str = "passreach-mock-control";

/// Signs `ServerResponseSigInput` encodings. The mock uses [`MockSigner`];
/// `passreachd` plugs in a real composite signer.
pub trait ResponseSigner: Send + Sync + std::fmt::Debug {
    /// `srv_sig_pub`.
    fn public(&self) -> &[u8];
    /// `server_id = H(srv_sig_pub)`.
    fn server_id(&self) -> [u8; 32];
    /// Signs the encoding of a `ServerResponseSigInput`.
    fn sign(&self, input: &[u8]) -> Vec<u8>;
}

impl ResponseSigner for MockSigner {
    fn public(&self) -> &[u8] {
        MockSigner::public(self)
    }
    fn server_id(&self) -> [u8; 32] {
        MockSigner::server_id(self)
    }
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        MockSigner::sign(self, input)
    }
}

/// Durable storage of the state (passreachd): one snapshot
/// ([`Domain::to_snapshot`]), replaced as a whole (ADR 0735).
pub trait StateStore: Send + Sync + std::fmt::Debug {
    /// Stores `snapshot`; `Ok` only once it is durable.
    fn save(&self, snapshot: &[u8]) -> Result<(), String>;
    /// The stored snapshot, as the next start would read it.
    fn load(&self) -> Result<Option<Vec<u8>>, String>;
}

/// Whether the `/mock/*` control surface is compiled in at all. passreachd
/// has it only with its feature `test-control` (ADR 0739).
const CONTROL: bool = cfg!(feature = "control");

/// Bounds on connections and request bodies, so that clients that never
/// sign in cannot use up memory or file descriptors (ADR 0738).
#[derive(Clone, Debug)]
pub struct ConnLimits {
    /// Open connections; more wait in the listen queue.
    pub connections: usize,
    /// A new connection has this long to send its first request head.
    pub first_head: Duration,
    /// A kept-alive connection has this long to send the next head. Longer
    /// than the 90 s after which Go's proxies (`tailscale serve`) drop an
    /// idle connection themselves, so that they never race with the server.
    pub idle: Duration,
    /// Longest pause inside a request body.
    pub body_pause: Duration,
    /// Longest time for a whole request body.
    pub body_total: Duration,
    /// Bytes of request bodies held for endpoints without a token.
    pub open_bodies: usize,
    /// Bytes of request bodies held for signed-in devices.
    pub token_bodies: usize,
}

impl Default for ConnLimits {
    fn default() -> Self {
        ConnLimits {
            connections: 512,
            first_head: Duration::from_secs(15),
            idle: Duration::from_secs(100),
            body_pause: Duration::from_secs(20),
            body_total: Duration::from_secs(300),
            open_bodies: 32 << 20,
            token_bodies: 128 << 20,
        }
    }
}

/// Configuration of a mock instance.
#[derive(Clone, Debug)]
pub struct Config {
    /// Response signer; `None` uses the mock signer from `identity_seed`.
    pub signer: Option<Arc<dyn ResponseSigner>>,
    /// Replaces the advertised capabilities (`None`: the mock's list).
    pub capabilities: Option<Vec<&'static str>>,
    /// Durable state (passreachd): a change is stored before it is answered.
    pub persist: Option<Arc<dyn StateStore>>,
    /// Deletes what its retention has passed, at the start and then at this
    /// interval (passreachd); `None`: never.
    pub retention_every: Option<Duration>,
    /// The retention also deletes superseded records and old commits. A
    /// client that has not seen them then needs the snapshot endpoint
    /// (protocol.md §6.5, §6.7); off, because the real client cannot load a
    /// snapshot yet and could not sign in on a new device (ADR 0737).
    pub retain_history: bool,
    /// Bounds on connections and bodies.
    pub conn: ConnLimits,
    /// Snapshot to start from (passreachd).
    pub initial_snapshot: Option<Vec<u8>>,
    /// Check after every save that the snapshot round-trips (tests).
    pub persist_selfcheck: bool,
    /// A real CSPRNG for tokens and nonces (passreachd); used when
    /// `rng_seed` is `None`.
    pub rng_external: Option<crate::util::ExternalRng>,
    /// Real client-signature verification (passreachd).
    pub client_verifier: Option<Arc<dyn crate::domain::ClientVerifier>>,
    /// Durable blob storage (passreachd); `None` keeps blobs in memory.
    pub blob_store: Option<Arc<dyn crate::domain::BlobStore>>,
    /// Address to listen on; port 0 picks a free port.
    pub listen: SocketAddr,
    /// Seed of the mock server identity; `None` uses a fixed default.
    pub identity_seed: Vec<u8>,
    /// Seed of the random generator; `None` draws one.
    pub rng_seed: Option<Vec<u8>>,
    /// Advertised and enforced limits.
    pub limits: Limits,
    /// Quota per account in bytes.
    pub quota_bytes: u64,
    /// `POST /v1/pairing` per device and hour.
    pub pairing_per_hour: usize,
    /// Interval of `event: ping`.
    pub ping_interval: Duration,
    /// Serve the `/mock/*` control endpoints (needs the feature `control`).
    pub admin: bool,
    /// Allow `listen` on an address other than loopback. Off by default: the
    /// mock has no real authentication and an open control surface
    /// (ADR 0504); the binary sets it only with `--i-know-this-is-a-mock`.
    pub allow_non_loopback: bool,
    /// Rate limits of api.md §1.6 and the signing budget of §1.3; off by
    /// default (ADR 0503).
    pub rate_limits: RateLimits,
    /// One structured line per request on stderr (passreachd). It carries no
    /// secrets: no headers, no bodies, no query, and path segments that are
    /// identifiers (pairing mailboxes, vaults, blobs, items) become `{id}`.
    pub access_log: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            signer: None,
            capabilities: None,
            persist: None,
            retention_every: None,
            retain_history: false,
            conn: ConnLimits::default(),
            initial_snapshot: None,
            persist_selfcheck: false,
            client_verifier: None,
            blob_store: None,
            rng_external: None,
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            identity_seed: b"pr-mock-server".to_vec(),
            rng_seed: None,
            access_log: false,
            limits: Limits::default(),
            quota_bytes: 1 << 30,
            pairing_per_hour: 10,
            ping_interval: Duration::from_secs(25),
            admin: true,
            allow_non_loopback: false,
            rate_limits: RateLimits::default(),
        }
    }
}

/// An error forced by a fault switch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForcedError {
    /// Error code (`HeadMoved`, `SnapshotRequired`, `RateLimited`,
    /// `Unavailable`, or any other code of `spec/errors.md`).
    pub code: &'static str,
    /// How many matching requests get it.
    pub count: u32,
    /// Only requests whose path starts with this.
    pub path_prefix: Option<String>,
    /// Only requests with this method.
    pub method: Option<String>,
    /// Send it without signature (allowed for 503 to unauthenticated
    /// requests only, api.md §1.3; the mock sends what it is told).
    pub unsigned: bool,
    /// `Retry-After` seconds.
    pub retry_after: Option<u64>,
}

/// State of the fault switches (ADR 0504).
#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Delay before every request is handled.
    pub latency: Duration,
    /// Number of next requests whose connection is closed without a response.
    pub drop_connections: u32,
    /// Number of next responses cut off in the middle of the body.
    pub abort_bodies: u32,
    /// Forced errors, first match wins.
    pub forced: Vec<ForcedError>,
    /// Vaults whose reads show an older head (`GET /v1/account`, commits).
    pub stale_heads: HashMap<Id, u64>,
    /// Delay between the authentication of a Token or Enroll request
    /// (api.md §1.7 step 4) and the rest of its handling, so that two
    /// requests can both pass step 4 before either is applied (the race of
    /// api.md §1.9 on an Enroll append).
    pub auth_gap: Duration,
}

struct Control {
    faults: Faults,
    clock_offset: i64,
    /// Wall-clock second at which the clock was frozen (`/mock/clock?freeze=1`).
    frozen_at: Option<u64>,
    /// Interval of `event: ping` (`Config.ping_interval`, `/mock/config`).
    ping_interval: Duration,
    backups: Vec<Domain>,
}

impl Control {
    fn new(ping_interval: Duration) -> Control {
        Control {
            faults: Faults::default(),
            clock_offset: 0,
            frozen_at: None,
            ping_interval,
            backups: Vec::new(),
        }
    }

    fn now(&self) -> u64 {
        self.frozen_at
            .unwrap_or_else(unix_now)
            .saturating_add_signed(self.clock_offset)
    }

    /// Freezes the clock at the current second, or lets it run on from the
    /// frozen time without a jump.
    fn freeze(&mut self, on: bool) {
        match (on, self.frozen_at) {
            (true, None) => self.frozen_at = Some(unix_now()),
            (false, Some(at)) => {
                let lag = i64::try_from(unix_now().saturating_sub(at)).unwrap_or(i64::MAX);
                self.clock_offset = self.clock_offset.saturating_sub(lag);
                self.frozen_at = None;
            }
            _ => {}
        }
    }
}

struct Shared {
    config: Config,
    signer: Arc<dyn ResponseSigner>,
    domain: Mutex<Domain>,
    control: Mutex<Control>,
    limiter: Mutex<Limiter>,
    /// Event stream subscribers. Locked after `domain`, never before.
    subscribers: Mutex<Vec<Subscriber>>,
    /// `H` of the snapshot last stored. Locked after `domain`, never before.
    saved: Mutex<Option<[u8; 32]>>,
    open_bodies: BodyPool,
    token_bodies: BodyPool,
}

/// One open event stream.
struct Subscriber {
    account: Id,
    device: Id,
    /// `H(session token)`: the stream ends with its session.
    session: [u8; 32],
    tx: mpsc::Sender<Event>,
}

/// Events a slow event stream may lag behind before it is closed (the
/// client reconnects and syncs, which is all an event asks for).
const EVENT_QUEUE: usize = 64;

/// A budget for request bodies held in memory.
struct BodyPool {
    used: AtomicUsize,
    max: usize,
}

/// A body may always hold this much, so that a full pool does not keep
/// anyone from signing in; the number of connections bounds the sum.
const BODY_FREE: usize = 64 << 10;

/// The share of one request body in a [`BodyPool`]; returned on drop.
struct BodyShare<'a> {
    pool: &'a BodyPool,
    held: usize,
}

impl BodyShare<'_> {
    /// Grows the share so that it covers `len` bytes; `false` if the pool
    /// has no room.
    fn cover(&mut self, len: usize) -> bool {
        let want = len.saturating_sub(BODY_FREE);
        let more = want.saturating_sub(self.held);
        if more == 0 {
            return true;
        }
        let max = self.pool.max;
        let ok = self
            .pool
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                u.checked_add(more).filter(|n| *n <= max)
            })
            .is_ok();
        if ok {
            self.held = want;
        }
        ok
    }
}

impl Drop for BodyShare<'_> {
    fn drop(&mut self) {
        self.pool.used.fetch_sub(self.held, Ordering::AcqRel);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

type App = Arc<Shared>;

impl Shared {
    fn now(&self) -> u64 {
        lock(&self.control).now()
    }

    /// Ends the streams whose session is over (logout, expiry, revoked
    /// device), then sends `events`. The caller holds the domain lock, so no
    /// stream can open in between.
    fn publish(&self, domain: &Domain, events: &[Event]) {
        let now = self.now();
        lock(&self.subscribers).retain(|s| {
            domain.session_live(&s.session, now)
                && !s.tx.is_closed()
                && events
                    .iter()
                    .filter(|e| e.account() == s.account)
                    .all(|e| s.tx.try_send(e.clone()).is_ok())
        });
    }

    /// Stores the state if it differs from the stored one. On an error the
    /// state in memory goes back to the stored one, so the server never
    /// builds on a change that a restart would lose; if that fails too, the
    /// process stops (ADR 0735).
    fn persist(&self, domain: &mut Domain) -> Result<(), String> {
        let Some(store) = &self.config.persist else {
            return Ok(());
        };
        let snapshot = domain.to_snapshot();
        let mark = h(&snapshot);
        let mut saved = lock(&self.saved);
        if *saved == Some(mark) {
            return Ok(());
        }
        let Err(e) = store.save(&snapshot) else {
            *saved = Some(mark);
            if self.config.persist_selfcheck && !domain.snapshot_round_trips() {
                log_line("SNAPSHOT SELF-CHECK FAILED");
            }
            return Ok(());
        };
        log_line(&format!("cannot store the state: {e}"));
        let back = store.load().ok().flatten();
        match back.filter(|b| domain.roll_back(b).is_some()) {
            Some(b) => *saved = Some(h(&b)),
            None => {
                log_line("cannot go back to the stored state either; stopping");
                std::process::abort();
            }
        }
        Err(e)
    }
}

/// The answer to a change that could not be stored: nothing was changed.
fn not_stored() -> ApiError {
    let mut e = ApiError::new("Unavailable", "the change could not be stored");
    e.retry_after = Some(5);
    e
}

/// The source of a request (api.md §1.6): the peer address, or with a
/// trusted proxy on loopback the address that proxy added last to
/// `X-Forwarded-For`. Anything that is not an address is ignored.
fn request_source(
    trust_proxy: bool,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Option<String> {
    let peer = peer.map(|p| p.ip());
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .filter(|_| trust_proxy && peer.is_some_and(|p| p.is_loopback()))
        .and_then(|v| v.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
    forwarded
        .or(peer)
        .map(|ip: std::net::IpAddr| ip.to_string())
}

/// Request data the middleware hands to the handlers.
#[derive(Clone, Debug)]
struct ReqInfo {
    body: Bytes,
    query: Option<String>,
    auth: Option<String>,
    source: Option<String>,
    /// The request may change durable state (every method but GET).
    changes: bool,
    /// The caller authenticated in step 4, on Token and Enroll endpoints.
    caller: Option<Caller>,
}

#[derive(Clone, Copy, Debug)]
struct Peer(SocketAddr);

/// Marks a response that must not be sent: the connection is closed
/// instead (api.md §1.3, §1.7 step 1, signing budget).
#[derive(Clone, Copy, Debug)]
struct CloseNow;

fn close_now() -> Response {
    let mut r = Response::new(Body::empty());
    r.extensions_mut().insert(CloseNow);
    r
}

// ----------------------------------------------------------------- handle --

/// A running mock server. Dropping it stops the server.
pub struct MockServer {
    addr: SocketAddr,
    shared: App,
    stop: Option<oneshot::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    housekeeping: Option<JoinHandle<()>>,
}

impl MockServer {
    /// Binds and starts serving in the background of the current runtime.
    pub async fn start(config: Config) -> std::io::Result<MockServer> {
        if !config.listen.ip().is_loopback() && !config.allow_non_loopback {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing to listen on {}: the mock must stay on loopback \
                     (allow_non_loopback / --i-know-this-is-a-mock)",
                    config.listen
                ),
            ));
        }
        let listener = TcpListener::bind(config.listen).await?;
        let addr = listener.local_addr()?;
        let shared = build(config)?;
        let housekeeping = shared
            .config
            .retention_every
            .map(|every| tokio::spawn(housekeeping(shared.clone(), every)));
        let router = router(shared.clone());
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(accept_loop(listener, router, shared.clone(), stop_rx));
        Ok(MockServer {
            addr,
            shared,
            stop: Some(stop_tx),
            task: Some(task),
            housekeeping,
        })
    }

    /// Stores the current state, if it is kept durably.
    pub fn persist_now(&self) -> Result<(), String> {
        self.shared.persist(&mut lock(&self.shared.domain))
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `http://addr`.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The pinned server id of this instance.
    pub fn server_id(&self) -> [u8; 32] {
        self.shared.signer.server_id()
    }

    /// Registers an invitation token; a random one if `None`.
    pub fn add_invite(&self, token: Option<[u8; 32]>) -> [u8; 32] {
        lock(&self.shared.domain).add_invite(token, None)
    }

    /// Registers a random invitation token valid for `secs` seconds.
    pub fn add_invite_for(&self, secs: u64) -> [u8; 32] {
        let expires = self.shared.now().saturating_add(secs);
        lock(&self.shared.domain).add_invite(None, Some(expires))
    }

    /// Changes the fault switches.
    pub fn faults<R>(&self, f: impl FnOnce(&mut Faults) -> R) -> R {
        f(&mut lock(&self.shared.control).faults)
    }

    /// Saves the whole state (a backup); returns its number.
    pub fn backup(&self) -> usize {
        backup(&self.shared)
    }

    /// Restores a backup: the server is behind its clients afterwards.
    pub fn restore(&self, id: usize) -> ApiResult<()> {
        restore(&self.shared, id)
    }

    /// Puts every account into the restore phase, as `passreachd restore`
    /// does (protocol.md §6.9).
    pub fn begin_restoring(&self) {
        begin_restoring(&self.shared);
    }

    /// Moves the mock clock forward (or back).
    pub fn advance_clock(&self, secs: i64) {
        lock(&self.shared.control).clock_offset += secs;
    }

    /// Freezes the mock clock (`true`) so that lifetimes can be tested to
    /// the second, or lets it run again (`false`).
    pub fn freeze_clock(&self, on: bool) {
        lock(&self.shared.control).freeze(on);
    }

    /// Simulates retention: commits below `before` are gone; with
    /// `superseded` also every record that is no longer current (as after
    /// the 90-day record retention, protocol.md §6.7).
    pub fn prune(&self, vault: &Id, before: u64, superseded: bool) -> ApiResult<()> {
        lock(&self.shared.domain).prune(vault, before, superseded)
    }

    /// The number of entries in an account's chain.
    pub fn chain_len(&self, account: &Id) -> ApiResult<usize> {
        lock(&self.shared.domain).chain_len(account)
    }

    /// Sets the quota of an account.
    pub fn set_quota(&self, account: &Id, limit: u64) -> ApiResult<()> {
        lock(&self.shared.domain).set_quota(account, limit)
    }

    /// Resets the mock to an empty state (see `/mock/reset`).
    pub fn reset(&self) {
        reset(&self.shared);
    }

    /// Stops the server and waits for the accept loop to end.
    pub async fn stop(mut self) {
        self.shutdown(false).await;
    }

    /// Stops accepting connections, lets in-flight requests finish for at
    /// most [`SHUTDOWN_GRACE`], closes idle keep-alive connections and then
    /// waits for the accept loop to end (graceful shutdown for the daemon).
    /// Every state change is persisted inside its request, so a request that
    /// finishes within the grace period is durable.
    pub async fn stop_gracefully(mut self) {
        self.shutdown(true).await;
    }

    async fn shutdown(&mut self, drain: bool) {
        if let Some(task) = self.housekeeping.take() {
            task.abort();
        }
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(drain);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    /// Serves until Ctrl-C (for the binary). Same as [`Self::run_until_signal`].
    pub async fn run_until_ctrl_c(self) {
        self.run_until_signal().await;
    }

    /// Serves until Ctrl-C (SIGINT) or, on Unix, SIGTERM (what systemd and
    /// launchd send), then shuts down gracefully ([`Self::stop_gracefully`]).
    pub async fn run_until_signal(self) {
        shutdown_signal().await;
        self.stop_gracefully().await;
    }
}

/// How long a graceful shutdown waits for in-flight requests (event streams
/// are long-lived and are cut after this).
pub const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

/// Resolves on SIGINT or (Unix) SIGTERM.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(task) = self.housekeeping.take() {
            task.abort();
        }
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(false);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// The state of a server from its configuration (no listener yet).
fn build(config: Config) -> std::io::Result<App> {
    let rng = match &config.rng_seed {
        Some(s) => Rng::from_seed(s),
        None => match &config.rng_external {
            Some(x) => Rng::external(x.clone()),
            None => Rng::from_entropy(),
        },
    };
    let settings = Settings {
        limits: config.limits.clone(),
        quota_bytes: config.quota_bytes,
        pairing_per_hour: config.pairing_per_hour,
    };
    let mut domain = Domain::new(settings, rng);
    if let Some(v) = &config.client_verifier {
        domain.set_verifier(v.clone());
    }
    if let Some(b) = &config.blob_store {
        domain.set_blob_store(b.clone());
    }
    if let Some(snap) = &config.initial_snapshot {
        domain.load_snapshot(snap).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed state snapshot")
        })?;
    }
    let signer: Arc<dyn ResponseSigner> = match &config.signer {
        Some(s) => s.clone(),
        None => Arc::new(MockSigner::from_seed(&config.identity_seed)),
    };
    let shared = Arc::new(Shared {
        signer,
        domain: Mutex::new(domain),
        control: Mutex::new(Control::new(config.ping_interval)),
        limiter: Mutex::new(Limiter::new(config.rate_limits.clone())),
        subscribers: Mutex::new(Vec::new()),
        // As loaded: a converted older snapshot differs and is stored.
        saved: Mutex::new(config.initial_snapshot.as_deref().map(h)),
        open_bodies: BodyPool {
            used: AtomicUsize::new(0),
            max: config.conn.open_bodies,
        },
        token_bodies: BodyPool {
            used: AtomicUsize::new(0),
            max: config.conn.token_bodies,
        },
        config,
    });
    // The start state is durable before the first request: a rollback
    // needs one, and so do the verifiers made with its pepper.
    shared
        .persist(&mut lock(&shared.domain))
        .map_err(std::io::Error::other)?;
    Ok(shared)
}

/// The server without a listener: the same router and request pipeline,
/// called with requests in memory. Only for the fuzz targets (SEC-01,
/// feature `in-process`, which no shipped crate enables). What the accept
/// loop adds is left out: HTTP/1 parsing, the drop fault and the access log.
#[cfg(feature = "in-process")]
pub struct InProcess {
    router: Router,
    shared: App,
}

#[cfg(feature = "in-process")]
impl InProcess {
    /// A server with `config`; `listen` is ignored.
    ///
    /// # Errors
    /// `InvalidData` if the initial snapshot is malformed.
    pub fn new(config: Config) -> std::io::Result<InProcess> {
        let shared = build(config)?;
        Ok(InProcess {
            router: router(shared.clone()),
            shared,
        })
    }

    /// Answers one request; `None` where the daemon closes the connection
    /// without an answer.
    pub async fn call(&self, mut req: http::Request<Body>) -> Option<Response> {
        req.extensions_mut()
            .insert(Peer(SocketAddr::from(([127, 0, 0, 1], 0))));
        let svc = TowerToHyperService::new(self.router.clone());
        let mut resp = match hyper::service::Service::call(&svc, req).await {
            Ok(r) => r,
            Err(e) => match e {},
        };
        security_headers(resp.headers_mut());
        resp.extensions()
            .get::<CloseNow>()
            .is_none()
            .then_some(resp)
    }

    /// The durable state, encoded.
    pub fn snapshot(&self) -> Vec<u8> {
        lock(&self.shared.domain).to_snapshot()
    }

    /// Whether the state survives a snapshot round trip.
    pub fn snapshot_round_trips(&self) -> bool {
        lock(&self.shared.domain).snapshot_round_trips()
    }

    /// The pinned server id.
    pub fn server_id(&self) -> [u8; 32] {
        self.shared.signer.server_id()
    }

    /// Registers an invitation token; a random one if `None`.
    pub fn add_invite(&self, token: Option<[u8; 32]>) -> [u8; 32] {
        lock(&self.shared.domain).add_invite(token, None)
    }

    /// Stops the clock at `unix_secs`, so that a run does not depend on
    /// the time of day.
    pub fn freeze_clock_at(&self, unix_secs: u64) {
        lock(&self.shared.control).frozen_at = Some(unix_secs);
    }
}

fn backup(app: &Shared) -> usize {
    let snapshot = lock(&app.domain).clone();
    let mut c = lock(&app.control);
    c.backups.push(snapshot);
    c.backups.len() - 1
}

fn restore(app: &Shared, id: usize) -> ApiResult<()> {
    let b = lock(&app.control)
        .backups
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError::bare("NotFound"))?;
    lock(&app.domain).restore_from(&b);
    Ok(())
}

fn begin_restoring(app: &Shared) {
    let now = lock(&app.control).now();
    lock(&app.domain).begin_restoring(now, None);
}

#[derive(Debug)]
struct Dropped;

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("connection dropped by fault switch")
    }
}

impl std::error::Error for Dropped {}

/// Applies the retention at the start and then every `every`.
async fn housekeeping(app: App, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = app.now();
        let mut d = lock(&app.domain);
        let gone = d.retain(now, app.config.retain_history);
        if app.persist(&mut d).is_ok() && gone != Retained::default() {
            log_line(&format!(
                "event=retention records={} commits={} audit={}",
                gone.records, gone.commits, gone.audit
            ));
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    router: Router,
    app: App,
    mut stop: oneshot::Receiver<bool>,
) {
    let mut conns = tokio::task::JoinSet::new();
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let limits = app.config.conn.clone();
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.connections));
    let drain = loop {
        let next = async {
            let slot = slots.clone().acquire_owned().await;
            let accepted = listener.accept().await;
            if accepted.is_err() {
                // Out of file descriptors, most likely: let some close
                // instead of trying again at once.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            (slot, accepted)
        };
        tokio::select! {
            d = &mut stop => break d.unwrap_or(false),
            // Collect finished connections, or they pile up.
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            (slot, accepted) = next => {
                let Ok((stream, peer)) = accepted else { continue };
                let svc = TowerToHyperService::new(router.clone());
                let app = app.clone();
                let seen = Arc::new(AtomicBool::new(false));
                let first = seen.clone();
                let service = hyper::service::service_fn(move |mut req: http::Request<hyper::body::Incoming>| {
                    let svc = svc.clone();
                    let app = app.clone();
                    first.store(true, Ordering::Release);
                    async move {
                        let drop_it = {
                            let mut c = lock(&app.control);
                            let hit = c.faults.drop_connections > 0 && !req.uri().path().starts_with("/mock/");
                            if hit {
                                c.faults.drop_connections -= 1;
                            }
                            hit
                        };
                        if drop_it {
                            return Err(Dropped);
                        }
                        req.extensions_mut().insert(Peer(peer));
                        let log = app.config.access_log.then(|| {
                            let trust = lock(&app.limiter).cfg.trust_forwarded_for;
                            let source = request_source(trust, req.headers(), Some(peer));
                            (req.method().clone(), log_path(req.uri().path()), source, std::time::Instant::now())
                        });
                        let mut resp = hyper::service::Service::call(&svc, req)
                            .await
                            .map_err(|e: Infallible| match e {})?;
                        security_headers(resp.headers_mut());
                        if let Some((method, path, source, started)) = log {
                            let source = source.unwrap_or_default();
                            log_line(&access_line(
                                &method, &path, resp.status().as_u16(), started.elapsed(), &source,
                            ));
                        }
                        // Above the signing budget a Token or Enroll request
                        // that fails before authenticating gets no answer.
                        if resp.extensions().get::<CloseNow>().is_some() {
                            return Err(Dropped);
                        }
                        Ok(resp)
                    }
                });
                let mut drain_rx = drain_rx.clone();
                let limits = limits.clone();
                conns.spawn(async move {
                    let _slot = slot;
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(limits.idle)
                        .serve_connection(TokioIo::new(stream), service);
                    tokio::pin!(conn);
                    let silent = async {
                        tokio::time::sleep(limits.first_head).await;
                        if seen.load(Ordering::Acquire) {
                            std::future::pending::<()>().await;
                        }
                    };
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        () = silent => {}
                        _ = drain_rx.changed() => {
                            // Finish the request in flight, then close.
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        }
    };
    drop(listener);
    if drain && !conns.is_empty() {
        let _ = drain_tx.send(true);
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
            while conns.join_next().await.is_some() {}
        })
        .await;
    }
    conns.abort_all();
}

/// Security headers on every response (S-08). Responses are CBOR or an
/// event stream, never pages: nothing may be cached, sniffed, framed or
/// referred. The response signature covers status and body, not headers.
fn security_headers(h: &mut http::HeaderMap) {
    use http::header;
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'",
        ),
    ] {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
}

/// The path for the access log: the query is dropped and every segment that
/// is an identifier (anything but a fixed endpoint name: it has a digit or is
/// at least 20 characters long) becomes `{id}`, so that capability-like ids
/// (pairing mailboxes) never reach a log.
fn log_path(path: &str) -> String {
    let segs: Vec<&str> = path
        .split('/')
        .map(|seg| {
            let id = seg != "v1" && (seg.len() >= 20 || seg.bytes().any(|c| c.is_ascii_digit()));
            if id { "{id}" } else { seg }
        })
        .collect();
    let joined = segs.join("/");
    if joined.len() > 200 {
        "{long}".to_owned()
    } else {
        joined
    }
}

/// One access-log line in logfmt.
fn access_line(method: &Method, path: &str, status: u16, took: Duration, source: &str) -> String {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!(
        "ts={ts} event=request method={method} path={path} status={status} ms={} source={source}",
        took.as_millis(),
    )
}

// ------------------------------------------------------------------ router --

fn router(app: App) -> Router {
    let mut r = Router::new()
        .route("/v1/server", get(server_info))
        .route("/v1/health", get(health))
        .route("/v1/accounts", post(create_account))
        .route("/v1/pairing", post(pairing_create))
        .route("/v1/pairing/{id}/hello", put(pairing_hello))
        .route("/v1/pairing/{id}/confirm", put(pairing_confirm))
        .route("/v1/pairing/{id}", get(pairing_get))
        .route("/v1/pairing/{id}/payload", put(pairing_payload))
        .route("/v1/account/bootstrap", get(bootstrap))
        .route("/v1/auth/challenge", post(auth_challenge))
        .route("/v1/auth/device", post(auth_device))
        .route("/v1/auth/emergency-kit", post(auth_emergency_kit))
        .route("/v1/auth/identity-challenge", post(auth_identity_challenge))
        .route("/v1/auth/identity", post(auth_identity))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/account", get(account))
        .route("/v1/account/chain", get(chain_list).post(chain_append))
        .route("/v1/account/restore", post(restore_upload))
        .route("/v1/account/verifiers", put(verifiers))
        .route("/v1/account/reconcile", post(reconcile))
        .route("/v1/account/envelope", put(envelope))
        .route("/v1/account/rekey", put(rekey))
        .route("/v1/account/recovery", put(recovery))
        .route("/v1/account/grants", get(grants))
        .route("/v1/devices", get(devices))
        .route("/v1/vaults", post(vault_create))
        .route("/v1/vaults/{id}/commits", get(commits).post(commit_push))
        .route("/v1/vaults/{id}/snapshot", get(snapshot))
        .route("/v1/vaults/{id}/records/{item}/{rev}", get(record))
        .route("/v1/blobs", post(blob_create))
        .route("/v1/blobs/{id}/chunks/{n}", put(blob_chunk))
        .route("/v1/blobs/{id}/complete", post(blob_complete))
        .route("/v1/blobs/{id}", get(blob_get))
        .route("/v1/events", get(events))
        .route("/v1/audit", get(audit));
    if CONTROL && app.config.admin {
        r = r
            .route("/mock/invites", post(admin_invite))
            .route("/mock/faults/latency", post(admin_latency))
            .route("/mock/faults/drop", post(admin_drop))
            .route("/mock/faults/abort", post(admin_abort))
            .route("/mock/faults/error", post(admin_error))
            .route("/mock/faults/stale-head", post(admin_stale_head))
            .route("/mock/faults/auth-gap", post(admin_auth_gap))
            .route("/mock/faults/clear", post(admin_clear))
            .route("/mock/backup", post(admin_backup))
            .route("/mock/restore", post(admin_restore))
            .route("/mock/clock", post(admin_clock))
            .route("/mock/prune", post(admin_prune))
            .route("/mock/quota", post(admin_quota))
            .route("/mock/reset", post(admin_reset))
            .route("/mock/config", post(admin_config))
            .route("/mock/rate-limits", post(admin_rate_limits));
    }
    r.fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(from_fn_with_state(app.clone(), pipeline))
        .with_state(app)
}

// Defensive (ADR 0503): the pipeline answers unknown paths and wrong
// methods before the router runs; these fallbacks only keep the router
// total.
async fn not_found() -> Response {
    error_response(&ApiError::new("NotFound", "no such endpoint"))
}

async fn method_not_allowed() -> Response {
    error_response(&ApiError::bad("method not allowed for this endpoint"))
}

// -------------------------------------------------------------- middleware --

fn error_response(e: &ApiError) -> Response {
    let mut resp = cbor_response(
        StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        e.body(),
    );
    if let Some(secs) = e.retry_after
        && let Ok(v) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(http::header::RETRY_AFTER, v);
    }
    resp
}

fn cbor_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/cbor"),
    );
    resp
}

fn is_unsigned_endpoint(method: &Method, path: &str) -> bool {
    if method != Method::GET {
        return false;
    }
    if path == "/v1/events" {
        return true;
    }
    // GET /v1/blobs/{id}: exactly one segment after /v1/blobs/.
    path.strip_prefix("/v1/blobs/")
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// The forced error for this request, if one matches (and counts it down).
/// Codes other than `RateLimited` and `Unavailable` are applied only to a
/// request with a valid nonce: only `400`, `429` and `503` may be signed
/// over the zero nonce (api.md §1.7).
fn forced_error(app: &Shared, method: &Method, path: &str, nonce_ok: bool) -> Option<ForcedError> {
    if path.starts_with("/mock/") {
        return None;
    }
    let mut c = lock(&app.control);
    let idx = c.faults.forced.iter().position(|f| {
        f.count > 0
            && (nonce_ok || matches!(f.code, "RateLimited" | "Unavailable"))
            && f.path_prefix.as_deref().is_none_or(|p| path.starts_with(p))
            && f.method
                .as_deref()
                .is_none_or(|m| m.eq_ignore_ascii_case(method.as_str()))
    })?;
    let f = c.faults.forced.get_mut(idx)?;
    f.count -= 1;
    let out = f.clone();
    if f.count == 0 {
        c.faults.forced.remove(idx);
    }
    Some(out)
}

/// The protocol ceiling of a request body (`protocol.md` §2.4), independent
/// of the configured `ServerLimits` key 5 (api.md §1.7).
pub const PROTOCOL_MAX_BODY: usize = 9_437_184;
/// The longest request target a response signature can name (api.md §1.3).
pub const MAX_TARGET: usize = 2048;

/// An unsigned answer without body that closes the connection: for requests
/// that cannot be answered with a valid `ServerResponseSigInput` (api.md
/// §1.7: method outside `GET/POST/PUT/DELETE`, target above 2048 bytes, body
/// above the protocol ceiling).
fn unsignable(status: StatusCode) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    resp.headers_mut()
        .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    resp
}

/// The `PassReach-Nonce` of a request (api.md §1.7): exactly one header,
/// base64url without padding, 16 bytes, not all zero. `None` if invalid.
fn request_nonce(headers: &HeaderMap) -> Option<[u8; 16]> {
    let mut all = headers.get_all(NONCE_HEADER).iter();
    let first = all.next()?;
    if all.next().is_some() {
        return None;
    }
    let n: [u8; 16] = unb64url(first.to_str().ok()?)?.try_into().ok()?;
    (n != [0u8; 16]).then_some(n)
}

async fn pipeline(State(app): State<App>, req: Request, next: Next) -> Response {
    let latency = lock(&app.control).faults.latency;
    if !latency.is_zero() {
        tokio::time::sleep(latency).await;
    }
    let (mut parts, body) = req.into_parts();
    let method = parts.method.clone();
    let path = parts.uri.path().to_owned();
    // The request target exactly as sent (api.md §1.3): origin-form
    // `path?query`, or the whole URI of an absolute-form target.
    let target = if parts.uri.scheme().is_some() {
        parts.uri.to_string()
    } else {
        parts
            .uri
            .path_and_query()
            .map_or_else(|| path.clone(), |pq| pq.as_str().to_owned())
    };

    // Requests that no signature can answer (api.md §1.7).
    if !routes::is_api_method(&method) {
        return unsignable(StatusCode::BAD_REQUEST);
    }
    if target.len() > MAX_TARGET {
        return unsignable(StatusCode::URI_TOO_LONG);
    }
    let declared = header_str(&parts.headers, http::header::CONTENT_LENGTH.as_str())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > PROTOCOL_MAX_BODY as u64) {
        return unsignable(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let control = CONTROL && app.config.admin && path.starts_with("/mock/");
    let route = routes::classify(&method, &path);
    let nonce = request_nonce(&parts.headers);
    let auth = header_str(&parts.headers, http::header::AUTHORIZATION.as_str());
    // A body is held only where a handler will need it: for a token that is
    // unknown it is hashed (the refusal is signed over it) and dropped.
    let pool = match route {
        routes::Route::Endpoint(e) if e.auth.is_token() => {
            let now = app.now();
            lock(&app.domain)
                .token_known(auth.as_deref(), now)
                .then_some(&app.token_bodies)
        }
        routes::Route::Endpoint(_) => Some(&app.open_bodies),
        _ => control.then_some(&app.open_bodies),
    };
    let mut share = pool.map(|pool| BodyShare { pool, held: 0 });
    let limit = usize::try_from(lock(&app.domain).limits().request).unwrap_or(usize::MAX);
    let read = match read_body(body, limit, share.as_mut(), &app.config.conn).await {
        Ok(read) => read,
        Err(Unread::TooLarge) => return unsignable(StatusCode::PAYLOAD_TOO_LARGE),
        Err(Unread::Stalled) => return close_now(),
    };
    let req_hash = read.hash;
    let body_bytes = read.body;

    let trust = lock(&app.limiter).cfg.trust_forwarded_for;
    let peer = parts.extensions.get::<Peer>().map(|p| p.0);
    let source = request_source(trust, &parts.headers, peer);
    let source_key = source.clone().unwrap_or_default();
    let unsigned_endpoint = is_unsigned_endpoint(&method, &path);
    let sign_with =
        |status: StatusCode, _req_body: &[u8], resp: Response, resp_body: Bytes| -> Response {
            finish(
                &app,
                &method,
                &target,
                &req_hash,
                nonce.as_ref().map(|n| &n[..]),
                status,
                resp,
                resp_body,
            )
        };
    let reject = |e: ApiError| -> Response {
        let resp = error_response(&e);
        let status = resp.status();
        sign_with(status, &body_bytes, resp, Bytes::from(e.body()))
    };

    if control {
        if let Err((status, e)) = control_guard(&parts.headers, &parts.uri) {
            let mut resp = error_response(&e);
            *resp.status_mut() = status;
            return sign_with(status, &body_bytes, resp, Bytes::from(e.body()));
        }
        if read.over_limit {
            return reject(ApiError::new("TooLarge", "request body exceeds the limit"));
        }
        parts.extensions.insert(ReqInfo {
            body: body_bytes.clone(),
            query: parts.uri.query().map(str::to_owned),
            auth,
            source: None,
            changes: true,
            caller: None,
        });
        let resp = next.run(Request::from_parts(parts, Body::empty())).await;
        // Bound first: the lock guard must not live into the next await.
        let stored = app.persist(&mut lock(&app.domain));
        if stored.is_err() {
            return reject(not_stored());
        }
        let (rparts, rbody) = resp.into_parts();
        let rbytes = axum::body::to_bytes(rbody, usize::MAX)
            .await
            .unwrap_or_default();
        let status = rparts.status;
        return sign_with(
            status,
            &body_bytes,
            Response::from_parts(rparts, Body::empty()),
            rbytes,
        );
    }

    // Step 1: server state and per-source limits. The signing budget covers
    // every response signed before a token has authenticated (api.md §1.3):
    // above it an unauthenticated endpoint gets an unsigned `503`; a Token
    // or Enroll request is closed without an answer if it fails at steps
    // 2-4. Paths that name no endpoint count as unauthenticated.
    let class = match route {
        routes::Route::Endpoint(e) => e.auth,
        _ => routes::Auth::Open,
    };
    let now = app.now();
    let mut over_budget = false;
    {
        let mut l = lock(&app.limiter);
        if class.is_token() {
            over_budget = l.budget_exhausted(now);
        } else {
            if l.budget_exhausted(now) {
                let mut e = ApiError::new("Unavailable", "signing budget exhausted");
                e.retry_after = Some(1);
                return error_response(&e);
            }
            l.spend_budget(now);
            if class == routes::Auth::Open
                && let Err(retry) = l.source(&source_key, now)
            {
                drop(l);
                let mut e = ApiError::new("RateLimited", "unauthenticated requests per source");
                e.retry_after = Some(retry);
                return reject(e);
            }
        }
    }
    // A Token or Enroll request answered before its token authenticated.
    let early = |e: ApiError| -> Response {
        if class.is_token() {
            if over_budget {
                return close_now();
            }
            lock(&app.limiter).spend_budget(now);
        }
        reject(e)
    };

    // The fault switch (step 1 as well; only `429` and `503` may carry the
    // zero nonce, so other forced codes wait until the nonce is valid).
    if let Some(f) = forced_error(&app, &method, &path, nonce.is_some()) {
        let mut e = ApiError::new(f.code, "forced by the mock fault switch");
        e.retry_after = f.retry_after.or(match f.code {
            "RateLimited" | "Unavailable" => Some(1),
            _ => None,
        });
        let resp = error_response(&e);
        if f.unsigned {
            return resp;
        }
        let status = resp.status();
        return sign_with(status, &body_bytes, resp, Bytes::from(e.body()));
    }

    // Step 2: nonce.
    if nonce.is_none() {
        return early(ApiError::bad(
            "PassReach-Nonce must be one header of 16 non-zero bytes, base64url without padding",
        ));
    }

    // Step 3: path, method, query, Content-Type, configured body limit.
    let endpoint = match route {
        routes::Route::Endpoint(e) => e,
        routes::Route::WrongMethod => {
            return reject(ApiError::bad("method not allowed for this endpoint"));
        }
        routes::Route::Unknown => return reject(ApiError::new("NotFound", "no such endpoint")),
    };
    if endpoint.params.is_empty() && parts.uri.query().is_some() {
        return early(ApiError::bad("this endpoint takes no query string"));
    }
    if let Err(e) = check_target(endpoint, &path, parts.uri.query()) {
        return early(e);
    }
    if let Some(e) = host_error(&parts.headers) {
        return early(e);
    }
    if let Some(e) = content_type_error(endpoint, &parts.headers, read.len) {
        return early(e);
    }
    if read.over_limit {
        return early(ApiError::new("TooLarge", "request body exceeds the limit"));
    }

    // Step 4: authentication on Token and Enroll endpoints, before the body
    // is decoded (step 5).
    let mut caller = None;
    if endpoint.auth.is_token() {
        let ctx = Ctx {
            now: app.now(),
            source: source.clone(),
        };
        let enroll_ok = endpoint.auth == routes::Auth::TokenOrEnroll;
        let result = lock(&app.domain).authenticate_for(auth.as_deref(), enroll_ok, &ctx);
        match result {
            Ok(c) => {
                // Per-device limit after authentication (enroll: the token).
                let key: Vec<u8> = match c {
                    Caller::Device { device, .. } => device.to_vec(),
                    Caller::Enroll { token_hash, .. } => token_hash.to_vec(),
                };
                let per_device = lock(&app.limiter).device(&key, now);
                // `POST /v1/pairing` 10/hour: also a per-device limit of
                // this step, before the body; every call counts (§2.3).
                let pairing = match c {
                    Caller::Device { account, device } if endpoint.pattern == "/v1/pairing" => {
                        lock(&app.domain).pairing_limit(&account, &device, now)
                    }
                    _ => Ok(()),
                };
                if let Err(retry) = per_device {
                    let mut e = ApiError::new("RateLimited", "requests per device");
                    e.retry_after = Some(retry);
                    return reject(e);
                }
                if let Err(e) = pairing {
                    return reject(e);
                }
                caller = Some(c);
            }
            Err(mut e) => {
                // A token that fails authentication counts toward the
                // source's failure bucket; while it is full the answer is
                // `429`, not `401` (api.md §1.6). A closed connection
                // counts nothing.
                if e.code == "Unauthorized"
                    && !over_budget
                    && let Err(retry) = lock(&app.limiter).failure(&source_key, now)
                {
                    e = ApiError::new("RateLimited", "failed token authentications per source");
                    e.retry_after = Some(retry);
                }
                return early(e);
            }
        }
        let gap = lock(&app.control).faults.auth_gap;
        if !gap.is_zero() {
            tokio::time::sleep(gap).await;
        }
    }

    if read.dropped {
        // No room for the body, or a token that became valid meanwhile.
        let mut e = ApiError::new("Unavailable", "too many large requests at once");
        e.retry_after = Some(2);
        return reject(e);
    }
    parts.extensions.insert(ReqInfo {
        body: body_bytes.clone(),
        query: parts.uri.query().map(str::to_owned),
        auth,
        source,
        changes: method != Method::GET,
        caller,
    });
    let resp = next.run(Request::from_parts(parts, Body::empty())).await;

    if path == "/v1/events" && resp.status() == StatusCode::OK {
        return resp;
    }
    let (rparts, rbody) = resp.into_parts();
    let rbytes = axum::body::to_bytes(rbody, usize::MAX)
        .await
        .unwrap_or_default();
    let status = rparts.status;
    let resp = Response::from_parts(rparts, Body::empty());
    if unsigned_endpoint && status.is_success() {
        return maybe_abort(&app, resp, rbytes, true);
    }
    sign_with(status, &body_bytes, resp, rbytes)
}

/// The target-host rule of api.md §1.1 for HTTP/1.x (SCR-08, ADR 0127): a
/// request under `/v1/` carries exactly one `Host` field; none or several is
/// `400 BadRequest` at §1.7 step 3. An absolute-form target's authority
/// replaces the field's value (RFC 9112 §3.2.2) but not the field itself.
/// The mock speaks only HTTP/1.x (hyper's HTTP/1 server); it applies the rule
/// to HTTP/1.0 too, so that no request under `/v1/` names no host (ADR 0503,
/// amendment of 2026-12-14). The HTTP/2 half (`:authority`) is the server's.
fn host_error(headers: &HeaderMap) -> Option<ApiError> {
    match headers.get_all(http::header::HOST).iter().count() {
        1 => None,
        0 => Some(ApiError::bad(
            "a request under /v1/ needs a Host header field",
        )),
        _ => Some(ApiError::bad(
            "more than one Host header field (RFC 9112 §3.2)",
        )),
    }
}

/// Checks the request body kind and `Content-Type` (api.md §1.1, SCR-03
/// decision 16): a request with a body carries exactly the endpoint's media
/// type (`application/cbor`, or `application/octet-stream` for blob chunks;
/// no parameters); a request to an endpoint that takes no body has zero body
/// bytes and its `Content-Type` is ignored. Every violation is
/// `400 BadRequest`.
fn content_type_error(
    endpoint: &routes::Endpoint,
    headers: &HeaderMap,
    body_len: usize,
) -> Option<ApiError> {
    let Some(expected) = endpoint.body.media_type() else {
        return (body_len > 0).then(|| ApiError::bad("this endpoint takes no request body"));
    };
    let mut all = headers.get_all(http::header::CONTENT_TYPE).iter();
    let (first, second) = (all.next(), all.next());
    match (first.map(HeaderValue::to_str), second) {
        (Some(Ok(ct)), None) if ct == expected => None,
        (None, _) => Some(ApiError::bad(format!(
            "Content-Type {expected} is required"
        ))),
        _ => Some(ApiError::bad(format!(
            "Content-Type must be exactly {expected}"
        ))),
    }
}

/// Step 3 checks of the request target (api.md §1.1, §1.7): every path id
/// is 32 lowercase hex digits, every number segment (record revision,
/// chunk index) a canonical decimal, and the query holds only the
/// endpoint's parameters, each at most once and canonical, with the
/// required ones present. Done here, before authentication (step 4), so a
/// malformed target is `400` with or without a token. The handlers parse
/// the same values again; their errors are then unreachable (ADR 0503).
fn check_target(endpoint: &routes::Endpoint, path: &str, q: Option<&str>) -> ApiResult<()> {
    let mut prev = "";
    for (pat, seg) in endpoint.pattern.split('/').zip(path.split('/')) {
        if pat == "*" {
            // `records/{item}/{revision}` and `chunks/{n}`: numbers.
            if prev == "*" || prev == "chunks" {
                let mut m = HashMap::new();
                m.insert("path segment".to_owned(), seg.to_owned());
                q_uint(&m, "path segment")?;
            } else {
                parse_id(seg)?;
            }
        }
        prev = pat;
    }
    if endpoint.params.is_empty() {
        return Ok(());
    }
    let map = parse_query(q, endpoint.params)?;
    for k in endpoint.params {
        // Hex: `account_id`, and `after` of the snapshot (an item id).
        let hex = *k == "account_id" || (*k == "after" && endpoint.pattern.ends_with("/snapshot"));
        if hex {
            q_id(&map, k)?;
        } else {
            q_uint(&map, k)?;
        }
    }
    if endpoint.pattern == "/v1/account/bootstrap" && !map.contains_key("account_id") {
        return Err(ApiError::bad("account_id is required"));
    }
    Ok(())
}

/// `true` if a `Host` header names the loopback interface: `127.0.0.1`,
/// `localhost` or `[::1]`, with or without a port.
pub fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inner, port)) if port.is_empty() || port.starts_with(':') => inner,
            _ => return false,
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                name
            }
            Some(_) => return false,
            None => host,
        }
    };
    name == "127.0.0.1" || name == "::1" || name.eq_ignore_ascii_case("localhost")
}

/// Guards `/mock/*` against use from anywhere but a local tool (ADR 0504):
/// the `Host` must be loopback (otherwise `421`, which also defeats DNS
/// rebinding) and the request must carry `PassReach-Mock-Control: 1`
/// (otherwise `403`), a header no browser sends cross-origin without a
/// preflight that the mock never grants. For an absolute-form target the
/// authority of the target replaces `Host` (RFC 9112 §3.2.2). More than one
/// `Host` field is `400` before anything else (RFC 9112 §3.2), so the guard
/// never has to pick one of them.
fn control_guard(headers: &HeaderMap, uri: &http::Uri) -> Result<(), (StatusCode, ApiError)> {
    if headers.get_all(http::header::HOST).iter().count() > 1 {
        return Err((
            StatusCode::BAD_REQUEST,
            ApiError::bad("more than one Host header field"),
        ));
    }
    let host = match uri.authority() {
        Some(a) if uri.scheme().is_some() => a.as_str().to_owned(),
        _ => header_str(headers, http::header::HOST.as_str()).unwrap_or_default(),
    };
    if !is_loopback_host(&host) {
        return Err((
            StatusCode::MISDIRECTED_REQUEST,
            ApiError::new(
                "MisdirectedRequest",
                "/mock/* answers only to a loopback Host (127.0.0.1, localhost, [::1])",
            ),
        ));
    }
    if header_str(headers, CONTROL_HEADER).as_deref() != Some("1") {
        return Err((
            StatusCode::FORBIDDEN,
            ApiError::new(
                "Forbidden",
                "/mock/* needs the header PassReach-Mock-Control: 1",
            ),
        ));
    }
    Ok(())
}

/// A request body as read by [`read_body`].
struct ReadBody {
    /// The bytes, empty if `over_limit`.
    body: Bytes,
    /// Bytes received.
    len: usize,
    /// `H(body as sent)`.
    hash: [u8; 32],
    /// Above the configured limit (but within the protocol ceiling).
    over_limit: bool,
    /// Received and hashed, but not held: no share, or no room in its pool.
    dropped: bool,
}

/// Why a request body was not read to its end.
enum Unread {
    /// Above the protocol ceiling, or the connection failed.
    TooLarge,
    /// The client stopped sending, or sends too slowly.
    Stalled,
}

/// Reads the request body. A body above the configured `limit` but within
/// the protocol ceiling is read to its end and hashed without being kept,
/// so that its `413 TooLarge` is signed over `H(body as sent)` (api.md §1.7).
/// Fails as soon as the body passes the protocol ceiling (reading stops
/// there; the caller answers unsigned and closes) or cannot be read, and
/// when the client is too slow. Without a `share` nothing is held.
async fn read_body(
    mut body: Body,
    limit: usize,
    mut share: Option<&mut BodyShare<'_>>,
    conn: &ConnLimits,
) -> Result<ReadBody, Unread> {
    use http_body::Body as _;
    use sha2::Digest;
    let mut hasher = sha2::Sha512::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut seen = 0usize;
    let mut dropped = false;
    let end = tokio::time::Instant::now() + conn.body_total;
    loop {
        let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        let until = end.min(tokio::time::Instant::now() + conn.body_pause);
        let Ok(frame) = tokio::time::timeout_at(until, frame).await else {
            return Err(Unread::Stalled);
        };
        match frame {
            None => break,
            Some(Err(_)) => return Err(Unread::TooLarge),
            Some(Ok(f)) => {
                let Ok(data) = f.into_data() else { continue };
                seen = seen.saturating_add(data.len());
                if seen > PROTOCOL_MAX_BODY {
                    return Err(Unread::TooLarge);
                }
                hasher.update(&data);
                dropped |= seen > 0 && !share.as_mut().is_some_and(|s| s.cover(seen.min(limit)));
                if seen > limit || dropped {
                    buf = Vec::new();
                } else {
                    buf.extend_from_slice(&data);
                }
            }
        }
    }
    let full = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&full[..32]);
    Ok(ReadBody {
        body: Bytes::from(buf),
        len: seen,
        hash,
        over_limit: seen > limit,
        dropped,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "all parts of the signature input"
)]
fn finish(
    app: &Shared,
    method: &Method,
    target: &str,
    req_hash: &[u8; 32],
    nonce: Option<&[u8]>,
    status: StatusCode,
    mut resp: Response,
    resp_body: Bytes,
) -> Response {
    // Without a nonce the mock signs over 16 zero bytes; a client that sent
    // no nonce cannot check it anyway (ADR 0502).
    let nonce = nonce.unwrap_or(&[0u8; 16]);
    let input = response_sig_input_hashed(
        method.as_str(),
        target,
        req_hash,
        status.as_u16(),
        &resp_body,
        nonce,
    );
    let sig = app.signer.sign(&input);
    if let Ok(v) = HeaderValue::from_str(&b64url(&sig)) {
        resp.headers_mut().insert(SIG_HEADER, v);
    }
    maybe_abort(app, resp, resp_body, !target.starts_with("/mock/"))
}

fn maybe_abort(app: &Shared, mut resp: Response, body: Bytes, allowed: bool) -> Response {
    let abort = allowed && {
        let mut c = lock(&app.control);
        let hit = c.faults.abort_bodies > 0;
        if hit {
            c.faults.abort_bodies -= 1;
        }
        hit
    };
    if let Ok(v) = HeaderValue::from_str(&body.len().to_string()) {
        resp.headers_mut().insert(http::header::CONTENT_LENGTH, v);
    }
    let (parts, _) = resp.into_parts();
    if abort {
        return Response::from_parts(parts, Body::new(AbortBody { data: Some(body) }));
    }
    Response::from_parts(parts, Body::from(body))
}

/// A body that sends the first half of its bytes and then fails, so the
/// connection is cut mid-body.
struct AbortBody {
    data: Option<Bytes>,
}

impl http_body::Body for AbortBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.data.take() {
            Some(d) => {
                let half = d.slice(..d.len() / 2);
                Poll::Ready(Some(Ok(Frame::data(half))))
            }
            None => Poll::Ready(Some(Err(std::io::Error::other(
                "aborted mid-body by fault switch",
            )))),
        }
    }
}

// ----------------------------------------------------------------- helpers --

fn decode_req(body: &[u8], structure: &str) -> ApiResult<Value> {
    let v = decode(body).map_err(|e| ApiError::bad(e.to_string()))?;
    let ty = schema::by_name(structure).ok_or_else(|| ApiError::bare("Internal"))?;
    schema::check(&ty, &v).map_err(|e| {
        if e.too_large {
            ApiError::new("TooLarge", e.to_string())
        } else {
            ApiError::bad(e.to_string())
        }
    })?;
    Ok(v)
}

fn parse_id(s: &str) -> ApiResult<Id> {
    unhex(s)
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .ok_or_else(|| ApiError::bad("ids in paths are 32 lowercase hex digits"))
}

/// Parses the query string; only `allowed` keys, each at most once.
fn query(ri: &ReqInfo, allowed: &[&str]) -> ApiResult<HashMap<String, String>> {
    parse_query(ri.query.as_deref(), allowed)
}

/// Parses a query string; only `allowed` keys, each at most once.
fn parse_query(q: Option<&str>, allowed: &[&str]) -> ApiResult<HashMap<String, String>> {
    let mut out = HashMap::new();
    let Some(q) = q else {
        return Ok(out);
    };
    if q.is_empty() {
        return Ok(out);
    }
    for pair in q.split('&') {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| ApiError::bad("malformed query"))?;
        if !allowed.contains(&k) {
            return Err(ApiError::bad(format!("unknown query parameter {k}")));
        }
        if out.insert(k.to_owned(), v.to_owned()).is_some() {
            return Err(ApiError::bad(format!("query parameter {k} given twice")));
        }
    }
    Ok(out)
}

fn q_uint(q: &HashMap<String, String>, k: &str) -> ApiResult<Option<u64>> {
    match q.get(k) {
        None => Ok(None),
        Some(v)
            if !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && (v == "0" || !v.starts_with('0')) =>
        {
            v.parse()
                .map(Some)
                .map_err(|_| ApiError::bad(format!("{k} is out of range")))
        }
        Some(_) => Err(ApiError::bad(format!("{k} must be a decimal integer"))),
    }
}

fn q_id(q: &HashMap<String, String>, k: &str) -> ApiResult<Option<Id>> {
    q.get(k).map(|v| parse_id(v)).transpose()
}

fn respond(r: ApiResult<Done>) -> Response {
    match r {
        Ok(d) => cbor_response(StatusCode::OK, encode(&d.body)),
        Err(e) => error_response(&e),
    }
}

impl Shared {
    /// The per-(device or account, source) limit of `auth/*` and restore,
    /// checked once the key is decoded and before anything that reveals
    /// whether it exists (api.md §1.7).
    fn pair_limit(&self, ri: &ReqInfo, key: &[u8]) -> Result<(), Response> {
        let now = self.now();
        let source = ri.source.clone().unwrap_or_default();
        lock(&self.limiter)
            .pair(key, &source, now)
            .map_err(|retry| {
                let mut e = ApiError::new("RateLimited", "login attempts for this key and source");
                e.retry_after = Some(retry);
                error_response(&e)
            })
    }

    /// Decodes `structure`, applies the pair limit to the id in field
    /// `key_field`, then runs `f`.
    fn run_pair(
        &self,
        ri: &ReqInfo,
        structure: &str,
        key_field: u64,
        f: impl FnOnce(&mut Domain, &Value, &Ctx) -> ApiResult<Done>,
    ) -> Response {
        let v = match decode_req(&ri.body, structure) {
            Ok(v) => v,
            Err(e) => return error_response(&e),
        };
        let key = v
            .get(key_field)
            .and_then(Value::as_bytes)
            .unwrap_or_default();
        if let Err(r) = self.pair_limit(ri, key) {
            return r;
        }
        self.run(ri, |d, ctx| f(d, &v, ctx))
    }

    fn ctx(&self, ri: &ReqInfo) -> Ctx {
        Ctx {
            now: self.now(),
            source: ri.source.clone(),
        }
    }

    /// Runs `f` on the locked domain. What it changed is stored before
    /// anyone learns of it, also when `f` refuses (audit events).
    fn run(&self, ri: &ReqInfo, f: impl FnOnce(&mut Domain, &Ctx) -> ApiResult<Done>) -> Response {
        self.run_if(ri, |_| ri.changes, f)
    }

    /// [`Shared::run`], storing only if `changes` says so of the result.
    fn run_if(
        &self,
        ri: &ReqInfo,
        changes: impl FnOnce(&ApiResult<Done>) -> bool,
        f: impl FnOnce(&mut Domain, &Ctx) -> ApiResult<Done>,
    ) -> Response {
        let ctx = self.ctx(ri);
        let mut domain = lock(&self.domain);
        let mut r = f(&mut domain, &ctx);
        if changes(&r) {
            if self.persist(&mut domain).is_err() {
                r = Err(not_stored());
            }
            let events = r.as_ref().map_or(&[][..], |d| &d.events);
            self.publish(&domain, events);
        }
        drop(domain);
        respond(r)
    }

    /// Decodes the body as `structure`, then runs `f`.
    fn run_body(
        &self,
        ri: &ReqInfo,
        structure: &str,
        f: impl FnOnce(&mut Domain, &Value, &Ctx) -> ApiResult<Done>,
    ) -> Response {
        match decode_req(&ri.body, structure) {
            Ok(v) => self.run(ri, |d, ctx| f(d, &v, ctx)),
            Err(e) => error_response(&e),
        }
    }
}

type Ri = axum::Extension<ReqInfo>;

macro_rules! try_resp {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return error_response(&e),
        }
    };
}

// ---------------------------------------------------------------- handlers --

async fn server_info(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    let limits = lock(&app.domain).limits().to_value();
    let body = Value::map([
        (1, Value::bytes(&app.signer.server_id())),
        (2, Value::bytes(app.signer.public())),
        (3, Value::text(env!("CARGO_PKG_VERSION"))),
        (4, Value::text("0.0.0")),
        (
            5,
            if let Some(caps) = &app.config.capabilities {
                Value::Array(caps.iter().map(|c| Value::text(c)).collect())
            } else {
                Value::Array(vec![
                    Value::text("mock"),
                    Value::text("mock-signature"),
                    Value::text("events"),
                    Value::text("attachments"),
                ])
            },
        ),
        (6, limits),
    ]);
    cbor_response(StatusCode::OK, encode(&body))
}

async fn health(axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    cbor_response(
        StatusCode::OK,
        encode(&Value::map([
            (1, Value::text("ok")),
            (2, Value::text("primary")),
        ])),
    )
}

async fn create_account(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let raw = ri.body.clone();
    app.run_body(&ri, "CreateAccountRequest", |d, v, c| {
        d.create_account(v, &raw, c)
    })
}

async fn pairing_create(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    app.run_body(&ri, "PairingCreateRequest", |d, v, c| {
        d.pairing_create(auth.as_deref(), v, c)
    })
}

async fn pairing_hello(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let id = try_resp!(parse_id(&id));
    app.run_body(&ri, "PairingHello", |d, v, c| d.pairing_hello(&id, v, c))
}

async fn pairing_confirm(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let id = try_resp!(parse_id(&id));
    app.run_body(&ri, "PairingConfirm", |d, v, c| {
        d.pairing_confirm(&id, v, c)
    })
}

async fn pairing_get(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let id = try_resp!(parse_id(&id));
    // Delivering the hand-over deletes the mailbox: stored first, so that it
    // is delivered once.
    let delivered = |r: &ApiResult<Done>| {
        r.as_ref()
            .is_ok_and(|d| d.body.get(2).is_some_and(|v| !v.is_null()))
    };
    app.run_if(&ri, delivered, |d, c| d.pairing_get(&id, c))
}

async fn pairing_payload(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let id = try_resp!(parse_id(&id));
    let auth = ri.auth.clone();
    app.run_body(&ri, "PairingHandover", |d, v, c| {
        d.pairing_payload(auth.as_deref(), &id, v, c)
    })
}

async fn bootstrap(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["account_id", "after"]));
    // Defensive (ADR 0503): `check_target` refused a missing or malformed
    // `account_id` in step 3 already.
    let account = try_resp!(
        q_id(&q, "account_id")
            .and_then(|a| a.ok_or_else(|| ApiError::bad("account_id is required")))
    );
    let after = try_resp!(q_uint(&q, "after"));
    app.run(&ri, |d, _| d.bootstrap(&account, after))
}

async fn auth_challenge(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    app.run_pair(&ri, "AuthChallengeRequest", 1, |d, v, c| {
        d.auth_challenge(v, c)
    })
}

async fn auth_device(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    app.run_pair(&ri, "AuthDeviceRequest", 1, |d, v, c| d.auth_device(v, c))
}

async fn auth_emergency_kit(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    app.run_pair(&ri, "AuthEmergencyKitRequest", 1, |d, v, c| {
        d.auth_emergency_kit(v, c)
    })
}

async fn auth_identity_challenge(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    app.run_pair(&ri, "AuthIdentityChallengeRequest", 1, |d, v, c| {
        d.auth_identity_challenge(v, c)
    })
}

async fn auth_identity(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    app.run_pair(&ri, "AuthIdentityRequest", 1, |d, v, c| {
        d.auth_identity(v, c)
    })
}

/// `POST /v1/auth/logout`: the body is empty (zero bytes, checked with the
/// other body rules in the pipeline, api.md §1.1).
async fn logout(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.logout(auth.as_deref(), c))
}

async fn account(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    let stale = lock(&app.control).faults.stale_heads.clone();
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.account(auth.as_deref(), &stale, c))
}

async fn chain_list(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["after"]));
    let after = try_resp!(q_uint(&q, "after"));
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.chain_list(auth.as_deref(), after, c))
}

async fn chain_append(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let caller = try_resp!(ri.caller.ok_or_else(|| ApiError::bare("Internal")));
    app.run_body(&ri, "ChainAppendRequest", |d, v, c| {
        d.chain_append(caller, v, c)
    })
}

async fn restore_upload(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    // Keyed by the account of the first entry.
    let v = try_resp!(decode_req(&ri.body, "RestoreUploadRequest"));
    // More entries than key 8 is a step-5 bound (api.md §1.7), so it comes
    // before the pair limit, which is checked "after step 5".
    let page = lock(&app.domain).limits().page;
    if v.get(1)
        .and_then(Value::as_array)
        .is_some_and(|l| l.len() as u64 > page)
    {
        return error_response(&ApiError::new(
            "TooLarge",
            "more entries than the page size (ServerLimits key 8)",
        ));
    }
    let account = v
        .get(1)
        .and_then(|l| l.at(0))
        .and_then(|e| Entry::parse(e).ok())
        .map(|e| e.account)
        .unwrap_or_default();
    if let Err(r) = app.pair_limit(&ri, &account) {
        return r;
    }
    // An `Authorization` header is optional here and checked with the entries
    // (SCR-14): the pair limit above bounds guesses.
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.restore(auth.as_deref(), &v, c))
}

async fn verifiers(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    app.run_body(&ri, "VerifierUpdateRequest", |d, v, c| {
        d.verifiers(auth.as_deref(), v, c)
    })
}

async fn reconcile(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    app.run_body(&ri, "ReconcileRequest", |d, v, c| {
        d.reconcile(auth.as_deref(), v, c)
    })
}

async fn envelope(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    app.run_body(&ri, "EnvelopeUpdateRequest", |d, v, c| {
        d.envelope(auth.as_deref(), v, c)
    })
}

async fn rekey(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    let raw = ri.body.clone();
    app.run_body(&ri, "RekeyRequest", |d, v, c| {
        d.rekey(auth.as_deref(), v, &raw, c)
    })
}

async fn recovery(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    app.run_body(&ri, "RecoveryUpdateRequest", |d, v, c| {
        d.recovery(auth.as_deref(), v, c)
    })
}

async fn grants(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.grants(auth.as_deref(), c))
}

async fn devices(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.devices(auth.as_deref(), c))
}

async fn vault_create(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let auth = ri.auth.clone();
    let raw = ri.body.clone();
    app.run_body(&ri, "CreateVaultRequest", |d, v, c| {
        d.vault_create(auth.as_deref(), v, &raw, c)
    })
}

async fn commits(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let vault = try_resp!(parse_id(&id));
    let q = try_resp!(query(&ri, &["after", "limit"]));
    let after = try_resp!(q_uint(&q, "after"));
    let limit = try_resp!(q_uint(&q, "limit"));
    let stale = lock(&app.control).faults.stale_heads.get(&vault).copied();
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| {
        d.commits(auth.as_deref(), &vault, after, limit, stale, c)
    })
}

async fn commit_push(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let vault = try_resp!(parse_id(&id));
    let auth = ri.auth.clone();
    let len = ri.body.len();
    app.run_body(&ri, "CommitPushRequest", |d, v, c| {
        d.commit_push(auth.as_deref(), &vault, v, len, c)
    })
}

async fn snapshot(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let vault = try_resp!(parse_id(&id));
    let q = try_resp!(query(&ri, &["after"]));
    let after = try_resp!(q_id(&q, "after"));
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.snapshot(auth.as_deref(), &vault, after, c))
}

async fn record(
    State(app): State<App>,
    Path((id, item, rev)): Path<(String, String, String)>,
    axum::Extension(ri): Ri,
) -> Response {
    let vault = try_resp!(parse_id(&id));
    let item = try_resp!(parse_id(&item));
    let mut q = HashMap::new();
    q.insert("revision".to_owned(), rev);
    let rev = try_resp!(q_uint(&q, "revision")).unwrap_or(0);
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.record(auth.as_deref(), &vault, &item, rev, c))
}

/// The largest blob the protocol allows (`protocol.md` §6.8).
pub const MAX_BLOB: u64 = 104_989_256;

/// The blob size of a file of `file_bytes` (`protocol.md` §3.7, §6.8):
/// `pad(file)` cut into 64 KiB chunks with 72 bytes of overhead each.
pub fn blob_size(file_bytes: u64) -> u64 {
    let total = file_bytes.saturating_add(4);
    let padded = if total <= 512 {
        512
    } else if total <= 16_384 {
        total.next_power_of_two()
    } else {
        total.div_ceil(16_384).saturating_mul(16_384)
    };
    padded.saturating_add(72 * padded.div_ceil(65_536))
}

async fn blob_create(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    // A size above the blob size of a file of the attachment limit (key 4)
    // or above the protocol maximum is TooLarge; below 584 the schema says
    // BadRequest (api.md §2.8, SCR-03).
    let attachment = lock(&app.domain).limits().attachment;
    let cap = blob_size(attachment).min(MAX_BLOB);
    if let Ok(v) = decode(&ri.body)
        && v.get(3).and_then(Value::as_uint).is_some_and(|s| s > cap)
    {
        return error_response(&ApiError::new(
            "TooLarge",
            format!("a blob is at most {cap} bytes here"),
        ));
    }
    let auth = ri.auth.clone();
    app.run_body(&ri, "BlobCreateRequest", |d, v, c| {
        d.blob_create(auth.as_deref(), v, c)
    })
}

async fn blob_chunk(
    State(app): State<App>,
    Path((id, n)): Path<(String, String)>,
    axum::Extension(ri): Ri,
) -> Response {
    let blob = try_resp!(parse_id(&id));
    let mut q = HashMap::new();
    q.insert("n".to_owned(), n);
    let n = try_resp!(q_uint(&q, "n")).unwrap_or(0);
    // A body longer than the chunk size (key 6) is a body-step bound.
    let chunk = lock(&app.domain).limits().chunk;
    if ri.body.len() as u64 > chunk {
        return error_response(&ApiError::new(
            "TooLarge",
            format!("a chunk is at most {chunk} bytes"),
        ));
    }
    let auth = ri.auth.clone();
    let data = ri.body.clone();
    app.run(&ri, |d, c| {
        d.blob_chunk(auth.as_deref(), &blob, n, &data, c)
    })
}

async fn blob_complete(
    State(app): State<App>,
    Path(id): Path<String>,
    axum::Extension(ri): Ri,
) -> Response {
    let blob = try_resp!(parse_id(&id));
    let auth = ri.auth.clone();
    app.run_body(&ri, "BlobCompleteRequest", |d, v, c| {
        d.blob_complete(auth.as_deref(), &blob, v, c)
    })
}

/// Why a `Range` header cannot be served.
#[derive(Debug, PartialEq, Eq)]
enum RangeError {
    /// Another syntax or several ranges: `400 BadRequest`.
    Syntax,
    /// Starts at or beyond the size: `416 RangeNotSatisfiable`.
    Unsatisfiable,
}

/// Parses the one range api.md §2.8 takes, `bytes=a-b` or `bytes=a-`,
/// against a length; `None` = whole body. `b` beyond the end is clamped.
fn parse_range(h: Option<&str>, len: u64) -> Result<Option<(u64, u64)>, RangeError> {
    let Some(h) = h else { return Ok(None) };
    let spec = h.strip_prefix("bytes=").ok_or(RangeError::Syntax)?;
    let (a, b) = spec.split_once('-').ok_or(RangeError::Syntax)?;
    let num = |s: &str| {
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(RangeError::Syntax);
        }
        s.parse::<u64>().map_err(|_| RangeError::Syntax)
    };
    let start = num(a)?;
    let end = if b.is_empty() { None } else { Some(num(b)?) };
    if end.is_some_and(|e| e < start) {
        return Err(RangeError::Syntax);
    }
    if start >= len {
        return Err(RangeError::Unsatisfiable);
    }
    let last = len - 1;
    Ok(Some((start, end.map_or(last, |e| e.min(last)))))
}

async fn blob_get(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    axum::Extension(ri): Ri,
) -> Response {
    let blob = try_resp!(parse_id(&id));
    let auth = ri.auth.clone();
    let ctx = app.ctx(&ri);
    let data = try_resp!(lock(&app.domain).blob_get(auth.as_deref(), &blob, &ctx));
    let len = data.len() as u64;
    let mut ranges = headers.get_all(http::header::RANGE).iter();
    let (first, second) = (ranges.next(), ranges.next());
    let range = match (first.map(HeaderValue::to_str), second) {
        (None, _) => Ok(None),
        (Some(Ok(h)), None) => parse_range(Some(h), len),
        _ => Err(RangeError::Syntax),
    };
    let (status, body, content_range) = match range {
        Ok(None) => (StatusCode::OK, data, None),
        Ok(Some((s, e))) => {
            let (su, eu) = (
                usize::try_from(s).unwrap_or(0),
                usize::try_from(e).unwrap_or(0),
            );
            let slice = data.get(su..=eu).map(<[u8]>::to_vec).unwrap_or_default();
            (
                StatusCode::PARTIAL_CONTENT,
                slice,
                Some(format!("bytes {s}-{e}/{len}")),
            )
        }
        // Every error is a signed `ErrorBody` (api.md §1.3).
        Err(RangeError::Syntax) => {
            return error_response(&ApiError::bad(
                "Range takes one range: bytes=a-b or bytes=a-",
            ));
        }
        Err(RangeError::Unsatisfiable) => {
            let mut r = error_response(&ApiError::new(
                "RangeNotSatisfiable",
                "the range starts at or beyond the end of the blob",
            ));
            // Not signed; clients ignore it (api.md §2.8).
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                r.headers_mut().insert(http::header::CONTENT_RANGE, v);
            }
            return r;
        }
    };
    let mut r = Response::new(Body::from(body));
    *r.status_mut() = status;
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    r.headers_mut().insert(
        http::header::ACCEPT_RANGES,
        HeaderValue::from_static("bytes"),
    );
    if let Some(cr) = content_range
        && let Ok(v) = HeaderValue::from_str(&cr)
    {
        r.headers_mut().insert(http::header::CONTENT_RANGE, v);
    }
    r
}

async fn events(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    let ctx = app.ctx(&ri);
    let (tx, rx) = mpsc::channel(EVENT_QUEUE);
    let expires;
    {
        // Held until the stream is registered: a logout in between would
        // miss it.
        let mut domain = lock(&app.domain);
        let (account, device, session, until) =
            try_resp!(domain.events_auth(ri.auth.as_deref(), &ctx));
        expires = until;
        let mut subs = lock(&app.subscribers);
        subs.retain(|s| !s.tx.is_closed());
        // `08` §8: at most five event streams per device.
        if subs.iter().filter(|s| s.device == device).count() >= MAX_STREAMS_PER_DEVICE {
            drop(subs);
            drop(domain);
            let mut e = ApiError::new("RateLimited", "too many event streams for this device");
            e.retry_after = Some(5);
            return error_response(&e);
        }
        subs.push(Subscriber {
            account,
            device,
            session,
            tx,
        });
    }
    let period = lock(&app.control).ping_interval;
    let ping = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    // The session is valid through the second `expires`.
    let left = Duration::from_secs(expires.saturating_sub(ctx.now).saturating_add(1));
    let body = SseBody {
        rx,
        end: Box::pin(tokio::time::sleep(left)),
        ping,
        hello: true,
    };
    let mut r = Response::new(Body::new(body));
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    r.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    r
}

/// Open event streams one device may hold (`08` §8, S-07).
pub const MAX_STREAMS_PER_DEVICE: usize = 5;

/// Formats one event as an SSE message (api.md §2.9).
pub fn sse_message(e: &Event) -> String {
    match e {
        Event::Vault { vault, counter, .. } => {
            let v = Value::map([(1, Value::bytes(vault)), (2, Value::Uint(*counter))]);
            format!("event: vault\ndata: {}\n\n", hex(&encode(&v)))
        }
        Event::Chain { seq, .. } => {
            let v = Value::map([(1, Value::Uint(*seq))]);
            format!("event: chain\ndata: {}\n\n", hex(&encode(&v)))
        }
    }
}

struct SseBody {
    rx: mpsc::Receiver<Event>,
    /// Fires when the session expires.
    end: Pin<Box<tokio::time::Sleep>>,
    ping: tokio::time::Interval,
    hello: bool,
}

impl http_body::Body for SseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.hello {
            self.hello = false;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(
                b": passreach mock event stream\n\n",
            )))));
        }
        if self.end.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(e)) => {
                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(sse_message(&e))))));
            }
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => {}
        }
        if self.ping.poll_tick(cx).is_ready() {
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(
                b"event: ping\ndata: \n\n",
            )))));
        }
        Poll::Pending
    }
}

async fn audit(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["after"]));
    let after = try_resp!(q_uint(&q, "after"));
    let auth = ri.auth.clone();
    app.run(&ri, |d, c| d.audit(auth.as_deref(), after, c))
}

// ------------------------------------------------------------------- admin --

fn ok_empty() -> Response {
    cbor_response(StatusCode::OK, vec![0xa0])
}

async fn admin_invite(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["token", "ttl"]));
    // `ttl`: seconds of validity on the mock clock (none: no expiry).
    let ttl = try_resp!(q_uint(&q, "ttl"));
    let expires = ttl.map(|t| app.now().saturating_add(t));
    let token = match q.get("token") {
        Some(t) => Some(try_resp!(
            unhex(t)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| ApiError::bad("token is 64 hex digits"))
        )),
        None => None,
    };
    let t = lock(&app.domain).add_invite(token, expires);
    cbor_response(StatusCode::OK, encode(&Value::map([(1, Value::bytes(&t))])))
}

async fn admin_latency(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["ms"]));
    let ms = try_resp!(q_uint(&q, "ms")).unwrap_or(0);
    lock(&app.control).faults.latency = Duration::from_millis(ms);
    ok_empty()
}

async fn admin_drop(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["count"]));
    let n = try_resp!(q_uint(&q, "count")).unwrap_or(1);
    lock(&app.control).faults.drop_connections = u32::try_from(n).unwrap_or(u32::MAX);
    ok_empty()
}

async fn admin_abort(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["count"]));
    let n = try_resp!(q_uint(&q, "count")).unwrap_or(1);
    lock(&app.control).faults.abort_bodies = u32::try_from(n).unwrap_or(u32::MAX);
    ok_empty()
}

async fn admin_error(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(
        &ri,
        &["code", "count", "path", "method", "unsigned", "retry_after"]
    ));
    let code = try_resp!(
        q.get("code")
            .and_then(|c| code_by_name(c))
            .ok_or_else(|| ApiError::bad("code must be an API error code"))
    );
    let count = try_resp!(q_uint(&q, "count")).unwrap_or(1);
    let unsigned = try_resp!(q_uint(&q, "unsigned")).unwrap_or(0) == 1;
    let retry_after = try_resp!(q_uint(&q, "retry_after"));
    let f = ForcedError {
        code,
        count: u32::try_from(count).unwrap_or(u32::MAX),
        path_prefix: q.get("path").cloned(),
        method: q.get("method").cloned(),
        unsigned,
        retry_after,
    };
    lock(&app.control).faults.forced.push(f);
    ok_empty()
}

async fn admin_stale_head(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["vault", "counter"]));
    let vault = try_resp!(
        q_id(&q, "vault").and_then(|v| v.ok_or_else(|| ApiError::bad("vault is required")))
    );
    let counter = try_resp!(q_uint(&q, "counter"));
    let mut c = lock(&app.control);
    match counter {
        Some(n) => c.faults.stale_heads.insert(vault, n),
        None => c.faults.stale_heads.remove(&vault),
    };
    ok_empty()
}

async fn admin_auth_gap(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["ms"]));
    let ms = try_resp!(q_uint(&q, "ms")).unwrap_or(0);
    lock(&app.control).faults.auth_gap = Duration::from_millis(ms);
    ok_empty()
}

async fn admin_clear(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    lock(&app.control).faults = Faults::default();
    ok_empty()
}

async fn admin_backup(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    let id = backup(&app);
    cbor_response(
        StatusCode::OK,
        encode(&Value::map([(1, Value::Uint(id as u64))])),
    )
}

async fn admin_restore(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["id", "phase"]));
    let id = try_resp!(q_uint(&q, "id")).unwrap_or(0);
    let phase = try_resp!(q_uint(&q, "phase")).unwrap_or(0);
    try_resp!(restore(&app, usize::try_from(id).unwrap_or(usize::MAX)));
    if phase == 1 {
        begin_restoring(&app);
    }
    ok_empty()
}

async fn admin_clock(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["advance", "freeze"]));
    let secs = try_resp!(q_uint(&q, "advance")).unwrap_or(0);
    let freeze = try_resp!(q_uint(&q, "freeze"));
    let mut c = lock(&app.control);
    match freeze {
        None => {}
        Some(0) => c.freeze(false),
        Some(1) => c.freeze(true),
        Some(_) => return error_response(&ApiError::bad("freeze is 0 or 1")),
    }
    c.clock_offset = c
        .clock_offset
        .saturating_add(i64::try_from(secs).unwrap_or(i64::MAX));
    ok_empty()
}

async fn admin_prune(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["vault", "before", "records"]));
    let vault = try_resp!(
        q_id(&q, "vault").and_then(|v| v.ok_or_else(|| ApiError::bad("vault is required")))
    );
    let before = try_resp!(q_uint(&q, "before")).unwrap_or(0);
    let superseded = match try_resp!(q_uint(&q, "records")) {
        None | Some(0) => false,
        Some(1) => true,
        Some(_) => return error_response(&ApiError::bad("records is 0 or 1")),
    };
    try_resp!(lock(&app.domain).prune(&vault, before, superseded));
    ok_empty()
}

/// Changes limits and the ping interval of a running mock, so that tests
/// which need their own configuration also run against a shared mock
/// (`just contract <url>`). Every parameter is optional; `reset` returns to
/// the start configuration.
async fn admin_config(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    const KEYS: [&str; 10] = [
        "item_plaintext",
        "commit_records",
        "commit_bytes",
        "attachment",
        "request",
        "chunk",
        "chain_entries",
        "page",
        "vault_items",
        "ping_ms",
    ];
    let q = try_resp!(query(&ri, &KEYS));
    let mut limits = lock(&app.domain).limits().clone();
    let fields: [(&str, &mut u64); 9] = [
        ("item_plaintext", &mut limits.item_plaintext),
        ("commit_records", &mut limits.commit_records),
        ("commit_bytes", &mut limits.commit_bytes),
        ("attachment", &mut limits.attachment),
        ("request", &mut limits.request),
        ("chunk", &mut limits.chunk),
        ("chain_entries", &mut limits.chain_entries),
        ("page", &mut limits.page),
        ("vault_items", &mut limits.vault_items),
    ];
    for (key, field) in fields {
        if let Some(v) = try_resp!(q_uint(&q, key)) {
            if v == 0 {
                return error_response(&ApiError::bad(format!("{key} must be at least 1")));
            }
            *field = v;
        }
    }
    let ping = try_resp!(q_uint(&q, "ping_ms"));
    lock(&app.domain).set_limits(limits);
    if let Some(ms) = ping {
        lock(&app.control).ping_interval = Duration::from_millis(ms.max(1));
    }
    ok_empty()
}

/// Switches the rate limits of api.md §1.6 and the signing budget of §1.3
/// on or off and sets their values; clears the limiter state. Every
/// parameter is optional: `on` (0/1), `source`, `pair`, `lockout` (s),
/// `device`, `failures`, `pairs` (table size), `budget` (per minute, 0 =
/// none), `xff` (0/1: take the source from `X-Forwarded-For`).
async fn admin_rate_limits(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(
        &ri,
        &[
            "on", "source", "pair", "lockout", "device", "failures", "pairs", "budget", "xff",
        ]
    ));
    let mut cfg = lock(&app.limiter).cfg.clone();
    let flag = |k: &str| -> ApiResult<Option<bool>> {
        match q_uint(&q, k)? {
            None => Ok(None),
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            Some(_) => Err(ApiError::bad(format!("{k} is 0 or 1"))),
        }
    };
    let count = |k: &str| -> ApiResult<Option<usize>> {
        q_uint(&q, k)?
            // Defensive (ADR 0503): cannot fail where usize has 64 bits.
            .map(|n| usize::try_from(n).map_err(|_| ApiError::bad(format!("{k} is too large"))))
            .transpose()
    };
    if let Some(on) = try_resp!(flag("on")) {
        cfg.enabled = on;
    }
    if let Some(x) = try_resp!(flag("xff")) {
        cfg.trust_forwarded_for = x;
    }
    for (k, field) in [
        ("source", &mut cfg.per_source),
        ("pair", &mut cfg.per_pair),
        ("device", &mut cfg.per_device),
        ("failures", &mut cfg.failures),
        ("pairs", &mut cfg.max_pairs),
    ] {
        if let Some(n) = try_resp!(count(k)) {
            if n == 0 {
                return error_response(&ApiError::bad(format!("{k} must be at least 1")));
            }
            *field = n;
        }
    }
    if let Some(s) = try_resp!(q_uint(&q, "lockout")) {
        cfg.max_lockout = s.max(1);
    }
    if let Some(b) = try_resp!(count("budget")) {
        cfg.signing_budget = (b > 0).then_some(b);
    }
    *lock(&app.limiter) = Limiter::new(cfg);
    ok_empty()
}

/// Forgets everything: state, faults, clock, backups and subscribers. Lets a
/// shared mock (`just mock`) give every contract test a fresh server.
async fn admin_reset(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    try_resp!(query(&ri, &[]));
    reset(&app);
    ok_empty()
}

fn reset(app: &Shared) {
    let settings = Settings {
        limits: app.config.limits.clone(),
        quota_bytes: app.config.quota_bytes,
        pairing_per_hour: app.config.pairing_per_hour,
    };
    let rng = match &app.config.rng_seed {
        Some(s) => Rng::from_seed(s),
        None => match &app.config.rng_external {
            Some(x) => Rng::external(x.clone()),
            None => Rng::from_entropy(),
        },
    };
    let mut fresh = Domain::new(settings, rng);
    if let Some(v) = &app.config.client_verifier {
        fresh.set_verifier(v.clone());
    }
    *lock(&app.domain) = fresh;
    *lock(&app.control) = Control::new(app.config.ping_interval);
    *lock(&app.limiter) = Limiter::new(app.config.rate_limits.clone());
    lock(&app.subscribers).clear();
}

async fn admin_quota(State(app): State<App>, axum::Extension(ri): Ri) -> Response {
    let q = try_resp!(query(&ri, &["account", "limit"]));
    let account = try_resp!(
        q_id(&q, "account").and_then(|v| v.ok_or_else(|| ApiError::bad("account is required")))
    );
    let limit = try_resp!(q_uint(&q, "limit")).unwrap_or(0);
    try_resp!(lock(&app.domain).set_quota(&account, limit));
    ok_empty()
}

#[cfg(test)]
mod tests {
    use super::{
        Config, MAX_BLOB, MockServer, RangeError, blob_size, control_guard, is_loopback_host,
        parse_range,
    };

    #[test]
    fn blob_size_matches_the_vectors() {
        // gen_vectors.py: the largest blob is the one of a 100 MiB file.
        assert_eq!(blob_size(100 << 20), MAX_BLOB);
        assert_eq!(blob_size(0), 584);
        assert_eq!(blob_size(508), 584);
        assert_eq!(blob_size(509), 1024 + 72);
    }

    /// The seam of the fuzz targets answers like the listener: signed,
    /// with the security headers, and with the clock it was given.
    #[cfg(feature = "in-process")]
    #[tokio::test]
    async fn in_process_calls_run_the_whole_pipeline() {
        let s = super::InProcess::new(Config::default()).unwrap();
        s.freeze_clock_at(1_000);
        let call = |auth: Option<&str>, target: &str| {
            let mut b = http::Request::get(target)
                .header("host", "127.0.0.1:1")
                .header("passreach-nonce", "EREREREREREREREREREREQ");
            if let Some(a) = auth {
                b = b.header("authorization", a);
            }
            s.call(b.body(axum::body::Body::empty()).unwrap())
        };
        let before = s.snapshot();
        let ok = call(None, "/v1/server").await.unwrap();
        assert_eq!(ok.status(), 200);
        assert!(ok.headers().contains_key("passreach-server-sig"));
        assert_eq!(ok.headers()["x-content-type-options"], "nosniff");
        let refused = call(Some("PassReach AAAA"), "/v1/devices").await.unwrap();
        assert_eq!(refused.status(), 401);
        assert_eq!(s.snapshot(), before);
        s.add_invite(Some([7; 32]));
        assert_ne!(s.snapshot(), before);
        assert!(s.snapshot_round_trips());
        let again = super::InProcess::new(Config {
            initial_snapshot: Some(s.snapshot()),
            ..Config::default()
        });
        assert_eq!(again.unwrap().snapshot(), s.snapshot());
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range(None, 10), Ok(None));
        assert_eq!(parse_range(Some("bytes=2-4"), 10), Ok(Some((2, 4))));
        assert_eq!(parse_range(Some("bytes=2-"), 10), Ok(Some((2, 9))));
        assert_eq!(parse_range(Some("bytes=9-99"), 10), Ok(Some((9, 9))));
        assert_eq!(
            parse_range(Some("bytes=10-"), 10),
            Err(RangeError::Unsatisfiable)
        );
        assert_eq!(
            parse_range(Some("bytes=10-12"), 10),
            Err(RangeError::Unsatisfiable)
        );
        for bad in [
            "bytes=-3",
            "bytes=4-2",
            "bytes=1-2,4-5",
            "items=0-1",
            "bytes=+1-2",
            "bytes= 1-2",
            "bytes=",
        ] {
            assert_eq!(parse_range(Some(bad), 10), Err(RangeError::Syntax), "{bad}");
        }
    }
    use std::net::SocketAddr;

    #[test]
    fn control_guard_refuses_two_host_fields() {
        use http::header::{HOST, HeaderMap, HeaderValue};
        let uri: http::Uri = "/mock/reset".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("passreach-mock-control", HeaderValue::from_static("1"));
        h.append(HOST, HeaderValue::from_static("127.0.0.1"));
        assert!(control_guard(&h, &uri).is_ok());
        h.append(HOST, HeaderValue::from_static("127.0.0.1"));
        let (status, e) = control_guard(&h, &uri).unwrap_err();
        assert_eq!(status, http::StatusCode::BAD_REQUEST);
        assert_eq!(e.code, "BadRequest");
    }

    #[test]
    fn loopback_hosts() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:8787",
            "localhost",
            "LOCALHOST:1",
            "[::1]",
            "[::1]:8787",
        ] {
            assert!(is_loopback_host(ok), "{ok}");
        }
        for bad in [
            "",
            "evil.example",
            "evil.example:8787",
            "127.0.0.1.evil.example",
            "localhost.evil.example:80",
            "10.0.0.1:8787",
            "[::2]:8787",
            "[::1]x",
            "127.0.0.1:",
            "127.0.0.1:80a",
            "0.0.0.0:8787",
        ] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn non_loopback_listen_is_refused_unless_allowed() {
        let config = Config {
            listen: SocketAddr::from(([0, 0, 0, 0], 0)),
            ..Config::default()
        };
        let err = MockServer::start(config.clone())
            .await
            .err()
            .expect("refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let server = MockServer::start(Config {
            allow_non_loopback: true,
            ..config
        })
        .await
        .expect("allowed explicitly");
        server.stop().await;
    }

    #[test]
    fn access_log_hides_identifiers_and_queries() {
        use super::{access_line, log_path};
        assert_eq!(log_path("/v1/health"), "/v1/health");
        assert_eq!(
            log_path("/v1/auth/identity-challenge"),
            "/v1/auth/identity-challenge"
        );
        assert_eq!(
            log_path("/v1/pairing/AbCdEfGhIjKlMnOpQrStUv/hello"),
            "/v1/pairing/{id}/hello"
        );
        assert_eq!(
            log_path("/v1/vaults/0a1b/commits"),
            "/v1/vaults/{id}/commits"
        );
        assert_eq!(log_path(&"/x".repeat(150)), "{long}");
        let line = access_line(
            &http::Method::POST,
            "/v1/pairing/{id}/hello",
            200,
            std::time::Duration::from_millis(3),
            "127.0.0.1",
        );
        assert!(line.contains(
            "event=request method=POST path=/v1/pairing/{id}/hello status=200 ms=3 source=127.0.0.1"
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn graceful_stop_closes_idle_connections_and_the_listener() {
        use std::io::{Read, Write};
        let server = MockServer::start(Config::default()).await.expect("start");
        let addr = server.addr();
        // One keep-alive connection that already finished a request (idle).
        let mut idle = std::net::TcpStream::connect(addr).expect("connect");
        idle.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("timeout");
        idle.write_all(b"GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n")
            .expect("write");
        // Read the response head (the signature header is long).
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = idle.read(&mut buf).expect("response");
            assert!(n > 0, "connection closed early");
            got.extend_from_slice(&buf[..n]);
        }
        assert!(got.starts_with(b"HTTP/1.1 "));
        let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
        for h in [
            "cache-control: no-store",
            "x-content-type-options: nosniff",
            "referrer-policy: no-referrer",
            "x-frame-options: deny",
            "content-security-policy: default-src 'none'",
        ] {
            assert!(head.contains(h), "security header {h} missing");
        }
        let started = std::time::Instant::now();
        server.stop_gracefully().await;
        assert!(
            started.elapsed() < super::SHUTDOWN_GRACE,
            "an idle connection does not hold the shutdown"
        );
        // The server closed the idle connection, and nothing listens.
        let mut rest = Vec::new();
        assert!(idle.read_to_end(&mut rest).is_ok(), "closed, not timed out");
        assert!(std::net::TcpStream::connect(addr).is_err());
    }

    fn short_limits() -> super::ConnLimits {
        let ms = std::time::Duration::from_millis;
        super::ConnLimits {
            connections: 4,
            first_head: ms(300),
            idle: ms(600),
            body_pause: ms(300),
            body_total: ms(1000),
            ..super::ConnLimits::default()
        }
    }

    /// Connections that say nothing, stop in a request head, stop in a body
    /// or send it drop by drop are closed, and until then they only delay
    /// others: there are more of them than the server takes at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn silent_and_slow_connections_are_closed() {
        use std::io::{Read, Write};
        let server = MockServer::start(Config {
            conn: short_limits(),
            ..Config::default()
        })
        .await
        .expect("start");
        let addr = server.addr();
        let connect = |head: &str| {
            let mut c = std::net::TcpStream::connect(addr).expect("connect");
            c.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .expect("timeout");
            c.write_all(head.as_bytes()).expect("write");
            c
        };
        let body = "POST /v1/accounts HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nabc";
        let started = std::time::Instant::now();
        let mut open: Vec<_> = (0..6).map(|_| connect("")).collect();
        open.push(connect("GET /v1/health HT"));
        open.push(connect(body));
        let mut dripping = connect(body);
        let drip = std::thread::spawn(move || {
            while dripping.write_all(b"x").is_ok() {
                std::thread::sleep(std::time::Duration::from_millis(100));
                assert!(started.elapsed() < std::time::Duration::from_secs(20));
            }
        });
        let mut good = connect("GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let mut got = Vec::new();
        good.read_to_end(&mut got).expect("served in the end");
        assert!(got.starts_with(b"HTTP/1.1 "));
        for mut c in open {
            let mut rest = Vec::new();
            // Closed: an end or a reset, but no timeout.
            if let Err(e) = c.read_to_end(&mut rest) {
                assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
            }
            assert!(!rest.starts_with(b"HTTP/1.1 200"));
        }
        drip.join().expect("the dripping connection ends");
        server.stop().await;
    }

    /// Large bodies are held only within the budget; a small one always
    /// passes, and the budget is free again afterwards.
    #[test]
    fn body_budget() {
        use super::{BODY_FREE, BodyPool, BodyShare};
        let pool = BodyPool {
            used: 0.into(),
            max: 100_000,
        };
        let mut a = BodyShare {
            pool: &pool,
            held: 0,
        };
        let mut b = BodyShare {
            pool: &pool,
            held: 0,
        };
        assert!(a.cover(BODY_FREE + 60_000));
        assert!(b.cover(BODY_FREE + 40_000));
        assert!(!b.cover(BODY_FREE + 40_001));
        let mut c = BodyShare {
            pool: &pool,
            held: 0,
        };
        assert!(c.cover(BODY_FREE));
        drop(a);
        assert!(b.cover(BODY_FREE + 100_000));
        drop(b);
        assert_eq!(pool.used.load(std::sync::atomic::Ordering::Acquire), 0);
    }

    #[test]
    fn source_behind_a_proxy() {
        use super::request_source;
        let mut h = http::HeaderMap::new();
        let local: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let remote: SocketAddr = "192.0.2.9:5000".parse().unwrap();
        let at = |h: &http::HeaderMap, trust, peer| request_source(trust, h, Some(peer)).unwrap();
        assert_eq!(at(&h, true, local), "127.0.0.1");
        h.append("x-forwarded-for", "198.51.100.1".parse().unwrap());
        h.append(
            "x-forwarded-for",
            "198.51.100.2, 2001:db8::1".parse().unwrap(),
        );
        assert_eq!(at(&h, true, local), "2001:db8::1");
        assert_eq!(at(&h, false, local), "127.0.0.1");
        assert_eq!(at(&h, true, remote), "192.0.2.9");
        h.append("x-forwarded-for", "someone".parse().unwrap());
        assert_eq!(at(&h, true, local), "127.0.0.1");
    }
}
