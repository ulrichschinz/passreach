// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The layer between client and server.

use core::convert::Infallible;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, b64url_decode};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::ServerKey;

/// Exchanges kept in the [`History`].
const HISTORY: usize = 4096;

/// One request of the client.
#[derive(Clone, Debug)]
pub struct Request {
    /// `GET`, `POST`, `PUT` or `DELETE`.
    pub method: &'static str,
    /// Path and query, as signed.
    pub target: String,
    /// The body.
    pub body: Vec<u8>,
    /// The request nonce (zero if missing or malformed).
    pub nonce: [u8; 16],
}

impl Request {
    /// The path without the query.
    #[must_use]
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// Whether this is `method` on a path that starts with `prefix` and
    /// ends with `suffix`.
    #[must_use]
    pub fn is(&self, method: &str, prefix: &str, suffix: &str) -> bool {
        self.method == method && self.path().starts_with(prefix) && self.path().ends_with(suffix)
    }
}

/// How an answer is signed.
#[derive(Clone, Debug)]
pub enum Sign {
    /// Correctly, with the server's own key.
    Server,
    /// The header as given (the genuine server's, or none).
    Header(Option<String>),
    /// Correctly formed, but by another key.
    OtherKey(Arc<ServerKey>),
    /// By the server's key over another request nonce (a replay).
    OtherNonce,
    /// By the server's key over the zero nonce, as a genuine server signs
    /// the refusal of a request without a usable nonce (`spec/api.md` §1.3).
    /// Only with status 400, 429 or 503; the format has no other such
    /// signature, and the answer then carries none.
    ZeroNonce,
    /// By the server's key over another status.
    OtherStatus,
    /// By the server's key over the body without its last byte.
    OtherBody,
}

/// An answer to the client.
#[derive(Clone, Debug)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// Body.
    pub body: Vec<u8>,
    /// Signature.
    pub sign: Sign,
    /// Zero bytes sent after `body` (not covered by the signature).
    pub flood: u64,
    /// Announce one more byte than is ever sent.
    pub stall: bool,
    /// Close the connection instead of answering.
    pub hang_up: bool,
}

impl Reply {
    /// An answer signed by the server's key.
    #[must_use]
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            sign: Sign::Server,
            flood: 0,
            stall: false,
            hang_up: false,
        }
    }
}

/// One exchange the server saw, as the genuine server answered it.
#[derive(Clone, Debug)]
pub struct Recorded {
    /// The request.
    pub request: Request,
    /// Status of the genuine answer.
    pub status: u16,
    /// Body of the genuine answer.
    pub body: Vec<u8>,
}

/// What the server remembers, oldest first.
#[derive(Debug, Default)]
pub struct History(VecDeque<Recorded>);

impl History {
    /// The exchanges, oldest first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Recorded> {
        self.0.iter()
    }

    fn push(&mut self, r: Recorded) {
        if self.0.len() == HISTORY {
            self.0.pop_front();
        }
        self.0.push_back(r);
    }
}

/// A switchable attack. `Some` replaces the answer; `None` leaves the
/// exchange alone.
pub trait Attack: Send + Sync {
    /// Answers instead of the genuine server, which never sees the request.
    fn before(&self, req: &Request, history: &History) -> Option<Reply> {
        let _ = (req, history);
        None
    }

    /// Replaces the genuine answer `reply`.
    fn after(&self, req: &Request, reply: &Reply, history: &History) -> Option<Reply> {
        let _ = (req, reply, history);
        None
    }
}

struct State {
    upstream: String,
    key: ServerKey,
    http: HyperHttp,
    attack: Mutex<Option<Arc<dyn Attack>>>,
    fired: AtomicU64,
    flooded: Arc<AtomicU64>,
    history: Mutex<History>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The running attack server. Stops when dropped.
pub struct EvilServer {
    state: Arc<State>,
    addr: SocketAddr,
    accept: JoinHandle<()>,
}

impl core::fmt::Debug for EvilServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EvilServer")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl Drop for EvilServer {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl EvilServer {
    /// Listens on `listen` (port 0: any free port) in front of the
    /// `passreachd` at `upstream` (`http://127.0.0.1:PORT`), whose key is
    /// `key`. No attack is switched on.
    ///
    /// # Errors
    /// A listen address that is not loopback or not free.
    pub async fn start(listen: SocketAddr, upstream: &str, key: ServerKey) -> Result<Self, String> {
        if !listen.ip().is_loopback() {
            return Err(format!("{listen}: the attack server is loopback only"));
        }
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|e| format!("{listen}: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let state = Arc::new(State {
            upstream: upstream.trim_end_matches('/').to_owned(),
            key,
            http: HyperHttp::new(),
            attack: Mutex::new(None),
            fired: AtomicU64::new(0),
            flooded: Arc::new(AtomicU64::new(0)),
            history: Mutex::new(History::default()),
        });
        let shared = state.clone();
        let accept = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = shared.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |r| {
                        let state = state.clone();
                        async move { state.handle(r).await }
                    });
                    // An error here is the client (or an attack) closing
                    // the connection.
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Ok(Self {
            state,
            addr,
            accept,
        })
    }

    /// `http://127.0.0.1:PORT`.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The genuine server's id, which clients pin.
    #[must_use]
    pub fn server_id(&self) -> [u8; 32] {
        self.state.key.server_id()
    }

    /// Switches `attack` on (instead of the current one) and resets
    /// [`EvilServer::fired`].
    pub fn attack(&self, attack: Arc<dyn Attack>) {
        *lock(&self.state.attack) = Some(attack);
        self.state.fired.store(0, Ordering::SeqCst);
        self.state.flooded.store(0, Ordering::SeqCst);
    }

    /// Switches the attack off: a plain proxy again.
    pub fn honest(&self) {
        *lock(&self.state.attack) = None;
    }

    /// How many answers the current (or last) attack replaced. A test
    /// whose attack never fired proves nothing.
    #[must_use]
    pub fn fired(&self) -> u64 {
        self.state.fired.load(Ordering::SeqCst)
    }

    /// How many bytes of [`Reply::flood`] a client took.
    #[must_use]
    pub fn flooded(&self) -> u64 {
        self.state.flooded.load(Ordering::SeqCst)
    }

    /// The exchanges so far with the genuine answers, oldest first.
    /// Requests an attack answered itself are not in it.
    #[must_use]
    pub fn history(&self) -> Vec<Recorded> {
        lock(&self.state.history).iter().cloned().collect()
    }
}

impl State {
    async fn handle(
        &self,
        req: hyper::Request<Incoming>,
    ) -> Result<http::Response<ReplyBody>, HungUp> {
        let method = match req.method().as_str() {
            "GET" => "GET",
            "POST" => "POST",
            "PUT" => "PUT",
            "DELETE" => "DELETE",
            _ => return Err(HungUp),
        };
        let target = req
            .uri()
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .filter(|(k, _)| {
                matches!(
                    k.as_str(),
                    "passreach-nonce" | "authorization" | "content-type" | "range" | "accept"
                )
            })
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let nonce = headers
            .iter()
            .find(|(k, _)| k == "passreach-nonce")
            .and_then(|(_, v)| b64url_decode(v))
            .and_then(|n| n.try_into().ok())
            .unwrap_or([0; 16]);
        let body = req
            .into_body()
            .collect()
            .await
            .map_err(|_| HungUp)?
            .to_bytes()
            .to_vec();
        let req = Request {
            method,
            target,
            body,
            nonce,
        };
        let attack = lock(&self.attack).clone();
        let instead = attack
            .as_ref()
            .and_then(|a| a.before(&req, &lock(&self.history)));
        if let Some(reply) = instead {
            self.fired.fetch_add(1, Ordering::SeqCst);
            return self.answer(&req, reply);
        }
        if req.path() == "/v1/events" {
            // Hints only, never trusted, and endless: not proxied.
            return self.answer(&req, Reply::new(404, Vec::new()));
        }
        let genuine = self
            .http
            .send(HttpReq {
                method,
                url: format!("{}{}", self.upstream, req.target),
                headers,
                body: req.body.clone(),
                // The genuine server is trusted here.
                max_answer: usize::MAX,
            })
            .await
            .map_err(|_| HungUp)?;
        let mut reply = Reply::new(genuine.status, genuine.body);
        reply.sign = Sign::Header(genuine.server_sig);
        let replaced = attack
            .as_ref()
            .and_then(|a| a.after(&req, &reply, &lock(&self.history)));
        lock(&self.history).push(Recorded {
            request: req.clone(),
            status: reply.status,
            body: reply.body.clone(),
        });
        if let Some(r) = replaced {
            self.fired.fetch_add(1, Ordering::SeqCst);
            reply = r;
        }
        self.answer(&req, reply)
    }

    fn answer(&self, req: &Request, reply: Reply) -> Result<http::Response<ReplyBody>, HungUp> {
        if reply.hang_up {
            return Err(HungUp);
        }
        let mut other_nonce = req.nonce;
        other_nonce[0] ^= 1;
        let body = &reply.body[..];
        let sig = match &reply.sign {
            Sign::Server => self.key.sign(req, req.nonce, reply.status, body),
            Sign::Header(h) => h.clone(),
            Sign::OtherKey(k) => k.sign(req, req.nonce, reply.status, body),
            Sign::OtherNonce => self.key.sign(req, other_nonce, reply.status, body),
            Sign::ZeroNonce => self.key.sign(req, [0; 16], reply.status, body),
            Sign::OtherStatus => self.key.sign(req, req.nonce, reply.status ^ 1, body),
            Sign::OtherBody => {
                let short = body.split_last().map_or(body, |(_, b)| b);
                self.key.sign(req, req.nonce, reply.status, short)
            }
        };
        let mut b = http::Response::builder()
            .status(reply.status)
            .header("content-type", "application/cbor");
        if let Some(s) = sig {
            b = b.header("passreach-server-sig", s);
        }
        b.body(ReplyBody {
            first: Some(Bytes::from(reply.body)),
            flood: reply.flood,
            stall: reply.stall,
            sent: self.flooded.clone(),
        })
        .map_err(|_| HungUp)
    }
}

/// Makes hyper close the connection without an answer.
#[derive(Debug)]
struct HungUp;

impl core::fmt::Display for HungUp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("hung up")
    }
}

impl std::error::Error for HungUp {}

/// The body, then `flood` zero bytes, made as the client takes them, then
/// silence if `stall`.
struct ReplyBody {
    first: Option<Bytes>,
    flood: u64,
    stall: bool,
    sent: Arc<AtomicU64>,
}

static CHUNK: [u8; 64 * 1024] = [0; 64 * 1024];

impl Body for ReplyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(b) = self.first.take()
            && !b.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        if self.flood == 0 {
            // Without a waker: hyper drops the body with the connection.
            return if self.stall {
                Poll::Pending
            } else {
                Poll::Ready(None)
            };
        }
        let n = self.flood.min(CHUNK.len() as u64);
        self.flood -= n;
        self.sent.fetch_add(n, Ordering::SeqCst);
        let chunk = CHUNK.get(..n as usize).unwrap_or(&CHUNK);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(chunk)))))
    }

    fn is_end_stream(&self) -> bool {
        self.first.as_ref().is_none_or(Bytes::is_empty) && self.flood == 0 && !self.stall
    }

    fn size_hint(&self) -> SizeHint {
        let first = self.first.as_ref().map_or(0, Bytes::len) as u64;
        SizeHint::with_exact(first + self.flood + u64::from(self.stall))
    }
}
