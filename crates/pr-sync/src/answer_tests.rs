// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What a server signature covers (`spec/api.md` §1.3), one part at a time:
//! every test fails when the one check it names is missing. The answers are
//! signed by the right key and differ in this one part, as they would if
//! somebody in between passed on the answer to another request.

use alloc::sync::Arc;
use core::future::Future;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use pr_crypto::labels::{COMMIT, SERVER_RESPONSE, SignatureLabel};
use pr_crypto::{SigningKey, h};
use pr_format::{
    ErrorBody, HttpMethod, Id16, ServerInfoResponse, ServerLimits, ServerResponseSigInput, Wire,
};

use crate::{
    Api, ByteStream, Done, EventHint, Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture,
    b64url, b64url_decode,
};

/// What the server does with one request: the answer, and what it signs.
struct Plan {
    status: u16,
    body: Vec<u8>,
    /// Changes what is signed; the default signs what is true.
    sign: fn(&mut ServerResponseSigInput),
    label: SignatureLabel,
    signed: bool,
}

impl Plan {
    fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            sign: |_| (),
            label: SERVER_RESPONSE,
            signed: true,
        }
    }
    fn signing(mut self, sign: fn(&mut ServerResponseSigInput)) -> Self {
        self.sign = sign;
        self
    }
    fn unsigned(mut self) -> Self {
        self.signed = false;
        self
    }
}

type Script = Box<dyn FnMut(&str) -> Plan + Send>;

struct Server {
    key: SigningKey,
    script: Mutex<Script>,
    /// Given instead of an answer of its own (a recorded one).
    replay: Mutex<Option<HttpResp>>,
    sent: Mutex<Vec<HttpResp>>,
}

fn nonce_of(req: &HttpReq) -> [u8; 16] {
    let of = |(k, v): &(String, String)| (k == "passreach-nonce").then(|| b64url_decode(v));
    let nonce = req.headers.iter().find_map(of).flatten().unwrap();
    nonce.try_into().unwrap()
}

impl Server {
    fn answer(&self, req: &HttpReq) -> HttpResp {
        let target = req.url.trim_start_matches("http://srv").to_owned();
        let nonce = nonce_of(req);
        let method = match req.method {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            other => panic!("{other}"),
        };
        let request_body_hash = h(&req.body);
        if let Some(old) = self.replay.lock().unwrap().clone() {
            return old;
        }
        let plan = (self.script.lock().unwrap())(&target);
        let mut input = ServerResponseSigInput {
            method,
            target,
            request_body_hash,
            status: u64::from(plan.status),
            response_body_hash: h(&plan.body),
            nonce,
        };
        (plan.sign)(&mut input);
        let sig = self.key.sign(plan.label, &input.encode().unwrap()).unwrap();
        let resp = HttpResp {
            status: plan.status,
            body: plan.body,
            server_sig: plan.signed.then(|| b64url(&sig)),
        };
        self.sent.lock().unwrap().push(resp.clone());
        resp
    }
}

struct Parts(Vec<Vec<u8>>);
impl ByteStream for Parts {
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
        let part = (!self.0.is_empty()).then(|| Ok(self.0.remove(0)));
        Box::pin(async { part })
    }
}

impl Http for Server {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        let resp = self.answer(&req);
        Box::pin(async { Ok(resp) })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        let r = self.answer(&req);
        let parts = r.body.chunks(1000).map(<[u8]>::to_vec).collect();
        Box::pin(async move {
            Ok(HttpStream {
                status: r.status,
                server_sig: r.server_sig,
                body: Box::new(Parts(parts)),
            })
        })
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the server answers at once"),
    }
}

fn info(server_id: [u8; 32], key: &SigningKey) -> Vec<u8> {
    ServerInfoResponse {
        server_id,
        srv_sig_pub: key.verifying_key().as_bytes()[..].try_into().unwrap(),
        version: "test".into(),
        min_client: "0".into(),
        capabilities: vec![],
        limits: ServerLimits {
            max_item_plaintext_bytes: 1,
            max_commit_records: 1,
            max_commit_bytes: 1,
            max_attachment_bytes: 1,
            max_request_bytes: 1,
            blob_chunk_bytes: 1,
            max_chain_entries: 1,
            max_page_entries: 1,
        },
    }
    .encode()
    .unwrap()
}

fn error(code: &str) -> Vec<u8> {
    ErrorBody {
        code: code.into(),
        detail: None,
    }
    .encode()
    .unwrap()
}

fn serve(key: SigningKey, script: impl FnMut(&str) -> Plan + Send + 'static) -> Arc<Server> {
    Arc::new(Server {
        key,
        script: Mutex::new(Box::new(script)),
        replay: Mutex::default(),
        sent: Mutex::default(),
    })
}

/// An honest `GET /v1/server`, and `plan` for everything else.
fn server(mut plan: impl FnMut() -> Plan + Send + 'static) -> (Api, Arc<Server>) {
    let key = SigningKey::generate().unwrap();
    let id = h(key.verifying_key().as_bytes());
    let about = info(id, &key);
    let srv = serve(key, move |target| match target {
        "/v1/server" => Plan::new(200, about.clone()),
        _ => plan(),
    });
    (Api::new("http://srv", srv.clone(), id), srv)
}

/// Why an answer was thrown away.
fn refused<T: core::fmt::Debug>(r: Result<T, SyncError>) -> &'static str {
    match r {
        Err(SyncError::ServerIdentityMismatch { detail, .. }) => detail,
        other => panic!("accepted: {other:?}"),
    }
}
const BAD: &str = "invalid response signature";

fn api_error(status: u16, code: &str) -> SyncError {
    SyncError::Api {
        status,
        code: code.into(),
    }
}

/// `PUT` with a body whose answer is empty: the status alone says that the
/// server stored it, so everything else must be in the signature.
fn put(api: &Api, body: &[u8]) -> Result<Done, SyncError> {
    block_on(api.call("PUT", "/v1/x", Some(body.to_vec())))
}

#[test]
fn an_answer_counts_for_its_own_request_only() {
    let (api, _) = server(|| Plan::new(200, vec![]));
    assert_eq!(put(&api, b"mine"), Ok(Done));
    type Change = fn(&mut ServerResponseSigInput);
    let parts: [(&str, Change); 6] = [
        ("method", |i| i.method = HttpMethod::Post),
        ("target", |i| i.target = "/v1/y".into()),
        ("request body", |i| i.request_body_hash = h(b"other")),
        ("status", |i| i.status = 201),
        ("answer body", |i| i.response_body_hash = h(b"other")),
        ("nonce", |i| i.nonce[15] ^= 1),
    ];
    for (part, change) in parts {
        let (api, _) = server(move || Plan::new(200, vec![]).signing(change));
        assert_eq!(refused(put(&api, b"mine")), BAD, "{part}");
    }
}

/// The query is part of the target: a page of another position is not the
/// one asked for.
#[test]
fn an_answer_to_another_query_is_refused() {
    let (api, _) = server(|| Plan::new(200, vec![]).signing(|i| i.target = "/v1/x?after=1".into()));
    let r = block_on(api.call::<Done>("GET", "/v1/x?after=2", None));
    assert_eq!(refused(r), BAD);
}

/// The server's key signs other things too; none of them is an answer.
#[test]
fn a_signature_for_another_purpose_is_refused() {
    let (api, _) = server(|| Plan {
        label: COMMIT,
        ..Plan::new(200, vec![])
    });
    assert_eq!(refused(put(&api, b"mine")), BAD);
}

/// Each request has a nonce of its own, so an answer recorded earlier does
/// not count for the same request made again.
#[test]
fn a_recorded_answer_does_not_count_again() {
    let (api, srv) = server(|| Plan::new(200, vec![]));
    assert_eq!(put(&api, b"mine"), Ok(Done));
    let old = srv.sent.lock().unwrap().last().cloned();
    *srv.replay.lock().unwrap() = old;
    assert_eq!(refused(put(&api, b"mine")), BAD);

    let (api, srv) = server(|| Plan::new(401, error("Unauthorized")));
    api.set_token([1; 32]);
    block_on(api.server_info()).unwrap();
    let first = block_on(api.wait_change());
    assert_eq!(first, Err(api_error(401, "Unauthorized")));
    let old = srv.sent.lock().unwrap().last().cloned();
    *srv.replay.lock().unwrap() = old;
    assert_eq!(refused(block_on(api.wait_change())), BAD);
}

/// First contact: the key must hash to the pinned id, and the answer must
/// name that id. Whoever answers can sign with a key of their own.
#[test]
fn the_first_answer_must_prove_the_pinned_server() {
    let wrong = "srv_sig_pub does not match the pinned server_id";
    let pinned = h(SigningKey::generate().unwrap().verifying_key().as_bytes());
    // The pinned id with another key; and the right key under another id.
    for right_key in [false, true] {
        let key = SigningKey::generate().unwrap();
        let own = h(key.verifying_key().as_bytes());
        let (id, named) = if right_key {
            (own, pinned)
        } else {
            (pinned, pinned)
        };
        let body = info(named, &key);
        let srv = serve(key, move |_| Plan::new(200, body.clone()));
        let api = Api::new("http://srv", srv, id);
        assert_eq!(refused(block_on(api.server_info())), wrong);
        // And nothing was learned from it.
        assert_eq!(refused(put(&api, b"mine")), wrong);
    }
}

/// The key comes from a successful `GET /v1/server`, from nothing else.
#[test]
fn an_error_answer_does_not_introduce_the_key() {
    let key = SigningKey::generate().unwrap();
    let id = h(key.verifying_key().as_bytes());
    let body = info(id, &key);
    let srv = serve(key, move |_| Plan::new(404, body.clone()));
    let api = Api::new("http://srv", srv, id);
    let unknown = "server key not yet verified";
    assert_eq!(refused(block_on(api.server_info())), unknown);
    // The event stream does not ask for the key itself.
    api.set_token([1; 32]);
    assert_eq!(refused(block_on(api.wait_change())), unknown);
    // Nor does a success of something else introduce it.
    let key = SigningKey::generate().unwrap();
    let id = h(key.verifying_key().as_bytes());
    let body = info(id, &key);
    let api = Api::new(
        "http://srv",
        serve(key, move |_| Plan::new(202, body.clone())),
        id,
    );
    api.set_token([1; 32]);
    assert_eq!(refused(block_on(api.wait_change())), unknown);
}

/// Only the content of a blob comes without a signature (its hash is in the
/// item): `200` and `206` of a download. An error of one is an answer like
/// any other, and no other request gets the exception.
#[test]
fn only_the_content_of_a_blob_comes_unsigned() {
    let id: Id16 = [3; 16];
    for status in [200, 206] {
        let (api, _) = server(move || Plan::new(status, b"sealed".to_vec()).unsigned());
        api.set_token([1; 32]);
        assert_eq!(
            block_on(api.blob_get(&id, None)),
            Ok(b"sealed".to_vec()),
            "{status}"
        );
        assert_eq!(refused(put(&api, b"mine")), "unsigned response");
        let r = block_on(api.call::<Done>("GET", "/v1/blobs/x", None));
        assert_eq!(refused(r), "unsigned response");
    }
    for status in [201, 204, 304, 404, 410] {
        let (api, _) = server(move || Plan::new(status, error("NotFound")).unsigned());
        api.set_token([1; 32]);
        let r = block_on(api.blob_get(&id, None));
        assert_eq!(refused(r), "unsigned response", "{status}");
    }
    let (api, _) = server(|| Plan::new(404, error("NotFound")));
    api.set_token([1; 32]);
    assert_eq!(
        block_on(api.blob_get(&id, None)),
        Err(api_error(404, "NotFound"))
    );
}

/// The event stream (`spec/api.md` §2.9): a `200` is unsigned and only a
/// hint; every other answer is signed for this very request.
#[test]
fn an_event_stream_that_is_refused_says_so_signed() {
    let ask = |plan: fn() -> Plan| {
        let (api, _) = server(plan);
        api.set_token([1; 32]);
        block_on(api.server_info()).unwrap();
        block_on(api.wait_change())
    };
    let hint = ask(|| Plan::new(200, b"event: vault\ndata: {}\n\n".to_vec()).unsigned());
    assert_eq!(hint, Ok(Some(EventHint::Vault)));
    // Else anybody in between could end the session or hold the client off.
    for plan in [
        (|| Plan::new(401, error("Unauthorized")).unsigned()) as fn() -> Plan,
        || Plan::new(429, error("RateLimited")).unsigned(),
        || Plan::new(204, vec![]).unsigned(),
    ] {
        assert_eq!(refused(ask(plan)), "unsigned response");
    }
    // The session is part of the request: no unsigned "try later" either.
    let r = ask(|| Plan::new(503, vec![]).unsigned());
    assert_eq!(refused(r), crate::UNSIGNED_GATEWAY);
    let other =
        ask(|| Plan::new(401, error("Unauthorized")).signing(|i| i.target = "/v1/account".into()));
    assert_eq!(refused(other), BAD);
    let signed = ask(|| Plan::new(401, error("Unauthorized")));
    assert_eq!(signed, Err(api_error(401, "Unauthorized")));
}

/// Neither a refusal without end nor a message without end fills the memory.
#[test]
fn an_event_stream_is_read_within_limits() {
    for (status, signed) in [(200, false), (401, true)] {
        let (api, _) = server(move || Plan {
            signed,
            ..Plan::new(status, vec![b'x'; 200 * 1024])
        });
        api.set_token([1; 32]);
        block_on(api.server_info()).unwrap();
        let r = block_on(api.wait_change());
        assert!(matches!(r, Err(SyncError::Decode(_))), "{status}: {r:?}");
    }
}

/// The error code comes from the signed body; only a gateway's statuses are
/// told apart without one.
#[test]
fn other_unsigned_errors_are_no_gateway_errors() {
    for (status, detail) in [
        (500, "unsigned response"),
        (501, "unsigned response"),
        (502, crate::UNSIGNED_GATEWAY),
        (504, crate::UNSIGNED_GATEWAY),
        (505, "unsigned response"),
    ] {
        let (api, _) = server(move || Plan::new(status, vec![]).unsigned());
        assert_eq!(refused(put(&api, b"mine")), detail, "{status}");
    }
}
