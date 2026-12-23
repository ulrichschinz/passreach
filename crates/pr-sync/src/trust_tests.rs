// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Tests of the response-signature check (`spec/api.md` §1.3, ADR 0691).

use alloc::sync::Arc;
use core::future::Future;
use core::task::{Context, Poll, Waker};
use std::sync::Mutex;

use pr_crypto::SigningKey;
use pr_crypto::labels::SERVER_RESPONSE;
use pr_format::{
    ErrorBody, HttpMethod, ServerInfoResponse, ServerLimits, ServerResponseSigInput, Wire,
};

use crate::{Api, Done, Http, HttpReq, HttpResp, SyncError, SyncFuture, b64url, b64url_decode};

/// How the fake server misbehaves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    None,
    TamperBody,
    WrongNonce,
    WrongStatus,
    NoHeader,
    GarbageHeader,
    OtherKeySigns,
    Unsigned503,
    Unsigned429,
    RateLimited,
}

struct FakeServer {
    key: SigningKey,
    other: SigningKey,
    fault: Mutex<Fault>,
    asked: Mutex<Vec<String>>,
}

impl FakeServer {
    fn info(&self) -> Vec<u8> {
        let public = self.key.verifying_key().as_bytes().to_vec();
        ServerInfoResponse {
            server_id: pr_crypto::h(&public),
            srv_sig_pub: public.as_slice().try_into().unwrap(),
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
}

impl Http for FakeServer {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        let fault = *self.fault.lock().unwrap();
        let target = req.url.trim_start_matches("http://srv").to_owned();
        self.asked.lock().unwrap().push(target.clone());
        let (status, body) = if fault == Fault::RateLimited {
            let e = ErrorBody {
                code: "RateLimited".into(),
                detail: None,
            };
            (429u16, e.encode().unwrap())
        } else if target == "/v1/server" {
            (200u16, self.info())
        } else {
            let e = ErrorBody {
                code: "NotFound".into(),
                detail: None,
            };
            (404u16, e.encode().unwrap())
        };
        let nonce_hdr = req
            .headers
            .iter()
            .find(|(k, _)| k == "passreach-nonce")
            .map(|(_, v)| v.clone())
            .unwrap();
        let mut nonce: [u8; 16] = b64url_decode(&nonce_hdr).unwrap().try_into().unwrap();
        if fault == Fault::WrongNonce {
            nonce[0] ^= 1;
        }
        let signed_status = if fault == Fault::WrongStatus {
            status + 1
        } else {
            status
        };
        let input = ServerResponseSigInput {
            method: HttpMethod::Get,
            target: target.clone(),
            request_body_hash: pr_crypto::h(&req.body),
            status: u64::from(signed_status),
            response_body_hash: pr_crypto::h(&body),
            nonce,
        }
        .encode()
        .unwrap();
        let signer = if fault == Fault::OtherKeySigns {
            &self.other
        } else {
            &self.key
        };
        let sig = signer.sign(SERVER_RESPONSE, &input).unwrap();
        let mut body = body;
        if fault == Fault::TamperBody {
            let last = body.len() - 1;
            body[last] ^= 1;
        }
        let server_sig = match fault {
            Fault::NoHeader => None,
            Fault::GarbageHeader => Some("not*base64".to_owned()),
            Fault::Unsigned503 => {
                return Box::pin(async {
                    Ok(HttpResp {
                        status: 503,
                        body: b"ignored".to_vec(),
                        server_sig: None,
                    })
                });
            }
            Fault::Unsigned429 => {
                return Box::pin(async {
                    Ok(HttpResp {
                        status: 429,
                        body: b"ignored".to_vec(),
                        server_sig: None,
                    })
                });
            }
            _ => Some(b64url(&sig)),
        };
        Box::pin(async move {
            Ok(HttpResp {
                status,
                body,
                server_sig,
            })
        })
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("fake transport is synchronous"),
    }
}

fn setup(fault: Fault) -> (Api, Arc<FakeServer>, [u8; 32]) {
    let srv = Arc::new(FakeServer {
        key: SigningKey::generate().unwrap(),
        other: SigningKey::generate().unwrap(),
        fault: Mutex::new(fault),
        asked: Mutex::default(),
    });
    let id = pr_crypto::h(srv.key.verifying_key().as_bytes());
    (Api::new("http://srv", srv.clone(), id), srv, id)
}

fn is_mismatch(r: Result<impl core::fmt::Debug, SyncError>) -> bool {
    matches!(r, Err(SyncError::ServerIdentityMismatch { .. }))
}

#[test]
fn valid_signatures_are_accepted() {
    let (api, _, id) = setup(Fault::None);
    let info = block_on(api.server_info()).unwrap();
    assert_eq!(info.server_id, id);
    // With the key learned, a signed error is a normal API error.
    let r = block_on(api.call::<Done>("GET", "/v1/other", None));
    assert_eq!(
        r,
        Err(SyncError::Api {
            status: 404,
            code: "NotFound".into()
        })
    );
}

#[test]
fn faults_on_first_contact_fail_closed() {
    for fault in [
        Fault::TamperBody,
        Fault::WrongNonce,
        Fault::WrongStatus,
        Fault::NoHeader,
        Fault::GarbageHeader,
        Fault::OtherKeySigns,
    ] {
        let (api, _, _) = setup(fault);
        assert!(is_mismatch(block_on(api.server_info())), "{fault:?}");
    }
}

#[test]
fn faults_after_pinning_fail_closed() {
    for fault in [
        Fault::TamperBody,
        Fault::WrongNonce,
        Fault::WrongStatus,
        Fault::NoHeader,
        Fault::GarbageHeader,
        Fault::OtherKeySigns,
    ] {
        let (api, srv, _) = setup(Fault::None);
        block_on(api.server_info()).unwrap();
        *srv.fault.lock().unwrap() = fault;
        assert!(
            is_mismatch(block_on(api.call::<Done>("GET", "/v1/other", None))),
            "{fault:?}"
        );
        assert!(is_mismatch(block_on(api.server_info())), "{fault:?}");
    }
}

#[test]
fn other_server_identity_is_refused() {
    // The client pinned a different server_id than the server presents.
    let (_, srv, _) = setup(Fault::None);
    let api = Api::new("http://srv", srv, [7u8; 32]);
    assert!(is_mismatch(block_on(api.server_info())));
}

/// A request before the key is known fetches and checks the key first (a
/// client that started offline, M2); without a valid key it is refused.
#[test]
fn the_key_is_verified_before_the_first_request() {
    let (api, _, _) = setup(Fault::None);
    let r = block_on(api.call::<Done>("GET", "/v1/other", None));
    assert!(matches!(r, Err(SyncError::Api { status: 404, .. })));
    for fault in [Fault::OtherKeySigns, Fault::NoHeader, Fault::TamperBody] {
        let (api, srv, _) = setup(fault);
        assert!(is_mismatch(block_on(api.call::<Done>(
            "GET",
            "/v1/other",
            None
        ))));
        assert_eq!(*srv.asked.lock().unwrap(), ["/v1/server"], "{fault:?}");
    }
}

/// An unsigned 502 to 504 is discarded, and told apart from other unsigned
/// answers.
#[test]
fn an_unsigned_gateway_error_is_told_apart() {
    let (api, srv, id) = setup(Fault::None);
    block_on(api.server_info()).unwrap();
    api.set_token([1; 32]);
    *srv.fault.lock().unwrap() = Fault::Unsigned503;
    assert_eq!(
        block_on(api.call::<Done>("GET", "/v1/other", None)),
        Err(SyncError::ServerIdentityMismatch {
            expected: id,
            detail: crate::UNSIGNED_GATEWAY
        })
    );
}

#[test]
fn unsigned_503_only_without_authorization() {
    let (api, srv, _) = setup(Fault::None);
    block_on(api.server_info()).unwrap();
    *srv.fault.lock().unwrap() = Fault::Unsigned503;
    assert_eq!(
        block_on(api.call::<Done>("GET", "/v1/other", None)),
        Err(SyncError::Api {
            status: 503,
            code: "Unavailable".into()
        })
    );
    api.set_token([1; 32]);
    assert!(is_mismatch(block_on(api.call::<Done>(
        "GET",
        "/v1/other",
        None
    ))));
}

/// Only `503` may come unsigned (spec/api.md §1.3); anyone in between could
/// send a `429` to hold the client off.
#[test]
fn an_unsigned_rate_limit_is_a_mismatch() {
    let (api, _srv, _) = setup(Fault::Unsigned429);
    assert!(is_mismatch(block_on(api.server_info())));
}

/// A rate-limited first contact is reported as the limit, not as an
/// identity mismatch, and nothing is pinned or learned from it.
#[test]
fn rate_limit_before_the_key_is_known_is_not_a_mismatch() {
    let (api, srv, _) = setup(Fault::RateLimited);
    let limited = Err(SyncError::Api {
        status: 429,
        code: "RateLimited".into(),
    });
    assert_eq!(block_on(api.server_info()).map(|_| ()), limited);
    // The next request learns the key itself, and only from a valid answer.
    *srv.fault.lock().unwrap() = Fault::OtherKeySigns;
    assert!(is_mismatch(block_on(api.call::<Done>(
        "GET",
        "/v1/other",
        None
    ))));
    *srv.fault.lock().unwrap() = Fault::None;
    block_on(api.server_info()).unwrap();
}

#[test]
fn b64url_roundtrip_and_rejects() {
    for n in 0..20u8 {
        let v: Vec<u8> = (0..n).collect();
        assert_eq!(b64url_decode(&b64url(&v)).unwrap(), v);
    }
    assert!(b64url_decode("A").is_none());
    assert!(b64url_decode("AB").is_none()); // non-zero trailing bits
    assert!(b64url_decode("AA==").is_none());
}

#[test]
fn an_answer_ends_at_its_limit() {
    let mut b = crate::AnswerBody::new(5);
    assert!(b.is_empty());
    b.push(b"abc").unwrap();
    b.push(b"de").unwrap();
    assert!(matches!(b.push(b"f"), Err(SyncError::Decode(_))));
    assert_eq!((b.len(), b.into_vec().as_slice()), (5, b"abcde".as_slice()));
}

/// The limits come from the structures (`spec/protocol.md` §2.4): the
/// largest page of an honest server still fits.
#[test]
fn the_limits_leave_room_for_the_largest_honest_answer() {
    use pr_format::limits::{MAX_COMMIT_BYTES, MAX_PAGE, MAX_PAGE_RESPONSE_BYTES, MAX_SIGNATURE};
    assert!(crate::max_answer::<pr_format::CommitsResponse>() >= MAX_PAGE_RESPONSE_BYTES);
    assert!(crate::max_answer::<pr_format::CommitsResponse>() > MAX_COMMIT_BYTES);
    assert!(crate::max_answer::<pr_format::ChainListResponse>() > MAX_PAGE * MAX_SIGNATURE);
    assert!(crate::max_answer::<pr_format::BootstrapResponse>() > MAX_PAGE * MAX_SIGNATURE);
    // An error page of a proxy fits everywhere.
    assert_eq!(crate::max_answer::<Done>(), crate::MIN_MAX_ANSWER);
}
