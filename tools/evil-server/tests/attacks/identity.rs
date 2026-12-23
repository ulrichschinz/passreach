// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Another server identity, and answers the server did not sign correctly.

use pr_client::TrustState;
use pr_evil_server::attacks;
use pr_format::{HttpMethod, ServerResponseSigInput, Wire};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq};

use crate::world::{Refusal, World, cases};

/// On first contact (a new device with the kit), on a restart and on a
/// running client.
async fn refused_everywhere(name: &str, want: Refusal) {
    let mut w = World::new().await;
    w.attack(name);
    let (new, r) = w.kit_login().await;
    want.check(r);
    assert!(w.evil.fired() > 0);
    assert!(!new.is_unlocked());
    // The state says so wherever it is shown.
    want.check(w.victim.sync().await);
    let state = pr_client::Client::sync(&*w.victim.client)
        .state()
        .await
        .unwrap();
    assert_eq!(state.status.trust, TrustState::ServerIdentityMismatch);
    assert!(!state.server_identity_ok);
    w.sync_is_refused(want).await;

    w.attack(name);
    w.opens_its_own_copy(want).await;
    assert_eq!(w.victim.items().await.len(), 3);
}

cases! { refused_everywhere;
    another_server_identity: "server-identity" => Refusal::Identity;
    unsigned_answers: "signature-missing" => Refusal::Identity;
    garbage_signature: "signature-garbage" => Refusal::Identity;
    signature_by_another_key: "signature-other-key" => Refusal::Identity;
    replayed_signature: "signature-other-nonce" => Refusal::Identity;
    signature_over_the_zero_nonce: "signature-zero-nonce" => Refusal::Identity;
    signature_over_another_status: "signature-other-status" => Refusal::Identity;
    signature_over_another_body: "signature-other-body" => Refusal::Identity;
}

/// The answers of `signature-zero-nonce` verify under the server's key, over
/// the zero nonce: they are what a genuine server sends to a bad request.
#[tokio::test(flavor = "multi_thread")]
async fn the_zero_nonce_signature_is_genuine() {
    let w = World::new().await;
    let ask = |base: String, nonce: [u8; 16]| async move {
        let headers = vec![("passreach-nonce".to_owned(), pr_sync::b64url(&nonce))];
        let req = HttpReq {
            method: "GET",
            url: format!("{base}/v1/server"),
            headers,
            body: Vec::new(),
            max_answer: pr_sync::MIN_MAX_ANSWER,
        };
        HyperHttp::new().send(req).await.unwrap()
    };
    let genuine = ask(w.genuine_url().to_owned(), [0; 16]).await;
    w.attack("signature-zero-nonce");
    let replayed = ask(w.evil.base_url(), [5; 16]).await;
    let info = w.genuine_api().await.server_info().await.unwrap();
    let key = pr_crypto::VerifyingKey::from_bytes(&info.srv_sig_pub[..]).unwrap();
    for r in [genuine, replayed] {
        assert_eq!(r.status, 400);
        let input = ServerResponseSigInput {
            method: HttpMethod::Get,
            target: "/v1/server".to_owned(),
            request_body_hash: pr_crypto::h(&[]),
            status: 400,
            response_body_hash: pr_crypto::h(&r.body),
            nonce: [0; 16],
        };
        let sig = pr_sync::b64url_decode(&r.server_sig.expect("signed")).unwrap();
        let label = pr_crypto::labels::SERVER_RESPONSE;
        key.verify(label, &input.encode().unwrap(), &sig).unwrap();
    }
}

/// The invitation pins the server before an account exists.
#[tokio::test(flavor = "multi_thread")]
async fn account_creation_checks_the_identity() {
    let w = World::new().await;
    w.attack("server-identity");
    let link = pr_client::real::invite_link(&w.evil.base_url(), &w.evil.server_id(), &[7; 32]);
    let d = crate::world::Device::new();
    let seen = w.evil.history().len();
    let r = pr_client::Client::onboarding(&*d.client)
        .create_account(&link, crate::world::PW.into(), crate::world::info("x"))
        .await;
    Refusal::Identity.check(r.map(drop));
    // The invitation token never left the device.
    assert_eq!(w.seen_since(seen), ["GET /v1/server"]);
}

/// SCR-03: only the stream itself comes unsigned. An unsigned error of the
/// event stream is not the server's, and it shows in the status.
#[tokio::test(flavor = "multi_thread")]
async fn unsigned_error_of_the_event_stream() {
    let w = World::new().await;
    w.attack("events-error-unsigned");
    let r = w.victim.client.watch_once_impl().await;
    assert!(w.evil.fired() > 0);
    Refusal::Identity.check(r);
    let trust = pr_client::Client::status(&*w.victim.client).trust;
    assert_eq!(trust, TrustState::ServerIdentityMismatch);
    // A signed one is.
    w.evil.honest();
    let r = w.victim.client.watch_once_impl().await;
    assert!(
        matches!(&r, Err(pr_client::ClientError::Server { code }) if code == "HTTP404"),
        "{r:?}"
    );
}

/// An answer far beyond every limit is not read to its end, whatever it
/// answers.
#[tokio::test(flavor = "multi_thread")]
async fn an_endless_answer_is_cut_off() {
    const FLOOD: u64 = 256 * 1024 * 1024;
    let w = World::new().await;
    w.evil.attack(attacks::after(|_, r, _| {
        let mut r = r.clone();
        r.flood = FLOOD;
        Some(r)
    }));
    assert!(w.victim.sync().await.is_err());
    // The largest answer the protocol knows is a chain page of 38.9 MB.
    let taken = w.evil.flooded();
    assert!(taken < FLOOD / 4, "the client took {taken} bytes");
    // The error of the event stream is no exception.
    let r = w.victim.client.watch_once_impl().await;
    assert!(r.is_err(), "{r:?}");
    let more = w.evil.flooded() - taken;
    assert!(more < FLOOD / 4, "the client took {more} bytes");
}
