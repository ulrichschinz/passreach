// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Snapshots (`spec/protocol.md` §6.5, §6.7).
//!
//! The real client does not load snapshots yet, so the attack on it is the
//! demand for one. The checks of an incomplete snapshot are run on the
//! genuine server's snapshot with `pr_vault::verify_snapshot`, the function
//! the client will use.

use pr_client::ClientError;
use pr_format::{SnapshotResponse, Wire};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, b64url};
use pr_vault::{SnapshotPages, Untrusted, VaultState, VerifyError, verify_snapshot};

use crate::world::World;

/// The client synced a moment ago: a snapshot would only hide commits.
#[tokio::test(flavor = "multi_thread")]
async fn snapshot_demanded_without_reason() {
    let w = World::new().await;
    let before = w.victim.items().await;
    w.attack("snapshot-required");
    let r = w.victim.sync().await;
    assert!(
        matches!(&r, Err(ClientError::Server { code }) if code == "SnapshotRequired")
            || matches!(r, Err(ClientError::ServerUntrusted { .. })),
        "{r:?}"
    );
    assert!(w.evil.fired() > 0);
    assert_eq!(w.victim.items().await, before);
    w.evil.honest();
    w.victim.sync().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn incomplete_snapshot() {
    let w = World::new().await;
    let r = w.rogue().await;
    let vault = r.vault_id();
    // A session of the rogue's, made by hand: `Api` has no snapshot call.
    let page = {
        let token = rogue_token(&w, &r).await;
        let resp = HyperHttp::new()
            .send(HttpReq {
                method: "GET",
                url: format!(
                    "{}/v1/vaults/{}/snapshot",
                    w.genuine_url(),
                    pr_sync::hex(&vault)
                ),
                headers: vec![
                    ("passreach-nonce".to_owned(), b64url(&[3; 16])),
                    ("authorization".to_owned(), format!("PassReach {token}")),
                ],
                body: Vec::new(),
                max_answer: pr_format::limits::MAX_PAGE_RESPONSE_BYTES,
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        SnapshotResponse::decode(&resp.body).unwrap()
    };
    let authors = pr_sync::authors(&r.chain, &[vault]);
    let empty = VaultState::empty(vault);
    let check = |page: &SnapshotResponse| {
        let mut pages = SnapshotPages::new();
        pages.add(page)?;
        let (head, records) = pages.finish().expect("one page");
        verify_snapshot(&empty, &head, &records, &authors).map(|(_, r)| r.len())
    };
    assert_eq!(check(&page), Ok(2), "the genuine snapshot verifies");

    let refused = Err(VerifyError::Untrusted(Untrusted::StateRootMismatch));
    for i in 0..page.records.len() {
        let mut p = page.clone();
        p.records.remove(i);
        assert_eq!(check(&p), refused, "without record {i}");
    }
    let mut p = page.clone();
    p.records.clear();
    assert_eq!(check(&p), refused, "without records");
    let mut p = page.clone();
    p.records[0].sealed_body.ct[0] ^= 1;
    assert_eq!(check(&p), refused, "altered record");
    // An unfinished page sequence is no snapshot.
    let mut p = page;
    p.next = p.records.last().map(|r| r.item_id);
    let mut pages = SnapshotPages::new();
    pages.add(&p).unwrap();
    assert!(pages.finish().is_none());
}

/// Logs the rogue's device in and returns the token as sent in headers.
async fn rogue_token(w: &World, r: &crate::rogue::Rogue) -> String {
    let post = |path: &'static str, body: Vec<u8>| {
        let url = format!("{}{path}", w.genuine_url());
        async move {
            let resp = HyperHttp::new()
                .send(HttpReq {
                    method: "POST",
                    url,
                    headers: vec![
                        ("passreach-nonce".to_owned(), b64url(&[4; 16])),
                        ("content-type".to_owned(), "application/cbor".to_owned()),
                    ],
                    body,
                    max_answer: pr_sync::MIN_MAX_ANSWER,
                })
                .await
                .unwrap();
            assert_eq!(resp.status, 200);
            resp.body
        }
    };
    let device_id = r.device.device_id;
    let ch = pr_format::AuthChallengeRequest { device_id };
    let ch = post("/v1/auth/challenge", ch.encode().unwrap()).await;
    let nonce = pr_format::AuthChallengeResponse::decode(&ch).unwrap().nonce;
    let input = pr_format::AuthSigInput {
        server_id: w.evil.server_id(),
        device_id,
        nonce,
    };
    let label = pr_crypto::labels::AUTH;
    let sig = pr_crypto::sign(&r.device.sig, label, &input.encode().unwrap()).unwrap();
    let req = pr_format::AuthDeviceRequest {
        device_id,
        nonce,
        signature: pr_format::Signature(sig),
    };
    let resp = post("/v1/auth/device", req.encode().unwrap()).await;
    b64url(
        pr_format::AuthDeviceResponse::decode(&resp)
            .unwrap()
            .token
            .expose(),
    )
}
