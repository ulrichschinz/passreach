// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The new device against a hand-over the server does not confirm
//! (`spec/protocol.md` §9.1 step 5, ADR 0742). In the crate, because the
//! test seals the hand-over itself; the server and all keys are real.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test"
)]

use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_sync::native::HyperHttp;

use super::*;

#[derive(Debug)]
struct RealSigner(pr_crypto::SigningKey, Vec<u8>);

impl ResponseSigner for RealSigner {
    fn public(&self) -> &[u8] {
        &self.1
    }
    fn server_id(&self) -> [u8; 32] {
        pr_crypto::h(&self.1)
    }
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.0
            .sign(pr_crypto::labels::SERVER_RESPONSE, input)
            .unwrap()
    }
}

fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

type Edit = fn(&mut PairingPayload);

/// Pairs a new device with `a`; `edit` changes what `a` hands over.
async fn pair_with(
    a: &RealClient,
    name: &str,
    edit: Edit,
) -> (Arc<RealClient>, ClientResult<Status>) {
    let offer = a.devices().start_pairing().await.unwrap();
    let pid = offer.id.to_bytes();
    let b = Arc::new(RealClient::new(Arc::new(HyperHttp::new())));
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device(name))
        .await
        .unwrap();
    a.devices().pairing_status(offer.id).await.unwrap();
    let (ps, _, hello) = a.started(&pid).unwrap();
    let hello = hello.unwrap();
    let b2 = b.clone();
    let joined =
        tokio::spawn(async move { b2.onboarding().confirm_pairing(session.id, true).await });

    // What `confirm_pairing_existing` does, with the edited payload.
    let (mut payload, chain, dk) = a
        .with_vaults(|v, a| {
            let mut heads = std::collections::BTreeMap::new();
            for (id, r) in [
                (*a.chain.account_vault_id(), &v.account),
                (*a.chain.personal_vault_id(), &v.personal),
            ] {
                let h = r.state().head().unwrap();
                heads.insert(
                    id,
                    VaultHead {
                        counter: h.counter,
                        commit_hash: h.commit_hash,
                    },
                );
            }
            let payload = PairingPayload {
                account_id: *a.chain.account_id(),
                urk: Key32::new(*v.urk.as_bytes()),
                ask: Key32::new(*a.ask.expose()),
                chain_head: a.chain.head(),
                vault_heads: VaultHeads(heads),
                existing_device_id: a.device_id,
            };
            Ok((payload, a.chain.clone(), a.device.clone().unwrap()))
        })
        .unwrap();
    edit(&mut payload);
    let handover = seal_handover(&ps, &pid, &hello, chain.genesis_hash(), &payload).unwrap();
    let api = a.ensure_session().await.unwrap();
    // The server takes the hand-over only after the new device's "yes".
    while api.pairing_payload(&pid, &handover).await.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let cert = DeviceCert {
        device_id: hello.device_id,
        sig_pub: hello.dk_sig_pub,
        kem_pub: hello.dk_kem_pub,
        name: hello.name,
        platform: hello.platform,
    };
    let (entry, next) =
        pr_account::device_add(&chain, dk.signer(), cert, now_secs(), &Composite).unwrap();
    api.chain_append(entry).await.unwrap();
    a.with_account(|a| {
        a.chain = next;
        Ok(())
    })
    .unwrap();
    (b, joined.await.unwrap())
}

/// The server answers honestly, but the existing device has seen more, or
/// something else: a server that hides or replaced that is not trusted.
#[tokio::test(flavor = "multi_thread")]
async fn a_hand_over_the_server_does_not_confirm_is_refused() {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner(key, public))),
        ..Config::default()
    })
    .await
    .unwrap();
    let link =
        super::super::invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(
            &link,
            SecretString::from("a long password"),
            device("laptop"),
        )
        .await
        .unwrap();

    let (b, honest) = pair_with(&a, "honest", |_| {}).await;
    honest.unwrap();
    assert!(b.status().is_unlocked());

    let cases: [(&str, Edit, UntrustedReason); 4] = [
        (
            "a chain entry the server does not show",
            |p| p.chain_head.seq += 100,
            UntrustedReason::Rollback,
        ),
        (
            "another chain entry at the same place",
            |p| p.chain_head.entry_hash = [1; 32],
            UntrustedReason::Rollback,
        ),
        (
            "another commit at the same counter",
            |p| {
                for h in p.vault_heads.0.values_mut() {
                    h.commit_hash = [1; 32];
                }
            },
            UntrustedReason::CommitFork,
        ),
        (
            "a vault the server does not show",
            |p| {
                let head = p.vault_heads.0.values().next().unwrap().clone();
                p.vault_heads.0.insert([7; 16], head);
            },
            UntrustedReason::Rollback,
        ),
    ];
    for (what, edit, reason) in cases {
        let (b, r) = pair_with(&a, "refused", edit).await;
        assert_eq!(r, Err(ClientError::ServerUntrusted { reason }), "{what}");
        assert!(b.status().account.is_none(), "{what}: nothing is kept");
    }
    mock.stop().await;
}
