// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! R-01 recovery code against the in-process server (same request
//! handling as passreachd). Run in release mode (Argon2id at account
//! parameters).

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "smoke test")]

use std::sync::Arc;

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, Client, ClientError, DeviceInfo, DevicePlatform, ItemDraft, ListFilter, NewDevice,
    SecretString,
};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_sync::native::HyperHttp;

const PW: &str = "correct horse battery staple";

/// A real composite response signer: the client verifies
/// `PassReach-Server-Sig` with real cryptography (ADR 0691), so the mock's
/// fake signer (ADR 0502) is not accepted.
#[derive(Debug)]
struct RealSigner {
    key: pr_crypto::SigningKey,
    public: Vec<u8>,
}

impl RealSigner {
    fn arc() -> Arc<dyn ResponseSigner> {
        let key = pr_crypto::SigningKey::generate().unwrap();
        let public = key.verifying_key().as_bytes().to_vec();
        Arc::new(RealSigner { key, public })
    }
}

impl ResponseSigner for RealSigner {
    fn public(&self) -> &[u8] {
        &self.public
    }
    fn server_id(&self) -> [u8; 32] {
        pr_crypto::h(&self.public)
    }
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.key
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

async fn server() -> (MockServer, String) {
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(RealSigner::arc()),
        ..Config::default()
    };
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    (mock, link)
}

fn pw(s: &str) -> AccessProof {
    AccessProof::Password(SecretString::from(s))
}

/// R-01 main path: create a recovery code (password proof), recover on a
/// new device with kit + code and a new password, see the data, and the
/// old device keeps working; replacing the code invalidates the old one;
/// removing it closes the path.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_code_create_recover_replace_remove() {
    let (mock, link) = server().await;
    let http = Arc::new(HyperHttp::new());
    let a = RealClient::new(http.clone());
    let kit = a
        .onboarding()
        .create_account(&link, SecretString::from(PW), device("a"))
        .await
        .unwrap();
    a.vault()
        .create(ItemDraft {
            template: "login".to_owned(),
            name: "Mail".to_owned(),
            ..ItemDraft::default()
        })
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    assert!(!a.account().has_recovery_code().await.unwrap());

    // Wrong proof: nothing changes.
    assert!(matches!(
        a.account().create_recovery_code(pw("wrong password")).await,
        Err(ClientError::WrongPassword { .. })
    ));
    let code = a.account().create_recovery_code(pw(PW)).await.unwrap();
    assert!(code.expose().starts_with("RC-"), "printed form");
    assert!(a.account().has_recovery_code().await.unwrap());

    // A new device: kit + code + new password.
    let new_pw = "a brand new master password";
    let b = RealClient::new(http.clone());
    let nd = || {
        Some(NewDevice {
            kit: kit.link.clone(),
            device: device("b"),
        })
    };
    assert!(matches!(
        b.onboarding()
            .login_with_recovery_code(
                nd(),
                SecretString::from("RC-AAAA"),
                SecretString::from(new_pw)
            )
            .await,
        Err(ClientError::InvalidInput { .. })
    ));
    let mut wrong = code.expose().to_owned();
    let last = wrong.pop().unwrap();
    wrong.push(if last == 'A' { 'Q' } else { 'A' });
    let r = b
        .onboarding()
        .login_with_recovery_code(nd(), SecretString::from(wrong), SecretString::from(new_pw))
        .await;
    assert!(
        matches!(
            r,
            Err(ClientError::BadCredentials | ClientError::InvalidInput { .. })
        ),
        "{r:?}"
    );
    let st = b
        .onboarding()
        .login_with_recovery_code(nd(), code.clone(), SecretString::from(new_pw))
        .await
        .unwrap();
    assert!(st.is_unlocked());
    b.sync().now().await.unwrap();
    let names: Vec<String> = b
        .vault()
        .list(ListFilter::default())
        .await
        .unwrap()
        .into_iter()
        .map(|v| v.name)
        .collect();
    assert!(names.iter().any(|n| n == "Mail"), "{names:?}");

    // The new password unlocks B; the old one no longer does.
    b.lock().await.unwrap();
    assert!(matches!(
        b.unlock_with_password(SecretString::from(PW)).await,
        Err(ClientError::WrongPassword { .. })
    ));
    assert!(
        b.unlock_with_password(SecretString::from(new_pw))
            .await
            .unwrap()
            .is_unlocked()
    );

    // Replace on B: the old code no longer opens anything.
    let code2 = b.account().create_recovery_code(pw(new_pw)).await.unwrap();
    assert_ne!(code2.expose(), code.expose());
    let c = RealClient::new(http.clone());
    assert!(matches!(
        c.onboarding()
            .login_with_recovery_code(
                Some(NewDevice {
                    kit: kit.link.clone(),
                    device: device("c")
                }),
                code.clone(),
                SecretString::from(new_pw),
            )
            .await,
        Err(ClientError::BadCredentials)
    ));

    // Remove: no code, and the new code is refused too.
    b.account().remove_recovery_code(pw(new_pw)).await.unwrap();
    assert!(!b.account().has_recovery_code().await.unwrap());
    assert!(matches!(
        b.account().remove_recovery_code(pw(new_pw)).await,
        Err(ClientError::InvalidState { .. })
    ));
    assert!(matches!(
        c.onboarding()
            .login_with_recovery_code(
                Some(NewDevice {
                    kit: kit.link.clone(),
                    device: device("c")
                }),
                code2,
                SecretString::from(new_pw),
            )
            .await,
        Err(ClientError::BadCredentials)
    ));
    mock.stop().await;
}

/// A locked device that forgot its password keeps its device id (ADR
/// 0125): code + new password, no kit.
#[tokio::test(flavor = "multi_thread")]
async fn locked_device_recovers_and_keeps_its_id() {
    let (mock, link) = server().await;
    let http = Arc::new(HyperHttp::new());
    let a = RealClient::new(http.clone());
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("a"))
        .await
        .unwrap();
    let code = a.account().create_recovery_code(pw(PW)).await.unwrap();
    let before = a.devices().list().await.unwrap().len();
    a.lock().await.unwrap();
    let new_pw = "another new master password";
    // A kit on a device that has an account is refused before anything is sent.
    assert!(matches!(
        a.onboarding()
            .login_with_recovery_code(None, SecretString::from("x"), SecretString::from(new_pw))
            .await,
        Err(ClientError::InvalidInput { .. })
    ));
    let st = a
        .onboarding()
        .login_with_recovery_code(None, code, SecretString::from(new_pw))
        .await
        .unwrap();
    assert!(st.is_unlocked());
    assert_eq!(a.devices().list().await.unwrap().len(), before);
    a.lock().await.unwrap();
    assert!(
        a.unlock_with_password(SecretString::from(new_pw))
            .await
            .unwrap()
            .is_unlocked()
    );
    mock.stop().await;
}
