// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! R-02 key rotation against the in-process server (same request handling
//! as passreachd): three devices, one revoked with rotation; the second
//! device takes the new keys over by grant and keeps working without new
//! pairing; the revoked device is locked out. Run in release mode
//! (Argon2id at account parameters).

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "smoke test")]

use std::sync::Arc;

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, Client, DeviceId, DeviceInfo, DevicePlatform, FieldDraft, FieldKind, ItemDraft,
    ListFilter, SecretString, StayChoice, WasUnlocked,
};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_sync::native::HyperHttp;

const PW: &str = "correct horse battery staple";

#[derive(Debug)]
struct RealSigner {
    key: pr_crypto::SigningKey,
    public: Vec<u8>,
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

fn pw() -> AccessProof {
    AccessProof::Password(SecretString::from(PW))
}

fn login(name: &str, secret: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", "alice"),
            FieldDraft::new(FieldKind::Password, "Password", secret),
        ],
        ..ItemDraft::default()
    }
}

/// Pairs a new in-memory device to `a` (`spec/protocol.md` §9.1).
async fn pair(a: &Arc<RealClient>, http: Arc<HyperHttp>, name: &str) -> Arc<RealClient> {
    let offer = a.devices().start_pairing().await.unwrap();
    let b = Arc::new(RealClient::new(http));
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device(name))
        .await
        .unwrap();
    let b2 = b.clone();
    let joined =
        tokio::spawn(async move { b2.onboarding().confirm_pairing(session.id, true).await });
    let a2 = a.clone();
    let added =
        tokio::spawn(async move { a2.devices().confirm_pairing(offer.id, true, pw()).await });
    added.await.unwrap().expect("hand-over");
    assert!(joined.await.unwrap().expect("joined").is_unlocked());
    b
}

/// The default choice of the devices that stay (SCR-15).
async fn stay(c: &RealClient, removing: Option<&DeviceId>) -> StayChoice {
    c.devices()
        .stay_preview(removing.cloned())
        .await
        .unwrap()
        .suggested()
}

async fn names(c: &RealClient) -> Vec<String> {
    let mut n: Vec<String> = c
        .vault()
        .list(ListFilter::default())
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect();
    n.sort();
    n
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_with_rotation_two_devices_stay_one_is_out() {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    };
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let http = Arc::new(HyperHttp::new());

    let a = Arc::new(RealClient::new(http.clone()));
    let old_kit = a
        .onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    for (n, s) in [("Mail", "pw-1"), ("Bank", "pw-2")] {
        a.vault().create(login(n, s)).await.unwrap();
    }
    a.sync().now().await.unwrap();
    let b = pair(&a, http.clone(), "phone").await;
    let c = pair(&a, http.clone(), "stolen").await;
    assert_eq!(names(&b).await, ["Bank", "Mail"]);
    assert!(a.account().rotation_state().await.unwrap().is_none());

    // A wrong password changes nothing.
    let stolen = a
        .devices()
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.name == "stolen")
        .unwrap();
    assert!(
        a.devices()
            .revoke(
                stolen.id.clone(),
                WasUnlocked::Yes,
                stay(&a, Some(&stolen.id)).await,
                AccessProof::Password("nope nope".into())
            )
            .await
            .is_err()
    );
    assert!(a.account().rotation_state().await.unwrap().is_none());

    // Revoke with rotation.
    let out = a
        .devices()
        .revoke(
            stolen.id.clone(),
            WasUnlocked::Yes,
            stay(&a, Some(&stolen.id)).await,
            pw(),
        )
        .await
        .unwrap();
    assert!(out.rotation_started);
    assert_eq!(out.change_passwords.len(), 2);
    let open = a.account().rotation_state().await.unwrap().expect("open");
    assert_eq!(open.done, open.total, "everything re-encrypted");
    assert!(!open.kit_confirmed);

    // The new kit differs from the old one.
    let new_kit = a.account().emergency_kit(pw()).await.unwrap();
    assert_ne!(new_kit.secret_key.expose(), old_kit.secret_key.expose());

    // B takes the new keys over at its next sync, reads and writes.
    b.sync().now().await.unwrap();
    assert_eq!(names(&b).await, ["Bank", "Mail"]);
    b.vault().create(login("Phone", "pw-3")).await.unwrap();
    b.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    assert_eq!(names(&a).await, ["Bank", "Mail", "Phone"]);

    // The revoked device is out.
    assert!(c.sync().now().await.is_err());

    // No second revocation with rotation while this one is open.
    let phone = a
        .devices()
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.name == "phone")
        .unwrap();
    assert!(
        a.devices()
            .revoke(
                phone.id.clone(),
                WasUnlocked::Unsure,
                stay(&a, Some(&phone.id)).await,
                pw()
            )
            .await
            .is_err()
    );

    // Kit confirmed: `rotation_end`; the rotation is closed for everyone.
    let done = a.account().confirm_rotation_kit().await.unwrap();
    assert!(done.kit_confirmed);
    assert!(a.account().rotation_state().await.unwrap().is_none());
    assert!(a.account().confirm_rotation_kit().await.is_err());
    b.sync().now().await.unwrap();
    assert!(b.account().rotation_state().await.unwrap().is_none());

    // Both remaining devices unlock again with the master password.
    for d in [&a, &b] {
        d.lock().await.unwrap();
        d.unlock_with_password(SecretString::from(PW))
            .await
            .unwrap();
        assert_eq!(names(d).await, ["Bank", "Mail", "Phone"]);
    }

    // An on-demand rotation (no device removed) works the same way.
    let p = a
        .account()
        .rotate_keys(stay(&a, None).await, pw())
        .await
        .unwrap();
    assert_eq!(p.done, p.total);
    b.sync().now().await.unwrap();
    assert_eq!(names(&b).await, ["Bank", "Mail", "Phone"]);
    a.account().confirm_rotation_kit().await.unwrap();
}

/// A platform with a secure slot in memory and real randomness.
#[derive(Default)]
struct TestPlatform(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

impl pr_client::platform::Platform for TestPlatform {
    fn random(&self, buf: &mut [u8]) -> Result<(), pr_client::platform::PlatformError> {
        pr_crypto::random_bytes(buf).unwrap();
        Ok(())
    }
    fn now(&self) -> u64 {
        0
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> pr_client::BoxFuture<
        '_,
        Result<Option<pr_client::SecretBytes>, pr_client::platform::PlatformError>,
    > {
        let v = self.0.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(v.map(pr_client::SecretBytes::from)) })
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: pr_client::SecretBytes,
    ) -> pr_client::BoxFuture<'_, Result<(), pr_client::platform::PlatformError>> {
        self.0
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.expose().to_vec());
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(
        &self,
        name: &str,
    ) -> pr_client::BoxFuture<'_, Result<(), pr_client::platform::PlatformError>> {
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> pr_client::platform::Argon2Hint {
        pr_client::platform::Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}

/// A persistent device (like the CLI) that is locked and restarted while
/// another device rotates the keys takes the new keys over at its next
/// unlock with the master password, without new pairing; a wrong password
/// still fails.
#[tokio::test(flavor = "multi_thread")]
async fn locked_persistent_device_takes_the_rotation_over_at_unlock() {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    };
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let http = Arc::new(HyperHttp::new());
    let store: Arc<dyn pr_store::Store> = Arc::new(pr_store::MemoryStore::new());
    let platform = Arc::new(TestPlatform::default());

    let a = Arc::new(RealClient::new(http.clone()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    a.vault().create(login("Mail", "pw-1")).await.unwrap();
    a.sync().now().await.unwrap();

    // D: a persistent device, paired, unlocked once, then locked and gone.
    {
        let offer = a.devices().start_pairing().await.unwrap();
        let d = Arc::new(RealClient::with_storage(
            http.clone(),
            store.clone(),
            platform.clone(),
        ));
        let session = d
            .onboarding()
            .pair_as_new_device(offer.link.clone(), device("cli"))
            .await
            .unwrap();
        let d2 = d.clone();
        let joined =
            tokio::spawn(async move { d2.onboarding().confirm_pairing(session.id, true).await });
        let a2 = a.clone();
        tokio::spawn(async move { a2.devices().confirm_pairing(offer.id, true, pw()).await })
            .await
            .unwrap()
            .unwrap();
        joined.await.unwrap().unwrap();
        d.lock().await.unwrap();
        d.unlock_with_password(SecretString::from(PW))
            .await
            .unwrap();
        assert_eq!(names(&d).await, ["Mail"]);
        d.lock().await.unwrap();
    }

    // A rotates on demand while D is away.
    a.account()
        .rotate_keys(stay(&a, None).await, pw())
        .await
        .unwrap();
    a.vault().create(login("Bank", "pw-2")).await.unwrap();
    a.sync().now().await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();

    // D restarts: a wrong password fails, the right one takes the keys over.
    let d = RealClient::with_storage(http.clone(), store.clone(), platform.clone());
    d.load().await.unwrap();
    assert!(
        d.unlock_with_password(SecretString::from("wrong password"))
            .await
            .is_err()
    );
    d.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(names(&d).await, ["Bank", "Mail"]);
    d.vault().create(login("Cli", "pw-3")).await.unwrap();
    d.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    assert_eq!(names(&a).await, ["Bank", "Cli", "Mail"]);

    // And after another restart it unlocks directly with the new keys.
    d.lock().await.unwrap();
    drop(d);
    let d = RealClient::with_storage(http, store, platform);
    d.load().await.unwrap();
    d.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(names(&d).await, ["Bank", "Cli", "Mail"]);

    // The persistent device rotates itself (write-ahead record, ADR 0121);
    // A, unlocked, takes the keys over at its next sync.
    let p = d
        .account()
        .rotate_keys(stay(&d, None).await, pw())
        .await
        .unwrap();
    assert_eq!(p.done, p.total);
    d.account().confirm_rotation_kit().await.unwrap();
    a.sync().now().await.unwrap();
    assert_eq!(names(&a).await, ["Bank", "Cli", "Mail"]);
    d.lock().await.unwrap();
    d.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(names(&d).await, ["Bank", "Cli", "Mail"]);
    mock.stop().await;
}

/// Forwards every request; while `drop_rekey` is set, the answer to
/// `PUT /v1/account/rekey` is lost after the server applied it.
struct LossyHttp {
    inner: HyperHttp,
    drop_rekey: std::sync::atomic::AtomicBool,
}

impl pr_sync::Http for LossyHttp {
    fn send(
        &self,
        req: pr_sync::HttpReq,
    ) -> pr_sync::SyncFuture<'_, Result<pr_sync::HttpResp, pr_sync::SyncError>> {
        let lose = req.method == "PUT"
            && req.url.ends_with("/v1/account/rekey")
            && self.drop_rekey.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let r = self.inner.send(req).await;
            if lose {
                return Err(pr_sync::SyncError::Transport("answer lost".into()));
            }
            r
        })
    }
}

/// ADR 0121: the server applied the rekey but its answers were lost, so
/// the rotating (persistent) device never took its new keys over. Its
/// write-ahead record brings them back: at the next sync while unlocked,
/// and after a restart at the next unlock; the other device by grant.
#[tokio::test(flavor = "multi_thread")]
async fn lost_rekey_answer_is_recovered_from_the_write_ahead_record() {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    };
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let lossy = Arc::new(LossyHttp {
        inner: HyperHttp::new(),
        drop_rekey: std::sync::atomic::AtomicBool::new(false),
    });
    let store: Arc<dyn pr_store::Store> = Arc::new(pr_store::MemoryStore::new());
    let platform = Arc::new(TestPlatform::default());
    let a = Arc::new(RealClient::with_storage(
        lossy.clone(),
        store.clone(),
        platform.clone(),
    ));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    a.vault().create(login("Mail", "pw-1")).await.unwrap();
    a.sync().now().await.unwrap();
    let b = pair(&a, Arc::new(HyperHttp::new()), "phone").await;

    lossy
        .drop_rekey
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        a.account()
            .rotate_keys(stay(&a, None).await, pw())
            .await
            .is_err()
    );
    lossy
        .drop_rekey
        .store(false, std::sync::atomic::Ordering::SeqCst);

    // Still unlocked: the next sync finds the applied rotation and takes
    // the keys from the write-ahead record, then re-encrypts.
    a.sync().now().await.unwrap();
    let open = a.account().rotation_state().await.unwrap().expect("open");
    assert_eq!(open.done, open.total);
    b.sync().now().await.unwrap();
    assert_eq!(names(&b).await, ["Mail"]);
    a.account().confirm_rotation_kit().await.unwrap();

    // After a restart the device unlocks with the new keys.
    a.lock().await.unwrap();
    drop(a);
    let a = RealClient::with_storage(lossy, store, platform);
    a.load().await.unwrap();
    a.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(names(&a).await, ["Mail"]);
    mock.stop().await;
}
