// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Sprint smoke test of the real client against the in-process mock
//! server: account creation, items, sync between two instances of the same
//! account (the second logs in with the kit and the master password),
//! lock and unlock. Run in release mode: Argon2id uses the account
//! parameters (256 MiB).

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "smoke test")]

use std::sync::Arc;

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    Client, DeviceInfo, DevicePlatform, FieldDraft, FieldKind, FieldValue, ItemDraft, ListFilter,
    ListView, SecretString, UriView,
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
    fn new() -> Arc<dyn ResponseSigner> {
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

fn login(name: &str, user: &str, pw: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", user),
            FieldDraft::new(FieldKind::Password, "Password", pw),
        ],
        uris: vec![UriView {
            uri: format!("https://{}.example", name.to_lowercase()),
            match_mode: Default::default(),
        }],
        tags: vec!["work".to_owned()],
        ..ItemDraft::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_devices_sync() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);

    let http = Arc::new(HyperHttp::new());
    let a = RealClient::new(http.clone());
    let kit = a
        .onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");
    assert!(a.status().is_unlocked());

    // Items on device A.
    let mail = a
        .vault()
        .create(login("Mail", "alice", "s3cret-1"))
        .await
        .unwrap();
    let bank = a
        .vault()
        .create(login("Bank", "alice.b", "s3cret-2"))
        .await
        .unwrap();
    assert_eq!(
        a.vault().list(ListFilter::default()).await.unwrap().len(),
        2
    );
    assert_eq!(a.vault().search("bank").await.unwrap().len(), 1);
    let pw_handle = bank
        .fields
        .iter()
        .find_map(|f| match &f.value {
            FieldValue::Hidden { handle } => Some(handle.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        a.vault().reveal(pw_handle).await.unwrap().expose(),
        "s3cret-2"
    );
    let report = a.sync().now().await.expect("sync A");
    assert!(report.pushed >= 1, "{report:?}");

    // Device B logs in with kit + password and sees the items.
    let b = RealClient::new(http.clone());
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), device("desktop"))
        .await
        .expect("kit login");
    assert!(b.status().is_unlocked());
    let items = b.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(items.len(), 2, "{items:?}");

    // B edits and trashes, A pulls.
    let mut draft = login("Mail", "alice2", "new-pw");
    draft.fields[1].field_id = None;
    b.vault()
        .update(mail.summary.id.clone(), mail.revision, draft)
        .await
        .unwrap();
    b.vault().trash(bank.summary.id.clone()).await.unwrap();
    b.sync().now().await.expect("sync B");
    a.sync().now().await.expect("sync A2");
    let all = a.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].subtitle.as_deref(), Some("alice2"));
    let trash = a
        .vault()
        .list(ListFilter {
            view: ListView::Trash,
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(trash.len(), 1);

    // A deletes for good, B pulls.
    a.vault()
        .delete_forever(bank.summary.id.clone())
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    let trash_b = b
        .vault()
        .list(ListFilter {
            view: ListView::Trash,
            ..ListFilter::default()
        })
        .await
        .unwrap();
    assert!(trash_b.is_empty());

    // Small namespaces.
    let devs = b.devices().list().await.unwrap();
    assert_eq!(devs.len(), 2);
    assert_eq!(devs.iter().filter(|d| d.this_device).count(), 1);
    assert!(!a.templates().list().await.unwrap().is_empty());
    let pw = a
        .generator()
        .password(pr_client::PasswordOptions {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: false,
            easy_to_type: true,
        })
        .await
        .unwrap();
    assert_eq!(pw.len(), 20);
    assert!(!a.account().unlock_methods().await.unwrap().pin);

    // Lock and unlock (wrong password first).
    a.lock().await.unwrap();
    assert!(!a.status().is_unlocked());
    assert!(a.vault().list(ListFilter::default()).await.is_err());
    assert!(
        a.unlock_with_password(SecretString::from("wrong password"))
            .await
            .is_err()
    );
    a.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(
        a.vault().list(ListFilter::default()).await.unwrap().len(),
        1
    );
    mock.stop().await;
}

/// Secure slots in memory (stands in for the OS keychain).
struct TestPlatform(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

impl pr_client::platform::Platform for TestPlatform {
    fn random(&self, buf: &mut [u8]) -> Result<(), pr_client::platform::PlatformError> {
        buf.fill(7);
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

#[tokio::test(flavor = "multi_thread")]
async fn persistent_client_reloads_and_unlocks() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let dir = std::env::temp_dir().join(format!("pr-real-smoke-{}", std::process::id()));
    let db = dir.join("store.sqlite");
    let platform = Arc::new(TestPlatform(Default::default()));
    let http = Arc::new(HyperHttp::new());

    {
        let store = Arc::new(pr_store::SqliteStore::open(&db).unwrap());
        let c = RealClient::with_storage(http.clone(), store, platform.clone());
        assert_eq!(
            c.load().await.unwrap().lock,
            pr_client::LockState::NoAccount
        );
        c.onboarding()
            .create_account(&link, SecretString::from(PW), device("cli"))
            .await
            .unwrap();
        c.vault()
            .create(login("Forum", "bob", "pw-forum"))
            .await
            .unwrap();
        c.lock().await.unwrap(); // pushes the outbox first
    }
    let store = Arc::new(pr_store::SqliteStore::open(&db).unwrap());
    let c = RealClient::with_storage(http.clone(), store, platform.clone());
    let st = c.load().await.unwrap();
    assert_eq!(st.lock, pr_client::LockState::Locked);
    c.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    let items = c.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "Forum");
    c.vault()
        .create(login("Shop", "bob", "pw-shop"))
        .await
        .unwrap();
    c.sync().now().await.unwrap();
    assert_eq!(c.vault().search("shop").await.unwrap().len(), 1);
    drop(c);
    let _ = std::fs::remove_dir_all(&dir);
    mock.stop().await;
}

/// ADR 0680: verified commit pages are kept in the store and replayed on
/// the next unlock; a damaged page is dropped (fail closed) and the vault
/// is fetched again from the server.
#[tokio::test(flavor = "multi_thread")]
async fn stored_pages_replay_and_fail_closed() {
    use pr_store::{Store, StoreOp, Table};
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let dir = std::env::temp_dir().join(format!("pr-real-pages-{}", std::process::id()));
    let db = dir.join("store.sqlite");
    let platform = Arc::new(TestPlatform(Default::default()));
    let http = Arc::new(HyperHttp::new());
    let open = || Arc::new(pr_store::SqliteStore::open(&db).unwrap());

    {
        let c = RealClient::with_storage(http.clone(), open(), platform.clone());
        c.load().await.unwrap();
        c.onboarding()
            .create_account(&link, SecretString::from(PW), device("cli"))
            .await
            .unwrap();
        c.vault()
            .create(login("Forum", "bob", "pw-forum"))
            .await
            .unwrap();
        c.lock().await.unwrap();
    }
    // Session 2: the unlock pulls and stores the pages.
    let unlock_count = |store: Arc<pr_store::SqliteStore>| {
        let http = http.clone();
        let platform = platform.clone();
        async move {
            let c = RealClient::with_storage(http, store, platform);
            c.load().await.unwrap();
            c.unlock_with_password(SecretString::from(PW))
                .await
                .unwrap();
            let n = c.vault().list(ListFilter::default()).await.unwrap().len();
            c.lock().await.unwrap();
            n
        }
    };
    assert_eq!(unlock_count(open()).await, 1);
    let rows = open().scan(Table::Commits, b"").await.unwrap();
    assert!(!rows.is_empty(), "no commit pages stored");
    // The stored bytes are the sealed wire pages: the secret is not there.
    for (_, v) in &rows {
        assert!(!v.windows(8).any(|w| w == b"pw-forum"));
    }
    // Session 3: replay from the store.
    assert_eq!(unlock_count(open()).await, 1);
    // Session 4: damage every stored page; unlock must still be correct.
    let store = open();
    let damaged: Vec<(Vec<u8>, Vec<u8>)> = rows
        .iter()
        .map(|(k, v)| {
            let mut v = v.clone();
            let last = v.len() - 1;
            v[last] ^= 0x55;
            (k.clone(), v)
        })
        .collect();
    let ops = damaged
        .iter()
        .map(|(k, v)| StoreOp::Put {
            table: Table::Commits,
            key: k.clone(),
            value: v.clone(),
        })
        .collect();
    store.commit(ops).await.unwrap();
    drop(store);
    assert_eq!(unlock_count(open()).await, 1);
    let after = open().scan(Table::Commits, b"").await.unwrap();
    assert!(
        after.iter().all(|r| !damaged.contains(r)),
        "damaged page kept"
    );
    assert_eq!(after, rows, "pages not fetched and stored again");
    let _ = std::fs::remove_dir_all(&dir);
    mock.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_edits_merge() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let http = Arc::new(HyperHttp::new());
    let a = RealClient::new(http.clone());
    let kit = a
        .onboarding()
        .create_account(&link, SecretString::from(PW), device("a"))
        .await
        .unwrap();
    let item = a
        .vault()
        .create(login("Wiki", "carol", "pw-1"))
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    let b = RealClient::new(http.clone());
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), device("b"))
        .await
        .unwrap();

    // Both edit before syncing: A renames, B adds a tag and a new item.
    let mut da = login("Wiki (A)", "carol", "pw-1");
    da.fields.clear();
    let view_a = a.vault().get(item.summary.id.clone()).await.unwrap();
    for f in &view_a.fields {
        da.fields.push(FieldDraft {
            field_id: Some(f.field_id.clone()),
            kind: f.kind.clone(),
            label: f.label.clone(),
            section: None,
            sensitive: f.sensitive,
            value: pr_client::FieldInput::Keep,
        });
    }
    a.vault()
        .update(item.summary.id.clone(), view_a.revision, da)
        .await
        .unwrap();
    b.vault()
        .set_favorite(item.summary.id.clone(), true)
        .await
        .unwrap();
    b.vault()
        .create(login("Chat", "carol", "pw-2"))
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    b.sync()
        .now()
        .await
        .expect("B pushes after HeadMoved, pull and merge");
    a.sync().now().await.unwrap();
    let la = a.vault().list(ListFilter::default()).await.unwrap();
    let lb = b.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(la.len(), 2, "{la:?}");
    assert_eq!(la, lb);
    let wiki = la.iter().find(|s| s.id == item.summary.id).unwrap();
    assert_eq!(wiki.name, "Wiki (A)", "{wiki:?}");
    assert!(wiki.favorite, "{wiki:?}");
    // The session token expires after 900 s; sync logs in again.
    mock.advance_clock(3600);
    a.vault()
        .set_favorite(item.summary.id.clone(), false)
        .await
        .unwrap();
    a.sync().now().await.expect("re-login after session expiry");
    mock.stop().await;
    // Server gone: sync fails, the status says offline, items stay usable.
    assert_eq!(a.sync().now().await, Err(pr_client::ClientError::Offline));
    assert_eq!(a.status().connection, pr_client::Connection::Offline);
    assert_eq!(
        a.vault().list(ListFilter::default()).await.unwrap().len(),
        2
    );
}

/// Device pairing (`spec/protocol.md` §9.1, ADR 0124): A starts, B answers
/// with the link, both see the same safety number, B accepts, A approves
/// with the master password and hands over; B then sees all of A's items.
#[tokio::test(flavor = "multi_thread")]
async fn two_devices_pair() {
    use pr_client::AccessProof;
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let http = Arc::new(HyperHttp::new());
    let a = Arc::new(RealClient::new(http.clone()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    for (n, u) in [("Mail", "alice"), ("Bank", "alice.b"), ("Shop", "al")] {
        a.vault().create(login(n, u, "pw-1")).await.unwrap();
    }
    a.sync().now().await.unwrap();

    let offer = a.devices().start_pairing().await.unwrap();
    assert!(offer.link.expose().starts_with("passreach:pair?"));
    let waiting = a.devices().pairing_status(offer.id.clone()).await.unwrap();
    assert!(waiting.peer.is_none());
    // An approval before the new device answered is refused.
    assert!(
        a.devices()
            .confirm_pairing(offer.id.clone(), true, AccessProof::Password(PW.into()))
            .await
            .is_err()
    );

    let b = Arc::new(RealClient::new(http.clone()));
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device("phone"))
        .await
        .unwrap();
    let status = a.devices().pairing_status(offer.id.clone()).await.unwrap();
    let peer = status.peer.expect("peer");
    assert_eq!(peer.name, "phone");
    assert_eq!(peer.safety_number, session.safety_number);

    // A PIN proof is never enough; a wrong password leaves it open.
    assert!(
        a.devices()
            .confirm_pairing(offer.id.clone(), true, AccessProof::Pin("1234".into()))
            .await
            .is_err()
    );
    assert!(
        a.devices()
            .confirm_pairing(offer.id.clone(), true, AccessProof::Password("nope".into()))
            .await
            .is_err()
    );

    let b2 = b.clone();
    let sid = session.id.clone();
    let joined = tokio::spawn(async move { b2.onboarding().confirm_pairing(sid, true).await });
    let a2 = a.clone();
    let oid = offer.id.clone();
    let added = tokio::spawn(async move {
        a2.devices()
            .confirm_pairing(oid, true, AccessProof::Password(PW.into()))
            .await
    });
    let dev = added.await.unwrap().expect("hand-over");
    assert_eq!(dev.name, "phone");
    let st = joined.await.unwrap().expect("joined");
    assert!(st.is_unlocked());
    let names: Vec<String> = b
        .vault()
        .list(ListFilter::default())
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    // B writes, A reads.
    b.vault()
        .create(login("Phone", "bob", "pw-2"))
        .await
        .unwrap();
    b.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    assert_eq!(
        a.vault().list(ListFilter::default()).await.unwrap().len(),
        4
    );
    // The new device unlocks later with the master password.
    b.lock().await.unwrap();
    b.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert!(b.status().is_unlocked());
}

/// The new device's "no" stops the hand-over (ADR 0124).
#[tokio::test(flavor = "multi_thread")]
async fn pairing_rejected_by_new_device() {
    use pr_client::{AccessProof, ClientError};
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let http = Arc::new(HyperHttp::new());
    let a = RealClient::new(http.clone());
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    let offer = a.devices().start_pairing().await.unwrap();
    let b = RealClient::new(http.clone());
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device("phone"))
        .await
        .unwrap();
    // A second device with the same link is refused.
    let c = RealClient::new(http.clone());
    assert!(matches!(
        c.onboarding()
            .pair_as_new_device(offer.link.clone(), device("evil"))
            .await,
        Err(ClientError::PairingAlreadyAnswered)
    ));
    assert!(matches!(
        b.onboarding().confirm_pairing(session.id, false).await,
        Err(ClientError::PairingMismatch)
    ));
    assert!(matches!(
        a.devices()
            .confirm_pairing(offer.id, true, AccessProof::Password(PW.into()))
            .await,
        Err(ClientError::PairingMismatch)
    ));
    assert!(!b.status().is_unlocked());
}
