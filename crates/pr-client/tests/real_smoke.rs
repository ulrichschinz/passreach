// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Sprint smoke test of the real client against the in-process mock
//! server: account creation, items, sync between two instances of the same
//! account (the second logs in with the kit and the master password),
//! lock and unlock. Run in release mode: Argon2id uses the account
//! parameters (256 MiB).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::new_ret_no_self,
    clippy::field_reassign_with_default,
    reason = "smoke test"
)]

use std::sync::Arc;

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    Client, DeviceInfo, DevicePlatform, FieldDraft, FieldKind, FieldValue, ItemDraft, ListFilter,
    ListView, PassphraseOptions, PasswordOptions, SecretString, UriView,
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
    // C-13: typo tolerance from five characters, filters, no oracle.
    assert_eq!(a.vault().search("banks").await.unwrap().len(), 1);
    assert_eq!(a.vault().search("alice").await.unwrap().len(), 2);
    assert_eq!(a.vault().search("type:login").await.unwrap().len(), 2);
    assert!(a.vault().search("type:card").await.unwrap().is_empty());
    assert!(a.vault().search("is:fav").await.unwrap().is_empty());
    assert!(a.vault().search("s3cret").await.unwrap().is_empty());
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
    // The reuse warning asks where a submitted password is stored; that
    // reveals nothing and leaves no trace in the security log.
    let logged = a.account().security_log().await.unwrap().len();
    let holds = |pw: &str| -> Vec<String> {
        let found = a.items_with_password(pw).unwrap();
        found.into_iter().map(|s| s.name).collect()
    };
    assert_eq!(holds("s3cret-2"), ["Bank"]);
    assert!(holds("s3cret-").is_empty());
    assert!(holds("").is_empty());
    assert_eq!(a.account().security_log().await.unwrap().len(), logged);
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
    // The revision of B's own view: a number of A's unsent content is not
    // known here (ADR 0730).
    let mail_b = b.vault().get(mail.summary.id.clone()).await.unwrap();
    b.vault()
        .update(mail.summary.id.clone(), mail_b.revision, draft)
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
        c.lock().await.unwrap(); // the outbox stays on disk (ADR 0710)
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
            // Inside the signed commit or a sealed record; the announced
            // server head at the end is not used in a replay.
            let mut v = v.clone();
            let middle = v.len() / 2;
            v[middle] ^= 0x55;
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
    // Fetched again from the server (as server pages: the layout may differ
    // from the device's own genesis and push pages, ADR 0680). A damaged
    // page may stay beside them (nothing is deleted, ADR 0720); it is never
    // used.
    assert!(
        after.iter().any(|r| !damaged.contains(r)),
        "pages not fetched and stored again"
    );
    assert_eq!(unlock_count(open()).await, 1);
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

async fn names(c: &RealClient) -> Vec<String> {
    let mut n: Vec<String> = c
        .vault()
        .list(ListFilter::default())
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    n.sort();
    n
}

/// ADR 0680 outbox: a change is on disk (signed and sealed) before the call
/// returns; the process ends without a sync (the client is dropped, as on
/// `kill -9`, no lock); the next session restores the change and its sync
/// pushes it; the accepted commit leaves the stored outbox in the same
/// transaction. An edit of a synced item comes back as an edit of that
/// item, not as a copy.
#[tokio::test(flavor = "multi_thread")]
async fn outbox_survives_a_kill_and_the_next_sync_pushes_it() {
    use pr_store::{Store, StoreOp, Table};
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let dir = std::env::temp_dir().join(format!("pr-real-outbox-{}", std::process::id()));
    let db = dir.join("store.sqlite");
    let platform = Arc::new(TestPlatform(Default::default()));
    let http = Arc::new(HyperHttp::new());
    let open = || Arc::new(pr_store::SqliteStore::open(&db).unwrap());
    let session = || {
        let http = http.clone();
        let platform = platform.clone();
        let store = open();
        async move {
            let c = RealClient::with_storage(http, store, platform);
            c.load().await.unwrap();
            c.unlock_with_password(SecretString::from(PW))
                .await
                .unwrap();
            c
        }
    };
    // Session 1: account, one synced item, then a new item and an edit,
    // and the process "dies" before any sync.
    let synced_id = {
        let c = RealClient::with_storage(http.clone(), open(), platform.clone());
        c.load().await.unwrap();
        c.onboarding()
            .create_account(&link, SecretString::from(PW), device("cli"))
            .await
            .unwrap();
        let a = c
            .vault()
            .create(login("Bank", "al", "pw-bank"))
            .await
            .unwrap();
        assert_eq!(c.sync().now().await.unwrap().pushed, 1);
        assert!(open().scan(Table::Outbox, b"").await.unwrap().is_empty());
        c.vault()
            .create(login("Forum", "bob", "pw-forum"))
            .await
            .unwrap();
        c.vault()
            .update(
                a.summary.id.clone(),
                a.revision,
                login("Bank2", "al", "pw-bank-2"),
            )
            .await
            .unwrap();
        // On disk before the calls returned; sealed, no plaintext.
        let rows = open().scan(Table::Outbox, b"").await.unwrap();
        assert_eq!(rows.len(), 2, "one row for each changed item");
        for (_, v) in &rows {
            for secret in [&b"pw-forum"[..], b"pw-bank-2", b"Forum", b"Bank2"] {
                assert!(!v.windows(secret.len()).any(|w| w == secret));
            }
        }
        a.summary.id
        // Dropped without lock or sync.
    };

    // Session 2: the changes are back and pending; the sync pushes them
    // and empties the stored outbox.
    {
        let c = session().await;
        assert_eq!(names(&c).await, ["Bank2", "Forum"]);
        let r = c.sync().now().await.unwrap();
        assert_eq!(r.pushed, 1, "{r:?}");
        assert!(open().scan(Table::Outbox, b"").await.unwrap().is_empty());
        assert!(c.vault().get(synced_id).await.is_ok(), "edit became a copy");
        drop(c);
    }

    // Session 3: drop every local page, so all comes from the server.
    {
        let store = open();
        let rows = store.scan(Table::Commits, b"").await.unwrap();
        let ops = rows
            .into_iter()
            .map(|(key, _)| StoreOp::Delete {
                table: Table::Commits,
                key,
            })
            .collect();
        store.commit(ops).await.unwrap();
        let c = session().await;
        assert_eq!(names(&c).await, ["Bank2", "Forum"]);
        assert_eq!(c.sync().now().await.unwrap().pushed, 0);
    }

    // A damaged outbox entry does not lock the user out: everything else is
    // there, the entry stays on disk, and the connection check reports it.
    {
        let c = session().await;
        c.vault()
            .create(login("Mail", "cy", "pw-mail"))
            .await
            .unwrap();
        drop(c);
        let store = open();
        let rows = store.scan(Table::Outbox, b"").await.unwrap();
        assert_eq!(rows.len(), 1);
        let (k, mut v) = rows[0].clone();
        let last = v.len() - 1;
        v[last] ^= 0x55;
        store
            .commit(vec![StoreOp::Put {
                table: Table::Outbox,
                key: k.clone(),
                value: v.clone(),
            }])
            .await
            .unwrap();
        let c = session().await;
        assert_eq!(names(&c).await, ["Bank2", "Forum"]);
        c.vault()
            .create(login("After", "cy", "pw-after"))
            .await
            .unwrap();
        c.sync().now().await.unwrap();
        assert_eq!(
            open().scan(Table::Outbox, b"").await.unwrap(),
            [(k, v)],
            "damaged entry removed"
        );
        let checks = c
            .diagnostics()
            .check_server(&mock.base_url())
            .await
            .unwrap();
        assert!(
            checks.iter().any(|r| r.step == pr_client::DiagStep::Vault
                && matches!(&r.outcome, pr_client::DiagOutcome::Failed { error: pr_client::ClientError::InvalidState { reason } }
                    if reason.starts_with("1 unsent"))),
            "{checks:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    mock.stop().await;
}

/// ADR 0680 step 4: with the server stopped, `load` reaches *locked* from
/// the stored bootstrap pages (verified again from the pinned Genesis
/// hash), the status says offline, `unlock` opens the stored commit pages
/// and outbox, items are readable and a new item goes into the outbox. A
/// wrong password still fails, and a damaged stored chain fails closed.
#[tokio::test(flavor = "multi_thread")]
async fn offline_load_unlock_read_and_edit() {
    use pr_store::{Store, StoreOp, Table};
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let dir = std::env::temp_dir().join(format!("pr-real-offline-{}", std::process::id()));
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
            .create(login("Bank", "al", "pw-bank"))
            .await
            .unwrap();
        c.sync().now().await.unwrap();
    }
    // Account creation already stored the bootstrap pages.
    assert!(!open().scan(Table::Meta, b"boot/").await.unwrap().is_empty());
    mock.stop().await;
    {
        let c = RealClient::with_storage(http.clone(), open(), platform.clone());
        let st = c.load().await.expect("offline load");
        assert_eq!(st.lock, pr_client::LockState::Locked);
        assert_eq!(st.connection, pr_client::Connection::Offline);
        assert!(
            c.unlock_with_password(SecretString::from("wrong password!"))
                .await
                .is_err()
        );
        let st = c
            .unlock_with_password(SecretString::from(PW))
            .await
            .expect("offline unlock");
        assert_eq!(st.lock, pr_client::LockState::Unlocked);
        assert_eq!(st.connection, pr_client::Connection::Offline);
        assert_eq!(names(&c).await, ["Bank"]);
        c.vault()
            .create(login("Forum", "bob", "pw-forum"))
            .await
            .unwrap();
        assert_eq!(c.status().pending_writes, 1);
        assert_eq!(c.sync().now().await, Err(pr_client::ClientError::Offline));
    }
    // The next offline session still has the new item (from the outbox).
    {
        let c = RealClient::with_storage(http.clone(), open(), platform.clone());
        c.load().await.unwrap();
        c.unlock_with_password(SecretString::from(PW))
            .await
            .unwrap();
        assert_eq!(names(&c).await, ["Bank", "Forum"]);
    }
    // A damaged stored chain fails closed.
    {
        let store = open();
        let rows = store.scan(Table::Meta, b"boot/").await.unwrap();
        let (k, mut v) = rows[0].clone();
        let n = v.len();
        v[n / 2] ^= 0x55;
        store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key: k,
                value: v,
            }])
            .await
            .unwrap();
        let c = RealClient::with_storage(http.clone(), open(), platform.clone());
        assert!(c.load().await.is_err(), "damaged chain accepted");
        assert_eq!(c.status().lock, pr_client::LockState::NoAccount);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn totp_codes_from_a_stored_secret() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");

    let mut draft = login("Git", "dana", "pw-git");
    draft.fields.push(FieldDraft::new(
        FieldKind::Totp,
        "TOTP",
        "otpauth://totp/Git:dana?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8",
    ));
    let item = a.vault().create(draft).await.unwrap();
    assert!(item.summary.has_totp);
    let code = a.totp().code(item.summary.id.clone()).await.unwrap();
    assert_eq!(code.code.expose().len(), 8);
    assert!(code.code.expose().bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(code.period, 30);
    assert!((1..=30).contains(&code.remaining));

    // No TOTP field: not found; setup parsing fails closed.
    let plain = a.vault().create(login("Wiki", "dana", "pw")).await.unwrap();
    assert!(a.totp().code(plain.summary.id).await.is_err());
    let setup = a
        .totp()
        .parse_setup(SecretString::from(
            "otpauth://totp/ACME:dana?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256",
        ))
        .await
        .unwrap();
    assert_eq!(setup.algorithm, "SHA256");
    assert_eq!(setup.issuer.as_deref(), Some("ACME"));
    assert!(
        a.totp()
            .parse_setup(SecretString::from(
                "otpauth://totp/x?secret=GEZD&algorithm=MD5"
            ))
            .await
            .is_err()
    );
}

/// The health report (C-10) on the real client: weak, reused, sites that
/// offer TOTP, logins without an address; computed offline.
#[tokio::test(flavor = "multi_thread")]
async fn health_report_finds_weak_reused_and_missing_factors() {
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(RealSigner::new()),
        ..Config::default()
    };
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");

    let strong = "k9#Vq2!xLm8@Zr4t";
    let mut git = login("Git", "dana", strong);
    git.uris[0].uri = "https://github.com/login".to_owned();
    let git = a.vault().create(git).await.unwrap();
    let weak = a
        .vault()
        .create(login("Forum", "dana", "Sommer2024!"))
        .await
        .unwrap();
    let reuse = a
        .vault()
        .create(login("Shop", "dana", strong))
        .await
        .unwrap();
    let mut bare = login("Router", "admin", "hT6$wq9Lz3!pRm2N");
    bare.uris.clear();
    let bare = a.vault().create(bare).await.unwrap();

    let r = a.health().report().await.unwrap();
    let ids = |v: &[pr_client::ItemSummary]| v.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
    assert_eq!(r.checked, 4);
    assert_eq!(ids(&r.weak), vec![weak.summary.id.clone()]);
    assert_eq!(r.reused.len(), 1);
    let mut group = ids(&r.reused[0]);
    group.sort_by(|x, y| x.as_str().cmp(y.as_str()));
    let mut want = vec![git.summary.id.clone(), reuse.summary.id.clone()];
    want.sort_by(|x, y| x.as_str().cmp(y.as_str()));
    assert_eq!(group, want);
    assert!(r.old.is_empty());
    assert_eq!(ids(&r.totp_offered), vec![git.summary.id.clone()]);
    assert_eq!(r.no_second_factor.len(), 3);
    assert_eq!(ids(&r.no_url), vec![bare.summary.id.clone()]);
    // Three of four logins have findings (weak or reused).
    assert_eq!(r.score, 25);
    assert!(r.compromised.is_none());
}

/// Item history and restore (`08` §4.5, `spec/protocol.md` §6.7) on the
/// real client: committed revisions with device and changes, a pending
/// local change on top, restore writes the old content as a new revision
/// and keeps the replaced password in the password history.
#[tokio::test(flavor = "multi_thread")]
async fn history_lists_revisions_and_restore_brings_old_content_back() {
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(RealSigner::new()),
        ..Config::default()
    };
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    let item = a
        .vault()
        .create(login("Mail", "erin", "first-pw-1"))
        .await
        .unwrap();
    let id = item.summary.id.clone();
    // Not yet synced: one pending revision, current.
    let h = a.vault().history(id.clone()).await.unwrap();
    assert_eq!(h.len(), 1, "{h:?}");
    assert!(h[0].current);
    assert_eq!(h[0].changes, vec!["created".to_owned()]);
    a.sync().now().await.unwrap();

    // Second revision: new password and name.
    let view = a.vault().get(id.clone()).await.unwrap();
    let mut d = login("Mail (new)", "erin", "second-pw-2");
    for (f, v) in d.fields.iter_mut().zip(&view.fields) {
        f.field_id = Some(v.field_id.clone());
    }
    a.vault()
        .update(id.clone(), view.revision, d)
        .await
        .unwrap();
    a.sync().now().await.unwrap();

    let h = a.vault().history(id.clone()).await.unwrap();
    assert_eq!(h.len(), 2, "{h:?}");
    assert!(h[0].current && !h[1].current);
    assert!(h[0].revision > h[1].revision);
    assert_eq!(h[0].device_name.as_deref(), Some("laptop"));
    assert!(
        h[0].changes.contains(&"name".to_owned()),
        "{:?}",
        h[0].changes
    );
    assert!(
        h[0].changes.contains(&"Password".to_owned()),
        "{:?}",
        h[0].changes
    );

    // Restore the first revision.
    let old = h[1].revision;
    let restored = a.vault().restore_revision(id.clone(), old).await.unwrap();
    assert_eq!(restored.summary.name, "Mail");
    let pw = restored
        .fields
        .iter()
        .find(|f| f.kind == FieldKind::Password)
        .and_then(|f| match &f.value {
            FieldValue::Hidden { handle } => Some(handle.clone()),
            _ => None,
        })
        .unwrap();
    let shown = a.vault().reveal(pw).await.unwrap();
    assert_eq!(shown.expose(), "first-pw-1");
    assert_eq!(
        restored.password_history.len(),
        2,
        "{:?}",
        restored.password_history
    );
    // The restore is a pending revision on top; after sync three are kept.
    let h = a.vault().history(id.clone()).await.unwrap();
    assert_eq!(h.len(), 3, "{h:?}");
    a.sync().now().await.unwrap();
    let h = a.vault().history(id.clone()).await.unwrap();
    assert_eq!(h.len(), 3, "{h:?}");
    // Restoring the current revision changes nothing; an unknown one fails.
    a.vault()
        .restore_revision(id.clone(), h[0].revision)
        .await
        .unwrap();
    assert_eq!(a.vault().history(id.clone()).await.unwrap().len(), 3);
    assert!(matches!(
        a.vault().restore_revision(id.clone(), 999).await,
        Err(pr_client::ClientError::NotFound { .. })
    ));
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
    // Device rename (SCR-10): B names itself, A sees it after a sync; bad
    // names are refused.
    b.devices()
        .rename_this_device("  Work phone ")
        .await
        .unwrap();
    // The same name again writes no chain entry (SCR-10): the server's chain
    // stays as long as it was.
    let account: [u8; 16] = a.status().account.unwrap().account_id.to_bytes();
    let entries = || mock.chain_len(&account).unwrap();
    let after_rename = entries();
    b.devices().rename_this_device("Work phone").await.unwrap();
    b.devices()
        .rename_this_device(" Work phone  ")
        .await
        .unwrap();
    assert_eq!(entries(), after_rename, "the same name wrote an entry");
    a.sync().now().await.unwrap();
    for c in [&a, &b] {
        let mut names: Vec<String> = c
            .devices()
            .list()
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect();
        names.sort();
        assert_eq!(names, ["Work phone", "laptop"]);
    }
    // The list the user confirms before a revocation names it the same.
    let stay = a.devices().stay_preview(None).await.unwrap().devices;
    assert!(stay.iter().any(|d| d.device.name == "Work phone"));
    for bad in ["  ", &"x".repeat(65), "x\n00000000  Phone", "x\u{1b}[2K"] {
        assert!(b.devices().rename_this_device(bad).await.is_err());
    }
    assert_eq!(entries(), after_rename);
    // A renames after B did: it must first take B's entry over.
    b.devices().rename_this_device("Phone 2").await.unwrap();
    assert_eq!(entries(), after_rename + 1, "a new name writes one entry");
    a.devices().rename_this_device("Desk").await.unwrap();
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

/// Both devices rename the same item before syncing: the merge keeps one
/// name and stores the other as a conflict entry, and the sync report,
/// sync state and status count it (no longer always 0).
#[tokio::test(flavor = "multi_thread")]
async fn conflicting_edits_are_counted() {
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
    assert_eq!(b.sync().state().await.unwrap().conflicts, 0);
    for (c, name) in [(&a, "Wiki (A)"), (&b, "Wiki (B)")] {
        let view = c.vault().get(item.summary.id.clone()).await.unwrap();
        let mut d = login(name, "carol", "pw-1");
        d.fields.clear();
        for f in &view.fields {
            d.fields.push(FieldDraft {
                field_id: Some(f.field_id.clone()),
                kind: f.kind.clone(),
                label: f.label.clone(),
                section: None,
                sensitive: f.sensitive,
                value: pr_client::FieldInput::Keep,
            });
        }
        c.vault()
            .update(item.summary.id.clone(), view.revision, d)
            .await
            .unwrap();
    }
    a.sync().now().await.unwrap();
    let r = b.sync().now().await.unwrap();
    assert!(r.new_conflicts >= 1, "{r:?}");
    let st = b.sync().state().await.unwrap();
    assert_eq!(st.conflicts, r.new_conflicts, "{st:?}");
    assert_eq!(st.status.conflicts, r.new_conflicts, "{st:?}");
}

/// C-11: register a passkey through the real client (new login), list it for
/// the RP, sign an assertion and verify it like a relying party; UV only with
/// a proof; wrong origins, unknown credentials and the trash fail closed.
#[tokio::test(flavor = "multi_thread")]
async fn passkeys_register_list_and_sign() {
    use pr_client::{
        AccessProof, Origin, PasskeyCreateRequest, PasskeyGetRequest, UserVerification,
    };
    use pr_vault::passkey;
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");

    let origin = Origin::new("https", "login.example.com", None).unwrap();
    let created = a
        .passkeys()
        .create(
            PasskeyCreateRequest {
                rp_id: "example.com".into(),
                rp_name: "Example".into(),
                user_name: "erin".into(),
                user_handle: vec![9; 16],
                challenge: b"register-challenge".to_vec(),
                item_id: None,
                user_verification: UserVerification::Preferred,
                proof: None,
                replace: Vec::new(),
            },
            origin.clone(),
        )
        .await
        .unwrap();
    assert_eq!(
        created.authenticator_data[32] & 0x05,
        0x01,
        "UP without proof, no UV"
    );
    let item = a.vault().get(created.item_id.clone()).await.unwrap();
    assert_eq!(item.summary.name, "Example");
    assert_eq!(item.passkeys.len(), 1);

    let list = a
        .passkeys()
        .list("example.com", origin.clone())
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].credential_id, created.credential_id);
    assert_eq!(list[0].user_name, "erin");
    let evil = Origin::new("https", "example.com.evil.test", None).unwrap();
    assert!(
        a.passkeys()
            .list("example.com", evil.clone())
            .await
            .is_err()
    );
    let plain = Origin::new("http", "example.com", None).unwrap();
    assert!(a.passkeys().list("example.com", plain).await.is_err());

    let get = |proof: Option<AccessProof>, uv: UserVerification| PasskeyGetRequest {
        rp_id: "example.com".into(),
        challenge: b"login-challenge".to_vec(),
        credential_id: created.credential_id.clone(),
        user_verification: uv,
        proof,
    };
    // Required without a proof: refused.
    assert!(matches!(
        a.passkeys()
            .get(get(None, UserVerification::Required), origin.clone())
            .await,
        Err(pr_client::ClientError::RepromptRequired)
    ));
    let assertion = a
        .passkeys()
        .get(
            get(
                Some(AccessProof::Password(SecretString::from(PW))),
                UserVerification::Required,
            ),
            origin.clone(),
        )
        .await
        .unwrap();
    assert_eq!(assertion.user_handle, vec![9; 16]);
    assert_eq!(
        assertion.authenticator_data[32] & 0x05,
        0x05,
        "UP and UV with proof"
    );

    // Verify as the RP: COSE key from registration, client data rebuilt.
    let cose = &created.public_key;
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(&cose[10..42]);
    sec1.extend_from_slice(&cose[45..77]);
    let cdj =
        passkey::client_data_json(false, b"login-challenge", "https://login.example.com").unwrap();
    let mut msg = assertion.authenticator_data.clone();
    msg.extend_from_slice(&pr_crypto::webauthn::sha256(&cdj));
    pr_crypto::webauthn::es256_verify(&sec1, &msg, &assertion.signature).expect("RP verifies");

    // Unknown credential and an item in the trash fail closed.
    let mut unknown = get(None, UserVerification::Preferred);
    unknown.credential_id = passkey::base64url(&[1; 32]);
    assert!(a.passkeys().get(unknown, origin.clone()).await.is_err());
    a.vault().trash(created.item_id.clone()).await.unwrap();
    assert!(
        a.passkeys()
            .get(get(None, UserVerification::Preferred), origin.clone())
            .await
            .is_err()
    );
    assert!(
        a.passkeys()
            .list("example.com", origin)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Autofill candidates of the real client (C-08): hits by host, related by
/// registrable domain (private PSL entries count), never across ports or
/// from `http` to `https`, regex and `never` modes.
#[tokio::test(flavor = "multi_thread")]
async fn autofill_candidates_follow_the_matching_rules() {
    use pr_client::{MatchMode, Origin, Site};
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");
    let with = |name: &str, uri: &str, mode: pr_client::MatchMode| {
        let mut d = login(name, "dana", "pw");
        d.uris = vec![UriView {
            uri: uri.to_owned(),
            match_mode: mode,
        }];
        d
    };
    for d in [
        with("Shop", "https://www.shop.co.uk", MatchMode::Host),
        with("ShopAdmin", "https://admin.shop.co.uk", MatchMode::Host),
        with("Pages", "https://alice.github.io", MatchMode::Host),
        with("Port", "https://shop.co.uk:8443", MatchMode::Host),
        with("Regex", r"https://shop\.co\.uk/.*", MatchMode::Regex),
        with("Never", "https://shop.co.uk", MatchMode::Never),
    ] {
        a.vault().create(d).await.unwrap();
    }
    let site = |url: &str| Site::Web {
        origin: Origin::parse(url).unwrap(),
        url: Some(url.to_owned()),
    };
    let names =
        |c: &[pr_client::Candidate]| c.iter().map(|x| x.item.name.clone()).collect::<Vec<_>>();

    let c = a
        .autofill()
        .candidates(site("https://shop.co.uk/login"))
        .await
        .unwrap();
    assert_eq!(names(&c.hits), ["Regex", "Shop"]);
    assert_eq!(names(&c.related), ["ShopAdmin"]);

    let c = a
        .autofill()
        .candidates(site("https://bob.github.io/"))
        .await
        .unwrap();
    assert!(c.hits.is_empty() && c.related.is_empty());

    let c = a
        .autofill()
        .candidates(site("http://shop.co.uk/"))
        .await
        .unwrap();
    assert!(c.hits.is_empty() && c.related.is_empty());

    let shop = a.vault().list(ListFilter::default()).await.unwrap();
    let port = shop.iter().find(|s| s.name == "Port").unwrap();
    let cl = a
        .autofill()
        .classify(site("https://shop.co.uk/"), port.id.clone())
        .await
        .unwrap();
    assert_eq!(cl.level, pr_client::MatchLevel::Unrelated);
    assert_eq!(cl.reason, Some(pr_client::MismatchReason::OtherPort));

    // "Fill and remember" (E-03): a Related item gains the page's origin and
    // becomes a hit; a hit or an Unrelated item is refused.
    let admin = shop.iter().find(|s| s.name == "ShopAdmin").unwrap();
    let v = a
        .autofill()
        .remember_site(site("https://shop.co.uk/login"), admin.id.clone())
        .await
        .expect("remember a related site");
    assert!(v.uris.iter().any(|u| u.uri == "https://shop.co.uk"));
    let c = a
        .autofill()
        .candidates(site("https://shop.co.uk/login"))
        .await
        .unwrap();
    assert!(names(&c.hits).contains(&"ShopAdmin".to_owned()));
    assert!(
        a.autofill()
            .remember_site(site("https://shop.co.uk/login"), admin.id.clone())
            .await
            .is_err()
    );
    assert!(
        a.autofill()
            .remember_site(site("https://shop.co.uk/"), port.id.clone())
            .await
            .is_err()
    );
}

/// Live sync (S-07): A follows the event stream; a change B pushes reaches
/// A through a hint and a verified sync within a second.
#[tokio::test(flavor = "multi_thread")]
async fn live_sync_follows_the_event_stream() {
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
    a.sync().now().await.expect("sync A");
    let b = RealClient::new(http.clone());
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), device("desktop"))
        .await
        .expect("kit login");
    b.sync().now().await.expect("sync B");
    a.sync().now().await.expect("sync A again");

    let pushed_at = std::sync::Mutex::new(None);
    let (watched, ()) = tokio::join!(
        tokio::time::timeout(std::time::Duration::from_secs(10), a.watch_once()),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            b.vault()
                .create(login("Live", "bob", "s3cret-live"))
                .await
                .unwrap();
            b.sync().now().await.expect("sync B push");
            *pushed_at.lock().unwrap() = Some(std::time::Instant::now());
        }
    );
    let report = watched.expect("a hint within 10 s").expect("watch");
    let report = report.expect("a hint, not a closed stream");
    assert!(report.pulled >= 1, "{report:?}");
    let pushed = pushed_at.lock().unwrap().expect("B pushed");
    assert!(pushed.elapsed() < std::time::Duration::from_secs(1));
    let names = names(&a).await;
    assert!(names.iter().any(|n| n == "Live"), "{names:?}");

    // Locked: no watching.
    a.lock().await.unwrap();
    assert_eq!(a.watch_once().await, Err(pr_client::ClientError::Locked));
}

/// Attachments (C-12): add uploads an encrypted blob, get downloads,
/// checks `H(blob)` and opens it, remove drops the reference; a second
/// device of the account reads the attachment after a sync.
#[tokio::test(flavor = "multi_thread")]
async fn attachments_round_trip() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");
    let item = a.vault().create(login("Bank", "dana", "pw")).await.unwrap();
    let id = item.summary.id.clone();
    // Several upload chunks (4 MiB), two download ranges (8 MiB) and many
    // 64 KiB chunks.
    let content: Vec<u8> = (0..9 * 1024 * 1024 + 17).map(|i| (i % 253) as u8).collect();
    let att = a
        .vault()
        .add_attachment(id.clone(), "statement.pdf", content.clone().into())
        .await
        .expect("add attachment");
    assert_eq!(att.size, content.len() as u64);
    let view = a.vault().get(id.clone()).await.unwrap();
    assert_eq!(view.attachments.len(), 1);
    assert_eq!(view.attachments[0].name, "statement.pdf");
    let back = a
        .vault()
        .attachment(id.clone(), att.id.clone())
        .await
        .expect("download");
    assert_eq!(back.expose(), &content[..]);
    let small = a
        .vault()
        .add_attachment(id.clone(), "note.txt", b"hello".to_vec().into())
        .await
        .unwrap();
    assert_eq!(
        a.vault()
            .attachment(id.clone(), small.id.clone())
            .await
            .unwrap()
            .expose(),
        b"hello"
    );
    a.vault()
        .remove_attachment(id.clone(), att.id.clone())
        .await
        .unwrap();
    let view = a.vault().get(id.clone()).await.unwrap();
    assert_eq!(view.attachments.len(), 1);
    assert!(a.vault().attachment(id.clone(), att.id).await.is_err());
}

/// Generator history (`07` §4.4, E-07): passwords and passphrases generated
/// while unlocked are kept for the session, newest first; locking drops
/// them and a locked client does not answer.
#[tokio::test(flavor = "multi_thread")]
async fn generator_history_lives_for_the_session() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let a = RealClient::new(Arc::new(HyperHttp::new()));
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");

    let p1 = a
        .generator()
        .password(PasswordOptions {
            length: 24,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: false,
            easy_to_type: false,
        })
        .await
        .unwrap();
    let p2 = a
        .generator()
        .passphrase(PassphraseOptions {
            words: 4,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
        })
        .await
        .unwrap();
    let h = a.generator().history().await.unwrap();
    assert_eq!(h.len(), 2);
    assert_eq!(h[0].value.expose(), p2.expose());
    assert_eq!(h[1].value.expose(), p1.expose());
    assert!(h[0].created_at > 0);

    a.lock().await.unwrap();
    assert!(a.generator().history().await.is_err());
    // Generated while locked: allowed, but not remembered.
    let _ = a
        .generator()
        .passphrase(PassphraseOptions {
            words: 4,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
        })
        .await
        .unwrap();
    a.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert!(a.generator().history().await.unwrap().is_empty());
}

/// E-04 security log: the chain's device entry and the locally stored
/// "emergency kit shown" entry, also after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn security_log_shows_chain_and_kit_entries() {
    use pr_client::SecurityEventKind as K;
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let dir = std::env::temp_dir().join(format!("pr-real-seclog-{}", std::process::id()));
    let db = dir.join("store.sqlite");
    let platform = Arc::new(TestPlatform(Default::default()));
    let http = Arc::new(HyperHttp::new());
    {
        let store = Arc::new(pr_store::SqliteStore::open(&db).unwrap());
        let c = RealClient::with_storage(http.clone(), store, platform.clone());
        c.load().await.unwrap();
        c.onboarding()
            .create_account(&link, SecretString::from(PW), device("cli"))
            .await
            .unwrap();
        let log = c.account().security_log().await.unwrap();
        assert!(log.iter().any(|e| e.kind == K::DeviceAdded));
        c.account()
            .emergency_kit(pr_client::AccessProof::Password(SecretString::from(PW)))
            .await
            .unwrap();
        let log = c.account().security_log().await.unwrap();
        assert_eq!(
            log.iter()
                .filter(|e| e.kind == K::EmergencyKitShown)
                .count(),
            1
        );
        c.lock().await.unwrap();
    }
    let store = Arc::new(pr_store::SqliteStore::open(&db).unwrap());
    let c = RealClient::with_storage(http.clone(), store, platform.clone());
    c.load().await.unwrap();
    c.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    let log = c.account().security_log().await.unwrap();
    assert_eq!(
        log.iter()
            .filter(|e| e.kind == K::EmergencyKitShown)
            .count(),
        1
    );
    assert!(log.iter().any(|e| e.kind == K::DeviceAdded));
    drop(c);
    let _ = std::fs::remove_dir_all(&dir);
    mock.stop().await;
}

/// A-03: the connection check before and after the account exists, and
/// against an address where nothing listens.
#[tokio::test(flavor = "multi_thread")]
async fn connection_check_steps() {
    use pr_client::{DiagOutcome, DiagStep};
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    let mock = MockServer::start(cfg).await.unwrap();
    let base = mock.base_url();
    let http = Arc::new(HyperHttp::new());
    let a = RealClient::new(http.clone());
    let outcome = |r: &[pr_client::DiagResult], s: DiagStep| {
        r.iter().find(|x| x.step == s).unwrap().outcome.clone()
    };

    // No account: reachable, signature self-check only.
    let r = a.diagnostics().check_server(&base).await.unwrap();
    assert_eq!(r.len(), 7);
    assert_eq!(outcome(&r, DiagStep::Tcp), DiagOutcome::Ok);
    assert_eq!(
        outcome(&r, DiagStep::ServerIdentity),
        DiagOutcome::NotObservable
    );
    assert_eq!(outcome(&r, DiagStep::Auth), DiagOutcome::NotObservable);

    // Nothing listens: TCP fails, the rest is skipped.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let r = a.diagnostics().check_server(&dead).await.unwrap();
    assert!(matches!(
        outcome(&r, DiagStep::Tcp),
        DiagOutcome::Failed { .. }
    ));
    assert_eq!(outcome(&r, DiagStep::ServerIdentity), DiagOutcome::Skipped);
    assert!(a.diagnostics().check_server("ftp://x").await.is_err());

    // With an account: pinned identity, session and vault state check.
    let token = mock.add_invite(None);
    let link = invite_link(&base, &mock.server_id(), &token);
    a.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");
    a.sync().now().await.expect("sync");
    let r = a.diagnostics().check_server(&base).await.unwrap();
    assert_eq!(
        outcome(&r, DiagStep::ServerIdentity),
        DiagOutcome::Ok,
        "{r:?}"
    );
    assert_eq!(outcome(&r, DiagStep::Auth), DiagOutcome::Ok, "{r:?}");
    assert_eq!(outcome(&r, DiagStep::Vault), DiagOutcome::Ok, "{r:?}");
}

/// Signs in on a new device `days` after the last change, with the cleaning
/// that `passreachd` runs every day. Pages of two commits, so that the first
/// one needs a record that was superseded on a later page.
async fn new_device_after(days: i64) {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.signer = Some(RealSigner::new());
    cfg.limits.page = 2;
    cfg.retention_every = Some(std::time::Duration::from_millis(20));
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
    let mut first = None;
    for name in ["Mail", "Bank", "Shop"] {
        let item = a.vault().create(login(name, "alice", "pw")).await.unwrap();
        a.sync().now().await.expect("sync");
        first.get_or_insert(item);
    }
    let mail = first.unwrap();
    let draft = login("Mail", "alice2", "pw2");
    a.vault()
        .update(mail.summary.id.clone(), mail.revision, draft)
        .await
        .unwrap();
    a.sync().now().await.expect("sync");
    mock.advance_clock(days * 86_400);
    // Many rounds of the cleaning.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let b = RealClient::new(http);
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), device("new"))
        .await
        .expect("a new device signs in");
    let items = b.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(items.len(), 3, "after {days} days");
    let edited = |i: &&pr_client::ItemSummary| i.subtitle.as_deref() == Some("alice2");
    assert_eq!(items.iter().filter(edited).count(), 1);
    mock.stop().await;
}

/// Whoever lost every other device still gets at the vault, however old it
/// is. If this fails with `SnapshotRequired`, the server deleted history that
/// the client cannot do without (`Config::retain_history`, ADR 0737).
#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_signs_in_after_the_retention() {
    new_device_after(91).await;
    new_device_after(401).await;
}
