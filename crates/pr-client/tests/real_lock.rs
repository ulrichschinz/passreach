// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Locking and "ask again" of the real client (ADR 0710, 0714): the lock
//! waits for nothing, also with an unsent change, a sync that holds the
//! gate and a server that never answers; unsent changes survive it; items
//! with "ask again" need the master password for every way to their values.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "integration test")]

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::time::Duration;

use pr_client::platform::{Argon2Hint, FixedPlatform, Platform, PlatformError};
use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, BoxFuture, Client, ClientError, DeviceInfo, DevicePlatform, FieldDraft,
    FieldInput, FieldKind, FieldValue, ItemDraft, ItemView, ListFilter, LockState, SecretBytes,
    SecretHandle, SecretString,
};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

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

const PASS: u8 = 0;
/// Accepts requests and never answers.
const SILENT: u8 = 1;
/// The server gets and handles the request, its answer never arrives.
const ANSWER_LOST: u8 = 2;
/// The same for a new password envelope only.
const PUT_LOST: u8 = 3;
/// The server handles the new password envelope, then the connection breaks.
const PUT_BREAKS: u8 = 4;

/// The network with a switch; it has no time limit of its own.
struct Line {
    inner: HyperHttp,
    mode: AtomicU8,
    /// Requests that will never be answered.
    hanging: AtomicU32,
}

impl Line {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: HyperHttp::new(),
            mode: AtomicU8::new(PASS),
            hanging: AtomicU32::new(0),
        })
    }
    fn set(&self, mode: u8) {
        self.hanging.store(0, Ordering::SeqCst);
        self.mode.store(mode, Ordering::SeqCst);
    }
    async fn hangs(&self) {
        while self.hanging.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

impl Http for Line {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let mode = self.mode.load(Ordering::SeqCst);
            // Only the push loses its answer, so that the sync gets there.
            let put = req.method == "PUT" && req.url.ends_with("/account/envelope");
            let logout = req.url.ends_with("/auth/logout");
            let lose =
                (mode == ANSWER_LOST && req.method == "POST" && req.url.ends_with("/commits"))
                    || (mode == PUT_LOST && put);
            if mode != SILENT {
                let r = self.inner.send(req).await;
                if mode == PUT_BREAKS && put {
                    assert_eq!(r.unwrap().status, 200);
                    return Err(SyncError::Offline);
                }
                if !lose {
                    return r;
                }
                assert_eq!(r.unwrap().status, 200, "the push was not accepted");
            }
            // The logout of a lock is sent on its own, perhaps before what the
            // test waits for has begun.
            if !logout {
                self.hanging.fetch_add(1, Ordering::SeqCst);
            }
            core::future::pending().await
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.inner.stream(req)
    }
    fn detach(&self, task: SyncFuture<'static, ()>) {
        self.inner.detach(task);
    }
}

async fn mock() -> MockServer {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    })
    .await
    .unwrap()
}

/// A client with an account; `stored`: with a local store.
async fn account(mock: &MockServer, line: &Arc<Line>, stored: bool) -> Arc<RealClient> {
    let platform = Arc::new(FixedPlatform::new(1_000, 1));
    account_on(mock, line, stored.then_some(platform as Arc<dyn Platform>)).await
}

async fn account_on(
    mock: &MockServer,
    line: &Arc<Line>,
    platform: Option<Arc<dyn Platform>>,
) -> Arc<RealClient> {
    let c = if let Some(platform) = platform {
        let store = Arc::new(pr_store::MemoryStore::new());
        RealClient::with_storage(line.clone(), store, platform)
    } else {
        RealClient::new(line.clone())
    };
    let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
    c.onboarding()
        .create_account(
            &link,
            SecretString::from(PW),
            DeviceInfo {
                name: "laptop".to_owned(),
                platform: DevicePlatform::Cli,
            },
        )
        .await
        .unwrap();
    Arc::new(c)
}

fn login(name: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Password, "Password", "s3cret"),
            FieldDraft::new(FieldKind::Totp, "Code", "JBSWY3DPEHPK3PXP"),
        ],
        ..ItemDraft::default()
    }
}

fn password_of(v: &ItemView) -> SecretHandle {
    v.fields
        .iter()
        .find_map(|f| match &f.value {
            FieldValue::Hidden { handle } if f.kind == FieldKind::Password => Some(handle.clone()),
            _ => None,
        })
        .unwrap()
}

async fn names(c: &RealClient) -> Vec<String> {
    let l = c.vault().list(ListFilter::default()).await.unwrap();
    l.into_iter().map(|i| i.name).collect()
}

/// Fails the test instead of hanging it.
async fn soon<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), f)
        .await
        .expect("still waiting")
}

/// X-LOCKHANG, with and without a local store: an unsent change, a sync
/// that holds the gate and a server that never answers. The lock is done in
/// its first step, the hanging sync ends, and the change goes out after the
/// next unlock.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_does_not_hold_up_the_lock() {
    for stored in [true, false] {
        let mock = mock().await;
        let line = Line::new();
        let c = account(&mock, &line, stored).await;
        let first = c.vault().create(login("First")).await.unwrap();
        c.sync().now().await.unwrap();

        line.set(SILENT);
        c.vault().create(login("Second")).await.unwrap();
        let bg = Arc::clone(&c);
        let sync = tokio::spawn(async move { bg.sync().now().await });
        soon(line.hangs()).await;

        // Locked before anything is awaited.
        let lock = c.lock();
        assert_eq!(c.status().lock, LockState::Locked);
        assert!(matches!(
            c.vault().reveal(password_of(&first)).await,
            Err(ClientError::Locked)
        ));
        let short = Duration::from_millis(200);
        let st = tokio::time::timeout(short, lock).await.unwrap().unwrap();
        assert_eq!(st.lock, LockState::Locked);
        let r = soon(sync).await.unwrap();
        assert!(matches!(r, Err(ClientError::Locked)), "{r:?}");

        line.set(PASS);
        soon(c.unlock_with_password(PW.into())).await.unwrap();
        assert_eq!(names(&c).await, ["First", "Second"], "stored: {stored}");
        assert_eq!(c.status().pending_writes, 1);
        assert_eq!(soon(c.sync().now()).await.unwrap().pushed, 1);
        mock.stop().await;
    }
}

/// Without a store the changes live on in memory: over several locks, also
/// if a lock cuts the unlock before it has the vaults back.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_a_store_keeps_changes_over_several_locks() {
    let mock = mock().await;
    let line = Line::new();
    let c = account(&mock, &line, false).await;
    c.sync().now().await.unwrap();
    c.vault().create(login("Kept")).await.unwrap();
    for _ in 0..2 {
        c.lock().await.unwrap();
        line.set(SILENT);
        let bg = Arc::clone(&c);
        let unlock = tokio::spawn(async move { bg.unlock_with_password(PW.into()).await });
        soon(line.hangs()).await;
        c.lock().await.unwrap();
        assert!(soon(unlock).await.unwrap().is_err());
        c.lock().await.unwrap();
        line.set(PASS);
        soon(c.unlock_with_password(PW.into())).await.unwrap();
        assert_eq!(names(&c).await, ["Kept"]);
        assert_eq!(c.status().pending_writes, 1);
    }
    assert_eq!(c.sync().now().await.unwrap().pushed, 1);
    c.lock().await.unwrap();
    soon(c.unlock_with_password(PW.into())).await.unwrap();
    assert_eq!(names(&c).await, ["Kept"]);
    assert_eq!(c.status().pending_writes, 0);
    mock.stop().await;
}

/// The lock cuts a push the server has accepted: the change is neither lost
/// nor doubled, and the server stays trusted.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_cut_by_the_lock_is_settled_after_the_unlock() {
    let mock = mock().await;
    let line = Line::new();
    let c = account(&mock, &line, true).await;
    line.set(ANSWER_LOST);
    c.vault().create(login("Once")).await.unwrap();
    let bg = Arc::clone(&c);
    let sync = tokio::spawn(async move { bg.sync().now().await });
    soon(line.hangs()).await;
    c.lock().await.unwrap();
    assert!(soon(sync).await.unwrap().is_err());

    line.set(PASS);
    soon(c.unlock_with_password(PW.into())).await.unwrap();
    assert_eq!(names(&c).await, ["Once"]);
    soon(c.sync().now()).await.unwrap();
    assert_eq!(c.status().pending_writes, 0);
    assert_eq!(c.status().conflicts, 0);
    c.lock().await.unwrap();
    soon(c.unlock_with_password(PW.into())).await.unwrap();
    assert_eq!(names(&c).await, ["Once"]);
    mock.stop().await;
}

/// A lock during an unlock wins, whatever the unlock is waiting for.
#[tokio::test(flavor = "multi_thread")]
async fn a_lock_during_an_unlock_wins() {
    let mock = mock().await;
    let line = Line::new();
    let c = account(&mock, &line, true).await;
    c.lock().await.unwrap();
    line.set(SILENT);
    let bg = Arc::clone(&c);
    let unlock = tokio::spawn(async move { bg.unlock_with_password(PW.into()).await });
    soon(line.hangs()).await;
    c.lock().await.unwrap();
    let r = soon(unlock).await.unwrap();
    assert!(matches!(r, Err(ClientError::Locked)), "{r:?}");
    assert_eq!(c.status().lock, LockState::Locked);
    line.set(PASS);
    soon(c.unlock_with_password(PW.into())).await.unwrap();
    mock.stop().await;
}

fn reprompt<T: core::fmt::Debug>(r: Result<T, ClientError>) {
    assert!(matches!(r, Err(ClientError::RepromptRequired)), "{r:?}");
}

/// "Ask again": refused without the master password, given after it, asked
/// again after a lock; switching it off or unhiding a field needs it too.
#[tokio::test(flavor = "multi_thread")]
async fn ask_again_items_need_the_master_password() {
    let mock = mock().await;
    let c = account(&mock, &Line::new(), true).await;
    let made = c
        .vault()
        .create(ItemDraft {
            reprompt: true,
            ..login("Bank")
        })
        .await
        .unwrap();
    let id = made.summary.id.clone();
    let handle = password_of(&made);
    let file = c
        .vault()
        .add_attachment(id.clone(), "tan.txt", SecretBytes::new(vec![7; 9]))
        .await
        .unwrap();
    let keep = |reprompt: bool, sensitive: bool| ItemDraft {
        reprompt,
        fields: made
            .fields
            .iter()
            .map(|f| FieldDraft {
                field_id: Some(f.field_id.clone()),
                sensitive,
                value: FieldInput::Keep,
                ..FieldDraft::new(f.kind.clone(), &f.label, "")
            })
            .collect(),
        ..login("Bank")
    };
    let v = c.vault();
    reprompt(v.reveal(handle.clone()).await);
    reprompt(c.totp().code(id.clone()).await);
    reprompt(v.attachment(id.clone(), file.id.clone()).await);
    // X-REPROMPT-OFF, both ways around it.
    reprompt(v.update(id.clone(), made.revision, keep(false, true)).await);
    reprompt(v.update(id.clone(), made.revision, keep(true, false)).await);
    // An edit that takes nothing away works as before.
    v.update(id.clone(), made.revision, keep(true, true))
        .await
        .unwrap();

    let password = |p: &str| AccessProof::Password(SecretString::from(p));
    let a = c.account();
    assert!(matches!(
        a.confirm_access(password("nope")).await,
        Err(ClientError::WrongPassword { .. })
    ));
    assert!(
        a.confirm_access(AccessProof::Pin("1234".into()))
            .await
            .is_err()
    );
    reprompt(v.reveal(handle.clone()).await);
    a.confirm_access(password(PW)).await.unwrap();
    assert_eq!(v.reveal(handle.clone()).await.unwrap().expose(), "s3cret");
    c.totp().code(id.clone()).await.unwrap();
    let bytes = v.attachment(id.clone(), file.id).await.unwrap();
    assert_eq!(bytes.expose(), [7; 9]);

    // A lock closes the window.
    c.lock().await.unwrap();
    assert!(matches!(
        a.confirm_access(password(PW)).await,
        Err(ClientError::Locked)
    ));
    c.unlock_with_password(PW.into()).await.unwrap();
    reprompt(v.reveal(handle.clone()).await);
    a.confirm_access(password(PW)).await.unwrap();
    // The lock ended the open forms: this one was filled again (ADR 0730).
    let now = v.get(id.clone()).await.unwrap().revision;
    v.update(id, now, keep(false, true)).await.unwrap();
    c.lock().await.unwrap();
    c.unlock_with_password(PW.into()).await.unwrap();
    assert_eq!(v.reveal(handle).await.unwrap().expose(), "s3cret");
    mock.stop().await;
}

const NEW: &str = "another password 1";

/// The lock cuts a password change the server has accepted. The client says
/// that the outcome is unknown; afterwards the new password opens the vault,
/// also if the old one was used first, and never both fail.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_cut_by_the_lock_locks_nobody_out() {
    for first in [NEW, PW] {
        let mock = mock().await;
        let line = Line::new();
        let c = account(&mock, &line, true).await;
        c.vault().create(login("Mail")).await.unwrap();
        c.sync().now().await.unwrap();
        line.set(PUT_LOST);
        let bg = Arc::clone(&c);
        let change =
            tokio::spawn(async move { bg.account().change_password(PW.into(), NEW.into()).await });
        soon(line.hangs()).await;
        c.lock().await.unwrap();
        let r = soon(change).await.unwrap();
        assert!(matches!(r, Err(ClientError::InvalidState { .. })), "{r:?}");
        line.set(PASS);
        // The old one still opens what this device has, once; the unlock
        // brings the new envelope.
        for p in [first, NEW, NEW] {
            let r = c.unlock_with_password(p.into()).await;
            assert!(r.is_ok(), "first {first:?}, now {p:?}: {r:?}");
            assert_eq!(names(&c).await, ["Mail"]);
            c.lock().await.unwrap();
        }
        let r = c.unlock_with_password(PW.into()).await;
        assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
        mock.stop().await;
    }
}

/// The connection breaks instead: the client looks and finds the change done.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_without_an_answer_is_looked_up() {
    let mock = mock().await;
    let line = Line::new();
    let c = account(&mock, &line, true).await;
    line.set(PUT_BREAKS);
    c.account()
        .change_password(PW.into(), NEW.into())
        .await
        .unwrap();
    line.set(PASS);
    c.lock().await.unwrap();
    c.unlock_with_password(NEW.into()).await.unwrap();
    mock.stop().await;
}

/// A platform whose key derivation waits until the test lets it go on.
struct SlowKdf {
    inner: FixedPlatform,
    slow: AtomicU8,
    waiting: AtomicU32,
}

impl SlowKdf {
    async fn begins(&self) {
        while self.waiting.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    fn go_on(&self) {
        self.slow.store(0, Ordering::SeqCst);
        self.waiting.store(0, Ordering::SeqCst);
    }
}

impl Platform for SlowKdf {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        self.inner.random(buf)
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        self.inner.secure_slot_get(name)
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.inner.secure_slot_put(name, value)
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.inner.secure_slot_delete(name)
    }
    fn argon2_hint(&self) -> Argon2Hint {
        self.inner.argon2_hint()
    }
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        m_kib: u32,
        t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, PlatformError>>> {
        Some(Box::pin(async move {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            while self.slow.load(Ordering::SeqCst) == 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let kdf = pr_crypto::KdfParams::new(m_kib, t, 1).unwrap();
            let key = pr_crypto::argon2id(password.expose(), &salt, &kdf).unwrap();
            Ok(SecretBytes::from(key.as_bytes().to_vec()))
        }))
    }
}

/// A lock while the key is still being derived wins, for the unlock and for
/// "confirm again", also if the vault was unlocked anew meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_lock_during_the_key_derivation_wins() {
    let mock = mock().await;
    let platform = Arc::new(SlowKdf {
        inner: FixedPlatform::new(1_000, 1),
        slow: AtomicU8::new(0),
        waiting: AtomicU32::new(0),
    });
    let c = account_on(&mock, &Line::new(), Some(platform.clone())).await;
    let made = c
        .vault()
        .create(ItemDraft {
            reprompt: true,
            ..login("Bank")
        })
        .await
        .unwrap();

    let slow = || {
        platform.waiting.store(0, Ordering::SeqCst);
        platform.slow.store(1, Ordering::SeqCst);
    };
    slow();
    let bg = Arc::clone(&c);
    let proof = AccessProof::Password(PW.into());
    let confirm = tokio::spawn(async move { bg.account().confirm_access(proof).await });
    soon(platform.begins()).await;
    c.lock().await.unwrap();
    let bg = Arc::clone(&c);
    let unlock = tokio::spawn(async move { bg.unlock_with_password(PW.into()).await });
    platform.go_on();
    let r = soon(confirm).await.unwrap();
    assert!(matches!(r, Err(ClientError::Locked)), "{r:?}");
    soon(unlock).await.unwrap().unwrap();
    reprompt(c.vault().reveal(password_of(&made)).await);

    c.lock().await.unwrap();
    slow();
    let bg = Arc::clone(&c);
    let unlock = tokio::spawn(async move { bg.unlock_with_password(PW.into()).await });
    soon(platform.begins()).await;
    c.lock().await.unwrap();
    platform.go_on();
    let r = soon(unlock).await.unwrap();
    assert!(matches!(r, Err(ClientError::Locked)), "{r:?}");
    assert_eq!(c.status().lock, LockState::Locked);
    mock.stop().await;
}

/// Restoring an old revision never goes around "ask again": neither one from
/// before it was switched on nor one that shows a field the item does not
/// have any more.
#[tokio::test(flavor = "multi_thread")]
async fn old_revisions_do_not_go_around_ask_again() {
    let mock = mock().await;
    let c = account(&mock, &Line::new(), true).await;
    let v = c.vault();
    // Revision 1 without "ask again", 2 with it and the password in the
    // clear, 3 hidden, 4 without the field.
    let mut first = login("Bank");
    first.fields[0].sensitive = false;
    let made = v.create(first).await.unwrap();
    let id = made.summary.id.clone();
    let edit = |sensitive: bool, skip: usize| ItemDraft {
        reprompt: true,
        fields: made
            .fields
            .iter()
            .skip(skip)
            .map(|f| FieldDraft {
                field_id: Some(f.field_id.clone()),
                sensitive,
                value: FieldInput::Keep,
                ..FieldDraft::new(f.kind.clone(), &f.label, "")
            })
            .collect(),
        ..login("Bank")
    };
    c.sync().now().await.unwrap();
    for (revision, draft) in [(1, edit(false, 0)), (2, edit(true, 0))] {
        v.update(id.clone(), revision, draft).await.unwrap();
        c.sync().now().await.unwrap();
    }
    for old in [1, 2] {
        reprompt(v.restore_revision(id.clone(), old).await);
    }
    v.update(id.clone(), 3, edit(true, 1)).await.unwrap();
    c.sync().now().await.unwrap();
    for old in [1, 2, 3] {
        reprompt(v.restore_revision(id.clone(), old).await);
    }
    c.account()
        .confirm_access(AccessProof::Password(PW.into()))
        .await
        .unwrap();
    v.restore_revision(id, 2).await.unwrap();
    mock.stop().await;
}
