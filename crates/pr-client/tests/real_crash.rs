// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Crash safety of the real client (`05` §2.5 "Wiederanlauf", ADR 0750):
//! the client dies at every store transaction and every HTTP request of a
//! session (step `n` is not carried out, so step `n - 1` is the last one the
//! disk or the server saw, whether the client processed it or not). A new
//! client on the same store must then open, offline and online, with every
//! change that was reported as saved, and without copies. In a second
//! session only step `n` fails and the client carries on, which must not
//! lose anything either.
//!
//! The process does not really die here: store and HTTP refuse everything
//! from the crash point on, which leaves the same state behind and lets one
//! test visit every point. That a transaction itself is atomic when the
//! process or browser is killed is the subject of pr-store's kill tests.
//! Kills around single writes of the outbox and of a key rotation are in
//! `real_outbox.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::real::{RealClient, invite_link};
use pr_client::{
    BoxFuture, Client, ClientResult, DeviceInfo, DevicePlatform, ItemDraft, ItemId, ListFilter,
    ListView, Origin, PasskeyCreateRequest, SecretBytes, SecretString, UserVerification,
};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{Entries, MemoryStore, Store, StoreError, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, SyncError, SyncFuture};

/// The outbox of ADR 0720 to 0722 brings `Store::commit_if`, and most tests
/// here need it. Before it is merged this picks the second block. With it
/// the test stores no longer compile until `$old` below becomes `$new`; that
/// is the whole switch.
macro_rules! with_new_outbox {
    ({$($new:tt)*} else {$($old:tt)*}) => { $($old)* };
}

/// Tests that fail without the new outbox.
macro_rules! new_outbox_tests {
    ($($name:ident => $body:expr;)*) => { $(
        with_new_outbox! {
            {
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() { $body.await; }
            } else {
                #[ignore = "needs the outbox of ADR 0720 to 0722"]
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() { $body.await; }
            }
        }
    )* };
}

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

/// When the client dies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    /// Never (counts the steps).
    Never,
    /// Step `n` does not happen any more, nor anything after it.
    Before(usize),
    /// Only step `n` fails (an aborted transaction, a lost request); the
    /// client carries on.
    Only(usize),
}

/// The life of one client process: counts its steps and ends it.
#[derive(Debug)]
struct Life {
    crash: Crash,
    steps: AtomicUsize,
    dead: AtomicBool,
}

impl Life {
    fn new(crash: Crash) -> Arc<Self> {
        Arc::new(Self {
            crash,
            steps: AtomicUsize::new(0),
            dead: AtomicBool::new(false),
        })
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    /// One step; `false` if it must not happen any more.
    fn step(&self) -> bool {
        if self.is_dead() {
            return false;
        }
        let n = self.steps.fetch_add(1, Ordering::SeqCst);
        if self.crash == Crash::Before(n) {
            self.dead.store(true, Ordering::SeqCst);
            return false;
        }
        self.crash != Crash::Only(n)
    }
}

/// The disk, seen by a client that may die.
struct MortalStore {
    disk: Arc<MemoryStore>,
    life: Arc<Life>,
}

fn dead() -> StoreError {
    StoreError::other("the client is dead, or this step fails")
}

impl Store for MortalStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let key = key.to_vec();
        Box::pin(async move {
            // As in IndexedDB, a read takes a turn of the event loop.
            tokio::task::yield_now().await;
            if self.life.is_dead() {
                return Err(dead());
            }
            self.disk.get(table, &key).await
        })
    }

    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        let prefix = prefix.to_vec();
        Box::pin(async move {
            tokio::task::yield_now().await;
            if self.life.is_dead() {
                return Err(dead());
            }
            self.disk.scan(table, &prefix).await
        })
    }

    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            if !self.life.step() {
                return Err(dead());
            }
            self.disk.commit(ops).await
        })
    }

    with_new_outbox! {
        {
            fn commit_if(
                &self,
                guard: pr_store::Guard,
                ops: Vec<StoreOp>,
            ) -> BoxFuture<'_, Result<bool, StoreError>> {
                Box::pin(async move {
                    tokio::task::yield_now().await;
                    if !self.life.step() {
                        return Err(dead());
                    }
                    self.disk.commit_if(guard, ops).await
                })
            }
        } else {}
    }
}

/// The network, seen by a client that may die or be offline.
struct MortalHttp {
    http: HyperHttp,
    life: Arc<Life>,
    offline: Arc<AtomicBool>,
}

impl Http for MortalHttp {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            if self.offline.load(Ordering::SeqCst) {
                return Err(SyncError::Offline);
            }
            if !self.life.step() {
                return Err(SyncError::Transport("the client is dead".into()));
            }
            self.http.send(req).await
        })
    }
}

/// The secure slots, and a quick stand-in for Argon2id (the password
/// derivation is not under test, and every crash point needs several).
#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>);

impl Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        buf.fill(7);
        Ok(())
    }
    fn now(&self) -> u64 {
        0
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        let v = self.0.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(v.map(SecretBytes::from)) })
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.0
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.expose().to_vec());
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: true,
        }
    }
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        _m_kib: u32,
        _t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, PlatformError>>> {
        let mut input = salt.to_vec();
        input.extend_from_slice(password.expose());
        let out = pr_crypto::h(&input).to_vec();
        Some(Box::pin(async move { Ok(SecretBytes::from(out)) }))
    }
}

/// The device under test: what stays when its client dies.
#[derive(Default)]
struct Device {
    disk: Arc<MemoryStore>,
    slots: Arc<Slots>,
}

impl Device {
    fn client(&self, life: &Arc<Life>, offline: &Arc<AtomicBool>) -> RealClient {
        RealClient::with_storage(
            Arc::new(MortalHttp {
                http: HyperHttp::new(),
                life: life.clone(),
                offline: offline.clone(),
            }),
            Arc::new(MortalStore {
                disk: self.disk.clone(),
                life: life.clone(),
            }),
            self.slots.clone(),
        )
    }
}

fn online() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn info(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Chromium,
    }
}

fn pw() -> SecretString {
    SecretString::from(PW)
}

/// An item that is recognised by its notes, whatever its name is.
fn note(mark: &str, name: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        notes: mark.to_owned(),
        ..ItemDraft::default()
    }
}

/// What the user was told is saved.
#[derive(Debug, Default)]
struct Told {
    /// Mark → the names the item may have: the last one reported as saved
    /// and those tried after it.
    items: BTreeMap<String, Vec<String>>,
    trashed: BTreeSet<String>,
    passkeys: Vec<String>,
}

/// One session of the device under test, until it ends or the client dies.
/// `b` is the owner's other device, which changes the vault meanwhile and
/// never dies.
async fn session(a: &RealClient, told: &Mutex<Told>, b: &RealClient) -> ClientResult<()> {
    let create = |mark: &'static str| async move {
        let v = a.vault().create(note(mark, mark)).await?;
        told.lock()
            .unwrap()
            .items
            .insert(mark.to_owned(), vec![mark.to_owned()]);
        ClientResult::Ok(v)
    };
    let rename = |id: ItemId, mark: &'static str, name: &'static str| async move {
        let rev = a.vault().get(id.clone()).await?.revision;
        // From here on the new name may be on disk, reported or not.
        if let Some(names) = told.lock().unwrap().items.get_mut(mark) {
            names.push(name.to_owned());
        }
        a.vault().update(id, rev, note(mark, name)).await?;
        if let Some(names) = told.lock().unwrap().items.get_mut(mark) {
            *names = vec![name.to_owned()];
        }
        ClientResult::Ok(())
    };

    let one = create("one").await?;
    a.sync().now().await?;

    b.vault().create(note("theirs", "theirs")).await.unwrap();
    b.sync().now().await.unwrap();

    rename(one.summary.id.clone(), "one", "one, renamed").await?;
    let two = create("two").await?;
    a.sync().now().await?;
    b.vault()
        .create(note("theirs 2", "theirs 2"))
        .await
        .unwrap();
    b.sync().now().await.unwrap();

    // Several saves at once, while a sync runs.
    let (r1, r2, r3, r4) = tokio::join!(
        create("three"),
        a.sync().now(),
        create("four"),
        rename(one.summary.id.clone(), "one", "one, again"),
    );
    r1?;
    r2?;
    r3?;
    r4?;

    let made = a
        .passkeys()
        .create(
            PasskeyCreateRequest {
                rp_id: "example.com".into(),
                rp_name: "Example".into(),
                user_name: "erin".into(),
                user_handle: vec![9; 16],
                challenge: vec![1; 32],
                item_id: Some(two.summary.id.clone()),
                user_verification: UserVerification::Discouraged,
                proof: None,
                replace: Vec::new(),
            },
            origin(),
        )
        .await?;
    told.lock().unwrap().passkeys.push(made.credential_id);
    let five = create("five").await?;
    a.vault().trash(five.summary.id).await?;
    told.lock().unwrap().trashed.insert("five".to_owned());
    a.lock().await?;
    a.unlock_with_password(pw()).await?;
    create("six").await?;
    Ok(())
}

/// A session of a client that carries on after an error, as a user would:
/// what failed was reported and counts as not saved.
async fn stubborn_session(a: &RealClient, told: &Mutex<Told>, b: &RealClient) {
    let tell = |mark: &str| {
        told.lock()
            .unwrap()
            .items
            .insert(mark.to_owned(), vec![mark.to_owned()]);
    };
    let create = |mark: &'static str| async move {
        if a.vault().create(note(mark, mark)).await.is_ok() {
            tell(mark);
        }
    };
    create("one").await;
    let _ = a.sync().now().await;
    // Early: an online unlock would repair what a later step broke.
    let _ = a.lock().await;
    if a.unlock_with_password(pw()).await.is_err() {
        a.unlock_with_password(pw()).await.expect("second try");
    }
    create("two").await;
    b.vault().create(note("theirs", "theirs")).await.unwrap();
    b.sync().now().await.unwrap();
    if a.sync().now().await.is_ok() {
        tell("theirs");
    }
    create("three").await;
    let _ = a.sync().now().await;
    create("four").await;
    let _ = a.sync().now().await;
    create("five").await;
    let _ = a.sync().now().await;
    create("six").await;
}

fn origin() -> Origin {
    Origin::new("https", "example.com", None).unwrap()
}

/// Mark, name and whether it is in the trash, of every item.
async fn contents(c: &RealClient) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    for view in [ListView::All, ListView::Trash] {
        let trash = view == ListView::Trash;
        let filter = ListFilter {
            view,
            ..ListFilter::default()
        };
        for s in c.vault().list(filter).await.unwrap() {
            let v = c.vault().get(s.id).await.unwrap();
            out.push((v.notes, s.name, trash));
        }
    }
    out.sort();
    out
}

async fn check(c: &RealClient, told: &Told, at: &str) {
    let have = contents(c).await;
    for (mark, names) in &told.items {
        let found: Vec<_> = have.iter().filter(|(m, _, _)| m == mark).collect();
        assert_eq!(found.len(), 1, "{at}: \"{mark}\" in {have:?}");
        assert!(
            names.contains(&found[0].1),
            "{at}: \"{mark}\" is {:?}, expected one of {names:?}",
            found[0]
        );
        if told.trashed.contains(mark) {
            assert!(found[0].2, "{at}: \"{mark}\" left the trash");
        }
    }
    let marks: BTreeSet<_> = have.iter().map(|(m, _, _)| m).collect();
    assert_eq!(marks.len(), have.len(), "{at}: copies in {have:?}");
    let passkeys: Vec<String> = c
        .passkeys()
        .list("example.com", origin())
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.credential_id)
        .collect();
    for p in &told.passkeys {
        assert!(passkeys.contains(p), "{at}: passkey lost");
    }
}

/// A mock server, and an invitation to it.
async fn server() -> (MockServer, String) {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    })
    .await
    .unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    (mock, link)
}

async fn join(c: &RealClient, kit: &str, name: &str) {
    c.load().await.unwrap();
    c.onboarding()
        .login_with_emergency_kit(SecretString::from(kit), pw(), info(name))
        .await
        .expect("the device joins");
    // Before its first sync a joined device cannot start offline.
    c.sync().now().await.expect("the first sync");
}

/// A server with an account, the device that made it, and its kit link.
async fn account() -> (MockServer, RealClient, String) {
    let (mock, link) = server().await;
    let b = Device::default().client(&Life::new(Crash::Never), &online());
    b.load().await.unwrap();
    let kit = b
        .onboarding()
        .create_account(&link, pw(), info("laptop"))
        .await
        .unwrap();
    let kit = kit.link.expose().to_owned();
    (mock, b, kit)
}

/// Runs the session (`stubborn`: the one that carries on) with `crash` and
/// checks what is left; returns the steps worth failing (after the join).
async fn crash_at(crash: Crash, stubborn: bool) -> core::ops::Range<usize> {
    let (mock, b, kit) = account().await;
    let device = Device::default();
    let life = Life::new(crash);
    let told = Mutex::new(Told::default());
    let a = device.client(&life, &online());
    join(&a, &kit, "browser").await;
    let from = life.steps.load(Ordering::SeqCst);
    let ended = if stubborn {
        stubborn_session(&a, &told, &b).await;
        Ok(())
    } else {
        session(&a, &told, &b).await
    };
    drop(a);
    let told = told.into_inner().unwrap();
    let steps = from..life.steps.load(Ordering::SeqCst);
    if crash == Crash::Never {
        ended.expect("the session without a crash");
        assert_eq!(told.items.len(), if stubborn { 7 } else { 6 });
    }
    check_restarts(&device, &told, &format!("{crash:?}")).await;
    b.sync().now().await.unwrap();
    check(&b, &told, &format!("{crash:?}, other device")).await;
    mock.stop().await;
    steps
}

/// Restarts the device under test, first without the server (everything
/// must come from its own store), then with it, until all is sent.
async fn check_restarts(device: &Device, told: &Told, at: &str) {
    for offline in [true, false] {
        let at = format!("{at}, {}", if offline { "offline" } else { "online" });
        let network = Arc::new(AtomicBool::new(offline));
        let c = device.client(&Life::new(Crash::Never), &network);
        let status = c.load().await;
        assert!(status.is_ok(), "{at}: load: {status:?}");
        let status = c.unlock_with_password(pw()).await;
        assert!(status.is_ok(), "{at}: unlock: {status:?}");
        check(&c, told, &at).await;
        if !offline {
            let report = c.sync().now().await;
            assert!(report.is_ok(), "{at}: sync: {report:?}");
            assert_eq!(c.status().pending_writes, 0, "{at}");
            assert_eq!(c.status().conflicts, 0, "{at}: conflicts");
            check(&c, told, &format!("{at}, synced")).await;
        }
    }
}

/// Every step of a session, a few at a time.
async fn at_every_step(crash: fn(usize) -> Crash, stubborn: bool) {
    let steps = crash_at(Crash::Never, stubborn).await;
    assert!(steps.len() > 30, "only the steps {steps:?}");
    let next = Arc::new(AtomicUsize::new(steps.start));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (next, end) = (next.clone(), steps.end);
        tasks.push(tokio::spawn(async move {
            let mut failed = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= end {
                    return failed;
                }
                let crash = crash(i);
                if tokio::spawn(crash_at(crash, stubborn)).await.is_err() {
                    failed.push(crash);
                }
            }
        }));
    }
    let mut failed = Vec::new();
    for t in tasks {
        failed.extend(t.await.unwrap());
    }
    assert!(failed.is_empty(), "of the steps {steps:?}: {failed:?}");
}

new_outbox_tests! {
    every_reported_change_survives_a_crash_at_every_step => at_every_step(Crash::Before, false);
    every_reported_change_survives_one_failed_step => at_every_step(Crash::Only, true);
    a_late_write_does_not_undo_a_newer_one => late_write();
    a_late_push_does_not_undo_a_save => late_page(false);
    locking_during_saves_loses_nothing_unsaid => lock_during_saves_at_every_write();
    a_gap_keeps_the_pages_before_it => gap_in_the_pages();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_pull_does_not_undo_a_save() {
    late_page(true).await;
}

/// The client dies while the account is being made and used for the first
/// time. What was reported must be there once the server is reachable; a
/// restart without it is not promised yet, as part of the account may be on
/// the server only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_while_the_account_is_made_loses_nothing() {
    for n in 0.. {
        let (mock, link) = server().await;
        let device = Device::default();
        let life = Life::new(Crash::Before(n));
        let a = device.client(&life, &online());
        a.load().await.unwrap();
        let made = a
            .onboarding()
            .create_account(&link, pw(), info("browser"))
            .await;
        let saved = a.vault().create(note("one", "one")).await;
        drop(a);
        if made.is_ok() {
            let c = device.client(&Life::new(Crash::Never), &online());
            c.load().await.unwrap();
            let status = c.unlock_with_password(pw()).await;
            assert!(status.is_ok(), "step {n}: unlock: {status:?}");
            let have = contents(&c).await.len();
            assert!(have == 1 || saved.is_err(), "step {n}: {have} items");
        }
        mock.stop().await;
        if !life.is_dead() {
            assert!(n > 5, "only {n} steps");
            return;
        }
    }
}

/// A device joins (the account's chain grows) while the device under test
/// is used and dies: it must still start without the server.
///
/// Fails until the chain head and the bootstrap pages that prove it are
/// stored in one transaction (ADR 0726). Remove `should_panic` with that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "Rollback")]
async fn a_new_device_does_not_block_the_offline_start() {
    for n in 0.. {
        let (mock, b, kit) = account().await;
        let device = Device::default();
        let life = Life::new(Crash::Before(n));
        let told = Mutex::new(Told::default());
        // The join itself is not under test.
        join(
            &device.client(&Life::new(Crash::Never), &online()),
            &kit,
            "browser",
        )
        .await;
        let a = device.client(&life, &online());
        let run = async {
            a.load().await?;
            a.unlock_with_password(pw()).await?;
            let c = Device::default().client(&Life::new(Crash::Never), &online());
            join(&c, &kit, "phone").await;
            a.sync().now().await?;
            a.vault().create(note("one", "one")).await?;
            told.lock()
                .unwrap()
                .items
                .insert("one".to_owned(), vec!["one".to_owned()]);
            a.sync().now().await?;
            ClientResult::Ok(())
        };
        let ended = run.await;
        drop((a, b));
        let told = told.into_inner().unwrap();
        check_restarts(&device, &told, &format!("step {n}")).await;
        mock.stop().await;
        if ended.is_ok() {
            assert!(n > 5, "only {n} steps");
            return;
        }
    }
}

/// A disk that can hold one commit back or let one fail.
#[derive(Default)]
struct SlowStore {
    disk: Arc<MemoryStore>,
    /// Hold the next commit back.
    hold_commit: AtomicBool,
    /// Hold the next commit with a vault page back.
    hold_page: AtomicBool,
    /// Something is held back now.
    held: tokio::sync::Notify,
    /// Commits until the one that fails (0: none does).
    fail_in: AtomicUsize,
    /// The client on this disk has no network.
    offline: Arc<AtomicBool>,
}

impl SlowStore {
    /// Before a commit: waits if it is the one to hold back, and says
    /// whether it is to fail.
    async fn before(&self, ops: &[StoreOp]) -> Result<(), StoreError> {
        let page = ops.iter().any(|op| {
            matches!(
                op,
                StoreOp::Put {
                    table: Table::Commits,
                    ..
                }
            )
        });
        if self.hold_commit.swap(false, Ordering::SeqCst)
            || (page && self.hold_page.swap(false, Ordering::SeqCst))
        {
            self.held.notify_one();
            tokio::time::sleep(core::time::Duration::from_millis(500)).await;
        }
        let left = self.fail_in.load(Ordering::SeqCst);
        self.fail_in.store(left.saturating_sub(1), Ordering::SeqCst);
        if left == 1 { Err(dead()) } else { Ok(()) }
    }

    fn client(self: &Arc<Self>, slots: &Arc<Slots>) -> RealClient {
        RealClient::with_storage(
            Arc::new(MortalHttp {
                http: HyperHttp::new(),
                life: Life::new(Crash::Never),
                offline: self.offline.clone(),
            }),
            self.clone(),
            slots.clone(),
        )
    }
}

impl Store for SlowStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        self.disk.get(table, key)
    }

    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        self.disk.scan(table, prefix)
    }

    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            self.before(&ops).await?;
            self.disk.commit(ops).await
        })
    }

    with_new_outbox! {
        {
            fn commit_if(
                &self,
                guard: pr_store::Guard,
                ops: Vec<StoreOp>,
            ) -> BoxFuture<'_, Result<bool, StoreError>> {
                Box::pin(async move {
                    self.before(&ops).await?;
                    self.disk.commit_if(guard, ops).await
                })
            }
        } else {}
    }
}

/// The marks of all items after a restart without the server.
async fn marks_offline(device: &Device) -> Vec<String> {
    let c = device.client(&Life::new(Crash::Never), &Arc::new(AtomicBool::new(true)));
    c.load().await.unwrap();
    c.unlock_with_password(pw()).await.unwrap();
    contents(&c).await.into_iter().map(|i| i.0).collect()
}

/// A device that joined the account of `kit`, its client and its store.
async fn slow_device(kit: &str) -> (Device, Arc<SlowStore>, RealClient) {
    let device = Device::default();
    let store = Arc::new(SlowStore {
        disk: device.disk.clone(),
        ..SlowStore::default()
    });
    let c = store.client(&device.slots);
    join(&c, kit, "browser").await;
    (device, store, c)
}

/// The first one's write, held back, must not undo what a save that began
/// later has reported as stored.
async fn late_write() {
    let (mock, _b, kit) = account().await;
    let (device, store, c) = slow_device(&kit).await;
    store.hold_commit.store(true, Ordering::SeqCst);
    let (first, second) = tokio::join!(c.vault().create(note("first", "first")), async {
        store.held.notified().await;
        c.vault().create(note("second", "second")).await
    });
    first.unwrap();
    second.unwrap();
    drop(c);
    assert_eq!(marks_offline(&device).await, ["first", "second"]);
    mock.stop().await;
}

/// The same with the write of a sync that stores a page: one it pulled, or
/// one it pushed.
async fn late_page(pull: bool) {
    let (mock, b, kit) = account().await;
    let (device, store, c) = slow_device(&kit).await;
    let from = if pull { &b } else { &c };
    from.vault().create(note("first", "first")).await.unwrap();
    if pull {
        b.sync().now().await.unwrap();
    }
    store.hold_page.store(true, Ordering::SeqCst);
    let (synced, saved) = tokio::join!(c.sync().now(), async {
        store.held.notified().await;
        // The sync must not get as far as sending the second one, too.
        store.offline.store(true, Ordering::SeqCst);
        c.vault().create(note("second", "second")).await
    });
    saved.unwrap();
    drop(c);
    assert_eq!(
        marks_offline(&device).await,
        ["first", "second"],
        "{synced:?}"
    );
    mock.stop().await;
}

/// Lock and unlock while one save is being written and a second one waits
/// for it: what is reported as saved must be there. `fail_in`: the write
/// with this number after the held one fails, whichever it is; its save may
/// be lost, but must then say so.
async fn lock_during_saves(fail_in: usize) {
    let (mock, _b, kit) = account().await;
    let (device, store, c) = slow_device(&kit).await;
    // The sync that locking tries first ends at once.
    store.offline.store(true, Ordering::SeqCst);
    store.hold_commit.store(true, Ordering::SeqCst);
    let (first, locked, second) = tokio::join!(
        c.vault().create(note("first", "first")),
        async {
            store.held.notified().await;
            // The held write itself counts as the first.
            store
                .fail_in
                .store(if fail_in == 0 { 0 } else { fail_in + 1 }, Ordering::SeqCst);
            c.lock().await?;
            c.unlock_with_password(pw()).await
        },
        async {
            tokio::time::sleep(core::time::Duration::from_millis(100)).await;
            c.vault().create(note("second", "second")).await
        },
    );
    if locked.is_err() {
        // The unlock met the failed write; the user tries again.
        c.unlock_with_password(pw()).await.unwrap();
    }
    // The new session goes on; it must not overwrite the old one's changes.
    let third = c.vault().create(note("third", "third")).await;
    drop(c);
    let marks = marks_offline(&device).await;
    let mut failed = 0;
    for (mark, saved) in [
        ("first", first.is_ok()),
        ("second", second.is_ok()),
        ("third", third.is_ok()),
    ] {
        failed += usize::from(!saved);
        let found = marks.iter().filter(|m| *m == mark).count();
        assert!(
            found == 1 || (!saved && found == 0),
            "write {fail_in} failed, \"{mark}\" reported {saved}: {marks:?}"
        );
    }
    assert!(failed <= usize::from(fail_in > 0), "{failed} saves failed");
    mock.stop().await;
}

async fn lock_during_saves_at_every_write() {
    for fail_in in 0..5 {
        lock_during_saves(fail_in).await;
    }
}

/// A stored page is missing (as older versions could leave it, or a damaged
/// disk): the pages before the gap stay usable offline, a change saved then
/// is kept, and the next sync closes the gap for good.
async fn gap_in_the_pages() {
    let (mock, _b, kit) = account().await;
    let (device, _, c) = slow_device(&kit).await;
    for mark in ["one", "two", "three", "four"] {
        c.vault().create(note(mark, mark)).await.unwrap();
        c.sync().now().await.unwrap();
    }
    drop(c);
    let pages = device.disk.scan(Table::Commits, &[]).await.unwrap();
    // The account vault has its first page only; the personal vault has one
    // per item on top. Page 2 of it is "two"; "three" and "four" follow.
    let gap = pages
        .iter()
        .map(|(key, _)| key.clone())
        .find(|key| key.ends_with(&2u64.to_be_bytes()))
        .unwrap();
    device
        .disk
        .commit(vec![StoreOp::Delete {
            table: Table::Commits,
            key: gap,
        }])
        .await
        .unwrap();
    assert_eq!(marks_offline(&device).await, ["one"]);
    let offline = Arc::new(AtomicBool::new(true));
    let c = device.client(&Life::new(Crash::Never), &offline);
    c.load().await.unwrap();
    c.unlock_with_password(pw()).await.unwrap();
    c.vault().create(note("five", "five")).await.unwrap();
    drop(c);
    assert_eq!(marks_offline(&device).await, ["five", "one"]);
    let c = device.client(&Life::new(Crash::Never), &online());
    c.load().await.unwrap();
    c.unlock_with_password(pw()).await.unwrap();
    c.sync().now().await.unwrap();
    drop(c);
    assert_eq!(
        marks_offline(&device).await,
        ["five", "four", "one", "three", "two"]
    );
    mock.stop().await;
}
