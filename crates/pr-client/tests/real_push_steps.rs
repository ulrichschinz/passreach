// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A change that is acknowledged while an older change of the same item is on
//! its way to the server (ADR 0720): it is saved at every single step of the
//! running sync, and must be there in the end, on this device and on another
//! one. A step is a request before it leaves, its answer before the client
//! sees it, and a write to the local store before and after it is done.
//!
//! The answer to the upload arrives, or it is lost, or the process is killed
//! at this very step and starts again, or another device changes the item at
//! the same moment.
//!
//! The soak test (T-02) found such a loss as a race; here it needs no luck.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pr_client::platform::{self, Argon2Hint, Platform, PlatformError};
use pr_client::real::{RealClient, invite_link};
use pr_client::*;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{Entries, Guard, MemoryStore, Store, StoreError, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};
use tokio::sync::Notify;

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
        let label = pr_crypto::labels::SERVER_RESPONSE;
        self.key.sign(label, input).unwrap()
    }
}

/// Secure slots, and a password KDF that costs nothing.
#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>);

impl Platform for Slots {
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        _m_kib: u32,
        _t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, PlatformError>>> {
        let key = pr_crypto::h(&[password.expose(), &salt].concat());
        Some(Box::pin(async move { Ok(SecretBytes::from(key.to_vec())) }))
    }
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        pr_crypto::random_bytes(buf).map_err(|_| PlatformError::Unavailable)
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
    ) -> BoxFuture<'_, Result<(), platform::PlatformError>> {
        let v = value.expose().to_vec();
        self.0.lock().unwrap().insert(name.to_owned(), v);
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}

/// Stops the client once, at the step it is set to.
#[derive(Default)]
struct Steps {
    /// Steps still to go; 0: never stops.
    left: AtomicU32,
    /// Which step it stopped at.
    hit: Mutex<Option<String>>,
    reached: Notify,
    go: Notify,
    /// The answers to vault uploads do not arrive.
    lose_answer: AtomicBool,
}

impl Steps {
    async fn step(&self, what: impl FnOnce() -> String) {
        let last = self
            .left
            .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
            .is_ok_and(|before| before == 1);
        if last {
            *self.hit.lock().unwrap() = Some(what());
            self.reached.notify_one();
            self.go.notified().await;
        }
    }
}

struct Net(HyperHttp, Arc<Steps>);

impl Http for Net {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let path = req.url.splitn(4, '/').nth(3).unwrap_or_default().to_owned();
            let line = format!("{} /{path}", req.method);
            let push = req.method == "POST" && path.ends_with("/commits");
            self.1.step(|| format!("{line} sent")).await;
            let r = self.0.send(req).await;
            self.1.step(|| format!("{line} answered")).await;
            if push && self.1.lose_answer.load(SeqCst) {
                return Err(SyncError::Offline);
            }
            r
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.0.stream(req)
    }
}

struct Disk(Arc<MemoryStore>, Arc<Steps>);

impl Store for Disk {
    fn get(
        &self,
        t: Table,
        k: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        self.0.get(t, k)
    }
    fn scan(&self, t: Table, p: &[u8]) -> pr_store::BoxFuture<'_, Result<Entries, StoreError>> {
        self.0.scan(t, p)
    }
    fn commit(&self, ops: Vec<StoreOp>) -> pr_store::BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            self.1.step(|| "before a write".to_owned()).await;
            let r = self.0.commit(ops).await;
            self.1.step(|| "after a write".to_owned()).await;
            r
        })
    }
    fn commit_if(
        &self,
        guard: Guard,
        ops: Vec<StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            self.1.step(|| "before a guarded write".to_owned()).await;
            let r = self.0.commit_if(guard, ops).await;
            self.1.step(|| "after a guarded write".to_owned()).await;
            r
        })
    }
}

/// One device: its disk and its secure slots survive a kill.
struct Dev {
    store: Arc<MemoryStore>,
    slots: Arc<Slots>,
    steps: Arc<Steps>,
    client: Arc<RealClient>,
}

impl Dev {
    fn new() -> Self {
        let (store, slots) = (Arc::new(MemoryStore::new()), Arc::new(Slots::default()));
        let steps = Arc::new(Steps::default());
        let client = Self::open(&store, &slots, &steps);
        Self {
            store,
            slots,
            steps,
            client,
        }
    }

    fn open(store: &Arc<MemoryStore>, slots: &Arc<Slots>, steps: &Arc<Steps>) -> Arc<RealClient> {
        Arc::new(RealClient::with_storage(
            Arc::new(Net(HyperHttp::new(), Arc::clone(steps))),
            Arc::new(Disk(Arc::clone(store), Arc::clone(steps))),
            slots.clone(),
        ))
    }

    /// The process is gone; a new one opens the same disk.
    async fn restart(&mut self) {
        self.steps = Arc::new(Steps::default());
        self.client = Self::open(&self.store, &self.slots, &self.steps);
        self.client.load().await.unwrap();
        let unlock = self.client.unlock_with_password(PW.into());
        unlock.await.unwrap();
    }
}

fn info(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

/// What the user does while the older change is on its way. Each is the
/// opposite of that change, or builds on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    /// Another edit, while an edit is sent.
    Save,
    /// Into the trash, while an edit is sent.
    Trash,
    /// Out of the trash, while the move there is sent.
    Undelete,
    /// Back to the previous revision, while an edit is sent.
    Restore,
    /// Deleted for good, while the move to the trash is sent.
    Delete,
    /// The same with an item that no commit holds yet.
    DeleteNew,
}

/// What happens to the upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Answered,
    /// It arrives, its answer does not.
    Lost,
    /// The process ends at this step and starts again.
    Killed,
    /// Another device changes the user name of the item at this step.
    Rival,
}

/// The item as every device must show it: user name, password, in the trash.
type Shown = Option<(String, String, bool)>;

async fn shown(c: &RealClient, id: &ItemId) -> Shown {
    let v = c.vault().get(id.clone()).await.ok()?;
    let mut texts = Vec::new();
    for f in &v.fields {
        texts.push(match &f.value {
            FieldValue::Plain { value } => value.clone(),
            FieldValue::Hidden { handle } => {
                let s = c.vault().reveal(handle.clone()).await.unwrap();
                s.expose().to_owned()
            }
            FieldValue::Linked { .. } => panic!("no linked field here"),
        });
    }
    let [user, password] = texts.try_into().unwrap();
    Some((user, password, v.summary.trashed_at.is_some()))
}

/// Sets one field: 0 is the user name, 1 the password.
async fn set(c: &RealClient, id: &ItemId, field: usize, value: &str) {
    let v = c.vault().get(id.clone()).await.unwrap();
    let mut d = login("Mail");
    for (i, (new, old)) in d.fields.iter_mut().zip(&v.fields).enumerate() {
        new.field_id = Some(old.field_id.clone());
        new.value = if i == field {
            FieldInput::Set(SecretString::from(value))
        } else {
            FieldInput::Keep
        };
    }
    c.vault().update(id.clone(), v.revision, d).await.unwrap();
}

fn login(name: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", "user-0"),
            FieldDraft::new(FieldKind::Password, "Password", "pw-0"),
        ],
        ..ItemDraft::default()
    }
}

/// The change that is on its way.
async fn first(c: &RealClient, op: Op, id: &ItemId) {
    match op {
        Op::Save | Op::Trash | Op::Restore => set(c, id, 1, "pw-1").await,
        Op::Undelete | Op::Delete | Op::DeleteNew => c.vault().trash(id.clone()).await.unwrap(),
    }
}

/// The change under test. Returns once it is acknowledged.
async fn second(c: Arc<RealClient>, op: Op, id: ItemId) {
    let v = c.vault();
    match op {
        Op::Save => set(&c, &id, 1, "pw-2").await,
        Op::Trash => v.trash(id).await.unwrap(),
        Op::Undelete => v.restore(id).await.unwrap(),
        Op::Restore => {
            // The newest revision with the old password.
            let old = v.history(id.clone()).await.unwrap();
            let r = old.iter().find(|r| !r.current).unwrap().revision;
            v.restore_revision(id, r).await.unwrap();
        }
        Op::Delete | Op::DeleteNew => v.delete_forever(id).await.unwrap(),
    }
}

fn wanted(op: Op, fate: Fate) -> Shown {
    let user = if fate == Fate::Rival {
        "user-b"
    } else {
        "user-0"
    };
    let (password, trashed) = match op {
        Op::Save => ("pw-2", false),
        // A change made elsewhere at the same time beats the move to the trash
        // (`spec/protocol.md` §7.2, `trashed_at`).
        Op::Trash => ("pw-1", fate != Fate::Rival),
        Op::Undelete | Op::Restore => ("pw-0", false),
        Op::Delete | Op::DeleteNew => return None,
    };
    Some((user.to_owned(), password.to_owned(), trashed))
}

/// `op` at step `n` of the sync that sends the change before it. `None`: the
/// sync has fewer steps. Else what is wrong, if anything.
async fn at_step(a: &mut Dev, b: &Dev, op: Op, fate: Fate, n: u32) -> Option<Option<String>> {
    let id = a.client.vault().create(login("Mail")).await.unwrap();
    let id = id.summary.id;
    if op != Op::DeleteNew {
        a.client.sync().now().await.unwrap();
        b.client.sync().now().await.unwrap();
    }
    first(&a.client, op, &id).await;

    let steps = Arc::clone(&a.steps);
    steps.lose_answer.store(fate == Fate::Lost, SeqCst);
    steps.left.store(n, SeqCst);
    let c = Arc::clone(&a.client);
    let mut sync = tokio::spawn(async move { c.sync().now().await });
    tokio::select! {
        () = steps.reached.notified() => {}
        r = &mut sync => {
            assert_eq!(r.unwrap().is_err(), fate == Fate::Lost);
            steps.left.store(0, SeqCst);
            steps.lose_answer.store(false, SeqCst);
            a.client.sync().now().await.unwrap();
            return None;
        }
    }
    let hit = steps.hit.lock().unwrap().take().unwrap();
    if fate == Fate::Rival {
        set(&b.client, &id, 0, "user-b").await;
        b.client.sync().now().await.unwrap();
    }
    // The save itself may have to wait for the write the sync is stopped at.
    let mut save = tokio::spawn(second(Arc::clone(&a.client), op, id.clone()));
    let early = tokio::time::timeout(Duration::from_millis(250), &mut save).await;
    if let Ok(r) = early {
        r.unwrap();
        if fate == Fate::Killed {
            sync.abort();
        }
        steps.go.notify_one();
    } else {
        steps.go.notify_one();
        save.await.unwrap();
        if fate == Fate::Killed {
            sync.abort();
        }
    }
    let _ = sync.await;
    steps.lose_answer.store(false, SeqCst);
    if fate == Fate::Killed {
        a.restart().await;
    }

    let want = wanted(op, fate);
    let mut wrong = Vec::new();
    for _ in 0..2 {
        a.client.sync().now().await.unwrap();
        b.client.sync().now().await.unwrap();
    }
    for (name, d) in [("this device", &*a), ("the other device", b)] {
        let have = shown(&d.client, &id).await;
        if have != want {
            wrong.push(format!("{name} shows {have:?}, not {want:?}"));
        }
    }
    if a.client.status().pending_writes != 0 {
        wrong.push("something is still waiting to be sent".to_owned());
    }
    Some((!wrong.is_empty()).then(|| format!("step {n} ({hit}): {}", wrong.join("; "))))
}

async fn every_step(op: Op) {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    })
    .await
    .unwrap();
    let mut wrong = Vec::new();
    for fate in [Fate::Answered, Fate::Lost, Fate::Killed, Fate::Rival] {
        // A change beats a deletion made at the same time (`spec/protocol.md`
        // §6.1): that is another rule. And nobody else knows a new item.
        if fate == Fate::Rival && matches!(op, Op::Delete | Op::DeleteNew) {
            continue;
        }
        let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
        let (mut a, b) = (Dev::new(), Dev::new());
        let kit = a.client.onboarding();
        let kit = kit
            .create_account(&link, PW.into(), info("a"))
            .await
            .unwrap();
        let login = b.client.onboarding();
        login
            .login_with_emergency_kit(kit.link, PW.into(), info("b"))
            .await
            .unwrap();
        let mut n = 1;
        while let Some(r) = at_step(&mut a, &b, op, fate, n).await {
            wrong.extend(r.map(|r| format!("{op:?}, {fate:?}, {r}")));
            n += 1;
        }
        // Requests, answers and writes of a sync that pulls and pushes.
        assert!(n > 8, "{op:?}, {fate:?}: only {} steps", n - 1);
        eprintln!("{op:?}, {fate:?}: {} steps", n - 1);
    }
    mock.stop().await;
    assert!(
        wrong.is_empty(),
        "{} lost:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_during_the_upload_of_an_edit() {
    every_step(Op::Save).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_move_to_the_trash_during_the_upload_of_an_edit() {
    every_step(Op::Trash).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_way_out_of_the_trash_during_the_upload_of_the_way_in() {
    every_step(Op::Undelete).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restored_revision_during_the_upload_of_a_newer_one() {
    every_step(Op::Restore).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_during_the_upload_of_the_item() {
    every_step(Op::Delete).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_during_the_first_upload_of_the_item() {
    every_step(Op::DeleteNew).await;
}
