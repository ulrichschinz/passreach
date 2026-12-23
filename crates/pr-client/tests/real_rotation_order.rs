// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A key rotation and the uploads of other devices, in every order (ADR
//! 0770): whatever is reported as saved is readable on every device
//! afterwards, also after a restart and on a new device. Requests are held
//! back at chosen points; the last test lets three devices act and their
//! requests arrive at random.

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

use pr_client::platform::FixedPlatform;
use pr_client::real::{RealClient, invite_link};
use pr_client::*;
use pr_format::{CommitsResponse, RecordKind, Wire};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{MemoryStore, Store, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle;

const PW: &str = "correct horse battery staple";

#[derive(Debug)]
struct Signer(pr_crypto::SigningKey, Vec<u8>);

impl ResponseSigner for Signer {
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

/// What becomes of a request that was held back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Arrives,
    /// The server handles it, the answer is lost.
    AnswerLost,
    /// It never leaves.
    Lost,
    /// The client hears nothing, and it arrives when the test says so.
    Late,
}

/// Which requests are held back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hold {
    None,
    /// The n-th from now on (1: the next one), then no more.
    Nth(u32),
    /// The next upload of a vault commit.
    Push,
    /// The next request for new keys.
    Rekey,
    /// The next request for the chain and the envelopes.
    Bootstrap,
    Every,
}

struct Net {
    inner: HyperHttp,
    hold: Mutex<Hold>,
    held: Mutex<Vec<oneshot::Sender<Fate>>>,
    late: Mutex<Option<HttpReq>>,
    /// What becomes of requests for new keys, the repeated one included.
    no_rekey: Mutex<Option<Fate>>,
    /// The request held back last is an upload of a vault commit.
    held_push: AtomicBool,
    /// Vault commit uploads never leave.
    no_push: AtomicBool,
    /// Rotations the server has taken from this device.
    rotations: AtomicU32,
}

impl Net {
    fn hold(&self, h: Hold) {
        *self.hold.lock().unwrap() = h;
    }
    fn holds(&self, req: &HttpReq) -> bool {
        let mut h = self.hold.lock().unwrap();
        let hit = match *h {
            Hold::None => false,
            Hold::Nth(1) => true,
            Hold::Nth(n) => {
                *h = Hold::Nth(n - 1);
                false
            }
            Hold::Push => is_push(req),
            Hold::Rekey => req.url.ends_with("/account/rekey"),
            Hold::Bootstrap => req.url.contains("/account/bootstrap"),
            Hold::Every => return true,
        };
        if hit {
            *h = Hold::None;
        }
        hit
    }
    /// The late request arrives. Says whether the server took it.
    async fn arrive(&self) -> bool {
        let req = self.late.lock().unwrap().take().expect("a late request");
        self.inner.send(req).await.unwrap().status == 200
    }
    fn waiting(&self) -> bool {
        !self.held.lock().unwrap().is_empty()
    }
    fn release(&self, fate: Fate) {
        for s in self.held.lock().unwrap().drain(..) {
            let _ = s.send(fate);
        }
    }
}

fn is_push(req: &HttpReq) -> bool {
    req.method == "POST" && req.url.ends_with("/commits")
}

impl Http for Net {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let mut fate = Fate::Arrives;
            if self.holds(&req) {
                let (s, r) = oneshot::channel();
                self.held_push.store(is_push(&req), SeqCst);
                self.held.lock().unwrap().push(s);
                fate = r.await.unwrap_or(Fate::Lost);
            }
            if is_push(&req) && self.no_push.load(SeqCst) {
                fate = Fate::Lost;
            }
            let rekey = req.url.ends_with("/account/rekey");
            if rekey && let Some(f) = *self.no_rekey.lock().unwrap() {
                fate = f;
            }
            if fate == Fate::Late {
                *self.late.lock().unwrap() = Some(req);
                return Err(SyncError::Offline);
            }
            if fate == Fate::Lost {
                return Err(SyncError::Offline);
            }
            let r = self.inner.send(req).await;
            if rekey && r.as_ref().is_ok_and(|r| r.status == 200) {
                self.rotations.fetch_add(1, SeqCst);
            }
            if fate == Fate::AnswerLost {
                return Err(SyncError::Offline);
            }
            r
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.inner.stream(req)
    }
}

struct Dev {
    name: &'static str,
    net: Arc<Net>,
    store: Arc<MemoryStore>,
    platform: Arc<FixedPlatform>,
}

impl Dev {
    fn new(name: &'static str) -> Self {
        Dev {
            name,
            net: Arc::new(Net {
                inner: HyperHttp::new(),
                hold: Mutex::new(Hold::None),
                held: Mutex::default(),
                late: Mutex::default(),
                no_rekey: Mutex::default(),
                held_push: false.into(),
                no_push: false.into(),
                rotations: 0.into(),
            }),
            store: Arc::new(MemoryStore::new()),
            platform: Arc::new(FixedPlatform::new(1_000, 1)),
        }
    }
    fn client(&self) -> Arc<RealClient> {
        Arc::new(RealClient::with_storage(
            self.net.clone(),
            self.store.clone(),
            self.platform.clone(),
        ))
    }
    async fn create(&self, link: &str) -> (Arc<RealClient>, EmergencyKit) {
        let c = self.client();
        let kit = c
            .onboarding()
            .create_account(link, PW.into(), self.info())
            .await
            .unwrap();
        (c, kit)
    }
    async fn join(&self, kit: &EmergencyKit) -> Arc<RealClient> {
        let c = self.client();
        c.onboarding()
            .login_with_emergency_kit(kit.link.clone(), PW.into(), self.info())
            .await
            .unwrap();
        c
    }
    /// A new process on the same store, unlocked.
    async fn reopen(&self) -> Arc<RealClient> {
        let c = self.client();
        c.load().await.unwrap();
        c.unlock_with_password(PW.into()).await.unwrap();
        c
    }
    fn info(&self) -> DeviceInfo {
        DeviceInfo {
            name: self.name.to_owned(),
            platform: DevicePlatform::Cli,
        }
    }
    /// Until a request is held back or the task is done.
    async fn settled<T>(&self, task: &JoinHandle<T>) {
        soon(async {
            while !self.net.waiting() && !task.is_finished() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
    }
}

/// Fails the test instead of hanging it.
async fn soon<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), f)
        .await
        .expect("still waiting")
}

async fn server() -> (MockServer, String) {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(Signer(key, public))),
        ..Config::default()
    })
    .await
    .unwrap();
    let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
    (mock, link)
}

fn proof() -> AccessProof {
    AccessProof::Password(PW.into())
}

fn login(name: &str, pw: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![FieldDraft::new(FieldKind::Password, "Password", pw)],
        ..ItemDraft::default()
    }
}

async fn add(c: &RealClient, name: &str) -> ItemId {
    let v = c.vault().create(login(name, name)).await.unwrap();
    v.summary.id
}

async fn set_password(c: &RealClient, id: &ItemId, pw: &str) {
    let v = c.vault().get(id.clone()).await.unwrap();
    let mut d = login(&v.summary.name, pw);
    d.fields[0].field_id = Some(v.fields[0].field_id.clone());
    c.vault().update(id.clone(), v.revision, d).await.unwrap();
}

type Content = BTreeMap<String, String>;

/// Name and password of every item.
async fn content(c: &RealClient) -> Content {
    let mut out = Content::new();
    for i in c.vault().list(ListFilter::default()).await.unwrap() {
        assert!(i.damaged_by.is_none(), "{} cannot be read", i.name);
        let v = c.vault().get(i.id).await.unwrap();
        let FieldValue::Hidden { handle } = &v.fields[0].value else {
            panic!("not hidden")
        };
        let pw = c.vault().reveal(handle.clone()).await.unwrap();
        assert!(!i.has_conflict, "{} has a conflict", i.name);
        let old = out.insert(i.name, pw.expose().to_owned());
        assert!(old.is_none(), "twice");
    }
    out
}

fn items(names: &[&str]) -> Content {
    let own = |n: &&str| ((*n).to_owned(), (*n).to_owned());
    names.iter().map(own).collect()
}

async fn everyone(c: &RealClient) -> ClientResult<StayChoice> {
    let p = c.devices().stay_preview(None).await?;
    Ok(StayChoice {
        head_seq: p.head_seq,
        remaining: p.devices.iter().map(|d| d.device.id.clone()).collect(),
    })
}

async fn rotate(c: &RealClient) -> ClientResult<RotationProgress> {
    let stay = everyone(c).await?;
    c.account().rotate_keys(stay, proof()).await
}

/// The epoch of the current record of every item of both vaults, from the
/// pages a device has stored.
async fn stored_epochs(d: &Dev) -> BTreeMap<[u8; 16], u32> {
    let mut newest: BTreeMap<[u8; 16], pr_format::Record> = BTreeMap::new();
    for (_, page) in d.store.scan(Table::Commits, &[]).await.unwrap() {
        for r in CommitsResponse::decode(&page).unwrap().records {
            let known = newest.get(&r.item_id);
            if known.is_none_or(|k| k.revision < r.revision) {
                newest.insert(r.item_id, r);
            }
        }
    }
    let items = newest
        .into_iter()
        .filter(|(_, r)| r.kind == RecordKind::Item);
    items.map(|(id, r)| (id, r.epoch)).collect()
}

/// Ends an open rotation on `by`, syncs everyone and compares: running,
/// restarted, and a new device with the kit of now.
async fn all_have(devs: &[&Dev], clients: Vec<Arc<RealClient>>, by: usize, want: &Content) {
    for c in &clients {
        let _ = c.sync().now().await;
    }
    if clients[by]
        .account()
        .rotation_state()
        .await
        .unwrap()
        .is_some()
    {
        let r = clients[by].account().confirm_rotation_kit().await;
        r.expect("the kit can be confirmed");
    }
    for _ in 0..3 {
        for c in &clients {
            c.sync().now().await.unwrap();
        }
    }
    for (d, c) in devs.iter().zip(&clients) {
        assert_eq!(
            c.status().pending_writes,
            0,
            "{} has unsent changes",
            d.name
        );
        assert_eq!(c.status().trust, TrustState::Ok);
        let open = c.account().rotation_state().await.unwrap();
        assert!(open.is_none(), "{}: still open: {open:?}", d.name);
        assert_eq!(&content(c).await, want, "{}", d.name);
    }
    let kit = clients[by].account().emergency_kit(proof()).await.unwrap();
    drop(clients);
    for d in devs {
        // Whatever came in under an old key was re-encrypted (ADR 0770,
        // decision 5).
        let epochs = stored_epochs(d).await;
        let newest = epochs.values().max().unwrap();
        let old = epochs.values().filter(|e| *e < newest).count();
        assert_eq!(old, 0, "{}: still under an old key: {epochs:?}", d.name);
        let c = d.reopen().await;
        assert_eq!(&content(&c).await, want, "{} again", d.name);
    }
    let new = Dev::new("new").join(&kit).await;
    assert_eq!(&content(&new).await, want, "a new device");
}

// ---------------------------------------------------- one upload, held --

/// When B begins the sync whose upload is held back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Begins {
    /// B knows nothing of the rotation.
    BeforeTheRotation,
    /// The server has the rotation, but not the new personal vault key.
    BeforeTheNewKey,
}

#[derive(Clone, Copy, Debug)]
struct Case {
    empty: bool,
    begins: Begins,
    fate: Fate,
    /// The rotating device's request before which B's upload arrives.
    at: u32,
}

/// Sets `end` if the rotation, its confirmation and a sync have fewer
/// requests than `case.at`.
async fn one(case: Case, end: &AtomicBool) {
    let (mock, link) = server().await;
    let (da, db, dc) = (Dev::new("a"), Dev::new("b"), Dev::new("c"));
    let (a, kit) = da.create(&link).await;
    let mut want = items(&["two", "three"]);
    if !case.empty {
        add(&a, "one").await;
        want.extend(items(&["one"]));
    }
    a.sync().now().await.unwrap();
    let b = db.join(&kit).await;
    // C is away the whole time, with a change of its own.
    let c = dc.join(&kit).await;
    b.sync().now().await.unwrap();
    add(&c, "three").await;
    let stay = everyone(&a).await.unwrap();
    add(&b, "two").await;

    db.net.hold(Hold::Push);
    let sync = |c: &Arc<RealClient>| {
        let c = c.clone();
        tokio::spawn(async move { c.sync().now().await.map(drop) })
    };
    let mut upload = None;
    if case.begins == Begins::BeforeTheRotation {
        let t = sync(&b);
        db.settled(&t).await;
        upload = Some(t);
        da.net.hold(Hold::Nth(case.at));
    } else {
        da.net.hold(Hold::Push);
    }
    let a2 = a.clone();
    let script = tokio::spawn(async move {
        // An upload between A's pull and its request: `HeadsStale`, and the
        // user tries again.
        if a2.account().rotate_keys(stay, proof()).await.is_err() {
            rotate(&a2).await.unwrap();
        }
        a2.account().confirm_rotation_kit().await.unwrap();
        a2.sync().now().await.unwrap();
    });
    da.settled(&script).await;
    let upload = match upload {
        Some(t) => t,
        None => {
            let t = sync(&b);
            db.settled(&t).await;
            // The upload that waits is the first.
            if case.at > 1 {
                da.net.hold(Hold::Nth(case.at - 1));
                da.net.release(Fate::Arrives);
                da.settled(&script).await;
            }
            t
        }
    };
    if !da.net.waiting() {
        end.store(true, SeqCst);
    }
    db.net.hold(Hold::None);
    db.net.release(case.fate);
    let _ = soon(upload).await.unwrap();
    da.net.hold(Hold::None);
    da.net.release(Fate::Arrives);
    soon(script).await.unwrap();
    all_have(&[&da, &db, &dc], vec![a, b, c], 0, &want).await;
    mock.stop().await;
}

async fn every_moment(empty: bool, begins: Begins, fate: Fate) {
    let gate = Arc::new(Semaphore::new(4));
    let (mut failed, mut at) = (Vec::new(), 1);
    let end = Arc::new(AtomicBool::new(false));
    while !end.load(SeqCst) {
        let tasks: Vec<_> = (at..at + 4)
            .map(|at| {
                let (gate, end) = (Arc::clone(&gate), Arc::clone(&end));
                let case = Case {
                    empty,
                    begins,
                    fate,
                    at,
                };
                tokio::spawn(async move {
                    let _turn = gate.acquire_owned().await.unwrap();
                    one(case, &end).await;
                })
            })
            .collect();
        for (t, at) in tasks.into_iter().zip(at..) {
            if let Err(e) = t.await {
                failed.push(match e.into_panic().downcast::<String>() {
                    Ok(s) => format!("{at}: {s}"),
                    Err(_) => format!("{at}: panic"),
                });
            }
        }
        at += 4;
    }
    eprintln!("{empty} {begins:?} {fate:?}: up to request {at}");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_on_the_way_arrives_at_any_moment_of_a_rotation() {
    every_moment(false, Begins::BeforeTheRotation, Fate::Arrives).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_on_the_way_arrives_at_any_moment_in_an_empty_vault() {
    every_moment(true, Begins::BeforeTheRotation, Fate::Arrives).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_without_an_answer_arrives_at_any_moment_of_a_rotation() {
    every_moment(true, Begins::BeforeTheRotation, Fate::AnswerLost).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_syncs_before_the_new_key_is_there() {
    every_moment(false, Begins::BeforeTheNewKey, Fate::Arrives).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_syncs_before_the_new_key_is_there_in_an_empty_vault() {
    every_moment(true, Begins::BeforeTheNewKey, Fate::AnswerLost).await;
}

/// The server has a rotation, not yet its new personal key. Everything after
/// that is uploaded before the `at`-th request of another device's sync, and
/// that device's connection ends `more` requests later: what could be read
/// before can still be read and changed.
async fn cut_sync(at: u32, more: u32) {
    let (mock, link) = server().await;
    let (da, db) = (Dev::new("a"), Dev::new("b"));
    let (a, kit) = da.create(&link).await;
    let id = add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = db.join(&kit).await;
    b.sync().now().await.unwrap();
    da.net.hold(Hold::Push);
    let a2 = a.clone();
    let rotation = tokio::spawn(async move { rotate(&a2).await });
    da.settled(&rotation).await;
    db.net.hold(Hold::Nth(at));
    let b2 = b.clone();
    let t = tokio::spawn(async move { b2.sync().now().await });
    db.settled(&t).await;
    da.net.release(Fate::Arrives);
    soon(rotation).await.unwrap().unwrap();
    db.net.hold(Hold::Every);
    for n in 0.. {
        db.net
            .release(if n < more { Fate::Arrives } else { Fate::Lost });
        db.settled(&t).await;
        if t.is_finished() {
            break;
        }
    }
    let r = t.await.unwrap();
    let at = format!("request {at} and {more} more: {r:?}");
    assert_eq!(content(&b).await, items(&["one"]), "{at}");
    set_password(&b, &id, "new").await;
    db.net.hold(Hold::None);
    let want = Content::from([("one".to_owned(), "new".to_owned())]);
    all_have(&[&da, &db], vec![a, b], 0, &want).await;
    mock.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_sync_never_makes_items_unreadable() {
    let gate = Arc::new(Semaphore::new(4));
    let tasks: Vec<_> = (3..=10)
        .flat_map(|at| (0..4).map(move |more| (at, more)))
        .map(|(at, more)| {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                let _turn = gate.acquire_owned().await.unwrap();
                cut_sync(at, more).await;
            })
        })
        .collect();
    let mut failed = 0;
    for t in tasks {
        failed += u32::from(t.await.is_err());
    }
    assert_eq!(failed, 0);
}

/// A device was away during a whole rotation, and the next one has only just
/// begun: the newest envelope has the roots of all epochs, so it reads and
/// writes at once (SCR-22).
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_missed_a_rotation_follows_during_the_next() {
    let (mock, link) = server().await;
    let (da, db) = (Dev::new("a"), Dev::new("b"));
    let (a, kit) = da.create(&link).await;
    let id = add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = db.join(&kit).await;
    b.sync().now().await.unwrap();
    rotate(&a).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    add(&a, "two").await;
    a.sync().now().await.unwrap();
    da.net.hold(Hold::Push);
    let a2 = a.clone();
    let rotation = tokio::spawn(async move { rotate(&a2).await });
    da.settled(&rotation).await;
    for _ in 0..2 {
        b.sync().now().await.unwrap();
        assert_eq!(content(&b).await, items(&["one", "two"]));
    }
    set_password(&b, &id, "new").await;
    drop(b);
    let b = db.reopen().await;
    let mut want = items(&["one", "two"]);
    want.insert("one".to_owned(), "new".to_owned());
    assert_eq!(content(&b).await, want);
    b.sync().now().await.unwrap();
    assert_eq!(b.status().pending_writes, 0);
    da.net.hold(Hold::None);
    da.net.release(Fate::Arrives);
    soon(rotation).await.unwrap().unwrap();
    all_have(&[&da, &db], vec![a, b], 0, &want).await;
    mock.stop().await;
}

// ------------------------------------------------- the device is lost --

/// The rotating device is lost right after the server took the rotation,
/// before its first upload.
async fn lost_right_after_the_rotation() -> (MockServer, Dev, Arc<RealClient>, Dev, Arc<RealClient>)
{
    let (mock, link) = server().await;
    let (da, db, dc) = (Dev::new("a"), Dev::new("b"), Dev::new("c"));
    let (a, kit) = da.create(&link).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let (b, c) = (db.join(&kit).await, dc.join(&kit).await);
    b.sync().now().await.unwrap();
    let stay = everyone(&a).await.unwrap();
    da.net.no_push.store(true, SeqCst);
    assert!(a.account().rotate_keys(stay, proof()).await.is_err());
    add(&b, "two").await;
    b.sync().now().await.unwrap();
    // There is no key to wait for.
    assert_eq!(b.status().pending_writes, 0);
    assert!(b.account().rotation_state().await.unwrap().is_some());
    (mock, db, b, dc, c)
}

async fn revoke(c: &RealClient, name: &str, was: WasUnlocked) -> ClientResult<RevokeOutcome> {
    let list = c.devices().list().await.unwrap();
    let id = list.into_iter().find(|d| d.name == name).unwrap().id;
    let mut stay = everyone(c).await.unwrap();
    stay.remaining.retain(|d| *d != id);
    c.devices().revoke(id, was, stay, proof()).await
}

/// The user finishes the rotation on another device. The lost one can then
/// be removed with new keys.
#[tokio::test(flavor = "multi_thread")]
async fn another_device_finishes_the_rotation_of_a_lost_one() {
    let (_mock, db, b, dc, c) = lost_right_after_the_rotation().await;
    let p = rotate(&b).await.unwrap();
    assert_eq!(p.done, p.total);
    b.account().confirm_rotation_kit().await.unwrap();
    let r = revoke(&b, "a", WasUnlocked::Yes).await.unwrap();
    assert!(r.rotation_started);
    all_have(&[&db, &dc], vec![b, c], 0, &items(&["one", "two"])).await;
}

/// The lost device is removed first ("revoke only"); any other one ends its
/// rotation.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_does_not_keep_the_rotation_open() {
    let (_mock, db, b, dc, c) = lost_right_after_the_rotation().await;
    let r = revoke(&b, "a", WasUnlocked::No).await.unwrap();
    assert!(!r.rotation_started);
    c.sync().now().await.unwrap();
    assert_eq!(content(&c).await, items(&["one", "two"]));
    all_have(&[&db, &dc], vec![b, c], 1, &items(&["one", "two"])).await;
}

/// The lost device is removed with new keys at once, over its own open
/// rotation (ADR 0803).
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_device_is_removed_with_new_keys_over_its_own_rotation() {
    let (_mock, db, b, dc, c) = lost_right_after_the_rotation().await;
    let r = revoke(&b, "a", WasUnlocked::Yes).await.unwrap();
    assert!(r.rotation_started);
    let list = b.devices().list().await.unwrap();
    assert!(list.iter().any(|d| d.name == "a" && d.revoked));
    all_have(&[&db, &dc], vec![b, c], 0, &items(&["one", "two"])).await;
}

/// The lost device was only away: it comes back after another device has
/// re-encrypted everything in its place.
#[tokio::test(flavor = "multi_thread")]
async fn the_rotating_device_comes_back_after_another_went_on() {
    let (_mock, link) = server().await;
    let (da, db) = (Dev::new("a"), Dev::new("b"));
    let (a, kit) = da.create(&link).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = db.join(&kit).await;
    b.sync().now().await.unwrap();
    let stay = everyone(&a).await.unwrap();
    // A waits right before its first upload.
    da.net.hold(Hold::Push);
    let a2 = a.clone();
    let t = tokio::spawn(async move { a2.account().rotate_keys(stay, proof()).await });
    da.settled(&t).await;
    add(&b, "two").await;
    rotate(&b).await.unwrap();
    b.sync().now().await.unwrap();
    assert_eq!(b.status().pending_writes, 0);
    da.net.release(Fate::Arrives);
    soon(t).await.unwrap().unwrap();
    add(&a, "three").await;
    all_have(&[&da, &db], vec![a, b], 0, &items(&["one", "two", "three"])).await;
}

/// A sign-in with the new kit works as soon as the server has the rotation.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_with_the_new_kit_works_right_after_the_request() {
    let (_mock, db, b, dc, c) = lost_right_after_the_rotation().await;
    let kit = b.account().emergency_kit(proof()).await.unwrap();
    let dd = Dev::new("d");
    let d = dd.join(&kit).await;
    let all = items(&["one", "two"]);
    assert_eq!(content(&d).await, all);
    all_have(&[&db, &dc, &dd], vec![b, c, d], 0, &all).await;
}

/// So does pairing, also one begun before the rotation and confirmed after
/// it.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_is_paired_during_an_open_rotation() {
    let (_mock, db, b, dc, c) = lost_right_after_the_rotation().await;
    let dd = Dev::new("d");
    let d = dd.client();
    let offer = b.devices().start_pairing().await.unwrap();
    let s = d
        .onboarding()
        .pair_as_new_device(offer.link.clone(), dd.info())
        .await
        .unwrap();
    // C rotates, and nothing else of it gets out.
    c.sync().now().await.unwrap();
    dc.net.no_push.store(true, SeqCst);
    assert!(revoke(&c, "a", WasUnlocked::Yes).await.is_err());
    let d2 = d.clone();
    let joining = tokio::spawn(async move { d2.onboarding().confirm_pairing(s.id, true).await });
    soon(b.devices().confirm_pairing(offer.id.clone(), true, proof()))
        .await
        .unwrap();
    soon(joining).await.unwrap().unwrap();
    let all = items(&["one", "two"]);
    assert_eq!(content(&d).await, all);
    dc.net.no_push.store(false, SeqCst);
    all_have(&[&db, &dc, &dd], vec![b, c, d], 0, &all).await;
}

/// B missed whole rotations, and A is lost after the last request and before
/// its first upload. That was out of reach for ever once (ADR 0770);
/// now B follows, with what it had not sent, and removes A.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_missed_rotations_goes_on_without_the_lost_one() {
    for (missed, restart, was) in [
        (1, true, WasUnlocked::No),
        (2, false, WasUnlocked::No),
        (2, true, WasUnlocked::Yes),
        (5, true, WasUnlocked::Yes),
    ] {
        let (_mock, link) = server().await;
        let (da, db) = (Dev::new("a"), Dev::new("b"));
        let (a, kit) = da.create(&link).await;
        add(&a, "one").await;
        a.sync().now().await.unwrap();
        let mut b = db.join(&kit).await;
        b.sync().now().await.unwrap();
        for _ in 1..missed {
            rotate(&a).await.unwrap();
            a.account().confirm_rotation_kit().await.unwrap();
        }
        add(&a, "two").await;
        a.sync().now().await.unwrap();
        da.net.no_push.store(true, SeqCst);
        assert!(rotate(&a).await.is_err());
        drop(a);
        add(&b, "three").await;
        if restart {
            drop(b);
            b = db.reopen().await;
        }
        revoke(&b, "a", was).await.unwrap();
        b.sync().now().await.unwrap();
        assert_eq!(b.status().trust, TrustState::Ok);
        assert_eq!(b.status().pending_writes, 0);
        let all = items(&["one", "two", "three"]);
        all_have(&[&db], vec![b], 0, &all).await;
    }
}

/// The request for new keys is still on its way when its answer is given up.
/// Whatever the client does meanwhile (a sync, a restart, a second rotation
/// of this process or of another one), it has the keys once the request
/// arrives (ADR 0803: no write-ahead record is overwritten or deleted early).
#[tokio::test(flavor = "multi_thread")]
async fn a_request_for_new_keys_that_arrives_late() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Meanwhile {
        Sync,
        Restart,
        Again,
        AgainElsewhere,
    }
    use Meanwhile::*;
    for m in [Sync, Restart, Again, AgainElsewhere] {
        let (_mock, link) = server().await;
        let (da, db) = (Dev::new("a"), Dev::new("b"));
        let (mut a, kit) = da.create(&link).await;
        add(&a, "one").await;
        a.sync().now().await.unwrap();
        let b = db.join(&kit).await;
        a.sync().now().await.unwrap();
        *da.net.no_rekey.lock().unwrap() = Some(Fate::Late);
        assert!(rotate(&a).await.is_err(), "{m:?}");
        *da.net.no_rekey.lock().unwrap() = None;
        match m {
            Sync => {
                a.sync().now().await.unwrap();
                assert!(da.net.arrive().await);
            }
            Restart => {
                drop(a);
                a = da.reopen().await;
                a.sync().now().await.unwrap();
                assert!(da.net.arrive().await);
            }
            Again | AgainElsewhere => {
                let other = da.reopen().await;
                let c = if m == Again { a.clone() } else { other };
                da.net.hold(Hold::Rekey);
                let second = tokio::spawn(async move { rotate(&c).await });
                da.settled(&second).await;
                // Now both write-ahead records are on the disk.
                assert!(da.net.arrive().await, "{m:?}");
                da.net.release(Fate::Arrives);
                let _ = soon(second).await.unwrap();
            }
        }
        add(&a, "two").await;
        drop(a);
        let a = da.reopen().await;
        a.sync().now().await.unwrap();
        assert_eq!(a.status().trust, TrustState::Ok, "{m:?}");
        assert!(a.account().rotation_state().await.unwrap().is_some());
        let all = items(&["one", "two"]);
        all_have(&[&da, &db], vec![a, b], 0, &all).await;
    }
}

/// An upload from before a rotation arrives while the rotating device
/// re-encrypts. It counts for the next pass, not for this one (ADR 0803: one
/// full pass is enough, or a device that keeps writing could hold a rotation
/// open), and nothing of it is lost.
#[tokio::test(flavor = "multi_thread")]
async fn what_arrives_during_a_pass_does_not_count_against_it() {
    let (_mock, link) = server().await;
    let (da, db) = (Dev::new("a"), Dev::new("b"));
    let (a, kit) = da.create(&link).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = db.join(&kit).await;
    a.sync().now().await.unwrap();
    add(&b, "two").await;
    db.net.hold(Hold::Push);
    let b2 = b.clone();
    let upload = tokio::spawn(async move { b2.sync().now().await });
    db.settled(&upload).await;
    da.net.hold(Hold::Push);
    let a2 = a.clone();
    let pass = tokio::spawn(async move { rotate(&a2).await });
    da.settled(&pass).await;
    assert!(da.net.waiting() && db.net.waiting());
    db.net.release(Fate::AnswerLost);
    assert!(soon(upload).await.unwrap().is_err());
    da.net.release(Fate::Arrives);
    let p = soon(pass).await.unwrap().unwrap();
    assert_eq!(content(&a).await, items(&["one", "two"]));
    assert_eq!(p.done, p.total, "{p:?}");
    let all = items(&["one", "two"]);
    all_have(&[&da, &db], vec![a, b], 0, &all).await;
}

/// The records go once nothing can need them: afterwards there is none.
#[tokio::test(flavor = "multi_thread")]
async fn write_ahead_records_go_when_they_are_settled() {
    let (_mock, link) = server().await;
    let da = Dev::new("a");
    let (a, _) = da.create(&link).await;
    let records = || async {
        let rows = da.store.scan(Table::Meta, b"rekey-pending").await;
        rows.unwrap().len()
    };
    *da.net.no_rekey.lock().unwrap() = Some(Fate::Lost);
    assert!(rotate(&a).await.is_err());
    *da.net.no_rekey.lock().unwrap() = None;
    a.sync().now().await.unwrap();
    assert_eq!(records().await, 1, "the request may still arrive");
    rotate(&a).await.unwrap();
    a.sync().now().await.unwrap();
    // The first one links to an entry the chain has gone past; the second is
    // kept while its rotation is open.
    assert_eq!(records().await, 1);
    a.account().confirm_rotation_kit().await.unwrap();
    assert_eq!(records().await, 0);
}

/// A client without a store is locked after the server took the rotation and
/// before the first upload: the envelope gives it everything back.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_a_store_is_locked_before_the_first_upload() {
    for second in [false, true] {
        let (_mock, link) = server().await;
        let da = Dev::new("a");
        let a = Arc::new(RealClient::new(da.net.clone()));
        let created = a.onboarding();
        let created = created.create_account(&link, PW.into(), da.info());
        let kit = created.await.unwrap();
        let db = Dev::new("b");
        if second {
            db.join(&kit).await;
            a.sync().now().await.unwrap();
        }
        add(&a, "one").await;
        a.sync().now().await.unwrap();
        da.net.hold(Hold::Push);
        let a2 = a.clone();
        let t = tokio::spawn(async move { rotate(&a2).await });
        da.settled(&t).await;
        a.lock().await.unwrap();
        da.net.release(Fate::Lost);
        assert!(soon(t).await.unwrap().is_err());
        a.unlock_with_password(PW.into()).await.unwrap();
        assert_eq!(content(&a).await, items(&["one"]));
        a.sync().now().await.unwrap();
        assert_eq!(a.status().trust, TrustState::Ok);
        a.account().confirm_rotation_kit().await.unwrap();
        let kit = a.account().emergency_kit(proof()).await.unwrap();
        let new = Dev::new("new").join(&kit).await;
        assert_eq!(content(&new).await, items(&["one"]));
    }
}

/// Another process on the same store has rotated and confirmed: this one has
/// only to be unlocked again, and says that.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_unlocks_again_after_a_rotation_of_the_first() {
    let (_mock, link) = server().await;
    let da = Dev::new("a");
    let (a, _) = da.create(&link).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let p2 = da.reopen().await;
    p2.sync().now().await.unwrap();
    rotate(&a).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    a.sync().now().await.unwrap();
    add(&p2, "two").await;
    let r = p2.sync().now().await;
    let Err(ClientError::InvalidState { reason }) = r else {
        panic!("{r:?}")
    };
    assert!(reason.contains("lock and unlock"), "{reason}");
    assert_eq!(p2.status().trust, TrustState::Ok);
    p2.lock().await.unwrap();
    p2.unlock_with_password(PW.into()).await.unwrap();
    p2.sync().now().await.unwrap();
    assert_eq!(p2.status().pending_writes, 0);
    all_have(&[&da], vec![a], 0, &items(&["one", "two"])).await;
}

/// The password known on a device exports until the current one was typed
/// there once: another device may have set one the user does not know (ADR
/// 0808). Then only the current one does.
#[tokio::test(flavor = "multi_thread")]
async fn the_old_password_exports_nothing_once_the_new_one_was_typed() {
    const NEW: &str = "another password 1";
    let (_mock, link) = server().await;
    let (da, db) = (Dev::new("a"), Dev::new("b"));
    let (a, kit) = da.create(&link).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = db.join(&kit).await;
    b.sync().now().await.unwrap();
    let export = |c: Arc<RealClient>, pw: &'static str| async move {
        c.transfer()
            .export(ExportRequest {
                format: ExportFormat::PassReachEncrypted,
                proof: AccessProof::Password(pw.into()),
                export_password: Some("export password 1".into()),
            })
            .await
            .map(drop)
    };
    a.sync().now().await.unwrap();
    a.account()
        .change_password(PW.into(), NEW.into())
        .await
        .unwrap();
    b.sync().now().await.unwrap();
    let only_changed = export(b.clone(), PW).await;
    let stay = everyone(&a).await.unwrap();
    a.account()
        .rotate_keys(stay, AccessProof::Password(NEW.into()))
        .await
        .unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    b.sync().now().await.unwrap();
    only_changed.unwrap();
    export(b.clone(), PW).await.unwrap();
    let wrong = export(b.clone(), "neither of them").await;
    assert!(matches!(wrong, Err(ClientError::WrongPassword { .. })));
    export(b.clone(), NEW).await.unwrap();
    let old = export(b.clone(), PW).await;
    assert!(matches!(old, Err(ClientError::WrongPassword { .. })));
}

/// ADR 0803 no. 5: a chain with a rotation goes to the disk only together
/// with this device's grant. A device that starts, or one that is locked and
/// looks for a new password, has no session to get it with: the disk stays as
/// it is, and the next unlock stores both.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_session_no_chain_is_stored_whose_grant_is_missing() {
    for restarted in [true, false] {
        let (_mock, link) = server().await;
        let (da, db) = (Dev::new("a"), Dev::new("b"));
        let (a, kit) = da.create(&link).await;
        add(&a, "one").await;
        a.sync().now().await.unwrap();
        let mut b = db.join(&kit).await;
        a.sync().now().await.unwrap();
        b.sync().now().await.unwrap();
        b.lock().await.unwrap();
        rotate(&a).await.unwrap();
        let disk = || async { db.store.scan(Table::Meta, &[]).await.unwrap() };
        let before = disk().await;
        if restarted {
            b = db.client();
            b.load().await.unwrap();
        } else {
            let r = b.unlock_with_password("not the password".into()).await;
            assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
        }
        assert!(disk().await == before, "restarted: {restarted}");
        b.unlock_with_password(PW.into()).await.unwrap();
        let grant = db.store.get(Table::Meta, b"rekey-grant").await.unwrap();
        assert!(grant.is_some(), "restarted: {restarted}");
        all_have(&[&da, &db], vec![a, b], 0, &items(&["one"])).await;
    }
}

/// A rotation lands after the hand-over and before the
/// new device goes on (`spec/protocol.md` §9.1 step 5): it takes its grant.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_between_the_hand_over_and_the_new_device() {
    let (_mock, link) = server().await;
    let (da, dd) = (Dev::new("a"), Dev::new("d"));
    let (a, _kit) = da.create(&link).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let d = dd.client();
    let offer = a.devices().start_pairing().await.unwrap();
    let s = d
        .onboarding()
        .pair_as_new_device(offer.link.clone(), dd.info())
        .await
        .unwrap();
    let d2 = d.clone();
    dd.net.hold(Hold::Bootstrap);
    let joining = tokio::spawn(async move { d2.onboarding().confirm_pairing(s.id, true).await });
    soon(a.devices().confirm_pairing(offer.id.clone(), true, proof()))
        .await
        .unwrap();
    dd.settled(&joining).await;
    assert!(dd.net.waiting() && !joining.is_finished());
    rotate(&a).await.unwrap();
    dd.net.release(Fate::Arrives);
    soon(joining).await.unwrap().unwrap();
    let all = items(&["one"]);
    assert_eq!(content(&d).await, all);
    all_have(&[&da, &dd], vec![a, d], 0, &all).await;
}

// ------------------------------------------------------------ at random --

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Three devices create and change items, sync, rotate, confirm and restart;
/// every request waits, and arrives, is lost or loses its answer at random.
async fn random_run(seed: u64) -> u32 {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let (mock, link) = server().await;
    let devs = [Dev::new("a"), Dev::new("b"), Dev::new("c")];
    let (a, kit) = devs[0].create(&link).await;
    let mut clients = vec![a];
    for d in &devs[1..] {
        clients.push(d.join(&kit).await);
    }
    for c in &clients {
        c.sync().now().await.unwrap();
    }
    for d in &devs {
        d.net.hold(Hold::Every);
    }
    let mut want = Content::new();
    let mut own: [Vec<ItemId>; 3] = Default::default();
    let mut tasks: [Option<JoinHandle<()>>; 3] = Default::default();
    let mut said = Vec::new();
    let (mut rotations, mut n, mut turn) = (0, 0, 0);
    for _ in 0..600 {
        // One device at a time gets far while the others wait.
        if rng.below(40) == 0 {
            turn = usize::try_from(rng.below(3)).unwrap();
        }
        let i = turn;
        // Uploads are what matters: every other one is slow, and the other
        // devices go on meanwhile.
        if devs[i].net.waiting() && devs[i].net.held_push.swap(false, SeqCst) && rng.below(2) == 0 {
            turn = (i + 1 + usize::try_from(rng.below(2)).unwrap()) % 3;
            continue;
        }
        let (d, c) = (&devs[i], clients[i].clone());
        if let Some(t) = &tasks[i] {
            if d.net.waiting() {
                let fate = match rng.below(60) {
                    0 => Fate::Lost,
                    1 => Fate::AnswerLost,
                    _ => Fate::Arrives,
                };
                said.push(format!("{} {fate:?}", d.name));
                d.net.release(fate);
            }
            d.settled(t).await;
            if t.is_finished() {
                tasks[i].take().unwrap().await.unwrap();
            }
        }
        n += 1;
        match (rng.below(40), own[i].len()) {
            (0 | 1, _) => {
                let name = format!("{}{n}", d.name);
                own[i].push(add(&c, &name).await);
                want.insert(name.clone(), name.clone());
                said.push(format!("{} adds {name}", d.name));
            }
            (2, len) if len > 0 => {
                let id = &own[i][usize::try_from(rng.below(len as u64)).unwrap()];
                let name = c.vault().get(id.clone()).await.unwrap().summary.name;
                let pw = format!("pw{n}");
                set_password(&c, id, &pw).await;
                said.push(format!("{} sets {name} {pw}", d.name));
                want.insert(name, pw);
            }
            (what, _) if tasks[i].is_none() => {
                let t = match what % 10 {
                    3 if rotations < 6 => {
                        rotations += 1;
                        said.push(format!("{} rotates", d.name));
                        // Like `passreach rotate --yes`.
                        let at_once = rng.below(2) == 0;
                        tokio::spawn(async move {
                            if rotate(&c).await.is_ok() && at_once {
                                drop(c.account().confirm_rotation_kit().await);
                            }
                        })
                    }
                    4..=6 => {
                        said.push(format!("{} confirms", d.name));
                        tokio::spawn(async move { drop(c.account().confirm_rotation_kit().await) })
                    }
                    7 if rng.below(4) == 0 => {
                        said.push(format!("{} restarts offline", d.name));
                        drop(c);
                        d.net.hold(Hold::None);
                        // Nothing gets through: what the disk holds counts.
                        d.net.hold(Hold::Every);
                        let new = d.client();
                        let new2 = new.clone();
                        let t = tokio::spawn(async move {
                            new2.load().await.unwrap();
                            new2.unlock_with_password(PW.into()).await.unwrap();
                        });
                        while !t.is_finished() {
                            d.settled(&t).await;
                            d.net.release(Fate::Lost);
                        }
                        t.await.unwrap();
                        clients[i] = new;
                        continue;
                    }
                    _ => {
                        said.push(format!("{} syncs", d.name));
                        tokio::spawn(async move { drop(c.sync().now().await) })
                    }
                };
                d.settled(&t).await;
                tasks[i] = Some(t);
            }
            _ => {}
        }
    }
    for d in &devs {
        d.net.hold(Hold::None);
        d.net.release(Fate::Arrives);
    }
    for t in tasks.into_iter().flatten() {
        soon(t).await.unwrap();
    }
    let by = usize::try_from(rng.below(3)).unwrap();
    let done = devs.iter().map(|d| d.net.rotations.load(SeqCst)).sum();
    eprintln!(
        "seed {seed}: {}; {done} rotations, {} finishes",
        said.join(", "),
        devs[by].name
    );
    all_have(&[&devs[0], &devs[1], &devs[2]], clients, by, &want).await;
    mock.stop().await;
    done
}

/// `PR_ROTATION_SEEDS=from..to` runs others.
#[tokio::test(flavor = "multi_thread")]
async fn three_devices_at_random() {
    let seeds = std::env::var("PR_ROTATION_SEEDS").ok();
    let (from, to) = seeds
        .as_deref()
        .and_then(|s| s.split_once(".."))
        .map_or((1, 7), |(a, b)| (a.parse().unwrap(), b.parse().unwrap()));
    let gate = Arc::new(Semaphore::new(4));
    let tasks: Vec<_> = (from..to)
        .map(|seed| {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                let _turn = gate.acquire_owned().await.unwrap();
                random_run(seed).await
            })
        })
        .collect();
    let (mut failed, mut rotations) = (Vec::new(), 0);
    for (t, seed) in tasks.into_iter().zip(from..) {
        match t.await {
            Ok(n) => rotations += n,
            Err(e) => failed.push(format!("seed {seed}: {e}")),
        }
    }
    eprintln!("{rotations} rotations");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert!(rotations > 0, "nothing was tested");
}
