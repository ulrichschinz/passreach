// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! ADR 0808: another device has set a password this one does not know and
//! renewed the keys. The process ends at every single write while this device
//! takes them over, and while the new password is typed the first time.
//! Whatever is on the disk then opens with a password the user has, without
//! a server, and has everything.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::real::{RealClient, invite_link};
use pr_client::*;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{Entries, Guard, MemoryStore, Store, StoreError, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

const PW: &str = "correct horse battery staple";
const NEW: &str = "another long enough password";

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

#[derive(Default)]
struct Net {
    inner: HyperHttp,
    offline: AtomicBool,
    /// The server gives no grants out.
    no_grants: AtomicBool,
}

impl Http for Net {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        let grants = self.no_grants.load(SeqCst) && req.url.contains("/grants");
        if grants || self.offline.load(SeqCst) {
            return Box::pin(async { Err(SyncError::Offline) });
        }
        self.inner.send(req)
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.inner.stream(req)
    }
}

/// The disk of a device: its store and its secure slots. After `left` writes
/// nothing is written any more, as if the process had ended there.
struct Disk {
    store: MemoryStore,
    slots: Mutex<BTreeMap<String, Vec<u8>>>,
    left: AtomicUsize,
}

impl Disk {
    fn new() -> Self {
        Self {
            store: MemoryStore::new(),
            slots: Mutex::default(),
            left: AtomicUsize::new(usize::MAX),
        }
    }

    async fn copy(&self, left: usize) -> Arc<Self> {
        let new = Self::new();
        for table in Table::ALL {
            let rows = self.store.scan(table, &[]).await.unwrap();
            let put = |(key, value)| StoreOp::Put { table, key, value };
            let ops = rows.into_iter().map(put).collect();
            new.store.commit(ops).await.unwrap();
        }
        *new.slots.lock().unwrap() = self.slots.lock().unwrap().clone();
        new.left.store(left, SeqCst);
        Arc::new(new)
    }

    /// Whether this write still happens.
    fn alive(&self) -> bool {
        let less = |n: usize| n.checked_sub(1);
        self.left.try_update(SeqCst, SeqCst, less).is_ok()
    }

    fn dead(&self) -> bool {
        self.left.load(SeqCst) == 0
    }
}

struct DiskStore(Arc<Disk>);

impl Store for DiskStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        self.0.store.get(table, key)
    }
    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        self.0.store.scan(table, prefix)
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        if !self.0.alive() {
            return Box::pin(async { Err(StoreError::other("ended")) });
        }
        self.0.store.commit(ops)
    }
    fn commit_if(
        &self,
        guard: Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        if !self.0.alive() {
            return Box::pin(async { Err(StoreError::other("ended")) });
        }
        self.0.store.commit_if(guard, ops)
    }
}

struct Slots(Arc<Disk>);

impl Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        pr_crypto::random_bytes(buf).map_err(|_| PlatformError::Unavailable)
    }
    fn now(&self) -> u64 {
        1_000
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        let v = self.0.slots.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(v.map(SecretBytes::from)) })
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        let ok = self.0.alive();
        if ok {
            let value = value.expose().to_vec();
            self.0.slots.lock().unwrap().insert(name.to_owned(), value);
        }
        Box::pin(async move { ok.then_some(()).ok_or(PlatformError::Unavailable) })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.0.slots.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}

fn client(net: &Arc<Net>, disk: &Arc<Disk>) -> RealClient {
    let store = Arc::new(DiskStore(disk.clone()));
    RealClient::with_storage(net.clone(), store, Arc::new(Slots(disk.clone())))
}

fn info(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

async fn add(c: &RealClient, name: &str) {
    let draft = ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        ..ItemDraft::default()
    };
    c.vault().create(draft).await.unwrap();
}

/// The names of the items, if `pw` opens the device without the server.
async fn opens(disk: &Arc<Disk>, pw: &str) -> Option<Vec<String>> {
    let net = Arc::new(Net::default());
    net.offline.store(true, SeqCst);
    // A copy: looking changes nothing.
    let c = client(&net, &disk.copy(usize::MAX).await);
    c.load().await.unwrap();
    match c.unlock_with_password(pw.into()).await {
        Ok(_) => {}
        Err(ClientError::WrongPassword { .. }) => return None,
        Err(e) => panic!("{e:?}"),
    }
    let list = c.vault().list(ListFilter::default()).await.unwrap();
    assert!(list.iter().all(|i| i.damaged_by.is_none()));
    let mut names: Vec<_> = list.into_iter().map(|i| i.name).collect();
    names.sort();
    Some(names)
}

/// A device "b" that is closed with an unsent change, and an account whose
/// password and keys device "a" has replaced since.
async fn replaced() -> (MockServer, RealClient, Arc<Net>, Arc<Disk>) {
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
    let a = client(&Arc::default(), &Arc::new(Disk::new()));
    let kit = a.onboarding().create_account(&link, PW.into(), info("a"));
    let kit = kit.await.unwrap();
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let (net, disk) = (Arc::new(Net::default()), Arc::new(Disk::new()));
    let b = client(&net, &disk);
    let login = b.onboarding();
    let login = login.login_with_emergency_kit(kit.link, PW.into(), info("b"));
    login.await.unwrap();
    net.offline.store(true, SeqCst);
    add(&b, "unsent").await;
    a.sync().now().await.unwrap();
    let account = a.account();
    account
        .change_password(PW.into(), NEW.into())
        .await
        .unwrap();
    rotate(&a, NEW).await;
    net.offline.store(false, SeqCst);
    (mock, a, net, disk)
}

/// New keys, also if an earlier rotation is still open.
async fn rotate(a: &RealClient, pw: &str) {
    if a.account().rotation_state().await.unwrap().is_some() {
        a.account().confirm_rotation_kit().await.unwrap();
    }
    let stay = a.devices().stay_preview(None).await.unwrap().suggested();
    let proof = AccessProof::Password(pw.into());
    a.account().rotate_keys(stay, proof).await.unwrap();
}

/// A start of the program with `pw`, and a sync.
async fn start(net: &Arc<Net>, disk: &Arc<Disk>, pw: &str) -> ClientResult<RealClient> {
    let c = client(net, disk);
    c.load().await?;
    c.unlock_with_password(pw.into()).await?;
    c.sync().now().await?;
    Ok(c)
}

fn all() -> Option<Vec<String>> {
    Some(vec!["one".to_owned(), "unsent".to_owned()])
}

/// Unlocks a copy of `disk` with `pw` and syncs, once for every number of
/// writes after which the process ends. Each time the disk then opens with
/// `pw`. The result is the disk of the run that was not cut.
async fn ends_at_every_write(net: &Arc<Net>, disk: &Arc<Disk>, pw: &'static str) -> Arc<Disk> {
    // A few at a time: each one derives several keys.
    for first in (0..100).step_by(4) {
        let runs = (first..first + 4).map(|n| {
            let (net, disk) = (net.clone(), disk.clone());
            tokio::spawn(async move {
                let cut = disk.copy(n).await;
                let c = client(&net, &cut);
                let _ = c.load().await;
                let _ = c.unlock_with_password(pw.into()).await;
                let _ = c.sync().now().await;
                drop(c);
                assert_eq!(opens(&cut, pw).await, all(), "write {n}");
                (!cut.dead()).then_some(cut)
            })
        });
        for run in runs.collect::<Vec<_>>() {
            if let Some(disk) = run.await.unwrap() {
                assert!(first > 0, "it writes more than that");
                return disk;
            }
        }
    }
    panic!("it never ends");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_process_that_ends_at_any_write_leaves_a_disk_that_opens() {
    let (_mock, _a, net, disk) = replaced().await;
    // The new keys are taken over with the known password.
    let taken = ends_at_every_write(&net, &disk, PW).await;
    assert!(opens(&taken, NEW).await.is_some());
    // The new password is typed the first time.
    let done = ends_at_every_write(&net, &taken, NEW).await;
    assert_eq!(opens(&done, PW).await, None);
}

/// The process ends at any write while it takes new keys over, and before it
/// starts again the keys are renewed once more.
#[tokio::test(flavor = "multi_thread")]
async fn the_keys_change_again_after_a_cut() {
    let (_mock, a, net, disk) = replaced().await;
    let mut cuts = Vec::new();
    loop {
        let cut = disk.copy(cuts.len()).await;
        let _ = start(&net, &cut, PW).await;
        let whole = !cut.dead();
        // The disk works again.
        cuts.push(cut.copy(usize::MAX).await);
        if whole {
            break;
        }
    }
    rotate(&a, NEW).await;
    for (n, cut) in cuts.iter().enumerate() {
        for again in 0..2 {
            let r = start(&net, cut, PW).await.map(drop);
            r.unwrap_or_else(|e| panic!("write {n}, start {again}: {e:?}"));
        }
        assert_eq!(opens(cut, PW).await, all(), "write {n}");
        assert_eq!(opens(cut, NEW).await, all(), "write {n}");
    }
}

/// The URK under the device keys is there until the new password was typed,
/// and it is enough: the server need not give the grant out again.
#[tokio::test(flavor = "multi_thread")]
async fn the_held_urk_replaces_the_grant() {
    let (_mock, _a, net, disk) = replaced().await;
    start(&net, &disk, PW).await.unwrap();
    let held = async || disk.store.get(Table::Meta, b"held-urk").await.unwrap();
    assert!(held().await.is_some());
    net.no_grants.store(true, SeqCst);
    start(&net, &disk, PW).await.expect("without the grant");
    assert!(held().await.is_some());
    start(&net, &disk, NEW).await.expect("the new password");
    assert!(held().await.is_none(), "nothing needs it any more");
}

/// Without that row the known password still opens the device, and nothing
/// goes back to the older keys: the new password opens it as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_held_urk_costs_nothing() {
    let (_mock, _a, net, disk) = replaced().await;
    start(&net, &disk, PW).await.unwrap();
    let key = b"held-urk".to_vec();
    let table = Table::Meta;
    let gone = vec![StoreOp::Delete { table, key }];
    disk.store.commit(gone).await.unwrap();
    net.offline.store(true, SeqCst);
    let c = client(&net, &disk);
    c.load().await.unwrap();
    c.unlock_with_password(PW.into()).await.unwrap();
    drop(c);
    assert_eq!(opens(&disk, NEW).await, all());
    net.offline.store(false, SeqCst);
    start(&net, &disk, PW)
        .await
        .expect("the grant brings it back");
    assert_eq!(opens(&disk, PW).await, all());
    assert_eq!(opens(&disk, NEW).await, all());
}

/// Two changes elsewhere while the device was locked: a new password, then
/// new keys under a third one. It is opened with the second password, which
/// counts from then on, and the first one does not any more.
#[tokio::test(flavor = "multi_thread")]
async fn the_password_typed_last_is_the_known_one() {
    const THIRD: &str = "a third long enough password";
    let (_mock, a, net, disk) = replaced().await;
    // Up to date, but nobody has typed the new password here yet.
    start(&net, &disk, PW).await.unwrap();
    let second = "a second long enough password";
    let account = a.account();
    let change = account.change_password(NEW.into(), second.into());
    change.await.unwrap();
    start(&net, &disk, PW).await.unwrap();
    let change = account.change_password(second.into(), THIRD.into());
    change.await.unwrap();
    rotate(&a, THIRD).await;
    start(&net, &disk, second)
        .await
        .expect("the second password");
    assert_eq!(opens(&disk, second).await, all());
    assert_eq!(opens(&disk, PW).await, None);
    assert_eq!(opens(&disk, THIRD).await, all());
}

/// The program ends right after the server took the device's own new
/// password. That is not a change by another device, so nobody is warned.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_change_that_was_cut_warns_nobody() {
    let (_mock, _a, net, disk) = replaced().await;
    start(&net, &disk, PW).await.unwrap();
    let mine = "my own long enough password";
    let cut = disk.copy(usize::MAX).await;
    let c = start(&net, &cut, NEW).await.unwrap();
    cut.left.store(0, SeqCst);
    let r = c.account().change_password(NEW.into(), mine.into()).await;
    r.expect_err("the disk is gone");
    drop(c);
    let cut = cut.copy(usize::MAX).await;
    let c = start(&net, &cut, NEW).await.expect("the one it knew");
    assert_eq!(c.password_changed_by().await.unwrap(), None);
    start(&net, &cut, mine).await.expect("the new one");
}
