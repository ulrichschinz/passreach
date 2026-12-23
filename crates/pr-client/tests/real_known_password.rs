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
}

impl Http for Net {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        if self.offline.load(SeqCst) {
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
async fn replaced() -> (MockServer, Arc<Net>, Arc<Disk>) {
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
    let stay = a.devices().stay_preview(None).await.unwrap().suggested();
    let proof = AccessProof::Password(NEW.into());
    account.rotate_keys(stay, proof).await.unwrap();
    net.offline.store(false, SeqCst);
    (mock, net, disk)
}

/// Unlocks a copy of `disk` with `pw` and syncs, once for every number of
/// writes after which the process ends. Each time the disk then opens with
/// `pw`. The result is the disk of the run that was not cut.
async fn ends_at_every_write(net: &Arc<Net>, disk: &Arc<Disk>, pw: &'static str) -> Arc<Disk> {
    let all = vec!["one".to_owned(), "unsent".to_owned()];
    // A few at a time: each one derives several keys.
    for first in (0..100).step_by(4) {
        let runs = (first..first + 4).map(|n| {
            let (net, disk, all) = (net.clone(), disk.clone(), all.clone());
            tokio::spawn(async move {
                let cut = disk.copy(n).await;
                let c = client(&net, &cut);
                let _ = c.load().await;
                let _ = c.unlock_with_password(pw.into()).await;
                let _ = c.sync().now().await;
                drop(c);
                assert_eq!(opens(&cut, pw).await, Some(all), "write {n}");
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
    let (_mock, net, disk) = replaced().await;
    // The new keys are taken over with the known password.
    let taken = ends_at_every_write(&net, &disk, PW).await;
    assert!(opens(&taken, NEW).await.is_some());
    // The new password is typed the first time.
    let done = ends_at_every_write(&net, &taken, NEW).await;
    assert_eq!(opens(&done, PW).await, None);
}
