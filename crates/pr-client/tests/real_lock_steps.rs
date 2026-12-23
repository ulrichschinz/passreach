// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A lock at every step of the operations that replace keys (ADR 0710): key
//! rotation, revocation with rotation, the confirmation of the new kit, a
//! password change, and the take-over of keys another device has rotated, by
//! a sync and by an unlock (ADR 0722: key sets on the disk). A step is an answer of the server (it has done its part;
//! the answer arrives, or it never does) or a finished write to the local
//! store. Whatever the lock hits, the same process and a restarted one must
//! open the vault again with everything in it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test"
)]

use core::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use pr_client::platform::FixedPlatform;
use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, Client, ClientError, ClientResult, DeviceId, DeviceInfo, DevicePlatform,
    FieldDraft, FieldKind, FieldValue, ItemDraft, ListFilter, RotationProgress, StayChoice,
    WasUnlocked,
};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{Entries, Guard, MemoryStore, Store, StoreError, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

const PW: &str = "correct horse battery staple";
const NEW: &str = "another password 1";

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

/// Locks the client at its n-th step.
#[derive(Default)]
struct Trap {
    /// 0: not armed.
    at: AtomicU32,
    steps: AtomicU32,
    client: Mutex<Option<Weak<RealClient>>>,
    hit: Mutex<Option<String>>,
}

impl Trap {
    fn arm(&self, c: &Arc<RealClient>, at: u32) {
        *self.client.lock().unwrap() = Some(Arc::downgrade(c));
        self.at.store(at, Ordering::SeqCst);
    }
    fn disarm(&self) {
        self.at.store(0, Ordering::SeqCst);
    }
    fn step(&self, what: impl FnOnce() -> String) -> bool {
        let at = self.at.load(Ordering::SeqCst);
        if at == 0 || self.steps.fetch_add(1, Ordering::SeqCst) + 1 != at {
            return false;
        }
        *self.hit.lock().unwrap() = Some(what());
        let c = self.client.lock().unwrap().as_ref().and_then(Weak::upgrade);
        // The call itself locks; there is nothing to wait for.
        drop(c.unwrap().lock());
        true
    }
}

struct Line {
    inner: HyperHttp,
    trap: Arc<Trap>,
    /// The answer at which the lock comes never arrives.
    lost: bool,
    /// The next rotation is handled, its answer never arrives.
    lose_rekey: AtomicBool,
}

impl Http for Line {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let path = req.url.split("/v1/").nth(1).unwrap_or_default();
            let what = format!("{} {}", req.method, path.split('?').next().unwrap());
            let rekey = req.url.ends_with("/account/rekey");
            let r = self.inner.send(req).await;
            if rekey && self.lose_rekey.swap(false, Ordering::SeqCst) {
                return core::future::pending().await;
            }
            if self.trap.step(|| what) && self.lost {
                return core::future::pending().await;
            }
            r
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.inner.stream(req)
    }
    fn detach(&self, task: SyncFuture<'static, ()>) {
        self.inner.detach(task);
    }
}

type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

struct Disk(MemoryStore, Arc<Trap>);

impl Store for Disk {
    fn get(&self, t: Table, k: &[u8]) -> StoreFuture<'_, Option<Vec<u8>>> {
        self.0.get(t, k)
    }
    fn scan(&self, t: Table, p: &[u8]) -> StoreFuture<'_, Entries> {
        self.0.scan(t, p)
    }
    fn commit(&self, ops: Vec<StoreOp>) -> StoreFuture<'_, ()> {
        Box::pin(async move {
            let r = self.0.commit(ops).await;
            self.1.step(|| "local write".to_owned());
            r
        })
    }
    fn commit_if(&self, guard: Guard, ops: Vec<StoreOp>) -> StoreFuture<'_, bool> {
        Box::pin(async move {
            let r = self.0.commit_if(guard, ops).await;
            self.1.step(|| "local write".to_owned());
            r
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Rotate,
    /// Two more devices: one is revoked, one stays.
    Revoke,
    ConfirmKit,
    ChangePassword,
    /// Another device has rotated the keys; this one syncs.
    TakeOver,
    /// The same; this one was locked and is unlocked.
    UnlockTakeOver,
    /// This device's own rotation lost its answer to a lock; the unlock
    /// takes the keys from the write-ahead record.
    UnlockOwn,
}

/// The devices of the account now, all of them confirmed, except `without`.
async fn everyone(c: &RealClient, without: Option<&DeviceId>) -> ClientResult<StayChoice> {
    let p = c.devices().stay_preview(None).await?;
    let ids = p.devices.iter().map(|d| d.device.id.clone());
    Ok(StayChoice {
        head_seq: p.head_seq,
        remaining: ids.filter(|id| Some(id) != without).collect(),
    })
}

/// A key rotation that keeps every device.
async fn rotate_keys(c: &RealClient, proof: AccessProof) -> ClientResult<RotationProgress> {
    let stay = everyone(c, None).await?;
    c.account().rotate_keys(stay, proof).await
}

fn proof() -> AccessProof {
    AccessProof::Password(PW.into())
}

fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

fn login(name: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![FieldDraft::new(FieldKind::Password, "Password", name)],
        ..ItemDraft::default()
    }
}

/// The names of all items; every password must open too.
async fn names(c: &RealClient) -> Vec<String> {
    let mut out = Vec::new();
    for i in c.vault().list(ListFilter::default()).await.unwrap() {
        let v = c.vault().get(i.id).await.unwrap();
        let FieldValue::Hidden { handle } = &v.fields[0].value else {
            panic!("password not hidden");
        };
        let p = c.vault().reveal(handle.clone()).await.unwrap();
        assert_eq!(p.expose(), i.name);
        out.push(i.name);
    }
    out.sort();
    out
}

async fn pair(a: &Arc<RealClient>, name: &str) -> Arc<RealClient> {
    let offer = a.devices().start_pairing().await.unwrap();
    let b = Arc::new(RealClient::new(Arc::new(HyperHttp::new())));
    let s = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device(name))
        .await
        .unwrap();
    let (joined, added) = tokio::join!(
        b.onboarding().confirm_pairing(s.id, true),
        a.devices().confirm_pairing(offer.id, true, proof())
    );
    added.unwrap();
    joined.unwrap();
    b
}

/// Fails the test instead of hanging it.
async fn soon<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), f)
        .await
        .expect("still waiting")
}

/// Unlocks with the new password or, if the change did not happen, the old
/// one; any answer but "wrong password" is a failure.
async fn unlock(c: &RealClient, op: Op, at: &str) {
    if op == Op::ChangePassword {
        match c.unlock_with_password(NEW.into()).await {
            Ok(_) => return,
            Err(ClientError::WrongPassword { .. }) => {}
            Err(e) => panic!("{at}: unlock with the new password: {e:?}"),
        }
    }
    let r = c.unlock_with_password(PW.into()).await;
    assert!(r.is_ok(), "{at}: unlock: {r:?}");
}

/// Runs `op` with a lock at step `at`. `false`: it has fewer steps.
async fn one(op: Op, at: u32, lost: bool, restart: bool) -> bool {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    })
    .await
    .unwrap();
    let trap = Arc::new(Trap::default());
    let line = Arc::new(Line {
        inner: HyperHttp::new(),
        trap: Arc::clone(&trap),
        lost,
        lose_rekey: AtomicBool::new(false),
    });
    let disk = Arc::new(Disk(MemoryStore::new(), Arc::clone(&trap)));
    let platform = Arc::new(FixedPlatform::new(1_000, 1));
    let open = || {
        Arc::new(RealClient::with_storage(
            line.clone(),
            disk.clone(),
            platform.clone(),
        ))
    };
    let mut c = open();
    let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
    // Never locked before: the first unlock comes after the operation.
    c.onboarding()
        .create_account(&link, PW.into(), device("laptop"))
        .await
        .unwrap();
    c.vault().create(login("A")).await.unwrap();
    c.sync().now().await.unwrap();
    let mut others = None;
    let mut goes = None;
    if op == Op::Revoke {
        let stays = pair(&c, "phone").await;
        let stolen = pair(&c, "stolen").await;
        c.sync().now().await.unwrap();
        let list = c.devices().list().await.unwrap();
        let id = list.into_iter().find(|d| d.name == "stolen").unwrap().id;
        others = Some(stays);
        goes = Some((stolen, id));
    }
    if op == Op::ConfirmKit {
        rotate_keys(&c, proof()).await.unwrap();
    }
    if matches!(op, Op::TakeOver | Op::UnlockTakeOver) {
        others = Some(pair(&c, "phone").await);
        c.sync().now().await.unwrap();
    }
    let stay = everyone(&c, goes.as_ref().map(|(_, id)| id)).await.unwrap();
    // Not sent yet.
    c.vault().create(login("B")).await.unwrap();
    if let Some(other) = others.as_ref().filter(|_| op != Op::Revoke) {
        rotate_keys(other, proof()).await.unwrap();
    }
    if op == Op::UnlockTakeOver {
        c.lock().await.unwrap();
    }
    if op == Op::UnlockOwn {
        line.lose_rekey.store(true, Ordering::SeqCst);
        let bg = Arc::clone(&c);
        let rotation = tokio::spawn(async move { rotate_keys(&bg, proof()).await });
        soon(async {
            while line.lose_rekey.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        c.lock().await.unwrap();
        assert!(soon(rotation).await.unwrap().is_err());
    }

    trap.arm(&c, at);
    let done = soon(async {
        match op {
            Op::Rotate => c.account().rotate_keys(stay, proof()).await.map(drop),
            Op::Revoke => {
                let id = goes.as_ref().unwrap().1.clone();
                let r = c.devices().revoke(id, WasUnlocked::Yes, stay, proof());
                r.await.map(drop)
            }
            Op::ConfirmKit => c.account().confirm_rotation_kit().await.map(drop),
            Op::ChangePassword => c.account().change_password(PW.into(), NEW.into()).await,
            Op::TakeOver => c.sync().now().await.map(drop),
            Op::UnlockTakeOver | Op::UnlockOwn => c.unlock_with_password(PW.into()).await.map(drop),
        }
    })
    .await;
    trap.disarm();
    let Some(hit) = trap.hit.lock().unwrap().take() else {
        done.unwrap();
        mock.stop().await;
        return false;
    };
    if lost && hit == "local write" {
        // Tested without `lost`.
        mock.stop().await;
        return true;
    }
    let at = format!("{op:?}, step {at} ({hit}), lost: {lost}, restart: {restart}");
    assert!(!c.status().is_unlocked(), "{at}: not locked");

    if restart {
        drop(c);
        c = open();
        c.load().await.unwrap();
    }
    soon(async {
        for _ in 0..2 {
            unlock(&c, op, &at).await;
            assert_eq!(names(&c).await, ["A", "B"], "{at}");
            let s = c.sync().now().await;
            assert!(s.is_ok(), "{at}: sync: {s:?}");
            c.lock().await.unwrap();
        }
        unlock(&c, op, &at).await;
        if c.account().rotation_state().await.unwrap().is_some() {
            let k = c.account().confirm_rotation_kit().await;
            assert!(k.is_ok(), "{at}: confirm the kit: {k:?}");
        }
        c.vault().create(login("C")).await.unwrap();
        c.sync().now().await.unwrap();
        c.lock().await.unwrap();
        unlock(&c, op, &at).await;
        assert_eq!(names(&c).await, ["A", "B", "C"], "{at}");
        if let Some(stays) = &others {
            stays.sync().now().await.unwrap();
            assert_eq!(names(stays).await, ["A", "B", "C"], "{at}: other device");
        }
    })
    .await;
    mock.stop().await;
    true
}

/// Every step of `op`; reports all that fail.
async fn all(op: Op) {
    // Each run derives keys from passwords; more of them at once than the
    // machine can carry run into the client's 20 s limit for an answer.
    let cores = std::thread::available_parallelism().map_or(2, usize::from);
    let gate = Arc::new(tokio::sync::Semaphore::new((cores / 2).clamp(1, 6)));
    let mut failed = Vec::new();
    let mut at = 1;
    let mut end = false;
    let mut steps = 0;
    while !end {
        let tasks: Vec<_> = (at..at + 6)
            .flat_map(|at| {
                [(false, false), (true, false), (false, true), (true, true)].map(|v| (at, v))
            })
            // The key steps of a revocation are those of a rotation, and
            // those of an unlock the ones of a take-over.
            .filter(|(_, (lost, restart))| {
                !matches!(op, Op::Revoke | Op::UnlockTakeOver | Op::UnlockOwn) || lost == restart
            })
            .map(|(at, (lost, restart))| {
                let gate = Arc::clone(&gate);
                tokio::spawn(async move {
                    let _turn = gate.acquire_owned().await.unwrap();
                    one(op, at, lost, restart).await
                })
            })
            .collect();
        for t in tasks {
            match t.await {
                Ok(true) => steps += 1,
                Ok(false) => end = true,
                Err(e) => failed.push(match e.into_panic().downcast::<String>() {
                    Ok(s) => *s,
                    Err(_) => "panic".to_owned(),
                }),
            }
        }
        at += 6;
    }
    eprintln!("{op:?}: {steps} locks");
    assert!(steps >= 3, "{op:?}: only {steps} steps were locked");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_at_every_step_of_a_rotation() {
    all(Op::Rotate).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_at_every_step_of_a_revocation() {
    all(Op::Revoke).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_at_every_step_of_the_kit_confirmation() {
    all(Op::ConfirmKit).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_at_every_step_of_a_password_change() {
    all(Op::ChangePassword).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_at_every_step_of_a_take_over() {
    all(Op::TakeOver).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_at_every_step_of_an_unlock_that_takes_over() {
    all(Op::UnlockTakeOver).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_at_every_step_of_an_unlock_after_a_cut_rotation() {
    all(Op::UnlockOwn).await;
}
