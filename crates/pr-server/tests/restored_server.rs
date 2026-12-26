// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The real client against a real passreachd that is down, answers nonsense
//! or came back from a backup (`spec/protocol.md` §6.9, ADR 0725, 0726).
//! Every device keeps its store and secure slots over a restart, as a
//! killed process would find them.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod ports;

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use ports::free_port;
use pr_client::real::RealClient;
use pr_client::*;
use pr_store::{MemoryStore, Store, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};
use tokio::sync::Notify;

const PW: &str = "correct horse battery staple";
const PW2: &str = "another horse battery staple";

// -------------------------------------------------------------- server --

struct Server {
    dir: PathBuf,
    port: u16,
    child: Option<Child>,
    invite: String,
}

impl Server {
    fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pr-restored-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Server {
            dir,
            port: free_port(),
            child: None,
            invite: String::new(),
        };
        s.up();
        s
    }
    fn data(&self) -> PathBuf {
        self.dir.join("data")
    }
    fn up(&mut self) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_passreachd"))
            .arg("--data")
            .arg(self.data())
            .args(["--port", &self.port.to_string()])
            .args(["--new-invite", "--no-rate-limits", "--no-request-log"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        for line in std::io::BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            if let Some(l) = line.strip_prefix("link") {
                self.invite = l.trim().to_owned();
            }
            if line.starts_with("Ctrl-C") {
                break;
            }
        }
        self.child = Some(child);
    }
    fn down(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = Command::new("kill").arg(c.id().to_string()).status();
            let _ = c.wait();
        }
    }
    /// A copy of the data directory of the stopped server.
    fn copy_backup(&mut self) {
        self.down();
        copy_dir(&self.data(), &self.dir.join("bak"));
        self.up();
    }
    fn copy_restore(&mut self) {
        self.down();
        copy_dir(&self.dir.join("bak"), &self.data());
        self.up();
    }
    fn tool(&self, args: &[&str]) {
        let o = Command::new(env!("CARGO_BIN_EXE_passreachd"))
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{args:?}: {o:?}");
    }
    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }
    /// passreachd's own backup, while it runs.
    fn own_backup(&self) {
        let (key, out) = (self.path("key"), self.path("backup"));
        self.tool(&["backup-key", "--out", &key]);
        let data = self.path("data");
        self.tool(&["backup", "--data", &data, "--key", &key, "--out", &out]);
    }
    /// passreachd's own restore, into an empty data directory.
    fn own_restore(&mut self) {
        self.down();
        std::fs::remove_dir_all(self.data()).unwrap();
        let (key, from, data) = (self.path("key"), self.path("backup"), self.path("data"));
        self.tool(&["restore", "--from", &from, "--key", &key, "--data", &data]);
        self.up();
    }
    /// What `passreach-admin accounts reopen all --yes` does: nobody waits for
    /// the devices any more.
    fn reopen_all(&mut self) {
        self.down();
        let db = pr_server::store::Store::open(&self.data()).unwrap();
        let c = pr_mock_server::Config::default();
        let settings = pr_mock_server::domain::Settings {
            limits: c.limits.clone(),
            quota_bytes: c.quota_bytes,
            pairing_per_hour: c.pairing_per_hour,
        };
        let rng = pr_mock_server::util::Rng::from_entropy();
        let mut d = pr_mock_server::domain::Domain::new(settings, rng);
        d.load_snapshot(&db.load_snapshot().unwrap().unwrap())
            .unwrap();
        let ctx = pr_mock_server::domain::Ctx {
            now: pr_mock_server::util::unix_now(),
            source: None,
        };
        for a in d.account_infos() {
            d.end_restoring(&a.id, &ctx).unwrap();
        }
        db.save_snapshot(&d.to_snapshot()).unwrap();
        drop(db);
        self.up();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.down();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

// ------------------------------------------------------------- devices --

#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>, AtomicBool);

impl platform::Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> Result<(), platform::PlatformError> {
        buf.fill(7);
        Ok(())
    }
    fn now(&self) -> u64 {
        0
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, platform::PlatformError>> {
        let v = self.0.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(v.map(SecretBytes::from)) })
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), platform::PlatformError>> {
        // The second field: the slot refuses to be written.
        if self.1.load(SeqCst) {
            return Box::pin(async { Err(platform::PlatformError::Unavailable) });
        }
        let v = value.expose().to_vec();
        self.0.lock().unwrap().insert(name.to_owned(), v);
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), platform::PlatformError>> {
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> platform::Argon2Hint {
        platform::Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}

/// What stands between a device and the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum Fault {
    #[default]
    None,
    /// No connection.
    Offline,
    /// A reverse proxy whose backend is down.
    BadGateway,
    /// A captive portal: `200` with a page of its own.
    Portal,
    /// Signed answers with a changed body.
    Tampered,
}

struct Pause {
    what: &'static str,
    reached: Arc<Notify>,
    go: Arc<Notify>,
}

#[derive(Default)]
struct Net {
    inner: HyperHttp,
    fault: Mutex<Fault>,
    /// The next request whose URL contains `what` waits here once.
    pause: Mutex<Option<Pause>>,
    /// Vault commit uploads fail as if the connection was gone.
    no_push: AtomicBool,
    /// Uploads arrive; their answers do not.
    lose_push_answer: AtomicBool,
    /// The connection is gone once a request whose URL contains this has
    /// been answered.
    cut_after: Mutex<Option<&'static str>>,
    /// The connection is gone after this many more uploads of commits or
    /// chain entries.
    cut_in: Mutex<Option<usize>>,
    /// The connection is gone after this many more requests of any kind.
    cut_all_in: Mutex<Option<usize>>,
    /// Method and URL of every request.
    log: Mutex<Vec<String>>,
}

impl Net {
    fn set(&self, f: Fault) {
        *self.fault.lock().unwrap() = f;
    }
    /// Requests so far whose method and URL contain `what`.
    fn count(&self, what: &str) -> usize {
        let log = self.log.lock().unwrap();
        log.iter().filter(|l| l.contains(what)).count()
    }
}

impl pr_sync::Http for Net {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let line = format!("{} {}", req.method, req.url);
            self.log.lock().unwrap().push(line);
            let pause = {
                let mut g = self.pause.lock().unwrap();
                if g.as_ref().is_some_and(|p| req.url.contains(p.what)) {
                    g.take()
                } else {
                    None
                }
            };
            if let Some(p) = pause {
                p.reached.notify_one();
                p.go.notified().await;
            }
            if self.no_push.load(SeqCst) && req.method == "POST" && req.url.ends_with("/commits") {
                return Err(SyncError::Offline);
            }
            let unsigned = |status, body: &[u8]| HttpResp {
                status,
                body: body.to_vec(),
                server_sig: None,
            };
            let fault = *self.fault.lock().unwrap();
            match fault {
                Fault::None => {
                    let url = req.url.clone();
                    let push = req.method == "POST" && url.ends_with("/commits");
                    let upload = push || url.ends_with("/account/restore");
                    let r = self.inner.send(req).await;
                    if push && self.lose_push_answer.load(SeqCst) {
                        return Err(SyncError::Offline);
                    }
                    let mut cut = self.cut_after.lock().unwrap();
                    if cut.is_some_and(|c| url.contains(c)) {
                        *cut = None;
                        self.set(Fault::Offline);
                    }
                    for (left, counts) in [(&self.cut_in, upload), (&self.cut_all_in, true)] {
                        let mut left = left.lock().unwrap();
                        if let Some(n) = left.as_mut().filter(|_| counts) {
                            *n = n.saturating_sub(1);
                            if *n == 0 {
                                *left = None;
                                self.set(Fault::Offline);
                            }
                        }
                    }
                    r
                }
                Fault::Offline => Err(SyncError::Offline),
                Fault::BadGateway => Ok(unsigned(502, b"bad gateway")),
                Fault::Portal => Ok(unsigned(200, b"<html>please log in</html>")),
                Fault::Tampered => {
                    let mut r = self.inner.send(req).await?;
                    if let Some(b) = r.body.last_mut() {
                        *b ^= 1;
                    }
                    Ok(r)
                }
            }
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.inner.stream(req)
    }
}

struct Dev {
    net: Arc<Net>,
    store: Arc<MemoryStore>,
    slots: Arc<Slots>,
}

impl Dev {
    fn new() -> Self {
        Dev {
            net: Arc::default(),
            store: Arc::new(MemoryStore::new()),
            slots: Arc::default(),
        }
    }
    fn client(&self) -> Arc<RealClient> {
        Arc::new(RealClient::with_storage(
            self.net.clone(),
            self.store.clone(),
            self.slots.clone(),
        ))
    }
    /// A new process on the same store, unlocked.
    async fn reopen(&self) -> Arc<RealClient> {
        self.reopen_with(PW).await.expect("the local vault opens")
    }
    async fn reopen_with(&self, pw: &str) -> ClientResult<Arc<RealClient>> {
        let c = self.client();
        c.load().await?;
        c.unlock_with_password(SecretString::from(pw)).await?;
        Ok(c)
    }
    /// As [`Self::reopen`], with `store` before the one of this device.
    async fn reopen_on(&self, store: Arc<dyn Store>) -> Arc<RealClient> {
        let c = RealClient::with_storage(self.net.clone(), store, self.slots.clone());
        c.load().await.unwrap();
        c.unlock_with_password(SecretString::from(PW))
            .await
            .unwrap();
        Arc::new(c)
    }
    async fn drop_rows(&self, table: Table, prefix: &[u8]) {
        let ops = self
            .store
            .scan(table, prefix)
            .await
            .unwrap()
            .into_iter()
            .map(|(key, _)| StoreOp::Delete { table, key })
            .collect();
        self.store.commit(ops).await.unwrap();
    }
}

fn info(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

fn login(name: &str, pw: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![FieldDraft::new(FieldKind::Password, "Password", pw)],
        ..ItemDraft::default()
    }
}

async fn account(d: &Dev, s: &Server) -> (Arc<RealClient>, EmergencyKit) {
    let c = d.client();
    let kit = c
        .onboarding()
        .create_account(&s.invite, SecretString::from(PW), info("a"))
        .await
        .unwrap();
    (c, kit)
}

async fn try_join(
    d: &Dev,
    kit: &EmergencyKit,
    name: &str,
    pw: &str,
) -> ClientResult<Arc<RealClient>> {
    let c = d.client();
    c.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(pw), info(name))
        .await?;
    Ok(c)
}

async fn join(d: &Dev, kit: &EmergencyKit, name: &str) -> Arc<RealClient> {
    try_join(d, kit, name, PW).await.unwrap()
}

async fn add(c: &RealClient, name: &str) -> ItemId {
    let v = c.vault().create(login(name, name)).await.unwrap();
    v.summary.id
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

fn pw_proof(pw: &str) -> AccessProof {
    AccessProof::Password(SecretString::from(pw))
}

async fn change_password(c: &RealClient, from: &str, to: &str) {
    let (from, to) = (SecretString::from(from), SecretString::from(to));
    c.account().change_password(from, to).await.unwrap();
}

async fn revoke(c: &RealClient, name: &str) {
    revoke_with(c, name, WasUnlocked::No, PW).await;
}

async fn revoke_with(c: &RealClient, name: &str, was: WasUnlocked, pw: &str) {
    let list = c.devices().list().await.unwrap();
    let id = list.into_iter().find(|d| d.name == name).unwrap().id;
    let stay = everyone(c, Some(&id)).await.unwrap();
    let r = c.devices().revoke(id, was, stay, pw_proof(pw));
    r.await.unwrap();
}

async fn set_password(c: &RealClient, id: &ItemId, pw: &str) {
    let v = c.vault().get(id.clone()).await.unwrap();
    let mut d = login(&v.summary.name, pw);
    d.fields[0].field_id = Some(v.fields[0].field_id.clone());
    c.vault().update(id.clone(), v.revision, d).await.unwrap();
}

/// Name and password of every item.
async fn content(c: &RealClient) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for i in c.vault().list(ListFilter::default()).await.unwrap() {
        let v = c.vault().get(i.id).await.unwrap();
        let FieldValue::Hidden { handle } = &v.fields[0].value else {
            panic!("not hidden")
        };
        let pw = c.vault().reveal(handle.clone()).await.unwrap();
        assert!(out.insert((i.name, pw.expose().to_owned())), "twice");
    }
    out
}

fn items(names: &[&str]) -> BTreeSet<(String, String)> {
    let own = |n: &&str| ((*n).to_owned(), (*n).to_owned());
    names.iter().map(own).collect()
}

async fn sync_all(clients: &[&RealClient]) {
    for _ in 0..2 {
        for c in clients {
            c.sync().now().await.unwrap();
            assert_eq!(c.status().trust, TrustState::Ok);
            assert_eq!(c.status().pending_writes, 0);
        }
    }
}

const FORK: ClientError = ClientError::ServerUntrusted {
    reason: UntrustedReason::Rollback,
};

// --------------------------------------------------- restored servers --

/// The backup is older than a device, a password change and items of two
/// devices. The device the server has forgotten signed in with the kit, so
/// it cannot bring its own entry back (SCR-14), and its password is not the
/// one of the backup: it waits, open and complete. The devices the server
/// knows bring everything back, all converge, and a new device can sign in
/// with kit and password.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_server_gets_everything_back() {
    let mut s = Server::start("all");
    let (da, db, dc, dd) = (Dev::new(), Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "old").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    s.copy_backup();
    let c = join(&dc, &kit, "c").await;
    add(&c, "from-c").await;
    c.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    a.account()
        .change_password(SecretString::from(PW), SecretString::from(PW2))
        .await
        .unwrap();
    c.sync().now().await.unwrap();
    s.copy_restore();

    // C is unknown to the server now. It starts anew, with an unsent edit.
    dc.net.set(Fault::Offline);
    add(&c, "unsent").await;
    drop(c);
    dc.net.set(Fault::None);
    let c = dc.client();
    assert_eq!(c.load().await.unwrap().trust, TrustState::ServerBehind);
    c.unlock_with_password(SecretString::from(PW2))
        .await
        .unwrap();
    assert_eq!(c.status().trust, TrustState::Restoring);
    let want = items(&["old", "from-c", "from-a", "unsent"]);
    assert_eq!(content(&c).await, want);
    sync_all(&[&a, &b, &c]).await;
    assert_eq!(c.status().trust, TrustState::Ok);
    for (d, x) in [(&da, &a), (&db, &b), (&dc, &c)] {
        assert_eq!(content(x).await, want);
        assert_eq!(content(&d.reopen_with(PW2).await.unwrap()).await, want);
    }
    // The upload named a password envelope, so the server dropped the kit
    // login's verifier; A's unlock with the password has set it again.
    let d = try_join(&dd, &kit, "d", PW2).await.unwrap();
    assert_eq!(content(&d).await, want);
}

/// Only the device that signed in with the kit after the backup is left. Its
/// next unlock with the master password gets the token its own entry needs
/// (SCR-14, ADR 0740) and brings everything back; until then it waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_lone_kit_device_brings_its_own_entry_back() {
    for restart in [false, true] {
        let mut s = Server::start(if restart { "lone1" } else { "lone0" });
        let (da, dc) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "old").await;
        a.sync().now().await.unwrap();
        s.copy_backup();
        let c = join(&dc, &kit, "c").await;
        add(&c, "from-c").await;
        c.sync().now().await.unwrap();
        drop((a, da));
        s.copy_restore();
        assert!(c.sync().now().await.is_err());
        assert_eq!(c.status().trust, TrustState::Restoring);
        add(&c, "unsent").await;
        let c = if restart {
            drop(c);
            dc.reopen().await
        } else {
            c.lock().await.unwrap();
            c.unlock_with_password(SecretString::from(PW))
                .await
                .unwrap();
            c
        };
        assert_eq!(c.status().trust, TrustState::Ok);
        c.sync().now().await.unwrap();
        let want = items(&["old", "from-c", "unsent"]);
        assert_eq!(content(&c).await, want);
        let d = join(&Dev::new(), &kit, "d").await;
        assert_eq!(content(&d).await, want);
    }
}

/// A sync in the restore phase: nothing is lost, nothing is sent, and the
/// server is not suspected.
async fn waits(c: &RealClient) {
    let restoring = ClientError::Server {
        code: "Restoring".to_owned(),
    };
    assert_eq!(c.sync().now().await.err(), Some(restoring));
    assert_eq!(c.status().trust, TrustState::Restoring);
    assert_eq!(c.status().connection, Connection::Online);
}

/// `spec/protocol.md` §6.9 (SCR-18): after passreachd's own restore the device
/// that never saw the lost changes comes first and wants to write. Without the
/// phase that forks the vault for good (`a_fork_is_refused_...`). It waits, over
/// a restart as well; when the last device has connected, a person ends the
/// phase (SCR-20), and no change of anyone is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_missed_the_lost_changes_waits_for_the_others() {
    let mut s = Server::start("phase");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let id = add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    b.sync().now().await.unwrap();
    s.own_backup();
    // Lost with the backup: a device, two items and a new password.
    let c = join(&dc, &kit, "c").await;
    add(&c, "from-c").await;
    c.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    set_password(&a, &id, "new").await;
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    s.own_restore();

    // B is running and has a session from before the restore.
    add(&b, "from-b").await;
    waits(&b).await;
    assert_eq!(b.status().pending_writes, 1);
    drop(b);
    let b = db.reopen().await;
    assert_eq!(b.status().trust, TrustState::Restoring);
    waits(&b).await;
    assert_eq!(b.status().pending_writes, 1);
    // A brings the lost changes back, its new one waits too: C, which came
    // back with A's upload, is still missing.
    add(&a, "late").await;
    waits(&a).await;
    waits(&b).await;
    assert_eq!(b.status().pending_writes, 1);
    waits(&c).await;
    waits(&b).await;
    finish(&b, &[]).await.unwrap();
    sync_all(&[&b, &a, &c]).await;
    let want: BTreeSet<_> = [
        ("one", "new"),
        ("from-a", "from-a"),
        ("from-b", "from-b"),
        ("from-c", "from-c"),
        ("late", "late"),
    ]
    .map(|(n, p)| (n.to_owned(), p.to_owned()))
    .into();
    for d in [&da, &db, &dc] {
        assert_eq!(content(&*d.reopen().await).await, want);
    }
}

/// The same with passreachd's own backup and restore, a key rotation after
/// the backup, and devices that are running, locked and restarted.
#[tokio::test(flavor = "multi_thread")]
async fn passreachds_own_restore_after_a_key_rotation() {
    let mut s = Server::start("own");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let id = add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    s.own_backup();
    let proof = AccessProof::Password(SecretString::from(PW));
    rotate_keys(&a, proof).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    b.sync().now().await.unwrap();
    c.sync().now().await.unwrap();
    set_password(&b, &id, "two").await;
    b.sync().now().await.unwrap();
    c.sync().now().await.unwrap();
    c.lock().await.unwrap();
    drop(a);
    s.own_restore();
    // A never saw B's last edit. Whoever comes first, the account takes only
    // what it lost until all three have connected (SCR-18).
    c.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(c.status().trust, TrustState::Restoring);
    let a = da.reopen().await;
    add(&a, "three").await;
    waits(&a).await;
    waits(&b).await;
    waits(&a).await;
    finish(&a, &[]).await.unwrap();
    sync_all(&[&a, &b, &c]).await;
    let want: BTreeSet<_> = [("one", "two"), ("three", "three")]
        .map(|(n, p)| (n.to_owned(), p.to_owned()))
        .into();
    for d in [&da, &db, &dc] {
        assert_eq!(content(&*d.reopen().await).await, want);
    }
}

/// The restore phase as `c` shows it, which must be on.
async fn phase(c: &RealClient) -> RestorePhase {
    c.sync().restore_phase().await.unwrap().expect("a phase")
}

fn missing(p: &RestorePhase) -> Vec<&str> {
    let m = p.devices.iter().filter(|d| d.missing);
    let mut names: Vec<&str> = m.map(|d| d.device.name.as_str()).collect();
    names.sort_unstable();
    names
}

/// The user at `c` ends the phase, without the devices named `lost`.
async fn finish(c: &RealClient, lost: &[&str]) -> ClientResult<SyncReport> {
    let p = phase(c).await;
    let named = |d: &&RestoreDevice| lost.contains(&d.device.name.as_str());
    let ids = p.devices.iter().filter(named);
    let lost = ids.map(|d| d.device.id.clone()).collect();
    c.sync().finish_restore(p.head_seq, lost).await
}

/// A device signed in with the kit after the backup, and no other one has
/// synced since: neither the server nor any device knows it. The phase does
/// not end by itself; the user, who is asked, unlocks it first (ADR 0775).
#[tokio::test(flavor = "multi_thread")]
async fn a_device_unknown_to_everyone_is_not_forked_off() {
    let mut s = Server::start("unknown");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    s.own_backup();
    drop(a);
    let b = join(&db, &kit, "b").await;
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    drop(b);
    s.own_restore();

    let a = da.reopen().await;
    add(&a, "from-a").await;
    waits(&a).await;
    waits(&a).await;
    assert_eq!(a.status().pending_writes, 1);
    // What the user is shown: when the backup was made, and who is known.
    let p = phase(&a).await;
    assert!(p.backup_at.is_some_and(|t| t > 1_700_000_000), "{p:?}");
    let names: Vec<_> = p.devices.iter().map(|d| d.device.name.as_str()).collect();
    assert_eq!((names, missing(&p)), (vec!["a"], vec![]));
    // The user remembers B and unlocks it.
    let b = db.reopen().await;
    let r = a.sync().finish_restore(p.head_seq, vec![]).await;
    assert_eq!(r.err(), Some(ClientError::DevicesChanged));
    waits(&b).await;
    finish(&a, &[]).await.unwrap();
    assert_eq!(a.sync().restore_phase().await, Ok(None));
    sync_all(&[&a, &b]).await;
    for d in [&da, &db] {
        let want = items(&["one", "from-a", "from-b"]);
        assert_eq!(content(&*d.reopen().await).await, want);
    }
}

/// The user forgot B and ended the phase. B stays readable, says what
/// happened, and joins the others with the master password: a new item, an
/// edit both made, a deletion and an unsent change all come along. Its id
/// stays, so there is no second device.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_comes_too_late_brings_its_changes_over() {
    for chain_forks in [false, true] {
        let mut s = Server::start(if chain_forks { "late1" } else { "late0" });
        let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        let same = add(&a, "same").await;
        let gone = add(&a, "gone").await;
        let mine = add(&a, "mine").await;
        let theirs = add(&a, "theirs").await;
        a.sync().now().await.unwrap();
        s.own_backup();
        let b = join(&db, &kit, "b").await;
        add(&b, "from-b").await;
        set_password(&b, &same, "b1").await;
        b.sync().now().await.unwrap();
        set_password(&b, &same, "b2").await;
        set_password(&b, &mine, "b").await;
        b.vault().trash(gone.clone()).await.unwrap();
        // Created and deleted here: nothing to bring along.
        let short = add(&b, "short").await;
        b.sync().now().await.unwrap();
        b.vault().trash(short.clone()).await.unwrap();
        b.vault().delete_forever(short).await.unwrap();
        b.sync().now().await.unwrap();
        s.own_restore();
        waits(&a).await;
        finish(&a, &[]).await.unwrap();
        if chain_forks {
            join(&dc, &kit, "c").await;
        }
        add(&a, "from-a").await;
        set_password(&a, &same, "a").await;
        set_password(&a, &theirs, "a").await;
        a.sync().now().await.unwrap();

        add(&b, "unsent").await;
        assert!(b.sync().now().await.is_err());
        assert!(b.sync().restore_phase().await.is_err());
        let before = content(&b).await;
        let b = db.reopen().await;
        assert_eq!(content(&b).await, before);
        let p = b.sync().reanchor_preview().await.unwrap();
        assert!(p.needed && p.block.is_none(), "{p:?}, {:?}", b.status());
        let wrong = b.sync().reanchor(SecretString::from(PW2)).await;
        assert!(matches!(wrong, Err(ClientError::WrongPassword { .. })));
        assert_eq!(content(&b).await, before);
        let r = b.sync().reanchor(SecretString::from(PW)).await.unwrap();
        // from-b, same, mine, gone, unsent
        assert_eq!(r.carried_over, 5);
        assert!(r.safety_export.is_none());
        assert_eq!(b.status().trust, TrustState::Ok);
        assert_eq!(b.status().pending_writes, 0);
        assert!(!b.sync().reanchor_preview().await.unwrap().needed);
        sync_all(&[&a, &b]).await;
        assert_eq!(b.status().conflicts, 1, "both changed `same`");
        for d in [&da, &db] {
            let c = d.reopen().await;
            let mut got = content(&c).await;
            assert_eq!(c.status().conflicts, 1);
            got.retain(|(n, _)| n != "same");
            let want = [
                ("from-a", "from-a"),
                ("from-b", "from-b"),
                ("mine", "b"),
                ("theirs", "a"),
                ("unsent", "unsent"),
            ];
            let want: BTreeSet<_> = want.map(|(n, p)| (n.to_owned(), p.to_owned())).into();
            assert_eq!(got, want);
            let list = c.devices().list().await.unwrap();
            assert_eq!(list.iter().filter(|d| d.name == "b").count(), 1);
            sync_all(&[&c]).await;
        }
    }
}

/// `spec/protocol.md` §6.9: a branch in which a device is in use that this
/// one knows as removed is refused, by name, and nothing changes.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_never_lets_a_removed_one_back_in() {
    let mut s = Server::start("lateremoved");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    join(&dc, &kit, "stolen").await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    s.own_backup();
    b.sync().now().await.unwrap();
    revoke(&b, "stolen").await;
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "stolen"]).await.unwrap();
    join(&Dev::new(), &kit, "d").await;
    let refused = b.sync().now().await;
    assert!(refused.is_err());
    let p = b.sync().reanchor_preview().await.unwrap();
    let names = vec!["stolen".to_owned()];
    assert_eq!(p.block, Some(ReanchorBlock::RemovedDevices { names }));
    let r = b.sync().reanchor(SecretString::from(PW)).await;
    assert!(matches!(r, Err(ClientError::InvalidState { .. })), "{r:?}");
    assert_eq!(content(&b).await, items(&["one"]));
    // Removed there as well: now it may.
    revoke(&a, "stolen").await;
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a, &b]).await;
}

/// Two processes of one device. The one that talks to the restored server
/// first has not seen the device that joined after the backup; the other one
/// has, and has stored it.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_with_an_older_chain_knows_what_the_disk_knows() {
    let mut s = Server::start("process");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    s.own_backup();
    let p2 = da.reopen().await;
    let b = join(&db, &kit, "b").await;
    p2.sync().now().await.unwrap();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    s.own_restore();
    add(&a, "from-a").await;
    waits(&a).await;
    assert_eq!(missing(&phase(&a).await), ["b"]);
    let r = finish(&a, &[]).await;
    assert_eq!(r.err(), Some(ClientError::DevicesChanged));
    let b = {
        drop(b);
        db.reopen().await
    };
    waits(&b).await;
    finish(&a, &[]).await.unwrap();
    sync_all(&[&a, &p2, &b]).await;
    assert_eq!(content(&b).await, items(&["one", "from-a", "from-b"]));
}

/// A device whose stored pages are damaged knows from its stored head that
/// there was more. It must say so: with the lower head it could load, nobody
/// would seem to miss anything (ADR 0765).
#[tokio::test(flavor = "multi_thread")]
async fn damaged_pages_do_not_hide_what_the_server_lost() {
    let mut s = Server::start("damaged");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    s.own_backup();
    add(&b, "lost").await;
    b.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    drop((a, b));
    s.own_restore();
    da.drop_rows(Table::Commits, &[]).await;
    let a = da.reopen().await;
    waits(&a).await;
    assert_eq!(missing(&phase(&a).await), ["a", "b"]);
    // Even without B: this device does not have what it knows of.
    assert!(finish(&a, &["b"]).await.is_err());
    let b = db.reopen().await;
    waits(&b).await;
    waits(&a).await;
    assert_eq!(missing(&phase(&a).await), Vec::<&str>::new());
    finish(&a, &[]).await.unwrap();
    sync_all(&[&a, &b]).await;
    assert_eq!(content(&a).await, items(&["one", "lost"]));
}

/// An enrolment that was cut off left a device in the chain that nobody has
/// the keys of (`spec/api.md` §1.9). The app names it, the user goes on
/// without it and removes it (SCR-20).
#[tokio::test(flavor = "multi_thread")]
async fn a_device_nobody_has_does_not_block_the_phase() {
    let mut s = Server::start("ghost");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    // Its keys go with the store.
    join(&Dev::new(), &kit, "laptop").await;
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    s.own_restore();
    add(&a, "new").await;
    for _ in 0..3 {
        waits(&a).await;
        waits(&b).await;
    }
    assert_eq!(missing(&phase(&a).await), ["laptop"]);
    let r = finish(&a, &[]).await;
    assert_eq!(r.err(), Some(ClientError::DevicesChanged));
    finish(&a, &["laptop"]).await.unwrap();
    sync_all(&[&a, &b]).await;
    revoke(&a, "laptop").await;
    sync_all(&[&a, &b]).await;
    assert_eq!(content(&b).await, items(&["one", "new"]));
}

/// A device removed after the backup connects first and brings its own
/// removal back; the server drops the kit login's verifier with it. Every
/// other device sets it again at its next unlock.
#[tokio::test(flavor = "multi_thread")]
async fn the_kit_works_again_whichever_device_came_first() {
    let mut s = Server::start("deadkit");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    add(&a, "one").await;
    sync_all(&[&a, &b, &c]).await;
    s.own_backup();
    change_password(&a, PW, PW2).await;
    b.sync().now().await.unwrap();
    c.sync().now().await.unwrap();
    let list = a.devices().list().await.unwrap();
    let id = list.into_iter().find(|d| d.name == "c").unwrap().id;
    let stay = everyone(&a, Some(&id)).await.unwrap();
    let r = a.devices().revoke(id, WasUnlocked::No, stay, pw_proof(PW2));
    r.await.unwrap();
    let _ = c.sync().now().await;
    b.sync().now().await.unwrap();
    drop((a, b));
    s.own_restore();
    let _ = c.sync().now().await;
    drop(c);
    let b = db.reopen_with(PW2).await.unwrap();
    let a = da.reopen_with(PW2).await.unwrap();
    waits(&a).await;
    finish(&b, &[]).await.unwrap();
    let d = try_join(&Dev::new(), &kit, "d", PW2).await.unwrap();
    assert_eq!(content(&d).await, items(&["one"]));
}

/// A device that joined with the recovery code after the backup: the code
/// login set a password of its own. With the same text it comes back by
/// itself, with another one after the user has given the older one.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_joined_with_the_recovery_code_comes_back() {
    for new in [PW, PW2] {
        let mut s = Server::start(if new == PW { "rec0" } else { "rec1" });
        let (da, dx) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "one").await;
        let code = a.account().create_recovery_code(pw_proof(PW)).await;
        let code = code.unwrap();
        a.sync().now().await.unwrap();
        s.own_backup();
        let x = dx.client();
        let device = NewDevice {
            kit: kit.link.clone(),
            device: info("x"),
        };
        x.onboarding()
            .login_with_recovery_code(Some(device), code, SecretString::from(new))
            .await
            .unwrap();
        add(&x, "from-x").await;
        x.sync().now().await.unwrap();
        drop(x);
        s.own_restore();
        waits(&a).await;
        let x = dx.reopen_with(new).await.unwrap();
        if new != PW {
            assert!(x.sync().restore_phase().await.is_err(), "it is unknown");
            let p = x.sync().reanchor_preview().await.unwrap();
            assert!(p.needed && p.block.is_none(), "{p:?}");
            x.sync().reanchor(SecretString::from(PW)).await.unwrap();
        }
        waits(&x).await;
        let _ = a.sync().now().await;
        waits(&a).await;
        finish(&a, &[]).await.unwrap();
        sync_all(&[&a, &x]).await;
        assert_eq!(content(&a).await, items(&["one", "from-x"]));
    }
}

/// The recovery code created after the backup: the server has no verifier
/// for it any more, and every device says so until there is a new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_code_the_server_lost_is_not_reported_as_set_up() {
    let mut s = Server::start("code");
    let da = Dev::new();
    let (a, _) = account(&da, &s).await;
    a.sync().now().await.unwrap();
    s.own_backup();
    let code = a.account().create_recovery_code(pw_proof(PW)).await;
    code.unwrap();
    assert!(a.account().has_recovery_code().await.unwrap());
    s.own_restore();
    waits(&a).await;
    waits(&a).await;
    finish(&a, &[]).await.unwrap();
    let a = da.reopen().await;
    assert!(!a.account().has_recovery_code().await.unwrap());
    assert!(a.account().recovery_code_lost().await.unwrap());
    let code = a.account().create_recovery_code(pw_proof(PW)).await;
    code.unwrap();
    for c in [&a, &da.reopen().await] {
        assert!(c.account().has_recovery_code().await.unwrap());
        assert!(!c.account().recovery_code_lost().await.unwrap());
    }
}

/// A device that missed the lost commits writes on the restored server
/// first. For the others that is a fork: nothing of it is taken over and
/// nothing is sent, but their vault stays open and complete.
#[tokio::test(flavor = "multi_thread")]
async fn a_fork_is_refused_and_the_local_vault_stays_open() {
    let mut s = Server::start("fork");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "old").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    add(&a, "lost-1").await;
    a.sync().now().await.unwrap();
    add(&a, "lost-2").await;
    a.sync().now().await.unwrap();
    s.copy_restore();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();

    // The server's head lies below A's and is not its ancestor.
    assert_eq!(a.sync().now().await, Err(FORK));
    let mine = items(&["old", "lost-1", "lost-2"]);
    assert_eq!(content(&a).await, mine);
    // And again once the server's head is above A's.
    for n in ["b2", "b3"] {
        add(&b, n).await;
        b.sync().now().await.unwrap();
    }
    let fork = |c: &RealClient| {
        assert!(
            matches!(c.status().trust, TrustState::ServerUntrusted { .. }),
            "{:?}",
            c.status()
        );
    };
    let a = da.reopen().await;
    fork(&a);
    assert_eq!(content(&a).await, mine);
    add(&a, "still-works").await;
    assert_eq!(
        a.sync().now().await,
        Err(ClientError::ServerUntrusted {
            reason: UntrustedReason::CommitFork
        })
    );
    fork(&a);
    assert_eq!(a.status().pending_writes, 1);
    let a = da.reopen().await;
    assert_eq!(
        content(&a).await,
        items(&["old", "lost-1", "lost-2", "still-works"])
    );
    // Nothing of A reached the other branch.
    c.sync().now().await.unwrap();
    assert_eq!(content(&c).await, items(&["old", "from-b", "b2", "b3"]));
}

/// The account chain forks the same way: a device joins the restored server
/// while another one holds entries the server lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_forked_account_chain_is_refused() {
    let mut s = Server::start("chain");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "old").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    let b = join(&db, &kit, "b").await;
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    s.copy_restore();
    let c = join(&dc, &kit, "c").await;
    let refused = ClientError::ServerUntrusted {
        reason: UntrustedReason::ChainFork,
    };
    assert_eq!(a.sync().now().await, Err(refused.clone()));
    // B is not even known there.
    let b2 = db.client();
    let forked = TrustState::ServerUntrusted {
        reason: UntrustedReason::ChainFork,
    };
    assert_eq!(b2.load().await.unwrap().trust, forked);
    b2.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(b2.sync().now().await, Err(refused));
    for x in [&*a, &*b2, &*da.reopen().await] {
        assert_eq!(content(x).await, items(&["old", "from-b"]));
    }
    assert_eq!(content(&c).await, items(&["old"]));
}

/// The device that wrote the lost commits is gone, and the one left fetched
/// several of them in one go: it still has every record.
#[tokio::test(flavor = "multi_thread")]
async fn commits_of_a_lost_device_come_back() {
    let mut s = Server::start("gone");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let id = add(&a, "mail").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    for n in 0..4 {
        set_password(&a, &id, &format!("pw-{n}")).await;
        a.sync().now().await.unwrap();
    }
    b.sync().now().await.unwrap();
    drop((a, da));
    s.copy_restore();
    sync_all(&[&b, &c]).await;
    let want = BTreeSet::from([("mail".to_owned(), "pw-3".to_owned())]);
    assert_eq!(content(&b).await, want);
    assert_eq!(content(&c).await, want);
}

/// A device that cannot supply what the server lacks waits (`Restoring`)
/// until another one does; it is no attack and nothing is lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_without_the_records_waits_for_another() {
    let mut s = Server::start("wait");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    add(&a, "x").await;
    a.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    c.sync().now().await.unwrap();
    s.copy_restore();
    db.drop_rows(Table::Commits, b"").await;
    add(&b, "pending").await;
    assert!(b.sync().now().await.is_err());
    assert_eq!(b.status().trust, TrustState::Restoring);
    assert_eq!(content(&b).await, items(&["pending", "x"]));
    sync_all(&[&c, &b, &a]).await;
    for x in [&a, &b, &c] {
        assert_eq!(content(x).await, items(&["pending", "x"]));
    }
}

/// M11: the pinned chain head. A server chain that does not reach it is
/// never adopted, and without a local copy the start is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_server_chain_is_never_adopted() {
    let mut s = Server::start("pin");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    s.copy_backup();
    let _b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    drop(a);
    s.copy_restore();
    let c = da.client();
    assert_eq!(c.load().await.unwrap().trust, TrustState::ServerBehind);
    drop(c);
    da.drop_rows(Table::Meta, b"boot/").await;
    assert_eq!(da.client().load().await, Err(FORK));
}

/// Random work of three devices with a restore from time to time. Before a
/// restore every device has synced, so every one can bring the server back.
#[tokio::test(flavor = "multi_thread")]
async fn random_work_with_restores_converges() {
    let mut s = Server::start("random");
    let devs = [Dev::new(), Dev::new(), Dev::new()];
    let (a, kit) = account(&devs[0], &s).await;
    let b = join(&devs[1], &kit, "b").await;
    let c = join(&devs[2], &kit, "c").await;
    let mut cl = [a, b, c];
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let mut made = BTreeSet::new();
    for round in 0..3 {
        let backup_at = rnd(20);
        for step in 0..20 {
            if step == backup_at {
                s.copy_backup();
            }
            let d = rnd(3) as usize;
            if rnd(2) == 0 {
                let n = format!("i{round}-{step}");
                add(&cl[d], &n).await;
                made.insert((n.clone(), n));
            } else {
                cl[d].sync().now().await.unwrap();
            }
        }
        sync_all(&[&cl[0], &cl[1], &cl[2]]).await;
        let off = rnd(3) as usize;
        let n = format!("i{round}-unsent");
        add(&cl[off], &n).await;
        made.insert((n.clone(), n));
        s.copy_restore();
        let again = rnd(3) as usize;
        cl[again] = devs[again].reopen().await;
    }
    sync_all(&[&cl[0], &cl[1], &cl[2]]).await;
    for (d, c) in devs.iter().zip(&cl) {
        assert_eq!(content(c).await, made);
        d.net.set(Fault::Offline);
        assert_eq!(content(&*d.reopen().await).await, made);
    }
}

// -------------------------------------------- servers that do not help --

/// M2, M3, M4: whatever stands between the device and the server, the local
/// vault opens (also after another device joined), takes changes, and the
/// next sync sends them without a restart.
#[tokio::test(flavor = "multi_thread")]
async fn the_local_vault_opens_whatever_the_server_does() {
    let s = Server::start("faults");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    // The chain changes and the new chain is needed for B's commit.
    let b = join(&db, &kit, "b").await;
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    drop(a);
    let mut want = vec!["mail".to_owned(), "from-b".to_owned()];
    let not_ours = (TrustState::ServerIdentityMismatch, Connection::Online);
    for (fault, status) in [
        (Fault::Offline, (TrustState::Ok, Connection::Offline)),
        (Fault::BadGateway, (TrustState::Ok, Connection::Offline)),
        (Fault::Portal, not_ours),
        (Fault::Tampered, not_ours),
    ] {
        da.net.set(fault);
        let a = da.reopen().await;
        let st = a.status();
        assert_eq!((st.trust, st.connection), status, "{fault:?}");
        let n = format!("{fault:?}");
        add(&a, &n).await;
        want.push(n);
        assert!(a.sync().now().await.is_err());
        let names: Vec<&str> = want.iter().map(String::as_str).collect();
        assert_eq!(content(&a).await, items(&names), "{fault:?}");
        da.net.set(Fault::None);
        a.sync().now().await.unwrap();
        assert_eq!(a.status().trust, TrustState::Ok);
        b.sync().now().await.unwrap();
        assert_eq!(content(&b).await, items(&names), "{fault:?}");
    }
}

/// A server that breaks off between start and unlock, and one that is
/// another server altogether.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_fails_between_start_and_unlock() {
    let mut s = Server::start("mid");
    let da = Dev::new();
    let (a, _) = account(&da, &s).await;
    add(&a, "mail").await;
    drop(a);
    let c = da.client();
    c.load().await.unwrap();
    da.net.set(Fault::BadGateway);
    c.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(content(&c).await, items(&["mail"]));
    drop(c);
    da.net.set(Fault::None);
    // Another passreachd (another key) at the same address.
    s.down();
    std::fs::remove_dir_all(s.data()).unwrap();
    s.up();
    let c = da.reopen().await;
    assert_eq!(c.status().trust, TrustState::ServerIdentityMismatch);
    assert_eq!(content(&c).await, items(&["mail"]));
    // A wrong password still opens nothing.
    let wrong = da.reopen_with("wrong horse battery staple").await;
    assert!(matches!(
        wrong.err(),
        Some(ClientError::WrongPassword { .. })
    ));
}

/// The keys were rotated elsewhere and the server fails before this locked
/// device has its grant: the old keys still open the local vault, and the
/// next sync takes the new ones over.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_elsewhere_does_not_lock_out_an_offline_device() {
    let s = Server::start("rot");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    drop(join(&db, &kit, "b").await);
    let proof = AccessProof::Password(SecretString::from(PW));
    rotate_keys(&a, proof).await.unwrap();
    let b = db.client();
    // The start sees the new chain, then the connection is gone.
    b.load().await.unwrap();
    db.net.set(Fault::Offline);
    b.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(content(&b).await, items(&["mail"]));
    drop(b);
    let b = db.reopen().await;
    assert_eq!(content(&b).await, items(&["mail"]));
    db.net.set(Fault::None);
    b.sync().now().await.unwrap();
    add(&a, "new").await;
    a.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    assert_eq!(content(&b).await, items(&["mail", "new"]));
    db.net.set(Fault::Offline);
    da.net.set(Fault::Offline);
    for d in [&da, &db] {
        assert_eq!(content(&*d.reopen().await).await, items(&["mail", "new"]));
    }
}

/// M8: a device joins and writes between this device's look at the chain
/// and its look at the vault. That is no attack.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_joins_during_a_sync_is_no_attack() {
    let s = Server::start("race");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *da.net.pause.lock().unwrap() = Some(Pause {
        what: "/commits?after=",
        reached: reached.clone(),
        go: go.clone(),
    });
    let a2 = a.clone();
    let sync = tokio::spawn(async move { a2.sync().now().await });
    reached.notified().await;
    let b = join(&db, &kit, "b").await;
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    go.notify_one();
    sync.await.unwrap().unwrap();
    assert_eq!(a.status().trust, TrustState::Ok);
    assert_eq!(content(&a).await, items(&["from-b"]));
    // What was taken over verifies offline too.
    da.net.set(Fault::Offline);
    assert_eq!(content(&*da.reopen().await).await, items(&["from-b"]));
}

/// A device was revoked, and this device stored the new chain but not yet
/// the commits up to the revocation: its vault still opens offline.
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_revocation_ahead_of_the_vault_does_not_empty_it() {
    let s = Server::start("cut");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let c = join(&dc, &kit, "old phone").await;
    add(&c, "early").await;
    c.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    add(&c, "later").await;
    c.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    revoke(&a, "old phone").await;
    // B gets the chain; its connection drops before the first page.
    let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *db.net.pause.lock().unwrap() = Some(Pause {
        what: "/commits?after=",
        reached: reached.clone(),
        go: go.clone(),
    });
    let b2 = b.clone();
    let sync = tokio::spawn(async move { b2.sync().now().await });
    reached.notified().await;
    db.net.set(Fault::Offline);
    go.notify_one();
    assert_eq!(sync.await.unwrap(), Err(ClientError::Offline));
    drop(b);
    assert_eq!(content(&*db.reopen().await).await, items(&["early"]));
    db.net.set(Fault::None);
    assert_eq!(
        content(&*db.reopen().await).await,
        items(&["early", "later"])
    );
    // The revoked device is told so by the pinned server.
    let gone = dc.reopen_with(PW).await;
    assert!(matches!(gone.err(), Some(ClientError::DeviceRevoked)));
}

// ------------------------------------------- the password after a rotation --

/// The account was never opened again on B after it joined, and the keys were
/// rotated elsewhere since: B's password still opens it, online and offline,
/// with the unsent change, which then goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_right_after_joining_does_not_lock_the_device_out() {
    let s = Server::start("joined");
    for offline in [false, true] {
        let (da, db) = (Dev::new(), Dev::new());
        let mut s2 = None;
        let s = if offline {
            s2.insert(Server::start("joined2"))
        } else {
            &s
        };
        let (a, kit) = account(&da, s).await;
        add(&a, "mail").await;
        a.sync().now().await.unwrap();
        let b = join(&db, &kit, "b").await;
        db.net.set(Fault::Offline);
        add(&b, "unsent").await;
        drop(b);
        rotate_keys(&a, pw_proof(PW)).await.unwrap();
        db.net.set(Fault::None);
        let b = db.client();
        b.load().await.unwrap();
        if offline {
            db.net.set(Fault::Offline);
        }
        b.unlock_with_password(SecretString::from(PW))
            .await
            .unwrap();
        assert_eq!(content(&b).await, items(&["mail", "unsent"]));
        db.net.set(Fault::None);
        sync_all(&[&b, &a]).await;
        assert_eq!(content(&a).await, items(&["mail", "unsent"]));
        assert_eq!(
            content(&*db.reopen().await).await,
            items(&["mail", "unsent"])
        );
    }
}

/// B took a password change over in a sync and was closed; then the keys were
/// rotated elsewhere. The new password opens it. The one typed there last does
/// so too until B has the new keys (ADR 0805): somebody else may have made the
/// change.
#[tokio::test(flavor = "multi_thread")]
async fn a_synced_password_change_and_then_a_rotation() {
    let s = Server::start("pwrot");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    drop(join(&db, &kit, "b").await);
    let b = db.reopen().await;
    a.sync().now().await.unwrap();
    change_password(&a, PW, PW2).await;
    b.sync().now().await.unwrap();
    db.net.set(Fault::Offline);
    add(&b, "unsent").await;
    drop(b);
    rotate_keys(&a, pw_proof(PW2)).await.unwrap();
    db.net.set(Fault::None);
    let b = db.reopen_with(PW).await.unwrap();
    assert_eq!(content(&b).await, items(&["mail", "unsent"]));
    drop(b);
    // Nobody has typed the new password here yet (ADR 0808).
    drop(db.reopen_with(PW).await.unwrap());
    drop(db.reopen_with(PW2).await.unwrap());
    let old = db.reopen_with(PW).await.err();
    assert!(matches!(old, Some(ClientError::WrongPassword { .. })));
    let b = db.reopen_with(PW2).await.unwrap();
    sync_all(&[&b, &a]).await;
    for c in [&a, &b] {
        assert_eq!(content(c).await, items(&["mail", "unsent"]));
    }
    // The device that changed it itself, closed since: the same.
    drop(b);
    let (dc, dd) = (Dev::new(), Dev::new());
    let s = Server::start("pwrot2");
    let (c, kit) = account(&dc, &s).await;
    let d = join(&dd, &kit, "d").await;
    c.sync().now().await.unwrap();
    change_password(&c, PW, PW2).await;
    drop(c);
    d.sync().now().await.unwrap();
    rotate_keys(&d, pw_proof(PW2)).await.unwrap();
    dc.reopen_with(PW2).await.unwrap();
}

/// B took one rotation over in a sync, was closed, and missed the next one.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_rotation_after_one_taken_over_while_running() {
    let s = Server::start("rot2");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    b.sync().now().await.unwrap();
    drop(b);
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    let b = db.reopen().await;
    assert_eq!(content(&b).await, items(&["mail"]));
}

/// Password changed and keys rotated, both while B was closed. B can only
/// know the old password: that one opens the local vault, the sync takes the
/// new keys over, and once the new one was typed only that one works (ADR
/// 0808), all without the server.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_and_a_rotation_while_closed() {
    let s = Server::start("both");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    db.net.set(Fault::Offline);
    add(&b, "unsent").await;
    drop(b);
    a.sync().now().await.unwrap();
    change_password(&a, PW, PW2).await;
    rotate_keys(&a, pw_proof(PW2)).await.unwrap();
    db.net.set(Fault::None);
    let b = db.reopen_with(PW).await.unwrap();
    sync_all(&[&b, &a]).await;
    assert_eq!(content(&a).await, items(&["unsent"]));
    drop(b);
    db.net.set(Fault::Offline);
    for pw in [PW, PW2] {
        let b = db.reopen_with(pw).await.unwrap();
        assert_eq!(content(&b).await, items(&["unsent"]));
    }
    let old = db.reopen_with(PW).await.err();
    assert!(matches!(old, Some(ClientError::WrongPassword { .. })));
}

/// A rotation whose grants were lost with the restored server: the devices
/// that had not taken it over cannot follow, but their vault still opens.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_rotation_grant_does_not_close_the_local_vault() {
    let mut s = Server::start("grant");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    s.copy_restore();
    a.sync().now().await.unwrap();
    let r = b.sync().now().await;
    assert_eq!(r.err(), Some(ClientError::GrantRejected));
    add(&b, "unsent").await;
    drop(b);
    for fault in [Fault::None, Fault::Offline] {
        db.net.set(fault);
        let b = db.reopen().await;
        assert_eq!(content(&b).await, items(&["mail", "unsent"]));
    }
}

/// The device got as far as the chain with the rotation and its own grant,
/// not to the keys, when the connection went. It has the grant on its disk,
/// so it follows although the restored server has lost it (ADR 0803), also
/// after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_that_was_read_is_kept() {
    for restart in [false, true] {
        let mut s = Server::start("keptgrant");
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "mail").await;
        a.sync().now().await.unwrap();
        let mut b = join(&db, &kit, "b").await;
        a.sync().now().await.unwrap();
        s.copy_backup();
        rotate_keys(&a, pw_proof(PW)).await.unwrap();
        a.account().confirm_rotation_kit().await.unwrap();
        *db.net.cut_after.lock().unwrap() = Some("/account/grants");
        assert_eq!(b.sync().now().await.err(), Some(ClientError::Offline));
        s.copy_restore();
        db.net.set(Fault::None);
        a.sync().now().await.unwrap();
        if restart {
            drop(b);
            b = db.reopen().await;
        }
        add(&b, "note").await;
        sync_all(&[&b, &a]).await;
        assert_eq!(content(&a).await, items(&["mail", "note"]));
    }
}

/// B knows of a rotation whose keys it never got, and the server comes back
/// from before it. Nobody can give B the keys any more: it says at once that
/// only the export is left, before and after somebody ends the restore phase,
/// and does not wait for others forever (ADR 0833).
#[tokio::test(flavor = "multi_thread")]
async fn a_device_without_the_newest_keys_does_not_wait_for_a_restore() {
    let mut s = Server::start("nokeyswait");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    sync_all(&[&a, &b, &c]).await;
    s.own_backup();
    s.copy_backup();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    // The grant is lost, the chain is there.
    s.copy_restore();
    a.sync().now().await.unwrap();
    assert_eq!(b.sync().now().await, Err(ClientError::GrantRejected));
    // The device with the keys is gone.
    drop(a);
    s.own_restore();
    let only_export = async |b: &RealClient| {
        for _ in 0..2 {
            assert_eq!(b.sync().now().await, Err(ClientError::GrantRejected));
            assert_eq!(b.status().trust, TrustState::GrantRejected);
        }
    };
    only_export(&b).await;
    waits(&c).await;
    finish(&c, &["a", "b"]).await.unwrap();
    only_export(&b).await;
    drop(b);
    let b = db.reopen().await;
    only_export(&b).await;
    let request = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: pw_proof(PW),
        export_password: Some("export password 1".into()),
    };
    b.transfer().export(request).await.unwrap();
    assert_eq!(content(&b).await, items(&["mail"]));
}

/// A device that knows a rotation but has neither its keys nor its grant
/// does not bring the rotation back to a server that lost it: that would take
/// its own grant from the server. It leaves this to one that has the keys
/// (ADR 0803).
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_without_its_keys_is_not_uploaded() {
    let mut s = Server::start("nokeys");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    s.copy_restore();
    a.sync().now().await.unwrap();
    // The grant is lost, the chain is there.
    let r = b.sync().now().await;
    assert_eq!(r.err(), Some(ClientError::GrantRejected));
    s.copy_restore();
    let uploads = db.net.count("/v1/account/restore");
    for _ in 0..2 {
        assert!(b.sync().now().await.is_err());
    }
    assert_eq!(db.net.count("/v1/account/restore"), uploads);
    a.sync().now().await.unwrap();
    assert_eq!(content(&a).await, items(&["mail"]));
    assert_eq!(content(&b).await, items(&["mail"]));
}

/// A lost grant after two rotations, the backup in between: the server has only
/// the grant of the first. That is no broken grant. The device says what to
/// do, its status stays, also after a restart, and the way it names works:
/// export, sign in again, import.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_of_an_earlier_rotation_tells_the_way_out() {
    let mut s = Server::start("oldgrant");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    drop(b);
    a.sync().now().await.unwrap();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    s.copy_backup();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    s.copy_restore();
    a.sync().now().await.unwrap();
    db.net.set(Fault::Offline);
    let b = db.reopen().await;
    add(&b, "unsent").await;
    drop(b);
    db.net.set(Fault::None);
    let b = db.reopen().await;
    assert_eq!(b.status().trust, TrustState::GrantRejected);
    for _ in 0..2 {
        let r = b.sync().now().await;
        assert_eq!(r.err(), Some(ClientError::GrantRejected));
        assert_eq!(b.status().trust, TrustState::GrantRejected);
    }
    let everything = items(&["mail", "unsent"]);
    assert_eq!(content(&b).await, everything);
    let request = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: pw_proof(PW),
        export_password: Some("export password 1".into()),
    };
    let mut wrong = request.clone();
    wrong.proof = pw_proof(PW2);
    let r = b.transfer().export(wrong).await;
    assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
    let file = b.transfer().export(request).await.unwrap();
    // Unlocking has set A's sign-in verifier again.
    drop(da.reopen().await);
    let kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let c = join(&dc, &kit, "b again").await;
    let request = ImportRequest {
        content: SecretBytes::from(file.content.expose().to_vec()),
        format: None,
        password: Some("export password 1".into()),
    };
    let plan = c.transfer().plan_import(request).await.unwrap();
    let choice = ImportChoice::default();
    let r = c.transfer().apply_import(plan.id, choice).await.unwrap();
    assert_eq!((r.imported, r.duplicates_skipped), (1, 1));
    sync_all(&[&c, &a]).await;
    assert_eq!(content(&a).await, everything);
}

/// The answer to an upload is lost, another device writes on top, and the
/// first one gets both commits in one pull (ADR 0720). After a restore it
/// has every record of both for the server, also after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_without_an_answer_comes_back_with_what_followed() {
    for restart in [false, true] {
        let mut s = Server::start(if restart { "noansw-r" } else { "noansw" });
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        let id = add(&a, "one").await;
        a.sync().now().await.unwrap();
        let b = join(&db, &kit, "b").await;
        s.copy_backup();
        set_password(&a, &id, "from a").await;
        da.net.lose_push_answer.store(true, SeqCst);
        assert!(a.sync().now().await.is_err());
        da.net.lose_push_answer.store(false, SeqCst);
        b.sync().now().await.unwrap();
        set_password(&b, &id, "from b").await;
        add(&b, "two").await;
        b.sync().now().await.unwrap();
        a.sync().now().await.unwrap();
        drop((b, db));
        s.copy_restore();
        let a = if restart {
            drop(a);
            da.reopen().await
        } else {
            a
        };
        add(&a, "three").await;
        a.sync().now().await.unwrap();
        assert_eq!(a.status().pending_writes, 0);
        let want: BTreeSet<_> = [("one", "from b"), ("two", "two"), ("three", "three")]
            .map(|(n, p)| (n.to_owned(), p.to_owned()))
            .into();
        // The kit login works again once A has set its verifier.
        drop(da.reopen().await);
        let c = join(&Dev::new(), &kit, "c").await;
        for c in [&a, &c] {
            assert_eq!(content(c).await, want, "restart {restart}");
        }
    }
}

/// The rotating device cannot store its new secret key, and the server comes
/// back from a backup made before the rotation. The chain is on the device's
/// disk by then: the server gets the rotation back, the device finishes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_cut_off_and_lost_by_the_server_comes_back() {
    let mut s = Server::start("lostrot");
    let da = Dev::new();
    let (a, _) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    da.slots.1.store(true, SeqCst);
    assert!(rotate_keys(&a, pw_proof(PW)).await.is_err());
    da.slots.1.store(false, SeqCst);
    drop(a);
    s.copy_restore();

    da.net.set(Fault::Offline);
    let a = da.reopen().await;
    assert_eq!(content(&a).await, items(&["one"]));
    drop(a);
    da.net.set(Fault::None);
    let a = da.reopen().await;
    add(&a, "two").await;
    a.sync().now().await.unwrap();
    let open = a.account().rotation_state().await.unwrap();
    assert!(open.is_some(), "the rotation is lost");
    a.account().confirm_rotation_kit().await.unwrap();
    let kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    drop(a);
    let a = da.reopen().await;
    let b = join(&Dev::new(), &kit, "b").await;
    for c in [&a, &b] {
        c.sync().now().await.unwrap();
        assert_eq!(content(c).await, items(&["one", "two"]));
    }
}

/// The connection of the rotating device breaks right after the server took
/// the rotation: it opens offline with the new keys, before any sync.
#[tokio::test(flavor = "multi_thread")]
async fn the_rotating_device_opens_offline_right_after_the_request() {
    let s = Server::start("cutrot");
    let da = Dev::new();
    let (a, _) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    *da.net.cut_after.lock().unwrap() = Some("/account/rekey");
    assert!(rotate_keys(&a, pw_proof(PW)).await.is_err());
    drop(a);
    let a = da.reopen().await;
    assert_eq!(a.status().connection, Connection::Offline);
    assert_eq!(content(&a).await, items(&["mail"]));
    da.net.set(Fault::None);
    a.sync().now().await.unwrap();
}

// ------------------------------------ own chain changes and lost history --

/// A change of the account chain is on disk when it is reported as done. The
/// server is restored before the next sync: the device brings it back,
/// running or restarted, and never goes back behind it.
#[tokio::test(flavor = "multi_thread")]
async fn own_chain_changes_survive_a_restore_without_a_sync() {
    for restart in [false, true] {
        let mut s = Server::start(if restart { "own1" } else { "own0" });
        let (da, dc) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "mail").await;
        a.sync().now().await.unwrap();
        let c = join(&dc, &kit, "c").await;
        a.sync().now().await.unwrap();
        s.copy_backup();
        revoke(&a, "c").await;
        let code = a.account().create_recovery_code(pw_proof(PW)).await;
        code.unwrap();
        change_password(&a, PW, PW2).await;
        s.copy_restore();
        let a = if restart {
            drop(a);
            da.reopen_with(PW2).await.unwrap()
        } else {
            a
        };
        add(&a, "new").await;
        sync_all(&[&a]).await;
        let list = a.devices().list().await.unwrap();
        assert!(list.iter().any(|d| d.name == "c" && d.revoked));
        // The entry is back; the server has no verifier for its login.
        assert!(a.account().recovery_code_lost().await.unwrap());
        assert_eq!(c.sync().now().await, Err(ClientError::DeviceRevoked));
        // Offline too: the change is what this device starts with.
        da.net.set(Fault::Offline);
        let old = da.reopen_with(PW).await.err();
        assert!(matches!(old, Some(ClientError::WrongPassword { .. })));
        let a = da.reopen_with(PW2).await.unwrap();
        assert_eq!(content(&a).await, items(&["mail", "new"]));
    }
}

/// Recovery code removed, and a device added by pairing.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_code_and_a_paired_device_survive_a_restore() {
    let mut s = Server::start("pair");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, _) = account(&da, &s).await;
    let code = a.account().create_recovery_code(pw_proof(PW)).await;
    code.unwrap();
    s.copy_backup();
    let r = a.account().remove_recovery_code(pw_proof(PW)).await;
    r.unwrap();
    let offer = a.devices().start_pairing().await.unwrap();
    let b = db.client();
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), info("b"))
        .await
        .unwrap();
    let b2 = b.clone();
    let id = session.id.clone();
    let joined = tokio::spawn(async move { b2.onboarding().confirm_pairing(id, true).await });
    a.devices()
        .confirm_pairing(offer.id.clone(), true, pw_proof(PW))
        .await
        .unwrap();
    joined.await.unwrap().unwrap();
    s.copy_restore();
    drop((a, b));
    let a = da.reopen().await;
    assert_eq!(a.status().trust, TrustState::Ok);
    assert!(!a.account().has_recovery_code().await.unwrap());
    let b = db.reopen().await;
    add(&b, "from-b").await;
    sync_all(&[&b, &a]).await;
    assert_eq!(content(&a).await, items(&["from-b"]));
}

/// Many changes of one item, more than fit into one page with all their
/// records: the device that is left has them all.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_history_of_a_lost_device_comes_back() {
    let mut s = Server::start("long");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let id = add(&a, "mail").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    for n in 0..80 {
        set_password(&a, &id, &format!("pw-{n}")).await;
        a.sync().now().await.unwrap();
    }
    let before = db.net.count("/commits");
    b.sync().now().await.unwrap();
    // One request per commit, and a few for the rest.
    assert!(db.net.count("/commits") - before < 90);
    drop((a, da));
    s.copy_restore();
    add(&b, "new").await;
    sync_all(&[&b]).await;
    let want = BTreeSet::from([
        ("mail".to_owned(), "pw-79".to_owned()),
        ("new".to_owned(), "new".to_owned()),
    ]);
    assert_eq!(content(&b).await, want);
}

/// A forked server chain that is shorter than the local one is a fork, not a
/// server behind: nothing is sent to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_shorter_forked_chain_gets_nothing() {
    let mut s = Server::start("short");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    s.copy_backup();
    let _b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    for _ in 0..2 {
        let code = a.account().create_recovery_code(pw_proof(PW)).await;
        code.unwrap();
    }
    a.sync().now().await.unwrap();
    s.copy_restore();
    let _c = join(&dc, &kit, "c").await;
    add(&a, "mine").await;
    let refused = ClientError::ServerUntrusted {
        reason: UntrustedReason::ChainFork,
    };
    let sent = da.net.count("/commits");
    assert_eq!(a.sync().now().await, Err(refused));
    assert_eq!(da.net.count("/account/restore"), 0);
    assert_eq!(da.net.count("/commits"), sent);
    assert_eq!(a.status().pending_writes, 1);
}

/// After a restore upload the kit login's verifier is set again at the next
/// unlock, but not with a password that was changed elsewhere meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_changed_during_the_unlock_keeps_its_kit_login() {
    let mut s = Server::start("kauth");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    s.copy_backup();
    change_password(&a, PW, PW2).await;
    b.sync().now().await.unwrap();
    s.copy_restore();
    // A brings the password change back; its verifier is due now.
    a.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    a.lock().await.unwrap();
    let sent = da.net.count("PUT");
    let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *da.net.pause.lock().unwrap() = Some(Pause {
        what: "/account/chain",
        reached: reached.clone(),
        go: go.clone(),
    });
    let a2 = a.clone();
    let unlock =
        tokio::spawn(async move { a2.unlock_with_password(SecretString::from(PW2)).await });
    reached.notified().await;
    let pw3 = "a third horse battery staple";
    change_password(&b, PW2, pw3).await;
    go.notify_one();
    unlock.await.unwrap().unwrap();
    assert_eq!(da.net.count("PUT"), sent);
    try_join(&dc, &kit, "c", pw3).await.unwrap();
}

/// The password is changed while a sync takes over a rotation from another
/// device: the new envelope must carry the new keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_change_during_a_rotation_takeover_keeps_the_account_open() {
    let s = Server::start("pwrace");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *da.net.pause.lock().unwrap() = Some(Pause {
        what: "/account/chain",
        reached: reached.clone(),
        go: go.clone(),
    });
    let a2 = a.clone();
    let sync = tokio::spawn(async move { a2.sync().now().await });
    reached.notified().await;
    rotate_keys(&b, pw_proof(PW)).await.unwrap();
    let a2 = a.clone();
    let (from, to) = (SecretString::from(PW), SecretString::from(PW2));
    let change = tokio::spawn(async move { a2.account().change_password(from, to).await });
    // Long enough for the change to reach the point where it waits.
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    go.notify_one();
    sync.await.unwrap().unwrap();
    change.await.unwrap().unwrap();
    let new_kit = a.account().emergency_kit(pw_proof(PW2)).await.unwrap();
    let c = try_join(&dc, &new_kit, "c", PW2).await.unwrap();
    assert_eq!(content(&c).await, items(&["mail"]));
}

// ------------------------------ two branches after a restore (ADR 0777) --

/// Pairs `b` to `a`.
async fn pair(a: &Arc<RealClient>, d: &Dev, name: &str) -> Arc<RealClient> {
    pair_with(a, d, name, PW).await
}

/// As [`pair`], with the master password of `a`.
async fn pair_with(a: &Arc<RealClient>, d: &Dev, name: &str, pw: &str) -> Arc<RealClient> {
    let offer = a.devices().start_pairing().await.unwrap();
    let b = d.client();
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), info(name))
        .await
        .unwrap();
    let b2 = b.clone();
    let id = session.id.clone();
    let joined = tokio::spawn(async move { b2.onboarding().confirm_pairing(id, true).await });
    a.devices()
        .confirm_pairing(offer.id.clone(), true, pw_proof(pw))
        .await
        .unwrap();
    joined.await.unwrap().unwrap();
    b
}

/// `spec/protocol.md` §6.9: re-anchoring MUST refuse a branch with a chain
/// entry signed by a device the local chain has revoked. Here the removed
/// device let in another one before it was removed on that branch as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_refuses_what_a_removed_one_signed() {
    let mut s = Server::start("friend");
    let (da, db, dc, de) = (Dev::new(), Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let stolen = join(&dc, &kit, "stolen").await;
    add(&a, "one").await;
    sync_all(&[&a, &b, &stolen]).await;
    s.own_backup();
    revoke(&b, "stolen").await;
    s.own_restore();
    let _ = stolen.sync().now().await;
    waits(&a).await;
    let _ = stolen.sync().now().await;
    waits(&a).await;
    finish(&a, &["b", "stolen"]).await.unwrap();
    stolen.sync().now().await.unwrap();
    let evil = pair(&stolen, &de, "evil").await;
    a.sync().now().await.unwrap();
    revoke(&a, "stolen").await;
    assert!(b.sync().now().await.is_err());
    let p = b.sync().reanchor_preview().await.unwrap();
    let r = b.sync().reanchor(SecretString::from(PW)).await;
    assert!(r.is_err(), "taken over: {p:?} {r:?}");
    let block = ReanchorBlock::WrittenByRemoved {
        names: vec!["stolen".to_owned()],
        let_in: vec!["evil".to_owned()],
    };
    assert_eq!(p.block, Some(block));
    add(&b, "secret-of-b").await;
    assert!(b.sync().now().await.is_err());
    evil.sync().now().await.unwrap();
    assert_eq!(content(&evil).await, items(&["one"]));
}

/// Two processes of the late device share its store. One brings the changes
/// over; the connection goes before they are sent. The other one still has
/// the old branch in memory and saves an item.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_does_not_drop_what_was_brought_over() {
    for sync_only in [true, false] {
        let mut s = Server::start(if sync_only { "twop1" } else { "twop0" });
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        let mine = add(&a, "mine").await;
        a.sync().now().await.unwrap();
        let b = join(&db, &kit, "b").await;
        s.own_backup();
        add(&b, "from-b").await;
        set_password(&b, &mine, "b").await;
        b.sync().now().await.unwrap();
        s.own_restore();
        waits(&a).await;
        finish(&a, &["b"]).await.unwrap();
        add(&a, "from-a").await;
        a.sync().now().await.unwrap();
        let b = db.reopen().await;
        let p2 = db.reopen().await;
        db.net.no_push.store(true, SeqCst);
        let r = b.sync().reanchor(SecretString::from(PW)).await.unwrap();
        assert_eq!(r.carried_over, 2);
        let want = content(&b).await;
        assert_eq!(content(&*db.reopen().await).await, want, "before p2");
        if sync_only {
            let _ = p2.sync().now().await;
            assert_eq!(content(&p2).await, want);
        } else {
            add(&p2, "from-p2").await;
        }
        drop((b, p2));
        let n = db.reopen().await;
        let got = content(&n).await;
        assert!(
            got.is_superset(&want),
            "sync_only={sync_only} lost: {:?}",
            want.difference(&got)
        );
        db.net.no_push.store(false, SeqCst);
        n.sync().now().await.unwrap();
        a.sync().now().await.unwrap();
        assert!(content(&a).await.is_superset(&want));
    }
}

/// The server's vault is empty (a backup from right after the setup), the
/// chain forked, and the late device is stopped before it has sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_stopped_before_the_upload_goes_on() {
    let mut s = Server::start("emptyv");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    a.sync().now().await.unwrap();
    s.own_backup();
    let b = join(&db, &kit, "b").await;
    for n in ["b1", "b2", "b3"] {
        add(&b, n).await;
        b.sync().now().await.unwrap();
    }
    s.own_restore();
    waits(&a).await;
    finish(&a, &[]).await.unwrap();
    join(&dc, &kit, "c").await;
    assert!(b.sync().now().await.is_err());
    db.net.no_push.store(true, SeqCst);
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    drop(b);
    db.net.no_push.store(false, SeqCst);
    let b = db.reopen().await;
    let want = items(&["b1", "b2", "b3"]);
    assert_eq!(content(&b).await, want);
    let r = b.sync().now().await;
    assert!(
        r.is_ok(),
        "{r:?} {:?} again: {:?}",
        b.sync().reanchor_preview().await,
        b.sync().reanchor(SecretString::from(PW)).await
    );
    a.sync().now().await.unwrap();
    assert_eq!(content(&a).await, want);
}

/// Two late devices with the same lost commits and one change of their own.
#[tokio::test(flavor = "multi_thread")]
async fn two_late_devices_with_the_same_changes() {
    let mut s = Server::start("twolate");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let mine = add(&a, "mine").await;
    a.sync().now().await.unwrap();
    s.own_backup();
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    add(&b, "from-b").await;
    set_password(&b, &mine, "b").await;
    b.sync().now().await.unwrap();
    c.sync().now().await.unwrap();
    add(&c, "from-c").await;
    c.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &[]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    let _ = b.sync().now().await;
    let _ = c.sync().now().await;
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    c.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a, &b, &c]).await;
    let mut want = items(&["from-a", "from-b", "from-c"]);
    want.insert(("mine".into(), "b".into()));
    for x in [&a, &b, &c] {
        assert_eq!(content(x).await, want);
        assert_eq!(x.status().conflicts, 0);
    }
}

/// The connection goes after each kind of request during bring-over; the
/// device is restarted, and tries again.
#[tokio::test(flavor = "multi_thread")]
async fn bringing_changes_over_can_be_cut_at_every_step() {
    for (i, cut) in [
        "emergency-kit",
        "/chain",
        "/auth/device",
        "/commits",
        "/bootstrap",
        "reconcile",
    ]
    .into_iter()
    .enumerate()
    {
        let mut s = Server::start(&format!("cut{i}"));
        let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        let mine = add(&a, "mine").await;
        a.sync().now().await.unwrap();
        s.own_backup();
        let b = join(&db, &kit, "b").await;
        add(&b, "from-b").await;
        set_password(&b, &mine, "b").await;
        b.sync().now().await.unwrap();
        s.own_restore();
        waits(&a).await;
        finish(&a, &[]).await.unwrap();
        join(&dc, &kit, "c").await;
        add(&a, "from-a").await;
        a.sync().now().await.unwrap();
        let _ = b.sync().now().await;
        *db.net.cut_after.lock().unwrap() = Some(cut);
        let r = b.sync().reanchor(SecretString::from(PW)).await;
        assert!(r.as_ref().map_or(0, |r| r.carried_over) <= 2, "{r:?}");
        *db.net.cut_after.lock().unwrap() = None;
        db.net.set(Fault::None);
        drop(b);
        let b = db.reopen().await;
        let p = b.sync().reanchor_preview().await.unwrap();
        if p.needed {
            b.sync().reanchor(SecretString::from(PW)).await.unwrap();
        }
        sync_all(&[&b, &a]).await;
        let mut want = items(&["from-a", "from-b"]);
        want.insert(("mine".into(), "b".into()));
        assert_eq!(content(&a).await, want, "{cut}");
        assert_eq!(content(&b).await, want, "{cut}");
    }
}

/// As above, but everything was sent. The second process edits an item whose
/// revision number is the same on both branches.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_does_not_overwrite_the_others() {
    let mut s = Server::start("twopedit");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let same = add(&a, "same").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    s.own_backup();
    set_password(&b, &same, "b1").await;
    b.sync().now().await.unwrap();
    set_password(&b, &same, "b2").await;
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    set_password(&a, &same, "value-of-a").await;
    a.sync().now().await.unwrap();
    let b = db.reopen().await;
    let p2 = db.reopen().await;
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    assert_eq!(b.status().pending_writes, 0);
    assert_eq!(b.status().conflicts, 1);
    let mut d = login("same", "p2");
    let v = p2.vault().get(same.clone()).await.unwrap();
    d.fields[0].field_id = Some(v.fields[0].field_id.clone());
    p2.vault()
        .update(same.clone(), v.revision, d)
        .await
        .unwrap();
    drop((b, p2));
    let n = db.reopen().await;
    n.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    assert_eq!(a.status().conflicts, 1, "the value of A is gone unasked");
}

/// How the late device of [`lost_removal`] comes back.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Sync,
    BringOver,
    /// As `Sync`, on a server restored without a phase.
    NoPhase,
    /// The server does not know the late device either.
    Unknown,
}

/// The device given up in the phase had removed another one, and that
/// removal was lost. The removed one still writes on the restored server. If
/// the late device uploaded its removal again, whose vault heads lie before
/// those commits, every device would refuse the vault. `lost`: so many
/// commits were lost, so the heads may also lie above the new ones.
async fn lost_removal(way: Way, lost: u8) {
    let mut s = Server::start(&format!("lostrm{}{lost}", way as u8));
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let old = join(&dc, &kit, "old-phone").await;
    let mut late = None;
    if way != Way::Unknown {
        late = Some(join(&db, &kit, "b").await);
    }
    add(&a, "one").await;
    sync_all(&[&a, &old]).await;
    if way == Way::NoPhase {
        s.copy_backup();
    } else {
        s.own_backup();
    }
    let b = match late {
        Some(b) => b,
        None => join(&db, &kit, "b").await,
    };
    let mut mine = items(&["one"]);
    for n in 0..lost {
        let name = format!("from-b{n}");
        add(&b, &name).await;
        b.sync().now().await.unwrap();
        mine.insert((name.clone(), name));
    }
    revoke(&b, "old-phone").await;
    if way == Way::NoPhase {
        s.copy_restore();
    } else {
        s.own_restore();
        waits(&a).await;
        let _ = old.sync().now().await;
        finish(&a, &["b", "old-phone"]).await.unwrap();
    }
    for n in ["x1", "x2", "x3"] {
        add(&old, n).await;
        old.sync().now().await.unwrap();
    }
    a.sync().now().await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    let want = items(&["one", "x1", "x2", "x3", "from-a"]);
    if way == Way::BringOver {
        assert!(b.sync().reanchor(SecretString::from(PW)).await.is_err());
    } else {
        assert!(b.sync().now().await.is_err());
    }
    let b = db.reopen().await;
    for c in [&*da.reopen().await, &*join(&Dev::new(), &kit, "new").await] {
        c.sync().now().await.unwrap();
        assert_eq!(c.status().trust, TrustState::Ok);
        assert_eq!(content(c).await, want);
    }
    assert_eq!(content(&b).await, mine);
    let p = b.sync().reanchor_preview().await.unwrap();
    let block = ReanchorBlock::WrittenByRemoved {
        names: vec!["old-phone".to_owned()],
        let_in: vec![],
    };
    assert_eq!((p.needed, p.block), (true, Some(block)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_does_not_come_back_with_a_sync() {
    lost_removal(Way::Sync, 1).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_does_not_come_back_with_bring_over() {
    lost_removal(Way::BringOver, 1).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_does_not_come_back_without_a_phase() {
    lost_removal(Way::NoPhase, 1).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_ahead_of_the_server_does_not_come_back() {
    lost_removal(Way::Sync, 6).await;
}
/// Nothing forked: the removed device only wrote on top.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_under_later_commits_does_not_come_back() {
    lost_removal(Way::Sync, 0).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_by_a_forgotten_device_does_not_come_back() {
    lost_removal(Way::Unknown, 6).await;
}

/// The same, but the removed device wrote nothing: the late one asks for it
/// to be removed again, and then brings its changes over.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_is_repeated_on_the_new_branch() {
    let mut s = Server::start("rmagain");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    join(&dc, &kit, "old-phone").await;
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    revoke(&b, "old-phone").await;
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "old-phone"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    assert!(b.sync().now().await.is_err());
    let p = b.sync().reanchor_preview().await.unwrap();
    let names = vec!["old-phone".to_owned()];
    assert_eq!(p.block, Some(ReanchorBlock::RemovedDevices { names }));
    assert!(b.sync().reanchor(SecretString::from(PW)).await.is_err());
    revoke(&a, "old-phone").await;
    assert!(b.sync().now().await.is_err());
    let r = b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    assert_eq!(r.carried_over, 1);
    sync_all(&[&a, &b]).await;
    for d in [&da, &db] {
        let want = items(&["one", "from-a", "from-b"]);
        assert_eq!(content(&*d.reopen().await).await, want);
    }
}

/// The user went on without B, saved `saves` items as anybody would, and
/// removed it. B turns up with something only it has: commits, or a change
/// that never left it. It stays readable, online and offline, says why it
/// cannot join, and its items can be exported. However many commits the server
/// has got since, they prove nothing about those of B (ADR 0796).
async fn removed_after(saves: usize) {
    for sent in [true, false] {
        let name = format!("rmlate{saves}{}", u8::from(sent));
        let mut s = Server::start(&name);
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "one").await;
        let b = join(&db, &kit, "b").await;
        sync_all(&[&a, &b]).await;
        s.own_backup();
        if !sent {
            db.net.set(Fault::Offline);
        }
        add(&b, "only-b").await;
        assert_eq!(b.sync().now().await.is_ok(), sent);
        drop(b);
        db.net.set(Fault::None);
        s.own_restore();
        waits(&a).await;
        finish(&a, &["b"]).await.unwrap();
        for i in 0..saves {
            add(&a, &format!("a{i}")).await;
            a.sync().now().await.unwrap();
        }
        revoke(&a, "b").await;
        let want = items(&["one", "only-b"]);
        for fault in [Fault::None, Fault::Offline, Fault::None] {
            db.net.set(fault);
            let b = db.reopen_with(PW).await;
            let b = b.unwrap_or_else(|e| panic!("{saves} {sent} {fault:?}: {e:?}"));
            assert_eq!(content(&b).await, want, "{saves} {sent} {fault:?}");
        }
        let b = db.reopen().await;
        assert_eq!(b.sync().now().await, Err(ClientError::DeviceRevoked));
        let p = b.sync().reanchor_preview().await.unwrap();
        assert_eq!(p.block, Some(ReanchorBlock::DeviceRemoved));
        assert!(b.sync().reanchor(SecretString::from(PW)).await.is_err());
        let file = b.transfer().export(ExportRequest {
            format: ExportFormat::PassReachEncrypted,
            proof: pw_proof(PW),
            export_password: Some("export pass".into()),
        });
        let file = file.await.unwrap();
        let plan = a.transfer().plan_import(ImportRequest {
            content: file.content,
            format: None,
            password: Some("export pass".into()),
        });
        assert_eq!(plan.await.unwrap().entries.len(), 2);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_that_was_removed_can_still_export() {
    removed_after(0).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_removed_after_one_save_can_still_export() {
    removed_after(1).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_removed_after_two_saves_can_still_export() {
    removed_after(2).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_removed_after_three_saves_can_still_export() {
    removed_after(3).await;
}

/// Without any restore: a removed device closes if the removal names exactly
/// what it holds. One that is behind, or has a change of its own, cannot tell
/// whether that got lost, and stays readable (ADR 0796).
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_closes_only_if_the_others_have_all_it_holds() {
    for (behind, own) in [(false, false), (true, false), (false, true)] {
        let s = Server::start(&format!("rmplain{}{}", u8::from(behind), u8::from(own)));
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "one").await;
        let b = join(&db, &kit, "b").await;
        sync_all(&[&a, &b]).await;
        db.net.set(Fault::Offline);
        if behind {
            add(&a, "two").await;
            a.sync().now().await.unwrap();
        }
        let mut want = items(&["one"]);
        if own {
            add(&b, "only-b").await;
            want.extend(items(&["only-b"]));
        }
        drop(b);
        revoke(&a, "b").await;
        db.net.set(Fault::None);
        for _ in 0..2 {
            match db.reopen_with(PW).await {
                Ok(b) => {
                    assert!(behind || own);
                    assert_eq!(content(&b).await, want);
                    // No fault of the server (ADR 0799).
                    let reason = UntrustedReason::DeviceRemoved;
                    assert_eq!(b.status().trust, TrustState::ServerUntrusted { reason });
                    let p = b.sync().reanchor_preview().await.unwrap();
                    assert_eq!(p.block, Some(ReanchorBlock::DeviceRemoved));
                }
                Err(e) => {
                    assert!(!behind && !own, "{e:?}");
                    assert_eq!(e, ClientError::DeviceRevoked);
                }
            }
        }
    }
}

/// The same with a session that is open while it is removed, and a start
/// without a connection afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_device_that_was_behind_stays_readable_offline() {
    let s = Server::start("rmopen");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    let b = join(&db, &kit, "b").await;
    sync_all(&[&a, &b]).await;
    add(&a, "two").await;
    a.sync().now().await.unwrap();
    db.net.set(Fault::Offline);
    revoke(&a, "b").await;
    db.net.set(Fault::None);
    assert_eq!(b.sync().now().await.err(), Some(ClientError::DeviceRevoked));
    assert_eq!(content(&b).await, items(&["one"]));
    drop(b);
    for fault in [Fault::Offline, Fault::None, Fault::Offline] {
        db.net.set(fault);
        let b = db.reopen_with(PW).await.unwrap();
        assert!(content(&b).await.is_superset(&items(&["one"])), "{fault:?}");
    }
}

/// B lost only an entry of the device list to the restore, a new password.
/// The removal names its vault heads, but the server's chain is not its own:
/// B stays readable.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_with_a_chain_of_its_own_stays_readable() {
    let mut s = Server::start("rmchain");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    let b = join(&db, &kit, "b").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    change_password(&b, PW, PW2).await;
    b.sync().now().await.unwrap();
    drop(b);
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    revoke(&a, "b").await;
    let b = db.reopen_with(PW2).await.unwrap();
    assert_eq!(content(&b).await, items(&["one"]));
}

/// A third device holds commits of the one that was given up and removed. The
/// server's chain cuts them off: it is not taken over, neither by a sync nor
/// at a start, and bringing over keeps the commits.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_never_hides_commits_this_device_holds() {
    let mut s = Server::start("cutsoff");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    add(&a, "one").await;
    sync_all(&[&a, &b, &c]).await;
    s.own_backup();
    add(&c, "from-c").await;
    c.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "c"]).await.unwrap();
    revoke(&a, "c").await;
    let want = items(&["one", "from-c"]);
    assert!(b.sync().now().await.is_err());
    for fault in [Fault::None, Fault::Offline] {
        db.net.set(fault);
        assert_eq!(content(&*db.reopen().await).await, want, "{fault:?}");
    }
    db.net.set(Fault::None);
    let b = db.reopen().await;
    let p = b.sync().reanchor_preview().await.unwrap();
    assert!(p.needed && p.block.is_none(), "{p:?}");
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&b, &a]).await;
    assert_eq!(content(&a).await, want);
}

/// The keys were rotated on the server's branch before the late device came.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_after_a_rotation_keeps_its_items() {
    let mut s = Server::start("rotlate");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    s.own_backup();
    let b = join(&db, &kit, "b").await;
    add(&b, "only-b").await;
    b.sync().now().await.unwrap();
    drop(b);
    s.own_restore();
    waits(&a).await;
    finish(&a, &[]).await.unwrap();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    let b = db.reopen().await;
    assert_eq!(content(&b).await, items(&["one", "only-b"]));
    let p = b.sync().reanchor_preview().await.unwrap();
    assert_eq!(p.block, Some(ReanchorBlock::KeysDiffer));
    assert!(b.sync().reanchor(SecretString::from(PW)).await.is_err());
    assert_eq!(
        content(&*db.reopen().await).await,
        items(&["one", "only-b"])
    );
}

/// B knows of a rotation, but its new keys were lost with a restore. Then the
/// others go on without an entry B has: no password opens the server's
/// envelope on B, so it must not ask for one but name the way out (ADR 0819).
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_that_never_got_the_new_keys_is_told_to_export() {
    let mut s = Server::start("latenokeys");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "mail").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    sync_all(&[&a, &b, &c]).await;
    s.copy_backup();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    c.sync().now().await.unwrap();
    s.copy_restore();
    a.sync().now().await.unwrap();
    let r = b.sync().now().await;
    assert_eq!(r.err(), Some(ClientError::GrantRejected));
    c.sync().now().await.unwrap();
    s.own_backup();
    let code = a.account().create_recovery_code(pw_proof(PW)).await;
    drop(code.unwrap());
    assert!(b.sync().now().await.is_err());
    s.own_restore();
    waits(&c).await;
    finish(&c, &["a", "b"]).await.unwrap();
    change_password(&c, PW, PW2).await;
    drop(b);
    let b = db.reopen().await;
    let _ = b.sync().now().await;
    let p = b.sync().reanchor_preview().await.unwrap();
    assert_eq!((p.needed, p.block), (true, Some(ReanchorBlock::KeysDiffer)));
    let request = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: pw_proof(PW),
        export_password: Some("export password 1".into()),
    };
    b.transfer().export(request).await.unwrap();
    assert_eq!(content(&b).await, items(&["mail"]));
}

/// B rotates the keys and A follows; C is offline since before that. Then the
/// server comes back from a backup made before the rotation (0), between the
/// request and the confirmation of the kit (1), or after it (2). `b_back`:
/// whether the device that rotated turns up again. A brings back what the
/// server lost, and C follows. Only if the backup is older than the rotation,
/// what the rotating device had left for C at the server is gone (ADR 0771): C
/// stays open with all it has and names the way out, which works.
async fn rotated_and_restored(name: &str, backup: u8, b_back: bool) {
    let mut s = Server::start(name);
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    add(&a, "one").await;
    sync_all(&[&a, &b, &c]).await;
    add(&c, "from-c").await;
    drop(c);
    if backup == 0 {
        s.own_backup();
    }
    rotate_keys(&b, pw_proof(PW)).await.unwrap();
    if backup == 1 {
        s.own_backup();
    }
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    b.account().confirm_rotation_kit().await.unwrap();
    if backup == 2 {
        s.own_backup();
    }
    sync_all(&[&a, &b]).await;
    add(&a, "from-a").await;
    sync_all(&[&a, &b]).await;
    drop((a, b));
    s.own_restore();

    // The one that missed the rotation comes first.
    let c = dc.reopen().await;
    let _ = c.sync().now().await;
    let own = items(&["one", "from-c"]);
    assert!(content(&c).await.is_superset(&own));
    let a = da.reopen().await;
    waits(&a).await;
    let b = if b_back {
        let b = db.reopen().await;
        waits(&b).await;
        Some(b)
    } else {
        None
    };
    let _ = c.sync().now().await;
    assert!(content(&c).await.is_superset(&own));
    waits(&a).await;
    let p = phase(&a).await;
    finish(&a, &missing(&p)).await.unwrap();
    let kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let c = if backup == 0 {
        for c in [c, dc.reopen().await] {
            let r = c.sync().now().await;
            assert_eq!(r.err(), Some(ClientError::GrantRejected));
            assert_eq!(content(&c).await, own);
        }
        let c = join(&Dev::new(), &kit, "c again").await;
        add(&c, "from-c").await;
        c
    } else {
        c
    };
    let mut all = vec![&*a];
    all.extend(b.as_deref());
    all.push(&c);
    for d in &all {
        d.sync().now().await.unwrap();
    }
    sync_all(&all).await;
    let d = join(&Dev::new(), &kit, "d").await;
    d.sync().now().await.unwrap();
    all.push(&d);
    for d in &all {
        let want = items(&["one", "from-a", "from-b", "from-c"]);
        assert_eq!(content(d).await, want);
        assert_eq!(d.status().conflicts, 0);
        assert!(d.account().rotation_state().await.unwrap().is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_from_before_a_rotation_elsewhere() {
    rotated_and_restored("rotbef", 0, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_from_before_a_rotation_by_a_lost_device() {
    rotated_and_restored("rotbefl", 0, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_from_within_a_rotation_elsewhere() {
    rotated_and_restored("rotmid", 1, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_from_within_a_rotation_by_a_lost_device() {
    rotated_and_restored("rotmidl", 1, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_from_after_a_rotation_elsewhere() {
    rotated_and_restored("rotaft", 2, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_from_after_a_rotation_by_a_lost_device() {
    rotated_and_restored("rotaftl", 2, false).await;
}

/// The late device itself had begun a rotation, whose kit nobody confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_with_an_open_rotation_keeps_its_items() {
    let mut s = Server::start("rotown");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    add(&b, "only-b").await;
    b.sync().now().await.unwrap();
    rotate_keys(&b, pw_proof(PW)).await.unwrap();
    drop(b);
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    let want = items(&["one", "only-b"]);
    let b = db.reopen().await;
    assert!(b.sync().now().await.is_err());
    let p = b.sync().reanchor_preview().await.unwrap();
    assert_eq!((p.needed, p.block), (true, Some(ReanchorBlock::KeysDiffer)));
    assert!(b.sync().reanchor(SecretString::from(PW)).await.is_err());
    assert_eq!(content(&*db.reopen().await).await, want);
    sync_all(&[&a]).await;
    assert_eq!(content(&a).await, items(&["one", "from-a"]));
}

/// A client that stores nothing cannot tell what only it has, so it joins no
/// other branch and keeps showing its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_without_storage_does_not_join() {
    let mut s = Server::start("nostore");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = RealClient::new(db.net.clone());
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), info("b"))
        .await
        .unwrap();
    s.own_backup();
    add(&b, "only-b").await;
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    assert!(b.sync().now().await.is_err());
    let r = b.sync().reanchor(SecretString::from(PW)).await;
    let refused = ClientError::ServerUntrusted {
        reason: UntrustedReason::Rollback,
    };
    assert_eq!(r.err(), Some(refused));
    assert_eq!(content(&b).await, items(&["one", "only-b"]));
}

/// The answer to the confirmation is lost.
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_to_the_confirmation_is_lost() {
    let mut s = Server::start("lostfin");
    let da = Dev::new();
    let (a, _) = account(&da, &s).await;
    s.own_backup();
    s.own_restore();
    add(&a, "one").await;
    waits(&a).await;
    let p = phase(&a).await;
    // The first reconcile of the call is the look, the second the end.
    a.sync().finish_restore(p.head_seq, vec![]).await.unwrap();
    s.own_restore();
    waits(&a).await;
    let p = phase(&a).await;
    *da.net.cut_after.lock().unwrap() = Some("reconcile");
    let _ = a.sync().finish_restore(p.head_seq, vec![]).await;
    da.net.set(Fault::None);
    let a = da.reopen().await;
    if a.status().trust == TrustState::Restoring {
        finish(&a, &[]).await.unwrap();
    }
    sync_all(&[&a]).await;
    assert_eq!(content(&a).await, items(&["one"]));
}

/// The removed device wrote an item on the restored server, the chain forked,
/// and it was removed there as well: only the check of the commits in
/// `server_side` refuses that branch (`spec/protocol.md` §6.9).
#[tokio::test(flavor = "multi_thread")]
async fn commits_of_a_removed_device_are_refused() {
    let mut s = Server::start("rmcommit");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let stolen = join(&dc, &kit, "stolen").await;
    add(&a, "one").await;
    sync_all(&[&a, &b, &stolen]).await;
    s.own_backup();
    revoke(&b, "stolen").await;
    s.own_restore();
    waits(&a).await;
    let _ = stolen.sync().now().await;
    finish(&a, &["b", "stolen"]).await.unwrap();
    add(&stolen, "planted").await;
    stolen.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    revoke(&a, "stolen").await;
    assert!(b.sync().now().await.is_err());
    let r = b.sync().reanchor(SecretString::from(PW)).await;
    let refused = ClientError::ServerUntrusted {
        reason: UntrustedReason::CommitAfterRevoke,
    };
    assert_eq!(r.err(), Some(refused));
    let p = b.sync().reanchor_preview().await.unwrap();
    let block = ReanchorBlock::WrittenByRemoved {
        names: vec!["stolen".to_owned()],
        let_in: vec![],
    };
    assert_eq!(p.block, Some(block));
}

/// Different fields of one item were changed on both sides: the content both
/// know is the base, so there is no conflict.
#[tokio::test(flavor = "multi_thread")]
async fn different_fields_changed_on_both_sides_are_no_conflict() {
    let mut s = Server::start("base");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let id = add(&a, "same").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    s.own_backup();
    set_password(&b, &id, "b").await;
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    let v = a.vault().get(id.clone()).await.unwrap();
    let mut d = login("renamed", "same");
    d.fields[0].field_id = Some(v.fields[0].field_id.clone());
    a.vault().update(id.clone(), v.revision, d).await.unwrap();
    a.sync().now().await.unwrap();
    assert!(b.sync().now().await.is_err());
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a, &b]).await;
    let want = BTreeSet::from([("renamed".to_owned(), "b".to_owned())]);
    assert_eq!(content(&a).await, want);
    assert_eq!(a.status().conflicts, 0);
}

/// A store whose next write that joins another branch waits.
struct Slow {
    inner: Arc<MemoryStore>,
    pause: Mutex<Option<Pause>>,
    /// The next look at this table waits as well.
    scan: Mutex<Option<(Table, Pause)>>,
    /// Another process that writes in between.
    other: Mutex<Option<Other>>,
}

/// Another process writes to a vault as soon as this one has read its pages
/// and goes on to those of the other vault, so many times.
struct Other {
    left: usize,
    /// The generation of each vault when its pages were read last.
    read: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Vaults that had changed since when another branch was joined.
    unseen: Vec<Vec<u8>>,
}

fn generation_key(vault: &[u8]) -> Vec<u8> {
    [b"outbox-generation/", vault].concat()
}

impl Slow {
    fn new(inner: &Arc<MemoryStore>) -> Self {
        Slow {
            inner: inner.clone(),
            pause: Mutex::new(None),
            scan: Mutex::new(None),
            other: Mutex::new(None),
        }
    }
    async fn other_writes(&self, reading: &[u8]) {
        let (known, write) = {
            let mut g = self.other.lock().unwrap();
            let Some(o) = g.as_mut() else { return };
            let known: Vec<_> = o.read.keys().filter(|v| *v != reading).cloned().collect();
            let write = o.left > 0 && !known.is_empty();
            o.left -= usize::from(write);
            (known, write)
        };
        if write {
            let mut value = vec![0; 16];
            pr_crypto::random_bytes(&mut value).unwrap();
            let put = |v: &Vec<u8>| StoreOp::Put {
                table: Table::Meta,
                key: generation_key(v),
                value: value.clone(),
            };
            let ops = known.iter().map(put).collect();
            self.inner.commit(ops).await.unwrap();
        }
        let now = self.inner.get(Table::Meta, &generation_key(reading)).await;
        if let Some(o) = self.other.lock().unwrap().as_mut() {
            o.read.insert(reading.to_vec(), now.unwrap());
        }
    }
    /// Waits at the next look at `table`: until it has got there, and what
    /// lets it go on.
    fn pause_scan(&self, table: Table) -> (Arc<Notify>, Arc<Notify>) {
        let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let pause = Pause {
            what: "",
            reached: reached.clone(),
            go: go.clone(),
        };
        *self.scan.lock().unwrap() = Some((table, pause));
        (reached, go)
    }
}

impl Store for Slow {
    fn get(
        &self,
        table: Table,
        key: &[u8],
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        self.inner.get(table, key)
    }
    fn scan(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        let pause = {
            let mut g = self.scan.lock().unwrap();
            if g.as_ref().is_some_and(|(t, _)| *t == table) {
                g.take()
            } else {
                None
            }
        };
        let prefix = prefix.to_vec();
        Box::pin(async move {
            if let Some((_, p)) = pause {
                p.reached.notify_one();
                p.go.notified().await;
            }
            if table == Table::Commits && prefix.len() == 16 {
                self.other_writes(&prefix).await;
            }
            self.inner.scan(table, &prefix).await
        })
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), pr_store::StoreError>> {
        self.inner.commit(ops)
    }
    fn commit_if(
        &self,
        guard: pr_store::Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, pr_store::StoreError>> {
        let joins = |op: &StoreOp| matches!(op, StoreOp::Put { key, .. } if key == b"branch");
        let joining = ops.iter().any(joins);
        let pause = if joining {
            self.pause.lock().unwrap().take()
        } else {
            None
        };
        Box::pin(async move {
            if let Some(p) = pause {
                p.reached.notify_one();
                p.go.notified().await;
            }
            let read = self.other.lock().unwrap().as_ref().map(|o| o.read.clone());
            for (vault, then) in read.into_iter().flatten().filter(|_| joining) {
                let now = self.inner.get(Table::Meta, &generation_key(&vault)).await?;
                if now != then
                    && let Some(o) = self.other.lock().unwrap().as_mut()
                {
                    o.unseen.push(vault);
                }
            }
            self.inner.commit_if(guard, ops).await
        })
    }
}

/// A late device B with two commits of its own, `from-b` and a password for
/// `mine`. A went on.
async fn late_device(name: &str) -> (Server, Dev, Dev, Arc<RealClient>, ItemId) {
    let mut s = Server::start(name);
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let mine = add(&a, "mine").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    s.own_backup();
    add(&b, "from-b").await;
    set_password(&b, &mine, "b").await;
    b.sync().now().await.unwrap();
    drop(b);
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    (s, da, db, a, mine)
}

/// While the new branch is written, the user saves something, or locks.
/// The one change is not lost, and the other leaves nothing open.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_or_a_lock_while_changes_are_brought_over() {
    for lock in [false, true] {
        let (_s, _da, db, a, mine) = late_device(if lock { "during1" } else { "during0" }).await;
        let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let store = Arc::new(Slow::new(&db.store));
        *store.pause.lock().unwrap() = Some(Pause {
            what: "",
            reached: reached.clone(),
            go: go.clone(),
        });
        let b = db.reopen_on(store).await;
        let b2 = b.clone();
        let over = tokio::spawn(async move { b2.sync().reanchor(SecretString::from(PW)).await });
        reached.notified().await;
        let mut want: BTreeSet<_> = items(&["from-a", "from-b"]);
        if lock {
            b.lock().await.unwrap();
            go.notify_one();
            let _ = over.await.unwrap();
            assert_eq!(b.status().lock, LockState::Locked);
            want.insert(("mine".into(), "b".into()));
            b.unlock_with_password(SecretString::from(PW))
                .await
                .unwrap();
        } else {
            let b2 = b.clone();
            let save = tokio::spawn(async move {
                add(&b2, "meanwhile").await;
                set_password(&b2, &mine, "b-later").await;
            });
            // Long enough for the first change to wait for the disk.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            go.notify_one();
            over.await.unwrap().unwrap();
            save.await.unwrap();
            want.extend(items(&["meanwhile"]));
            want.insert(("mine".into(), "b-later".into()));
        }
        assert_eq!(content(&b).await, want, "lock {lock}");
        assert_eq!(content(&*db.reopen().await).await, want);
        sync_all(&[&b, &a]).await;
        assert_eq!(content(&a).await, want);
        assert_eq!(a.status().conflicts, 0);
    }
}

/// A device that cannot tell what it has must not join: its stored pages are
/// damaged, or it keeps none. Nothing changes.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_with_damaged_pages_does_not_join() {
    let (_s, _da, db, _a, _mine) = late_device("lateholes").await;
    // The newest page of every vault that has more than one.
    let pages: BTreeMap<Vec<u8>, Vec<u8>> = db
        .store
        .scan(Table::Commits, &[])
        .await
        .unwrap()
        .into_iter()
        .collect();
    let newest: Vec<&Vec<u8>> = pages
        .keys()
        .filter(|k| {
            let same = pages.keys().filter(|o| o[..16] == k[..16]);
            same.clone().count() > 1 && same.max() == Some(*k)
        })
        .collect();
    assert!(!newest.is_empty());
    for key in newest {
        db.drop_rows(Table::Commits, key).await;
    }
    let b = db.reopen_with(PW).await.unwrap();
    let r = b.sync().reanchor(SecretString::from(PW)).await;
    assert_eq!(r.err(), Some(FORK));
    drop(b);
    // The pages were readable again.
    let table = Table::Commits;
    let back = pages.into_iter();
    let back = back.map(|(key, value)| StoreOp::Put { table, key, value });
    db.store.commit(back.collect()).await.unwrap();
    db.net.set(Fault::Offline);
    let mut want = items(&["from-b"]);
    want.insert(("mine".into(), "b".into()));
    assert_eq!(content(&*db.reopen().await).await, want);
}

/// The store of one process whose disk is full while the flag is set.
struct Full(Arc<MemoryStore>, Arc<AtomicBool>);

impl Store for Full {
    fn get(
        &self,
        table: Table,
        key: &[u8],
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        self.0.get(table, key)
    }
    fn scan(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        self.0.scan(table, prefix)
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), pr_store::StoreError>> {
        if self.1.load(SeqCst) {
            return Box::pin(async { Err(pr_store::StoreError::Full) });
        }
        self.0.commit(ops)
    }
    fn commit_if(
        &self,
        guard: pr_store::Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, pr_store::StoreError>> {
        if self.1.load(SeqCst) {
            return Box::pin(async { Err(pr_store::StoreError::Full) });
        }
        self.0.commit_if(guard, ops)
    }
}

/// Two processes of B and a server restored between them. The second one had
/// pulled `lost` of A and sent its own `mine`, but its disk was full, so only
/// its memory has the pages. A is given up and the first process goes on.
async fn two_lines(name: &str) -> (Server, Dev, Dev, [Arc<RealClient>; 3], Arc<AtomicBool>) {
    let mut s = Server::start(name);
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let full = Arc::new(AtomicBool::new(false));
    let p2 = db
        .reopen_on(Arc::new(Full(db.store.clone(), full.clone())))
        .await;
    s.own_backup();
    add(&a, "lost").await;
    a.sync().now().await.unwrap();
    db.net.set(Fault::Offline);
    add(&p2, "mine").await;
    db.net.set(Fault::None);
    full.store(true, SeqCst);
    assert!(p2.sync().now().await.is_err());
    let seen = p2.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(seen.len(), 3);
    s.own_restore();
    waits(&b).await;
    finish(&b, &["a"]).await.unwrap();
    for name in ["new", "newer"] {
        add(&b, name).await;
        b.sync().now().await.unwrap();
    }
    assert_eq!(content(&b).await, items(&["one", "mine", "new", "newer"]));
    full.store(false, SeqCst);
    (s, da, db, [a, b, p2], full)
}

/// What a process could not store before the server was restored must not
/// take the place of what another one has stored since: the disk would lack
/// commits its own head builds on (ADR 0832).
#[tokio::test(flavor = "multi_thread")]
async fn a_page_of_before_a_restore_replaces_none_of_after() {
    let (_s, _da, db, [a, b, p2], _) = two_lines("twolines").await;
    let want = items(&["one", "mine", "new", "newer", "later"]);
    let r = p2.sync().now().await;
    // Any save writes what is still in memory.
    add(&p2, "later").await;
    db.net.set(Fault::Offline);
    assert_eq!(content(&*db.reopen().await).await, want);
    db.net.set(Fault::None);
    r.unwrap();
    assert_eq!(content(&p2).await, want);
    sync_all(&[&b, &p2]).await;
    // A has its change and brings it over.
    a.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a, &b, &p2]).await;
    let all = items(&["one", "mine", "new", "newer", "later", "lost"]);
    for c in [&a, &b, &p2] {
        assert_eq!(content(c).await, all);
        assert_eq!(c.status().conflicts, 0);
    }
}

/// The page of A, on the line the server lost, in the place of the page of B
/// with the same number, as a version before ADR 0832 could leave it.
async fn put_wrong_page(da: &Dev, db: &Dev) {
    let of_a = da.store.scan(Table::Commits, &[]).await.unwrap();
    let of_b = db.store.scan(Table::Commits, &[]).await.unwrap();
    let (key, value) = of_a
        .into_iter()
        .rfind(|(k, v)| of_b.iter().any(|(k2, v2)| k == k2 && v != v2))
        .unwrap();
    let table = Table::Commits;
    let put = StoreOp::Put { table, key, value };
    db.store.commit(vec![put]).await.unwrap();
}

/// A version before ADR 0832 has left such a disk. The server's history
/// contains the stored head, so the next sync fetches what is missing, and
/// what the wrong page holds is kept as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_disk_that_contradicts_itself_heals() {
    let (s, da, db, [a, b, p2], _) = two_lines("contradiction").await;
    drop(p2);
    drop(b);
    put_wrong_page(&da, &db).await;
    db.net.set(Fault::Offline);
    assert_eq!(content(&*db.reopen().await).await, items(&["one", "lost"]));
    db.net.set(Fault::None);

    let b = db.reopen().await;
    b.sync().now().await.unwrap();
    let all = items(&["one", "mine", "new", "newer", "lost"]);
    assert_eq!(content(&b).await, all);
    db.net.set(Fault::Offline);
    assert_eq!(content(&*db.reopen().await).await, all);
    db.net.set(Fault::None);
    sync_all(&[&b]).await;
    a.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a, &b]).await;
    assert_eq!(content(&a).await, all);
    assert_eq!(a.status().conflicts, 0);
    drop(s);
}

// ------------------------------------- healing and the disk (ADR 0835) --

/// B as `a_disk_that_contradicts_itself_heals` leaves it, but `one` got
/// another password on the present line, and the user did `work` offline
/// before the page was replaced. B is online again and has healed.
async fn healed_with<F: Future<Output = ()>>(
    name: &str,
    work: impl FnOnce(Arc<RealClient>, ItemId, ItemId) -> F,
) -> (Server, Arc<RealClient>) {
    let (s, da, db, [_a, b, p2], _) = two_lines(name).await;
    drop(p2);
    let list = b.vault().list(ListFilter::default()).await.unwrap();
    let id = |n: &str| list.iter().find(|i| i.name == n).unwrap().id.clone();
    let (one, newer) = (id("one"), id("newer"));
    set_password(&b, &one, "one-2").await;
    b.sync().now().await.unwrap();
    db.net.set(Fault::Offline);
    work(b.clone(), one, newer).await;
    drop(b);
    put_wrong_page(&da, &db).await;
    let b = db.reopen().await;
    assert!(!content(&b).await.contains(&("new".into(), "new".into())));
    db.net.set(Fault::None);
    b.sync().now().await.unwrap();
    assert!(
        content(&b)
            .await
            .is_superset(&items(&["mine", "new", "lost"]))
    );
    (s, b)
}

async fn delete(c: &RealClient, id: ItemId) {
    c.vault().trash(id.clone()).await.unwrap();
    c.vault().delete_forever(id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn healing_keeps_an_unsent_deletion_of_a_changed_item() {
    let (_s, b) = healed_with("healdel", |b, one, _| async move { delete(&b, one).await }).await;
    let all = items(&["mine", "new", "newer", "lost"]);
    assert_eq!(content(&b).await, all);
}

#[tokio::test(flavor = "multi_thread")]
async fn healing_keeps_an_unsent_deletion_of_a_new_item() {
    let (_s, b) = healed_with(
        "healdeln",
        |b, _, newer| async move { delete(&b, newer).await },
    )
    .await;
    let mut all = items(&["mine", "new", "lost"]);
    all.insert(("one".into(), "one-2".into()));
    assert_eq!(content(&b).await, all);
}

/// The user has set the password back to the one before.
#[tokio::test(flavor = "multi_thread")]
async fn healing_keeps_an_unsent_value_set_back() {
    let (_s, b) = healed_with("healback", |b, one, _| async move {
        set_password(&b, &one, "one").await;
    })
    .await;
    let all = items(&["one", "mine", "new", "newer", "lost"]);
    assert_eq!((content(&b).await, b.status().conflicts), (all, 0));
}

/// A new value the user made of what the disk lacks now simply counts,
/// without a conflict entry.
#[tokio::test(flavor = "multi_thread")]
async fn healing_keeps_unsent_edits() {
    let (_s, b) = healed_with("healedit", |b, one, newer| async move {
        set_password(&b, &one, "one-3").await;
        set_password(&b, &newer, "newer-2").await;
        add(&b, "offline").await;
    })
    .await;
    let mut all = items(&["mine", "new", "lost", "offline"]);
    all.insert(("one".into(), "one-3".into()));
    all.insert(("newer".into(), "newer-2".into()));
    assert_eq!((content(&b).await, b.status().conflicts), (all, 0));
}

/// The user changes an item while the device heals: the change is in memory,
/// and its save waits. The disk has an older unsent one of the same item, which
/// must not take its place.
#[tokio::test(flavor = "multi_thread")]
async fn healing_keeps_what_is_saved_meanwhile() {
    let (_s, da, db, [_a, b, p2], _) = two_lines("healmean").await;
    let list = b.vault().list(ListFilter::default()).await.unwrap();
    let one = list.iter().find(|i| i.name == "one").unwrap().id.clone();
    drop((b, p2));
    put_wrong_page(&da, &db).await;
    db.net.set(Fault::Offline);
    let store = Arc::new(Slow::new(&db.store));
    let b = db.reopen_on(store.clone()).await;
    set_password(&b, &one, "stored").await;
    // Healing starts with a look at the server's whole chain.
    let (asks, answer) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *db.net.pause.lock().unwrap() = Some(Pause {
        what: "/bootstrap",
        reached: asks.clone(),
        go: answer.clone(),
    });
    db.net.set(Fault::None);
    let b2 = b.clone();
    let sync = tokio::spawn(async move { b2.sync().now().await });
    asks.notified().await;
    let (reached, go) = store.pause_scan(Table::Outbox);
    answer.notify_one();
    reached.notified().await;
    let (b2, id) = (b.clone(), one.clone());
    let save = tokio::spawn(async move { set_password(&b2, &id, "newest").await });
    // Long enough for the change to wait for the disk.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    go.notify_one();
    sync.await.unwrap().unwrap();
    save.await.unwrap();
    let mut all = items(&["mine", "new", "newer", "lost"]);
    all.insert(("one".into(), "newest".into()));
    assert_eq!((content(&b).await, b.status().conflicts), (all.clone(), 0));
    assert_eq!(content(&*db.reopen().await).await, all);
}

/// The wrong page itself changes the item that the user has changed offline:
/// both values are kept, one of them as a conflict entry.
#[tokio::test(flavor = "multi_thread")]
async fn healing_drops_no_value_of_the_wrong_page() {
    let mut s = Server::start("healboth");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let one = add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    s.own_backup();
    set_password(&a, &one, "a2").await;
    a.sync().now().await.unwrap();
    s.own_restore();
    waits(&b).await;
    finish(&b, &["a"]).await.unwrap();
    for n in ["new", "newer"] {
        add(&b, n).await;
        b.sync().now().await.unwrap();
    }
    db.net.set(Fault::Offline);
    set_password(&b, &one, "b2").await;
    drop(b);
    put_wrong_page(&da, &db).await;
    db.net.set(Fault::None);
    let b = db.reopen().await;
    b.sync().now().await.unwrap();
    assert!(content(&b).await.is_superset(&items(&["new", "newer"])));
    let c = b.conflicts().list().await.unwrap();
    assert_eq!(c.len(), 1);
}

/// The disk is damaged, and the server's account chain has forked: a new
/// password of B was lost, and A went on with another entry. Healing does not
/// take a forked chain over unasked.
#[tokio::test(flavor = "multi_thread")]
async fn healing_takes_over_no_forked_chain() {
    let (mut s, _da, db, [a, b, p2], _) = two_lines("healfork").await;
    drop(p2);
    a.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&b, &a]).await;
    db.net.set(Fault::Offline);
    add(&b, "offline").await;
    let rows = db.store.scan(Table::Outbox, &[]).await.unwrap();
    let personal = rows[0].0[..16].to_vec();
    db.net.set(Fault::None);
    sync_all(&[&b, &a]).await;
    for old in ["key", "backup"] {
        std::fs::remove_file(s.path(old)).unwrap();
    }
    s.own_backup();
    change_password(&b, PW, PW2).await;
    drop(b);
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    a.devices().rename_this_device("first").await.unwrap();
    let kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    join(&Dev::new(), &kit, "c").await;
    drop(a);
    // The stored head stays in the server's history; only a page before it
    // is gone.
    let pages = db.store.scan(Table::Commits, &[]).await.unwrap();
    let vault = db.store.scan(Table::Commits, &personal).await.unwrap();
    assert!(vault.len() < pages.len());
    let (key, _) = vault[vault.len() - 2].clone();
    let table = Table::Commits;
    let gone = vec![StoreOp::Delete { table, key }];
    db.store.commit(gone).await.unwrap();
    let b = db.reopen_with(PW2).await.unwrap();
    assert_eq!(b.sync().now().await.err(), Some(CHAIN_FORK));
    let p = b.sync().reanchor_preview().await.unwrap();
    assert_eq!((p.needed, p.block), (true, None));
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&b]).await;
    let all = items(&["one", "mine", "new", "newer", "lost", "offline"]);
    assert_eq!(content(&b).await, all);
}

/// While a rotation is open, the disk does not heal: the keys are about to
/// change. It heals once the rotation has ended.
#[tokio::test(flavor = "multi_thread")]
async fn healing_waits_for_the_end_of_a_rotation() {
    let (_s, da, db, [a, b, p2], _) = two_lines("healrot").await;
    drop((b, p2));
    put_wrong_page(&da, &db).await;
    a.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a]).await;
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    let branch = async || db.store.get(Table::Meta, b"branch").await.unwrap();
    let before = branch().await;
    let b = db.reopen().await;
    let r = b.sync().now().await;
    assert!(
        matches!(r, Err(ClientError::ServerUntrusted { .. })),
        "{r:?}"
    );
    assert_eq!(branch().await, before);
    a.account().confirm_rotation_kit().await.unwrap();
    a.sync().now().await.unwrap();
    sync_all(&[&b, &a]).await;
    let all = items(&["one", "mine", "new", "newer", "lost"]);
    for c in [&a, &b, &db.reopen().await] {
        assert_eq!(content(c).await, all);
        assert_eq!(c.status().conflicts, 0);
    }
}

/// Between the page that was replaced and the stored head stand commits of a
/// device that was removed since. B had stored them before; they do not keep
/// it from healing.
#[tokio::test(flavor = "multi_thread")]
async fn commits_of_a_removed_device_do_not_hinder_healing() {
    let (_s, da, db, [a, b, p2], _) = two_lines("healgone").await;
    drop((a, p2));
    let kit = b.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let c = join(&Dev::new(), &kit, "c").await;
    add(&c, "from-c").await;
    sync_all(&[&c, &b]).await;
    revoke(&b, "c").await;
    b.sync().now().await.unwrap();
    drop(b);
    put_wrong_page(&da, &db).await;
    let b = db.reopen().await;
    b.sync().now().await.unwrap();
    let all = items(&["one", "mine", "new", "newer", "from-c", "lost"]);
    assert_eq!(content(&b).await, all);
}

/// The second process of `two_lines` has seen more commits than the disk has
/// now. The disk counts all the same, at the first save.
#[tokio::test(flavor = "multi_thread")]
async fn a_longer_line_in_memory_gives_way_to_the_disk() {
    let mut s = Server::start("longer");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let full = Arc::new(AtomicBool::new(false));
    let p2 = db
        .reopen_on(Arc::new(Full(db.store.clone(), full.clone())))
        .await;
    s.own_backup();
    for name in ["lost-1", "lost-2", "lost-3"] {
        add(&a, name).await;
        a.sync().now().await.unwrap();
    }
    full.store(true, SeqCst);
    assert!(p2.sync().now().await.is_err());
    s.own_restore();
    waits(&b).await;
    finish(&b, &["a"]).await.unwrap();
    add(&b, "new").await;
    b.sync().now().await.unwrap();
    full.store(false, SeqCst);
    db.net.set(Fault::Offline);
    add(&p2, "later").await;
    let want = items(&["one", "new", "later"]);
    assert_eq!(content(&p2).await, want);
    assert_eq!(content(&*db.reopen().await).await, want);
}

/// As `two_lines`, but the second process also changed the master password
/// while its disk was full. Its account chain is newer than the stored one,
/// so it may not simply read the disk anew, and the rule that no page goes
/// beside the stored head is all that protects the disk (ADR 0832). Here C
/// goes on, and the first process cannot send `mine`, so the only other copy
/// of it is its row in the outbox. `forked`: the chain goes on as well.
async fn own_entry_beside_the_disk(name: &str, forked: bool) {
    let mut s = Server::start(name);
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let c = join(&Dev::new(), &kit, "c").await;
    sync_all(&[&a, &b, &c]).await;
    let full = Arc::new(AtomicBool::new(false));
    let p2 = db
        .reopen_on(Arc::new(Full(db.store.clone(), full.clone())))
        .await;
    s.own_backup();
    add(&a, "lost").await;
    a.sync().now().await.unwrap();
    db.net.set(Fault::Offline);
    add(&p2, "mine").await;
    db.net.set(Fault::None);
    full.store(true, SeqCst);
    assert!(p2.sync().now().await.is_err());
    let (from, to) = (SecretString::from(PW), SecretString::from(PW2));
    assert!(p2.account().change_password(from, to).await.is_err());
    s.own_restore();
    waits(&c).await;
    finish(&c, &["a", "b"]).await.unwrap();
    if forked {
        join(&Dev::new(), &kit, "d").await;
    }
    for name in ["new", "newer"] {
        add(&c, name).await;
        c.sync().now().await.unwrap();
    }
    db.net.no_push.store(true, SeqCst);
    assert!(b.sync().now().await.is_err());
    drop(b);
    full.store(false, SeqCst);
    db.net.set(Fault::Offline);
    add(&p2, "later").await;
    let want = items(&["one", "mine", "new", "newer", "later"]);
    assert_eq!(content(&*db.reopen().await).await, want);

    db.net.set(Fault::None);
    db.net.no_push.store(false, SeqCst);
    let r = p2.sync().now().await;
    let (mut all, mut pw) = (want, PW2);
    if forked {
        assert_eq!(r.err(), Some(CHAIN_FORK));
        assert!(p2.sync().reanchor_preview().await.unwrap().needed);
        p2.sync().reanchor(SecretString::from(PW)).await.unwrap();
        // Only the memory of this process still had it.
        all.extend(items(&["lost"]));
        pw = PW;
    } else {
        r.unwrap();
    }
    sync_all(&[&p2, &c]).await;
    for c in [&p2, &c, &db.reopen_with(pw).await.unwrap()] {
        assert_eq!(content(c).await, all);
        assert_eq!(c.status().conflicts, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_process_with_a_newer_chain_spares_the_disk() {
    own_entry_beside_the_disk("beside", false).await;
}

/// The chain has forked as well: "Bring changes over" takes what only the
/// memory holds along.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_with_a_forked_chain_spares_the_disk() {
    own_entry_beside_the_disk("besidefork", true).await;
}

/// A nearly full disk: while the flag is set, it refuses writes to the table
/// whose keys start like this, and takes the others.
struct Nearly(Arc<MemoryStore>, AtomicBool, Table, &'static [u8]);

impl Nearly {
    fn refuses(&self, ops: &[StoreOp]) -> bool {
        let hit = |op: &StoreOp| {
            matches!(op, StoreOp::Put { table, key, .. }
                if *table == self.2 && key.starts_with(self.3))
        };
        self.1.load(SeqCst) && ops.iter().any(hit)
    }
}

impl Store for Nearly {
    fn get(
        &self,
        table: Table,
        key: &[u8],
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        self.0.get(table, key)
    }
    fn scan(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        self.0.scan(table, prefix)
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), pr_store::StoreError>> {
        if self.refuses(&ops) {
            return Box::pin(async { Err(pr_store::StoreError::Full) });
        }
        self.0.commit(ops)
    }
    fn commit_if(
        &self,
        guard: pr_store::Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, pr_store::StoreError>> {
        if self.refuses(&ops) {
            return Box::pin(async { Err(pr_store::StoreError::Full) });
        }
        self.0.commit_if(guard, ops)
    }
}

/// What an own chain entry is that the disk refused.
#[derive(Clone, Copy, Debug)]
enum Entry {
    Password,
    /// The removal of a device: it names commits of B the server loses.
    Removal,
}

/// The server takes an entry of B, whose disk is full, and is restored to the
/// time before; the others go on. Once there is space again, B sends the
/// entry from its memory or joins the others, without a restart. It used to
/// say `Restoring` until the program was ended, and to refuse to join.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_the_disk_refused_is_no_dead_end() {
    for entry in [Entry::Password, Entry::Removal] {
        let mut s = Server::start(&format!("refused{entry:?}"));
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        join(&Dev::new(), &kit, "old-phone").await;
        add(&a, "one").await;
        a.sync().now().await.unwrap();
        drop(join(&db, &kit, "b").await);
        let flag = AtomicBool::new(false);
        let store = Arc::new(Nearly(db.store.clone(), flag, Table::Meta, b"boot/"));
        let b = db.reopen_on(store.clone()).await;
        sync_all(&[&a, &b]).await;
        s.own_backup();
        add(&b, "mine").await;
        b.sync().now().await.unwrap();
        let old = b.devices().list().await.unwrap();
        let old = old.into_iter().find(|d| d.name == "old-phone").unwrap().id;
        let stay = everyone(&b, Some(&old)).await.unwrap();
        store.1.store(true, SeqCst);
        match entry {
            Entry::Password => {
                let (from, to) = (SecretString::from(PW), SecretString::from(PW2));
                assert!(b.account().change_password(from, to).await.is_err());
            }
            Entry::Removal => {
                let r = b.devices().revoke(old, WasUnlocked::No, stay, pw_proof(PW));
                assert!(r.await.is_err());
            }
        }
        s.own_restore();
        waits(&a).await;
        finish(&a, &["b", "old-phone"]).await.unwrap();
        for name in ["new", "newer"] {
            add(&a, name).await;
            a.sync().now().await.unwrap();
        }
        store.1.store(false, SeqCst);
        add(&b, "later").await;

        let r = b.sync().now().await;
        assert!(
            matches!(r, Err(ClientError::ServerUntrusted { .. })),
            "{entry:?}: {r:?}"
        );
        let p = b.sync().reanchor_preview().await.unwrap();
        assert!(p.needed, "{entry:?}");
        let mut pw = PW2;
        if matches!(entry, Entry::Removal) {
            // The way out it names.
            let names = vec!["old-phone".to_owned()];
            assert_eq!(p.block, Some(ReanchorBlock::RemovedDevices { names }));
            revoke(&a, "old-phone").await;
            pw = PW;
        }
        b.sync().reanchor(SecretString::from(pw)).await.unwrap();
        sync_all(&[&b, &a]).await;
        let all = items(&["one", "mine", "new", "newer", "later"]);
        let again = db.reopen_with(pw).await.unwrap();
        for c in [&a, &b, &again] {
            assert_eq!(content(c).await, all, "{entry:?}");
            assert_eq!(c.status().conflicts, 0);
        }
        let new = try_join(&Dev::new(), &kit, "new", pw).await.unwrap();
        let list = new.devices().list().await.unwrap();
        let gone = list.iter().find(|d| d.name == "old-phone").unwrap().revoked;
        assert_eq!(gone, matches!(entry, Entry::Removal));
    }
}

/// The same with an entry of another device: B starts while its disk is full
/// and has the entry in memory only. That device does not come back.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_read_at_the_start_with_a_full_disk_is_no_dead_end() {
    let mut s = Server::start("fullstart");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let c = join(&Dev::new(), &kit, "c").await;
    drop(join(&db, &kit, "b").await);
    add(&a, "one").await;
    sync_all(&[&a, &c]).await;
    s.own_backup();
    change_password(&a, PW, PW2).await;
    drop(a);
    let full = Arc::new(AtomicBool::new(true));
    let store = Arc::new(Full(db.store.clone(), full.clone()));
    let b = RealClient::with_storage(db.net.clone(), store, db.slots.clone());
    b.load().await.unwrap();
    let pw = SecretString::from(PW2);
    b.unlock_with_password(pw).await.unwrap();
    s.own_restore();
    waits(&c).await;
    finish(&c, &["a", "b"]).await.unwrap();
    add(&c, "new").await;
    c.sync().now().await.unwrap();
    full.store(false, SeqCst);
    sync_all(&[&b, &c]).await;
    assert_eq!(content(&b).await, items(&["one", "new"]));
    // Whoever types the password next sets the kit login again (ADR 0122).
    b.lock().await.unwrap();
    let pw = SecretString::from(PW2);
    b.unlock_with_password(pw).await.unwrap();
    let new = try_join(&Dev::new(), &kit, "new", PW2).await.unwrap();
    assert_eq!(content(&new).await, items(&["one", "new"]));
}

/// The second process holds a change of A only in memory, and the server lost
/// it. What the user does to that item there still counts on the line of the
/// disk, which has the item as it was before that change: neither a deletion nor
/// a new value loses against that older state.
async fn on_the_lost_line(name: &str, deletes: bool) {
    let mut s = Server::start(name);
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let one = add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let full = Arc::new(AtomicBool::new(false));
    let p2 = db
        .reopen_on(Arc::new(Full(db.store.clone(), full.clone())))
        .await;
    s.own_backup();
    set_password(&a, &one, "a2").await;
    a.sync().now().await.unwrap();
    full.store(true, SeqCst);
    assert!(p2.sync().now().await.is_err());
    s.own_restore();
    waits(&b).await;
    finish(&b, &["a"]).await.unwrap();
    for n in ["new", "newer"] {
        add(&b, n).await;
        b.sync().now().await.unwrap();
    }
    full.store(false, SeqCst);
    db.net.set(Fault::Offline);
    let mut want = items(&["new", "newer"]);
    if deletes {
        p2.vault().trash(one.clone()).await.unwrap();
        let v = p2.vault().get(one.clone()).await.unwrap();
        assert!(v.summary.trashed_at.is_some(), "back in the list");
        p2.vault().delete_forever(one).await.unwrap();
    } else {
        set_password(&p2, &one, "p2").await;
        want.insert(("one".into(), "p2".into()));
    }
    assert_eq!(content(&p2).await, want);
    db.net.set(Fault::None);
    sync_all(&[&p2, &b]).await;
    for c in [&p2, &b, &db.reopen().await] {
        assert_eq!(content(c).await, want);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_on_the_lost_line_counts() {
    on_the_lost_line("lostdel", true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edit_on_the_lost_line_counts() {
    on_the_lost_line("lostedit", false).await;
}

/// B has a change of A in memory only, because its disk is full, and the
/// server lost it. B brings it back from there; A is not needed.
#[tokio::test(flavor = "multi_thread")]
async fn commits_the_disk_refused_are_sent_again() {
    let mut s = Server::start("memsend");
    let db = Dev::new();
    let (a, kit) = account(&Dev::new(), &s).await;
    let c = join(&Dev::new(), &kit, "c").await;
    add(&a, "one").await;
    sync_all(&[&a, &c]).await;
    drop(join(&db, &kit, "b").await);
    let full = Arc::new(AtomicBool::new(false));
    let store = Arc::new(Full(db.store.clone(), full.clone()));
    let b = db.reopen_on(store).await;
    s.own_backup();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    drop(a);
    full.store(true, SeqCst);
    assert!(b.sync().now().await.is_err());
    let seen = b.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(seen.len(), 2);
    s.own_restore();
    let _ = b.sync().now().await;
    waits(&c).await;
    finish(&c, &["a"]).await.unwrap();
    assert_eq!(content(&c).await, items(&["one", "from-a"]));
}

/// B has a commit of the old phone in memory only. The server lost it, and the
/// others removed the phone before it. B does not take over the chain that
/// makes it refuse that commit, although its disk knows nothing of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_never_hides_commits_only_the_memory_holds() {
    let mut s = Server::start("memcut");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let old = join(&Dev::new(), &kit, "old-phone").await;
    add(&a, "one").await;
    sync_all(&[&a, &old]).await;
    drop(join(&db, &kit, "b").await);
    let store = Arc::new(Nearly(
        db.store.clone(),
        AtomicBool::new(false),
        Table::Commits,
        b"",
    ));
    let b = db.reopen_on(store.clone()).await;
    s.own_backup();
    add(&old, "from-old").await;
    old.sync().now().await.unwrap();
    drop(old);
    store.1.store(true, SeqCst);
    assert!(b.sync().now().await.is_err());
    let seen = items(&["one", "from-old"]);
    assert_eq!(content(&b).await, seen);
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "old-phone"]).await.unwrap();
    revoke(&a, "old-phone").await;
    let cut = ClientError::ServerUntrusted {
        reason: UntrustedReason::CommitAfterRevoke,
    };
    assert_eq!(b.sync().now().await.err(), Some(cut));
    store.1.store(false, SeqCst);
    let _ = b.sync().now().await;
    db.net.set(Fault::Offline);
    assert_eq!(content(&*db.reopen().await).await, seen);
}

/// B was removed, and a restore has lost the removal. B is in use again then
/// and brings back a change that conflicts with one of A. The conflict is not
/// only for devices that sign in later: A shows it after its next sync.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_device_shows_the_conflict_a_returning_device_brings() {
    let mut s = Server::start("returning");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let mine = add(&a, "mine").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    sync_all(&[&a, &b, &c]).await;
    s.own_backup();
    db.net.set(Fault::Offline);
    set_password(&b, &mine, "of-b").await;
    drop(b);
    db.net.set(Fault::None);
    revoke(&c, "b").await;
    // Only C knew of the removal, and it does not come back.
    drop(c);
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "c"]).await.unwrap();
    set_password(&a, &mine, "of-a").await;
    a.sync().now().await.unwrap();
    assert_eq!(a.status().conflicts, 0);
    let b = db.reopen().await;
    b.sync().now().await.unwrap();
    let new = join(&Dev::new(), &kit, "new").await;
    new.sync().now().await.unwrap();
    assert_eq!(new.status().conflicts, 1);
    a.sync().now().await.unwrap();
    assert_eq!(a.status().conflicts, 1);
    assert_eq!(content(&a).await, content(&new).await);
}

/// A second process was started before the first one joined the others, and
/// is unlocked only afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_locked_second_process_follows_to_the_new_branch() {
    let (_s, _da, db, a, _mine) = late_device("lockedp2").await;
    let p2 = db.client();
    p2.load().await.unwrap();
    let b = db.reopen().await;
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    p2.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(content(&p2).await, content(&b).await);
    sync_all(&[&p2, &b, &a]).await;
}

/// A form is opened in a second process, then the first one joins the others.
/// The form's revision number names another content there, what A made of the
/// item, so saving the form must not undo that change unasked.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_of_a_second_process_from_the_old_branch_overwrites_nothing() {
    let (_s, _da, db, a, mine) = late_device("oldform").await;
    let v = a.vault().get(mine.clone()).await.unwrap();
    let mut d = login("renamed", "mine");
    d.fields[0].field_id = Some(v.fields[0].field_id.clone());
    a.vault().update(mine.clone(), v.revision, d).await.unwrap();
    a.sync().now().await.unwrap();
    let on_server = a.vault().get(mine.clone()).await.unwrap();

    let b = db.reopen().await;
    let p2 = db.reopen().await;
    let form = p2.vault().get(mine.clone()).await.unwrap();
    assert_eq!(form.revision, on_server.revision, "not the case meant");
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    p2.sync().now().await.unwrap();
    let mut d = login("mine", "b");
    d.fields[0].field_id = Some(form.fields[0].field_id.clone());
    "noted".clone_into(&mut d.notes);
    p2.vault().update(mine, form.revision, d).await.unwrap();
    sync_all(&[&p2, &a]).await;
    let mut want = items(&["from-a", "from-b"]);
    want.insert(("renamed".into(), "b".into()));
    assert_eq!(content(&a).await, want);
    // The name of the form is kept as the other value.
    assert_eq!(a.status().conflicts, 1);
}

/// The first process joins the others and then changes the keys, while the
/// second one still has the old branch and a change that is not sent. That one
/// stays readable with its change and sends it with the new keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_follows_to_a_branch_with_new_keys() {
    let (_s, da, db, a, mine) = late_device("rotp2").await;
    set_password(&a, &mine, "b").await;
    a.sync().now().await.unwrap();
    let b = db.reopen().await;
    let p2 = db.reopen().await;
    db.net.no_push.store(true, SeqCst);
    add(&p2, "from-p2").await;
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    db.net.no_push.store(false, SeqCst);
    sync_all(&[&b, &a]).await;
    rotate_keys(&b, pw_proof(PW)).await.unwrap();
    b.account().confirm_rotation_kit().await.unwrap();

    let mut want = items(&["from-a", "from-b", "from-p2"]);
    want.insert(("mine".into(), "b".into()));
    let first = p2.sync().now().await;
    assert_eq!(content(&p2).await, want, "{first:?}");
    p2.lock().await.unwrap();
    p2.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    sync_all(&[&p2, &b, &a]).await;
    for c in [&a, &b, &p2, &da.reopen().await, &db.reopen().await] {
        assert_eq!(content(c).await, want);
        assert_eq!(c.status().conflicts, 0);
    }
}

// ------------------------------- a lost removal and its commits (ADR 0797) --

/// What B did after the backup, before the server lost it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lost {
    /// A save, and the removal of the old phone.
    Removal,
    /// Before both a password change, after them another one: the entries can
    /// only go together, and the save needs the first of them.
    Between,
}

/// The connection of the late device B goes after `cut` uploads, while it
/// brings back a removal and the commits its heads name. The others do not
/// wait for it. Whatever has reached the server: nobody is locked out, a new
/// device can sign in, and once B is back nothing is lost. Returns whether B
/// was done before.
async fn removal_cut_after(cut: usize, lost: Lost, in_phase: bool) -> bool {
    let what = format!("cut {cut}, {}", lost as u8);
    let mut s = Server::start(&format!("rmcut{cut}{}{}", lost as u8, u8::from(in_phase)));
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let old = join(&dc, &kit, "old-phone").await;
    add(&old, "one").await;
    sync_all(&[&old, &a, &b]).await;
    s.own_backup();
    if lost == Lost::Between {
        change_password(&b, PW, PW2).await;
        change_password(&b, PW2, PW).await;
    }
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    revoke(&b, "old-phone").await;
    if lost == Lost::Between {
        change_password(&b, PW, PW2).await;
        change_password(&b, PW2, PW).await;
    }
    s.own_restore();
    waits(&a).await;
    if !in_phase {
        finish(&a, &["b", "old-phone"]).await.unwrap();
    }
    *db.net.cut_in.lock().unwrap() = Some(cut);
    let _ = b.sync().now().await;
    let done = db.net.cut_in.lock().unwrap().take().is_some();
    db.net.set(Fault::Offline);
    let _ = a.sync().now().await;
    if in_phase {
        let p = phase(&a).await;
        let ids = p.devices.iter().filter(|d| d.missing);
        let ids = ids.map(|d| d.device.id.clone()).collect();
        a.sync().finish_restore(p.head_seq, ids).await.unwrap();
    }
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    let mut want = content(&a).await;
    assert!(want.is_superset(&items(&["one", "from-a"])), "{what}");
    if done {
        // Both came back: the removal, and what B had saved before it.
        assert!(want.is_superset(&items(&["from-b"])), "{what}");
        let list = a.devices().list().await.unwrap();
        let gone = |d: &Device| d.name != "old-phone" || d.revoked;
        assert!(list.iter().all(gone), "{what}");
    }
    // Every device that verifies the account from the start.
    let _ = da.reopen().await.sync().now().await;
    let new = try_join(&Dev::new(), &kit, "new", PW).await;
    let new = new.unwrap_or_else(|e| panic!("{what}: {e:?}"));
    for c in [&new, &da.reopen().await] {
        c.sync().now().await.unwrap();
        assert_eq!(content(c).await, want, "{what}");
    }

    // B is back.
    want.extend(items(&["from-b"]));
    db.net.set(Fault::None);
    let b = db.reopen().await;
    if b.sync().now().await.is_err() {
        assert!(content(&b).await.is_superset(&items(&["one", "from-b"])));
        let mut p = b.sync().reanchor_preview().await.unwrap();
        if let Some(ReanchorBlock::RemovedDevices { names }) = &p.block {
            assert_eq!(names, &["old-phone"]);
            revoke(&a, "old-phone").await;
            p = b.sync().reanchor_preview().await.unwrap();
        }
        assert!(p.needed && p.block.is_none(), "{what}: {p:?}");
        b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    }
    sync_all(&[&b, &a, &new]).await;
    for c in [&a, &b, &new] {
        assert_eq!(content(c).await, want, "{what}");
    }
    done
}

async fn removal_cut_everywhere(lost: Lost, in_phase: bool) {
    let mut cut = 1;
    while !removal_cut_after(cut, lost, in_phase).await {
        cut += 1;
    }
    // At least the commit and the entry.
    assert!(cut > 2, "{cut}");
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_can_be_cut_at_every_upload_in_the_phase() {
    removal_cut_everywhere(Lost::Removal, true).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_can_be_cut_at_every_upload_after_the_phase() {
    removal_cut_everywhere(Lost::Removal, false).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_between_new_passwords_can_be_cut_in_the_phase() {
    removal_cut_everywhere(Lost::Between, true).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_removal_between_new_passwords_can_be_cut_after_the_phase() {
    removal_cut_everywhere(Lost::Between, false).await;
}

/// A knows of the removal, but not the commits its heads name, and B, which
/// has them, does not come back. A does not put the removal back alone. The
/// user ends the phase without B on A; then A joins what the server has, and
/// everybody can sign in.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_whose_commits_nobody_has_blocks_nobody() {
    let mut s = Server::start("nocommits");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let old = join(&dc, &kit, "old-phone").await;
    add(&old, "one").await;
    sync_all(&[&old, &a, &b]).await;
    s.own_backup();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    revoke(&b, "old-phone").await;
    // A gets the chain and the account vault, and is cut off then.
    *da.net.cut_after.lock().unwrap() = Some("/commits");
    assert!(a.sync().now().await.is_err());
    assert_eq!(content(&a).await, items(&["one"]));
    da.net.set(Fault::None);
    s.own_restore();
    add(&a, "from-a").await;
    waits(&a).await;
    // It knows the old phone as removed and does not ask for it.
    assert_eq!(missing(&phase(&a).await), ["b"]);
    finish(&a, &["b"]).await.unwrap();
    let p = a.sync().reanchor_preview().await.unwrap();
    let block = ReanchorBlock::RemovedDevices {
        names: vec!["old-phone".to_owned()],
    };
    assert_eq!((p.needed, p.block), (true, Some(block)));
    assert_eq!(
        content(&*da.reopen().await).await,
        items(&["one", "from-a"])
    );
    let n = join(&Dev::new(), &kit, "new").await;
    revoke(&n, "old-phone").await;
    a.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a, &n]).await;
    assert_eq!(content(&n).await, items(&["one", "from-a"]));
}

/// The same without a phase: nobody waits for B then, and nothing can bring
/// its commits back. A says at once that the account has forked, and joins.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_whose_commits_nobody_has_is_a_fork_without_a_phase() {
    let mut s = Server::start("nocommits2");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let old = join(&dc, &kit, "old-phone").await;
    add(&old, "one").await;
    sync_all(&[&old, &a, &b]).await;
    s.copy_backup();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    revoke(&b, "old-phone").await;
    *da.net.cut_after.lock().unwrap() = Some("/commits");
    assert!(a.sync().now().await.is_err());
    da.net.set(Fault::None);
    s.copy_restore();
    add(&a, "from-a").await;
    assert_eq!(a.sync().now().await.err(), Some(CHAIN_FORK));
    assert!(a.sync().reanchor_preview().await.unwrap().needed);
    // Nothing of A went there.
    let n = join(&Dev::new(), &kit, "new").await;
    assert_eq!(content(&n).await, items(&["one"]));
    revoke(&n, "old-phone").await;
    a.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&a, &n]).await;
    assert_eq!(content(&n).await, items(&["one", "from-a"]));
}

/// While A waits for the commits of B, it sends none of its own: it cannot
/// tell whether B went on from them or without them (ADR 0838). Once B is
/// back, everything is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_owes_a_removal_waits_with_what_it_has() {
    let mut s = Server::start("owes");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b, &c]).await;
    s.own_backup();
    add(&a, "from-a").await;
    sync_all(&[&a, &b]).await;
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    // The new vault key is a commit of the account vault that A gets. It needs
    // the removal, so the server cannot take it from A.
    revoke_with(&b, "old-phone", WasUnlocked::Yes, PW).await;
    b.account().confirm_rotation_kit().await.unwrap();
    b.sync().now().await.unwrap();
    *da.net.cut_after.lock().unwrap() = Some("/commits");
    assert!(a.sync().now().await.is_err());
    da.net.set(Fault::None);
    assert_eq!(content(&a).await, items(&["one", "from-a"]));
    s.own_restore();
    waits(&a).await;
    waits(&c).await;
    assert_eq!(content(&c).await, items(&["one"]));
    assert_eq!(content(&a).await, items(&["one", "from-a"]));
    // B comes after all, and nothing is lost.
    waits(&b).await;
    waits(&a).await;
    finish(&a, &["c"]).await.unwrap();
    sync_all(&[&a, &b]).await;
    assert_eq!(content(&a).await, items(&["one", "from-a", "from-b"]));
    assert_eq!(content(&b).await, content(&a).await);
}

/// B changed the password and removed a device, and is lost. After a restore C
/// brings the password back, but not the removal, whose commits it never got,
/// and ends the restore phase. C is forked then and blocked, because the
/// removed device is back, and its upload has dropped the check value of the
/// kit login. C is the only device in use: the kit it shows has to open the
/// account, or nobody can remove the old device there (ADR 0818).
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_device_shows_a_kit_that_works() {
    let mut s = Server::start("blockedkit");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b, &c]).await;
    drop(a);
    s.own_backup();
    change_password(&b, PW, PW2).await;
    c.sync().now().await.unwrap();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    revoke_with(&b, "old-phone", WasUnlocked::No, PW2).await;
    drop(b);
    *dc.net.cut_after.lock().unwrap() = Some("/commits");
    assert!(c.sync().now().await.is_err());
    dc.net.set(Fault::None);
    s.own_restore();
    waits(&c).await;
    let r = finish(&c, &["a", "b", "old-phone"]).await;
    println!("finish {r:?}");
    assert!(c.sync().now().await.is_err());
    let blocked = Some(ReanchorBlock::RemovedDevices {
        names: vec!["old-phone".into()],
    });
    let p = c.sync().reanchor_preview().await.unwrap();
    assert_eq!((p.needed, p.block), (true, blocked));

    let k = c.account().emergency_kit(pw_proof(PW2)).await.unwrap();
    let new = try_join(&Dev::new(), &k, "new", PW2).await.unwrap();
    // The way out of the block.
    revoke_with(&new, "old-phone", WasUnlocked::No, PW2).await;
    add(&c, "from-c").await;
    c.sync().reanchor(SecretString::from(PW2)).await.unwrap();
    sync_all(&[&new, &c]).await;
    assert_eq!(content(&new).await, items(&["one", "from-c"]));
}

// ------------------------- processes that meet on the way to a new branch --

/// While a second process reads the disk again, the first one joins the
/// others. What the second one has read belongs to neither branch alone; it
/// looks at the branch once more, and its save becomes a change on the new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_that_reads_while_another_joins_starts_over() {
    for table in [Table::Outbox, Table::Commits] {
        let (_s, _da, db, a, mine) = late_device(&format!("reread{table:?}")).await;
        let v = a.vault().get(mine.clone()).await.unwrap();
        let mut d = login("renamed", "mine");
        d.fields[0].field_id = Some(v.fields[0].field_id.clone());
        a.vault().update(mine.clone(), v.revision, d).await.unwrap();
        a.sync().now().await.unwrap();
        let store = Arc::new(Slow::new(&db.store));
        let p2 = db.reopen_on(store.clone()).await;
        let b = db.reopen().await;
        // The disk is newer than what p2 has: its save reads it first.
        db.net.set(Fault::Offline);
        add(&b, "from-b2").await;
        db.net.set(Fault::None);
        let (reached, go) = store.pause_scan(table);
        let (p, id) = (p2.clone(), mine.clone());
        let save = tokio::spawn(async move { set_password(&p, &id, "p2").await });
        reached.notified().await;
        b.sync().reanchor(SecretString::from(PW)).await.unwrap();
        go.notify_one();
        save.await.unwrap();
        let mut want = items(&["from-a", "from-b", "from-b2"]);
        want.insert(("renamed".into(), "p2".into()));
        assert_eq!(content(&p2).await, want, "{table:?}");
        drop(p2);
        let n = db.reopen().await;
        assert_eq!(content(&n).await, want, "{table:?}");
        sync_all(&[&n, &b, &a]).await;
        assert_eq!(content(&a).await, want, "{table:?}");
    }
}

/// Another process writes to a vault while this one goes over both to join
/// the others. This one looks again, at the account vault as at the other:
/// nothing the disk holds is replaced unseen.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_another_process_wrote_is_replaced_unseen() {
    let (_s, _da, db, a, _mine) = late_device("unseen").await;
    let store = Arc::new(Slow::new(&db.store));
    let b = db.reopen_on(store.clone()).await;
    *store.other.lock().unwrap() = Some(Other {
        left: 6,
        read: BTreeMap::new(),
        unseen: Vec::new(),
    });
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    let other = store.other.lock().unwrap().take().unwrap();
    assert_eq!((other.left, other.unseen), (0, vec![]));
    let mut want = items(&["from-a", "from-b"]);
    want.insert(("mine".into(), "b".into()));
    assert_eq!(content(&b).await, want);
    sync_all(&[&b, &a]).await;
    assert_eq!(content(&a).await, want);
}

/// Two processes bring the changes over. The second one has everything ready
/// when the first one is done and has sent it: it follows and replaces
/// nothing once more.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_that_comes_second_does_not_join_again() {
    let (_s, _da, db, a, _mine) = late_device("second").await;
    let store = Arc::new(Slow::new(&db.store));
    let p2 = db.reopen_on(store.clone()).await;
    let b = db.reopen().await;
    let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *store.pause.lock().unwrap() = Some(Pause {
        what: "",
        reached: reached.clone(),
        go: go.clone(),
    });
    let p = p2.clone();
    let over = tokio::spawn(async move { p.sync().reanchor(SecretString::from(PW)).await });
    reached.notified().await;
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    let branch = async || db.store.get(Table::Meta, b"branch").await.unwrap();
    let first = branch().await;
    assert!(first.is_some());
    go.notify_one();
    assert_eq!(over.await.unwrap().unwrap().carried_over, 0);
    assert_eq!(branch().await, first);
    let mut want = items(&["from-a", "from-b"]);
    want.insert(("mine".into(), "b".into()));
    sync_all(&[&p2, &b, &a]).await;
    assert_eq!(content(&p2).await, want);
    assert_eq!(a.status().conflicts, 0);
}

/// The late device had changed its password, and the server lost that. Once
/// the first process has joined the others, a locked second one opens with
/// the password of the new branch, also without a connection, and no longer
/// with the one of the old branch.
#[tokio::test(flavor = "multi_thread")]
async fn a_locked_second_process_opens_with_the_password_of_the_new_branch() {
    let mut s = Server::start("lockedpw");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    s.own_backup();
    change_password(&b, PW, PW2).await;
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    a.devices().rename_this_device("first").await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    let p2 = db.client();
    p2.load().await.unwrap();
    let p3 = db.reopen_with(PW2).await.unwrap();
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    assert_eq!(b.password_changed_by().await.unwrap(), None);
    let want = content(&b).await;
    assert_eq!(want, items(&["one", "from-a", "from-b"]));
    // An open one follows with its next sync, before it compares its chain
    // with the server's.
    p3.sync().now().await.unwrap();
    assert_eq!(content(&p3).await, want);
    db.net.set(Fault::Offline);
    assert!(
        p2.unlock_with_password(SecretString::from(PW2))
            .await
            .is_err()
    );
    p2.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_eq!(content(&p2).await, want);
}

/// The late, removed device after a password change or a rotation as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_removed_after_new_keys_stays_readable() {
    for way in 0..4u8 {
        let mut s = Server::start(&format!("rmkeys{way}"));
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "one").await;
        let b = join(&db, &kit, "b").await;
        sync_all(&[&a, &b]).await;
        s.own_backup();
        add(&b, "only-b").await;
        b.sync().now().await.unwrap();
        s.own_restore();
        waits(&a).await;
        finish(&a, &["b"]).await.unwrap();
        add(&a, "from-a").await;
        a.sync().now().await.unwrap();
        let mut pw = PW;
        if way & 1 == 0 {
            change_password(&a, PW, PW2).await;
            pw = PW2;
        } else {
            rotate_keys(&a, pw_proof(PW)).await.unwrap();
            a.account().confirm_rotation_kit().await.unwrap();
        }
        if way & 2 != 0 {
            // B comes once before it is removed.
            let _ = b.sync().now().await;
        }
        drop(b);
        let list = a.devices().list().await.unwrap();
        let id = list.into_iter().find(|d| d.name == "b").unwrap().id;
        let stay = everyone(&a, Some(&id)).await.unwrap();
        a.devices()
            .revoke(id, WasUnlocked::No, stay, pw_proof(pw))
            .await
            .unwrap();
        let want = items(&["one", "only-b"]);
        for fault in [Fault::None, Fault::Offline, Fault::None] {
            db.net.set(fault);
            let mut ok = Vec::new();
            for p in [PW, PW2] {
                match db.reopen_with(p).await {
                    Ok(c) => ok.push(content(&c).await == want),
                    Err(e) => assert!(matches!(e, ClientError::WrongPassword { .. }), "{e:?}"),
                }
            }
            assert!(ok.contains(&true), "way {way} {fault:?}: {ok:?}");
        }
    }
}

/// Three processes of the late device: two join at the same time, the third
/// follows with a save, also after the keys were changed.
#[tokio::test(flavor = "multi_thread")]
async fn three_processes_follow_to_the_new_branch() {
    for rotate in [false, true] {
        let (_s, _da, db, a, mine) = late_device(if rotate { "three1" } else { "three0" }).await;
        let (b, p2, p3) = (db.reopen().await, db.reopen().await, db.reopen().await);
        let (x, y) = tokio::join!(
            b.sync().reanchor(SecretString::from(PW)),
            p2.sync().reanchor(SecretString::from(PW))
        );
        for r in [x, y] {
            r.unwrap();
        }
        a.sync().now().await.unwrap();
        if rotate {
            rotate_keys(&a, pw_proof(PW)).await.unwrap();
            a.account().confirm_rotation_kit().await.unwrap();
            b.sync().now().await.unwrap();
        }
        add(&p3, "from-p3").await;
        if rotate {
            // It needs the new keys to change what is there.
            p3.sync().now().await.unwrap();
        }
        set_password(&p3, &mine, "p3").await;
        let mut want = items(&["from-a", "from-b", "from-p3"]);
        want.insert(("mine".into(), "p3".into()));
        assert_eq!(content(&p3).await, want);
        drop(p3);
        let n = db.reopen().await;
        assert_eq!(content(&n).await, want);
        sync_all(&[&n, &a, &b, &p2]).await;
        for c in [&a, &b, &p2, &n] {
            assert_eq!(content(c).await, want);
        }
    }
}

/// The removed device let one in, that one another, and only the last one is
/// still active; the late device names the whole chain. A lone friend that
/// wrote commits is no exception.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_names_everyone_a_removed_one_let_in() {
    let mut s = Server::start("friends");
    let (da, db, dc, de, df) = (Dev::new(), Dev::new(), Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let stolen = join(&dc, &kit, "stolen").await;
    add(&a, "one").await;
    sync_all(&[&a, &b, &stolen]).await;
    s.own_backup();
    revoke(&b, "stolen").await;
    s.own_restore();
    waits(&a).await;
    let _ = stolen.sync().now().await;
    finish(&a, &["b"]).await.unwrap();
    stolen.sync().now().await.unwrap();
    let e1 = pair(&stolen, &de, "evil1").await;
    e1.sync().now().await.unwrap();
    let e2 = pair(&e1, &df, "evil2").await;
    add(&e2, "bait").await;
    e2.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    revoke(&a, "stolen").await;
    revoke(&a, "evil1").await;
    assert!(b.sync().now().await.is_err());
    let p = b.sync().reanchor_preview().await.unwrap();
    let block = ReanchorBlock::WrittenByRemoved {
        names: vec!["stolen".to_owned()],
        let_in: vec!["evil1".to_owned(), "evil2".to_owned()],
    };
    assert_eq!(p.block, Some(block));
    assert!(b.sync().reanchor(SecretString::from(PW)).await.is_err());
    assert_eq!(content(&*db.reopen().await).await, items(&["one"]));
}

/// A session that is open when it learns of its removal, then locked.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_late_device_that_was_removed_opens_again() {
    let (_s, _da, db, a, _mine) = late_device("openrm").await;
    add(&a, "a2").await;
    a.sync().now().await.unwrap();
    add(&a, "a3").await;
    a.sync().now().await.unwrap();
    let b = db.reopen().await;
    let mine = content(&b).await;
    let fork = b.sync().now().await.err();
    assert!(
        matches!(fork, Some(ClientError::ServerUntrusted { .. })),
        "{fork:?}"
    );
    revoke(&a, "b").await;
    assert!(b.sync().now().await.is_err());
    let p = b.sync().reanchor_preview().await.unwrap();
    assert_eq!(p.block, Some(ReanchorBlock::DeviceRemoved));
    b.lock().await.unwrap();
    let r = b.unlock_with_password(SecretString::from(PW)).await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(content(&b).await, mine);
}

/// As `a_removal_never_hides_commits_this_device_holds`, but A worked on
/// before it removed C.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_after_ordinary_work_never_hides_commits_this_device_holds() {
    for n in [1, 2, 3, 5] {
        let mut s = Server::start(&format!("cutwork{n}"));
        let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        let b = join(&db, &kit, "b").await;
        let c = join(&dc, &kit, "c").await;
        add(&a, "one").await;
        sync_all(&[&a, &b, &c]).await;
        s.own_backup();
        for i in 0..3 {
            add(&c, &format!("c{i}")).await;
            c.sync().now().await.unwrap();
        }
        b.sync().now().await.unwrap();
        s.own_restore();
        waits(&a).await;
        finish(&a, &["b", "c"]).await.unwrap();
        for i in 0..n {
            add(&a, &format!("a{i}")).await;
            a.sync().now().await.unwrap();
        }
        revoke(&a, "c").await;
        let want = items(&["one", "c0", "c1", "c2"]);
        assert!(b.sync().now().await.is_err());
        for fault in [Fault::None, Fault::Offline, Fault::None] {
            db.net.set(fault);
            assert_eq!(content(&*db.reopen().await).await, want, "{n} {fault:?}");
        }
        let b = db.reopen().await;
        b.sync().reanchor(SecretString::from(PW)).await.unwrap();
        sync_all(&[&b, &a]).await;
        assert!(content(&a).await.is_superset(&want), "{n}");
        assert_eq!(content(&a).await, content(&b).await);
    }
}

/// The backup is from before two rotations, and the
/// second one replaced the first, which was never ended. A device that has
/// followed brings both back; one that is behind goes on from its kept grant.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_rotation_comes_back_after_a_restore() {
    for confirmed in [false, true] {
        let mut s = Server::start("replaced");
        let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
        let (a, kit) = account(&da, &s).await;
        add(&a, "mail").await;
        a.sync().now().await.unwrap();
        let b = join(&db, &kit, "b").await;
        let c = join(&dc, &kit, "c").await;
        a.sync().now().await.unwrap();
        s.copy_backup();
        rotate_keys(&a, pw_proof(PW)).await.unwrap();
        for d in [&b, &c] {
            d.sync().now().await.unwrap();
        }
        let list = a.devices().list().await.unwrap();
        let gone = list.into_iter().find(|d| d.name == "c").unwrap().id;
        let stay = everyone(&a, Some(&gone)).await.unwrap();
        a.account().rotate_keys(stay, pw_proof(PW)).await.unwrap();
        if confirmed {
            a.account().confirm_rotation_kit().await.unwrap();
        }
        add(&a, "later").await;
        a.sync().now().await.unwrap();
        b.sync().now().await.unwrap();
        s.copy_restore();
        add(&b, "from b").await;
        for _ in 0..3 {
            let _ = a.sync().now().await;
            let _ = b.sync().now().await;
        }
        sync_all(&[&a, &b]).await;
        let want = items(&["mail", "later", "from b"]);
        assert_eq!(content(&a).await, want);
        assert_eq!(content(&b).await, want);
        assert!(c.sync().now().await.is_err());
    }
}
// ----------------------------- a device neither the server nor anyone knows --

const PW3: &str = "a third horse battery staple";

/// What happened between the backup and its return: the new phone N took the
/// place of the old one, A.
#[derive(Clone, Copy, Debug)]
struct NewPhone {
    /// N was paired; otherwise it signed in with the kit.
    paired: bool,
    /// The password was changed before N joined, to this one.
    before: Option<&'static str>,
    /// N changed it afterwards, to this one.
    after: Option<&'static str>,
    /// The removal of A changed the keys as well.
    rotated: bool,
    /// Another device signed in with the kit after N.
    tablet: bool,
    /// The server came back with a restore phase.
    phase: bool,
}

const PAIRED: NewPhone = NewPhone {
    paired: true,
    before: Some(PW2),
    after: Some(PW3),
    rotated: false,
    tablet: false,
    phase: true,
};

struct Phone {
    s: Server,
    dev: Dev,
    kit: EmergencyKit,
    pw: &'static str,
    want: BTreeSet<(String, String)>,
    /// A device from before the backup, if one was asked for.
    old: Option<Arc<RealClient>>,
}

async fn new_phone(name: &str, how: NewPhone, third: bool) -> Phone {
    let mut s = Server::start(name);
    let (da, dev) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    a.sync().now().await.unwrap();
    let mut old = None;
    if third {
        let c = join(&Dev::new(), &kit, "c").await;
        sync_all(&[&c, &a]).await;
        old = Some(c);
    }
    if how.phase {
        s.own_backup();
    } else {
        s.copy_backup();
    }
    let mut pw = PW;
    if let Some(to) = how.before {
        change_password(&a, pw, to).await;
        pw = to;
    }
    let n = if how.paired {
        pair_with(&a, &dev, "n", pw).await
    } else {
        try_join(&dev, &kit, "n", pw).await.unwrap()
    };
    for i in 0..3 {
        add(&n, &format!("n{i}")).await;
        n.sync().now().await.unwrap();
    }
    if how.tablet {
        try_join(&Dev::new(), &kit, "tablet", pw).await.unwrap();
        n.sync().now().await.unwrap();
    }
    if let Some(to) = how.after {
        change_password(&n, pw, to).await;
        pw = to;
    }
    let was = if how.rotated {
        WasUnlocked::Yes
    } else {
        WasUnlocked::No
    };
    revoke_with(&n, "a", was, pw).await;
    if how.rotated {
        n.account().confirm_rotation_kit().await.unwrap();
    }
    add(&n, "later").await;
    n.sync().now().await.unwrap();
    let want = content(&n).await;
    drop((a, n));
    if how.phase {
        s.own_restore();
    } else {
        s.copy_restore();
    }
    Phone {
        s,
        dev,
        kit,
        pw,
        want,
        old,
    }
}

impl Phone {
    async fn open(&self) -> Arc<RealClient> {
        self.dev.reopen_with(self.pw).await.unwrap()
    }
    /// N goes on alone: it ends the phase, syncs, and a new device gets
    /// everything from the server.
    async fn goes_on(&self, n: &Arc<RealClient>, phase: bool, what: &str) {
        if phase {
            let p = crate::phase(n).await;
            assert!(!missing(&p).contains(&"n"), "{what}");
            finish(n, &["tablet", "c"]).await.unwrap();
        }
        n.sync().now().await.unwrap();
        assert_eq!(n.status().trust, TrustState::Ok, "{what}");
        let list = n.devices().list().await.unwrap();
        assert!(list.iter().any(|d| d.name == "a" && d.revoked), "{what}");
        let fresh = pair_with(n, &Dev::new(), "fresh", self.pw).await;
        assert_eq!(content(&fresh).await, self.want, "{what}");
        assert_eq!(content(&*self.open().await).await, self.want, "{what}");
    }
}

/// N was paired and removed the old phone, with passwords changed in between
/// or with new keys. Its own `device_add` cannot go to the server alone,
/// because the envelope of its time is gone, and the removal needs commits the
/// server lacks. It proves the key it has in the entries and brings back
/// everything, without the user (ADR 0798).
async fn paired_phone(name: &str, how: NewPhone) {
    let p = new_phone(name, how, false).await;
    let n = p.open().await;
    if how.phase {
        waits(&n).await;
    }
    p.goes_on(&n, how.phase, name).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_brings_two_new_passwords_and_a_removal_back() {
    paired_phone("phtwice", PAIRED).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_brings_a_removal_back_without_a_phase() {
    let phase = false;
    paired_phone("phnophase", NewPhone { phase, ..PAIRED }).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_brings_new_keys_back() {
    let (after, rotated) = (None, true);
    let how = NewPhone {
        after,
        rotated,
        ..PAIRED
    };
    paired_phone("phrot", how).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_brings_a_tablet_back_that_used_the_kit() {
    let tablet = true;
    paired_phone("phtablet", NewPhone { tablet, ..PAIRED }).await;
}

/// Another device, C, was there before the backup and missed the new keys. N
/// brings them back and ends the phase; C loses nothing it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_with_new_keys_does_not_wait_for_an_old_device() {
    let how = NewPhone {
        after: None,
        rotated: true,
        ..PAIRED
    };
    let p = new_phone("phrotold", how, true).await;
    let n = p.open().await;
    waits(&n).await;
    let c = p.old.as_ref().unwrap();
    assert!(c.sync().now().await.is_err());
    p.goes_on(&n, true, "old device").await;
    assert_eq!(content(c).await, items(&["one"]));
}

/// The same, with the connection gone after every upload in turn. Nothing is
/// there in part, and the next start goes on.
async fn paired_phone_cut(restart: bool) {
    let mut cut = 1;
    loop {
        let how = NewPhone {
            after: None,
            rotated: true,
            ..PAIRED
        };
        let mut p = new_phone(&format!("phcut{restart}{cut}"), how, false).await;
        *p.dev.net.cut_in.lock().unwrap() = Some(cut);
        drop(p.open().await);
        let done = p.dev.net.cut_in.lock().unwrap().take().is_some();
        p.dev.net.set(Fault::None);
        if restart {
            // What the server had kept is gone.
            p.s.down();
            p.s.up();
        }
        let n = p.open().await;
        waits(&n).await;
        p.goes_on(&n, true, &format!("cut {cut}")).await;
        if done {
            break;
        }
        cut += 1;
    }
    assert!(cut > 6, "{cut}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_can_be_cut_at_every_upload() {
    paired_phone_cut(false).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_can_be_cut_at_every_upload_and_the_server_restarts() {
    paired_phone_cut(true).await;
}

/// N signed in with the kit and has a newer password than the backup. Nobody
/// vouches for it, so the server needs the password it knows: N says that it
/// has to be brought back, and the password of the backup does it. The newer
/// password stays the valid one.
async fn kit_phone(name: &str, how: NewPhone) {
    let how = NewPhone {
        paired: false,
        ..how
    };
    let p = new_phone(name, how, false).await;
    let n = p.open().await;
    waits(&n).await;
    let look = n.sync().reanchor_preview().await.unwrap();
    assert_eq!((look.needed, look.block), (true, None));
    let r = n.sync().reanchor(SecretString::from(p.pw)).await;
    assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
    assert_eq!(content(&n).await, p.want);
    n.sync().reanchor(SecretString::from(PW)).await.unwrap();
    p.goes_on(&n, how.phase, name).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kit_phone_with_a_newer_password_is_brought_back() {
    let after = None;
    kit_phone("kpbefore", NewPhone { after, ..PAIRED }).await;
    let before = None;
    kit_phone("kpafter", NewPhone { before, ..PAIRED }).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn a_kit_phone_is_brought_back_without_a_phase() {
    let phase = false;
    kit_phone("kpnophase", NewPhone { phase, ..PAIRED }).await;
}

/// With newer keys as well, N cannot open the password envelope of the
/// backup any more. It says so and stays readable; the kit and the password
/// of the backup still let a new device in (in a phase once it has ended).
#[tokio::test(flavor = "multi_thread")]
async fn a_kit_phone_with_newer_keys_says_that_it_cannot_come_back() {
    let how = NewPhone {
        paired: false,
        rotated: true,
        phase: false,
        ..PAIRED
    };
    let p = new_phone("kprot", how, false).await;
    let n = p.open().await;
    waits(&n).await;
    let look = n.sync().reanchor_preview().await.unwrap();
    assert_eq!(
        (look.needed, look.block),
        (true, Some(ReanchorBlock::KeysDiffer))
    );
    assert!(n.sync().reanchor(SecretString::from(PW)).await.is_err());
    let fresh = join(&Dev::new(), &p.kit, "fresh").await;
    add(&fresh, "imported").await;
    fresh.sync().now().await.unwrap();
    assert_eq!(content(&n).await, p.want);
    assert_eq!(content(&*p.open().await).await, p.want);
}

/// The last password is the text of the backup's: the unlock is enough for
/// the kit login, and its token brings commits and entries back.
#[tokio::test(flavor = "multi_thread")]
async fn a_kit_phone_with_the_old_password_again_comes_back_by_itself() {
    let how = NewPhone {
        paired: false,
        after: Some(PW),
        ..PAIRED
    };
    let p = new_phone("kpback", how, false).await;
    let n = p.open().await;
    waits(&n).await;
    p.goes_on(&n, true, "back").await;
    let after = Some(PW);
    paired_phone("pback", NewPhone { after, ..PAIRED }).await;
}

/// The enrolment token cannot ask for the server's head. N finds it with a
/// few uploads instead of sending the whole history again.
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_does_not_send_the_whole_history() {
    let mut s = Server::start("phhist");
    let (da, dn) = (Dev::new(), Dev::new());
    let (a, _kit) = account(&da, &s).await;
    for i in 0..40 {
        add(&a, &format!("old{i}")).await;
        a.sync().now().await.unwrap();
    }
    s.own_backup();
    change_password(&a, PW, PW2).await;
    let n = pair_with(&a, &dn, "n", PW2).await;
    add(&n, "new").await;
    n.sync().now().await.unwrap();
    change_password(&n, PW2, PW3).await;
    revoke_with(&n, "a", WasUnlocked::No, PW3).await;
    let want = content(&n).await;
    drop((a, n));
    s.own_restore();
    let before = dn.net.log.lock().unwrap().len();
    let n = dn.reopen_with(PW3).await.unwrap();
    waits(&n).await;
    let log = dn.net.log.lock().unwrap().split_off(before);
    let push = |l: &&String| l.starts_with("POST") && l.ends_with("/commits");
    let sent = log.iter().filter(push).count();
    assert!(sent < 30, "{sent}");
    finish(&n, &[]).await.unwrap();
    assert_eq!(content(&n).await, want);
}

/// Another device from before the backup ended the phase and wrote. N does
/// not wait then for something that cannot come: it says that the account has
/// forked and joins the others.
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_that_comes_too_late_joins_the_others() {
    too_late("phlate", 1).await;
}

/// The same after so many changes that the vaults there have gone past the
/// heads the removal names.
#[tokio::test(flavor = "multi_thread")]
async fn a_paired_phone_that_comes_much_too_late_joins_the_others() {
    too_late("phpast", 8).await;
}

async fn too_late(name: &str, wrote: usize) {
    let p = new_phone(name, PAIRED, true).await;
    let c = p.old.as_ref().unwrap();
    waits(c).await;
    finish(c, &["a"]).await.unwrap();
    let theirs: Vec<String> = (0..wrote).map(|i| format!("from-c{i}")).collect();
    for t in &theirs {
        add(c, t).await;
        c.sync().now().await.unwrap();
    }
    let n = p.open().await;
    assert_eq!(n.sync().now().await.err(), Some(CHAIN_FORK));
    let names = vec!["a".to_owned()];
    let look = n.sync().reanchor_preview().await.unwrap();
    assert_eq!(look.block, Some(ReanchorBlock::RemovedDevices { names }));
    revoke(c, "a").await;
    n.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&n, c]).await;
    let mut want = p.want.clone();
    want.extend(theirs.iter().map(|t| (t.clone(), t.clone())));
    assert_eq!(content(&n).await, want);
    assert_eq!(content(c).await, want);
    drop(join(&Dev::new(), &p.kit, "fresh").await);
}

const CHAIN_FORK: ClientError = ClientError::ServerUntrusted {
    reason: UntrustedReason::ChainFork,
};

/// The server drops the commits it kept right before the entries arrive. The
/// device sends them once more and does not call it a fork.
#[tokio::test(flavor = "multi_thread")]
async fn commits_the_server_dropped_are_sent_again() {
    let mut s = Server::start("dropped");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    drop(join(&Dev::new(), &kit, "x").await);
    let b = join(&db, &kit, "b").await;
    sync_all(&[&a, &b]).await;
    s.copy_backup();
    change_password(&b, PW, PW2).await;
    add(&b, "b1").await;
    b.sync().now().await.unwrap();
    revoke_with(&b, "x", WasUnlocked::No, PW2).await;
    drop(b);
    s.copy_restore();
    let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *db.net.pause.lock().unwrap() = Some(Pause {
        what: "/account/restore",
        reached: reached.clone(),
        go: go.clone(),
    });
    let before = db.net.count("/account/restore");
    let (b, ()) = tokio::join!(db.reopen_with(PW2), async {
        reached.notified().await;
        s.down();
        s.up();
        go.notify_one();
    });
    let b = b.unwrap();
    assert_eq!(b.status().trust, TrustState::Ok);
    b.sync().now().await.unwrap();
    assert!(db.net.count("/account/restore") >= before + 2);
    a.sync().now().await.unwrap();
    assert_eq!(content(&a).await, items(&["b1"]));
}

// ------------------------------------------- the known password, at random --

impl Server {
    fn own_backup_again(&self) {
        for n in ["key", "backup"] {
            let _ = std::fs::remove_file(self.path(n));
        }
        self.own_backup();
    }
}

fn wrong<T>(r: &ClientResult<T>) -> bool {
    matches!(r, Err(ClientError::WrongPassword { .. }))
}

/// Every password the user ever set, newest first: what a person tries.
struct Known(Vec<String>);

impl Known {
    /// A new process on the disk of `d`, and the password that opened it.
    async fn open(&self, d: &Dev) -> Result<(Arc<RealClient>, String), Vec<ClientError>> {
        let mut errs = Vec::new();
        for p in &self.0 {
            match d.reopen_with(p).await {
                Ok(c) => return Ok((c, p.clone())),
                Err(e) => errs.push(e),
            }
        }
        Err(errs)
    }
    async fn revoke(&self, c: &RealClient, name: &str, was: WasUnlocked) -> ClientResult<()> {
        let mut last = Err(ClientError::Locked);
        for p in &self.0 {
            let list = c.devices().list().await?;
            let Some(d) = list.into_iter().find(|d| d.name == name) else {
                return Err(ClientError::Locked);
            };
            let stay = everyone(c, Some(&d.id)).await?;
            last = c
                .devices()
                .revoke(d.id, was, stay, pw_proof(p))
                .await
                .map(drop);
            if !wrong(&last) {
                break;
            }
        }
        last
    }
    async fn change(&self, c: &RealClient, to: &str) -> ClientResult<()> {
        let mut last = Err(ClientError::Locked);
        for p in &self.0 {
            last = c
                .account()
                .change_password(p.as_str().into(), to.into())
                .await;
            if !wrong(&last) {
                break;
            }
        }
        last
    }
    async fn rotate(&self, c: &RealClient) -> ClientResult<()> {
        let mut last = Err(ClientError::Locked);
        for p in &self.0 {
            last = rotate_keys(c, pw_proof(p)).await.map(drop);
            if !wrong(&last) {
                break;
            }
        }
        last
    }
    async fn reanchor(&self, c: &RealClient) -> ClientResult<u32> {
        let mut last = Err(ClientError::Locked);
        for p in &self.0 {
            last = c
                .sync()
                .reanchor(p.as_str().into())
                .await
                .map(|r| r.carried_over);
            if !wrong(&last) {
                break;
            }
        }
        last
    }
    /// A new device, paired to `c`.
    async fn pair(
        &self,
        c: &Arc<RealClient>,
        d: &Dev,
        name: &str,
    ) -> ClientResult<Arc<RealClient>> {
        let mut last = Err(ClientError::Locked);
        for p in &self.0 {
            let offer = c.devices().start_pairing().await?;
            let b = d.client();
            let session = b
                .onboarding()
                .pair_as_new_device(offer.link.clone(), info(name))
                .await?;
            let (b2, id) = (b.clone(), session.id.clone());
            let joined =
                tokio::spawn(async move { b2.onboarding().confirm_pairing(id, true).await });
            let r = c
                .devices()
                .confirm_pairing(offer.id.clone(), true, pw_proof(p))
                .await;
            if let Err(e) = r {
                joined.abort();
                last = Err(e);
                if wrong(&last) {
                    continue;
                }
                return last;
            }
            return joined.await.unwrap().map(|_| b);
        }
        last
    }
}

async fn values_here(c: &RealClient) -> ClientResult<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for i in c.vault().list(ListFilter::default()).await? {
        let v = c.vault().get(i.id).await?;
        if let FieldValue::Hidden { handle } = &v.fields[0].value {
            out.insert(c.vault().reveal(handle.clone()).await?.expose().to_owned());
        }
    }
    for i in c.conflicts().list().await? {
        for k in i.conflicts {
            if let FieldValue::Hidden { handle } = &k.other {
                out.insert(c.vault().reveal(handle.clone()).await?.expose().to_owned());
            }
        }
    }
    Ok(out)
}

async fn end_phase_here(c: &RealClient) -> Option<ClientResult<SyncReport>> {
    let p = c.sync().restore_phase().await.ok()??;
    let ids = p.devices.iter().filter(|x| x.missing);
    let ids = ids.map(|x| x.device.id.clone()).collect();
    Some(c.sync().finish_restore(p.head_seq, ids).await)
}

struct Mine {
    d: Dev,
    name: String,
    c: Option<Arc<RealClient>>,
    gone: bool,
    export: bool,
}

async fn known_password_run(seed: u64, restores: bool) -> Result<(), String> {
    let mut s = Server::start(&format!("kpr{}{seed}", u8::from(restores)));
    let mut known = Known(vec![PW.to_owned()]);
    let first = Dev::new();
    let (a, kit) = account(&first, &s).await;
    let shared = [add(&a, "s0").await, add(&a, "s1").await];
    a.sync().now().await.unwrap();
    let mut devs = vec![Mine {
        d: first,
        name: "a".into(),
        c: Some(a),
        gone: false,
        export: false,
    }];
    for n in ["b", "c"] {
        let d = Dev::new();
        let c = join(&d, &kit, n).await;
        devs.push(Mine {
            d,
            name: n.into(),
            c: Some(c),
            gone: false,
            export: false,
        });
    }
    s.own_backup();
    let mut x = 0xD1B5_4A32_D192_ED03u64 ^ (seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 11) % n
    };
    let mut need: BTreeSet<String> = ["s0", "s1"].iter().map(|s| (*s).to_owned()).collect();
    let mut log: Vec<String> = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    for step in 0..45 {
        let i = rnd(devs.len() as u64) as usize;
        let act = rnd(32);
        let name = devs[i].name.clone();
        if devs[i].gone {
            continue;
        }
        // The app is opened if it is closed, sometimes without a connection.
        if devs[i].c.is_none() {
            let offline = rnd(3) == 0;
            devs[i]
                .d
                .net
                .set(if offline { Fault::Offline } else { Fault::None });
            match known.open(&devs[i].d).await {
                Ok((c, p)) => {
                    log.push(format!("{step} {name} opens offline={offline} with {p:?}"));
                    // The newest password was typed here: older ones are dead.
                    if !restores && p == known.0[0] {
                        for old in known.0[1..].iter().filter(|o| **o != p) {
                            devs[i].d.net.set(Fault::Offline);
                            if devs[i].d.reopen_with(old).await.is_ok() {
                                bad.push(format!("{step} {name} still opens with {old:?}"));
                            }
                        }
                    }
                    devs[i].c = Some(c);
                }
                Err(e) => {
                    bad.push(format!("{step} LOCKED OUT {name} offline={offline} {e:?}"));
                    break;
                }
            }
        }
        // Mostly there is a connection.
        let offline = rnd(5) == 0;
        devs[i]
            .d
            .net
            .set(if offline { Fault::Offline } else { Fault::None });
        let c = devs[i].c.clone().unwrap();
        if restores && !offline && rnd(4) == 0 {
            // Somebody looks after the restored server.
            if let Some(r) = end_phase_here(&c).await {
                log.push(format!("{step} {name} finish {r:?}"));
            }
            if c.sync().reanchor_preview().await.is_ok_and(|p| p.needed) {
                log.push(format!(
                    "{step} {name} joins {:?}",
                    known.reanchor(&c).await
                ));
            }
        }
        let note = match act {
            0..=4 => {
                let n = format!("i{step}");
                match c.vault().create(login(&n, &n)).await {
                    Ok(_) => {
                        need.insert(n);
                        "add".into()
                    }
                    Err(e) => format!("add {e:?}"),
                }
            }
            5..=8 => {
                let id = &shared[rnd(2) as usize];
                let v = match c.vault().get(id.clone()).await {
                    Ok(v) => v,
                    Err(e) => {
                        bad.push(format!("{step} {name} get {e:?}"));
                        break;
                    }
                };
                let FieldValue::Hidden { handle } = &v.fields[0].value else {
                    panic!()
                };
                let was = c.vault().reveal(handle.clone()).await.unwrap();
                let n = format!("e{step}");
                let mut dr = login(&v.summary.name, &n);
                dr.fields[0].field_id = Some(v.fields[0].field_id.clone());
                match c.vault().update(id.clone(), v.revision, dr).await {
                    Ok(_) => {
                        need.remove(was.expose());
                        let t = format!("edit {} {} -> {n}", v.summary.name, was.expose());
                        need.insert(n);
                        t
                    }
                    Err(e) => format!("edit {e:?}"),
                }
            }
            9..=13 => format!("sync {:?}", c.sync().now().await),
            14..=18 => {
                devs[i].c = None;
                "closed".into()
            }
            19..=22 => {
                let to = match rnd(4) {
                    0 => known.0[0].clone(),
                    _ => format!("the password of step {step}"),
                };
                let r = known.change(&c, &to).await;
                // Also after an unclear end the user remembers both.
                if r.is_ok() {
                    known.0.retain(|p| *p != to);
                    known.0.insert(0, to.clone());
                } else if !known.0.contains(&to) {
                    known.0.push(to.clone());
                }
                format!("PASSWORD {to:?} {r:?}")
            }
            23..=25 => {
                let cut = rnd(4);
                match cut {
                    1 => devs[i].d.slots.1.store(true, SeqCst),
                    2 => *devs[i].d.net.cut_after.lock().unwrap() = Some("/account/rekey"),
                    3 => *devs[i].d.net.cut_in.lock().unwrap() = Some(1 + rnd(2) as usize),
                    _ => {}
                }
                let r = known.rotate(&c).await;
                devs[i].d.slots.1.store(false, SeqCst);
                *devs[i].d.net.cut_after.lock().unwrap() = None;
                *devs[i].d.net.cut_in.lock().unwrap() = None;
                let mut t = format!("ROTATE cut={cut} {r:?}");
                if cut > 0 {
                    devs[i].c = None;
                    t += " and closed";
                } else if rnd(3) > 0 {
                    let r = c.account().confirm_rotation_kit().await.map(drop);
                    t += &format!(" confirmed {r:?}");
                }
                t
            }
            26 => format!(
                "confirm {:?}",
                c.account().confirm_rotation_kit().await.map(drop)
            ),
            27 | 28 => {
                let left = devs.iter().filter(|d| !d.gone).count();
                let e = rnd(devs.len() as u64) as usize;
                if e == i || devs[e].gone || left < 3 {
                    continue;
                }
                let was = if rnd(2) == 0 {
                    WasUnlocked::Yes
                } else {
                    WasUnlocked::No
                };
                let r = known.revoke(&c, &devs[e].name, was).await;
                let mut there = r.is_ok();
                if !there && let Ok(l) = c.devices().list().await {
                    there = l.iter().any(|d| d.name == devs[e].name && d.revoked);
                }
                devs[e].gone = there;
                format!("REVOKE {} {was:?} {r:?}", devs[e].name)
            }
            29 | 30 if devs.len() < 7 => {
                let d = Dev::new();
                let n = format!("n{step}");
                let r = known.pair(&c, &d, &n).await;
                let t = format!("PAIR {n} {:?}", r.as_ref().map(drop));
                if let Ok(new) = r {
                    if !restores {
                        let y = new.sync().now().await;
                        // Everything the server has: what the old one sees after its sync.
                        let z = c.sync().now().await;
                        let (v, w) = (values_here(&new).await, values_here(&c).await);
                        let _ = new.sync().now().await;
                        if y.is_ok() && z.is_ok() {
                            let v2 = values_here(&new).await;
                            if v2 != w {
                                bad.push(format!(
                                    "{step} {n} does not see everything: {v:?} {v2:?} != {w:?}"
                                ));
                            }
                        } else {
                            log.push(format!("{step} after pairing {y:?} {z:?}"));
                        }
                    }
                    devs.push(Mine {
                        d,
                        name: n,
                        c: Some(new),
                        gone: false,
                        export: false,
                    });
                }
                t
            }
            31 if restores => {
                if rnd(3) == 0 {
                    s.own_backup_again();
                    "BACKUP".into()
                } else {
                    s.own_restore();
                    "RESTORE".into()
                }
            }
            _ => continue,
        };
        log.push(format!("{step} {name} offline={offline} {note}"));
    }
    // The user puts things in order.
    let mut last = Vec::new();
    if bad.is_empty() {
        for m in &mut devs {
            m.d.net.set(Fault::None);
            if m.c.is_none() && !m.gone {
                match known.open(&m.d).await {
                    Ok((c, _)) => m.c = Some(c),
                    Err(e) => bad.push(format!("LOCKED OUT {} {e:?}", m.name)),
                }
            }
        }
        for round in 0..8 {
            last.clear();
            for i in 0..devs.len() {
                if devs[i].gone || devs[i].export {
                    continue;
                }
                let Some(c) = devs[i].c.clone() else { continue };
                let n = devs[i].name.clone();
                if round > 0
                    && restores
                    && let Some(r) = end_phase_here(&c).await
                {
                    last.push(format!("{n} finish {r:?}"));
                }
                let r = c.sync().now().await;
                last.push(format!("{n} {r:?}"));
                if round == 0 {
                    continue;
                }
                if r.is_ok() {
                    if let Ok(Some(_)) = c.account().rotation_state().await {
                        last.push(format!(
                            "{n} ends rotation {:?}",
                            c.account().confirm_rotation_kit().await.map(drop)
                        ));
                    }
                    continue;
                }
                if !restores {
                    if let Err(ClientError::InvalidState { .. }) = r {
                        // "lock and unlock here to go on"
                        match known.open(&devs[i].d).await {
                            Ok((c, _)) => devs[i].c = Some(c),
                            Err(e) => bad.push(format!("LOCKED OUT {n} {e:?}")),
                        }
                    }
                    continue;
                }
                let p = c.sync().reanchor_preview().await;
                last.push(format!("{n} {p:?}"));
                let Ok(p) = p else { continue };
                match p.block {
                    Some(ReanchorBlock::RemovedDevices { names }) => {
                        for (j, m) in devs.iter().enumerate() {
                            let Some(o) = m.c.clone().filter(|_| j != i && !m.gone) else {
                                continue;
                            };
                            if o.sync().now().await.is_ok() {
                                for g in &names {
                                    let r = known.revoke(&o, g, WasUnlocked::No).await;
                                    last.push(format!("{} revokes {g} {r:?}", m.name));
                                }
                                break;
                            }
                        }
                    }
                    Some(b) if round > 5 => {
                        log.push(format!("{n} EXPORT ONLY {b:?}"));
                        devs[i].export = true;
                    }
                    Some(_) => {}
                    None if p.needed => {
                        last.push(format!("{n} joins {:?}", known.reanchor(&c).await))
                    }
                    None => {}
                }
            }
        }
    }
    let (mut have, mut warned) = (BTreeSet::new(), BTreeSet::new());
    let mut good: Vec<usize> = Vec::new();
    for (i, m) in devs.iter_mut().enumerate() {
        if !bad.is_empty() {
            break;
        }
        let c = match known.open(&m.d).await {
            Ok((c, _)) => c,
            Err(e) if m.gone && e.contains(&ClientError::DeviceRevoked) => continue,
            Err(e) => {
                bad.push(format!("LOCKED OUT {} gone={} {e:?}", m.name, m.gone));
                continue;
            }
        };
        let v = values_here(&c)
            .await
            .map_err(|e| format!("{seed} {i} {e:?} {log:#?}"))?;
        let trust = c.status().trust;
        if restores && trust == TrustState::GrantRejected {
            log.push(format!("{} EXPORT ONLY no grant", m.name));
            m.export = true;
        }
        let ok = trust == TrustState::Ok && c.sync().now().await.is_ok();
        if !m.gone && !m.export && !ok {
            bad.push(format!(
                "{} never comes back: {:?} {:?}",
                m.name,
                c.status(),
                c.sync().now().await
            ));
        }
        if ok && !m.gone {
            have.extend(v);
            good.push(i);
        } else {
            warned.extend(v);
        }
        m.c = Some(c);
    }
    if bad.is_empty() {
        for n in need.iter().filter(|n| !have.contains(*n)) {
            if warned.contains(n) {
                log.push(format!("only on a device that warns: {n}"));
            } else {
                bad.push(format!("LOST {n}"));
            }
        }
        // Somebody new can join, paired and with the kit.
        if let Some(i) = good.first() {
            let c = devs[*i].c.clone().unwrap();
            let want = values_here(&c).await;
            let d = Dev::new();
            let mut opened = None;
            match known.pair(&c, &d, "fresh").await {
                Ok(n) => {
                    let y = n.sync().now().await;
                    let v = values_here(&n).await;
                    if y.is_err() || v != want {
                        bad.push(format!("PAIRED DEVICE {y:?} {v:?} want {want:?}"));
                    }
                }
                Err(e) => bad.push(format!("NO PAIRING {e:?}")),
            }
            for p in &known.0 {
                if let Ok(k) = c.account().emergency_kit(pw_proof(p)).await {
                    let d = Dev::new();
                    match try_join(&d, &k, "kit", p).await {
                        Ok(n) => opened = Some((n.sync().now().await, values_here(&n).await)),
                        Err(e) => bad.push(format!("KIT {e:?}")),
                    }
                    break;
                }
            }
            match opened {
                Some((Ok(_), v)) if v == want => {}
                o => bad.push(format!("KIT DEVICE {o:?} want {want:?}")),
            }
        } else {
            bad.push("no device in use any more".into());
        }
    }
    let state: Vec<_> = devs.iter().map(|m| (&m.name, m.gone, m.export)).collect();
    if bad.is_empty() {
        eprintln!("seed {seed} restores={restores} fine {state:?}");
        for l in log
            .iter()
            .filter(|l| l.contains("only on") || l.contains("EXPORT"))
        {
            eprintln!("seed {seed}   {l}");
        }
        return Ok(());
    }
    Err(format!(
        "seed {seed} restores={restores} {bad:#?}\n{state:?}\n{log:#?}\n{last:#?}"
    ))
}

macro_rules! known_password_seeds {
    ($($n:ident $f:expr, $r:expr;)*) => {$(
        #[tokio::test(flavor = "multi_thread")]
        async fn $n() {
            let base: u64 = std::env::var("PR_SEED_BASE").map_or(0, |b| b.parse().unwrap());
            let per: u64 = std::env::var("PR_SEEDS").map_or(1, |b| b.parse().unwrap());
            let mut bad = Vec::new();
            for seed in 0..per {
                if let Err(e) = known_password_run(base + $f * per + seed, $r).await {
                    bad.push(e);
                }
            }
            assert!(bad.is_empty(), "{}", bad.join("\n=====\n"));
        }
    )*};
}
known_password_seeds! {
    known_password_at_random_0 0, false;
    known_password_at_random_1 1, false;
    known_password_at_random_2 2, false;
    known_password_at_random_3 3, false;
    known_password_at_random_restored_0 0, true;
    known_password_at_random_restored_1 1, true;
    known_password_at_random_restored_2 2, true;
    known_password_at_random_restored_3 3, true;
}

// ------------------- what a device has verified (ADR 0828) beside the rest --

/// The rows of the marks: which commits this device has verified.
const MARK: &[u8] = b"vault-verified/";

impl Dev {
    async fn marks(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.store.scan(Table::Meta, MARK).await.unwrap()
    }

    /// Opens two copies of this disk without a server, one of them without
    /// its marks, so that it checks everything. Both have to show the same.
    async fn a_mark_changes_nothing(&self, pw: &str, what: &str) {
        assert!(!self.marks().await.is_empty(), "{what}: no mark");
        let mut seen = Vec::new();
        for marks in [true, false] {
            let copy = Dev::new();
            for table in Table::ALL {
                let rows = self.store.scan(table, &[]).await.unwrap();
                let rows = rows
                    .into_iter()
                    .filter(|(k, _)| marks || !k.starts_with(MARK));
                let put = |(key, value)| StoreOp::Put { table, key, value };
                copy.store.commit(rows.map(put).collect()).await.unwrap();
            }
            *copy.slots.0.lock().unwrap() = self.slots.0.lock().unwrap().clone();
            copy.net.set(Fault::Offline);
            let c = copy.reopen_with(pw).await.unwrap();
            let s = c.status();
            seen.push((content(&c).await, s.trust, s.pending_writes, s.conflicts));
        }
        assert_eq!(seen[0], seen[1], "{what}");
    }

    async fn put_marks(&self, marks: &[(Vec<u8>, Vec<u8>)]) {
        let table = Table::Meta;
        let rows = marks.iter().cloned();
        let ops = rows.map(|(key, value)| StoreOp::Put { table, key, value });
        self.store.commit(ops.collect()).await.unwrap();
    }
}

/// The mark of the old branch is still there, or a slower process writes it
/// again, when the device has joined the others; then the keys are changed.
/// Each time the vault is what a full check of the pages gives, for the
/// process that did it, one that was open beside it, and a new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_mark_does_not_outlive_a_branch_or_new_keys() {
    let (_s, da, db, a, _mine) = late_device("marks").await;
    drop(db.reopen().await);
    let old_branch = db.marks().await;
    assert!(!old_branch.is_empty());
    let (b, p2) = (db.reopen().await, db.reopen().await);
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    p2.take_from_disk().await.unwrap();
    let want = content(&b).await;
    assert_eq!(content(&p2).await, want);
    db.put_marks(&old_branch).await;
    db.a_mark_changes_nothing(PW, "the mark of the old branch")
        .await;
    let n = db.reopen().await;
    assert_eq!(content(&n).await, want);
    assert_ne!(db.marks().await, old_branch, "the unlock makes its own");
    db.a_mark_changes_nothing(PW, "the new branch").await;

    sync_all(&[&b, &a]).await;
    drop(db.reopen().await);
    let old_keys = db.marks().await;
    rotate_keys(&b, pw_proof(PW)).await.unwrap();
    b.account().confirm_rotation_kit().await.unwrap();
    db.put_marks(&old_keys).await;
    db.a_mark_changes_nothing(PW, "the mark of the old keys")
        .await;
    p2.take_from_disk().await.unwrap();
    assert!(p2.needs_unlock_for_new_keys().await.unwrap());
    p2.lock().await.unwrap();
    p2.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    assert_ne!(db.marks().await, old_keys, "the unlock makes its own");
    sync_all(&[&a, &p2]).await;
    for c in [&a, &p2, &da.reopen().await, &db.reopen().await] {
        assert_eq!(content(c).await, want);
    }
    db.a_mark_changes_nothing(PW, "the new keys").await;
    da.a_mark_changes_nothing(PW, "the new keys elsewhere")
        .await;
}

/// The server comes back from a backup, and the devices bring everything
/// back without another branch: the marks go on, with nothing hidden.
#[tokio::test(flavor = "multi_thread")]
async fn a_mark_goes_on_after_a_restore() {
    let mut s = Server::start("markrest");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    add(&a, "one").await;
    let b = join(&db, &kit, "b").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    add(&a, "two").await;
    sync_all(&[&a, &b]).await;
    drop((a, b));
    let (a, b) = (da.reopen().await, db.reopen().await);
    s.own_restore();
    add(&b, "three").await;
    let _ = a.sync().now().await;
    let _ = b.sync().now().await;
    if a.sync().restore_phase().await.unwrap().is_some() {
        finish(&a, &[]).await.unwrap();
    }
    sync_all(&[&a, &b]).await;
    for d in [&da, &db] {
        d.a_mark_changes_nothing(PW, "after the restore").await;
        let want = items(&["one", "two", "three"]);
        assert_eq!(content(&*d.reopen().await).await, want);
        d.a_mark_changes_nothing(PW, "after an unlock").await;
    }
}

/// Somebody knows the password: a new one and new keys right after it (ADR
/// 0830). The kit login follows both (ADR 0818), before the new kit is
/// confirmed as well, also after a restore in between; a process that was
/// open beside it learns that it needs the password.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_password_and_new_keys_at_once() {
    for restored in [false, true] {
        let mut s = Server::start(if restored { "known1" } else { "known0" });
        let d = Dev::new();
        let (a, old) = account(&d, &s).await;
        add(&a, "mail").await;
        sync_all(&[&a]).await;
        s.own_backup();
        let (a, p2) = (d.reopen().await, d.reopen().await);
        a.change_known_password(PW.into(), PW2.into())
            .await
            .unwrap();
        assert!(a.new_keys_due().await.unwrap());
        if restored {
            s.own_restore();
            let _ = a.sync().now().await;
            if a.sync().restore_phase().await.unwrap().is_some() {
                finish(&a, &[]).await.unwrap();
            }
            assert!(a.new_keys_due().await.unwrap());
        }
        rotate_keys(&a, pw_proof(PW2)).await.unwrap();
        assert!(!a.new_keys_due().await.unwrap());
        let new = a.account().emergency_kit(pw_proof(PW2)).await.unwrap();
        for confirmed in [false, true] {
            if confirmed {
                a.account().confirm_rotation_kit().await.unwrap();
            }
            let n = try_join(&Dev::new(), &new, "new", PW2).await.unwrap();
            assert_eq!(content(&n).await, items(&["mail"]));
            for (kit, pw) in [(&new, PW), (&old, PW), (&old, PW2)] {
                assert!(try_join(&Dev::new(), kit, "no", pw).await.is_err());
            }
        }
        p2.take_from_disk().await.unwrap();
        assert!(p2.needs_unlock_for_new_keys().await.unwrap());
        assert!(!p2.new_keys_due().await.unwrap());
        p2.lock().await.unwrap();
        p2.unlock_with_password(PW2.into()).await.unwrap();
        sync_all(&[&p2, &a]).await;
        assert_eq!(content(&p2).await, items(&["mail"]));
        d.a_mark_changes_nothing(PW2, "new keys at once").await;
        assert!(d.reopen_with(PW).await.is_err());
        // The kit is shown again from what this device knows.
        d.net.set(Fault::Offline);
        let c = d.reopen_with(PW2).await.unwrap();
        c.account().emergency_kit(pw_proof(PW2)).await.unwrap();
    }
}

/// Another device changed the password and the keys, and this one hears of it
/// only while the user changes a password that somebody knows. The reminder
/// counts from the keys the account has then.
#[tokio::test(flavor = "multi_thread")]
async fn the_reminder_for_new_keys_knows_a_renewal_elsewhere() {
    const PW3: &str = "third horse battery staple";
    let s = Server::start("dueelse");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    sync_all(&[&a, &b]).await;
    change_password(&a, PW, PW2).await;
    rotate_keys(&a, pw_proof(PW2)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    b.change_known_password(PW2.into(), PW3.into())
        .await
        .unwrap();
    assert!(b.new_keys_due().await.unwrap());
    drop(b);
    let b = db.reopen_with(PW3).await.unwrap();
    assert!(b.new_keys_due().await.unwrap());
}

// ------------------- a line the others gave up and new keys (ADR 0838) --

/// What the others did after they had gone on without B.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Since {
    NewKeys,
    Removal,
    RemovalAndNewKeys,
}

/// B and C have each saved something of their own, the backup came back, and
/// A went on without them: with an item of its own, and with an entry that
/// names the heads of its line. B has heard of that entry. `kit` is the
/// present one, `first_kit` that of the backup.
struct GivenUp {
    /// What B and C say once A is back.
    fork: ClientError,
    s: Server,
    da: Dev,
    db: Dev,
    a: Arc<RealClient>,
    b: Arc<RealClient>,
    c: Arc<RealClient>,
    kit: EmergencyKit,
    first_kit: EmergencyKit,
}

/// The commits a device has sent.
fn sent(d: &Dev) -> usize {
    let log = d.net.log.lock().unwrap();
    let push = |l: &&String| l.starts_with("POST ") && l.ends_with("/commits");
    log.iter().filter(push).count()
}

async fn given_up(name: &str, since: Since) -> GivenUp {
    let mut s = Server::start(name);
    let (da, db) = (Dev::new(), Dev::new());
    let (a, first_kit) = account(&da, &s).await;
    let mut kit = first_kit.clone();
    let b = join(&db, &kit, "b").await;
    let c = join(&Dev::new(), &kit, "c").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b, &c]).await;
    s.own_backup();
    // Each one after a restore of its own, so that none of them has the other's.
    add(&c, "from-c").await;
    c.sync().now().await.unwrap();
    s.own_restore();
    add(&b, "from-b").await;
    assert_eq!(b.sync().now().await.err(), Some(chain_restoring()));
    finish(&b, &["a", "c", "old-phone"]).await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "c", "old-phone"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    match since {
        Since::NewKeys => {
            rotate_keys(&a, pw_proof(PW)).await.unwrap();
            kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
            a.account().confirm_rotation_kit().await.unwrap();
        }
        Since::Removal => revoke(&a, "old-phone").await,
        Since::RemovalAndNewKeys => {
            revoke_with(&a, "old-phone", WasUnlocked::Yes, PW).await;
            kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
            a.account().confirm_rotation_kit().await.unwrap();
        }
    }
    a.sync().now().await.unwrap();
    // A chain that ends a device before commits they hold they do not take.
    let fork = ClientError::ServerUntrusted {
        reason: match since {
            Since::NewKeys => UntrustedReason::CommitFork,
            _ => UntrustedReason::CommitAfterRevoke,
        },
    };
    for late in [&b, &c] {
        assert_eq!(late.sync().now().await.err().as_ref(), Some(&fork));
    }
    GivenUp {
        fork,
        s,
        da,
        db,
        a,
        b,
        c,
        kit,
        first_kit,
    }
}

fn chain_restoring() -> ClientError {
    ClientError::Server {
        code: "Restoring".to_owned(),
    }
}

impl GivenUp {
    /// The backup comes back once more, and the devices A had gone on without
    /// are there first. They wait and send nothing; A brings the account back.
    async fn once_more(&mut self) {
        self.s.own_restore();
        let before = sent(&self.db);
        for _ in 0..2 {
            waits(&self.b).await;
            waits(&self.c).await;
        }
        assert_eq!(sent(&self.db), before);
        // It does not ask for itself; A is the one to unlock.
        let p = phase(&self.b).await;
        assert!(missing(&p).contains(&"a") && !missing(&p).contains(&"b"));
        self.b = self.db.reopen().await;
        waits(&self.b).await;
        assert_eq!(sent(&self.db), before);
        let _ = self.a.sync().now().await;
        for late in [&self.b, &self.c] {
            assert_eq!(late.sync().now().await.err().as_ref(), Some(&self.fork));
        }
    }

    /// The user ends the phase at A, B and C join, and every device has
    /// everything. The kit shown last opens the account for a new one.
    async fn all_there(self, mut want: BTreeSet<(String, String)>) {
        let lost = ["b", "c", "old-phone"];
        finish(&self.a, &lost).await.unwrap();
        self.a.sync().now().await.unwrap();
        for (late, mine) in [(&self.b, "from-b"), (&self.c, "from-c")] {
            let p = late.sync().reanchor_preview().await.unwrap();
            assert_eq!((p.needed, p.block), (true, None));
            let r = late.sync().reanchor(SecretString::from(PW)).await.unwrap();
            assert_eq!(r.carried_over, 1);
            want.extend(items(&[mine]));
        }
        sync_all(&[&self.a, &self.b, &self.c]).await;
        let new = join(&Dev::new(), &self.kit, "new").await;
        new.sync().now().await.unwrap();
        let again = self.da.reopen().await;
        again.sync().now().await.unwrap();
        for c in [&self.a, &self.b, &self.c, &new, &again] {
            assert_eq!(content(c).await, want);
            assert_eq!(c.status().conflicts, 0);
        }
    }
}

/// The same backup comes back again and again, and the devices the others had
/// gone on without are always there first. Their commits must not take the
/// place of those the new keys are built on: nobody could ever put these back
/// then, and no device and no kit would open the account any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_sends_nothing_after_new_keys() {
    let mut g = given_up("givenkeys", Since::NewKeys).await;
    for _ in 0..3 {
        g.once_more().await;
    }
    g.all_there(items(&["one", "from-a"])).await;
}

/// The same with a removal in the place of new keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_sends_nothing_after_a_removal() {
    let mut g = given_up("givenrm", Since::Removal).await;
    for _ in 0..2 {
        g.once_more().await;
    }
    g.all_there(items(&["one", "from-a"])).await;
}

/// A removal with new keys. B and C do not even take the chain over, and
/// have other keys afterwards: they cannot join, but keep what they have, and
/// the account stays open.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_sends_nothing_after_a_removal_with_new_keys() {
    let mut g = given_up("givenrmkeys", Since::RemovalAndNewKeys).await;
    for _ in 0..2 {
        g.once_more().await;
    }
    finish(&g.a, &["b", "c"]).await.unwrap();
    for (late, mine) in [(&g.b, "from-b"), (&g.c, "from-c")] {
        let p = late.sync().reanchor_preview().await.unwrap();
        assert_eq!((p.needed, p.block), (true, Some(ReanchorBlock::KeysDiffer)));
        assert_eq!(content(late).await, items(&["one", mine]));
    }
    let kit = g.a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    assert_eq!(kit.link.expose(), g.kit.link.expose());
    let new = join(&Dev::new(), &kit, "new").await;
    sync_all(&[&g.a, &new]).await;
    assert_eq!(content(&new).await, items(&["one", "from-a"]));
}

/// A does not come back, and the user at B says so. Then what B has counts:
/// it goes to the server, and B is a device like any other again.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_counts_once_the_user_says_so() {
    let mut g = given_up("givenback", Since::RemovalAndNewKeys).await;
    g.s.own_restore();
    waits(&g.b).await;
    waits(&g.b).await;
    finish(&g.b, &["a", "c", "old-phone"]).await.unwrap();
    add(&g.b, "later").await;
    sync_all(&[&g.b]).await;
    let kit = g.b.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let new = join(&Dev::new(), &kit, "new").await;
    assert_eq!(content(&new).await, items(&["one", "from-b", "later"]));
    // It is no line anybody gave up any more: the next restore finds B ready.
    g.s.own_restore();
    let before = sent(&g.db);
    waits(&g.b).await;
    assert!(sent(&g.db) > before);
}

/// An older and a newer backup come back in turn. The newer one has the new
/// keys already.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_sends_nothing_to_an_older_or_a_newer_backup() {
    let mut g = given_up("giventurn", Since::NewKeys).await;
    let (now, old, new) = (g.s.path("backup"), g.s.path("old"), g.s.path("new"));
    std::fs::rename(&now, &old).unwrap();
    let (data, key) = (g.s.path("data"), g.s.path("key"));
    let args = ["backup", "--data", &data, "--key", &key, "--out", &new];
    g.s.tool(&args);
    add(&g.a, "later").await;
    g.a.sync().now().await.unwrap();
    for from in [&old, &new, &old] {
        std::fs::copy(from, &now).unwrap();
        if from == &old {
            g.once_more().await;
            continue;
        }
        g.s.own_restore();
        let before = sent(&g.db);
        for late in [&g.b, &g.c] {
            assert_eq!(late.sync().now().await.err().as_ref(), Some(&g.fork));
        }
        assert_eq!(sent(&g.db), before);
        waits(&g.a).await;
    }
    g.all_there(items(&["one", "from-a", "later"])).await;
}

/// A brings the new keys back, and its connection goes after every single
/// upload. B is there in between each time, also in a new process, and still
/// sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_waits_whenever_the_other_one_is_cut_off() {
    let mut g = given_up("givencut", Since::NewKeys).await;
    let mut cut = 1;
    loop {
        g.s.own_restore();
        let before = sent(&g.db);
        waits(&g.b).await;
        *g.da.net.cut_in.lock().unwrap() = Some(cut);
        let _ = g.a.sync().now().await;
        let done = g.da.net.cut_in.lock().unwrap().take().is_some();
        g.da.net.set(Fault::Offline);
        assert!(g.b.sync().now().await.is_err());
        g.b = g.db.reopen().await;
        assert!(g.b.sync().now().await.is_err());
        assert_eq!(sent(&g.db), before, "cut {cut}");
        g.da.net.set(Fault::None);
        waits(&g.a).await;
        if done {
            break;
        }
        cut += 1;
    }
    assert!(cut > 3, "{cut}");
    g.all_there(items(&["one", "from-a"])).await;
}

/// B saved something and was not opened again until the same backup had come
/// back twice. It knows nothing of the new keys, so it brings its change back
/// like any other device, and A cannot take the server's side: it has other
/// keys. A stays readable and shows no kit that would open nothing; the
/// account goes on at B. If the user wants the side of A, the backup comes
/// back once more, and A is opened first.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_never_heard_of_the_new_keys_comes_first() {
    let mut s = Server::start("unaware");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, old_kit) = account(&da, &s).await;
    let b = join(&db, &old_kit, "b").await;
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    rotate_keys(&a, pw_proof(PW)).await.unwrap();
    let kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    a.sync().now().await.unwrap();

    s.own_restore();
    waits(&b).await;
    assert_eq!(a.sync().now().await.err(), Some(CHAIN_FORK));
    let p = a.sync().reanchor_preview().await.unwrap();
    assert_eq!((p.needed, p.block), (true, Some(ReanchorBlock::KeysDiffer)));
    let refused = a.account().emergency_kit(pw_proof(PW)).await.err();
    let refused = refused.expect("a kit that opens nothing");
    let text = pr_client::real::message_of(&refused).map(|m| m.id);
    assert_eq!(text.as_deref(), Some("kit-not-yet"));
    assert_eq!(
        content(&*da.reopen().await).await,
        items(&["one", "from-a"])
    );
    // Nobody is locked out: B goes on, with a kit that works.
    finish(&b, &["a"]).await.unwrap();
    let theirs = b.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let new = join(&Dev::new(), &theirs, "new").await;
    assert_eq!(content(&new).await, items(&["one", "from-b"]));

    s.own_restore();
    waits(&a).await;
    finish(&a, &["b"]).await.unwrap();
    a.sync().now().await.unwrap();
    let again = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    assert_eq!(again.link.expose(), kit.link.expose());
    let new = join(&Dev::new(), &kit, "new").await;
    assert_eq!(content(&new).await, items(&["one", "from-a"]));
    // The grant of B went with the backup: it says so and can be exported.
    assert!(b.sync().now().await.is_err());
    assert_eq!(content(&b).await, items(&["one", "from-b"]));
}

/// Both devices have made new keys, each on a line of its own, and the backup
/// comes back once more. Neither line is older. Whoever comes first goes on
/// with keys and a kit that work; the other one keeps its items readable,
/// says that the keys differ, and shows no kit.
async fn new_keys_on_both_sides(name: &str, b_first: bool) {
    let mut s = Server::start(name);
    let (da, db) = (Dev::new(), Dev::new());
    let (a, old_kit) = account(&da, &s).await;
    let b = join(&db, &old_kit, "b").await;
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    let mut kits = Vec::new();
    for (c, other, mine) in [(&a, "b", "from-a"), (&b, "a", "from-b")] {
        s.own_restore();
        waits(c).await;
        finish(c, &[other]).await.unwrap();
        add(c, mine).await;
        c.sync().now().await.unwrap();
        rotate_keys(c, pw_proof(PW)).await.unwrap();
        kits.push(c.account().emergency_kit(pw_proof(PW)).await.unwrap());
        c.account().confirm_rotation_kit().await.unwrap();
        c.sync().now().await.unwrap();
    }
    s.own_restore();
    let (first, late, other, mine, theirs) = if b_first {
        (&b, &a, "a", "from-b", "from-a")
    } else {
        (&a, &b, "b", "from-a", "from-b")
    };
    let _ = first.sync().now().await;
    finish(first, &[other]).await.unwrap();
    first.sync().now().await.unwrap();
    assert!(late.sync().now().await.is_err());
    let p = late.sync().reanchor_preview().await.unwrap();
    assert_eq!(p.block, Some(ReanchorBlock::KeysDiffer));
    assert_eq!(content(late).await, items(&["one", theirs]));
    assert!(matches!(
        late.account().emergency_kit(pw_proof(PW)).await,
        Err(ClientError::InvalidState { .. })
    ));
    // The newest kit of the line that goes on is still the one that opens.
    first.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let new = join(&Dev::new(), &kits[usize::from(b_first)], "new").await;
    new.sync().now().await.unwrap();
    for c in [first, &new] {
        assert_eq!(content(c).await, items(&["one", mine]));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn new_keys_on_both_sides_and_the_first_one_is_there_first() {
    new_keys_on_both_sides("bothkeys1", false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn new_keys_on_both_sides_and_the_second_one_is_there_first() {
    new_keys_on_both_sides("bothkeys2", true).await;
}

// ------------------------------- the note of a given-up line (ADR 0838) --

/// The note that the others went on without this device.
async fn note(d: &Dev) -> Option<Vec<u8>> {
    d.store.get(Table::Meta, b"given-up").await.unwrap()
}

/// The text the user gets for `r`.
fn text_of<T>(r: &ClientResult<T>) -> Option<String> {
    let e = r.as_ref().err()?;
    pr_client::real::message_of(e).map(|m| m.id)
}

/// Holds a write to the note in one process of a device until it may go on:
/// the one that sets it (`put`), or the one that only removes it.
struct OnNote {
    db: Arc<MemoryStore>,
    put: bool,
    wait: AtomicBool,
    reached: Notify,
    go: Notify,
}
impl OnNote {
    fn new(d: &Dev, put: bool) -> Arc<Self> {
        Arc::new(OnNote {
            db: d.store.clone(),
            put,
            wait: AtomicBool::new(false),
            reached: Notify::new(),
            go: Notify::new(),
        })
    }
    async fn hold(&self, ops: &[StoreOp]) {
        let hit = matches!(ops, [StoreOp::Put { key, .. }] if self.put && key == b"given-up")
            || matches!(ops, [StoreOp::Delete { key, .. }] if !self.put && key == b"given-up");
        if hit && self.wait.swap(false, SeqCst) {
            self.reached.notify_one();
            self.go.notified().await;
        }
    }
}
impl Store for OnNote {
    fn get(
        &self,
        table: Table,
        key: &[u8],
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        self.db.get(table, key)
    }
    fn scan(
        &self,
        table: Table,
        prefix: &[u8],
    ) -> BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        self.db.scan(table, prefix)
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), pr_store::StoreError>> {
        Box::pin(async move {
            self.hold(&ops).await;
            self.db.commit(ops).await
        })
    }
    fn commit_if(
        &self,
        guard: pr_store::Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, pr_store::StoreError>> {
        Box::pin(async move {
            self.hold(&ops).await;
            self.db.commit_if(guard, ops).await
        })
    }
}

/// B and C have the same changes, and A went on without them and is gone now.
/// Both wait, and each calls the other one not complete yet, for the server
/// lacks what it has. The user goes on without A and without C. C is in order
/// then without joining anybody: at the next restore it brings back what only
/// it has.
#[tokio::test(flavor = "multi_thread")]
async fn devices_that_wait_go_on_without_each_other_and_need_not_join() {
    let mut s = Server::start("notejoin");
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    let c = join(&dc, &kit, "c").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b, &c]).await;
    s.own_backup();
    add(&b, "from-b").await;
    sync_all(&[&b, &c]).await;
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "c", "old-phone"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    revoke(&a, "old-phone").await;
    a.sync().now().await.unwrap();
    for late in [&b, &c] {
        assert!(late.sync().now().await.is_err());
    }
    s.own_restore();
    drop(a);
    for late in [&b, &c, &b] {
        waits(late).await;
        assert!(missing(&phase(late).await).contains(&"a"));
    }
    for (late, other) in [(&b, "c"), (&c, "b")] {
        assert_eq!(missing(&phase(late).await), ["a", other, "old-phone"]);
        // It says so itself, as the list tells the user to look there.
        assert!(late.holds_back());
    }
    let r = finish(&b, &["a", "old-phone"]).await;
    assert_eq!(r.err(), Some(ClientError::DevicesChanged));
    finish(&b, &["a", "c", "old-phone"]).await.unwrap();
    assert!(note(&dc).await.is_some());
    sync_all(&[&b, &c]).await;
    assert_eq!((note(&db).await, note(&dc).await), (None, None));
    assert!(!b.holds_back() && !c.holds_back());

    for old in ["key", "backup"] {
        std::fs::remove_file(s.path(old)).unwrap();
    }
    s.own_backup();
    add(&c, "from-c").await;
    c.sync().now().await.unwrap();
    s.own_restore();
    let before = sent(&dc);
    waits(&c).await;
    assert!(sent(&dc) > before);
    waits(&b).await;
    finish(&b, &["a", "old-phone"]).await.unwrap();
    sync_all(&[&b, &c]).await;
    for x in [&b, &c] {
        assert_eq!(content(x).await, items(&["one", "from-b", "from-c"]));
    }
}

/// The same with new keys, which B and C have heard of and cannot bring back.
/// A is on the list and can.
#[tokio::test(flavor = "multi_thread")]
async fn devices_that_owe_new_keys_are_not_complete() {
    let mut g = given_up("owemiss", Since::NewKeys).await;
    g.s.own_restore();
    for _ in 0..2 {
        waits(&g.b).await;
        waits(&g.c).await;
    }
    for (late, other) in [(&g.b, "c"), (&g.c, "b")] {
        assert_eq!(missing(&phase(late).await), ["a", other, "old-phone"]);
        assert!(late.holds_back());
    }
    let _ = g.a.sync().now().await;
    for late in [&g.b, &g.c] {
        assert_eq!(late.sync().now().await.err().as_ref(), Some(&g.fork));
    }
    // One that has fallen behind can join before the end, and is there then.
    g.b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    waits(&g.b).await;
    assert!(!missing(&phase(&g.a).await).contains(&"b"));
    finish(&g.a, &["c", "old-phone"]).await.unwrap();
    sync_all(&[&g.b, &g.a]).await;
    assert_eq!(content(&g.a).await, items(&["one", "from-a", "from-b"]));
}

/// N came after the backup, removed the old phone and is away. The server does not
/// know it, and B, which owes its entries, cannot bring back that it exists.
/// Only that B is on the list says that something is missing.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_waits_for_an_unknown_one_stays_on_the_list() {
    let mut s = Server::start("oweunknown");
    let (da, db, dn) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    da.net.set(Fault::Offline);
    change_password(&b, PW, PW2).await;
    let n = pair_with(&b, &dn, "n", PW2).await;
    add(&n, "from-n").await;
    n.sync().now().await.unwrap();
    revoke_with(&n, "old-phone", WasUnlocked::No, PW2).await;
    change_password(&n, PW2, PW).await;
    // B gets the chain, and is cut off then.
    *db.net.cut_after.lock().unwrap() = Some("/commits");
    assert!(b.sync().now().await.is_err());
    db.net.set(Fault::None);
    da.net.set(Fault::None);
    s.own_restore();
    waits(&b).await;
    waits(&b).await;
    assert_eq!(missing(&phase(&a).await), ["b", "old-phone"]);
    // N comes, and all is well.
    let _ = n.sync().now().await;
    waits(&b).await;
    waits(&a).await;
    assert_eq!(missing(&phase(&a).await), [""; 0]);
    finish(&a, &[]).await.unwrap();
    for c in [&n, &b, &a] {
        c.sync().now().await.unwrap();
        assert_eq!(content(c).await, items(&["one", "from-n"]));
    }
}

/// B and C have fallen behind, and only they have what they saved. After the
/// next restore they are there first and state that the server lacks it. So
/// they are on the list at A, although they are connected, and the end needs
/// a word about them.
async fn fallen_behind_is_on_the_list(name: &str, since: Since) -> GivenUp {
    let mut g = given_up(name, since).await;
    g.once_more().await;
    waits(&g.a).await;
    g.b = g.db.reopen().await;
    assert_eq!(g.b.sync().now().await.err().as_ref(), Some(&g.fork));
    let p = phase(&g.a).await;
    assert!(missing(&p).starts_with(&["b", "c"]), "{:?}", missing(&p));
    let r = finish(&g.a, &["old-phone"]).await;
    assert_eq!(r.err(), Some(ClientError::DevicesChanged));
    g
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_behind_a_removal_is_on_the_list_though_it_came_first() {
    let g = fallen_behind_is_on_the_list("listrm", Since::Removal).await;
    g.all_there(items(&["one", "from-a"])).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_behind_new_keys_is_on_the_list_though_it_came_first() {
    let g = fallen_behind_is_on_the_list("listkeys", Since::NewKeys).await;
    g.all_there(items(&["one", "from-a"])).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_behind_a_removal_with_new_keys_is_on_the_list_though_it_came_first() {
    let g = fallen_behind_is_on_the_list("listrmkeys", Since::RemovalAndNewKeys).await;
    // It can only export: the user goes on without it, and it keeps all.
    finish(&g.a, &["b", "c"]).await.unwrap();
    assert!(g.b.sync().now().await.is_err());
    assert_eq!(content(&g.b).await, items(&["one", "from-b"]));
}

/// N signed in with the kit after the first restore, removed the old phone and
/// is away. The server does not know it after the second one, and A has heard
/// of nothing. B has refused the chain of N: that B is on the list is the only
/// sign that something is missing.
async fn behind_an_unknown_one(name: &str, was: WasUnlocked) {
    let mut s = Server::start(name);
    let (da, db, dn) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    add(&b, "from-b").await;
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "old-phone"]).await.unwrap();
    a.sync().now().await.unwrap();
    da.net.set(Fault::Offline);
    let n = join(&dn, &kit, "n").await;
    add(&n, "from-n").await;
    n.sync().now().await.unwrap();
    revoke_with(&n, "old-phone", was, PW).await;
    assert!(b.sync().now().await.is_err());
    assert!(note(&db).await.is_some());
    da.net.set(Fault::None);
    s.own_restore();
    for x in [&b, &a, &b, &a] {
        waits(x).await;
    }
    assert_eq!(missing(&phase(&a).await), ["b", "old-phone"]);
    let r = finish(&a, &["old-phone"]).await;
    assert_eq!(r.err(), Some(ClientError::DevicesChanged));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_behind_an_unknown_one_is_on_the_list_after_a_removal() {
    behind_an_unknown_one("unknownrm", WasUnlocked::No).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_behind_an_unknown_one_is_on_the_list_after_new_keys() {
    behind_an_unknown_one("unknownkeys", WasUnlocked::Yes).await;
}

/// Outside a restore phase nobody can be asked whose line counts, and the
/// note keeps nothing back.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_counts_without_a_phase() {
    let mut g = given_up("notephase", Since::Removal).await;
    assert!(note(&g.db).await.is_some());
    g.s.own_restore();
    g.s.reopen_all();
    let before = sent(&g.db);
    g.b.sync().now().await.unwrap();
    assert!(sent(&g.db) > before);
    assert_eq!(note(&g.db).await, None);
}

/// The phase ends while B, which keeps its commits to itself, is syncing.
/// Such a sync does not end before the server has them.
#[tokio::test(flavor = "multi_thread")]
async fn a_phase_that_ends_during_a_sync_leaves_nothing_behind() {
    let mut g = given_up("notehalf", Since::Removal).await;
    g.s.own_restore();
    waits(&g.b).await;
    let pause = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *g.db.net.pause.lock().unwrap() = Some(Pause {
        what: "/commits",
        reached: pause.0.clone(),
        go: pause.1.clone(),
    });
    let before = sent(&g.db);
    let b = g.b.clone();
    let syncing = tokio::spawn(async move { b.sync().now().await });
    pause.0.notified().await;
    g.s.reopen_all();
    pause.1.notify_one();
    syncing.await.unwrap().unwrap();
    assert!(sent(&g.db) > before, "synced, but only here");
    assert_eq!(note(&g.db).await, None);
}

/// B is in order on a server that lost the line of A, and is about to remove
/// the note. Then a newer backup comes back, and a second process of B
/// refuses the chain of A anew. That refusal counts: B sends nothing when the
/// first backup comes back once more.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_sync_does_not_remove_a_newer_note() {
    let mut g = given_up("notenew", Since::Removal).await;
    let (now, old, new) = (g.s.path("backup"), g.s.path("old"), g.s.path("new"));
    std::fs::rename(&now, &old).unwrap();
    let (data, key) = (g.s.path("data"), g.s.path("key"));
    g.s.tool(&["backup", "--data", &data, "--key", &key, "--out", &new]);
    std::fs::copy(&old, &now).unwrap();
    g.s.own_restore();
    g.s.reopen_all();
    let store = OnNote::new(&g.db, false);
    let first = g.db.reopen_on(store.clone()).await;
    store.wait.store(true, SeqCst);
    let syncing = tokio::spawn(async move { first.sync().now().await });
    store.reached.notified().await;
    std::fs::copy(&new, &now).unwrap();
    g.s.own_restore();
    assert_eq!(g.b.sync().now().await.err().as_ref(), Some(&g.fork));
    store.go.notify_one();
    syncing.await.unwrap().unwrap();
    assert!(note(&g.db).await.is_some());
    std::fs::copy(&old, &now).unwrap();
    g.s.own_restore();
    let before = sent(&g.db);
    waits(&g.b).await;
    assert_eq!(sent(&g.db), before);
}

/// A second process of B has judged the chain of the others and is about to
/// note that B was given up. The first one joins them in between: B is a
/// device like any other then, and nothing is noted.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_noted_on_a_branch_another_process_has_left() {
    let g = given_up("noterace", Since::Removal).await;
    let store = OnNote::new(&g.db, true);
    let second = g.db.reopen_on(store.clone()).await;
    store.wait.store(true, SeqCst);
    let judging = tokio::spawn(async move { second.sync().now().await });
    store.reached.notified().await;
    g.b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    store.go.notify_one();
    let _ = judging.await.unwrap();
    assert_eq!(note(&g.db).await, None);
}

/// A given-up device that has joined the others is a device like any other:
/// after the next restore it brings back what only it has, although it is
/// there first and alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_joined_device_holds_nothing_back() {
    let mut g = given_up("notejoined", Since::Removal).await;
    assert!(note(&g.db).await.is_some());
    // Cut off right after the join: that itself removes the note, not only
    // the sync that follows.
    for cut in 1.. {
        *g.db.net.cut_all_in.lock().unwrap() = Some(cut);
        let r = g.b.sync().reanchor(SecretString::from(PW)).await;
        *g.db.net.cut_all_in.lock().unwrap() = None;
        g.db.net.set(Fault::None);
        if r.is_ok() {
            break;
        }
        assert!(note(&g.db).await.is_some());
    }
    assert_eq!(note(&g.db).await, None);
    sync_all(&[&g.b, &g.a]).await;
    assert_eq!(note(&g.db).await, None);
    add(&g.b, "later").await;
    g.b.sync().now().await.unwrap();
    g.s.own_restore();
    let before = sent(&g.db);
    waits(&g.b).await;
    assert!(sent(&g.db) > before, "b keeps its commits to itself");
    finish(&g.b, &["a", "c", "old-phone"]).await.unwrap();
    let new = join(&Dev::new(), &g.kit, "new").await;
    let all = items(&["one", "from-a", "from-b", "later"]);
    assert_eq!(content(&new).await, all);
}

/// Unsent work of a given-up device: a deletion and a password set back, made
/// while it waits, over another restore and a restart.
async fn unsent_work_of_a_given_up_line(name: &str, new_keys: bool) {
    let mut s = Server::start(name);
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    let one = add(&a, "one").await;
    let two = add(&a, "two").await;
    let three = add(&a, "three").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    // On the line that is lost B changes all three.
    for (id, pw) in [(&one, "one-b"), (&two, "two-b"), (&three, "three-b")] {
        set_password(&b, id, pw).await;
    }
    b.sync().now().await.unwrap();
    s.own_restore();
    waits(&a).await;
    finish(&a, &["b", "old-phone"]).await.unwrap();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    if new_keys {
        rotate_keys(&a, pw_proof(PW)).await.unwrap();
        a.account().emergency_kit(pw_proof(PW)).await.unwrap();
        a.account().confirm_rotation_kit().await.unwrap();
    } else {
        revoke(&a, "old-phone").await;
    }
    a.sync().now().await.unwrap();
    assert!(b.sync().now().await.is_err());
    s.own_restore();
    waits(&b).await;
    delete(&b, one).await;
    set_password(&b, &two, "two").await;
    waits(&b).await;
    drop(b);
    let b = db.reopen().await;
    waits(&b).await;
    s.own_restore();
    waits(&b).await;
    let _ = a.sync().now().await;
    finish(&a, &["b", "old-phone"]).await.unwrap();
    assert!(b.sync().now().await.is_err());
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    sync_all(&[&b, &a]).await;
    let mut want = items(&["two", "from-a"]);
    want.insert(("three".into(), "three-b".into()));
    for c in [&a, &b, &db.reopen().await, &da.reopen().await] {
        assert_eq!(content(c).await, want);
        assert_eq!(c.status().conflicts, 0);
    }
    let v = a.vault().get(two).await.unwrap();
    assert!(!v.password_history.is_empty(), "two-b is gone");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_keeps_unsent_work_after_new_keys() {
    unsent_work_of_a_given_up_line("noteworkkeys", true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_given_up_line_keeps_unsent_work_after_a_removal() {
    unsent_work_of_a_given_up_line("notework", false).await;
}

/// The user at B gives A up, and the connection goes after every single
/// request in turn. As long as nothing was sent, nothing has changed: B waits
/// on. After that the error says that its changes may be there. Tried again,
/// it ends well.
#[tokio::test(flavor = "multi_thread")]
async fn an_end_that_was_not_confirmed_changes_nothing_or_says_so() {
    let mut g = given_up("notecut", Since::RemovalAndNewKeys).await;
    add(&g.b, "more").await;
    // The second time after another restore: what an earlier try has sent is
    // gone, and nothing says that it is there.
    for _ in 0..2 {
        g.s.own_restore();
        waits(&g.b).await;
        let mut unsent = 0;
        for cut in 1.. {
            let p = phase(&g.b).await;
            let gone = p.devices.iter().filter(|d| d.missing);
            let gone: Vec<_> = gone.map(|d| d.device.id.clone()).collect();
            let before = sent(&g.db);
            *g.db.net.cut_all_in.lock().unwrap() = Some(cut);
            let r = g.b.sync().finish_restore(p.head_seq, gone).await;
            *g.db.net.cut_all_in.lock().unwrap() = None;
            g.db.net.set(Fault::None);
            assert!(r.is_err(), "cut {cut}");
            if sent(&g.db) > before {
                assert_eq!(text_of(&r).as_deref(), Some("restored-maybe-sent"));
                break;
            }
            assert_ne!(text_of(&r).as_deref(), Some("restored-maybe-sent"));
            waits(&g.b).await;
            assert_eq!(sent(&g.db), before, "cut {cut}");
            unsent += 1;
        }
        assert!(unsent > 5, "{unsent}");
    }
    finish(&g.b, &["a", "c", "old-phone"]).await.unwrap();
    assert_eq!(note(&g.db).await, None);
    sync_all(&[&g.b]).await;
    let kit = g.b.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let new = join(&Dev::new(), &kit, "new").await;
    assert_eq!(content(&new).await, items(&["one", "from-b", "more"]));
}

/// A made new keys, and is gone for good. B has heard of them, but nobody can
/// bring them back: the user hears that B has no way on and what to do
/// instead, and that works.
#[tokio::test(flavor = "multi_thread")]
async fn no_success_without_the_keys_of_a_lost_device() {
    let mut g = given_up("notekeys", Since::NewKeys).await;
    g.s.own_restore();
    waits(&g.b).await;
    let r = finish(&g.b, &["a", "c", "old-phone"]).await;
    assert_eq!(text_of(&r).as_deref(), Some("restored-keys-gone"), "{r:?}");
    let p = g.b.sync().reanchor_preview().await.unwrap();
    assert_eq!((p.needed, p.block), (true, Some(ReanchorBlock::KeysDiffer)));
    let export = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: pw_proof(PW),
        export_password: Some("export password".into()),
    };
    let file = g.b.transfer().export(export).await.unwrap();
    // The phase is over: the kit of the time of the backup signs in.
    let new = join(&Dev::new(), &g.first_kit, "new").await;
    let request = ImportRequest {
        content: file.content,
        format: None,
        password: Some("export password".into()),
    };
    let plan = new.transfer().plan_import(request).await.unwrap();
    let apply = new
        .transfer()
        .apply_import(plan.id, ImportChoice::default());
    apply.await.unwrap();
    sync_all(&[&new]).await;
    assert_eq!(content(&new).await, items(&["one", "from-b"]));
}

/// A removed the old phone, changed the password and is gone. B has both
/// entries but not the commits the removal names, so after a restore the
/// server keeps the older password. B is the only device left: it shows its
/// kit, says that nobody has confirmed it, and which password belongs to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_device_says_which_password_its_kit_needs() {
    let mut s = Server::start("kitolder");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    revoke(&a, "old-phone").await;
    change_password(&a, PW, PW2).await;
    drop(a);
    *db.net.cut_after.lock().unwrap() = Some("/commits");
    assert!(b.sync().now().await.is_err());
    db.net.set(Fault::None);
    s.own_restore();
    waits(&b).await;
    finish(&b, &["a", "old-phone"]).await.unwrap();
    assert_eq!(b.sync().now().await.err(), Some(CHAIN_FORK));

    let shown = b.account().emergency_kit(pw_proof(PW2)).await.unwrap();
    assert!(!b.kit_checked());
    let log = b.account().security_log().await.unwrap();
    let created = log.iter().map(|e| e.time).min();
    assert_eq!(b.kit_password_set(), created);
    let r = try_join(&Dev::new(), &shown, "x", PW2).await;
    assert!(r.is_err());
    let new = try_join(&Dev::new(), &shown, "new", PW).await.unwrap();
    // The way out: once B has joined, its kit is like any other.
    revoke(&new, "old-phone").await;
    b.sync().reanchor(SecretString::from(PW)).await.unwrap();
    b.account().emergency_kit(pw_proof(PW)).await.unwrap();
    assert_eq!((b.kit_checked(), b.kit_password_set()), (true, None));
}

/// The same, but A has set a new password and then the old one again: the
/// server's envelope is another one with the same password. The kit works with
/// what was typed, so nothing is said of another password.
#[tokio::test(flavor = "multi_thread")]
async fn a_kit_with_the_same_password_again_names_no_other_one() {
    let mut s = Server::start("kitsame");
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &s).await;
    let b = join(&db, &kit, "b").await;
    drop(join(&Dev::new(), &kit, "old-phone").await);
    add(&a, "one").await;
    sync_all(&[&a, &b]).await;
    s.own_backup();
    add(&a, "from-a").await;
    a.sync().now().await.unwrap();
    revoke(&a, "old-phone").await;
    change_password(&a, PW, PW2).await;
    change_password(&a, PW2, PW).await;
    drop(a);
    *db.net.cut_after.lock().unwrap() = Some("/commits");
    assert!(b.sync().now().await.is_err());
    db.net.set(Fault::None);
    s.own_restore();
    waits(&b).await;
    finish(&b, &["a", "old-phone"]).await.unwrap();
    let shown = b.account().emergency_kit(pw_proof(PW)).await.unwrap();
    assert_eq!((b.kit_checked(), b.kit_password_set()), (false, None));
    try_join(&Dev::new(), &shown, "new", PW).await.unwrap();
}
