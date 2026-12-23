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

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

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
}

impl Drop for Server {
    fn drop(&mut self) {
        self.down();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
                    let r = self.inner.send(req).await;
                    if push && self.lose_push_answer.load(SeqCst) {
                        return Err(SyncError::Offline);
                    }
                    let mut cut = self.cut_after.lock().unwrap();
                    if cut.is_some_and(|c| url.contains(c)) {
                        *cut = None;
                        self.set(Fault::Offline);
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
    let list = c.devices().list().await.unwrap();
    let id = list.into_iter().find(|d| d.name == name).unwrap().id;
    let stay = everyone(c, Some(&id)).await.unwrap();
    let r = c.devices().revoke(id, WasUnlocked::No, stay, pw_proof(PW));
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
        assert_eq!(b.sync().restore_phase().await.is_err(), true);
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
/// rotated elsewhere. The new password opens it, the old one does not.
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
/// new keys over, and from then on only the new password works.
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
    let old = db.reopen_with(PW).await.err();
    assert!(matches!(old, Some(ClientError::WrongPassword { .. })));
    let b = db.reopen_with(PW2).await.unwrap();
    assert_eq!(content(&b).await, items(&["unsent"]));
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
    assert!(matches!(r, Err(ClientError::InvalidState { .. })), "{r:?}");
    add(&b, "unsent").await;
    drop(b);
    for fault in [Fault::None, Fault::Offline] {
        db.net.set(fault);
        let b = db.reopen().await;
        assert_eq!(content(&b).await, items(&["mail", "unsent"]));
    }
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
    assert_eq!(da.net.count("PUT"), da.net.count("/account/envelope"));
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
