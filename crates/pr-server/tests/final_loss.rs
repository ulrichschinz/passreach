// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Data loss and lock-out: random work of several devices, each with up to
//! two processes on one SQLite file, against a real passreachd that is
//! killed, backed up and restored in any order; clients die at any store
//! write, slot write or request, disks run full, clocks jump. What was
//! acknowledged is compared with what is there at the end, and a new device
//! has to get in by pairing, kit and recovery code. Below it are the small
//! tests for what this found (SCR-23, ADR 0818).
//!
//! By default a few short seeds run. For more, set `PR_SEED_BASE` (first
//! seed), `PR_SEEDS` (how many), `PR_STEPS` and `PR_RESTORES=1`. Further
//! switches: `PR_LOG` prints the course of good seeds too, `PR_ERR` the
//! server's messages, `PR_SABOTAGE` makes the store forget writes (the run
//! must fail), `PR_CLOCK` moves the clocks (see final_loss_clock.c), and
//! `PR_PAIRS=1` renews the keys right after every change of the password, as
//! after "somebody else may know it" (ADR 0830), and lets each process take
//! over what others wrote before it does something, as the session of the
//! CLI does (ADR 0827). The course also depends on timing: a seed that
//! failed may pass alone.
//!
//! Whenever a device opens, and at the end, its disk has to show the same
//! with and without the marks of what it has verified (ADR 0828).
//!
//! After every step the disk of every device has to agree with itself: all
//! commits up to its stored head (ADR 0832).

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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use pr_client::real::RealClient;
use pr_client::*;
use pr_format::{CommitsResponse, Hash32, Wire as _};
use pr_store::{Entries, Guard, MemoryStore, SqliteStore, Store, StoreError, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

const PW: &str = "correct horse battery staple";

/// The clock of this process (all clients), in seconds beside the real one.
fn jump(secs: i64) {
    if let Ok(p) = std::env::var("PR_CLOCK") {
        set_clock(Path::new(&p), secs);
    }
}
fn set_clock(p: &Path, secs: i64) {
    use std::os::unix::fs::FileExt as _;
    let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
    f.write_all_at(&secs.to_ne_bytes(), 0).unwrap();
}
fn clock_env(dir: &Path) -> Vec<(String, String)> {
    if std::env::var("PR_CLOCK").is_err() {
        return Vec::new();
    }
    let p = dir.join("clock");
    if !p.exists() {
        std::fs::write(&p, 0i64.to_ne_bytes()).unwrap();
    }
    vec![("PR_CLOCK".into(), p.to_str().unwrap().into())]
}

// -------------------------------------------------------------- server --

struct Server {
    dir: PathBuf,
    port: u16,
    child: Option<Child>,
    invite: String,
}

impl Server {
    fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pr-fl-{name}-{}", std::process::id()));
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
        self.up_with(None);
    }
    /// With a disk that takes no more than `room` KiB beyond the largest file
    /// there is: writes fail with an error, as on a full disk.
    fn up_with(&mut self, room: Option<u64>) {
        let mut cmd = match room {
            None => Command::new(env!("CARGO_BIN_EXE_passreachd")),
            Some(room) => {
                let sizes = std::fs::read_dir(self.data()).unwrap();
                let max = sizes.map(|e| e.unwrap().metadata().unwrap().len()).max();
                let kib = max.unwrap_or(0) / 1024 + room;
                let mut c = Command::new("bash");
                let bin = env!("CARGO_BIN_EXE_passreachd");
                c.arg("-c")
                    .arg(format!("trap '' XFSZ; ulimit -f {kib}; exec {bin} \"$@\""));
                c.arg("passreachd");
                c
            }
        };
        let mut child = cmd
            .arg("--data")
            .arg(self.data())
            .args(["--port", &self.port.to_string()])
            .args(["--new-invite", "--no-rate-limits", "--no-request-log"])
            .envs(clock_env(&self.dir))
            .stdout(Stdio::piped())
            .stderr(if std::env::var("PR_ERR").is_ok() {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .spawn()
            .unwrap();
        let mut ready = false;
        for line in std::io::BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            if let Some(l) = line.strip_prefix("link") {
                self.invite = l.trim().to_owned();
            }
            if line.starts_with("Ctrl-C") {
                ready = true;
                break;
            }
        }
        assert!(ready, "passreachd did not start; PR_ERR=1 shows why");
        self.child = Some(child);
    }
    fn down(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = Command::new("kill").arg(c.id().to_string()).status();
            let _ = c.wait();
        }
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
}

impl Drop for Server {
    fn drop(&mut self) {
        self.down();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A free port below those the system hands out by itself: a server that is
/// killed comes back on its port, which nobody may have taken meanwhile.
fn free_port() -> u16 {
    static N: AtomicUsize = AtomicUsize::new(0);
    let start = std::process::id() as usize * 37;
    loop {
        let n = start + N.fetch_add(1, SeqCst);
        let port = u16::try_from(10_000 + n % 22_000).unwrap();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

impl Server {
    fn crash(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    fn clock(&self, secs: i64) {
        let p = self.dir.join("clock");
        if p.exists() {
            set_clock(&p, secs);
        }
    }
    fn backup_no(&self, n: usize) {
        let (key, out) = (self.path("key"), self.path(&format!("backup{n}")));
        if n == 0 {
            self.tool(&["backup-key", "--out", &key]);
        }
        let data = self.path("data");
        self.tool(&["backup", "--data", &data, "--key", &key, "--out", &out]);
    }
    /// `passreach-admin accounts reopen all --yes`: whoever runs the server
    /// ends the restore phase if no device can.
    fn reopen_all(&mut self) {
        self.down();
        let db = pr_server::store::Store::open(&self.data()).unwrap();
        let c = pr_mock_server::Config::default();
        let settings = pr_mock_server::domain::Settings {
            limits: c.limits.clone(),
            quota_bytes: c.quota_bytes,
            pairing_per_hour: c.pairing_per_hour,
        };
        let mut d = pr_mock_server::domain::Domain::new(
            settings,
            pr_mock_server::util::Rng::from_entropy(),
        );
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
    fn restore_no(&mut self, n: usize) {
        self.down();
        std::fs::remove_dir_all(self.data()).unwrap();
        let (key, from) = (self.path("key"), self.path(&format!("backup{n}")));
        let data = self.path("data");
        self.tool(&["restore", "--from", &from, "--key", &key, "--data", &data]);
        self.up();
    }
}

// ------------------------------------------------------------- devices --

/// One process: it may die at a step, or have a full disk.
#[derive(Debug, Default)]
struct Life {
    dead: AtomicBool,
    /// Dies after this many more steps (0: not armed).
    left: AtomicUsize,
    /// Writes fail while this is set.
    full: AtomicBool,
    offline: AtomicBool,
    /// Requests arrive, their answers do not.
    lose: AtomicBool,
}
impl Life {
    fn step(&self) -> bool {
        if self.dead.load(SeqCst) {
            return false;
        }
        let l = self.left.load(SeqCst);
        if l > 0 {
            self.left.store(l - 1, SeqCst);
            if l == 1 {
                self.dead.store(true, SeqCst);
                return false;
            }
        }
        true
    }
    fn write(&self) -> Result<(), StoreError> {
        if !self.step() {
            return Err(StoreError::other("dead"));
        }
        if self.full.load(SeqCst) {
            return Err(StoreError::Full);
        }
        Ok(())
    }
    fn calm(&self) {
        self.left.store(0, SeqCst);
        for x in [&self.full, &self.offline, &self.lose] {
            x.store(false, SeqCst);
        }
    }
}

struct Disk {
    db: SqliteStore,
    life: Arc<Life>,
}
impl Disk {
    fn alive(&self) -> Result<(), StoreError> {
        if self.life.dead.load(SeqCst) {
            return Err(StoreError::other("dead"));
        }
        Ok(())
    }
}
impl Store for Disk {
    fn get(&self, t: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let key = key.to_vec();
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.alive()?;
            self.db.get(t, &key).await
        })
    }
    fn scan(&self, t: Table, p: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        let p = p.to_vec();
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.alive()?;
            self.db.scan(t, &p).await
        })
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            self.life.write()?;
            self.db.commit(ops).await
        })
    }
    fn commit_if(&self, g: Guard, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            self.life.write()?;
            // Control: the test has to notice a disk that forgets a write.
            static N: AtomicUsize = AtomicUsize::new(0);
            if ops.iter().any(|o| {
                matches!(
                    o,
                    StoreOp::Put {
                        table: Table::Outbox,
                        ..
                    }
                )
            }) && std::env::var("PR_SABOTAGE").is_ok()
                && N.fetch_add(1, SeqCst) % 12 == 11
            {
                return Ok(true);
            }
            self.db.commit_if(g, ops).await
        })
    }
}

struct Web {
    inner: HyperHttp,
    life: Arc<Life>,
}
impl pr_sync::Http for Web {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            if self.life.offline.load(SeqCst) || !self.life.step() {
                return Err(SyncError::Offline);
            }
            let get = req.method == "GET";
            let r = self.inner.send(req).await;
            if self.life.dead.load(SeqCst) || (!get && self.life.lose.load(SeqCst)) {
                return Err(SyncError::Offline);
            }
            r
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.inner.stream(req)
    }
}

type SlotMap = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;
type SlotResult<T> = Result<T, platform::PlatformError>;
struct Slots(SlotMap, Arc<Life>);
impl platform::Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> SlotResult<()> {
        buf.fill(7);
        Ok(())
    }
    fn now(&self) -> u64 {
        0
    }
    fn secure_slot_get(&self, name: &str) -> BoxFuture<'_, SlotResult<Option<SecretBytes>>> {
        let v = self.0.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(v.map(SecretBytes::from)) })
    }
    fn secure_slot_put(&self, name: &str, value: SecretBytes) -> BoxFuture<'_, SlotResult<()>> {
        if self.1.write().is_err() {
            return Box::pin(async { Err(platform::PlatformError::Unavailable) });
        }
        let v = value.expose().to_vec();
        self.0.lock().unwrap().insert(name.to_owned(), v);
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, SlotResult<()>> {
        if self.1.write().is_err() {
            return Box::pin(async { Err(platform::PlatformError::Unavailable) });
        }
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> platform::Argon2Hint {
        platform::Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: true,
        }
    }
    /// A quick stand-in: the derivation is not under test.
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        _m: u32,
        _t: u32,
    ) -> Option<BoxFuture<'_, SlotResult<SecretBytes>>> {
        let mut input = salt.to_vec();
        input.extend_from_slice(password.expose());
        let out = pr_crypto::h(&input).to_vec();
        Some(Box::pin(async move { Ok(SecretBytes::from(out)) }))
    }
}

struct Dev {
    dir: PathBuf,
    slots: SlotMap,
    /// The process started last.
    last: Mutex<Arc<Life>>,
    /// Given to the next process.
    next: Mutex<Arc<Life>>,
}
impl Dev {
    fn new(s: &Server) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = s.dir.join(format!("dev{}", N.fetch_add(1, SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        Dev {
            dir,
            slots: Arc::default(),
            last: Mutex::default(),
            next: Mutex::default(),
        }
    }
    fn client(&self) -> Arc<RealClient> {
        let life = std::mem::take(&mut *self.next.lock().unwrap());
        *self.last.lock().unwrap() = life.clone();
        Arc::new(RealClient::with_storage(
            Arc::new(Web {
                inner: HyperHttp::new(),
                life: life.clone(),
            }),
            Arc::new(Disk {
                db: SqliteStore::open(&self.dir.join("c.sqlite3")).unwrap(),
                life: life.clone(),
            }),
            Arc::new(Slots(self.slots.clone(), life)),
        ))
    }
    async fn reopen_with(&self, pw: &str) -> ClientResult<Arc<RealClient>> {
        let c = self.client();
        c.load().await?;
        c.unlock_with_password(SecretString::from(pw)).await?;
        Ok(c)
    }
}

/// `PR_PAIRS`; on in the short run without any switch.
fn pairs() -> bool {
    let set = |n: &str| std::env::var(n).is_ok();
    set("PR_PAIRS") || !(set("PR_SEED_BASE") || set("PR_SEEDS"))
}

/// The rows of the marks (ADR 0828).
const MARK: &[u8] = b"vault-verified/";

/// No server.
struct Nowhere;
impl pr_sync::Http for Nowhere {
    fn send(&self, _: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async { Err(SyncError::Offline) })
    }
    fn stream(&self, _: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        Box::pin(async { Err(SyncError::Offline) })
    }
}

impl Dev {
    /// Opens two copies of the disk with `pw`, one without its marks: what
    /// they show differently, if anything. No other process may write.
    async fn marks_differ(&self, pw: &str) -> Option<String> {
        let db = SqliteStore::open(&self.dir.join("c.sqlite3")).unwrap();
        let mut seen = Vec::new();
        let mut marked = false;
        for marks in [true, false] {
            let store = Arc::new(MemoryStore::new());
            for table in Table::ALL {
                let mut rows = db.scan(table, &[]).await.unwrap();
                marked |= rows.iter().any(|(k, _)| k.starts_with(MARK));
                rows.retain(|(k, _)| marks || !k.starts_with(MARK));
                let put = |(key, value)| StoreOp::Put { table, key, value };
                let ops = rows.into_iter().map(put).collect();
                store.commit(ops).await.unwrap();
            }
            let slots = Arc::new(Mutex::new(self.slots.lock().unwrap().clone()));
            let slots = Arc::new(Slots(slots, Arc::default()));
            let c = RealClient::with_storage(Arc::new(Nowhere), store, slots);
            let opens = match c.load().await {
                Ok(_) => c.unlock_with_password(pw.into()).await.map(drop),
                Err(e) => Err(e),
            };
            let s = c.status();
            seen.push((opens, snaps(&c).await, s.trust, s.pending_writes));
        }
        (seen[0] != seen[1]).then(|| format!("MARKS (there: {marked}) {seen:#?}"))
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

async fn everyone(c: &RealClient, without: Option<&DeviceId>) -> ClientResult<StayChoice> {
    let p = c.devices().stay_preview(None).await?;
    let ids = p.devices.iter().map(|d| d.device.id.clone());
    Ok(StayChoice {
        head_seq: p.head_seq,
        remaining: ids.filter(|id| Some(id) != without).collect(),
    })
}

async fn rotate_keys(c: &RealClient, proof: AccessProof) -> ClientResult<RotationProgress> {
    let stay = everyone(c, None).await?;
    c.account().rotate_keys(stay, proof).await
}

fn pw_proof(pw: &str) -> AccessProof {
    AccessProof::Password(SecretString::from(pw))
}

fn wrong<T>(r: &ClientResult<T>) -> bool {
    matches!(r, Err(ClientError::WrongPassword { .. }))
        || matches!(r, Err(ClientError::InvalidState { reason }) if reason.contains("needs the newer one"))
}

async fn end_phase_here(c: &RealClient) -> Option<ClientResult<SyncReport>> {
    let p = c.sync().restore_phase().await.ok()??;
    let ids = p.devices.iter().filter(|x| x.missing);
    let ids = ids.map(|x| x.device.id.clone()).collect();
    Some(c.sync().finish_restore(p.head_seq, ids).await)
}

/// What the disk of a device says against itself: from the first commit on,
/// each vault has to have every commit up to its stored head, each one
/// following the one before. Else the device could neither show nor bring
/// over everything it has seen.
async fn contradictions(d: &Dev) -> Vec<String> {
    let db = SqliteStore::open(&d.dir.join("c.sqlite3")).unwrap();
    let mut out = Vec::new();
    for (key, head) in db.scan(Table::Meta, b"vault-head/").await.unwrap() {
        let vault = &key[b"vault-head/".len()..];
        let mut commits: BTreeMap<u64, BTreeMap<Hash32, Hash32>> = BTreeMap::new();
        for (_, page) in db.scan(Table::Commits, vault).await.unwrap() {
            for c in CommitsResponse::decode(&page).unwrap().commits {
                let v = c.content.value();
                let at = commits.entry(v.counter).or_default();
                at.insert(pr_vault::commit_hash(&c), v.parent_hash);
            }
        }
        let top = u64::from_be_bytes(head[1..9].try_into().unwrap());
        let mut want: Hash32 = head[9..].try_into().unwrap();
        for n in (0..=top).rev() {
            let at = commits.get(&n);
            let Some(parent) = at.and_then(|c| c.get(&want)) else {
                let has: Vec<_> = commits.iter().map(|(n, c)| (n, c.len())).collect();
                out.push(format!(
                    "vault {:02x?}: head {top}, commit {n} is missing, has {has:?}",
                    &vault[..2]
                ));
                break;
            };
            want = *parent;
        }
    }
    out
}

/// Every password the user ever set, newest first: what a person tries. And
/// the links of all kits shown so far, oldest first.
struct Known(Vec<String>, Mutex<Vec<String>>);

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
            last = if pairs() {
                c.change_known_password(p.as_str().into(), to.into()).await
            } else {
                let account = c.account();
                account.change_password(p.as_str().into(), to.into()).await
            };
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
            if std::env::var("PR_ERR").is_ok() {
                eprintln!("JOIN with {p:?}: {last:?}");
            }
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

// --------------------------------------------------------------- model --

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Snap {
    name: String,
    pw: String,
    notes: String,
    trashed: bool,
    archived: bool,
    fav: bool,
    conflicts: BTreeSet<String>,
    files: BTreeSet<String>,
    old: Vec<String>,
}
type Snaps = BTreeMap<ItemId, Snap>;

async fn plain(c: &RealClient, v: &FieldValue) -> ClientResult<String> {
    Ok(match v {
        FieldValue::Hidden { handle } => {
            c.vault().reveal(handle.clone()).await?.expose().to_owned()
        }
        FieldValue::Plain { value } => value.clone(),
        FieldValue::Linked { .. } => String::new(),
    })
}

async fn snap(c: &RealClient, id: &ItemId) -> ClientResult<Snap> {
    let v = c.vault().get(id.clone()).await?;
    let mut s = Snap {
        name: v.summary.name.clone(),
        notes: v.notes.clone(),
        trashed: v.summary.trashed_at.is_some(),
        archived: v.summary.archived,
        fav: v.summary.favorite,
        ..Snap::default()
    };
    for f in &v.fields {
        s.pw += &plain(c, &f.value).await?;
    }
    for k in &v.conflicts {
        s.conflicts.insert(plain(c, &k.other).await?);
    }
    for a in &v.attachments {
        s.files.insert(a.name.clone());
    }
    for h in &v.password_history {
        s.old.push(
            c.vault()
                .reveal(h.handle.clone())
                .await?
                .expose()
                .to_owned(),
        );
    }
    Ok(s)
}

async fn snaps(c: &RealClient) -> ClientResult<Snaps> {
    let mut out = Snaps::new();
    for view in [ListView::All, ListView::Archive, ListView::Trash] {
        let f = ListFilter {
            view,
            ..ListFilter::default()
        };
        for i in c.vault().list(f).await? {
            let s = snap(c, &i.id).await?;
            out.insert(i.id, s);
        }
    }
    Ok(out)
}

fn tokens(s: &Snaps) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for i in s.values() {
        out.extend([i.pw.clone(), i.notes.clone()]);
        out.extend(i.conflicts.iter().cloned());
        out.extend(i.files.iter().cloned());
    }
    out
}

#[derive(Clone, Debug, Default)]
struct Tok {
    /// Reported as saved.
    told: bool,
    /// Knowingly replaced or deleted.
    gone: Option<String>,
    /// Changes of it that were not acknowledged.
    alts: Vec<String>,
    note: String,
    /// Content of a file the server may have lost with a restore.
    lost_file: bool,
    backup: usize,
}

#[derive(Default)]
struct Model {
    t: BTreeMap<String, Tok>,
    n: usize,
    backups: usize,
}
impl Model {
    fn fresh(&mut self, kind: &str, note: String) -> String {
        self.n += 1;
        let k = format!("{kind}{}", self.n);
        let t = Tok {
            note,
            backup: self.backups,
            ..Tok::default()
        };
        self.t.insert(k.clone(), t);
        k
    }
    fn told(&mut self, k: &str, why: &str) {
        if let Some(t) = self.t.get_mut(k) {
            t.told = true;
            t.gone = None;
            t.note += &format!("; told {why}");
        }
    }
    fn gone(&mut self, k: &str, why: String) {
        if let Some(t) = self.t.get_mut(k) {
            t.gone = Some(why);
        }
    }
    fn alt(&mut self, k: &str, other: &str) {
        if let Some(t) = self.t.get_mut(k) {
            t.alts.push(other.to_owned());
        }
    }
    fn fine(&self, k: &str, have: &BTreeSet<String>, depth: u8) -> bool {
        let Some(t) = self.t.get(k) else { return true };
        have.contains(k)
            || t.gone.is_some()
            || (depth < 9 && t.alts.iter().any(|a| self.fine(a, have, depth + 1)))
    }
    fn lost(&self, have: &BTreeSet<String>) -> Vec<String> {
        let told = self.t.iter().filter(|(_, t)| t.told);
        told.filter(|(k, _)| !self.fine(k, have, 0))
            .map(|(k, t)| format!("{k} {t:?}"))
            .collect()
    }
}
type M = Arc<Mutex<Model>>;

#[derive(Clone)]
struct Rnd(Arc<Mutex<u64>>);
impl Rnd {
    fn get(&self, n: u64) -> u64 {
        let mut x = self.0.lock().unwrap();
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        (*x >> 11) % n
    }
}

async fn pick(c: &RealClient, r: &Rnd, view: ListView) -> Option<ItemId> {
    let f = ListFilter {
        view,
        ..ListFilter::default()
    };
    let l = c.vault().list(f).await.ok()?;
    if l.is_empty() {
        return None;
    }
    // Mostly the same few items, so that devices meet.
    let n = if r.get(3) > 0 {
        l.len().min(3)
    } else {
        l.len()
    };
    Some(l[r.get(n as u64) as usize].id.clone())
}

async fn create(c: &RealClient, m: &M, who: &str) -> String {
    let (p, n) = {
        let mut m = m.lock().unwrap();
        (
            m.fresh("pw", format!("created by {who}")),
            m.fresh("note", format!("created by {who}")),
        )
    };
    let mut d = login(&format!("item {p}"), &p);
    d.notes = n.clone();
    let r = c.vault().create(d).await;
    if r.is_ok() {
        let mut m = m.lock().unwrap();
        m.told(&p, who);
        m.told(&n, who);
    }
    format!("create {p} {n} {:?}", r.map(drop))
}

/// Edits the password, the notes or both; `between` runs while the form is
/// open.
async fn edit(
    c: &RealClient,
    m: &M,
    r: &Rnd,
    who: &str,
    between: Option<&RealClient>,
) -> Option<String> {
    let id = pick(c, r, ListView::All).await?;
    let v = c.vault().get(id.clone()).await.ok()?;
    let was = plain(c, &v.fields.first()?.value).await.ok()?;
    if let Some(b) = between {
        let _ = b.sync().now().await;
    }
    let which = r.get(5);
    let (pw, notes) = (which < 3, which >= 2);
    let mut d = login(&v.summary.name, "");
    d.favorite = v.summary.favorite;
    d.fields[0].field_id = Some(v.fields[0].field_id.clone());
    d.fields[0].value = FieldInput::Keep;
    d.notes = v.notes.clone();
    let mut ch = Vec::new();
    {
        let mut m = m.lock().unwrap();
        if pw {
            let t = m.fresh("pw", format!("{who} over {was}"));
            d.fields[0].value = FieldInput::Set(t.as_str().into());
            ch.push((was.clone(), t));
        }
        if notes {
            let t = m.fresh("note", format!("{who} over {}", v.notes));
            d.notes = t.clone();
            ch.push((v.notes.clone(), t));
        }
    }
    let r = c.vault().update(id.clone(), v.revision, d).await;
    let mut m = m.lock().unwrap();
    for (old, new) in &ch {
        if r.is_ok() {
            m.told(new, who);
            m.gone(old, format!("{who} replaced it with {new}"));
        } else {
            m.alt(old, new);
        }
    }
    Some(format!("edit {} {ch:?} {:?}", v.summary.name, r.map(drop)))
}

async fn flags(c: &RealClient, r: &Rnd) -> Option<String> {
    Some(match r.get(5) {
        0 => {
            let id = pick(c, r, ListView::All).await?;
            format!("trash {id:?} {:?}", c.vault().trash(id.clone()).await)
        }
        1 | 2 => {
            let id = pick(c, r, ListView::Trash).await?;
            format!("untrash {id:?} {:?}", c.vault().restore(id.clone()).await)
        }
        3 => {
            let id = pick(c, r, ListView::All).await?;
            format!("fav {:?}", c.vault().set_favorite(id, r.get(2) == 0).await)
        }
        _ => {
            let on = r.get(2) == 0;
            let id = pick(c, r, if on { ListView::All } else { ListView::Archive }).await?;
            format!("archive {on} {:?}", c.vault().set_archived(id, on).await)
        }
    })
}

async fn delete(c: &RealClient, m: &M, r: &Rnd, who: &str) -> Option<String> {
    let id = pick(c, r, ListView::Trash).await?;
    let s = snap(c, &id).await.ok()?;
    let one = Snaps::from([(id.clone(), s)]);
    let r = c.vault().delete_forever(id.clone()).await;
    let mut m = m.lock().unwrap();
    let seen = tokens(&one);
    for t in &seen {
        m.gone(t, format!("{who} deleted the item"));
    }
    Some(format!("delete {id:?} {seen:?} {r:?}"))
}

async fn resolve(c: &RealClient, m: &M, r: &Rnd, who: &str) -> Option<String> {
    let l = c.conflicts().list().await.ok()?;
    if l.is_empty() {
        return None;
    }
    let i = &l[r.get(l.len() as u64) as usize];
    let k = &i.conflicts[r.get(i.conflicts.len() as u64) as usize];
    let other = plain(c, &k.other).await.ok()?;
    let s = snap(c, &i.item.id).await.ok()?;
    let now = match &k.target {
        ConflictRef::Field { .. } => s.pw.clone(),
        ConflictRef::Key { key } if key == "notes" => s.notes.clone(),
        ConflictRef::Key { .. } => String::new(),
    };
    let keep = r.get(2) == 0;
    let how = if keep {
        Resolution::KeepCurrent
    } else {
        Resolution::UseOther
    };
    let res = c
        .conflicts()
        .resolve(i.item.id.clone(), k.id.clone(), how)
        .await;
    let after = snap(c, &i.item.id).await;
    let mut m = m.lock().unwrap();
    if other != now {
        match (&res, keep) {
            (_, true) => m.gone(&other, format!("{who} kept {now}")),
            (Ok(_), false) => m.gone(&now, format!("{who} took {other}")),
            (Err(_), false) => {
                m.alt(&now, &other);
            }
        }
    }
    Some(format!(
        "resolve {} {s:?} {now} {other} keep={keep} {:?} now {:?}",
        i.item.name,
        res.map(drop),
        after
    ))
}

async fn attach(c: &RealClient, m: &M, r: &Rnd, who: &str) -> Option<String> {
    let id = pick(c, r, ListView::All).await?;
    let n = m.lock().unwrap().fresh("file", format!("{who} in {id:?}"));
    let len = 1 + r.get(200_000) as usize;
    let content = file(&n, len);
    let r = c
        .vault()
        .add_attachment(id.clone(), &n, SecretBytes::from(content))
        .await;
    if r.is_ok() {
        m.lock().unwrap().told(&n, who);
    }
    Some(format!("attach {n} {len} {id:?} {:?}", r.map(drop)))
}
fn file(n: &str, len: usize) -> Vec<u8> {
    n.bytes().cycle().take(len).collect()
}

async fn detach(c: &RealClient, m: &M, r: &Rnd, who: &str) -> Option<String> {
    let id = pick(c, r, ListView::All).await?;
    let v = c.vault().get(id.clone()).await.ok()?;
    let a = v.attachments.first()?;
    let r = c.vault().remove_attachment(id, a.id.clone()).await;
    m.lock().unwrap().gone(&a.name, format!("{who} removed it"));
    Some(format!("detach {} {r:?}", a.name))
}

/// "Restore" in the history: what is current goes, what comes back counts.
async fn back(c: &RealClient, m: &M, r: &Rnd, who: &str) -> Option<String> {
    let id = pick(c, r, ListView::All).await?;
    let h = c.vault().history(id.clone()).await.ok()?;
    let rev = h[r.get(h.len() as u64) as usize].revision;
    let a = snap(c, &id).await.ok()?;
    let res = c.vault().restore_revision(id.clone(), rev).await;
    let mut old = tokens(&Snaps::from([(id.clone(), a.clone())]));
    let mut t = format!(
        "history {id:?} to {rev} {:?} was {a:?}",
        res.as_ref().map(drop)
    );
    let b = snap(c, &id).await;
    if let (true, Ok(b)) = (res.is_ok(), b) {
        // Conflict entries that go away with it were on the screen.
        t += &format!(" now {b:?}");
        // What comes back was replaced before; if another device replaced
        // it as well meanwhile, going back to it is no change of its own.
        let new = tokens(&Snaps::from([(id, b)]));
        old.retain(|x| !new.contains(x));
    }
    let mut m = m.lock().unwrap();
    for x in &old {
        m.gone(x, format!("{who} went back to {rev}"));
    }
    Some(t)
}

// ------------------------------------------------------------- the run --

struct Proc {
    c: Arc<RealClient>,
    life: Arc<Life>,
}
struct Mine {
    d: Dev,
    name: String,
    p: [Option<Proc>; 2],
    gone: bool,
    export: bool,
}
impl Mine {
    fn new(d: Dev, name: &str, c: Arc<RealClient>) -> Self {
        let life = d.last.lock().unwrap().clone();
        Mine {
            d,
            name: name.into(),
            p: [Some(Proc { c, life }), None],
            gone: false,
            export: false,
        }
    }
}

async fn kit_of(c: &RealClient, known: &Known) -> ClientResult<(EmergencyKit, String)> {
    let mut last = Err(ClientError::Locked);
    for p in &known.0 {
        last = c
            .account()
            .emergency_kit(pw_proof(p))
            .await
            .map(|k| (k, p.clone()));
        if !wrong(&last) {
            break;
        }
    }
    if let Ok((k, _)) = &last {
        let mut kits = known.1.lock().unwrap();
        kits.push(k.link.expose().to_owned());
    }
    last
}

async fn import(c: &RealClient, f: ExportFile) -> ClientResult<ImportReport> {
    let t = c.transfer();
    let p = t
        .plan_import(ImportRequest {
            content: f.content,
            format: None,
            password: Some("export password".into()),
        })
        .await?;
    t.apply_import(p.id, ImportChoice::default()).await
}

#[derive(Default)]
struct Out {
    log: Vec<String>,
    bad: Vec<String>,
}

const DAY: i64 = 86_400;

async fn run(seed: u64, restores: bool, steps: usize) -> Result<Vec<String>, String> {
    let mut o = Out::default();
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(600),
        run_in(seed, restores, steps, &mut o),
    )
    .await;
    jump(0);
    match r {
        Err(_) => Err(format!("seed {seed} HANGS\n{:#?}", o.log)),
        Ok(()) if o.bad.is_empty() => Ok(o.log),
        Ok(()) => Err(format!(
            "seed {seed} restores={restores} {:#?}\n{:#?}",
            o.bad, o.log
        )),
    }
}

async fn run_in(seed: u64, restores: bool, steps: usize, o: &mut Out) {
    let mut s = Server::start(&format!("{}{seed}", u8::from(restores)));
    let r = Rnd(Arc::new(Mutex::new(
        0xD1B5_4A32_D192_ED03u64 ^ (seed + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15),
    )));
    let m: M = Arc::default();
    let mut known = Known(vec![PW.to_owned()], Mutex::default());
    let mut code: Option<String> = None;
    let d = Dev::new(&s);
    let a = d.client();
    let kit = a
        .onboarding()
        .create_account(&s.invite, PW.into(), info("a"))
        .await
        .unwrap();
    known.1.lock().unwrap().push(kit.link.expose().to_owned());
    for _ in 0..3 {
        create(&a, &m, "a").await;
    }
    a.sync().now().await.unwrap();
    let mut devs = vec![Mine::new(d, "a", a)];
    for n in ["b", "c"] {
        let d = Dev::new(&s);
        let c = d.client();
        c.onboarding()
            .login_with_emergency_kit(kit.link.clone(), PW.into(), info(n))
            .await
            .unwrap();
        devs.push(Mine::new(d, n, c));
    }
    s.backup_no(0);
    m.lock().unwrap().backups = 1;
    let clocks = std::env::var("PR_CLOCK").is_ok();
    let mut tight = 0;
    let old_odds = std::env::var("PR_OLD").is_ok();
    let pairs = pairs();
    for step in 0..steps {
        for x in &devs {
            let t = contradictions(&x.d).await;
            if !t.is_empty() && !o.bad.iter().any(|b| b.contains("AGAINST ITSELF")) {
                let l = o.log.last();
                o.bad.push(format!(
                    "{step} the disk of {} is AGAINST ITSELF {t:?} after {l:?}",
                    x.name
                ));
            }
        }
        let i = r.get(devs.len() as u64) as usize;
        if devs[i].gone {
            continue;
        }
        let q = usize::from(r.get(5) == 0);
        let who = format!("{step}:{}{q}", devs[i].name);
        if std::env::var("PR_ERR").is_ok() {
            eprintln!("STEP {who} before: {:?}", o.log.last());
        }
        if clocks && r.get(25) == 0 {
            let t = [0, 0, 40, -40, 400, -400][r.get(6) as usize] * DAY;
            jump(t);
            o.log
                .push(format!("{step} CLOCK of the devices {} days", t / DAY));
        }
        if clocks && r.get(50) == 0 {
            let t = [0, 0, 40, -40, 400, -400][r.get(6) as usize] * DAY;
            s.clock(t);
            o.log
                .push(format!("{step} CLOCK of the server {} days", t / DAY));
        }
        if tight > 0 {
            tight -= 1;
            if tight == 0 {
                s.crash();
                s.up();
                o.log.push(format!("{step} the server has room again"));
            }
        } else if !old_odds && r.get(40) == 0 {
            s.down();
            let room = r.get(150);
            s.up_with(Some(room));
            tight = 6;
            o.log
                .push(format!("{step} the DISK of the server has only {room} KiB"));
        }
        // What goes wrong during this step.
        let life = |l: &Life| -> String {
            match r.get(14) {
                0 | 1 => {
                    let n = 1 + r.get(16) as usize;
                    l.left.store(n, SeqCst);
                    format!("dies({n})")
                }
                2 => {
                    l.full.store(true, SeqCst);
                    "full".into()
                }
                3 | 4 => {
                    l.offline.store(true, SeqCst);
                    "offline".into()
                }
                5 => {
                    l.lose.store(true, SeqCst);
                    "loses".into()
                }
                _ => String::new(),
            }
        };
        if devs[i].p[q].is_none() {
            let l: Arc<Life> = Arc::default();
            let f = life(&l);
            let mut done = Err(Vec::new());
            for p in &known.0 {
                *devs[i].d.next.lock().unwrap() = l.clone();
                match devs[i].d.reopen_with(p).await {
                    Ok(c) => {
                        done = Ok((c, p.clone()));
                        break;
                    }
                    Err(e) => {
                        if let Err(v) = &mut done {
                            v.push(e);
                        }
                    }
                }
            }
            let hurt = l.dead.load(SeqCst) || l.full.load(SeqCst);
            l.calm();
            match done {
                Ok((c, p)) => {
                    o.log.push(format!("{who} opens {f} with {p:?}"));
                    if let Some(t) = devs[i].d.marks_differ(&p).await {
                        o.bad.push(format!("{who} {t}"));
                    }
                    if !l.dead.load(SeqCst) {
                        devs[i].p[q] = Some(Proc { c, life: l });
                    }
                }
                Err(e) if hurt => o.log.push(format!("{who} does not open {f} {e:?}")),
                Err(e) => {
                    // A device that was removed elsewhere is not used on.
                    o.bad.push(format!("{who} LOCKED OUT {f} {e:?}"));
                    return;
                }
            }
            continue;
        }
        let Some(Proc { c, life: l }) = devs[i].p[q].as_ref() else {
            continue;
        };
        let (c, l) = (c.clone(), l.clone());
        if restores && r.get(3) == 0 {
            if let Some(x) = end_phase_here(&c).await {
                o.log.push(format!("{who} finish {x:?}"));
            }
            if c.sync().reanchor_preview().await.is_ok_and(|p| p.needed) {
                let x = known.reanchor(&c).await;
                o.log.push(format!("{who} joins {x:?}"));
            }
        }
        if pairs {
            // What the session of the CLI does before every command.
            let x = c.take_from_disk().await;
            if x.is_err() || c.needs_unlock_for_new_keys().await.unwrap_or(false) {
                o.log.push(format!("{who} the session ends {x:?}"));
                let _ = c.lock().await;
                devs[i].p[q] = None;
                continue;
            }
        }
        let f = life(&l);
        // The server dies in the middle of it, now and then.
        let killer = (r.get(20) == 0).then(|| {
            let (pid, ms) = (s.child.as_ref().unwrap().id(), r.get(80));
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(ms));
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            })
        });
        let act = r.get(48);
        let mut close = false;
        let note = match act {
            0..=4 => Some(create(&c, &m, &who).await),
            5..=13 => {
                let sync = r.get(4) == 0;
                edit(&c, &m, &r, &who, sync.then_some(&*c)).await
            }
            14..=16 => flags(&c, &r).await,
            17 => delete(&c, &m, &r, &who).await,
            18..=20 => resolve(&c, &m, &r, &who).await,
            21 | 22 => attach(&c, &m, &r, &who).await,
            23 => detach(&c, &m, &r, &who).await,
            24 => back(&c, &m, &r, &who).await,
            25..=29 => Some(format!("sync {:?}", c.sync().now().await)),
            30 | 31 => {
                close = true;
                Some("closed".into())
            }
            32..=34 => {
                // Another device or process works at the same time.
                let j = r.get(devs.len() as u64) as usize;
                let w = devs[j].p[1 - q].as_ref().or(devs[j].p[q].as_ref());
                match w.filter(|w| !devs[j].gone && !Arc::ptr_eq(&w.c, &c)) {
                    None => None,
                    Some(w) => {
                        let (w2, x) = (format!("{who}+{}", devs[j].name), w.c.clone());
                        let mine = async {
                            let e = edit(&c, &m, &r, &who, None).await;
                            (e, c.sync().now().await.map(drop))
                        };
                        let theirs = async {
                            let e = edit(&x, &m, &r, &w2, None).await;
                            (e, x.sync().now().await.map(drop))
                        };
                        Some(format!("both {:?}", tokio::join!(mine, theirs)))
                    }
                }
            }
            35 | 36 => {
                let to = match r.get(5) {
                    0 => known.0[0].clone(),
                    _ => format!("the password of step {step}"),
                };
                let x = known.change(&c, &to).await;
                if x.is_ok() {
                    known.0.retain(|p| *p != to);
                    known.0.insert(0, to.clone());
                } else if !known.0.contains(&to) {
                    known.0.push(to.clone());
                }
                let mut t = format!("PASSWORD {to:?} {x:?}");
                if pairs && x.is_ok() {
                    // An older rotation that still waits for its kit is
                    // finished first (ADR 0830); then once more.
                    for _ in 0..2 {
                        let open = c.account().rotation_state().await.ok().flatten();
                        let y = rotate_keys(&c, pw_proof(&to)).await.map(drop);
                        code = None;
                        let due = c.new_keys_due().await;
                        t += &format!(" NEW KEYS {y:?} due {due:?}");
                        if y.is_ok() && due == Ok(true) && open.is_none() {
                            o.bad.push(format!("{who} {t}"));
                        }
                        let k = kit_of(&c, &known).await.map(drop);
                        let z = c.account().confirm_rotation_kit().await.map(drop);
                        t += &format!(" kit {k:?} confirmed {z:?}");
                        if due != Ok(true) {
                            break;
                        }
                    }
                }
                Some(t)
            }
            37 | 38 => {
                let x = known.rotate(&c).await;
                code = None;
                let mut t = format!("ROTATE {x:?}");
                if r.get(3) > 0 {
                    // The kit has to be shown first.
                    let k = kit_of(&c, &known).await.map(drop);
                    let y = c.account().confirm_rotation_kit().await.map(drop);
                    t += &format!(" kit {k:?} confirmed {y:?}");
                }
                Some(t)
            }
            39 => {
                let x = c.account().confirm_rotation_kit().await.map(drop);
                Some(format!("confirm {x:?}"))
            }
            40 => {
                let left = devs.iter().filter(|d| !d.gone).count();
                let e = r.get(devs.len() as u64) as usize;
                if e == i || devs[e].gone || left < 3 {
                    None
                } else {
                    let was = if r.get(2) == 0 {
                        WasUnlocked::Yes
                    } else {
                        WasUnlocked::No
                    };
                    let x = known.revoke(&c, &devs[e].name, was).await;
                    l.calm();
                    let mut there = x.is_ok();
                    if was == WasUnlocked::Yes {
                        code = None;
                    }
                    if !there && let Ok(l) = c.devices().list().await {
                        there = l.iter().any(|d| d.name == devs[e].name && d.revoked);
                    }
                    if !there {
                        // Unclear: ask again with a new process.
                        for p in &known.0 {
                            if let Ok(n) = devs[i].d.reopen_with(p).await {
                                let _ = n.sync().now().await;
                                if let Ok(l) = n.devices().list().await {
                                    there = l.iter().any(|d| d.name == devs[e].name && d.revoked);
                                }
                                break;
                            }
                        }
                    }
                    devs[e].gone = there;
                    Some(format!("REVOKE {} {was:?} {x:?} {there}", devs[e].name))
                }
            }
            41 if devs.len() < 7 => {
                let d = Dev::new(&s);
                let n = format!("n{step}");
                let x = known.pair(&c, &d, &n).await;
                let t = format!("PAIR {n} {:?}", x.as_ref().map(drop));
                if let Ok(new) = x {
                    devs.push(Mine::new(d, &n, new));
                }
                Some(t)
            }
            42 if devs.len() < 7 => match kit_of(&c, &known).await {
                Err(e) => Some(format!("KIT {e:?}")),
                Ok((k, p)) => {
                    let d = Dev::new(&s);
                    let n = format!("k{step}");
                    let new = d.client();
                    let x = new
                        .onboarding()
                        .login_with_emergency_kit(k.link.clone(), p.as_str().into(), info(&n))
                        .await;
                    if x.is_ok() {
                        devs.push(Mine::new(d, &n, new));
                    }
                    Some(format!("KIT {n} {:?}", x.map(drop)))
                }
            },
            43 => {
                let mut x = Err(ClientError::Locked);
                for p in &known.0 {
                    x = c.account().create_recovery_code(pw_proof(p)).await;
                    if !wrong(&x) {
                        break;
                    }
                }
                let t = format!("CODE {:?}", x.as_ref().map(drop));
                code = x.ok().map(|c| c.expose().to_owned());
                Some(t)
            }
            44 => match &code {
                None => None,
                Some(k) => {
                    // The password is forgotten on a locked device.
                    let _ = c.lock().await;
                    let to = format!("the password of step {step}");
                    let x = c
                        .onboarding()
                        .login_with_recovery_code(None, k.as_str().into(), to.as_str().into())
                        .await
                        .map(drop);
                    if x.is_ok() {
                        known.0.insert(0, to.clone());
                    } else {
                        known.0.push(to.clone());
                        close = true;
                    }
                    Some(format!("RECOVERY {to:?} {x:?}"))
                }
            },
            45 if ((restores && !old_odds) || r.get(2) == 0) && tight == 0 => {
                let n = m.lock().unwrap().backups;
                s.backup_no(n);
                m.lock().unwrap().backups += 1;
                Some(format!("BACKUP {n}"))
            }
            46 if restores && (!old_odds || r.get(2) == 0) && killer.is_none() && tight == 0 => {
                let n = m.lock().unwrap().backups;
                let n = n - 1 - (r.get(3).min(n as u64 - 1) as usize);
                s.restore_no(n);
                let mut m = m.lock().unwrap();
                for t in m.t.values_mut() {
                    t.lost_file |= t.backup > n;
                }
                // Backups made from now on are of another line.
                Some(format!("RESTORE {n}"))
            }
            47 => {
                let _ = c.lock().await;
                close = true;
                Some("locked and closed".into())
            }
            _ => None,
        };
        if let Some(k) = killer {
            k.join().unwrap();
            s.crash();
            s.up();
            tight = 0;
            o.log.push(format!("{step} the server was killed"));
        }
        let dead = l.dead.load(SeqCst);
        l.calm();
        if dead || close {
            devs[i].p[q] = None;
        }
        if let Some(n) = note {
            let end = if dead { " DEAD" } else { "" };
            o.log.push(format!("{who} [{f}] {n}{end}"));
        }
    }

    if tight > 0 {
        s.crash();
        s.up();
    }
    // The user puts things in order.
    if r.get(2) == 0 {
        jump(0);
        s.clock(0);
    }
    for x in &mut devs {
        x.p = [None, None];
        if x.gone {
            continue;
        }
        match known.open(&x.d).await {
            Ok((c, _)) => {
                let life = x.d.last.lock().unwrap().clone();
                x.p[0] = Some(Proc { c, life });
            }
            Err(e) => o.bad.push(format!("LOCKED OUT {} {e:?}", x.name)),
        }
    }
    if !o.bad.is_empty() {
        return;
    }
    let mut last = Vec::new();
    for round in 0..12 {
        // Nobody could end the restore phase in five rounds: the operator.
        if round == 6
            && last
                .iter()
                .any(|l: &String| l.contains("Err(Server { code: \"Restoring\" })"))
        {
            s.reopen_all();
            o.log.push("the operator ended the restore phase".into());
        }
        last.clear();
        for i in 0..devs.len() {
            if devs[i].gone || devs[i].export {
                continue;
            }
            let c = devs[i].p[0].as_ref().unwrap().c.clone();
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
                    let k = kit_of(&c, &known).await.map(drop);
                    let x = c.account().confirm_rotation_kit().await.map(drop);
                    last.push(format!("{n} kit {k:?} ends rotation {x:?}"));
                }
                continue;
            }
            if let Err(ClientError::InvalidState { .. } | ClientError::SessionExpired) = r {
                match known.open(&devs[i].d).await {
                    Ok((c, _)) => {
                        let life = devs[i].d.last.lock().unwrap().clone();
                        devs[i].p[0] = Some(Proc { c, life });
                    }
                    Err(e) => o.bad.push(format!("LOCKED OUT {n} {e:?}")),
                }
                continue;
            }
            if !restores {
                continue;
            }
            let p = c.sync().reanchor_preview().await;
            last.push(format!("{n} {p:?}"));
            let Ok(p) = p else { continue };
            match p.block {
                Some(ReanchorBlock::RemovedDevices { names }) => {
                    for (j, x) in devs.iter().enumerate() {
                        let Some(oc) = x.p[0].as_ref().filter(|_| j != i && !x.gone) else {
                            continue;
                        };
                        if oc.c.sync().now().await.is_ok() {
                            for g in &names {
                                let r = known.revoke(&oc.c, g, WasUnlocked::No).await;
                                last.push(format!("{} revokes {g} {r:?}", x.name));
                            }
                            break;
                        }
                    }
                }
                Some(b) if round > 9 => {
                    o.log.push(format!("{n} EXPORT ONLY {b:?}"));
                    devs[i].export = true;
                }
                Some(_) => {}
                None if p.needed => {
                    last.push(format!("{n} joins {:?}", known.reanchor(&c).await));
                }
                None => {}
            }
        }
    }
    o.log.push(format!("END {last:#?}"));

    let (mut have, mut warned) = (BTreeSet::new(), BTreeSet::new());
    let mut files = Vec::new();
    let mut good: Vec<(usize, Snaps)> = Vec::new();
    let mut stuck = Vec::new();
    for (i, x) in devs.iter_mut().enumerate() {
        x.p = [None, None];
        let c = match known.open(&x.d).await {
            Ok((c, p)) => {
                o.log.push(format!("END {} opens with {p:?}", x.name));
                if let Some(t) = x.d.marks_differ(&p).await {
                    o.bad.push(format!("END {} {t}", x.name));
                }
                c
            }
            Err(e) if x.gone && e.contains(&ClientError::DeviceRevoked) => continue,
            Err(e) => {
                o.bad
                    .push(format!("LOCKED OUT {} gone={} {e:?}", x.name, x.gone));
                continue;
            }
        };
        let trust = c.status().trust;
        if trust == TrustState::GrantRejected {
            o.log.push(format!("{} EXPORT ONLY no grant", x.name));
            x.export = true;
        }
        let y = c.sync().now().await;
        let ok = y.is_ok() && c.status().trust == TrustState::Ok;
        let v = match snaps(&c).await {
            Ok(v) => v,
            Err(e) => {
                o.bad.push(format!("{} cannot be read: {e:?}", x.name));
                continue;
            }
        };
        if !x.gone && !x.export && !ok {
            let p = c.sync().reanchor_preview().await;
            let told = p.as_ref().is_ok_and(|p| p.block.is_some());
            let t = format!("{} never comes back: {:?} {y:?} {p:?}", x.name, c.status());
            stuck.push((told, t));
        }
        let life = x.d.last.lock().unwrap().clone();
        x.p[0] = Some(Proc { c: c.clone(), life });
        if ok && !x.gone {
            have.extend(tokens(&v));
            good.push((i, v));
        } else {
            warned.extend(tokens(&v));
            // The way out of the handbook: a file.
            let mut f = Err(ClientError::Locked);
            for p in &known.0 {
                f = c
                    .transfer()
                    .export(ExportRequest {
                        format: ExportFormat::PassReachEncrypted,
                        proof: pw_proof(p),
                        export_password: Some("export password".into()),
                    })
                    .await;
                if !wrong(&f) {
                    break;
                }
            }
            match f {
                Ok(f) => files.push((x.name.clone(), v, f)),
                Err(e) => o.bad.push(format!("{} NO EXPORT {e:?}", x.name)),
            }
        }
    }
    // A device whose removal a restore has lost is in use again and may have
    // sent something just now. The others have to show it after a sync.
    for _ in 0..2 {
        for (i, v) in &mut good {
            let c = &devs[*i].p[0].as_ref().unwrap().c;
            if let Err(e) = c.sync().now().await {
                o.bad
                    .push(format!("{} stops syncing: {e:?}", devs[*i].name));
            }
            *v = snaps(c).await.unwrap();
            have.extend(tokens(v));
        }
    }
    if good.is_empty() {
        // The way out of the handbook: a kit the user has kept, with the
        // password of its time. The devices are told and were exported.
        let kits = known.1.lock().unwrap().clone();
        let tries = kits
            .iter()
            .rev()
            .flat_map(|k| known.0.iter().map(move |q| (k, q)));
        for (k, q) in tries {
            let d = Dev::new(&s);
            let n = d.client();
            let sign_in = || {
                let (k, q) = (k.as_str().into(), q.as_str().into());
                n.onboarding().login_with_emergency_kit(k, q, info("last"))
            };
            let mut l = sign_in().await;
            if matches!(&l, Err(ClientError::Server { code }) if code == "Restoring") {
                // It fits, but the restore phase is on, and no device in
                // use can end it: the operator.
                s.reopen_all();
                o.log.push("the operator ended the phase for a kit".into());
                l = sign_in().await;
            }
            if l.is_err() || n.sync().now().await.is_err() {
                continue;
            }
            let v = snaps(&n).await.unwrap();
            o.log.push(format!("ONLY a kept kit signs in, with {q:?}"));
            stuck.retain(|(told, _)| !told);
            have.extend(tokens(&v));
            devs.push(Mine::new(d, "last", n));
            good.push((devs.len() - 1, v));
            break;
        }
    }
    o.bad.extend(stuck.into_iter().map(|(_, t)| t));
    let Some((first, want)) = good.first().cloned() else {
        o.bad.push("no device in use any more".into());
        for x in &devs {
            let Some(p) = &x.p[0] else { continue };
            let k = kit_of(&p.c, &known).await;
            let mut t = format!("{:?}", k.as_ref().map(drop));
            if let Ok((k, pw)) = k {
                let l = Dev::new(&s)
                    .client()
                    .onboarding()
                    .login_with_emergency_kit(k.link.clone(), pw.as_str().into(), info("kit"))
                    .await;
                t = format!("sign-in with it: {:?}", l.map(drop));
                for q in &known.0 {
                    let d = Dev::new(&s);
                    let n = d.client();
                    let l = n
                        .onboarding()
                        .login_with_emergency_kit(k.link.clone(), q.as_str().into(), info("kit"))
                        .await;
                    t += &format!("; {q:?}: {:?} {:?}", l.map(drop), n.sync().now().await);
                }
            }
            o.bad.push(format!("kit shown by {}: {t}", x.name));
        }
        return;
    };
    for (i, v) in &good {
        if *v != want {
            let ids: BTreeSet<_> = v.keys().chain(want.keys()).collect();
            let d = ids.into_iter().filter(|k| v.get(k) != want.get(k));
            let d: Vec<_> = d.map(|k| (k, want.get(k), v.get(k))).collect();
            o.bad.push(format!(
                "{} and {} DIFFER {d:#?}",
                devs[first].name, devs[*i].name
            ));
        }
    }
    let old: BTreeSet<String> = want.values().flat_map(|s| s.old.clone()).collect();
    for l in m.lock().unwrap().lost(&have) {
        let k = l.split(' ').next().unwrap_or_default();
        if warned.contains(k) {
            o.log.push(format!("ONLY on a device that warns: {l}"));
        } else if old.contains(k) {
            o.bad.push(format!("ONLY IN HISTORY {l}"));
        } else {
            o.bad.push(format!("LOST {l}"));
        }
    }
    if !o.bad.is_empty() {
        o.log.push(format!("ALL {want:#?}"));
    }
    // The files open, on every device.
    for (i, v) in &good {
        let c = &devs[*i].p[0].as_ref().unwrap().c;
        for id in v.keys() {
            for a in c.vault().get(id.clone()).await.unwrap().attachments {
                let r = c.vault().attachment(id.clone(), a.id.clone()).await;
                let ok = r
                    .as_ref()
                    .is_ok_and(|b| b.expose() == file(&a.name, a.size as usize));
                if !ok {
                    let t = format!("FILE {} on {} {:?}", a.name, devs[*i].name, r.map(drop));
                    if m.lock().unwrap().t[&a.name].lost_file {
                        o.log.push(format!("{t} after a restore"));
                    } else {
                        o.bad.push(t);
                    }
                }
            }
        }
    }
    // Somebody new can join: paired, with the kit, with the code.
    let c = devs[first].p[0].as_ref().unwrap().c.clone();
    let d = Dev::new(&s);
    match known.pair(&c, &d, "fresh").await {
        Ok(n) => {
            let y = n.sync().now().await;
            let v = snaps(&n).await;
            if y.is_err() || v.as_ref() != Ok(&want) {
                o.bad
                    .push(format!("PAIRED DEVICE {y:?} {v:#?} want {want:#?}"));
            }
        }
        Err(e) => o.bad.push(format!("NO PAIRING {e:?}")),
    }
    match kit_of(&c, &known).await {
        Err(e) => o.bad.push(format!("NO KIT {e:?}")),
        Ok((k, p)) => {
            let d = Dev::new(&s);
            let n = d.client();
            let x = n
                .onboarding()
                .login_with_emergency_kit(k.link.clone(), p.as_str().into(), info("kit"))
                .await
                .map(drop);
            let y = n.sync().now().await;
            let v = snaps(&n).await;
            if y.is_err() || v.as_ref() != Ok(&want) {
                let mut t = String::new();
                for q in &known.0 {
                    let d = Dev::new(&s);
                    let x = d
                        .client()
                        .onboarding()
                        .login_with_emergency_kit(k.link.clone(), q.as_str().into(), info("kit"))
                        .await
                        .map(drop);
                    t += &format!("{q:?} {x:?}; ");
                }
                // Does it heal? Every device is started again and synced,
                // and a waiting one tries once more.
                for round in 1..=4 {
                    for x in devs.iter_mut() {
                        x.p = [None, None];
                        let Ok((c, q)) = known.open(&x.d).await else {
                            continue;
                        };
                        let a = c.sync().now().await.map(drop);
                        let mut j = String::new();
                        if a.is_err() {
                            j = format!("{:?}", known.reanchor(&c).await.map(drop));
                        }
                        t += &format!("\n  r{round} {} {q:?} {a:?} {j}", x.name);
                    }
                    let d = Dev::new(&s);
                    let x = d
                        .client()
                        .onboarding()
                        .login_with_emergency_kit(k.link.clone(), p.as_str().into(), info("kit"))
                        .await
                        .map(drop);
                    t += &format!("\n  r{round} KIT {x:?}");
                }
                if let Ok(v) = &v {
                    let ids: BTreeSet<_> = v.keys().chain(want.keys()).collect();
                    for k in ids.into_iter().filter(|k| v.get(k) != want.get(k)) {
                        t += &format!("\n  {k:?} here {:?} there {:?}", v.get(k), want.get(k));
                    }
                }
                println!("HEAL {t}");
                o.bad.push(format!("KIT DEVICE {p:?} {x:?} {y:?} all: {t}"));
            }
            if let (Some(code), Ok(true)) = (&code, c.account().has_recovery_code().await) {
                let d = Dev::new(&s);
                let n = d.client();
                let new = NewDevice {
                    kit: k.link.clone(),
                    device: info("code"),
                };
                let x = n
                    .onboarding()
                    .login_with_recovery_code(
                        Some(new),
                        code.as_str().into(),
                        "a very new password".into(),
                    )
                    .await
                    .map(drop);
                let v = snaps(&n).await;
                if v.as_ref() != Ok(&want) {
                    o.bad.push(format!("CODE DEVICE {x:?} {v:?}"));
                } else {
                    o.log.push("code device fine".into());
                }
            }
        }
    }
    for (name, v, f) in files {
        let r = import(&c, f).await;
        let now = tokens(&snaps(&c).await.unwrap());
        for i in v.values() {
            for t in [&i.pw, &i.notes] {
                if !now.contains(t) {
                    o.bad.push(format!("EXPORT of {name} lacks {t}: {r:?}"));
                }
            }
        }
        o.log.push(format!("export of {name}: {r:?}"));
    }
    o.log.push(format!(
        "FINE items={} told={} conflicts={} devs={:?}",
        want.len(),
        m.lock().unwrap().t.values().filter(|t| t.told).count(),
        want.values().map(|s| s.conflicts.len()).sum::<usize>(),
        devs.iter()
            .map(|m| (&m.name, m.gone, m.export))
            .collect::<Vec<_>>()
    ));
}

/// Which seeds: see the head of this file.
#[tokio::test(flavor = "multi_thread")]
async fn final_loss() {
    let env = |n: &str| std::env::var(n).ok().map(|v| v.parse::<u64>().unwrap());
    let steps = env("PR_STEPS").unwrap_or(40) as usize;
    let seeds: Vec<(u64, bool)> = match (env("PR_SEED_BASE"), env("PR_SEEDS")) {
        (None, None) => vec![(1, false), (2, true)],
        (base, n) => {
            let (base, restores) = (base.unwrap_or(0), env("PR_RESTORES") == Some(1));
            (base..base + n.unwrap_or(1))
                .map(|s| (s, restores))
                .collect()
        }
    };
    let mut bad = 0;
    for (seed, restores) in seeds {
        match run(seed, restores, steps).await {
            Ok(log) => {
                println!("seed {seed} ok {}", log.last().unwrap());
                for l in &log {
                    if l.contains("ONLY") || std::env::var("PR_LOG").is_ok() {
                        println!("   {l}");
                    }
                }
            }
            Err(e) => {
                bad += 1;
                println!("BAD {e}");
            }
        }
    }
    assert_eq!(bad, 0);
}

/// A backup, a password changed on a device that is lost afterwards, and a
/// restored server: the kit that the other device shows after the newest
/// password was typed there has to open the account (`spec/api.md` §2.6: a
/// missing verifier is set "at the next master password it sees").
async fn shown_kit(name: &str, unlock_with_new: bool) {
    const NEW: &str = "another horse battery staple";
    let mut s = Server::start(name);
    let d = Dev::new(&s);
    let a = d.client();
    let kit = a
        .onboarding()
        .create_account(&s.invite, PW.into(), info("a"))
        .await
        .unwrap();
    let db = Dev::new(&s);
    let b = db.client();
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), PW.into(), info("b"))
        .await
        .unwrap();
    s.backup_no(0);
    a.sync().now().await.unwrap();
    a.account()
        .change_password(PW.into(), NEW.into())
        .await
        .unwrap();
    b.sync().now().await.unwrap();
    drop((a, d, b));
    s.restore_no(0);
    // b goes on alone.
    let with = if unlock_with_new { NEW } else { PW };
    let b = db.reopen_with(with).await.unwrap();
    end_phase_here(&b).await.unwrap().unwrap();
    b.sync().now().await.unwrap();
    println!("status {:?}", b.status());
    let kit = b.account().emergency_kit(pw_proof(NEW)).await.unwrap();
    let mut out = Vec::new();
    for p in [NEW, PW] {
        let n = Dev::new(&s).client();
        out.push(
            n.onboarding()
                .login_with_emergency_kit(kit.link.clone(), p.into(), info("new"))
                .await
                .map(drop),
        );
    }
    println!("sign-in with the new and the old password: {out:?}");
    assert!(out[0].is_ok(), "{out:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn shown_kit_after_the_new_password() {
    shown_kit("kn", true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shown_kit_after_the_older_password() {
    shown_kit("ko", false).await;
}

/// The same without anything unusual: the only device stays open while the
/// server is set back to a backup from before the password change.
#[tokio::test(flavor = "multi_thread")]
async fn shown_kit_of_a_device_that_stayed_open() {
    const NEW: &str = "another horse battery staple";
    let mut s = Server::start("ks");
    let d = Dev::new(&s);
    let a = d.client();
    a.onboarding()
        .create_account(&s.invite, PW.into(), info("a"))
        .await
        .unwrap();
    s.backup_no(0);
    a.sync().now().await.unwrap();
    a.account()
        .change_password(PW.into(), NEW.into())
        .await
        .unwrap();
    s.restore_no(0);
    for _ in 0..3 {
        let _ = a.sync().now().await;
    }
    println!("phase {:?}", end_phase_here(&a).await);
    a.sync().now().await.unwrap();
    let kit = a.account().emergency_kit(pw_proof(NEW)).await.unwrap();
    let mut out = Vec::new();
    for again in [false, true] {
        if again {
            a.lock().await.unwrap();
            a.unlock_with_password(NEW.into()).await.unwrap();
        }
        let n = Dev::new(&s).client();
        out.push(
            n.onboarding()
                .login_with_emergency_kit(kit.link.clone(), NEW.into(), info("new"))
                .await
                .map(drop),
        );
    }
    println!("sign-in before and after one more unlock: {out:?}");
    assert!(out[0].is_ok(), "{out:?}");
}

/// The same with programs that are started again each time.
#[tokio::test(flavor = "multi_thread")]
async fn shown_kit_after_fresh_starts() {
    const NEW: &str = "another horse battery staple";
    let mut s = Server::start("kf");
    let d = Dev::new(&s);
    let a = d.client();
    a.onboarding()
        .create_account(&s.invite, PW.into(), info("a"))
        .await
        .unwrap();
    s.backup_no(0);
    a.sync().now().await.unwrap();
    a.account()
        .change_password(PW.into(), NEW.into())
        .await
        .unwrap();
    s.restore_no(0);
    for _ in 0..3 {
        let _ = a.sync().now().await;
    }
    println!("phase {:?}", end_phase_here(&a).await);
    a.sync().now().await.unwrap();
    let kit = a.account().emergency_kit(pw_proof(NEW)).await.unwrap();
    drop(a);
    let mut out = Vec::new();
    for i in 0..5 {
        if i > 0 {
            let c = d.reopen_with(NEW).await.unwrap();
            if i > 1 {
                c.sync().now().await.unwrap();
            }
            drop(c);
        }
        let n = Dev::new(&s).client();
        out.push(
            n.onboarding()
                .login_with_emergency_kit(kit.link.clone(), NEW.into(), info("new"))
                .await
                .map(drop),
        );
    }
    println!("sign-in after 0..4 fresh starts: {out:?}");
    assert!(out[1].is_ok(), "{out:?}");
}

/// The backup is restored twice. b brought its newer password back after the
/// first time; after the second one the owner goes on without b. When b
/// turns up again it says "server not trusted", and nothing it does may
/// touch the account: the kit has to stay valid.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_device_leaves_the_kit_alone() {
    const P2: &str = "another horse battery staple";
    const P3: &str = "third horse battery staple";
    let mut s = Server::start("lt");
    let d = Dev::new(&s);
    let a = d.client();
    let kit = a
        .onboarding()
        .create_account(&s.invite, PW.into(), info("a"))
        .await
        .unwrap();
    let db = Dev::new(&s);
    let b = db.client();
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), PW.into(), info("b"))
        .await
        .unwrap();
    for c in [&a, &b, &a] {
        c.sync().now().await.unwrap();
    }
    s.backup_no(0);
    b.account()
        .change_password(PW.into(), P2.into())
        .await
        .unwrap();
    s.restore_no(0);
    println!(
        "b brings its password back {:?}",
        b.sync().now().await.map(drop)
    );
    drop(b);
    s.restore_no(0);
    println!("a goes on without b {:?}", end_phase_here(&a).await);
    a.sync().now().await.unwrap();
    a.account()
        .change_password(PW.into(), P3.into())
        .await
        .unwrap();
    let k = a.account().emergency_kit(pw_proof(P3)).await.unwrap();
    let try_kit = async || {
        let n = Dev::new(&s).client();
        n.onboarding()
            .login_with_emergency_kit(k.link.clone(), P3.into(), info("new"))
            .await
            .map(drop)
    };
    println!("kit before b is started: {:?}", try_kit().await);
    let b = db.reopen_with(P2).await.unwrap();
    println!(
        "b {:?} {:?}",
        b.sync().now().await.map(drop),
        b.status().trust
    );
    let mut out = vec![try_kit().await];
    for _ in 0..3 {
        let a = d.reopen_with(P3).await.unwrap();
        a.sync().now().await.unwrap();
        out.push(try_kit().await);
    }
    println!("kit after b, and after three starts of a: {out:?}");
    println!("a says {:?}", d.reopen_with(P3).await.unwrap().status());
    assert!(out.iter().all(Result::is_ok), "{out:?}");
}

/// Seed 700013 in small. The same backup is restored twice. After the first
/// time the owner goes on without b, whose last change is on a line of its
/// own, and may renew the keys. After the second one b comes first or later.
/// Whoever comes first: in the end every device has everything, and the kit
/// shown last signs in (ADR 0838).
async fn dead_branch(name: &str, b_first: bool, rotate: bool) {
    let mut s = Server::start(name);
    let a = Dev::new(&s).client();
    let kit = a
        .onboarding()
        .create_account(&s.invite, PW.into(), info("a"))
        .await
        .unwrap();
    let b = Dev::new(&s).client();
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), PW.into(), info("b"))
        .await
        .unwrap();
    for c in [&a, &b, &a] {
        c.sync().now().await.unwrap();
    }
    s.backup_no(0);
    b.vault().create(login("from b", "pwb")).await.unwrap();
    b.sync().now().await.unwrap();
    s.restore_no(0);
    a.vault().create(login("from a", "pwa")).await.unwrap();
    end_phase_here(&a).await.expect("a phase").unwrap();
    if rotate {
        rotate_keys(&a, pw_proof(PW)).await.unwrap();
        a.account().emergency_kit(pw_proof(PW)).await.unwrap();
        a.account().confirm_rotation_kit().await.unwrap();
    }
    a.sync().now().await.unwrap();
    assert!(b.sync().now().await.is_err());
    s.restore_no(0);
    if b_first {
        println!("b first {:?} {:?}", b.sync().now().await, b.status().trust);
    }
    for i in 0..4 {
        for (n, c) in [("a", &a), ("b", &b)] {
            println!("{i} {n} {:?} {:?}", c.sync().now().await, c.status().trust);
            println!("{i} {n} finish {:?}", end_phase_here(c).await);
        }
    }
    for c in [&a, &b] {
        if c.sync().reanchor_preview().await.unwrap().needed {
            c.sync().reanchor(PW.into()).await.unwrap();
        }
    }
    for c in [&a, &b, &a] {
        c.sync().now().await.unwrap();
    }
    let kit = a.account().emergency_kit(pw_proof(PW)).await.unwrap();
    let new = Dev::new(&s).client();
    new.onboarding()
        .login_with_emergency_kit(kit.link, PW.into(), info("new"))
        .await
        .unwrap();
    new.sync().now().await.unwrap();
    for c in [&a, &b, &new] {
        let list = c.vault().list(ListFilter::default()).await.unwrap();
        let names: BTreeSet<String> = list.into_iter().map(|i| i.name).collect();
        assert_eq!(names, ["from a", "from b"].map(String::from).into());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_branch_comes_first_after_new_keys() {
    dead_branch("d1", true, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_branch_comes_later_after_new_keys() {
    dead_branch("d2", false, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_branch_comes_first_same_keys() {
    dead_branch("d3", true, false).await;
}
