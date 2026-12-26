// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! One `passreachd`, the attack server in front of it, and a victim with an
//! account and two items.

use core::time::Duration;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::real::RealClient;
use pr_client::{
    AccessProof, BoxFuture, Client, ClientError, ClientResult, DeviceInfo, DevicePlatform,
    FieldDraft, FieldKind, ItemDraft, ListFilter, LockState, NewDevice, SecretBytes, SecretString,
    SyncReport, TrustState,
};
use pr_evil_server::{EvilServer, ServerKey, attacks};
use pr_store::MemoryStore;
use pr_sync::native::HyperHttp;

pub const PW: &str = "correct horse battery staple";

/// Far more than any honest call or refusal takes, also on a busy machine.
const LIMIT: Duration = Duration::from_secs(60);

/// A call of the client that must end. Without a limit a lost check shows
/// as a test that hangs: the client asks a server that never satisfies it
/// again and again.
pub async fn ends<T>(what: &str, call: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, call)
        .await
        .unwrap_or_else(|_| panic!("{what} did not end within {LIMIT:?}"))
}

/// `$PASSREACHD_BIN`, or `passreachd` in the target directory this test
/// was built into (`target/<profile>/`, somewhere above the test binary).
fn passreachd() -> PathBuf {
    if let Some(p) = std::env::var_os("PASSREACHD_BIN") {
        return p.into();
    }
    let name = format!("passreachd{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|d| d.join(&name))
        .find(|p| p.is_file())
        .expect("no passreachd: run `just attack-test`, or `cargo build -p pr-server` first")
}

/// A running `passreachd` with its data directory; both go on drop.
struct Server {
    child: Child,
    dir: PathBuf,
    base: String,
    invite: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !self.dir.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Server {
    fn start() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "pr-attack-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self::run(dir, "0")
    }

    fn run(dir: PathBuf, port: &str) -> Self {
        let mut child = Command::new(passreachd())
            .arg("--data")
            .arg(dir.join("data"))
            .args([
                "--port",
                port,
                "--new-invite",
                "--no-rate-limits",
                "--no-request-log",
            ])
            .env_remove("CREDENTIALS_DIRECTORY")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut server = Server {
            child,
            dir,
            base: String::new(),
            invite: String::new(),
        };
        while server.invite.is_empty() {
            let mut line = String::new();
            assert!(out.read_line(&mut line).unwrap() > 0, "passreachd ended");
            if let Some(v) = line.strip_prefix("base URL") {
                server.base = v.trim().to_owned();
            }
            if let Some(v) = line.strip_prefix("invite") {
                server.invite = v.trim().to_owned();
            }
        }
        // Keep the pipe open until the server ends.
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut out, &mut std::io::sink());
        });
        server
    }

    /// passreachd's own `backup-key`, `backup` or `restore`.
    fn tool(&self, cmd: &str, args: &[(&str, &str)]) {
        let mut c = Command::new(passreachd());
        c.arg(cmd);
        for (option, name) in args {
            c.arg(option).arg(self.dir.join(name));
        }
        let o = c.output().unwrap();
        assert!(o.status.success(), "{cmd}: {o:?}");
    }
}

/// Secure slots in memory (stands in for the OS keychain).
#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>);

impl Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        pr_crypto::random_bytes(buf).map_err(|_| PlatformError::Unavailable)
    }
    fn now(&self) -> u64 {
        std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()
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

/// A client with its own storage that can be restarted.
pub struct Device {
    pub client: Arc<RealClient>,
    pub store: Arc<MemoryStore>,
    slots: Arc<Slots>,
}

impl Device {
    pub fn new() -> Self {
        let store = Arc::new(MemoryStore::new());
        let slots = Arc::new(Slots::default());
        Self {
            client: Self::open(&store, &slots),
            store,
            slots,
        }
    }

    fn open(store: &Arc<MemoryStore>, slots: &Arc<Slots>) -> Arc<RealClient> {
        Arc::new(RealClient::with_storage(
            Arc::new(HyperHttp::new()),
            store.clone(),
            slots.clone(),
        ))
    }

    /// Another process of the program on the same storage.
    pub fn second_process(&self) -> Self {
        let (store, slots) = (self.store.clone(), self.slots.clone());
        let client = Self::open(&store, &slots);
        Self {
            client,
            store,
            slots,
        }
    }

    /// The program ends and starts again; `load` is up to the caller.
    pub fn restart(&mut self) {
        self.client = Self::open(&self.store, &self.slots);
    }

    pub async fn load(&self) -> ClientResult<()> {
        ends("load", self.client.load()).await.map(drop)
    }

    pub async fn unlock(&self) -> ClientResult<()> {
        let r = self.client.unlock_with_password(SecretString::from(PW));
        ends("unlock", r).await.map(drop)
    }

    pub async fn sync(&self) -> ClientResult<SyncReport> {
        ends("sync", self.client.sync().now()).await
    }

    /// Name, subtitle and revision of every item, sorted.
    pub async fn items(&self) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        let list = self.client.vault().list(ListFilter::default()).await;
        for i in list.unwrap() {
            let view = self.client.vault().get(i.id).await.unwrap();
            out.push((i.name, view.revision));
        }
        out.sort();
        out
    }

    pub fn is_unlocked(&self) -> bool {
        self.client.status().lock == LockState::Unlocked
    }
}

pub fn info(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

pub fn login(name: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", "alice"),
            FieldDraft::new(FieldKind::Password, "Password", "s3cret"),
        ],
        ..ItemDraft::default()
    }
}

pub struct World {
    server: Server,
    pub evil: EvilServer,
    pub victim: Device,
    /// The victim's emergency kit (with the attack server's address).
    pub kit: SecretString,
}

impl World {
    /// The victim's account with the items "Bank" and "Mail", synced in two
    /// commits.
    pub async fn new() -> Self {
        let server = Server::start();
        let key = ServerKey::from_data_dir(&server.dir.join("data")).unwrap();
        let evil = EvilServer::start("127.0.0.1:0".parse().unwrap(), &server.base, key)
            .await
            .unwrap();
        let token: [u8; 32] = pr_mock_server::util::unhex(&server.invite)
            .unwrap()
            .try_into()
            .unwrap();
        let link = pr_client::real::invite_link(&evil.base_url(), &evil.server_id(), &token);
        let victim = Device::new();
        let kit = victim
            .client
            .onboarding()
            .create_account(&link, SecretString::from(PW), info("victim"))
            .await
            .expect("create the account")
            .link;
        victim.client.vault().create(login("Mail")).await.unwrap();
        victim.sync().await.expect("honest sync");
        victim.client.vault().create(login("Bank")).await.unwrap();
        victim.sync().await.expect("honest sync");
        Self {
            server,
            evil,
            victim,
            kit,
        }
    }

    /// The administrator makes a backup of the genuine server.
    pub fn backup(&self) {
        self.server.tool("backup-key", &[("--out", "key")]);
        let files = [("--data", "data"), ("--key", "key"), ("--out", "backup")];
        self.server.tool("backup", &files);
    }

    /// The genuine server comes back from that backup, at the same address.
    pub fn restore(&mut self) {
        let _ = self.server.child.kill();
        let _ = self.server.child.wait();
        std::fs::remove_dir_all(self.server.dir.join("data")).unwrap();
        let files = [("--from", "backup"), ("--key", "key"), ("--data", "data")];
        self.server.tool("restore", &files);
        let port = self.server.base.rsplit(':').next().unwrap().to_owned();
        // The old value must not remove the directory when it goes.
        let dir = std::mem::take(&mut self.server.dir);
        self.server = Server::run(dir, &port);
    }

    /// The genuine server, past the attack server.
    pub fn genuine_url(&self) -> &str {
        &self.server.base
    }

    /// Switches a named attack on.
    pub fn attack(&self, name: &str) {
        self.evil
            .attack(attacks::by_name(name).unwrap_or_else(|| panic!("no attack {name}")));
    }

    /// Requests that reached the genuine server since `from`.
    pub fn seen_since(&self, from: usize) -> Vec<String> {
        self.evil
            .history()
            .iter()
            .skip(from)
            .map(|r| format!("{} {}", r.request.method, r.request.path()))
            .collect()
    }

    /// A new device signs in with the kit.
    pub async fn kit_login(&self) -> (Device, ClientResult<()>) {
        let d = Device::new();
        let onboarding = d.client.onboarding();
        let login = onboarding.login_with_emergency_kit(self.kit.clone(), PW.into(), info("new"));
        let r = ends("kit login", login).await.map(drop);
        (d, r)
    }

    /// The victim creates a recovery code.
    pub async fn recovery_code(&self) -> SecretString {
        let account = self.victim.client.account();
        let proof = AccessProof::Password(PW.into());
        account.create_recovery_code(proof).await.unwrap()
    }

    /// A new device signs in with the kit and a recovery code.
    pub async fn recovery_login(&self, code: SecretString) -> (Device, ClientResult<()>) {
        let d = Device::new();
        let device = NewDevice {
            kit: self.kit.clone(),
            device: info("recovered"),
        };
        let onboarding = d.client.onboarding();
        let new = "another long enough password".into();
        let login = onboarding.login_with_recovery_code(Some(device), code, new);
        let r = ends("recovery login", login).await.map(drop);
        (d, r)
    }

    /// Under the current attack `sync` is refused every time and nothing
    /// changes on the device.
    pub async fn refuse_sync(&self, want: Refusal) {
        let before = self.victim.items().await;
        for _ in 0..2 {
            let r = self.victim.sync().await;
            assert!(self.evil.fired() > 0, "the attack never fired: {r:?}");
            want.check(r);
            assert_eq!(self.victim.items().await, before, "data was taken over");
        }
    }

    /// The whole check of an attack on a running client:
    /// [`World::refuse_sync`], local changes are kept, and an honest server
    /// is accepted again afterwards.
    pub async fn sync_is_refused(&self, want: Refusal) {
        let before = self.victim.items().await;
        self.refuse_sync(want).await;
        if want == Refusal::Untrusted {
            let trust = self.victim.client.status().trust;
            assert!(
                matches!(trust, TrustState::ServerUntrusted { .. }),
                "{trust:?}"
            );
        }
        if want == Refusal::Behind {
            let trust = self.victim.client.status().trust;
            let behind = [TrustState::ServerBehind, TrustState::Restoring];
            assert!(behind.contains(&trust), "{trust:?}");
        }
        let vault = self.victim.client.vault();
        vault.create(login("Written under attack")).await.unwrap();
        want.check(self.victim.sync().await);
        assert_eq!(self.victim.items().await.len(), before.len() + 1);
        self.evil.honest();
        self.victim.sync().await.expect("honest again");
        let status = self.victim.client.status();
        assert_eq!((status.trust, status.pending_writes), (TrustState::Ok, 0));
    }
}

impl World {
    /// The program ends and starts again under the attack. An attack is no
    /// reason to stay locked (ADR 0726): the device opens its own copy, takes
    /// nothing over, and shows after the start what is wrong. An answer that
    /// does not even decode counts as no answer.
    pub async fn opens_its_own_copy(&mut self, want: Refusal) {
        let before = self.victim.items().await;
        self.victim.restart();
        self.victim.load().await.expect("starts from its own copy");
        let trust = self.victim.client.status().trust;
        let shown = match want {
            Refusal::Identity => trust == TrustState::ServerIdentityMismatch,
            Refusal::Malformed => trust == TrustState::Ok,
            Refusal::Behind => trust == TrustState::ServerBehind,
            _ => matches!(trust, TrustState::ServerUntrusted { .. }),
        };
        assert!(shown, "expected {want:?}, the status shows {trust:?}");
        self.victim.unlock().await.expect("opens its own copy");
        assert!(self.victim.is_unlocked());
        assert_eq!(self.victim.items().await, before, "data was taken over");
        self.evil.honest();
        self.victim.sync().await.expect("honest again");
        assert_eq!(self.victim.client.status().trust, TrustState::Ok);
    }
}

/// How the client must refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `ServerIdentityMismatch`: the answer is not the pinned server's.
    Identity,
    /// `ServerUntrusted`: the server broke a rule (`spec/errors.md` §2).
    /// The sub-code is not compared here; `commits` checks the reason
    /// underneath.
    Untrusted,
    /// `ServerBehind` (`spec/protocol.md` §6.9): the server shows an older
    /// state, which can be an honest restore. The client sends what is missing
    /// again; if the server still shows the old state, the sync fails with
    /// `ChainConflict` or `Restoring`.
    Behind,
    /// The answer does not decode.
    Malformed,
    /// `PairingMismatch`.
    Pairing,
    /// `PairingAlreadyAnswered`: someone else used the pairing link first.
    Answered,
}

impl Refusal {
    #[track_caller]
    pub fn check<T: core::fmt::Debug>(self, r: ClientResult<T>) {
        let e = match r {
            Ok(v) => panic!("the attack was accepted: {v:?}"),
            Err(e) => e,
        };
        let ok = match (self, &e) {
            (Self::Identity, ClientError::ServerIdentityMismatch { .. })
            | (Self::Untrusted, ClientError::ServerUntrusted { .. })
            | (Self::Pairing, ClientError::PairingMismatch)
            | (Self::Answered, ClientError::PairingAlreadyAnswered) => true,
            (Self::Behind, ClientError::Server { code }) => {
                code == "ChainConflict" || code == "Restoring"
            }
            (Self::Malformed, ClientError::Internal { detail }) => detail.starts_with("Decode("),
            _ => false,
        };
        assert!(ok, "expected {self:?}, got {e:?}");
    }
}

/// One `#[test]` per line, each running `$run(attack name, refusal)`.
macro_rules! cases {
    ($run:path; $($test:ident: $name:literal => $want:expr;)*) => {
        $(
            #[tokio::test(flavor = "multi_thread")]
            async fn $test() {
                $run($name, $want).await;
            }
        )*
    };
}
pub(crate) use cases;
