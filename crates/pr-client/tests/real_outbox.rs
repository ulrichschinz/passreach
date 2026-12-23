// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The local outbox (ADR 0720 to 0722): an acknowledged change is never
//! lost, whatever happens to the network, the process, the disk or the
//! account's keys. First one test per known failure, then the migration of
//! the previous disk format, then random work with random faults.
//!
//! `OUTBOX_SEEDS` (default 3), `OUTBOX_SEED` (first seed), `OUTBOX_STEPS`
//! (default 60) set the size of the random run; `OUTBOX_FULL=1` cuts a
//! rotation off at every single write instead of every third.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pr_client::real::{RealClient, invite_link};
use pr_client::*;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{MemoryStore, Store};
use pr_sync::native::HyperHttp;
use pr_sync::{HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};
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
        self.key
            .sign(pr_crypto::labels::SERVER_RESPONSE, input)
            .unwrap()
    }
}

/// Secure slots, and a password KDF that costs nothing: these tests unlock
/// hundreds of times. `argon2` switches to the real one.
#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>, AtomicBool);
impl platform::Platform for Slots {
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        _m_kib: u32,
        _t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, platform::PlatformError>>> {
        if self.1.load(SeqCst) {
            return None;
        }
        let key = pr_crypto::h(&[password.expose(), &salt].concat());
        Some(Box::pin(async move { Ok(SecretBytes::from(key.to_vec())) }))
    }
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
        self.0
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.expose().to_vec());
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

/// Requests whose `METHOD url` contains `what` stop here once: `reached`
/// is signalled, and the request goes on after `go`.
struct Pause {
    what: &'static str,
    reached: Arc<Notify>,
    go: Arc<Notify>,
}

/// The network of one device, with faults.
#[derive(Default)]
struct Net {
    inner: HyperHttp,
    offline: AtomicBool,
    /// Vault commit uploads fail as if the connection was gone.
    no_push: AtomicBool,
    /// Uploads arrive; their answers do not.
    lose_push_answer: AtomicBool,
    pause: Mutex<Option<Pause>>,
}
impl Net {
    fn pause_at(&self, what: &'static str) -> (Arc<Notify>, Arc<Notify>) {
        let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        *self.pause.lock().unwrap() = Some(Pause {
            what,
            reached: reached.clone(),
            go: go.clone(),
        });
        (reached, go)
    }
}
impl pr_sync::Http for Net {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let line = format!("{} {}", req.method, req.url);
            let p = {
                let mut g = self.pause.lock().unwrap();
                if g.as_ref().is_some_and(|p| line.contains(p.what)) {
                    g.take()
                } else {
                    None
                }
            };
            if let Some(p) = p {
                p.reached.notify_one();
                p.go.notified().await;
            }
            let push = req.method == "POST" && req.url.ends_with("/commits");
            if self.offline.load(SeqCst) || (push && self.no_push.load(SeqCst)) {
                return Err(SyncError::Offline);
            }
            let r = self.inner.send(req).await;
            if push && self.lose_push_answer.load(SeqCst) {
                return Err(SyncError::Offline);
            }
            r
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.inner.stream(req)
    }
}

/// One device: its network, disk and secure slots survive a "kill".
struct Dev {
    net: Arc<Net>,
    store: Arc<dyn Store>,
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
    fn start(&self) -> Arc<RealClient> {
        Arc::new(RealClient::with_storage(
            self.net.clone(),
            self.store.clone(),
            self.slots.clone(),
        ))
    }
    async fn reopen(&self) -> ClientResult<Arc<RealClient>> {
        let c = self.start();
        c.load().await?;
        c.unlock_with_password(SecretString::from(PW)).await?;
        Ok(c)
    }
}

fn info(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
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
    AccessProof::Password(SecretString::from(PW))
}
fn login(name: &str, user: &str, pw: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", user),
            FieldDraft::new(FieldKind::Password, "Password", pw),
        ],
        ..ItemDraft::default()
    }
}
/// What an edit form sends back for an item it showed.
fn form(v: &ItemView) -> ItemDraft {
    ItemDraft {
        template: v.summary.template.clone(),
        name: v.summary.name.clone(),
        fields: v
            .fields
            .iter()
            .map(|f| FieldDraft {
                field_id: Some(f.field_id.clone()),
                kind: f.kind.clone(),
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: match &f.value {
                    FieldValue::Plain { value } => {
                        FieldInput::Set(SecretString::from(value.as_str()))
                    }
                    _ => FieldInput::Keep,
                },
            })
            .collect(),
        uris: v.uris.clone(),
        tags: v.summary.tags.clone(),
        notes: v.notes.clone(),
        favorite: v.summary.favorite,
        reprompt: v.summary.reprompt,
        sigil_override: v.sigil_override.clone(),
    }
}
async fn mock() -> (MockServer, String) {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let m = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    })
    .await
    .unwrap();
    let link = invite_link(&m.base_url(), &m.server_id(), &m.add_invite(None));
    (m, link)
}
async fn account(d: &Dev, link: &str) -> (Arc<RealClient>, EmergencyKit) {
    let c = d.start();
    let kit = c
        .onboarding()
        .create_account(link, SecretString::from(PW), info("first"))
        .await
        .unwrap();
    (c, kit)
}
async fn join(d: &Dev, kit: &EmergencyKit, name: &str) -> Arc<RealClient> {
    let c = d.start();
    c.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), info(name))
        .await
        .unwrap();
    c
}
async fn names(c: &RealClient) -> Vec<String> {
    let mut n: Vec<String> = c
        .vault()
        .list(ListFilter::default())
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect();
    n.sort();
    n
}
fn plain(v: &ItemView, label: &str) -> String {
    v.fields
        .iter()
        .find(|f| f.label == label)
        .map(|f| match &f.value {
            FieldValue::Plain { value } => value.clone(),
            _ => "<hidden>".into(),
        })
        .unwrap_or_else(|| "<gone>".into())
}
async fn secret(c: &RealClient, id: &ItemId, label: &str) -> String {
    let v = c.vault().get(id.clone()).await.unwrap();
    let f = v.fields.iter().find(|f| f.label == label).unwrap();
    let FieldValue::Hidden { handle } = &f.value else {
        panic!("not hidden")
    };
    c.vault()
        .reveal(handle.clone())
        .await
        .unwrap()
        .expose()
        .to_owned()
}

// ------------------------------------------------------ known failures --

/// The upload arrived, its answer did not; the user edits again. The newest
/// edit of the only device must win.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_push_answer_does_not_revert_the_next_edit() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (a, _) = account(&da, &link).await;
    let id = a
        .vault()
        .create(login("Mail", "u0", "pw-0"))
        .await
        .unwrap()
        .summary
        .id;
    a.sync().now().await.unwrap();
    let edit = async |user: &str, pw: &str| {
        let v = a.vault().get(id.clone()).await.unwrap();
        let mut d = form(&v);
        d.fields[0].value = FieldInput::Set(SecretString::from(user));
        d.fields[1].value = FieldInput::Set(SecretString::from(pw));
        a.vault().update(id.clone(), v.revision, d).await.unwrap();
    };
    edit("u1", "pw-1").await;
    da.net.lose_push_answer.store(true, SeqCst);
    assert!(a.sync().now().await.is_err());
    da.net.lose_push_answer.store(false, SeqCst);
    edit("u2", "pw-2").await;
    a.sync().now().await.unwrap();
    let v = a.vault().get(id.clone()).await.unwrap();
    assert_eq!(
        (plain(&v, "Username"), secret(&a, &id, "Password").await),
        ("u2".into(), "pw-2".into())
    );
}

/// An item deleted for good while its first upload is under way stays deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_during_the_upload_is_not_lost() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (a, _) = account(&da, &link).await;
    let id = a
        .vault()
        .create(login("Oops", "u", "pw"))
        .await
        .unwrap()
        .summary
        .id;
    a.vault().trash(id.clone()).await.unwrap();
    let (reached, go) = da.net.pause_at("POST http");
    let a2 = a.clone();
    let sync = tokio::spawn(async move { a2.sync().now().await });
    reached.notified().await;
    a.vault().delete_forever(id.clone()).await.unwrap();
    go.notify_one();
    sync.await.unwrap().unwrap();
    a.sync().now().await.unwrap();
    assert!(a.vault().get(id).await.is_err(), "the deleted item is back");
}

/// Two devices write large notes offline: the merged item exceeds 256 KiB.
/// Nothing acknowledged may vanish.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_that_gets_too_large_keeps_the_local_change() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    let id = a
        .vault()
        .create(login("Doc", "u", "pw"))
        .await
        .unwrap()
        .summary
        .id;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "second").await;
    for (c, ch) in [(&a, "A"), (&b, "B")] {
        let v = c.vault().get(id.clone()).await.unwrap();
        let mut d = form(&v);
        d.notes = ch.repeat(150 * 1024);
        c.vault().update(id.clone(), v.revision, d).await.unwrap();
    }
    b.sync().now().await.unwrap();
    let first = a.sync().now().await;
    let second = a.sync().now().await;
    // The item keeps B's note, A's became an item of its own, everywhere.
    assert_eq!(first.unwrap().new_conflicts, 1);
    second.unwrap();
    b.sync().now().await.unwrap();
    for c in [&a, &b] {
        let mut notes = Vec::new();
        for i in c.vault().list(ListFilter::default()).await.unwrap() {
            let v = c.vault().get(i.id.clone()).await.unwrap();
            notes.push((i.id == id, v.notes.chars().next().unwrap()));
        }
        notes.sort_unstable();
        assert_eq!(notes, [(false, 'A'), (true, 'B')]);
    }
}

/// One refused change (item too large) must not block every later one.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_item_does_not_block_the_vault() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (a, _) = account(&da, &link).await;
    let mut big = login("Big", "u", "pw");
    big.notes = "x".repeat(300 * 1024);
    assert!(a.vault().create(big).await.is_err());
    let next = a.vault().create(login("Small", "u", "pw")).await;
    let sync = a.sync().now().await;
    assert!(
        next.is_ok() && sync.is_ok(),
        "next save {:?}, sync {sync:?}",
        next.err()
    );
}

/// A change that one process saw on the shared disk and another one sent
/// is an item of the vault, not one that this process deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_sent_by_the_other_process_stays() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (first, _) = account(&da, &link).await;
    let second = da.reopen().await.unwrap();
    let new = |c: &Arc<RealClient>, name: &'static str| {
        let c = c.clone();
        async move {
            let r = c.vault().create(login(name, "u", "pw")).await;
            r.map(|_| ()).unwrap();
        }
    };
    new(&first, "One").await;
    // Takes "One" over from the disk while it writes "Two".
    new(&second, "Two").await;
    first.sync().now().await.unwrap();
    new(&second, "Three").await;
    second.sync().now().await.unwrap();
    first.sync().now().await.unwrap();
    for c in [&first, &second, &da.reopen().await.unwrap()] {
        assert_eq!(names(c).await, ["One", "Three", "Two"]);
        assert_eq!(c.status().pending_writes, 0);
    }
}

/// A device with an unsent offline edit was locked while another device
/// rotated the keys and confirmed the kit.
#[tokio::test(flavor = "multi_thread")]
async fn offline_edit_survives_a_key_rotation_elsewhere() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    a.vault().create(login("Mail", "u", "pw")).await.unwrap();
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "second").await;
    b.lock().await.unwrap();
    b.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    db.net.offline.store(true, SeqCst);
    b.vault()
        .create(login("OfflineEdit", "u", "pw"))
        .await
        .unwrap();
    drop(b);
    rotate_keys(&a, proof()).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    db.net.offline.store(false, SeqCst);
    let b = db.reopen().await;
    assert!(b.is_ok(), "B cannot unlock any more: {:?}", b.err());
    assert_eq!(names(&b.unwrap()).await, ["Mail", "OfflineEdit"]);
}

/// The connection drops right after the server applied the rotation, before
/// the re-encrypted vaults were uploaded; then the process restarts.
#[tokio::test(flavor = "multi_thread")]
async fn rotation_cut_off_before_the_first_upload() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (a, _) = account(&da, &link).await;
    a.vault().create(login("Mail", "u", "pw")).await.unwrap();
    a.sync().now().await.unwrap();
    da.net.no_push.store(true, SeqCst);
    let rotate = rotate_keys(&a, proof()).await;
    assert!(rotate.is_err());
    drop(a);
    da.net.no_push.store(false, SeqCst);
    for round in 1..=3 {
        let c = match da.reopen().await {
            Ok(c) => c,
            Err(e) => panic!("restart {round}: cannot unlock: {e:?}"),
        };
        assert_eq!(names(&c).await, ["Mail"], "restart {round}");
        let s = c.sync().now().await;
        assert!(s.is_ok(), "restart {round}: sync {s:?}");
        c.vault()
            .create(login("Mail", "u", "pw"))
            .await
            .map(|v| v.summary.id)
            .unwrap();
        let id = c.vault().list(ListFilter::default()).await.unwrap()[0]
            .id
            .clone();
        c.vault().trash(id).await.unwrap();
        let r = c.account().rotation_state().await.unwrap();
        eprintln!(
            "restart {round}: rotation {r:?}, pending {}",
            c.status().pending_writes
        );
    }
}

/// As r08; afterwards the user finishes the rotation, and a new device
/// signs in with the new kit.
#[tokio::test(flavor = "multi_thread")]
async fn rotation_cut_off_then_finished_reaches_other_devices() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, _) = account(&da, &link).await;
    a.vault().create(login("Mail", "u", "pw")).await.unwrap();
    a.sync().now().await.unwrap();
    da.net.no_push.store(true, SeqCst);
    assert!(rotate_keys(&a, proof()).await.is_err());
    drop(a);
    da.net.no_push.store(false, SeqCst);
    let a = da.reopen().await.unwrap();
    let s1 = a.sync().now().await;
    let p1 = a.status().pending_writes;
    let rotate = rotate_keys(&a, proof()).await;
    let confirm = a.account().confirm_rotation_kit().await;
    let s2 = a.sync().now().await;
    let p2 = a.status().pending_writes;
    let kit = a.account().emergency_kit(proof()).await.unwrap();
    drop(a);
    let again = da.reopen().await.map(|_| ());
    let b = db.start();
    let joined = b
        .onboarding()
        .login_with_emergency_kit(kit.link, SecretString::from(PW), info("second"))
        .await
        .map(|_| ());
    assert!(
        again.is_ok() && joined.is_ok() && p2 == 0,
        "sync {s1:?} pending {p1}; resume {rotate:?}; confirm {confirm:?}; sync {s2:?} pending {p2};\n\
         own unlock {again:?}; new device {joined:?}"
    );
}

/// Control for r08b: restarts and syncs alone do no harm; resuming the
/// rotation is the step that loses the personal vault key.
#[tokio::test(flavor = "multi_thread")]
async fn resuming_a_cut_off_rotation_keeps_the_vault() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (a, _) = account(&da, &link).await;
    a.vault().create(login("Mail", "u", "pw")).await.unwrap();
    a.sync().now().await.unwrap();
    da.net.no_push.store(true, SeqCst);
    assert!(rotate_keys(&a, proof()).await.is_err());
    drop(a);
    da.net.no_push.store(false, SeqCst);
    for round in 1..=3 {
        let a = da
            .reopen()
            .await
            .unwrap_or_else(|e| panic!("restart {round}: {e:?}"));
        a.sync().now().await.unwrap();
    }
    // The user resumes the rotation; that alone loses the key.
    let a = da.reopen().await.unwrap();
    let r = rotate_keys(&a, proof()).await;
    drop(a);
    let again = da.reopen().await.map(|_| ());
    assert!(again.is_ok(), "resume {r:?}, then unlock {again:?}");
}

/// Two clients on one store file (CLI session agent and a CLI command that
/// asks for the password): both acknowledged changes survive.
#[tokio::test(flavor = "multi_thread")]
async fn two_processes_on_one_store_keep_both_changes() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (agent, _) = account(&da, &link).await;
    da.net.offline.store(true, SeqCst);
    let cli = da.reopen().await.unwrap();
    cli.vault()
        .create(login("FromCli", "u", "pw"))
        .await
        .unwrap();
    drop(cli);
    agent
        .vault()
        .create(login("FromAgent", "u", "pw"))
        .await
        .unwrap();
    drop(agent);
    let c = da.reopen().await.unwrap();
    assert_eq!(names(&c).await, ["FromAgent", "FromCli"]);
}

/// An offline edit and an offline deletion meet a device revocation made
/// elsewhere, whose cut-off lies above the locally stored commits.
#[tokio::test(flavor = "multi_thread")]
async fn offline_changes_survive_a_revocation_elsewhere() {
    let (_m, link) = mock().await;
    let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    let c = join(&dc, &kit, "old phone").await;
    let id = c
        .vault()
        .create(login("Mail", "u0", "pw"))
        .await
        .unwrap()
        .summary
        .id;
    let gone = c
        .vault()
        .create(login("Gone", "u", "pw"))
        .await
        .unwrap()
        .summary
        .id;
    c.vault().trash(gone.clone()).await.unwrap();
    c.sync().now().await.unwrap();
    let b = join(&db, &kit, "laptop").await;
    b.lock().await.unwrap();
    b.unlock_with_password(SecretString::from(PW))
        .await
        .unwrap();
    db.net.offline.store(true, SeqCst);
    let v = b.vault().get(id.clone()).await.unwrap();
    let mut d = form(&v);
    d.fields[0].value = FieldInput::Set(SecretString::from("u1"));
    b.vault().update(id.clone(), v.revision, d).await.unwrap();
    b.vault().delete_forever(gone.clone()).await.unwrap();
    drop(b);
    c.vault().create(login("Later", "u", "pw")).await.unwrap();
    c.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    let old = a
        .devices()
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.name == "old phone")
        .unwrap()
        .id;
    let stay = everyone(&a, Some(&old)).await.unwrap();
    a.devices()
        .revoke(old, WasUnlocked::No, stay, proof())
        .await
        .unwrap();
    db.net.offline.store(false, SeqCst);
    let b = db.reopen().await.unwrap();
    let n = names(&b).await;
    let user = plain(&b.vault().get(id).await.unwrap(), "Username");
    let deleted = b.vault().get(gone).await.is_err();
    assert!(
        n == ["Later", "Mail"] && user == "u1" && deleted,
        "items {n:?}, edited item has user {user}, deletion kept: {deleted}"
    );
}

/// Saves and syncs at the same time: what was acknowledged is on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn saves_during_a_sync_are_on_disk() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (a, _) = account(&da, &link).await;
    let mut lost = Vec::new();
    for round in 0..60 {
        da.net.offline.store(false, SeqCst);
        a.vault()
            .create(login(&format!("s{round}"), "u", "pw"))
            .await
            .unwrap();
        let a2 = a.clone();
        let sync = tokio::spawn(async move { a2.sync().now().await });
        let mut saves = Vec::new();
        for k in 0..4 {
            let a3 = a.clone();
            saves.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(k * 7)).await;
                a3.vault()
                    .create(login(&format!("r{round}-{k}"), "u", "pw"))
                    .await
                    .unwrap();
            }));
        }
        for s in saves {
            s.await.unwrap();
        }
        sync.await.unwrap().unwrap();
        // What a kill at this moment would leave, read offline.
        let want = names(&a).await;
        da.net.offline.store(true, SeqCst);
        if round % 6 == 0 {
            let got = names(&da.reopen().await.unwrap()).await;
            lost.extend(want.into_iter().filter(|n| !got.contains(n)));
        }
    }
    assert!(lost.is_empty(), "acknowledged but not on disk: {lost:?}");
}

/// A store that can hold one write back, as a preempted thread would.
struct SlowStore {
    inner: MemoryStore,
    hold: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}
impl Store for SlowStore {
    fn get(
        &self,
        t: pr_store::Table,
        k: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        self.inner.get(t, k)
    }
    fn scan(
        &self,
        t: pr_store::Table,
        p: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        self.inner.scan(t, p)
    }
    fn commit(
        &self,
        ops: Vec<pr_store::StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<(), pr_store::StoreError>> {
        let held = self.held(&ops);
        Box::pin(async move {
            held.await;
            self.inner.commit(ops).await
        })
    }
    fn commit_if(
        &self,
        guard: pr_store::Guard,
        ops: Vec<pr_store::StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<bool, pr_store::StoreError>> {
        let held = self.held(&ops);
        Box::pin(async move {
            held.await;
            self.inner.commit_if(guard, ops).await
        })
    }
}
impl SlowStore {
    /// Waits here if this is the write to hold back (one with a page).
    fn held(&self, ops: &[pr_store::StoreOp]) -> impl Future<Output = ()> + Send + 'static {
        let page = ops.iter().any(|o| {
            matches!(
                o,
                pr_store::StoreOp::Put {
                    table: pr_store::Table::Commits,
                    ..
                }
            )
        });
        let h = if page {
            self.hold.lock().unwrap().take()
        } else {
            None
        };
        async move {
            if let Some((reached, go)) = h {
                reached.notify_one();
                go.notified().await;
            }
        }
    }
}

/// The write of an accepted push carries an outbox computed before a save
/// that was acknowledged meanwhile; it must not erase that save on disk.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_sync_write_does_not_erase_an_acknowledged_save() {
    let (_m, link) = mock().await;
    let store = Arc::new(SlowStore {
        inner: MemoryStore::new(),
        hold: Mutex::new(None),
    });
    let da = Dev {
        store: store.clone(),
        ..Dev::new()
    };
    let (a, _) = account(&da, &link).await;
    a.vault().create(login("First", "u", "pw")).await.unwrap();
    let (reached, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *store.hold.lock().unwrap() = Some((reached.clone(), go.clone()));
    let a2 = a.clone();
    let sync = tokio::spawn(async move { a2.sync().now().await });
    reached.notified().await;
    // The save waits for the write under way, then is on disk.
    let a2 = a.clone();
    let save = tokio::spawn(async move {
        let r = a2.vault().create(login("Second", "u", "pw")).await;
        r.map(|_| ())
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    da.net.offline.store(true, SeqCst);
    go.notify_one();
    save.await.unwrap().unwrap();
    let _ = sync.await.unwrap();
    drop(a);
    assert_eq!(
        names(&da.reopen().await.unwrap()).await,
        ["First", "Second"]
    );
}

// ----------------------------------------------- disk format version 1 --

/// A store that version 1 wrote (commit e9d5a668), offline: an account with
/// the items "Mail" and "Gone", then without a sync a new user name for
/// "Mail", the deletion of "Gone" and the new item "New". Everything is
/// taken over once and written in the new format; an older client cannot
/// open the store any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_version_1_outbox_is_taken_over() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let tmp = std::env::temp_dir().join(format!("pr-outbox-v1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let db = tmp.join("store.sqlite3");
    std::fs::copy(dir.join("client-v1.sqlite3"), &db).unwrap();
    let store = Arc::new(pr_store::SqliteStore::open(&db).unwrap());
    let d = Dev {
        store: store.clone(),
        ..Dev::new()
    };
    d.net.offline.store(true, SeqCst);
    d.slots.1.store(true, SeqCst);
    for line in std::fs::read_to_string(dir.join("client-v1.slots"))
        .unwrap()
        .lines()
    {
        let (name, hex) = line.split_once(' ').unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        d.slots.0.lock().unwrap().insert(name.to_owned(), bytes);
    }
    let old_rows = || async {
        let rows = store.scan(pr_store::Table::Outbox, b"").await.unwrap();
        rows.iter().filter(|(k, _)| k.len() == 24).count()
    };
    assert_eq!(old_rows().await, 1);
    let mut want = vec!["Mail", "New"];
    // The first round is a kill before anything was written.
    for round in 0..3 {
        let c = d.reopen().await.unwrap();
        assert_eq!(names(&c).await, want, "round {round}");
        let items = c.vault().list(ListFilter::default()).await.unwrap();
        for (name, user, pw) in [("Mail", "u1", "pw-0"), ("New", "n", "pw-new")] {
            let id = &items.iter().find(|i| i.name == name).unwrap().id;
            let v = c.vault().get(id.clone()).await.unwrap();
            assert_eq!(plain(&v, "Username"), user);
            assert_eq!(secret(&c, id, "Password").await, pw);
        }
        assert_eq!(c.status().pending_writes as usize, want.len() + 1);
        if round == 1 {
            c.vault().create(login("Zoo", "u", "pw")).await.unwrap();
            want.push("Zoo");
            assert_eq!(old_rows().await, 0);
        }
    }
    drop(d);
    let _ = std::fs::remove_dir_all(&tmp);
}

// ------------------------------------------- several processes, one store --

async fn edit(c: &RealClient, id: &ItemId, user: &str, pw: &str) {
    let v = c.vault().get(id.clone()).await.unwrap();
    let mut d = form(&v);
    d.fields[0].value = FieldInput::Set(SecretString::from(user));
    d.fields[1].value = FieldInput::Set(SecretString::from(pw));
    c.vault().update(id.clone(), v.revision, d).await.unwrap();
}
async fn values(c: &RealClient, id: &ItemId) -> (String, String) {
    let v = c.vault().get(id.clone()).await.unwrap();
    (plain(&v, "Username"), secret(c, id, "Password").await)
}

/// How far the other process got with its version of the deleted item.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Got {
    Saved,
    /// The upload arrived, the answer did not.
    InFlight,
    /// The upload is under way when the deletion is saved.
    Sending,
    Sent,
}

/// One process empties the trash with an item in it that the other process
/// has restored and changed: the change stays, however far it got. If the
/// other process has only uploaded what was deleted, the deletion holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_applies_to_what_was_deleted_only() {
    for got in [Got::Saved, Got::InFlight, Got::Sending, Got::Sent] {
        for changed in [true, false] {
            let at = format!("{got:?}, changed {changed}");
            let (_m, link) = mock().await;
            let da = Dev::new();
            let (p1, _) = account(&da, &link).await;
            let new = p1.vault().create(login("Mail", "u0", "pw-0")).await;
            let id = new.unwrap().summary.id;
            p1.vault().trash(id.clone()).await.unwrap();
            let p2 = da.reopen().await.unwrap();
            if changed {
                p2.vault().restore(id.clone()).await.unwrap();
                edit(&p2, &id, "u1", "pw-1").await;
            }
            match got {
                Got::Saved => p1.vault().empty_trash().await.unwrap(),
                Got::InFlight => {
                    da.net.lose_push_answer.store(true, SeqCst);
                    assert!(p2.sync().now().await.is_err());
                    da.net.lose_push_answer.store(false, SeqCst);
                    p1.vault().empty_trash().await.unwrap()
                }
                Got::Sending => {
                    let (reached, go) = da.net.pause_at("POST http");
                    let sender = p2.clone();
                    let sync = tokio::spawn(async move { sender.sync().now().await });
                    reached.notified().await;
                    let n = p1.vault().empty_trash().await.unwrap();
                    go.notify_one();
                    sync.await.unwrap().unwrap();
                    n
                }
                Got::Sent => {
                    p2.sync().now().await.unwrap();
                    p1.vault().empty_trash().await.unwrap()
                }
            };
            p1.sync().now().await.unwrap();
            p2.sync().now().await.unwrap();
            p1.sync().now().await.unwrap();
            for c in [&p1, &p2, &da.reopen().await.unwrap()] {
                if changed {
                    assert_eq!(names(c).await, ["Mail"], "{at}");
                    assert_eq!(values(c, &id).await, ("u1".into(), "pw-1".into()), "{at}");
                } else {
                    let there = c.vault().get(id.clone()).await;
                    assert!(there.is_err(), "deleted, but there: {at}");
                }
                assert_eq!(c.status().pending_writes, 0, "{at}");
            }
        }
    }
}

/// The disk could not be read for a moment at the unlock. What the user
/// saves after that is later than what is found on the disk then.
#[tokio::test(flavor = "multi_thread")]
async fn a_row_read_late_does_not_beat_a_newer_save() {
    let (_m, link) = mock().await;
    let st = Arc::new(Troubled::default());
    let da = Dev {
        store: st.clone(),
        ..Dev::new()
    };
    let (a, _) = account(&da, &link).await;
    let new = a.vault().create(login("Mail", "u0", "pw-0")).await;
    let id = new.unwrap().summary.id;
    a.sync().now().await.unwrap();
    da.net.offline.store(true, SeqCst);
    edit(&a, &id, "u1", "pw-1").await;
    drop(a);
    da.net.offline.store(false, SeqCst);
    st.no_outbox_read.store(true, SeqCst);
    let c = da.reopen().await.unwrap();
    st.no_outbox_read.store(false, SeqCst);
    edit(&c, &id, "u2", "pw-2").await;
    for _ in 0..2 {
        assert_eq!(values(&c, &id).await, ("u2".into(), "pw-2".into()));
        c.sync().now().await.unwrap();
    }
    let have = &passwords(&c).await["Mail"];
    assert!(have.contains(&"pw-1".to_owned()), "{have:?}");
}

/// One process has read a change of the other one and merged it with a pull,
/// but could not store that. It has not changed the item itself: a later
/// save of the other process wins, and nothing is a conflict.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_that_was_not_stored_does_not_beat_a_newer_save() {
    let (_m, link) = mock().await;
    let st = Arc::new(Troubled::default());
    let da = Dev {
        store: st.clone(),
        ..Dev::new()
    };
    let db = Dev::new();
    let (p1, kit) = account(&da, &link).await;
    let new = p1.vault().create(login("Mail", "u0", "pw-0")).await;
    let id = new.unwrap().summary.id;
    p1.sync().now().await.unwrap();
    let b = join(&db, &kit, "second").await;
    da.net.no_push.store(true, SeqCst);
    edit(&p1, &id, "u0", "pw-1").await;
    let p2 = da.reopen().await.unwrap();
    let v = b.vault().get(id.clone()).await.unwrap();
    let mut d = form(&v);
    d.notes = "from b".into();
    b.vault().update(id.clone(), v.revision, d).await.unwrap();
    b.sync().now().await.unwrap();
    st.no_write.store(true, SeqCst);
    assert!(p2.sync().now().await.is_err());
    st.no_write.store(false, SeqCst);
    edit(&p1, &id, "u0", "pw-2").await;
    let other = p2.vault().create(login("Other", "u", "pw")).await;
    other.unwrap();
    da.net.no_push.store(false, SeqCst);
    p2.sync().now().await.unwrap();
    p1.sync().now().await.unwrap();
    for c in [&p2, &p1] {
        assert_eq!(values(c, &id).await, ("u0".into(), "pw-2".into()));
        let v = c.vault().get(id.clone()).await.unwrap();
        assert_eq!(v.notes, "from b");
        assert_eq!(c.status().conflicts, 0);
    }
}

/// What the second process does with an item it has saved and the first
/// process has uploaded, while it cannot verify the stored pages yet.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Next {
    Edit,
    Delete,
    /// Deletes without having looked at the disk before.
    DeleteUnseen,
}

/// A new device joins and writes; the first process learns of it and sends
/// the second one's change on top. The second process does not know the new
/// device, so the stored pages do not verify for it. It must neither show
/// the content before its own change, nor lose what the user does next.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_sent_beyond_the_known_chain_stays_visible() {
    for next in [Next::Edit, Next::Delete, Next::DeleteUnseen] {
        for new in [false, true] {
            for kill in [false, true] {
                let at = format!("{next:?}, new {new}, kill {kill}");
                let (_m, link) = mock().await;
                let (da, db) = (Dev::new(), Dev::new());
                let (p1, kit) = account(&da, &link).await;
                p1.vault().create(login("X", "u", "pw")).await.unwrap();
                let id = if new {
                    None
                } else {
                    let d = login("Mail", "u0", "pw-0");
                    Some(p1.vault().create(d).await.unwrap().summary.id)
                };
                p1.sync().now().await.unwrap();
                let p2 = da.reopen().await.unwrap();
                let id = if let Some(id) = id {
                    edit(&p2, &id, "u1", "pw-1").await;
                    id
                } else {
                    let d = login("Mail", "u1", "pw-1");
                    p2.vault().create(d).await.unwrap().summary.id
                };
                if next != Next::Edit {
                    p2.vault().trash(id.clone()).await.unwrap();
                }
                let b = join(&db, &kit, "second").await;
                b.vault().create(login("From B", "u", "pw")).await.unwrap();
                b.sync().now().await.unwrap();
                p1.sync().now().await.unwrap();
                if next == Next::Edit {
                    // Hides what p1 has sent from a pull.
                    b.sync().now().await.unwrap();
                    let v = b.vault().get(id.clone()).await.unwrap();
                    let mut d = form(&v);
                    d.notes = "from b".into();
                    b.vault().update(id.clone(), v.revision, d).await.unwrap();
                    b.sync().now().await.unwrap();
                }
                if next != Next::DeleteUnseen {
                    p2.vault().create(login("Y", "u", "pw")).await.unwrap();
                    assert_eq!(values(&p2, &id).await, ("u1".into(), "pw-1".into()), "{at}");
                }
                if next == Next::Edit {
                    edit(&p2, &id, "u2", "pw-2").await;
                } else {
                    p2.vault().delete_forever(id.clone()).await.unwrap();
                }
                let p2 = if kill {
                    drop(p2);
                    da.reopen().await.unwrap()
                } else {
                    p2
                };
                for c in [&p2, &p1, &b] {
                    c.sync().now().await.unwrap();
                }
                for c in [&p2, &p1, &b] {
                    if next == Next::Edit {
                        assert_eq!(values(c, &id).await, ("u2".into(), "pw-2".into()), "{at}");
                        let v = c.vault().get(id.clone()).await.unwrap();
                        assert_eq!(v.notes, "from b", "{at}");
                    } else {
                        assert!(c.vault().get(id.clone()).await.is_err(), "{at}");
                    }
                    let s = c.status();
                    assert_eq!((s.conflicts, s.pending_writes), (0, 0), "{at}");
                }
            }
        }
    }
}

/// 200 more commits: what lies before them is pulled in pages that carry
/// only the newest record of an item (ADR 0725), as with a client that was
/// away for long. The newest 200 come in pages with every record.
async fn bury(c: &RealClient) {
    let new = c.vault().create(login("Other", "u", "pw")).await;
    let id = new.unwrap().summary.id;
    c.sync().now().await.unwrap();
    for n in 1..200 {
        edit(c, &id, &format!("u{n}"), "pw").await;
        c.sync().now().await.unwrap();
    }
}

/// The first process uploads a change, another device edits on top of it,
/// and the first process gets both in one page. The second process, whose
/// change continues the uploaded one, has to find that out from the disk.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_commit_under_a_foreign_one_is_the_base_everywhere() {
    for (first_pulls, buried) in [(true, false), (false, false), (true, true)] {
        let at = format!("first pulls {first_pulls}, buried {buried}");
        let (_m, link) = mock().await;
        let (da, db) = (Dev::new(), Dev::new());
        let (p1, kit) = account(&da, &link).await;
        let new = p1.vault().create(login("Mail", "u0", "pw-0")).await;
        let id = new.unwrap().summary.id;
        p1.sync().now().await.unwrap();
        let b = join(&db, &kit, "second").await;
        edit(&p1, &id, "u0", "pw-1").await;
        // Reads pw-1 from the disk.
        let p2 = da.spawn();
        p2.client.load().await.unwrap();
        p2.net.offline.store(true, SeqCst);
        let pw = SecretString::from(PW);
        p2.client.unlock_with_password(pw).await.unwrap();
        da.net.lose_push_answer.store(true, SeqCst);
        assert!(p1.sync().now().await.is_err());
        da.net.lose_push_answer.store(false, SeqCst);
        b.sync().now().await.unwrap();
        let v = b.vault().get(id.clone()).await.unwrap();
        let mut d = form(&v);
        d.notes = "from b".into();
        b.vault().update(id.clone(), v.revision, d).await.unwrap();
        b.sync().now().await.unwrap();
        if buried {
            bury(&b).await;
        }
        if first_pulls {
            p1.sync().now().await.unwrap();
        }
        edit(&p2.client, &id, "u2", "pw-3").await;
        p2.net.offline.store(false, SeqCst);
        p2.client.sync().now().await.unwrap();
        p1.sync().now().await.unwrap();
        b.sync().now().await.unwrap();
        for c in [&*p2.client, &p1, &b] {
            assert_eq!(values(c, &id).await, ("u2".into(), "pw-3".into()), "{at}");
            let v = c.vault().get(id.clone()).await.unwrap();
            assert_eq!(v.notes, "from b", "{at}");
            assert_eq!(c.status().conflicts, 0, "{at}");
        }
    }
}

/// The first process uploads a change the second one knows from the disk,
/// while the second already waits for the answer to its own pull. What
/// another device wrote on top is newer, not a conflict.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_commit_sent_during_a_pull_is_no_rival() {
    for buried in [false, true] {
        let (_m, link) = mock().await;
        let (da, db) = (Dev::new(), Dev::new());
        let (p1, kit) = account(&da, &link).await;
        let new = p1.vault().create(login("Mail", "u0", "pw-0")).await;
        let id = new.unwrap().summary.id;
        p1.sync().now().await.unwrap();
        let b = join(&db, &kit, "second").await;
        edit(&p1, &id, "u1", "pw-1").await;
        let p2 = da.spawn();
        p2.client.load().await.unwrap();
        p2.net.offline.store(true, SeqCst);
        let pw = SecretString::from(PW);
        p2.client.unlock_with_password(pw).await.unwrap();
        p2.net.offline.store(false, SeqCst);
        // The account vault is pulled first: past the look at the disk.
        let (reached, go) = p2.net.pause_at("/commits");
        let c = p2.client.clone();
        let sync = tokio::spawn(async move { c.sync().now().await });
        reached.notified().await;
        da.net.lose_push_answer.store(true, SeqCst);
        assert!(p1.sync().now().await.is_err());
        da.net.lose_push_answer.store(false, SeqCst);
        b.sync().now().await.unwrap();
        edit(&b, &id, "u2", "pw-2").await;
        b.sync().now().await.unwrap();
        if buried {
            bury(&b).await;
        }
        go.notify_one();
        sync.await.unwrap().unwrap();
        assert_eq!(p2.client.status().conflicts, 0, "buried {buried}");
        assert_eq!(values(&p2.client, &id).await, ("u2".into(), "pw-2".into()));
    }
}

/// A store with faults that pass.
struct Troubled {
    inner: MemoryStore,
    /// The outbox table cannot be read.
    no_outbox_read: AtomicBool,
    /// Guarded writes fail.
    no_write: AtomicBool,
}
impl Default for Troubled {
    fn default() -> Self {
        Self {
            inner: MemoryStore::new(),
            no_outbox_read: AtomicBool::default(),
            no_write: AtomicBool::default(),
        }
    }
}
impl Store for Troubled {
    fn get(
        &self,
        t: pr_store::Table,
        k: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        self.inner.get(t, k)
    }
    fn scan(
        &self,
        t: pr_store::Table,
        p: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        if t == pr_store::Table::Outbox && self.no_outbox_read.load(SeqCst) {
            return Box::pin(async { killed() });
        }
        self.inner.scan(t, p)
    }
    fn commit(
        &self,
        ops: Vec<pr_store::StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<(), pr_store::StoreError>> {
        self.inner.commit(ops)
    }
    fn commit_if(
        &self,
        guard: pr_store::Guard,
        ops: Vec<pr_store::StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<bool, pr_store::StoreError>> {
        if self.no_write.load(SeqCst) {
            return Box::pin(async { killed() });
        }
        self.inner.commit_if(guard, ops)
    }
}

/// The stored vault heads, by vault.
async fn stored_heads(s: &dyn Store) -> BTreeMap<Vec<u8>, u64> {
    let rows = s.scan(pr_store::Table::Meta, b"vault-head/").await.unwrap();
    rows.into_iter()
        .map(|(k, v)| {
            let counter = u64::from_be_bytes(v[1..9].try_into().unwrap());
            (k[b"vault-head/".len()..].to_vec(), counter)
        })
        .collect()
}

/// Pages that waited for a disk that refused them do not take the stored
/// head back behind what another process has stored meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn the_stored_head_never_moves_back() {
    let (_m, link) = mock().await;
    let st = Arc::new(Troubled::default());
    let da = Dev {
        store: st.clone(),
        ..Dev::new()
    };
    let db = Dev::new();
    let (p1, kit) = account(&da, &link).await;
    p1.sync().now().await.unwrap();
    let b = join(&db, &kit, "second").await;
    let p2 = da.spawn();
    p2.client.load().await.unwrap();
    let pw = SecretString::from(PW);
    p2.client.unlock_with_password(pw).await.unwrap();
    for (name, refused, by) in [("Two", true, &p2.client), ("Three", false, &p1)] {
        b.vault().create(login(name, "u", "pw")).await.unwrap();
        b.sync().now().await.unwrap();
        st.no_write.store(refused, SeqCst);
        assert_eq!(by.sync().now().await.is_err(), refused);
        st.no_write.store(false, SeqCst);
    }
    let before = stored_heads(&*st).await;
    p2.net.offline.store(true, SeqCst);
    let d = login("Four", "u", "pw");
    p2.client.vault().create(d).await.unwrap();
    assert_eq!(stored_heads(&*st).await, before);
    drop((p1, p2));
    // And everything is still there without the server.
    da.net.offline.store(true, SeqCst);
    let c = da.reopen().await.unwrap();
    assert_eq!(names(&c).await, ["Four", "Three", "Two"]);
}

// ------------------------------------------------------- rules of the ADRs --

/// ADR 0720, Reading: the stored pages are unusable, but the device knows
/// which head it had. A server set back behind it is not accepted; the vault
/// opens with what is there (ADR 0726), and the status says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_set_back_is_noticed_without_stored_pages() {
    for set_back in [false, true] {
        let (m, link) = mock().await;
        let da = Dev::new();
        let (a, _) = account(&da, &link).await;
        for name in ["One", "Two"] {
            a.vault().create(login(name, "u", "pw")).await.unwrap();
            a.sync().now().await.unwrap();
        }
        drop(a);
        let heads = stored_heads(&*da.store).await;
        let (vault, head) = heads.iter().max_by_key(|(_, c)| **c).unwrap();
        let pages = da.store.scan(pr_store::Table::Commits, vault).await;
        let ops = pages.unwrap().into_iter().map(|(key, mut value)| {
            let middle = value.len() / 2;
            value[middle] ^= 1;
            pr_store::StoreOp::Put {
                table: pr_store::Table::Commits,
                key,
                value,
            }
        });
        da.store.commit(ops.collect()).await.unwrap();
        if set_back {
            let vault: [u8; 16] = vault.as_slice().try_into().unwrap();
            m.faults(|f| f.stale_heads.insert(vault, head - 1));
        }
        let c = da.reopen().await.unwrap();
        let reason = UntrustedReason::Rollback;
        if set_back {
            assert_eq!(c.status().trust, TrustState::ServerUntrusted { reason });
            c.vault().create(login("New", "u", "pw")).await.unwrap();
            let r = c.sync().now().await.map(|_| ());
            assert_eq!(r, Err(ClientError::ServerUntrusted { reason }));
            assert_eq!(c.status().pending_writes, 1, "nothing was sent");
        } else {
            assert_eq!(c.status().trust, TrustState::Ok);
            assert_eq!(names(&c).await, ["One", "Two"]);
        }
    }
}

// ------------------------------------------------- kills, faults, chance --

/// What makes a process die: after `left` more writes (store commits and
/// secure slot writes); `lands` says whether the last one took effect. A
/// dead process neither writes nor sends any more. While `flaky`, single
/// reads and writes fail by chance, and the process lives on; a write that
/// is reported as failed may have landed.
#[derive(Default)]
struct Fuse {
    left: Mutex<Option<(u32, bool)>>,
    dead: AtomicBool,
    flaky: Mutex<Option<Rng>>,
}
impl Fuse {
    fn flaky(&self, seed: Option<u64>) {
        *self.flaky.lock().unwrap() = seed.map(Rng::new);
    }
    /// One in `n`, while flaky.
    fn chance(&self, n: u64) -> bool {
        let mut rng = self.flaky.lock().unwrap();
        rng.as_mut().is_some_and(|r| r.below(n) == 0)
    }
    /// Whether everything this process does has to succeed.
    fn sound(&self) -> bool {
        !self.dead() && self.flaky.lock().unwrap().is_none()
    }
    fn set(&self, left: u32, lands: bool) {
        *self.left.lock().unwrap() = Some((left, lands));
    }
    fn dead(&self) -> bool {
        self.dead.load(SeqCst)
    }
    /// `(this write takes effect, the process sees that it did)`.
    fn write(&self) -> (bool, bool) {
        if self.dead() {
            return (false, false);
        }
        if self.chance(5) {
            return (self.chance(2), false);
        }
        let mut g = self.left.lock().unwrap();
        match g.as_mut() {
            Some((0, lands)) => {
                self.dead.store(true, SeqCst);
                (*lands, false)
            }
            Some((n, _)) => {
                *n -= 1;
                (true, true)
            }
            None => (true, true),
        }
    }
}

/// One running process on a device: its own network, the shared disk.
struct Proc {
    fuse: Arc<Fuse>,
    net: Arc<Net>,
    client: Arc<RealClient>,
}
struct ProcStore(Arc<dyn Store>, Arc<Fuse>);
struct ProcSlots(Arc<Slots>, Arc<Fuse>);
struct ProcNet(Arc<Net>, Arc<Fuse>);

fn killed<T>() -> Result<T, pr_store::StoreError> {
    Err(pr_store::StoreError::Other {
        detail: "killed".to_owned(),
    })
}
impl Store for ProcStore {
    fn get(
        &self,
        t: pr_store::Table,
        k: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        if self.1.dead() || self.1.chance(12) {
            return Box::pin(async { killed() });
        }
        self.0.get(t, k)
    }
    fn scan(
        &self,
        t: pr_store::Table,
        p: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        if self.1.dead() || self.1.chance(12) {
            return Box::pin(async { killed() });
        }
        self.0.scan(t, p)
    }
    fn commit(
        &self,
        ops: Vec<pr_store::StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<(), pr_store::StoreError>> {
        Box::pin(async move {
            let (lands, seen) = self.1.write();
            if lands {
                self.0.commit(ops).await?;
            }
            if seen { Ok(()) } else { killed() }
        })
    }
    fn commit_if(
        &self,
        guard: pr_store::Guard,
        ops: Vec<pr_store::StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<bool, pr_store::StoreError>> {
        Box::pin(async move {
            let (lands, seen) = self.1.write();
            let done = if lands {
                self.0.commit_if(guard, ops).await?
            } else {
                false
            };
            if seen { Ok(done) } else { killed() }
        })
    }
}
impl platform::Platform for ProcSlots {
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        m_kib: u32,
        t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, platform::PlatformError>>> {
        self.0.password_kdf(password, salt, m_kib, t)
    }
    fn random(&self, buf: &mut [u8]) -> Result<(), platform::PlatformError> {
        self.0.random(buf)
    }
    fn now(&self) -> u64 {
        0
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, platform::PlatformError>> {
        self.0.secure_slot_get(name)
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), platform::PlatformError>> {
        let (lands, seen) = self.1.write();
        if lands {
            drop(self.0.secure_slot_put(name, value));
        }
        let failed = platform::PlatformError::Unavailable;
        Box::pin(async move { if seen { Ok(()) } else { Err(failed) } })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), platform::PlatformError>> {
        self.0.secure_slot_delete(name)
    }
    fn argon2_hint(&self) -> platform::Argon2Hint {
        self.0.argon2_hint()
    }
}
impl pr_sync::Http for ProcNet {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            if self.1.dead() {
                return Err(SyncError::Offline);
            }
            self.0.send(req).await
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        self.0.stream(req)
    }
}

impl Dev {
    /// A new process on this device, locked and not loaded.
    fn spawn(&self) -> Proc {
        let (fuse, net) = (Arc::new(Fuse::default()), Arc::new(Net::default()));
        let client = Arc::new(RealClient::with_storage(
            Arc::new(ProcNet(net.clone(), fuse.clone())),
            Arc::new(ProcStore(self.store.clone(), fuse.clone())),
            Arc::new(ProcSlots(self.slots.clone(), fuse.clone())),
        ));
        Proc { fuse, net, client }
    }
    /// A new, unlocked process.
    async fn run(&self) -> ClientResult<Proc> {
        let p = self.spawn();
        p.client.load().await?;
        p.client
            .unlock_with_password(SecretString::from(PW))
            .await?;
        Ok(p)
    }
}

async fn find(c: &RealClient, name: &str) -> Option<ItemId> {
    let l = c.vault().list(ListFilter::default()).await.unwrap();
    l.into_iter().find(|i| i.name == name).map(|i| i.id)
}
async fn set_password(c: &RealClient, id: &ItemId, pw: &str) -> ClientResult<()> {
    let v = c.vault().get(id.clone()).await?;
    let mut f = form(&v);
    f.fields[1].value = FieldInput::Set(SecretString::from(pw));
    c.vault()
        .update(id.clone(), v.revision, f)
        .await
        .map(|_| ())
}
/// Every item: name to current password and earlier ones.
async fn passwords(c: &RealClient) -> BTreeMap<String, Vec<String>> {
    let mut all = BTreeMap::new();
    for it in c.vault().list(ListFilter::default()).await.unwrap() {
        let v = c.vault().get(it.id.clone()).await.unwrap();
        let mut pws = vec![secret(c, &it.id, "Password").await];
        for h in &v.password_history {
            let old = c.vault().reveal(h.handle.clone()).await.unwrap();
            pws.push(old.expose().to_owned());
        }
        let twice = all.insert(it.name.clone(), pws);
        assert!(twice.is_none(), "{} exists twice", it.name);
    }
    all
}

/// A kill between any two writes of a create, an edit, a deletion and
/// their upload: what was acknowledged is there after a restart, online or
/// offline, and on another device; nothing exists twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_kill_between_any_two_writes_loses_nothing() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    let b = join(&db, &kit, "second").await;
    drop(a);
    let mut p = da.run().await.unwrap();
    let mut want: BTreeMap<String, String> = BTreeMap::new();
    let mut n = 0;
    loop {
        let mut finished = false;
        for lands in [false, true] {
            let tag = format!("{n}-{}", u8::from(lands));
            // Something to edit and something to delete, on the server.
            for name in ["edit", "gone"] {
                let d = login(&format!("{name}-{tag}"), "u", "pw0");
                p.client.vault().create(d).await.unwrap();
            }
            p.client.sync().now().await.unwrap();
            let edit = find(&p.client, &format!("edit-{tag}")).await.unwrap();
            let gone = find(&p.client, &format!("gone-{tag}")).await.unwrap();
            p.client.vault().trash(gone.clone()).await.unwrap();

            p.fuse.set(n, lands);
            let new = p
                .client
                .vault()
                .create(login(&format!("new-{tag}"), "u", "pw1"))
                .await;
            let edited = set_password(&p.client, &edit, "pw1").await;
            let deleted = p.client.vault().delete_forever(gone).await;
            let synced = p.client.sync().now().await;
            finished |= synced.is_ok();
            // A last change after the upload, never sent by this process.
            let again = set_password(&p.client, &edit, "pw2").await;

            // Offline first: the disk alone has to have it.
            let off = da.spawn();
            off.net.offline.store(true, SeqCst);
            off.client.load().await.unwrap();
            off.client
                .unlock_with_password(SecretString::from(PW))
                .await
                .unwrap();
            let on_disk = passwords(&off.client).await;
            drop(off);
            p = da.run().await.unwrap();
            p.client.sync().now().await.unwrap();
            b.sync().now().await.unwrap();
            for (at, have) in [
                ("on disk", on_disk),
                ("after the sync", passwords(&p.client).await),
                ("on the other device", passwords(&b).await),
            ] {
                let at = format!("write {n}, lands {lands}, {at}");
                let get = |name: &str| have.get(&format!("{name}-{tag}")).cloned();
                if new.is_ok() {
                    assert_eq!(get("new").unwrap()[0], "pw1", "{at}");
                }
                let current = get("edit").unwrap()[0].clone();
                if again.is_ok() {
                    assert_eq!(current, "pw2", "{at}");
                } else if edited.is_ok() {
                    assert_ne!(current, "pw0", "{at}");
                }
                if deleted.is_ok() {
                    assert_eq!(get("gone"), None, "{at}");
                }
                for (name, pw) in &want {
                    assert_eq!(&have[name][0], pw, "{at}: {name}");
                }
            }
            for (name, pws) in passwords(&b).await {
                want.insert(name, pws[0].clone());
            }
            assert_eq!(p.client.status().pending_writes, 0);
        }
        if finished {
            break;
        }
        n += 1;
    }
    assert!(n >= 5, "only {n} writes seen");
}

/// A kill between any two writes of a key rotation. The device unlocks,
/// shows everything, finishes the rotation, and a new device signs in with
/// the new kit. `lands`: whether the write under way took effect.
async fn rotation_killed_at_every_write(lands: bool) {
    let step = if std::env::var_os("OUTBOX_FULL").is_some() {
        1
    } else {
        3
    };
    let mut n = u32::from(lands);
    loop {
        let (_m, link) = mock().await;
        let (da, db) = (Dev::new(), Dev::new());
        let (a, _) = account(&da, &link).await;
        a.vault().create(login("Sent", "u", "pw1")).await.unwrap();
        a.sync().now().await.unwrap();
        drop(a);
        let p = da.run().await.unwrap();
        let stay = everyone(&p.client, None).await.unwrap();
        // Not uploaded when the rotation starts.
        let d = login("Unsent", "u", "pw2");
        p.client.vault().create(d).await.unwrap();
        p.fuse.set(n, lands);
        let done = p.client.account().rotate_keys(stay, proof()).await;
        let finished = done.is_ok() && !p.fuse.dead();
        drop(p);
        for round in 0..2 {
            let c = da
                .run()
                .await
                .unwrap_or_else(|e| panic!("write {n}, round {round}: no unlock: {e:?}"));
            assert_eq!(names(&c.client).await, ["Sent", "Unsent"], "write {n}");
            c.client.sync().now().await.unwrap();
        }
        let c = da.run().await.unwrap().client;
        c.vault().create(login("Later", "u", "pw3")).await.unwrap();
        rotate_keys(&c, proof()).await.unwrap();
        let end = c.account().confirm_rotation_kit().await.unwrap();
        assert!(end.kit_confirmed, "write {n}");
        c.sync().now().await.unwrap();
        assert_eq!(c.status().pending_writes, 0, "write {n}");
        let kit = c.account().emergency_kit(proof()).await.unwrap();
        drop(c);
        let b = join(&db, &kit, "second").await;
        let c = da.run().await.unwrap().client;
        for c in [&b, &c] {
            assert_eq!(names(c).await, ["Later", "Sent", "Unsent"], "write {n}");
        }
        if finished {
            break;
        }
        n += step;
    }
    assert!(n >= 8, "only {n} writes seen");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_killed_before_any_write_can_be_finished() {
    rotation_killed_at_every_write(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_killed_after_any_write_can_be_finished() {
    rotation_killed_at_every_write(true).await;
}

/// Rotates on `c` and confirms the new kit.
async fn rotate(c: &RealClient) {
    rotate_keys(c, proof()).await.unwrap();
    let end = c.account().confirm_rotation_kit().await.unwrap();
    assert!(end.kit_confirmed);
}

/// A device dies at any write while it takes a rotation over, and the keys
/// are rotated again before its next unlock. If it had the new Account
/// Secret Key already but not finished, that unlock dies at any write as
/// well, and the keys are rotated a third time. It always gets in with the
/// password, and what it had not sent is there. By default only the writes
/// around the change of the secret key and every other later one are tried.
#[tokio::test(flavor = "multi_thread")]
async fn a_take_over_cut_off_survives_later_rotations() {
    let device_keys = async |d: &Dev| {
        let row = d.store.get(pr_store::Table::Meta, b"device-keys").await;
        row.unwrap()
    };
    let full = std::env::var_os("OUTBOX_FULL").is_some();
    let mut between = 0;
    for lands in if full { vec![false, true] } else { vec![true] } {
        let mut n = if full { 0 } else { 2 };
        loop {
            let mut finished = false;
            let mut second = None;
            loop {
                let at = format!("write {n}, lands {lands}, then {second:?}");
                let (_m, link) = mock().await;
                let (da, db) = (Dev::new(), Dev::new());
                let (a, kit) = account(&da, &link).await;
                a.sync().now().await.unwrap();
                drop(join(&db, &kit, "second").await);
                let b = db.run().await.unwrap();
                b.net.offline.store(true, SeqCst);
                let d = login("Offline", "u", "pw");
                b.client.vault().create(d).await.unwrap();
                rotate(&a).await;
                b.net.offline.store(false, SeqCst);
                let old_slot = db.slots.0.lock().unwrap().clone();
                let old_keys = device_keys(&db).await;
                b.fuse.set(n, lands);
                let _ = b.client.sync().now().await;
                finished |= !b.fuse.dead();
                drop(b);
                // The new ASK is in the slot, the old keys in the store.
                let switched = *db.slots.0.lock().unwrap() != old_slot;
                let cut = switched && device_keys(&db).await == old_keys;
                between += u32::from(cut);
                rotate(&a).await;
                let mut done = !cut;
                if let Some(m) = second {
                    let b = db.spawn();
                    b.client.load().await.unwrap();
                    b.fuse.set(m, lands);
                    let pw = SecretString::from(PW);
                    let _ = b.client.unlock_with_password(pw).await;
                    done |= !b.fuse.dead();
                    drop(b);
                    rotate(&a).await;
                }
                for round in 0..2 {
                    let b = db
                        .run()
                        .await
                        .unwrap_or_else(|e| panic!("{at}, round {round}: no unlock: {e:?}"));
                    assert_eq!(names(&b.client).await, ["Offline"], "{at}");
                    b.client.sync().now().await.unwrap();
                    assert_eq!(b.client.status().pending_writes, 0, "{at}");
                }
                a.sync().now().await.unwrap();
                assert_eq!(names(&a).await, ["Offline"], "{at}");
                let left = db.store.scan(pr_store::Table::Meta, b"key-set/").await;
                assert!(left.unwrap().is_empty(), "{at}");
                if done {
                    break;
                }
                second = Some(second.map_or(0, |m| m + if full { 1 } else { 2 }));
            }
            if finished || (!full && between > 0) {
                break;
            }
            n += 1;
        }
    }
    assert!(between > 0, "never cut off between slot and store");
}

/// With the new Account Secret Key but without the server, the device opens
/// its vault: the new key set and the chain that names it are on the disk
/// before the slot changes (ADR 0722, 0726).
#[tokio::test(flavor = "multi_thread")]
async fn a_take_over_cut_off_offline_is_not_a_wrong_password() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    let b = join(&db, &kit, "second").await;
    drop(b);
    rotate(&a).await;
    let old = db.slots.0.lock().unwrap().clone();
    let mut n = 0;
    while *db.slots.0.lock().unwrap() == old {
        assert!(n < 30, "the secret key is never replaced");
        let b = db.spawn();
        b.client.load().await.unwrap();
        b.fuse.set(n, true);
        let pw = SecretString::from(PW);
        let _ = b.client.unlock_with_password(pw).await;
        n += 1;
    }
    // The device keys are still those of the time before the rotation.
    let rows = db.store.scan(pr_store::Table::Meta, b"key-set/").await;
    assert_eq!(rows.unwrap().len(), 1);
    db.net.offline.store(true, SeqCst);
    drop(db.reopen().await.unwrap());
    db.net.offline.store(false, SeqCst);
    db.reopen().await.unwrap();
}

/// Two processes of one device learn of a rotation. The first one is locked
/// before it has the new keys, the second one takes them over. The first
/// one unlocks with the keys that are on the device now.
#[tokio::test(flavor = "multi_thread")]
async fn a_locked_process_finds_the_keys_the_other_one_switched_to() {
    for offline in [false, true] {
        let (_m, link) = mock().await;
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &link).await;
        a.vault().create(login("Mail", "u", "pw")).await.unwrap();
        a.sync().now().await.unwrap();
        drop(join(&db, &kit, "second").await);
        let (p1, p2) = (db.reopen().await.unwrap(), db.reopen().await.unwrap());
        rotate(&a).await;
        let (reached, go) = db.net.pause_at("/grant");
        let sync = {
            let p1 = p1.clone();
            tokio::spawn(async move { p1.sync().now().await })
        };
        reached.notified().await;
        db.net.offline.store(true, SeqCst);
        go.notify_one();
        assert!(sync.await.unwrap().is_err());
        p1.lock().await.unwrap();
        db.net.offline.store(false, SeqCst);
        p2.sync().now().await.unwrap();
        db.net.offline.store(offline, SeqCst);
        p1.unlock_with_password(SecretString::from(PW))
            .await
            .unwrap();
        assert_eq!(names(&p1).await, ["Mail"]);
        p1.vault().create(login("New", "u", "pw")).await.unwrap();
        db.net.offline.store(false, SeqCst);
        p1.sync().now().await.unwrap();
        a.sync().now().await.unwrap();
        assert_eq!(names(&a).await, ["Mail", "New"]);
        drop((p1, p2));
        db.reopen().await.unwrap();
    }
}

/// How the second device is left before the first one rotates the keys.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Left {
    /// Signed in, never unlocked with the password.
    JustSignedIn,
    /// Its process runs on, locked.
    Locked,
    /// It has changed the master password.
    PasswordChanged,
}

/// Whatever state a device is in when the keys are rotated elsewhere, it
/// opens afterwards and still has its unsent change.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_opens_after_a_rotation_elsewhere() {
    for left in [Left::JustSignedIn, Left::Locked, Left::PasswordChanged] {
        let (_m, link) = mock().await;
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &link).await;
        let b = join(&db, &kit, "second").await;
        let mut pw = PW;
        if left == Left::PasswordChanged {
            pw = "another long password";
            let (old, new) = (SecretString::from(PW), SecretString::from(pw));
            b.account().change_password(old, new).await.unwrap();
        }
        db.net.offline.store(true, SeqCst);
        let d = login("Offline", "u", "pw");
        b.vault().create(d).await.unwrap();
        let b = if left == Left::Locked {
            b.lock().await.unwrap();
            b
        } else {
            drop(b);
            db.start()
        };
        db.net.offline.store(false, SeqCst);
        drop(a);
        let a = da.start();
        a.load().await.unwrap();
        a.unlock_with_password(SecretString::from(pw))
            .await
            .unwrap();
        let proof = AccessProof::Password(SecretString::from(pw));
        rotate_keys(&a, proof).await.unwrap();
        a.account().confirm_rotation_kit().await.unwrap();
        if left != Left::Locked {
            b.load().await.unwrap();
        }
        let r = b.unlock_with_password(SecretString::from(pw)).await;
        assert!(r.is_ok(), "{left:?}: {r:?}");
        b.sync().now().await.unwrap();
        a.sync().now().await.unwrap();
        for c in [&a, &b] {
            assert_eq!(names(c).await, ["Offline"], "{left:?}");
        }
    }
}

#[derive(Debug)]
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// What the user was told about one item.
#[derive(Debug, Default)]
struct Told {
    /// Passwords whose save was acknowledged.
    saved: Vec<String>,
    /// What the item may hold now, if only one process ever edits it: the
    /// last acknowledged password and unacknowledged later ones.
    now: Vec<String>,
    edits: u32,
    /// The deletion was asked for; acknowledged.
    delete_tried: bool,
    deleted: bool,
}

/// Random work of two processes on one device and one process on another,
/// with kills between any two writes, phases in which single reads and
/// writes of the disk fail, lost answers, offline phases, a key
/// rotation (itself cut off at random) and the revocation of a third
/// device. The invariants of ADR 0720:
/// - what was acknowledged is on every device at the end, as the value or
///   in the password history; what was deleted for good stays deleted;
/// - an older value never beats a newer one of the same process;
/// - no item exists twice, all devices agree, nothing stays unsent.
#[tokio::test(flavor = "multi_thread")]
async fn random_faults_lose_nothing() {
    let env = |k: &str, d: u64| {
        let v = std::env::var(k).ok();
        v.and_then(|v| v.parse().ok()).unwrap_or(d)
    };
    let first = env("OUTBOX_SEED", 1);
    for seed in first..first + env("OUTBOX_SEEDS", 3) {
        random_faults(seed, env("OUTBOX_STEPS", 60)).await;
    }
}

async fn random_faults(seed: u64, steps: u64) {
    let mut rng = Rng::new(seed);
    let (_m, link) = mock().await;
    let devs = [Dev::new(), Dev::new()];
    let old_phone = Dev::new();
    let (a, kit) = account(&devs[0], &link).await;
    drop(join(&devs[1], &kit, "laptop").await);
    let phone = join(&old_phone, &kit, "old phone").await;
    drop(a);
    // Processes 0 and 1 share the first device, 2 runs on the second.
    let on = |p: usize| &devs[p / 2];
    let mut procs = Vec::new();
    for p in 0..3 {
        procs.push(on(p).run().await.unwrap());
    }
    let mut told: BTreeMap<String, Told> = BTreeMap::new();
    let mut n = 0u32;
    let mut log: Vec<String> = Vec::new();
    for step in 0..steps {
        let i = rng.below(3) as usize;
        if rng.below(4) == 0 {
            procs[i].fuse.set(rng.below(6) as u32, rng.below(2) == 0);
        }
        // The disk has a bad phase, or it is over.
        if rng.below(5) == 0 {
            let fuse = &procs[i].fuse;
            fuse.flaky(fuse.sound().then_some(seed * 1000 + step));
        }
        let c = procs[i].client.clone();
        // Items `s…` are edited by everyone, `p<i>…` by one process only.
        let may = |name: &str| name.starts_with('s') || name.starts_with(&format!("p{i}"));
        let pick = |rng: &mut Rng, told: &BTreeMap<String, Told>, max: u32| {
            let l: Vec<String> = told
                .iter()
                .filter(|(k, t)| may(k) && !t.delete_tried && t.edits < max)
                .map(|(k, _)| k.clone())
                .collect();
            (!l.is_empty()).then(|| l[rng.below(l.len() as u64) as usize].clone())
        };
        let what = rng.below(100);
        let mut note = String::new();
        match what {
            0..25 => {
                n += 1;
                let shared = rng.below(2) == 0;
                let name = if shared {
                    format!("s{n}")
                } else {
                    format!("p{i}-{n}")
                };
                let pw = format!("pw{n}");
                let r = c.vault().create(login(&name, "u", &pw)).await;
                note = format!("create {name} {}", r.is_ok());
                assert!(r.is_ok() || !procs[i].fuse.sound(), "{r:?}");
                if r.is_ok() {
                    let t = told.entry(name).or_default();
                    t.saved.push(pw.clone());
                    t.now = vec![pw];
                }
            }
            25..55 => {
                // Below the 20 entries the password history keeps.
                if let Some(name) = pick(&mut rng, &told, 12)
                    && let Some(id) = find(&c, &name).await
                {
                    n += 1;
                    let pw = format!("pw{n}");
                    let r = set_password(&c, &id, &pw).await;
                    note = format!("edit {name} {pw} {}", r.is_ok());
                    assert!(r.is_ok() || !procs[i].fuse.sound(), "{r:?}");
                    let t = told.get_mut(&name).unwrap();
                    t.edits += 1;
                    if r.is_ok() {
                        t.saved.push(pw.clone());
                        t.now.clear();
                    }
                    t.now.push(pw);
                }
            }
            55..62 => {
                if let Some(name) = pick(&mut rng, &told, u32::MAX).filter(|n| n.starts_with('p'))
                    && let Some(id) = find(&c, &name).await
                {
                    let t = told.get_mut(&name).unwrap();
                    t.delete_tried = true;
                    if c.vault().trash(id.clone()).await.is_ok() {
                        t.deleted = c.vault().delete_forever(id).await.is_ok();
                    }
                    note = format!("delete {name} {}", t.deleted);
                }
            }
            62..85 => {
                let r = c.sync().now().await;
                note = format!("sync {r:?}");
                let quiet = !procs[i].net.offline.load(SeqCst)
                    && !procs[i].net.lose_push_answer.load(SeqCst)
                    && procs[i].fuse.sound();
                assert!(
                    r.is_ok() || !quiet,
                    "seed {seed} step {step}: {r:?}\n{log:#?}"
                );
            }
            85..90 => {
                let o = &procs[i].net.offline;
                o.store(!o.load(SeqCst), SeqCst);
            }
            90..97 => {
                let l = &procs[i].net.lose_push_answer;
                l.store(!l.load(SeqCst), SeqCst);
            }
            _ => {
                let d = login(&format!("phone-{step}"), "u", "pw");
                if phone.vault().create(d).await.is_ok() {
                    let _ = phone.sync().now().await;
                }
            }
        }
        if step == steps / 3 {
            // Whoever does it, it may be cut off anywhere.
            procs[i].net.offline.store(false, SeqCst);
            procs[i].fuse.set(rng.below(14) as u32, rng.below(2) == 0);
            let r = rotate_keys(&c, proof()).await.is_ok();
            note += &format!(", rotate {r}");
        }
        if step == steps * 2 / 3 {
            procs[i].net.offline.store(false, SeqCst);
            if let Ok(l) = c.devices().list().await
                && let Some(d) = l.into_iter().find(|d| d.name == "old phone")
            {
                let r = match everyone(&c, Some(&d.id)).await {
                    Ok(stay) => {
                        let r = c.devices().revoke(d.id, WasUnlocked::No, stay, proof());
                        r.await.is_ok()
                    }
                    Err(_) => false,
                };
                note += &format!(", revoke {r}");
            }
        }
        if procs[i].fuse.dead() || rng.below(12) == 0 {
            note += ", kill";
            // An unlock during such a phase may fail; a later one may not.
            let mut new = Err(ClientError::Locked);
            if rng.below(2) == 0 {
                let p = on(i).spawn();
                p.client.load().await.unwrap();
                p.fuse.flaky(Some(seed * 7777 + step));
                let pw = SecretString::from(PW);
                let r = p.client.unlock_with_password(pw).await;
                note += &format!(", unlock on a flaky disk {}", r.is_ok());
                p.fuse.flaky(None);
                new = r.map(|_| p);
            }
            if new.is_err() {
                new = on(i).run().await;
            }
            log.push(format!("{step}: {i}: {note}"));
            procs[i] = new
                .unwrap_or_else(|e| panic!("seed {seed} step {step}: no unlock: {e:?}\n{log:#?}"));
        } else {
            log.push(format!("{step}: {i}: {note}"));
        }
    }
    // Quiet at last: new processes, a finished rotation, three syncs.
    drop(procs);
    let mut last = Vec::new();
    for d in &devs {
        last.push(d.run().await.unwrap().client);
    }
    for _ in 0..3 {
        for c in &last {
            let r = c.sync().now().await;
            assert!(r.is_ok(), "seed {seed}: final {r:?}\n{log:#?}");
        }
    }
    for c in &last {
        if c.account().rotation_state().await.unwrap().is_some() {
            // Only the device that began it can finish it.
            if rotate_keys(c, proof()).await.is_ok() {
                let _ = c.account().confirm_rotation_kit().await;
            }
        }
    }
    for _ in 0..2 {
        for c in &last {
            c.sync().now().await.unwrap();
        }
    }
    let mut views = Vec::new();
    for (d, c) in last.iter().enumerate() {
        let all = passwords(c).await;
        for (name, t) in &told {
            let at = || format!("seed {seed}, device {d}, {name}: {t:?}, log {log:#?}");
            if t.deleted {
                assert!(!all.contains_key(name), "deleted, but there: {}", at());
                continue;
            }
            if t.delete_tried {
                continue;
            }
            let have = all
                .get(name)
                .unwrap_or_else(|| panic!("item lost: {}", at()));
            for pw in &t.saved {
                assert!(have.contains(pw), "{pw} lost, have {have:?}: {}", at());
            }
            if !name.starts_with('s') {
                assert!(
                    t.now.contains(&have[0]),
                    "older value {} won: {}",
                    have[0],
                    at()
                );
            }
        }
        assert_eq!(c.status().pending_writes, 0, "seed {seed}: unsent");
        views.push(all);
    }
    assert_eq!(views[0], views[1], "seed {seed}: devices differ");
}
