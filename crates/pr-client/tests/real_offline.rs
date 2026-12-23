// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device between two states: just joined, started without the server,
//! or behind a change that another device made. What it may do then, and
//! what it must refuse (ADR 0720, 0726, 0727, 0742).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use pr_client::real::{RealClient, invite_link};
use pr_client::*;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{MemoryStore, Store, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

const PW: &str = "correct horse battery staple";
const PW2: &str = "another horse battery staple";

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

/// Secure slots, and a password KDF that costs nothing.
#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>);
impl platform::Platform for Slots {
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        _m_kib: u32,
        _t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, platform::PlatformError>>> {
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

/// The network of one device, with faults.
struct Net {
    inner: HyperHttp,
    offline: AtomicBool,
    /// So many requests are still answered.
    left: AtomicUsize,
    /// Uploads arrive; their answers do not.
    lose_push_answer: AtomicBool,
}
impl Default for Net {
    fn default() -> Self {
        Self {
            inner: HyperHttp::default(),
            offline: AtomicBool::new(false),
            left: AtomicUsize::new(usize::MAX),
            lose_push_answer: AtomicBool::new(false),
        }
    }
}
impl Net {
    fn offline(&self, on: bool) {
        self.offline.store(on, SeqCst);
        self.left.store(usize::MAX, SeqCst);
    }
}
impl pr_sync::Http for Net {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let less = |n: usize| n.checked_sub(1);
            if self.offline.load(SeqCst) || self.left.try_update(SeqCst, SeqCst, less).is_err() {
                return Err(SyncError::Offline);
            }
            let push = req.method == "POST" && req.url.ends_with("/commits");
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
    fn start(&self) -> Arc<RealClient> {
        Arc::new(RealClient::with_storage(
            self.net.clone(),
            self.store.clone(),
            self.slots.clone(),
        ))
    }
    async fn reopen(&self) -> Arc<RealClient> {
        let c = self.start();
        c.load().await.unwrap();
        c.unlock_with_password(SecretString::from(PW))
            .await
            .unwrap();
        c
    }
    /// Everything on the disk and in the secure slots.
    async fn contents(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut all = Vec::new();
        for table in Table::ALL {
            all.extend(self.store.scan(table, b"").await.unwrap());
        }
        let slots = self.slots.0.lock().unwrap();
        all.extend(
            slots
                .iter()
                .map(|(k, v)| (k.clone().into_bytes(), v.clone())),
        );
        all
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

fn proof(pw: &str) -> AccessProof {
    AccessProof::Password(SecretString::from(pw))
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

/// Pairs a new device on `d` with `a`.
async fn pair(a: &Arc<RealClient>, d: &Dev, name: &str) -> Arc<RealClient> {
    let offer = a.devices().start_pairing().await.unwrap();
    let b = d.start();
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), info(name))
        .await
        .unwrap();
    let b2 = b.clone();
    let joined =
        tokio::spawn(async move { b2.onboarding().confirm_pairing(session.id, true).await });
    a.devices().pairing_status(offer.id.clone()).await.unwrap();
    a.devices()
        .confirm_pairing(offer.id, true, proof(PW))
        .await
        .unwrap();
    joined.await.unwrap().unwrap();
    b
}

/// The password of `id` becomes `pw` through the edit form.
async fn set_password(c: &RealClient, id: &ItemId, pw: &str) {
    let v = c.vault().get(id.clone()).await.unwrap();
    let mut d = form(&v);
    d.fields[1].value = FieldInput::Set(SecretString::from(pw));
    c.vault().update(id.clone(), v.revision, d).await.unwrap();
}

// -------------------------------------------------- started offline --

/// Started and unlocked without the server, then the network comes back in
/// the same process: the device syncs, also what it wrote meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_started_offline_syncs_when_the_server_is_back() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    a.vault().create(login("Mail", "u", "pw")).await.unwrap();
    a.sync().now().await.unwrap();
    drop(a);
    da.net.offline(true);
    let a = da.reopen().await;
    assert_eq!(a.status().connection, Connection::Offline);
    a.vault().create(login("Later", "u", "pw")).await.unwrap();
    assert_eq!(a.sync().now().await, Err(ClientError::Offline));
    da.net.offline(false);
    a.sync().now().await.unwrap();
    let s = a.status();
    assert_eq!(
        (s.connection, s.trust, s.pending_writes),
        (Connection::Online, TrustState::Ok, 0)
    );
    let b = join(&db, &kit, "second").await;
    assert_eq!(names(&b).await, ["Later", "Mail"]);
}

/// The server is down while it is restored, and this device notices. When it
/// answers again, the device is online and says what the server waits for;
/// a change stays here until then.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_server_that_answers_is_not_offline() {
    let (m, link) = mock().await;
    let da = Dev::new();
    let (a, kit) = account(&da, &link).await;
    a.sync().now().await.unwrap();
    // A second device, so that this one cannot end the phase alone.
    let _b = join(&Dev::new(), &kit, "second").await;
    a.sync().now().await.unwrap();
    da.net.offline(true);
    a.vault().create(login("Waits", "u", "pw")).await.unwrap();
    assert_eq!(a.sync().now().await, Err(ClientError::Offline));
    assert_eq!(a.status().connection, Connection::Offline);
    m.begin_restoring();
    da.net.offline(false);
    assert!(a.sync().now().await.is_err());
    let s = a.status();
    assert_eq!(
        (s.connection, s.trust, s.pending_writes),
        (Connection::Online, TrustState::Restoring, 1)
    );
}

// ------------------------------------------------------- just joined --

/// Joined by kit or by pairing, closed at once, and the next start is
/// without the server: the vault is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_has_just_joined_starts_offline() {
    let (_m, link) = mock().await;
    let (da, dk, dp) = (Dev::new(), Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    a.vault().create(login("Mail", "u", "pw")).await.unwrap();
    a.sync().now().await.unwrap();
    drop(join(&dk, &kit, "kit").await);
    a.sync().now().await.unwrap();
    drop(pair(&a, &dp, "paired").await);
    for d in [&dk, &dp] {
        d.net.offline(true);
        let c = d.reopen().await;
        assert_eq!(names(&c).await, ["Mail"]);
        c.vault().create(login("Offline", "u", "pw")).await.unwrap();
        drop(c);
        let c = d.reopen().await;
        assert_eq!(names(&c).await, ["Mail", "Offline"]);
        d.net.offline(false);
        c.sync().now().await.unwrap();
        assert_eq!(c.status().pending_writes, 0);
        c.vault()
            .trash(
                c.vault().list(ListFilter::default()).await.unwrap()[1]
                    .id
                    .clone(),
            )
            .await
            .unwrap();
        c.sync().now().await.unwrap();
    }
}

/// The connection ends after any number of answers of a kit login. Success
/// means that the vault is on the device. After a failure, nothing is
/// stored, or the same device goes on with the password once it is online.
#[tokio::test(flavor = "multi_thread")]
async fn a_kit_login_cut_off_anywhere_can_go_on() {
    let (_m, link) = mock().await;
    let da = Dev::new();
    let (a, kit) = account(&da, &link).await;
    a.vault().create(login("Mail", "u", "pw")).await.unwrap();
    a.sync().now().await.unwrap();
    let mut stored = 0;
    for n in 1.. {
        let d = Dev::new();
        d.net.left.store(n, SeqCst);
        let c = d.start();
        let r = c
            .onboarding()
            .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), info("kit"))
            .await;
        drop(c);
        if r.is_ok() {
            d.net.offline(true);
            assert_eq!(names(&*d.reopen().await).await, ["Mail"], "cut after {n}");
            break;
        }
        d.net.offline(false);
        if d.contents().await.is_empty() {
            continue;
        }
        stored += 1;
        let c = d.reopen().await;
        assert_eq!(names(&c).await, ["Mail"], "cut after {n}");
        drop(c);
        d.net.offline(true);
        assert_eq!(names(&*d.reopen().await).await, ["Mail"], "cut after {n}");
    }
    assert!(
        stored > 0,
        "no cut hit the time after the device was stored"
    );
}

/// ADR 0727: a store that holds a device, loaded or not, readable or not,
/// takes no second one. What it holds stays as it is, the account gets no
/// new device, and the unsent changes are there afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_login_never_replaces_a_stored_device() {
    let (m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    let code = a.account().create_recovery_code(proof(PW)).await.unwrap();
    let b = join(&db, &kit, "b").await;
    db.net.offline(true);
    b.vault().create(login("Unsent", "u", "pw")).await.unwrap();
    drop(b);
    db.net.offline(false);
    // Another account on the same server.
    let other = invite_link(&m.base_url(), &m.server_id(), &m.add_invite(None));
    let (_, other_kit) = account(&Dev::new(), &other).await;
    let third = invite_link(&m.base_url(), &m.server_id(), &m.add_invite(None));

    let slots = db.slots.0.lock().unwrap().clone();
    for ask_lost in [false, true] {
        if ask_lost {
            // This store cannot be loaded.
            db.slots.0.lock().unwrap().clear();
            assert!(db.start().load().await.is_err());
        }
        let before = db.contents().await;
        let c = db.start();
        let o = c.onboarding();
        let pw = || SecretString::from(PW);
        for k in [&kit, &other_kit] {
            let r = o.login_with_emergency_kit(k.link.clone(), pw(), info("x"));
            assert_eq!(r.await.err(), Some(ClientError::AccountExists));
        }
        let r = o.create_account(&third, pw(), info("x")).await;
        assert_eq!(r.err(), Some(ClientError::AccountExists));
        let new = NewDevice {
            kit: kit.link.clone(),
            device: info("x"),
        };
        let r = o.login_with_recovery_code(Some(new), code.clone(), pw());
        assert_eq!(r.await.err(), Some(ClientError::AccountExists));
        let offer = a.devices().start_pairing().await.unwrap();
        let r = o.pair_as_new_device(offer.link, info("x")).await;
        assert_eq!(r.err(), Some(ClientError::AccountExists));
        assert!(db.contents().await == before, "the store changed");
    }
    a.sync().now().await.unwrap();
    assert_eq!(a.devices().list().await.unwrap().len(), 2);
    *db.slots.0.lock().unwrap() = slots;
    let b = db.reopen().await;
    assert_eq!(names(&b).await, ["Unsent"]);
}

// ------------------------------------------ behind a password change --

/// The master password was changed on another device, and this one is open
/// and has not synced since. It takes the new password for a rotation and
/// for other confirmations, refuses the old one, and the rotation does not
/// bring the old one back.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_device_rotates_after_a_password_change_elsewhere() {
    for synced in [false, true] {
        let (_m, link) = mock().await;
        let (da, db, dc) = (Dev::new(), Dev::new(), Dev::new());
        let (a, kit) = account(&da, &link).await;
        a.vault().create(login("Mail", "u", "pw")).await.unwrap();
        a.sync().now().await.unwrap();
        let b = join(&db, &kit, "b").await;
        a.sync().now().await.unwrap();
        a.account()
            .change_password(SecretString::from(PW), SecretString::from(PW2))
            .await
            .unwrap();
        // Before anything else has made B sync.
        if synced {
            b.sync().now().await.unwrap();
        }
        let stay = StayChoice {
            head_seq: 1,
            remaining: b
                .devices()
                .list()
                .await
                .unwrap()
                .into_iter()
                .map(|d| d.id)
                .collect(),
        };
        let old = b.account().rotate_keys(stay, proof(PW)).await;
        assert!(
            matches!(old, Err(ClientError::WrongPassword { .. })),
            "{old:?}"
        );
        rotate_keys(&b, proof(PW2)).await.unwrap();
        b.account().confirm_rotation_kit().await.unwrap();
        let kit = b.account().emergency_kit(proof(PW2)).await.unwrap();
        a.sync().now().await.unwrap();
        for c in [&a, &b] {
            assert_eq!(names(c).await, ["Mail"]);
            c.lock().await.unwrap();
            let r = c.unlock_with_password(SecretString::from(PW)).await;
            assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
            c.unlock_with_password(SecretString::from(PW2))
                .await
                .unwrap();
        }
        let c = dc.start();
        c.onboarding()
            .login_with_emergency_kit(kit.link, SecretString::from(PW2), info("c"))
            .await
            .unwrap();
        assert_eq!(names(&c).await, ["Mail"]);
    }
}

/// The same for a confirmation that needs no sync by itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_device_takes_the_new_password_as_proof() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    a.account()
        .change_password(SecretString::from(PW), SecretString::from(PW2))
        .await
        .unwrap();
    b.account().confirm_access(proof(PW2)).await.unwrap();
    let r = b.account().confirm_access(proof(PW)).await;
    assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
    b.account().create_recovery_code(proof(PW2)).await.unwrap();
}

// ----------------------------------------- a push without an answer --

/// The upload of an edit arrived, its answer did not, and the user brings
/// the old revision back (T02-6): the restored value stays, here, after a
/// restart and on the other device, with and without a change by it.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_revision_survives_a_lost_push_answer() {
    for restart in [false, true] {
        let (_m, link) = mock().await;
        let (da, db) = (Dev::new(), Dev::new());
        let (a, kit) = account(&da, &link).await;
        let v = a.vault().create(login("Mail", "u", "pw-0")).await.unwrap();
        let id = v.summary.id;
        a.sync().now().await.unwrap();
        let b = join(&db, &kit, "b").await;
        a.sync().now().await.unwrap();
        set_password(&a, &id, "pw-1").await;
        da.net.lose_push_answer.store(true, SeqCst);
        assert!(a.sync().now().await.is_err());
        da.net.lose_push_answer.store(false, SeqCst);
        // Newest first: the unsent edit, then the one before it.
        let history = a.vault().history(id.clone()).await.unwrap();
        let old = history.iter().find(|r| !r.current).unwrap().revision;
        a.vault().restore_revision(id.clone(), old).await.unwrap();
        assert_eq!(secret(&a, &id, "Password").await, "pw-0");
        let a = if restart {
            drop(a);
            da.reopen().await
        } else {
            a
        };
        a.sync().now().await.unwrap();
        b.sync().now().await.unwrap();
        for c in [&a, &b] {
            assert_eq!(secret(c, &id, "Password").await, "pw-0");
            let v = c.vault().get(id.clone()).await.unwrap();
            assert!(v.conflicts.is_empty(), "{:?}", v.conflicts);
        }
    }
}

/// A form that was open while a sync brought another device's change
/// (T02-2): saving it changes what the user changed, and nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_from_before_a_sync_keeps_the_other_change() {
    let (_m, link) = mock().await;
    let (da, db) = (Dev::new(), Dev::new());
    let (a, kit) = account(&da, &link).await;
    let v = a.vault().create(login("Mail", "u0", "pw-0")).await.unwrap();
    let id = v.summary.id;
    a.sync().now().await.unwrap();
    let b = join(&db, &kit, "b").await;
    a.sync().now().await.unwrap();
    let open = a.vault().get(id.clone()).await.unwrap();
    // The form holds the user name as it was then.
    let mut mine = form(&open);
    mine.fields[1].value = FieldInput::Set(SecretString::from("pw-a"));
    let v = b.vault().get(id.clone()).await.unwrap();
    let mut theirs = form(&v);
    theirs.fields[0].value = FieldInput::Set(SecretString::from("u-b"));
    b.vault()
        .update(id.clone(), v.revision, theirs)
        .await
        .unwrap();
    b.sync().now().await.unwrap();
    a.sync().now().await.unwrap();
    a.vault()
        .update(id.clone(), open.revision, mine)
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    for c in [&a, &b] {
        assert_eq!(secret(c, &id, "Password").await, "pw-a");
        let v = c.vault().get(id.clone()).await.unwrap();
        assert!(matches!(&v.fields[0].value, FieldValue::Plain { value } if value == "u-b"));
    }
}
