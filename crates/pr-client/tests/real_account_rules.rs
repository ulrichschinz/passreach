// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The account rules a malicious server or a stolen device tries to get
//! around, against the in-process server with real keys: which devices stay
//! after a revocation (SCR-15), pairing (`spec/protocol.md` §9.1), rolled
//! back chains and vaults, and the normalised master password (§4.1). The
//! tests started as reproducers of the account review (findings B3, M4, M5,
//! M7, M10).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, AddedBy, BoxFuture, Client, ClientError, DeviceId, DeviceInfo, DevicePlatform,
    ItemDraft, ListFilter, NewDevice, SecretBytes, SecretString, StayDoubt, StayPreview,
    TrustState, UntrustedReason, WasUnlocked,
};
use pr_format::Wire;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{MemoryStore, Store as _};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, SyncError, SyncFuture};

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

async fn server() -> (MockServer, String, Arc<RealSigner>) {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let signer = Arc::new(RealSigner { key, public });
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(signer.clone()),
        ..Config::default()
    })
    .await
    .unwrap();
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    (mock, link, signer)
}

fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}
fn s(p: &str) -> SecretString {
    SecretString::from(p)
}
fn pw() -> AccessProof {
    AccessProof::Password(s(PW))
}
fn item(name: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        ..ItemDraft::default()
    }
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

/// Pairs a new device `b` to `a` with the honest flow.
async fn pair(a: &Arc<RealClient>, b: Arc<RealClient>, name: &str) -> Arc<RealClient> {
    let offer = a.devices().start_pairing().await.unwrap();
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device(name))
        .await
        .unwrap();
    let b2 = b.clone();
    let joined =
        tokio::spawn(async move { b2.onboarding().confirm_pairing(session.id, true).await });
    let a2 = a.clone();
    tokio::spawn(async move { a2.devices().confirm_pairing(offer.id, true, pw()).await })
        .await
        .unwrap()
        .expect("hand-over");
    joined.await.unwrap().expect("joined");
    b
}

fn memory_client() -> Arc<RealClient> {
    Arc::new(RealClient::new(Arc::new(HyperHttp::new())))
}

/// A server that lies to one client: `edit` changes the body of a `200`
/// answer, which is then signed again with the server's own key.
struct Lying {
    inner: HyperHttp,
    signer: Arc<RealSigner>,
    on: AtomicBool,
    edit: fn(&str, &mut Vec<u8>),
}

impl Lying {
    fn new(signer: &Arc<RealSigner>, on: bool, edit: fn(&str, &mut Vec<u8>)) -> Arc<Self> {
        Arc::new(Self {
            inner: HyperHttp::new(),
            signer: signer.clone(),
            on: AtomicBool::new(on),
            edit,
        })
    }
}

impl Http for Lying {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let mut r = self.inner.send(req.clone()).await?;
            if req.method != "GET" || r.status != 200 || !self.on.load(SeqCst) {
                return Ok(r);
            }
            let target = req
                .url
                .splitn(4, '/')
                .nth(3)
                .map(|t| format!("/{t}"))
                .unwrap();
            let honest = r.body.clone();
            (self.edit)(&target, &mut r.body);
            if r.body == honest {
                return Ok(r);
            }
            let nonce = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("passreach-nonce"))
                .map(|(_, v)| pr_sync::b64url_decode(v).unwrap())
                .unwrap();
            let input = pr_mock_server::sign::response_sig_input(
                "GET", &target, &req.body, 200, &r.body, &nonce,
            );
            r.server_sig = Some(pr_sync::b64url(&self.signer.sign(&input)));
            Ok(r)
        })
    }
}

/// The secure slot of a device, in memory.
#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>);

impl Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        pr_crypto::random_bytes(buf).unwrap();
        Ok(())
    }
    fn now(&self) -> u64 {
        0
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
        self.0
            .lock()
            .unwrap()
            .insert(name.to_owned(), value.expose().to_vec());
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

async fn create(a: &RealClient, link: &str) {
    a.onboarding()
        .create_account(link, s(PW), device("laptop"))
        .await
        .unwrap();
}

async fn id_of(c: &RealClient, name: &str) -> DeviceId {
    c.devices()
        .list()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.name == name)
        .unwrap()
        .id
}

/// §5.6, SCR-15: the thief pairs a helper before the owner reacts. The
/// owner sees it, with its origin, and by default it does not stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_helper_of_the_stolen_device_does_not_get_the_new_keys() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    a.vault().create(item("Mail")).await.unwrap();
    a.sync().now().await.unwrap();
    let stolen = pair(&a, memory_client(), "stolen").await;
    let helper = pair(&stolen, memory_client(), "helper").await;
    a.sync().now().await.unwrap();
    let tablet = pair(&a, memory_client(), "tablet").await;

    let id = id_of(&a, "stolen").await;
    let seen = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    let find = |n: &str| seen.devices.iter().find(|d| d.device.name == n);
    assert!(find("stolen").is_none());
    let h = find("helper").unwrap();
    assert_eq!((h.stays, h.doubt), (false, Some(StayDoubt::AddedBySuspect)));
    assert_eq!(
        h.added_by,
        AddedBy::Device {
            id: id.clone(),
            name: "stolen".to_owned()
        }
    );
    assert!(h.added_at > 1_700_000_000);
    assert_eq!(find("laptop").unwrap().added_by, AddedBy::FirstDevice);
    assert!(find("tablet").unwrap().stays);

    // A list without this device, or with the stolen one, is refused.
    for remaining in [
        vec![h.device.id.clone()],
        vec![find("laptop").unwrap().device.id.clone(), id.clone()],
    ] {
        let mut bad = seen.suggested();
        bad.remaining = remaining;
        for was in [WasUnlocked::Yes, WasUnlocked::No] {
            let r = a.devices().revoke(id.clone(), was, bad.clone(), pw()).await;
            assert!(matches!(r, Err(ClientError::InvalidInput { .. })), "{r:?}");
        }
    }
    let out = a
        .devices()
        .revoke(id, WasUnlocked::Yes, seen.suggested(), pw())
        .await
        .unwrap();
    assert!(out.rotation_started);
    a.vault().create(item("After")).await.unwrap();
    a.sync().now().await.unwrap();
    assert!(stolen.sync().now().await.is_err());
    assert!(helper.sync().now().await.is_err());
    assert_eq!(names(&helper).await, ["Mail"], "no new data");
    tablet.sync().now().await.unwrap();
    assert_eq!(names(&tablet).await, ["After", "Mail"]);
    mock.stop().await;
}

/// "Revoke only" also removes what the user did not confirm, and a list
/// made before another device joined is refused.
#[tokio::test(flavor = "multi_thread")]
async fn revoke_only_removes_every_device_that_was_not_confirmed() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    let stolen = pair(&a, memory_client(), "stolen").await;
    let id = id_of(&a, "stolen").await;
    let old = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    let helper = pair(&stolen, memory_client(), "helper").await;
    a.sync().now().await.unwrap();
    for was in [WasUnlocked::No, WasUnlocked::Yes] {
        assert_eq!(
            a.devices()
                .revoke(id.clone(), was, old.suggested(), pw())
                .await
                .unwrap_err(),
            ClientError::DevicesChanged
        );
    }
    let now = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    a.devices()
        .revoke(id, WasUnlocked::No, now.suggested(), pw())
        .await
        .unwrap();
    assert!(stolen.sync().now().await.is_err());
    assert!(helper.sync().now().await.is_err());
    a.sync().now().await.unwrap();
    mock.stop().await;
}

/// The same without a sync of this device in between: the call itself has
/// to notice that a device joined after the user saw the list.
#[tokio::test(flavor = "multi_thread")]
async fn revoke_only_notices_a_device_this_client_has_not_seen_yet() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    let stolen = pair(&a, memory_client(), "stolen").await;
    let id = id_of(&a, "stolen").await;
    let old = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    let helper = pair(&stolen, memory_client(), "helper").await;
    for _ in 0..2 {
        assert_eq!(
            a.devices()
                .revoke(id.clone(), WasUnlocked::No, old.suggested(), pw())
                .await
                .unwrap_err(),
            ClientError::DevicesChanged
        );
    }
    stolen.sync().now().await.expect("nothing was changed");
    helper.sync().now().await.expect("nothing was changed");
    mock.stop().await;
}

/// What happens to the next chain appends of one client.
struct Appends {
    inner: HyperHttp,
    /// Fails the n-th append from now as if the network were gone.
    fail: AtomicUsize,
    /// Runs before the next append reaches the server.
    before: Mutex<Option<BoxFuture<'static, ()>>>,
}

impl Appends {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: HyperHttp::new(),
            fail: AtomicUsize::new(0),
            before: Mutex::new(None),
        })
    }
}

impl Http for Appends {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            if req.method == "POST" && req.url.ends_with("/v1/account/chain") {
                let first = self.before.lock().unwrap().take();
                if let Some(first) = first {
                    first.await;
                }
                let n = self.fail.load(SeqCst);
                self.fail.store(n.saturating_sub(1), SeqCst);
                if n == 1 {
                    return Err(SyncError::Offline);
                }
            }
            self.inner.send(req).await
        })
    }
}

/// Requests (method and end of the address) that fail once each: their
/// answers are lost, or they never arrive.
struct Lossy {
    inner: HyperHttp,
    unanswered: Mutex<Vec<&'static str>>,
    unsent: Mutex<Vec<&'static str>>,
}

impl Lossy {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: HyperHttp::new(),
            unanswered: Mutex::default(),
            unsent: Mutex::default(),
        })
    }
    fn lose_answer(&self, of: &'static str) {
        self.unanswered.lock().unwrap().push(of);
    }
    fn all_happened(&self) -> bool {
        self.unanswered.lock().unwrap().is_empty() && self.unsent.lock().unwrap().is_empty()
    }
}

impl Http for Lossy {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let line = format!("{} {}", req.method, req.url);
            let once = |of: &Mutex<Vec<&'static str>>| {
                let mut g = of.lock().unwrap();
                let hit = g.iter().position(|w| {
                    let (method, end) = w.split_once(' ').unwrap();
                    line.starts_with(method) && line.ends_with(end)
                });
                hit.map(|i| g.remove(i)).is_some()
            };
            if once(&self.unsent) {
                return Err(SyncError::Offline);
            }
            let r = self.inner.send(req).await;
            if once(&self.unanswered) {
                return Err(SyncError::Offline);
            }
            r
        })
    }
}

/// `spec/api.md` §1.9: what the server stored did happen, also if nobody
/// heard its answer. No step fails, and none is done twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_is_looked_up() {
    let (mock, link, _) = server().await;
    let net = Lossy::new();
    let a = Arc::new(RealClient::new(net.clone()));
    net.lose_answer("POST /v1/accounts");
    let kit = a
        .onboarding()
        .create_account(&link, s(PW), device("laptop"))
        .await
        .expect("the kit of an account that exists");
    net.lose_answer("PUT /v1/account/recovery");
    let code = a.account().create_recovery_code(pw()).await;
    let code = code.expect("the code that counts now");
    net.lose_answer("POST /v1/account/chain");
    let b = pair(&a, memory_client(), "phone").await;
    net.lose_answer("POST /v1/account/chain");
    a.devices().rename_this_device("desk").await.unwrap();
    assert!(net.all_happened());

    a.vault().create(item("Mail")).await.unwrap();
    a.sync().now().await.unwrap();
    b.sync().now().await.unwrap();
    assert_eq!(names(&b).await, ["Mail"]);
    let mut devices: Vec<_> = b.devices().list().await.unwrap();
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    let devices: Vec<_> = devices.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(devices, ["desk", "phone"]);

    let c = memory_client();
    let new = NewDevice {
        kit: kit.link,
        device: device("tablet"),
    };
    c.onboarding()
        .login_with_recovery_code(Some(new), code, s("a new master password"))
        .await
        .expect("the code opens the account");
    assert_eq!(names(&c).await, ["Mail"]);
    mock.stop().await;
}

/// The recovery login ends after the new device is in the chain and before
/// the new password is set. The next try goes on with that device.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_cut_off_after_the_enrolment_goes_on() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    let kit = a
        .onboarding()
        .create_account(&link, s(PW), device("laptop"))
        .await
        .unwrap();
    a.vault().create(item("Mail")).await.unwrap();
    a.sync().now().await.unwrap();
    let code = a.account().create_recovery_code(pw()).await.unwrap();

    let net = Lossy::new();
    let b = Arc::new(RealClient::new(net.clone()));
    net.unsent.lock().unwrap().push("PUT /v1/account/envelope");
    let new = NewDevice {
        kit: kit.link,
        device: device("tablet"),
    };
    let code = || s(code.expose());
    let r = b
        .onboarding()
        .login_with_recovery_code(Some(new), code(), s("a new master password"))
        .await;
    assert!(r.is_err(), "{r:?}");
    assert!(net.all_happened());
    b.onboarding()
        .login_with_recovery_code(None, code(), s("a new master password"))
        .await
        .expect("the same device goes on");
    assert_eq!(names(&b).await, ["Mail"]);
    assert_eq!(b.devices().list().await.unwrap().len(), 2);
    mock.stop().await;
}

/// A device that joins between the check and the append: the server refuses
/// the entry, and the user gets the new list instead of a server error.
#[tokio::test(flavor = "multi_thread")]
async fn revoke_only_notices_a_device_that_joins_during_the_call() {
    let (mock, link, _) = server().await;
    let net = Appends::new();
    let a = Arc::new(RealClient::new(net.clone()));
    create(&a, &link).await;
    let stolen = pair(&a, memory_client(), "stolen").await;
    let id = id_of(&a, "stolen").await;
    let seen = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    let thief = stolen.clone();
    *net.before.lock().unwrap() = Some(Box::pin(async move {
        pair(&thief, memory_client(), "helper").await;
    }));
    assert_eq!(
        a.devices()
            .revoke(id.clone(), WasUnlocked::No, seen.suggested(), pw())
            .await
            .unwrap_err(),
        ClientError::DevicesChanged
    );
    let names: Vec<_> = a.devices().list().await.unwrap();
    assert!(names.iter().any(|d| d.name == "helper" && !d.revoked));
    assert!(names.iter().any(|d| d.name == "stolen" && !d.revoked));
    mock.stop().await;
}

/// "Revoke only" with a helper: when the connection fails between the two
/// entries, the call can be repeated until nobody is left inside.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_revoke_only_can_be_repeated() {
    let (mock, link, _) = server().await;
    let net = Appends::new();
    let a = Arc::new(RealClient::new(net.clone()));
    create(&a, &link).await;
    let stolen = pair(&a, memory_client(), "stolen").await;
    let helper = pair(&stolen, memory_client(), "helper").await;
    let id = id_of(&a, "stolen").await;
    let seen = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    net.fail.store(2, SeqCst);
    assert_eq!(
        a.devices()
            .revoke(id.clone(), WasUnlocked::No, seen.suggested(), pw())
            .await
            .unwrap_err(),
        ClientError::Offline
    );
    assert!(helper.sync().now().await.is_err(), "the helper went first");
    // The old list no longer fits; the new one names who is left.
    assert_eq!(
        a.devices()
            .revoke(id.clone(), WasUnlocked::No, seen.suggested(), pw())
            .await
            .unwrap_err(),
        ClientError::DevicesChanged
    );
    let now = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    assert_eq!(now.devices.len(), 1, "{now:?}");
    a.devices()
        .revoke(id, WasUnlocked::No, now.suggested(), pw())
        .await
        .unwrap();
    assert!(stolen.sync().now().await.is_err());
    mock.stop().await;
}

/// Another device started a rotation that keeps every device, and this one
/// has not seen it. Removing a device here replaces that rotation: success is
/// reported, and the device gets no new keys (ADR 0803).
#[tokio::test(flavor = "multi_thread")]
async fn an_open_rotation_does_not_swallow_a_removed_device() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    let desk = pair(&a, memory_client(), "desk").await;
    let lost = pair(&a, memory_client(), "lost").await;
    let id = id_of(&a, "lost").await;
    let without = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    let theirs = desk.devices().stay_preview(None).await.unwrap().suggested();
    desk.account().rotate_keys(theirs, pw()).await.unwrap();

    // `a` learns of the rotation only inside the call.
    let r = a
        .devices()
        .revoke(id, WasUnlocked::Yes, without.suggested(), pw())
        .await
        .unwrap();
    assert!(r.rotation_started);
    a.vault().create(item("After")).await.unwrap();
    a.sync().now().await.unwrap();
    assert!(lost.sync().now().await.is_err());
    assert_eq!(names(&lost).await, Vec::<String>::new());

    // The device whose rotation was replaced follows, and the same choice
    // again goes on with the open one instead of beginning a third.
    desk.sync().now().await.unwrap();
    assert_eq!(names(&desk).await, ["After"]);
    let same = desk.devices().stay_preview(None).await.unwrap().suggested();
    let p = desk.account().rotate_keys(same, pw()).await.unwrap();
    assert!(p.done == p.total && !p.kit_confirmed, "{p:?}");
    let p = desk.account().confirm_rotation_kit().await.unwrap();
    assert!(p.kit_confirmed);
    a.sync().now().await.unwrap();
    assert_eq!(a.account().rotation_state().await.unwrap(), None);
    let log = a.account().security_log().await.unwrap();
    let rotated = log
        .iter()
        .filter(|e| e.kind == pr_client::SecurityEventKind::KeysRotated);
    assert_eq!(rotated.count(), 1, "one rotation was finished");
    mock.stop().await;
}

/// The device to remove has itself begun a rotation and never ends it. That
/// keeps nobody from removing it (ADR 0803).
#[tokio::test(flavor = "multi_thread")]
async fn a_device_cannot_stay_by_leaving_its_rotation_open() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    let bad = pair(&a, memory_client(), "bad").await;
    let theirs = bad.devices().stay_preview(None).await.unwrap().suggested();
    bad.account().rotate_keys(theirs, pw()).await.unwrap();
    let id = id_of(&a, "bad").await;
    let stay = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    a.devices()
        .revoke(id, WasUnlocked::Yes, stay.suggested(), pw())
        .await
        .unwrap();
    a.vault().create(item("After")).await.unwrap();
    a.sync().now().await.unwrap();
    assert!(bad.sync().now().await.is_err());
    assert_eq!(names(&bad).await, Vec::<String>::new());
    a.account().confirm_rotation_kit().await.unwrap();
    mock.stop().await;
}

/// As above for the plain rotation, where the first thing this client sees
/// of the other rotation is the call itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_device_never_reads_items_after_a_reported_success() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    let desk = pair(&a, memory_client(), "desk").await;
    let lost = pair(&a, memory_client(), "lost").await;
    let id = id_of(&a, "lost").await;
    let mut without = a.devices().stay_preview(None).await.unwrap().suggested();
    without.remaining.retain(|d| *d != id);
    let theirs = desk.devices().stay_preview(None).await.unwrap().suggested();
    desk.account().rotate_keys(theirs, pw()).await.unwrap();
    a.account().rotate_keys(without, pw()).await.unwrap();
    a.vault().create(item("After")).await.unwrap();
    a.sync().now().await.unwrap();
    let r = lost.sync().now().await;
    assert!(matches!(r, Err(ClientError::DeviceRevoked)), "{r:?}");
    assert_eq!(names(&lost).await, Vec::<String>::new());
    mock.stop().await;
}

/// §5.6: the signing device is not suspect, however it joined, so the
/// devices it paired stay by default.
#[tokio::test(flavor = "multi_thread")]
async fn devices_paired_by_the_device_in_hand_stay() {
    // The laptop came in through the phone that is now removed.
    let (mock, link, _) = server().await;
    let phone = memory_client();
    let kit = phone
        .onboarding()
        .create_account(&link, s(PW), device("phone"))
        .await
        .unwrap();
    let laptop = pair(&phone, memory_client(), "laptop").await;
    let tablet = pair(&laptop, memory_client(), "tablet").await;
    // And one that signed in with the kit after the phone.
    let desk = memory_client();
    desk.onboarding()
        .login_with_emergency_kit(kit.link.clone(), s(PW), device("desk"))
        .await
        .unwrap();
    let watch = pair(&desk, memory_client(), "watch").await;

    let id = id_of(&laptop, "phone").await;
    let shown = |p: &StayPreview| {
        p.devices
            .iter()
            .map(|d| (d.device.name.clone(), d.doubt))
            .collect::<Vec<_>>()
    };
    let by = Some(StayDoubt::AddedBySuspect);
    let kit = Some(StayDoubt::Unattributed);
    let p = desk.devices().stay_preview(Some(id.clone())).await.unwrap();
    let want = [
        ("laptop", by),
        ("tablet", by),
        ("desk", None),
        ("watch", None),
    ];
    assert_eq!(shown(&p), want.map(|(n, d)| (n.to_owned(), d)));
    let p = laptop
        .devices()
        .stay_preview(Some(id.clone()))
        .await
        .unwrap();
    let want = [
        ("laptop", None),
        ("tablet", None),
        ("desk", kit),
        ("watch", by),
    ];
    assert_eq!(shown(&p), want.map(|(n, d)| (n.to_owned(), d)));

    laptop
        .devices()
        .revoke(id, WasUnlocked::Yes, p.suggested(), pw())
        .await
        .unwrap();
    tablet.sync().now().await.expect("the tablet stays");
    assert!(watch.sync().now().await.is_err());
    mock.stop().await;
}

/// A phone paired after an earlier "revoke only" stays in the next
/// rotation, and can rotate itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_paired_after_a_revoke_only_stays_and_can_rotate() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    let _old = pair(&a, memory_client(), "old phone").await;
    let id = id_of(&a, "old phone").await;
    let stay = a.devices().stay_preview(Some(id.clone())).await.unwrap();
    a.devices()
        .revoke(id, WasUnlocked::No, stay.suggested(), pw())
        .await
        .unwrap();
    let new = pair(&a, memory_client(), "new phone").await;
    for (rotating, other) in [(&a, &new), (&new, &a)] {
        let stay = rotating.devices().stay_preview(None).await.unwrap();
        assert!(stay.devices.iter().all(|d| d.stays), "{stay:?}");
        rotating
            .account()
            .rotate_keys(stay.suggested(), pw())
            .await
            .unwrap();
        rotating.account().emergency_kit(pw()).await.unwrap();
        rotating.account().confirm_rotation_kit().await.unwrap();
        other.sync().now().await.unwrap();
    }
    mock.stop().await;
}

/// Drops the newest commit of a vault that has more than its genesis.
fn withhold_newest_commit(target: &str, body: &mut Vec<u8>) {
    if !target.contains("/commits") {
        return;
    }
    let mut page = pr_format::CommitsResponse::decode(body).unwrap();
    if page.commits.len() < 2 {
        return;
    }
    let last = page.commits.pop().unwrap();
    let gone: Vec<_> = last.content.value().ops.iter().map(|o| o.item_id).collect();
    page.records.retain(|x| !gone.contains(&x.item_id));
    let prev = page.commits.last().unwrap();
    page.head = pr_format::VaultHead {
        counter: prev.content.value().counter,
        commit_hash: pr_crypto::h(prev.content.hash_input()),
    };
    *body = page.encode().unwrap();
}

/// §9.1 step 5: the new device requires vault heads at least as new as the
/// handed-over ones. On a refusal it keeps nothing: it is not unlocked, and
/// a restart finds no account.
#[tokio::test(flavor = "multi_thread")]
async fn pairing_with_a_rolled_back_vault_fails_closed() {
    let (mock, link, signer) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    a.vault().create(item("Mail")).await.unwrap();
    a.sync().now().await.unwrap();
    let net = Lying::new(&signer, true, withhold_newest_commit);
    let (store, slots) = (Arc::new(MemoryStore::new()), Arc::new(Slots::default()));
    let b = Arc::new(RealClient::with_storage(
        net.clone(),
        store.clone(),
        slots.clone(),
    ));
    let offer = a.devices().start_pairing().await.unwrap();
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device("new"))
        .await
        .unwrap();
    let b2 = b.clone();
    let joined =
        tokio::spawn(async move { b2.onboarding().confirm_pairing(session.id, true).await });
    a.devices()
        .confirm_pairing(offer.id, true, pw())
        .await
        .unwrap();
    assert_eq!(
        joined.await.unwrap().unwrap_err(),
        ClientError::ServerUntrusted {
            reason: UntrustedReason::Rollback
        }
    );
    assert!(!b.status().is_unlocked() && b.status().account.is_none());
    let b = Arc::new(RealClient::with_storage(net.clone(), store, slots.clone()));
    assert!(b.load().await.unwrap().account.is_none());
    assert!(b.unlock_with_password(s(PW)).await.is_err());
    assert!(slots.0.lock().unwrap().is_empty(), "no key was stored");
    // Paired again once the server answers honestly, it works.
    net.on.store(false, SeqCst);
    let b = pair(&a, b, "again").await;
    assert_eq!(names(&b).await, ["Mail"]);
    mock.stop().await;
}

/// Renames the new device in its hello.
fn rename_hello(target: &str, body: &mut Vec<u8>) {
    if target.starts_with("/v1/pairing/") {
        let mut r = pr_format::PairingStatusResponse::decode(body).unwrap();
        if let Some(h) = &mut r.hello {
            h.name = "trusted laptop".to_owned();
        }
        *body = r.encode().unwrap();
    }
}

/// Turns the new device's "no" into a "yes".
fn turn_no_into_yes(target: &str, body: &mut Vec<u8>) {
    if target.starts_with("/v1/pairing/") {
        let mut r = pr_format::PairingStatusResponse::decode(body).unwrap();
        if let Some(c) = &mut r.confirm {
            c.accept = true;
        }
        *body = r.encode().unwrap();
    }
}

/// §9.1 steps 3 and 4: the server cannot change the hello or the decision
/// of the new device, because both carry a MAC under the pairing secret.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_cannot_forge_what_the_new_device_says() {
    let (mock, link, signer) = server().await;
    let kit = {
        let a = memory_client();
        a.onboarding()
            .create_account(&link, s(PW), device("laptop"))
            .await
            .unwrap()
    };
    for (n, edit) in [rename_hello, turn_no_into_yes].into_iter().enumerate() {
        let a = Arc::new(RealClient::new(Lying::new(&signer, true, edit)));
        a.onboarding()
            .login_with_emergency_kit(kit.link.clone(), s(PW), device("existing"))
            .await
            .unwrap();
        let offer = a.devices().start_pairing().await.unwrap();
        let b = memory_client();
        let session = b
            .onboarding()
            .pair_as_new_device(offer.link.clone(), device("new"))
            .await
            .unwrap();
        let status = a.devices().pairing_status(offer.id.clone()).await;
        if n == 0 {
            assert_eq!(status.unwrap_err(), ClientError::PairingMismatch);
        } else {
            assert!(status.unwrap().peer.is_some());
            assert!(
                b.onboarding()
                    .confirm_pairing(session.id, false)
                    .await
                    .is_err()
            );
            assert_eq!(
                a.devices()
                    .confirm_pairing(offer.id, true, pw())
                    .await
                    .unwrap_err(),
                ClientError::PairingMismatch
            );
        }
        assert!(
            !a.devices()
                .list()
                .await
                .unwrap()
                .iter()
                .any(|d| d.name == "new")
        );
    }
    mock.stop().await;
}

/// Bootstrap without the newest chain entry.
fn withhold_newest_entry(target: &str, body: &mut Vec<u8>) {
    if target.contains("/bootstrap") {
        let mut r = pr_format::BootstrapResponse::decode(body).unwrap();
        if r.chain.len() > 1 {
            r.chain.pop();
            r.head_seq -= 1;
            r.recovery_envelope = None;
        }
        *body = r.encode().unwrap();
    }
}

/// §5.4: a restarted device does not go back to a chain that ends before the
/// head it has verified (here the server hides that a recovery code was set
/// up). It keeps its own copy and says that the server is behind (ADR 0726);
/// without a copy the start is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_chain_is_refused_at_start() {
    let (mock, link, signer) = server().await;
    let net = Lying::new(&signer, false, withhold_newest_entry);
    let (store, slots) = (Arc::new(MemoryStore::new()), Arc::new(Slots::default()));
    let start = || RealClient::with_storage(net.clone(), store.clone(), slots.clone());
    let a = start();
    create(&a, &link).await;
    a.account().create_recovery_code(pw()).await.unwrap();
    a.sync().now().await.unwrap();
    drop(a);
    assert!(start().load().await.unwrap().account.is_some());
    net.on.store(true, SeqCst);
    let a = start();
    assert_eq!(a.load().await.unwrap().trust, TrustState::ServerBehind);
    a.unlock_with_password(s(PW)).await.unwrap();
    assert!(a.account().has_recovery_code().await.unwrap());
    drop(a);
    let boot = store.scan(pr_store::Table::Meta, b"boot/").await.unwrap();
    let ops = boot.into_iter().map(|(key, _)| pr_store::StoreOp::Delete {
        table: pr_store::Table::Meta,
        key,
    });
    store.commit(ops.collect()).await.unwrap();
    assert_eq!(
        start().load().await.unwrap_err(),
        ClientError::ServerUntrusted {
            reason: UntrustedReason::Rollback
        }
    );
    mock.stop().await;
}

/// §8.2: a device takes new keys over only from a chain that reaches the
/// head it has just verified (here the server hides `rotation_end`).
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_is_not_taken_over_from_a_rolled_back_chain() {
    let (mock, link, signer) = server().await;
    let a = memory_client();
    create(&a, &link).await;
    let net = Lying::new(&signer, false, withhold_newest_entry);
    let b = pair(&a, Arc::new(RealClient::new(net.clone())), "phone").await;
    let stay = a.devices().stay_preview(None).await.unwrap().suggested();
    a.account().rotate_keys(stay, pw()).await.unwrap();
    a.account().emergency_kit(pw()).await.unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    net.on.store(true, SeqCst);
    assert_eq!(
        b.sync().now().await.unwrap_err(),
        ClientError::ServerUntrusted {
            reason: UntrustedReason::Rollback
        }
    );
    net.on.store(false, SeqCst);
    b.sync().now().await.unwrap();
    mock.stop().await;
}

/// §4.1: `UTF-8(NFKC(password))`. The same password typed on a system that
/// composes "ü" and on one that decomposes it.
#[tokio::test(flavor = "multi_thread")]
async fn the_master_password_is_normalised() {
    let (mock, link, _) = server().await;
    let a = memory_client();
    a.onboarding()
        .create_account(&link, s("gr\u{fc}ne Wiese 1234"), device("laptop"))
        .await
        .unwrap();
    a.lock().await.unwrap();
    a.unlock_with_password(s("gru\u{308}ne Wiese 1234"))
        .await
        .unwrap();
    mock.stop().await;
}
