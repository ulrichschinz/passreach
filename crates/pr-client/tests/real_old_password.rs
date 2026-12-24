// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! ADR 0830: what a password that somebody else knows still opens after it
//! was changed, with and without new keys, for whoever has the files of a
//! device: a copy made before, or old rows that a browser has left in the
//! files of its profile. The limit that the threat model (§7 no. 20) and the
//! handbook name; a change that closes it has to correct those texts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::real::{RealClient, invite_link};
use pr_client::*;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{MemoryStore, Store, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

const OLD: &str = "correct horse battery staple";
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

struct NoServer;

impl Http for NoServer {
    fn send(&self, _: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async { Err(SyncError::Offline) })
    }
    fn stream(&self, _: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        Box::pin(async { Err(SyncError::Offline) })
    }
}

/// The files of a device.
#[derive(Clone, Default)]
struct Disk {
    store: Arc<MemoryStore>,
    slots: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

type Rows = Vec<(Table, Vec<u8>, Vec<u8>)>;

impl Disk {
    async fn rows(&self) -> Rows {
        let mut out = Vec::new();
        for table in Table::ALL {
            let rows = self.store.scan(table, &[]).await.unwrap();
            out.extend(rows.into_iter().map(|(k, v)| (table, k, v)));
        }
        out
    }

    async fn copy(&self) -> Self {
        let new = Self::default();
        new.put(self.rows().await).await;
        *new.slots.lock().unwrap() = self.slots.lock().unwrap().clone();
        new
    }

    async fn put(&self, rows: Rows) {
        let put = |(table, key, value)| StoreOp::Put { table, key, value };
        let ops = rows.into_iter().map(put).collect();
        self.store.commit(ops).await.unwrap();
    }

    fn client(&self, http: Arc<dyn Http>) -> RealClient {
        RealClient::with_storage(http, self.store.clone(), Arc::new(Slots(self.clone())))
    }
}

struct Slots(Disk);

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
        let value = value.expose().to_vec();
        self.0.slots.lock().unwrap().insert(name.to_owned(), value);
        Box::pin(async { Ok(()) })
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

async fn add(c: &RealClient, name: &str) {
    let draft = ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        ..ItemDraft::default()
    };
    c.vault().create(draft).await.unwrap();
    c.sync().now().await.unwrap();
}

async fn names(c: &RealClient) -> Vec<String> {
    let list = c.vault().list(ListFilter::default()).await.unwrap();
    assert!(list.iter().all(|i| i.damaged_by.is_none()));
    let mut names: Vec<_> = list.into_iter().map(|i| i.name).collect();
    names.sort();
    names
}

/// What `pw` opens on `disk` without a server.
async fn opens(disk: &Disk, pw: &str) -> Option<Vec<String>> {
    let c = disk.copy().await.client(Arc::new(NoServer));
    c.load().await.unwrap();
    match c.unlock_with_password(pw.into()).await {
        Ok(_) => Some(names(&c).await),
        Err(ClientError::WrongPassword { .. }) => None,
        Err(e) => panic!("{e:?}"),
    }
}

/// An account with one device: its files before the password change, and
/// after it, with new keys if `renew`. The server runs on.
async fn changed(renew: bool) -> (MockServer, Disk, Disk) {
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
    let disk = Disk::default();
    let c = disk.client(Arc::new(HyperHttp::new()));
    let info = DeviceInfo {
        name: "a".to_owned(),
        platform: DevicePlatform::Cli,
    };
    c.onboarding()
        .create_account(&link, OLD.into(), info)
        .await
        .unwrap();
    add(&c, "before").await;
    let before = disk.copy().await;
    let account = c.account();
    account
        .change_password(OLD.into(), NEW.into())
        .await
        .unwrap();
    if renew {
        let stay = c.devices().stay_preview(None).await.unwrap().suggested();
        let proof = AccessProof::Password(NEW.into());
        c.account().rotate_keys(stay, proof).await.unwrap();
        c.account().confirm_rotation_kit().await.unwrap();
    }
    add(&c, "later").await;
    (mock, before, disk)
}

fn all() -> Option<Vec<String>> {
    Some(vec!["before".to_owned(), "later".to_owned()])
}

/// The rows of `before` that hold keys, put back next to the present data:
/// what somebody does who finds the replaced rows in the files.
async fn with_leftovers(before: &Disk, now: &Disk) -> Disk {
    let disk = now.copy().await;
    let rows = before.rows().await.into_iter().filter(|(t, k, _)| {
        let keys: [&[u8]; 3] = [b"device-keys", b"local-pw-envelope", b"known-keys"];
        *t == Table::Meta && keys.contains(&k.as_slice())
    });
    disk.put(rows.collect()).await;
    let old = before.slots.lock().unwrap().clone();
    disk.slots.lock().unwrap().extend(old);
    disk
}

#[tokio::test]
async fn the_live_rows_open_with_the_new_password_only() {
    for renew in [false, true] {
        let (_mock, _, now) = changed(renew).await;
        assert_eq!(opens(&now, OLD).await, None, "new keys: {renew}");
        assert_eq!(opens(&now, NEW).await, all(), "new keys: {renew}");
    }
}

#[tokio::test]
async fn leftovers_in_the_files_open_the_present_data() {
    for renew in [false, true] {
        let (_mock, before, now) = changed(renew).await;
        let found = with_leftovers(&before, &now).await;
        // New keys do not help here: the device keys stay the same ones, and
        // under them lie the keys of every epoch.
        assert_eq!(opens(&found, OLD).await, all(), "new keys: {renew}");
    }
}

#[tokio::test]
async fn new_keys_keep_later_changes_from_a_copy_made_before() {
    for renew in [false, true] {
        let (_mock, before, _) = changed(renew).await;
        let own = Some(vec!["before".to_owned()]);
        assert_eq!(opens(&before, OLD).await, own, "without the server");
        // With the server the copy is this device: it reads on, until the
        // keys are new.
        let c = before.client(Arc::new(HyperHttp::new()));
        c.load().await.unwrap();
        c.unlock_with_password(OLD.into()).await.unwrap();
        let synced = c.sync().now().await;
        if renew {
            assert_eq!(synced.unwrap_err(), ClientError::GrantRejected);
            assert_eq!(Some(names(&c).await), own);
        } else {
            synced.unwrap();
            assert_eq!(Some(names(&c).await), all());
        }
    }
}

/// The user wanted new keys with the change, and the program ends before they
/// are there: the next start says so, until some device has renewed them.
#[tokio::test]
async fn new_keys_stay_due_until_they_are_there() {
    let (_mock, _, disk) = changed(false).await;
    let start = async |pw: &str| {
        let c = disk.client(Arc::new(HyperHttp::new()));
        c.load().await.unwrap();
        c.unlock_with_password(pw.into()).await.unwrap();
        c
    };
    let c = start(NEW).await;
    assert!(!c.new_keys_due().await.unwrap());
    // Nothing was changed, so nothing is due.
    let wrong = c.change_known_password(OLD.into(), OLD.into()).await;
    assert!(matches!(wrong, Err(ClientError::WrongPassword { .. })));
    assert!(!c.new_keys_due().await.unwrap());
    c.change_known_password(NEW.into(), OLD.into())
        .await
        .unwrap();
    drop(c);

    let c = start(OLD).await;
    assert!(c.new_keys_due().await.unwrap());
    // Another change that fails, or that nobody else knows of, is no answer.
    let wrong = c.change_known_password(NEW.into(), NEW.into()).await;
    assert!(matches!(wrong, Err(ClientError::WrongPassword { .. })));
    let account = c.account();
    account
        .change_password(OLD.into(), NEW.into())
        .await
        .unwrap();
    assert!(c.new_keys_due().await.unwrap());
    let stay = c.devices().stay_preview(None).await.unwrap().suggested();
    let proof = AccessProof::Password(NEW.into());
    c.account().rotate_keys(stay, proof).await.unwrap();
    assert!(!c.new_keys_due().await.unwrap());
    // Before the kit is confirmed its own reminder is there.
    assert!(c.account().rotation_state().await.unwrap().is_some());
    drop(c);
    assert!(!start(NEW).await.new_keys_due().await.unwrap());
}
