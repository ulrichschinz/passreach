// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared parts of the pr-client fuzz target, also used by
//! crates/pr-server/fuzz to make its fixture: the server behind the
//! client's HTTP trait without a network, a platform with a cheap password
//! KDF, and the stored state of an honest device as a file.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::significant_drop_tightening,
    reason = "fuzz harness, not shipped: a broken harness must stop the run"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::{
    BoxFuture, DeviceInfo, DevicePlatform, FieldDraft, FieldKind, ItemDraft, SecretBytes,
};
use pr_mock_server::{InProcess, ResponseSigner};
use pr_store::{MemoryStore, Store, StoreOp, Table};
use pr_sync::{Http, HttpReq, HttpResp, SyncError, SyncFuture};

/// The base URL of the fixture's server; nothing listens there.
pub const BASE: &str = "http://127.0.0.1:1";
/// The master password of the fixture's account.
pub const PASSWORD: &str = "fuzz fixture password";

/// The composite signer passreachd uses: the client accepts no other.
#[derive(Debug)]
pub struct RealSigner {
    key: pr_crypto::SigningKey,
    public: Vec<u8>,
}

impl RealSigner {
    /// A signer with a fresh key.
    #[must_use]
    pub fn generate() -> Arc<Self> {
        let key = pr_crypto::SigningKey::generate().unwrap();
        let public = key.verifying_key().as_bytes().to_vec();
        Arc::new(Self { key, public })
    }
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

/// The in-process server as the client's transport. Keeps what was sent.
pub struct Direct {
    /// The server.
    pub server: Arc<InProcess>,
    /// Every request so far.
    pub sent: Mutex<Vec<HttpReq>>,
}

impl Http for Direct {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        self.sent.lock().unwrap().push(req.clone());
        Box::pin(async move {
            let target = req.url.strip_prefix(BASE).unwrap();
            let mut b = http::Request::builder()
                .method(req.method)
                .uri(target)
                .header("host", "127.0.0.1:1");
            for (k, v) in &req.headers {
                b = b.header(k, v);
            }
            let r = b.body(axum::body::Body::from(req.body)).unwrap();
            let resp = self.server.call(r).await.ok_or(SyncError::Offline)?;
            let (parts, body) = resp.into_parts();
            Ok(HttpResp {
                status: parts.status.as_u16(),
                server_sig: parts
                    .headers
                    .get("passreach-server-sig")
                    .map(|v| v.to_str().unwrap().to_owned()),
                body: axum::body::to_bytes(body, usize::MAX)
                    .await
                    .unwrap()
                    .to_vec(),
            })
        })
    }
}

/// No server in reach.
pub struct Offline;

impl Http for Offline {
    fn send(&self, _req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async { Err(SyncError::Offline) })
    }
}

type Slots = BTreeMap<String, Vec<u8>>;

/// A platform whose "password KDF" is one hash (Argon2id with the account's
/// parameters takes a second and 256 MiB).
#[derive(Default)]
pub struct CheapPlatform(pub Mutex<Slots>);

impl Platform for CheapPlatform {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        pr_crypto::random_bytes(buf).map_err(|_| PlatformError::Unavailable)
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
        let value = value.expose().to_vec();
        self.0.lock().unwrap().insert(name.to_owned(), value);
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 1,
            separate_instance: true,
        }
    }
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        _m_kib: u32,
        _t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, PlatformError>>> {
        let out = pr_crypto::h(&[password.expose(), &salt[..]].concat());
        Some(Box::pin(async move { Ok(SecretBytes::from(out.to_vec())) }))
    }
}

/// The device the fixtures set up.
#[must_use]
pub fn device() -> DeviceInfo {
    DeviceInfo {
        name: "fuzz".to_owned(),
        platform: DevicePlatform::Cli,
    }
}

/// A login item.
#[must_use]
pub fn login(name: &str, user: &str, password: &str) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", user),
            FieldDraft::new(FieldKind::Password, "Password", password),
        ],
        ..ItemDraft::default()
    }
}

/// One entry of the local store.
pub type Entry = (Table, Vec<u8>, Vec<u8>);

/// Everything an honest device keeps: the store and the secure slots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The entries of every table, in order.
    pub entries: Vec<Entry>,
    /// The secure slots.
    pub slots: Slots,
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(bytes);
}

fn get(b: &mut &[u8]) -> Vec<u8> {
    let (n, rest) = b.split_first_chunk::<4>().unwrap();
    let (v, rest) = rest.split_at(u32::from_be_bytes(*n) as usize);
    *b = rest;
    v.to_vec()
}

impl State {
    /// Reads a store and slots.
    pub async fn dump(store: &dyn Store, slots: &Slots) -> Self {
        let mut entries = Vec::new();
        for table in Table::ALL {
            for (k, v) in store.scan(table, &[]).await.unwrap() {
                entries.push((table, k, v));
            }
        }
        Self {
            entries,
            slots: slots.clone(),
        }
    }

    /// The bytes of the fixture file.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![u8::try_from(self.slots.len()).unwrap()];
        for (k, v) in &self.slots {
            put(&mut out, k.as_bytes());
            put(&mut out, v);
        }
        for (t, k, v) in &self.entries {
            let i = Table::ALL.iter().position(|x| x == t).unwrap();
            out.push(u8::try_from(i).unwrap());
            put(&mut out, k);
            put(&mut out, v);
        }
        out
    }

    /// Reads [`State::encode`].
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Self {
        let mut s = Self::default();
        let (&n, rest) = b.split_first().unwrap();
        b = rest;
        for _ in 0..n {
            let k = String::from_utf8(get(&mut b)).unwrap();
            s.slots.insert(k, get(&mut b));
        }
        while let Some((&t, rest)) = b.split_first() {
            b = rest;
            let k = get(&mut b);
            s.entries.push((Table::ALL[usize::from(t)], k, get(&mut b)));
        }
        s
    }

    /// A store in memory with these entries.
    pub async fn store(&self) -> Arc<MemoryStore> {
        let store = Arc::new(MemoryStore::new());
        let ops = self
            .entries
            .iter()
            .map(|(table, key, value)| StoreOp::Put {
                table: *table,
                key: key.clone(),
                value: value.clone(),
            })
            .collect();
        store.commit(ops).await.unwrap();
        store
    }
}

/// The committed fixture (`fixture/client.bin`, written by the `fixture`
/// binary): keys of a made-up account that exists nowhere.
#[must_use]
pub fn honest() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(|| State::decode(include_bytes!("../fixture/client.bin")))
}

/// Every version of every item the fixture's device ever saved: name, user
/// name, password.
pub const VERSIONS: [(&str, &str, &str); 5] = [
    ("Mail", "ann", "first password"),
    ("Mail", "ann.b", "second password"),
    ("Bank", "ann", "bank password"),
    ("Offline", "zoe", "offline password"),
    ("Bank", "ann.c", "offline change"),
];
