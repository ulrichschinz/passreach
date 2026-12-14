// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The three interfaces the real client gets at start (`08` §10, ADR 0578):
//! [`Store`], [`Transport`] and [`Platform`]. Each platform implements them
//! (SQLite, `reqwest` and the OS keychain natively; IndexedDB, `fetch` and
//! `storage.session` in the extension).
//!
//! [`MemoryStore`] is a small in-memory store for tests. With the feature
//! `fake` (and in this crate's tests) `FixedPlatform` adds a platform with a
//! settable clock and deterministic "randomness"; release builds do not
//! contain it.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::future::{BoxFuture, MaybeSend, MaybeSync};
use crate::{ClientError, ConnectionProblem, SecretBytes};

/// Key-value pairs returned by [`Store::scan`], ordered by key.
pub type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// The tables of the local store (`spec/protocol.md` §11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Table {
    /// Account metadata, sealed device keys, pins.
    Meta,
    /// Encrypted records.
    Records,
    /// Verified commits (kept 400 days).
    Commits,
    /// Local changes not yet pushed.
    Outbox,
    /// Base revisions for the merge.
    Bases,
    /// Attachment blobs.
    Blobs,
}

/// One write of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreOp {
    /// Insert or replace a value.
    Put {
        /// The table.
        table: Table,
        /// The key.
        key: Vec<u8>,
        /// The value (already encrypted where the content is secret).
        value: Vec<u8>,
    },
    /// Delete a key (no error if absent).
    Delete {
        /// The table.
        table: Table,
        /// The key.
        key: Vec<u8>,
    },
}

/// A failure of the local store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The storage is full.
    Full,
    /// The storage is corrupt or unreadable; `detail` has no secrets.
    Corrupt {
        /// For developers.
        detail: String,
    },
    /// Another failure; `detail` has no secrets.
    Other {
        /// For developers.
        detail: String,
    },
}

impl From<StoreError> for ClientError {
    fn from(value: StoreError) -> Self {
        ClientError::Internal {
            detail: format!("store: {value:?}"),
        }
    }
}

/// Async key-value store with atomic transactions (`08` §10).
///
/// Values are opaque bytes; the client encrypts everything secret before it
/// reaches the store. A crash in the middle of [`Store::commit`] leaves
/// either all or none of its writes (`05` §2.5 "Wiederanlauf").
pub trait Store: MaybeSend + MaybeSync {
    /// Reads one value.
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>>;

    /// Reads all entries whose key starts with `prefix`, ordered by key.
    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>>;

    /// Applies all writes atomically.
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>>;
}

/// HTTP methods the protocol uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
}

/// A request to the server (`spec/api.md`).
///
/// The client chooses the endpoint per request: one of the account's
/// ordered server URLs (failover, `04` §3.2), the URL of an invitation
/// link before an account exists, or the URL under diagnosis. The
/// transport does not pick or rewrite it; it only refuses URLs that are not
/// `https://host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    /// The endpoint, `https://host[:port]` without a path
    /// (`spec/protocol.md` §9.3).
    pub base_url: String,
    /// The method.
    pub method: Method,
    /// The path below the endpoint, e.g. `/v1/server`.
    pub path: String,
    /// Header names and values.
    pub headers: Vec<(String, String)>,
    /// The body (deterministic CBOR).
    pub body: Vec<u8>,
}

/// A response from the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// The HTTP status.
    pub status: u16,
    /// Header names and values.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// A failure below HTTP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// No network.
    Offline,
    /// The connection failed in a way the user can act on.
    Connection(ConnectionProblem),
    /// Another failure; `detail` has no secrets.
    Other {
        /// For developers.
        detail: String,
    },
}

impl From<TransportError> for ClientError {
    fn from(value: TransportError) -> Self {
        match value {
            TransportError::Offline => ClientError::Offline,
            TransportError::Connection(problem) => ClientError::Connection { problem },
            TransportError::Other { detail } => ClientError::Internal { detail },
        }
    }
}

/// One server-sent event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerEvent {
    /// The event name.
    pub event: String,
    /// The data.
    pub data: String,
}

/// A stream of server-sent events.
pub trait ServerEventStream: MaybeSend {
    /// The next event; `None` when the connection closed.
    fn next(&mut self) -> BoxFuture<'_, Option<ServerEvent>>;
}

/// HTTP to the server (`08` §10): `reqwest` + `rustls` natively, `fetch`
/// and `EventSource` in the browser. Every call names its endpoint, so the
/// client can create an account from an invitation link, diagnose any URL
/// and fail over between the account's endpoints; the server identity is
/// checked by the client on every response, not by the transport.
pub trait Transport: MaybeSend + MaybeSync {
    /// Sends a request to `request.base_url`.
    fn request(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, TransportError>>;

    /// Opens the server-sent event stream at `path` below `base_url`.
    fn events(
        &self,
        base_url: &str,
        path: &str,
    ) -> BoxFuture<'_, Result<Box<dyn ServerEventStream>, TransportError>>;
}

/// A failure of the platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformError {
    /// The secure slot storage is not available.
    Unavailable,
    /// Another failure; `detail` has no secrets.
    Other {
        /// For developers.
        detail: String,
    },
}

/// Hints for running Argon2id on this platform (F-03d, ADR 0304).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Hint {
    /// The most memory the platform can give one Argon2id run, KiB.
    pub max_memory_kib: u32,
    /// Whether the run must happen in a separate, discarded instance
    /// (WASM: a separate worker).
    pub separate_instance: bool,
}

/// Randomness, time and secure slots (`08` §10).
pub trait Platform: MaybeSend + MaybeSync {
    /// Fills `buf` from the OS CSPRNG.
    ///
    /// # Errors
    /// [`PlatformError`] if no randomness is available; the client then
    /// refuses to continue.
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError>;

    /// Seconds since 1970-01-01 UTC (informational, `spec/protocol.md` §2.5).
    fn now(&self) -> u64;

    /// Reads a secure slot (OS keychain, `storage.session`, …).
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>>;

    /// Writes a secure slot.
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>>;

    /// Deletes a secure slot (no error if absent).
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>>;

    /// How to run Argon2id here.
    fn argon2_hint(&self) -> Argon2Hint;

    /// Runs `Argon2id(password, salt, m_kib, t, p = 1)` with a 32-byte
    /// output outside the client core (ADR 0304/0544: in the browser a
    /// fresh, discarded KDF instance per derivation). `password` is
    /// `UTF-8(NFKC(password))`.
    ///
    /// `None` (the default): the platform has no external KDF; native
    /// clients then run Argon2id in-process, a WASM client refuses.
    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        m_kib: u32,
        t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, PlatformError>>> {
        let _ = (password, salt, m_kib, t);
        None
    }
}

type Tables = BTreeMap<(Table, Vec<u8>), Vec<u8>>;

/// A [`Store`] in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryStore {
    tables: Mutex<Tables>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Store for MemoryStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let value = self
            .tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(table, key.to_vec()))
            .cloned();
        Box::pin(async move { Ok(value) })
    }

    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        let entries = self
            .tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .range((table, prefix.to_vec())..)
            .take_while(|((t, k), _)| *t == table && k.starts_with(prefix))
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect();
        Box::pin(async move { Ok(entries) })
    }

    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        let mut tables = self.tables.lock().unwrap_or_else(PoisonError::into_inner);
        for op in ops {
            match op {
                StoreOp::Put { table, key, value } => {
                    tables.insert((table, key), value);
                }
                StoreOp::Delete { table, key } => {
                    tables.remove(&(table, key));
                }
            }
        }
        Box::pin(async { Ok(()) })
    }
}

/// A [`Platform`] with a settable clock and deterministic "randomness", for
/// tests and the fake. Never use it for real keys; release builds (without
/// the feature `fake`) do not contain it.
#[cfg(any(test, feature = "fake"))]
#[derive(Debug)]
pub struct FixedPlatform {
    state: Mutex<FixedState>,
}

#[cfg(any(test, feature = "fake"))]
#[derive(Debug)]
struct FixedState {
    now: u64,
    rng: u64,
    slots: BTreeMap<String, Vec<u8>>,
}

#[cfg(any(test, feature = "fake"))]
impl FixedPlatform {
    /// A platform whose clock starts at `now` and whose random bytes come
    /// from SplitMix64 seeded with `seed`.
    pub fn new(now: u64, seed: u64) -> Self {
        Self {
            state: Mutex::new(FixedState {
                now,
                rng: seed,
                slots: BTreeMap::new(),
            }),
        }
    }

    /// Moves the clock forward.
    pub fn advance(&self, secs: u64) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.now = s.now.saturating_add(secs);
    }

    /// The next 64 deterministic bits.
    pub fn next_u64(&self) -> u64 {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        splitmix64(&mut s.rng)
    }
}

/// SplitMix64: the deterministic generator of the fake.
#[cfg(any(test, feature = "fake"))]
pub(crate) fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(any(test, feature = "fake"))]
impl Platform for FixedPlatform {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for chunk in buf.chunks_mut(8) {
            let bytes = splitmix64(&mut s.rng).to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes) {
                *dst = src;
            }
        }
        Ok(())
    }

    fn now(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now
    }

    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        let value = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .slots
            .get(name)
            .cloned()
            .map(SecretBytes::from);
        Box::pin(async move { Ok(value) })
    }

    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .slots
            .insert(name.to_owned(), value.expose().to_vec());
        Box::pin(async { Ok(()) })
    }

    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .slots
            .remove(name);
        Box::pin(async { Ok(()) })
    }

    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 256 * 1024,
            separate_instance: cfg!(target_arch = "wasm32"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    fn ready<T>(f: impl Future<Output = T>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(f).poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("in-memory futures are always ready"),
        }
    }

    #[test]
    fn memory_store_round_trip() {
        let store: &dyn Store = &MemoryStore::new();
        ready(store.commit(vec![
            StoreOp::Put {
                table: Table::Records,
                key: b"a1".to_vec(),
                value: b"x".to_vec(),
            },
            StoreOp::Put {
                table: Table::Records,
                key: b"a2".to_vec(),
                value: b"y".to_vec(),
            },
            StoreOp::Put {
                table: Table::Records,
                key: b"b1".to_vec(),
                value: b"z".to_vec(),
            },
            StoreOp::Put {
                table: Table::Outbox,
                key: b"a3".to_vec(),
                value: b"w".to_vec(),
            },
        ]))
        .unwrap();
        assert_eq!(
            ready(store.get(Table::Records, b"a1")).unwrap(),
            Some(b"x".to_vec())
        );
        assert_eq!(ready(store.get(Table::Meta, b"a1")).unwrap(), None);
        let scan = ready(store.scan(Table::Records, b"a")).unwrap();
        assert_eq!(scan.len(), 2);
        ready(store.commit(vec![StoreOp::Delete {
            table: Table::Records,
            key: b"a1".to_vec(),
        }]))
        .unwrap();
        assert_eq!(ready(store.scan(Table::Records, b"a")).unwrap().len(), 1);
        assert!(matches!(
            ClientError::from(StoreError::Full),
            ClientError::Internal { .. }
        ));
    }

    #[test]
    fn fixed_platform() {
        let p = FixedPlatform::new(1000, 7);
        let platform: &dyn Platform = &p;
        assert_eq!(platform.now(), 1000);
        p.advance(5);
        assert_eq!(platform.now(), 1005);
        let mut a = [0u8; 12];
        let mut b = [0u8; 12];
        platform.random(&mut a).unwrap();
        platform.random(&mut b).unwrap();
        assert_ne!(a, b);
        let q = FixedPlatform::new(0, 7);
        let mut c = [0u8; 12];
        q.random(&mut c).unwrap();
        assert_eq!(a, c, "same seed, same bytes");
        assert_ne!(p.next_u64(), q.next_u64());
        ready(platform.secure_slot_put("pin", SecretBytes::from(vec![1, 2]))).unwrap();
        assert_eq!(
            ready(platform.secure_slot_get("pin"))
                .unwrap()
                .unwrap()
                .expose(),
            &[1, 2]
        );
        ready(platform.secure_slot_delete("pin")).unwrap();
        assert!(ready(platform.secure_slot_get("pin")).unwrap().is_none());
        assert_eq!(platform.argon2_hint().max_memory_kib, 262_144);
    }

    #[test]
    fn transport_errors_map_to_client_errors() {
        assert_eq!(
            ClientError::from(TransportError::Offline),
            ClientError::Offline
        );
        assert!(matches!(
            ClientError::from(TransportError::Connection(ConnectionProblem::Vpn)),
            ClientError::Connection {
                problem: ConnectionProblem::Vpn
            }
        ));
        assert!(matches!(
            ClientError::from(TransportError::Other { detail: "x".into() }),
            ClientError::Internal { .. }
        ));
    }
}
