// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach local persistence (`08` §10, `spec/protocol.md` §11.1).
//!
//! The core keeps its local replica in six tables (`meta`, `records`,
//! `commits`, `outbox`, `bases`, `blobs`) behind the asynchronous
//! key-value interface [`Store`]. Writes go through [`Store::commit`], which
//! applies a list of [`StoreOp`]s atomically: after a crash or a killed
//! process the store holds either all or none of them (`05` §2.5,
//! "Wiederanlauf").
//!
//! Implementations:
//! - [`SqliteStore`] (native targets): one SQLite file per account
//!   (ADR 0641);
//! - `IdbStore` (`wasm32`): one IndexedDB database per account (ADR 0642);
//! - [`MemoryStore`]: in memory, the reference model of the tests.
//!
//! The store never sees a secret in clear. Values are opaque bytes that the
//! client has already encrypted where the content is secret (records,
//! sealed device keys, blobs); keys are identifiers only. The store adds
//! what it can on its own: owner-only file permissions and overwriting of
//! deleted content on disk (ADR 0641).
//!
//! The trait has the shape of `pr_client::platform::Store` (ADR 0578), so
//! that `pr-client` can re-export it from here (ADR 0640).
//!
//! ```
//! use pr_store::{MemoryStore, Store, StoreOp, Table};
//! # fn block_on<F: core::future::Future>(f: F) -> F::Output {
//! #     let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
//! #     let mut f = core::pin::pin!(f);
//! #     loop { if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) { return v; } }
//! # }
//! let store = MemoryStore::new();
//! block_on(store.commit(vec![StoreOp::Put {
//!     table: Table::Meta,
//!     key: b"head".to_vec(),
//!     value: vec![1, 2, 3],
//! }]))
//! .unwrap();
//! let value = block_on(store.get(Table::Meta, b"head")).unwrap();
//! assert_eq!(value, Some(vec![1, 2, 3]));
//! ```

#![forbid(unsafe_code)]

mod error;
mod future;
#[cfg(target_arch = "wasm32")]
mod idb;
mod memory;
mod prefix;
#[cfg(not(target_arch = "wasm32"))]
mod sqlite;
#[cfg(feature = "suite")]
pub mod suite;

pub use error::StoreError;
pub use future::{BoxFuture, MaybeSend, MaybeSync};
#[cfg(target_arch = "wasm32")]
pub use idb::IdbStore;
pub use memory::MemoryStore;
pub use prefix::prefix_end;
#[cfg(not(target_arch = "wasm32"))]
pub use sqlite::SqliteStore;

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

impl Table {
    /// Every table, in a fixed order.
    pub const ALL: [Table; 6] = [
        Table::Meta,
        Table::Records,
        Table::Commits,
        Table::Outbox,
        Table::Bases,
        Table::Blobs,
    ];

    /// The table's name in SQLite and IndexedDB (`spec/protocol.md` §11.1).
    pub const fn name(self) -> &'static str {
        match self {
            Table::Meta => "meta",
            Table::Records => "records",
            Table::Commits => "commits",
            Table::Outbox => "outbox",
            Table::Bases => "bases",
            Table::Blobs => "blobs",
        }
    }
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

/// The condition of [`Store::commit_if`]: `key` of `table` holds exactly
/// `value` (`None`: the key is absent).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guard {
    /// The table.
    pub table: Table,
    /// The key.
    pub key: Vec<u8>,
    /// The value it must hold.
    pub value: Option<Vec<u8>>,
}

/// Async key-value store with atomic transactions (`08` §10).
///
/// Values are opaque bytes; the client encrypts everything secret before it
/// reaches the store. Keys are compared byte by byte (unsigned). A crash in
/// the middle of [`Store::commit`] leaves either all or none of its writes
/// (`05` §2.5 "Wiederanlauf").
pub trait Store: MaybeSend + MaybeSync {
    /// Reads one value.
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>>;

    /// Reads all entries whose key starts with `prefix`, ordered by key.
    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>>;

    /// Applies all writes atomically, in order: a later write to the same
    /// key wins.
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>>;

    /// As [`Store::commit`], but only if `guard` holds, checked inside the
    /// same transaction (compare-and-swap between processes and browser
    /// contexts that share one store, ADR 0721). `Ok(false)`: the guard does
    /// not hold and nothing was written.
    fn commit_if(&self, guard: Guard, ops: Vec<StoreOp>)
    -> BoxFuture<'_, Result<bool, StoreError>>;
}
