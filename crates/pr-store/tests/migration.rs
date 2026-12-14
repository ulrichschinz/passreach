// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Format stability (ADR 0699): a store written by an earlier version opens
//! and keeps its content. `fixtures/store-v1.sqlite3` was written by schema
//! version 1 (`regenerate_v1_fixture`); it is never regenerated once a
//! newer schema exists, so every later migration is tested against it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use std::path::{Path, PathBuf};

use common::{TempDir, block_on};
use pr_store::{SqliteStore, Store, StoreOp, Table};

/// The content of the v1 fixture: one entry per table.
fn fixture_entries() -> Vec<(Table, Vec<u8>, Vec<u8>)> {
    Table::ALL
        .iter()
        .enumerate()
        .map(|(i, &t)| {
            let n = u8::try_from(i).unwrap();
            (t, vec![b'k', n], vec![b'v', n, 0xA5, 0x5A])
        })
        .collect()
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Copies a fixture so the test never writes to the committed file.
fn copy_fixture(dir: &TempDir, name: &str) -> PathBuf {
    let to = dir.path().join(name);
    std::fs::copy(fixture(name), &to).unwrap();
    to
}

#[test]
fn v1_fixture_opens_and_keeps_its_content() {
    let dir = TempDir::new("migrate-v1");
    let path = copy_fixture(&dir, "store-v1.sqlite3");
    let store = SqliteStore::open(&path).expect("a v1 store must open");
    for (table, key, value) in fixture_entries() {
        let got = block_on(store.get(table, &key)).unwrap();
        assert_eq!(got.as_deref(), Some(value.as_slice()), "{table:?}");
    }
    // Still writable after the migration.
    block_on(store.commit(vec![StoreOp::Put {
        table: Table::Meta,
        key: b"after".to_vec(),
        value: b"ok".to_vec(),
    }]))
    .unwrap();
    drop(store);
    // And opens again (the migration ran once and is idempotent).
    let store = SqliteStore::open(&path).unwrap();
    assert_eq!(
        block_on(store.get(Table::Meta, b"after"))
            .unwrap()
            .as_deref(),
        Some(&b"ok"[..])
    );
}

#[test]
fn newer_schema_is_refused_untouched() {
    let dir = TempDir::new("migrate-newer");
    let path = copy_fixture(&dir, "store-v1.sqlite3");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", 999).unwrap();
    }
    let before = std::fs::read(&path).unwrap();
    let err = SqliteStore::open(&path).unwrap_err();
    assert!(err.to_string().contains("newer"), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// Writes the v1 fixture. Run only while schema version 1 is current:
/// `cargo test -p pr-store --test migration -- --ignored regenerate_v1_fixture`.
#[test]
#[ignore = "writes the committed fixture; only for schema version 1"]
fn regenerate_v1_fixture() {
    let dir = TempDir::new("migrate-gen");
    let tmp = dir.path().join("store.sqlite3");
    let store = SqliteStore::open(&tmp).unwrap();
    let ops = fixture_entries()
        .into_iter()
        .map(|(table, key, value)| StoreOp::Put { table, key, value })
        .collect();
    block_on(store.commit(ops)).unwrap();
    drop(store);
    // Fold the WAL into the main file so the fixture is one file.
    let conn = rusqlite::Connection::open(&tmp).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
        .unwrap();
    drop(conn);
    std::fs::copy(&tmp, fixture("store-v1.sqlite3")).unwrap();
}
