// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What only the SQLite store does (ADR 0641): file layout, permissions,
//! refusing foreign or newer files, overwriting deleted content.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use std::path::Path;

use common::{TempDir, block_on};
use pr_store::{SqliteStore, Store, StoreError, StoreOp, Table};

fn put(table: Table, key: &[u8], value: &[u8]) -> StoreOp {
    StoreOp::Put {
        table,
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn account_path_is_hex_below_the_data_dir() {
    let id = [0xAB; 16];
    let path = SqliteStore::account_path(Path::new("/data/passreach"), &id);
    assert_eq!(
        path,
        Path::new("/data/passreach/abababababababababababababababab/store.db")
    );
}

#[cfg(unix)]
#[test]
fn files_and_new_directories_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("perm");
    let path = SqliteStore::account_path(dir.path(), &[1; 16]);
    let store = SqliteStore::open(&path).unwrap();
    block_on(store.commit(vec![put(Table::Meta, b"k", b"v")])).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(mode(&path), 0o600);
    // SQLite copies the database file's mode to its WAL and shared-memory files.
    for suffix in ["-wal", "-shm"] {
        let side = path.with_file_name(format!("store.db{suffix}"));
        assert_eq!(mode(&side), 0o600, "{suffix}");
    }
}

#[cfg(unix)]
#[test]
fn wider_permissions_of_an_existing_file_are_narrowed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("narrow");
    let path = dir.path().join("store.db");
    drop(SqliteStore::open(&path).unwrap());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    drop(SqliteStore::open(&path).unwrap());
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_file_that_is_no_database_is_corrupt_and_untouched() {
    let dir = TempDir::new("garbage");
    let path = dir.path().join("store.db");
    let garbage = vec![0x5A; 8192];
    std::fs::write(&path, &garbage).unwrap();
    let err = SqliteStore::open(&path).unwrap_err();
    assert!(matches!(err, StoreError::Corrupt { .. }), "{err:?}");
    assert_eq!(std::fs::read(&path).unwrap(), garbage);
}

/// Writes a SQLite database of "something else" and returns its bytes.
fn foreign_db(path: &Path, sql: &str) -> Vec<u8> {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(sql).unwrap();
    drop(conn);
    std::fs::read(path).unwrap()
}

#[test]
fn a_foreign_database_is_refused_and_untouched() {
    let dir = TempDir::new("foreign");
    for (name, sql) in [
        (
            "tables.db",
            "CREATE TABLE notes (t TEXT); INSERT INTO notes VALUES ('mine');",
        ),
        (
            "appid.db",
            "PRAGMA application_id = 1234; CREATE TABLE x (y);",
        ),
        ("version.db", "PRAGMA user_version = 7;"),
    ] {
        let path = dir.path().join(name);
        let before = foreign_db(&path, sql);
        let err = SqliteStore::open(&path).unwrap_err();
        assert_eq!(
            err,
            StoreError::Other {
                detail: "open: the file is not a PassReach store".into()
            },
            "{name}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "{name} was changed");
    }
}

#[test]
fn a_store_of_a_newer_version_is_refused_and_untouched() {
    let dir = TempDir::new("newer");
    let path = dir.path().join("store.db");
    drop(SqliteStore::open(&path).unwrap());
    let before = foreign_db(&path, "PRAGMA user_version = 2;");
    let err = SqliteStore::open(&path).unwrap_err();
    assert!(
        matches!(&err, StoreError::Other { detail } if detail.contains("newer")),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn deleted_values_do_not_remain_in_the_file() {
    let dir = TempDir::new("secure-delete");
    let path = dir.path().join("store.db");
    let marker = b"MARKER-0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    let store = SqliteStore::open(&path).unwrap();
    let ops = (0u32..50)
        .map(|i| {
            put(
                Table::Records,
                &i.to_be_bytes(),
                &[&marker[..], &[0u8; 900]].concat(),
            )
        })
        .collect();
    block_on(store.commit(ops)).unwrap();
    // Close (checkpoint), so the values are in the main file.
    drop(store);
    assert!(contains(&std::fs::read(&path).unwrap(), marker));
    let store = SqliteStore::open(&path).unwrap();
    let deletes = (0u32..50)
        .map(|i| StoreOp::Delete {
            table: Table::Records,
            key: i.to_be_bytes().to_vec(),
        })
        .collect();
    block_on(store.commit(deletes)).unwrap();
    drop(store);
    assert!(
        !path.with_file_name("store.db-wal").exists(),
        "WAL left after close"
    );
    assert!(
        !contains(&std::fs::read(&path).unwrap(), marker),
        "deleted value still in the file"
    );
}

#[test]
fn two_handles_on_one_file_see_each_other() {
    let dir = TempDir::new("two");
    let path = dir.path().join("store.db");
    let a = SqliteStore::open(&path).unwrap();
    let b = SqliteStore::open(&path).unwrap();
    block_on(a.commit(vec![put(Table::Outbox, b"1", b"from a")])).unwrap();
    assert_eq!(
        block_on(b.get(Table::Outbox, b"1")).unwrap(),
        Some(b"from a".to_vec())
    );
    block_on(b.commit(vec![put(Table::Outbox, b"2", b"from b")])).unwrap();
    assert_eq!(block_on(a.scan(Table::Outbox, &[])).unwrap().len(), 2);
}

#[test]
fn store_futures_are_send_and_the_store_is_shareable() {
    fn send<T: Send>(_: &T) {}
    let dir = TempDir::new("send");
    let store = std::sync::Arc::new(SqliteStore::open(&dir.path().join("s.db")).unwrap());
    let fut = store.get(Table::Meta, b"k");
    send(&fut);
    drop(fut);
    let threads: Vec<_> = (0u8..4)
        .map(|t| {
            let store = store.clone();
            std::thread::spawn(move || {
                for i in 0u8..25 {
                    block_on(store.commit(vec![put(Table::Commits, &[t, i], &[t])])).unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(
        block_on(store.scan(Table::Commits, &[])).unwrap().len(),
        100
    );
}
