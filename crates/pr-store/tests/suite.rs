// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The shared suite (ADR 0644) natively: against `SqliteStore` and against
//! the in-memory model. The browser run is `just store-browser`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use std::path::PathBuf;
use std::sync::Mutex;

use common::{TempDir, block_on};
use pr_store::suite::{CASES, Harness, run_all};
use pr_store::{BoxFuture, MemoryStore, SqliteStore, Store, StoreError};

struct SqliteHarness {
    dir: TempDir,
    last: Mutex<(u32, Option<PathBuf>)>,
}

impl SqliteHarness {
    fn new() -> Self {
        SqliteHarness {
            dir: TempDir::new("suite"),
            last: Mutex::new((0, None)),
        }
    }
}

impl Harness for SqliteHarness {
    fn fresh(&self) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
        let mut last = self.last.lock().unwrap();
        last.0 += 1;
        let path = self.dir.path().join(format!("{}/store.db", last.0));
        last.1 = Some(path.clone());
        Box::pin(async move { Ok(Box::new(SqliteStore::open(&path)?) as Box<dyn Store>) })
    }

    fn reopen(&self, store: Box<dyn Store>) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
        drop(store);
        let path = self.last.lock().unwrap().1.clone().unwrap();
        Box::pin(async move { Ok(Box::new(SqliteStore::open(&path)?) as Box<dyn Store>) })
    }
}

/// The model forgets nothing on "reopen": it is the same object.
struct MemoryHarness;

impl Harness for MemoryHarness {
    fn fresh(&self) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
        Box::pin(async { Ok(Box::new(MemoryStore::new()) as Box<dyn Store>) })
    }

    fn reopen(&self, store: Box<dyn Store>) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
        Box::pin(async { Ok(store) })
    }
}

fn check(harness: &dyn Harness) {
    let results = block_on(run_all(harness));
    assert_eq!(results.len(), CASES.len());
    let failed: Vec<String> = results
        .iter()
        .filter_map(|(name, r)| r.as_ref().err().map(|e| format!("{name}: {e}")))
        .collect();
    assert!(failed.is_empty(), "failed cases:\n{}", failed.join("\n"));
}

#[test]
fn sqlite_passes_the_suite() {
    check(&SqliteHarness::new());
}

#[test]
fn memory_model_passes_the_suite() {
    check(&MemoryHarness);
}

/// A harness that loses data on reopen must fail the suite: the suite can
/// tell a working store from a broken one.
#[test]
fn suite_catches_a_store_that_forgets() {
    struct Forgetful;
    impl Harness for Forgetful {
        fn fresh(&self) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
            Box::pin(async { Ok(Box::new(MemoryStore::new()) as Box<dyn Store>) })
        }
        fn reopen(&self, _: Box<dyn Store>) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
            Box::pin(async { Ok(Box::new(MemoryStore::new()) as Box<dyn Store>) })
        }
    }
    let results = block_on(run_all(&Forgetful));
    let failed: Vec<&str> = results
        .iter()
        .filter(|r| r.1.is_err())
        .map(|r| r.0)
        .collect();
    assert_eq!(
        failed,
        [
            "a_guarded_commit_lands_only_if_the_guard_holds",
            "data_survives_reopen",
            "matches_the_model_under_random_commits"
        ]
    );
}
