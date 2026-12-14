// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! C-05 acceptance: loading 50 000 records natively takes under a second
//! (ADR 0645).
//!
//! "Loading" is what the client does on unlock: open the store file and
//! read every record of a vault with one prefix scan. The records
//! (`pr_store::suite::load`) have the sizes of real ones. The page cache is warm
//! (the file was just written), as it is for a client that ran before;
//! a cold cache after a reboot adds the disk read time of the file.
//!
//! `just store-load` runs this optimised and prints the measurements.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use std::time::{Duration, Instant};

use common::{TempDir, block_on};
use pr_store::suite::load::{RECORDS, VAULT, record};
use pr_store::{SqliteStore, Store, StoreOp, Table};

const LIMIT: Duration = Duration::from_secs(1);

#[test]
fn loading_50000_records_takes_under_a_second() {
    let dir = TempDir::new("load");
    let path = dir.path().join("store.db");
    let store = SqliteStore::open(&path).unwrap();
    let ops: Vec<StoreOp> = (0..RECORDS)
        .map(|i| {
            let (key, value) = record(i);
            StoreOp::Put {
                table: Table::Records,
                key,
                value,
            }
        })
        .collect();
    let bytes: usize = ops
        .iter()
        .map(|op| match op {
            StoreOp::Put { value, .. } => value.len(),
            StoreOp::Delete { .. } => 0,
        })
        .sum();
    let t = Instant::now();
    block_on(store.commit(ops)).unwrap();
    let write = t.elapsed();
    drop(store);
    let file = std::fs::metadata(&path).unwrap().len();

    let mut loads = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let store = SqliteStore::open(&path).unwrap();
        let records = block_on(store.scan(Table::Records, &VAULT)).unwrap();
        let elapsed = t.elapsed();
        assert_eq!(records.len(), RECORDS as usize);
        loads.push(elapsed);
    }
    let worst = *loads.iter().max().unwrap();
    eprintln!(
        "store-load: {RECORDS} records, {:.1} MiB values, file {:.1} MiB; \
         write (one commit) {write:.2?}; open + scan {loads:.2?} (worst {worst:.2?}, limit {LIMIT:?})",
        bytes as f64 / 1048576.0,
        file as f64 / 1048576.0,
    );
    assert!(worst < LIMIT, "loading took {worst:?}");
}
