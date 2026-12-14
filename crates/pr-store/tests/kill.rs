// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Kill tests of the SQLite store (`05` §2.5 "Wiederanlauf", ADR 0643).
//!
//! 1. Deterministic: a child process opens a prepared store and runs one
//!    commit that aborts the process after write step `s`, for every step
//!    (begun, each op written, committed). The child's page cache is
//!    limited, so the commit's large value spills uncommitted pages into
//!    the WAL before the commit (checked). The parent reopens the file and
//!    finds exactly the old state (before the commit returned) or the new
//!    state (after it was committed), an intact database, and a store that
//!    takes further writes.
//! 2. Random: a child commits generation after generation and reports
//!    each acknowledged commit; the parent kills it with SIGKILL at varying
//!    moments, 30 times (every second round with the limited page cache),
//!    and checks after each kill that every key holds the same generation
//!    and that no acknowledged commit was lost.
//!
//! The child is this test binary again, selected by an environment
//! variable; without it the child entry points do nothing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use common::{TempDir, block_on};
use pr_store::suite::kill::{generation_ops, new_commit, old_state, single_generation};
use pr_store::{Entries, SqliteStore, Store, StoreOp, Table};

const CHILD_STEP: &str = "PR_STORE_KILL_STEP";
const CHILD_LOOP: &str = "PR_STORE_KILL_LOOP";
const CHILD_PATH: &str = "PR_STORE_KILL_PATH";
const CHILD_SMALL_CACHE: &str = "PR_STORE_KILL_SMALL_CACHE";
/// The child's page cache with `CHILD_SMALL_CACHE`: 16 pages (64 KiB),
/// far less than the 300 kB value of the commit under test.
const SMALL_CACHE_PAGES: u32 = 16;
/// Printed by the looping child after each commit returned.
const ACK: &str = "pr-store-kill-ack ";
/// Printed by the looping child once the store is open.
const READY: &str = "pr-store-kill-child-ready";

fn dump(store: &dyn Store) -> Vec<(Table, Entries)> {
    Table::ALL
        .iter()
        .map(|&t| (t, block_on(store.scan(t, &[])).unwrap()))
        .collect()
}

/// The state that `ops` produce from `start`, computed by the model.
fn model(start: &[StoreOp], ops: &[StoreOp]) -> Vec<(Table, Entries)> {
    let m = pr_store::MemoryStore::new();
    block_on(m.commit(start.to_vec())).unwrap();
    block_on(m.commit(ops.to_vec())).unwrap();
    dump(&m)
}

fn integrity_ok(path: &Path) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let result: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(result, "ok");
}

fn child(env: &[(&str, String)]) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "child_entry", "--nocapture", "--test-threads=1"]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd
}

#[cfg(unix)]
fn killed_by_signal(status: ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    status.signal().is_some()
}

#[cfg(not(unix))]
fn killed_by_signal(status: ExitStatus) -> bool {
    !status.success()
}

/// Child entry point: does nothing unless the parent set the variables.
#[test]
fn child_entry() {
    let Ok(path) = std::env::var(CHILD_PATH) else {
        return;
    };
    let store = SqliteStore::open(Path::new(&path)).unwrap();
    if std::env::var(CHILD_SMALL_CACHE).is_ok() {
        store.limit_page_cache(SMALL_CACHE_PAGES).unwrap();
    }
    if let Ok(step) = std::env::var(CHILD_STEP) {
        store.abort_after_write_step(step.parse().unwrap());
        block_on(store.commit(new_commit())).unwrap();
        return;
    }
    if std::env::var(CHILD_LOOP).is_ok() {
        // From here on the child does nothing but commit.
        println!("{READY}");
        std::io::Write::flush(&mut std::io::stdout()).unwrap();
        let mut generation = 0u64;
        loop {
            generation += 1;
            block_on(store.commit(generation_ops(generation))).unwrap();
            // Line-buffered: each line reaches the pipe at once.
            println!("{ACK}{generation}");
        }
    }
}

#[test]
fn abort_after_every_write_step_leaves_old_or_new_state() {
    let ops = new_commit();
    let steps = ops.len() + 2; // begun, each op, committed
    // The steps after which the 300 kB value is written but not committed.
    let big = ops
        .iter()
        .position(|op| matches!(op, StoreOp::Put { value, .. } if value.len() > 100_000))
        .unwrap();
    let spilled = big + 1..steps - 1;
    let old = model(&[], &old_state());
    let new = model(&old_state(), &ops);
    let dir = TempDir::new("kill-steps");
    for step in 0..steps {
        let path = dir.path().join(format!("{step}/store.db"));
        let store = SqliteStore::open(&path).unwrap();
        block_on(store.commit(old_state())).unwrap();
        drop(store);

        let status = child(&[
            (CHILD_PATH, path.display().to_string()),
            (CHILD_STEP, step.to_string()),
            (CHILD_SMALL_CACHE, "1".into()),
        ])
        .status()
        .unwrap();
        assert!(
            killed_by_signal(status),
            "step {step}: child was not aborted: {status}"
        );
        // The abort left uncommitted pages of the large value in the WAL
        // (so recovery had to skip them), not only an untouched file.
        if spilled.contains(&step) {
            let wal = std::fs::metadata(path.with_file_name("store.db-wal"))
                .map(|m| m.len())
                .unwrap_or(0);
            assert!(
                wal > 200_000,
                "step {step}: only {wal} bytes in the WAL, nothing spilled"
            );
        }

        integrity_ok(&path);
        let store = SqliteStore::open(&path).unwrap();
        let state = dump(&store);
        let committed = step == steps - 1;
        if committed {
            assert!(state == new, "step {step}: committed transaction lost");
        } else {
            assert!(state == old, "step {step}: partial transaction visible");
        }
        // The recovered store takes writes.
        let after = StoreOp::Put {
            table: Table::Meta,
            key: b"after".to_vec(),
            value: vec![1],
        };
        block_on(store.commit(vec![after])).unwrap();
        assert!(
            block_on(store.get(Table::Meta, b"after"))
                .unwrap()
                .is_some()
        );
    }
    // Control: without an abort point the child finishes and commits.
    let path = dir.path().join("control/store.db");
    let store = SqliteStore::open(&path).unwrap();
    block_on(store.commit(old_state())).unwrap();
    drop(store);
    let status = child(&[
        (CHILD_PATH, path.display().to_string()),
        (CHILD_STEP, steps.to_string()),
    ])
    .status()
    .unwrap();
    assert!(status.success(), "control child failed: {status}");
    assert!(dump(&SqliteStore::open(&path).unwrap()) == new);
}

#[test]
fn sigkill_at_random_moments_never_leaves_a_mixed_state() {
    let dir = TempDir::new("kill-random");
    let path: PathBuf = dir.path().join("store.db");
    let store = SqliteStore::open(&path).unwrap();
    block_on(store.commit(generation_ops(0))).unwrap();
    drop(store);

    // xorshift: deterministic delays between 0 and 40 ms after the child
    // reported that it is writing.
    let mut seed = 0xC05_u64;
    let mut generations = Vec::new();
    let mut acks = Vec::new();
    for round in 0..30 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let delay = Duration::from_millis(seed % 41);
        let mut env = vec![
            (CHILD_PATH, path.display().to_string()),
            (CHILD_LOOP, "1".into()),
        ];
        if round % 2 == 1 {
            env.push((CHILD_SMALL_CACHE, "1".into()));
        }
        let mut proc = child(&env).stdout(Stdio::piped()).spawn().unwrap();
        // Reads the child's output: signals READY, then returns the last
        // acknowledged generation once the pipe closes.
        let stdout = BufReader::new(proc.stdout.take().unwrap());
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut acked = 0u64;
            for line in stdout.lines() {
                let line = line.unwrap();
                let line = line.trim_start_matches("test child_entry ... ");
                if line == READY {
                    ready_tx.send(()).unwrap();
                } else if let Some(g) = line.strip_prefix(ACK) {
                    acked = g.parse().unwrap();
                }
            }
            acked
        });
        assert!(
            ready_rx.recv().is_ok(),
            "round {round}: the child never started writing"
        );
        std::thread::sleep(delay);
        proc.kill().unwrap();
        let status = proc.wait().unwrap();
        assert!(!status.success(), "round {round}: child ended by itself");
        let acked = reader.join().unwrap();

        integrity_ok(&path);
        let store = SqliteStore::open(&path).unwrap();
        let g =
            block_on(single_generation(&store)).unwrap_or_else(|e| panic!("round {round}: {e}"));
        // Every acknowledged commit survives; at most the one in flight
        // (committed, killed before it was reported) is on top.
        assert!(
            (acked..=acked + 1).contains(&g),
            "round {round}: generation {g} after generation {acked} was acknowledged"
        );
        generations.push(g);
        acks.push(acked);
        // The next child continues from here; reset to generation 0 so the
        // generation seen proves progress within this round only.
        block_on(store.commit(generation_ops(0))).unwrap();
    }
    eprintln!("generations acknowledged before each kill: {acks:?}");
    eprintln!("generations found after each kill: {generations:?}");
}
