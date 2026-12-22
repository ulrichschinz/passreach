// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The shared test suite: every [`Store`] implementation must pass it
//! (ADR 0644).
//!
//! The same cases run natively against [`SqliteStore`](crate::SqliteStore)
//! and [`MemoryStore`] (`tests/suite.rs`) and in headless Chromium and
//! Firefox against `IdbStore` (`crates/pr-store/browser`, `just
//! store-browser`). A case gets a [`Harness`] that opens fresh stores and
//! reopens them, and returns `Err` with a message instead of panicking, so
//! the browser run can report every case.
//!
//! Only compiled with the feature `suite`; production builds leave it out.

use crate::{
    BoxFuture, Entries, Guard, MaybeSend, MaybeSync, MemoryStore, Store, StoreError, StoreOp, Table,
};

/// Opens stores for the suite.
pub trait Harness: MaybeSend + MaybeSync {
    /// Opens a new, empty store (a new file or database name per call).
    fn fresh(&self) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>>;

    /// Closes `store` (which [`Harness::fresh`] returned) and opens the same
    /// storage again, as after a restart.
    fn reopen(&self, store: Box<dyn Store>) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>>;
}

/// Why a case failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure(pub String);

impl From<StoreError> for Failure {
    fn from(value: StoreError) -> Self {
        Failure(format!("unexpected store error: {value}"))
    }
}

impl core::fmt::Display for Failure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The result of one case.
pub type CaseResult = Result<(), Failure>;

/// One case of the suite.
#[derive(Clone, Copy)]
pub struct Case {
    /// A stable name, used in reports.
    pub name: &'static str,
    /// Runs the case.
    pub run: for<'a> fn(&'a dyn Harness) -> BoxFuture<'a, CaseResult>,
}

macro_rules! ensure {
    ($cond:expr, $($fmt:tt)+) => {
        if !$cond {
            return Err(Failure(format!($($fmt)+)));
        }
    };
}

macro_rules! cases {
    ($($name:ident),+ $(,)?) => {
        /// Every case, in a fixed order.
        pub const CASES: &[Case] = &[$(Case {
            name: stringify!($name),
            run: |h| Box::pin($name(h)),
        }),+];
    };
}

cases!(
    empty_store,
    put_and_get_in_every_table,
    tables_are_separate,
    put_replaces,
    delete_removes_and_tolerates_absent_keys,
    scan_uses_unsigned_bytewise_prefix_ranges,
    ops_apply_in_order,
    empty_commit_changes_nothing,
    dropped_commit_changes_nothing,
    a_guarded_commit_lands_only_if_the_guard_holds,
    guarded_counters_lose_no_step,
    empty_key_and_empty_value,
    every_byte_value_survives,
    large_value,
    many_entries_scan_in_order,
    data_survives_reopen,
    matches_the_model_under_random_commits,
);

/// Runs every case on fresh stores of `harness` and returns the name and
/// result of each, in the order of [`CASES`].
pub async fn run_all(harness: &dyn Harness) -> Vec<(&'static str, CaseResult)> {
    let mut results = Vec::with_capacity(CASES.len());
    for case in CASES {
        results.push((case.name, (case.run)(harness).await));
    }
    results
}

fn put(table: Table, key: &[u8], value: &[u8]) -> StoreOp {
    StoreOp::Put {
        table,
        key: key.to_vec(),
        value: value.to_vec(),
    }
}

fn delete(table: Table, key: &[u8]) -> StoreOp {
    StoreOp::Delete {
        table,
        key: key.to_vec(),
    }
}

/// Every entry of every table, for comparisons.
pub async fn dump(store: &dyn Store) -> Result<Vec<(Table, Entries)>, Failure> {
    let mut all = Vec::new();
    for table in Table::ALL {
        all.push((table, store.scan(table, &[]).await?));
    }
    Ok(all)
}

async fn empty_store(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    for table in Table::ALL {
        ensure!(
            store.get(table, b"k").await?.is_none(),
            "{table:?}: get on an empty store"
        );
        ensure!(
            store.scan(table, &[]).await?.is_empty(),
            "{table:?}: scan on an empty store"
        );
    }
    Ok(())
}

async fn put_and_get_in_every_table(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    let ops = Table::ALL
        .iter()
        .map(|&t| put(t, t.name().as_bytes(), &[t as u8; 5]))
        .collect();
    store.commit(ops).await?;
    for table in Table::ALL {
        let got = store.get(table, table.name().as_bytes()).await?;
        ensure!(got == Some(vec![table as u8; 5]), "{table:?}: read {got:?}");
    }
    Ok(())
}

async fn tables_are_separate(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    store
        .commit(vec![put(Table::Records, b"id", b"record")])
        .await?;
    for table in Table::ALL {
        let got = store.get(table, b"id").await?;
        let want = (table == Table::Records).then(|| b"record".to_vec());
        ensure!(got == want, "{table:?}: read {got:?}");
        let n = store.scan(table, &[]).await?.len();
        ensure!(
            n == usize::from(table == Table::Records),
            "{table:?}: scan found {n}"
        );
    }
    store.commit(vec![delete(Table::Outbox, b"id")]).await?;
    ensure!(
        store.get(Table::Records, b"id").await?.is_some(),
        "a delete in outbox removed the record"
    );
    Ok(())
}

async fn put_replaces(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    store
        .commit(vec![put(Table::Meta, b"k", b"first value")])
        .await?;
    store.commit(vec![put(Table::Meta, b"k", b"2")]).await?;
    let got = store.get(Table::Meta, b"k").await?;
    ensure!(got == Some(b"2".to_vec()), "read {got:?}");
    ensure!(
        store.scan(Table::Meta, &[]).await?.len() == 1,
        "a put duplicated the key"
    );
    Ok(())
}

async fn delete_removes_and_tolerates_absent_keys(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    store
        .commit(vec![
            put(Table::Outbox, b"a", b"1"),
            put(Table::Outbox, b"b", b"2"),
        ])
        .await?;
    store
        .commit(vec![
            delete(Table::Outbox, b"a"),
            delete(Table::Outbox, b"never"),
        ])
        .await?;
    ensure!(
        store.get(Table::Outbox, b"a").await?.is_none(),
        "deleted key still readable"
    );
    let rest = store.scan(Table::Outbox, &[]).await?;
    ensure!(
        rest == vec![(b"b".to_vec(), b"2".to_vec())],
        "left {rest:?}"
    );
    Ok(())
}

async fn scan_uses_unsigned_bytewise_prefix_ranges(h: &dyn Harness) -> CaseResult {
    let keys: [&[u8]; 14] = [
        &[],
        &[0x00],
        &[0x00, 0x00],
        &[0x01],
        &[0x01, 0x00],
        &[0x01, 0x7F],
        &[0x01, 0x80],
        &[0x01, 0xFF],
        &[0x01, 0xFF, 0xFF],
        &[0x02],
        &[0x7F],
        &[0x80],
        &[0xFF],
        &[0xFF, 0xFF, 0x00],
    ];
    let store = h.fresh().await?;
    // Insert in reverse so that insertion order cannot pass for key order.
    let ops = keys
        .iter()
        .rev()
        .map(|k| put(Table::Commits, k, k))
        .collect();
    store.commit(ops).await?;
    store
        .commit(vec![put(Table::Bases, &[0x01, 0x01], b"other table")])
        .await?;
    let prefixes: [&[u8]; 9] = [
        &[],
        &[0x00],
        &[0x01],
        &[0x01, 0xFF],
        &[0x01, 0xFF, 0xFF],
        &[0x7F],
        &[0xFF],
        &[0xFF, 0xFF],
        &[0x03],
    ];
    for prefix in prefixes {
        let got = store.scan(Table::Commits, prefix).await?;
        let want: Entries = keys
            .iter()
            .filter(|k| k.starts_with(prefix))
            .map(|k| (k.to_vec(), k.to_vec()))
            .collect();
        ensure!(
            got == want,
            "prefix {prefix:02x?}: got {got:02x?}, want {want:02x?}"
        );
    }
    Ok(())
}

async fn ops_apply_in_order(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    store.commit(vec![put(Table::Bases, b"gone", b"x")]).await?;
    store
        .commit(vec![
            put(Table::Bases, b"twice", b"1"),
            put(Table::Bases, b"twice", b"2"),
            put(Table::Bases, b"put-delete", b"1"),
            delete(Table::Bases, b"put-delete"),
            delete(Table::Bases, b"gone"),
            put(Table::Bases, b"gone", b"back"),
        ])
        .await?;
    let got = store.scan(Table::Bases, &[]).await?;
    let want = vec![
        (b"gone".to_vec(), b"back".to_vec()),
        (b"twice".to_vec(), b"2".to_vec()),
    ];
    ensure!(got == want, "got {got:?}");
    Ok(())
}

async fn empty_commit_changes_nothing(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    store.commit(vec![put(Table::Meta, b"k", b"v")]).await?;
    store.commit(Vec::new()).await?;
    let all = dump(store.as_ref()).await?;
    let n: usize = all.iter().map(|(_, e)| e.len()).sum();
    ensure!(n == 1, "{n} entries after an empty commit");
    Ok(())
}

/// A commit happens when its future is polled, not when `commit` is
/// called: a future dropped unpolled changes nothing.
async fn dropped_commit_changes_nothing(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    drop(store.commit(vec![put(Table::Meta, b"k", b"v")]));
    ensure!(
        store.get(Table::Meta, b"k").await?.is_none(),
        "a commit future dropped unpolled changed the store"
    );
    let store = h.reopen(store).await?;
    ensure!(
        store.get(Table::Meta, b"k").await?.is_none(),
        "a commit future dropped unpolled changed the store (after reopen)"
    );
    Ok(())
}

async fn a_guarded_commit_lands_only_if_the_guard_holds(h: &dyn Harness) -> CaseResult {
    let s = h.fresh().await?;
    let guard = |value: Option<&[u8]>| Guard {
        table: Table::Meta,
        key: b"gen".to_vec(),
        value: value.map(<[u8]>::to_vec),
    };
    let write = |v: &[u8]| {
        vec![
            put(Table::Meta, b"gen", v),
            put(Table::Outbox, b"row", v),
            delete(Table::Outbox, b"old"),
        ]
    };
    s.commit(vec![put(Table::Outbox, b"old", b"x")]).await?;
    ensure!(
        !s.commit_if(guard(Some(b"1")), write(b"2")).await?,
        "an absent key passed for a value"
    );
    ensure!(
        s.get(Table::Outbox, b"old").await?.is_some()
            && s.get(Table::Outbox, b"row").await?.is_none(),
        "a refused commit wrote something"
    );
    ensure!(
        s.commit_if(guard(None), write(b"1")).await?,
        "an absent key did not pass"
    );
    ensure!(
        !s.commit_if(guard(None), write(b"2")).await?,
        "a present key passed for absent"
    );
    ensure!(
        !s.commit_if(guard(Some(b"0")), write(b"2")).await?,
        "another value passed"
    );
    ensure!(
        s.commit_if(guard(Some(b"1")), write(b"3")).await?,
        "the right value did not pass"
    );
    let s = h.reopen(s).await?;
    ensure!(
        s.get(Table::Outbox, b"row").await?.as_deref() == Some(&b"3"[..])
            && s.get(Table::Outbox, b"old").await?.is_none(),
        "a guarded commit did not land whole"
    );
    Ok(())
}

/// Read, then write with a guard, and again on a refusal: a second writer
/// that got in between never loses its step.
async fn guarded_counters_lose_no_step(h: &dyn Harness) -> CaseResult {
    let s = h.fresh().await?;
    let guarded = |old: Option<Vec<u8>>, n: u8| {
        s.commit_if(
            Guard {
                table: Table::Meta,
                key: b"n".to_vec(),
                value: old,
            },
            vec![put(Table::Meta, b"n", &[n])],
        )
    };
    for i in 0..20u8 {
        let seen = s.get(Table::Meta, b"n").await?;
        let n = seen.as_ref().map_or(0, |v| v[0]);
        // The other writer is faster every third time.
        let raced = i % 3 == 0;
        if raced {
            ensure!(guarded(seen.clone(), n + 1).await?, "the first was refused");
        }
        ensure!(
            guarded(seen, n + 1).await? != raced,
            "round {i}: a stale guard was accepted or a fresh one refused"
        );
    }
    ensure!(
        s.get(Table::Meta, b"n").await? == Some(vec![20]),
        "steps were lost"
    );
    Ok(())
}

async fn empty_key_and_empty_value(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    store
        .commit(vec![
            put(Table::Meta, b"", b"empty key"),
            put(Table::Meta, b"e", b""),
        ])
        .await?;
    ensure!(
        store.get(Table::Meta, b"").await? == Some(b"empty key".to_vec()),
        "empty key"
    );
    ensure!(
        store.get(Table::Meta, b"e").await? == Some(Vec::new()),
        "empty value"
    );
    let keys: Vec<Vec<u8>> = store
        .scan(Table::Meta, &[])
        .await?
        .into_iter()
        .map(|e| e.0)
        .collect();
    ensure!(keys == vec![Vec::new(), b"e".to_vec()], "keys {keys:?}");
    store.commit(vec![delete(Table::Meta, b"")]).await?;
    ensure!(
        store.get(Table::Meta, b"").await?.is_none(),
        "empty key not deleted"
    );
    Ok(())
}

async fn every_byte_value_survives(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    let all: Vec<u8> = (0..=255u8).collect();
    let mut key = all.clone();
    key.reverse();
    store.commit(vec![put(Table::Blobs, &key, &all)]).await?;
    ensure!(
        store.get(Table::Blobs, &key).await? == Some(all),
        "bytes changed"
    );
    Ok(())
}

async fn large_value(h: &dyn Harness) -> CaseResult {
    const LEN: usize = 8 << 20;
    let store = h.fresh().await?;
    let value: Vec<u8> = (0..LEN).map(|i| (i.wrapping_mul(31) >> 3) as u8).collect();
    store
        .commit(vec![put(Table::Blobs, b"attachment", &value)])
        .await?;
    let got = store.get(Table::Blobs, b"attachment").await?;
    ensure!(got.as_ref() == Some(&value), "8 MiB value changed");
    Ok(())
}

async fn many_entries_scan_in_order(h: &dyn Harness) -> CaseResult {
    const N: u32 = 3000;
    let store = h.fresh().await?;
    // A permutation of 0..N, so the insertion order is not the key order.
    let ops = (0..N)
        .map(|i| (i * 1031) % N)
        .map(|i| put(Table::Records, &i.to_be_bytes(), &i.to_le_bytes()))
        .collect();
    store.commit(ops).await?;
    let got = store.scan(Table::Records, &[]).await?;
    ensure!(got.len() == N as usize, "scan found {}", got.len());
    for (i, (k, v)) in (0..N).zip(&got) {
        ensure!(
            *k == i.to_be_bytes() && *v == i.to_le_bytes(),
            "entry {i} is {k:?} = {v:?}"
        );
    }
    let page = store.scan(Table::Records, &[0, 0, 1]).await?;
    ensure!(page.len() == 256, "prefix 00 00 01 found {}", page.len());
    Ok(())
}

async fn data_survives_reopen(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    let mut ops: Vec<StoreOp> = Table::ALL
        .iter()
        .map(|&t| put(t, b"kept", t.name().as_bytes()))
        .collect();
    ops.push(put(Table::Outbox, b"removed", b"x"));
    store.commit(ops).await?;
    store
        .commit(vec![delete(Table::Outbox, b"removed")])
        .await?;
    let before = dump(store.as_ref()).await?;
    let store = h.reopen(store).await?;
    let after = dump(store.as_ref()).await?;
    ensure!(before == after, "reopened store differs: {after:?}");
    // The reopened store is writable.
    store.commit(vec![put(Table::Meta, b"later", b"1")]).await?;
    ensure!(
        store.get(Table::Meta, b"later").await?.is_some(),
        "write after reopen lost"
    );
    Ok(())
}

/// xorshift64*: deterministic and dependency-free, enough to vary the ops.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A short key over a small alphabet, so keys collide and share prefixes.
    fn key(&mut self) -> Vec<u8> {
        let len = self.below(4);
        (0..len)
            .map(|_| [0x00, 0x01, 0x7F, 0x80, 0xFF][self.below(5) as usize])
            .collect()
    }

    fn table(&mut self) -> Table {
        Table::ALL[self.below(Table::ALL.len() as u64) as usize]
    }
}

async fn matches_the_model_under_random_commits(h: &dyn Harness) -> CaseResult {
    let store = h.fresh().await?;
    let model = MemoryStore::new();
    let mut rng = Rng(0x05EE_DC05);
    for round in 0..300 {
        let n = rng.below(9);
        let ops: Vec<StoreOp> = (0..n)
            .map(|_| {
                let (table, key) = (rng.table(), rng.key());
                if rng.below(3) == 0 {
                    delete(table, &key)
                } else {
                    let len = rng.below(40) as usize;
                    put(
                        table,
                        &key,
                        &rng.next().to_le_bytes().repeat(len / 8 + 1)[..len],
                    )
                }
            })
            .collect();
        store.commit(ops.clone()).await?;
        model.commit(ops).await?;
        let (table, key) = (rng.table(), rng.key());
        let (got, want) = (store.get(table, &key).await?, model.get(table, &key).await?);
        ensure!(
            got == want,
            "round {round}: get {table:?} {key:02x?}: {got:?} != {want:?}"
        );
        let (got, want) = (
            store.scan(table, &key).await?,
            model.scan(table, &key).await?,
        );
        ensure!(
            got == want,
            "round {round}: scan {table:?} {key:02x?}: {got:?} != {want:?}"
        );
    }
    let want = dump(&model).await?;
    ensure!(
        dump(store.as_ref()).await? == want,
        "final state differs from the model"
    );
    let store = h.reopen(store).await?;
    ensure!(
        dump(store.as_ref()).await? == want,
        "state after reopen differs from the model"
    );
    Ok(())
}

/// The scenarios of the kill tests (ADR 0643), shared by the native kill
/// tests and the browser harness.
pub mod kill {
    use super::{Failure, delete, put};
    use crate::{Store, StoreOp, Table};

    /// The state before the commit under test.
    pub fn old_state() -> Vec<StoreOp> {
        let mut ops: Vec<StoreOp> = Table::ALL
            .iter()
            .map(|&t| put(t, b"a", format!("old {t:?}").as_bytes()))
            .collect();
        ops.push(put(Table::Outbox, b"pending", b"old change"));
        ops.push(put(Table::Blobs, b"big", &[0x11; 200_000]));
        ops
    }

    /// The commit under test: new keys, replaced values (one large,
    /// spanning many pages), deletes, in every table.
    pub fn new_commit() -> Vec<StoreOp> {
        let mut ops: Vec<StoreOp> = Table::ALL
            .iter()
            .map(|&t| put(t, b"a", format!("new {t:?}").as_bytes()))
            .collect();
        ops.push(put(Table::Records, b"r2", &[0x22; 3000]));
        ops.push(delete(Table::Outbox, b"pending"));
        ops.push(put(Table::Blobs, b"big", &[0x33; 300_000]));
        ops.push(put(Table::Commits, b"c2", b"commit"));
        ops.push(delete(Table::Bases, b"a"));
        ops
    }

    /// Keys per table in [`generation_ops`].
    pub const KEYS: u8 = 12;

    /// Sets every key of every table to a value derived from `generation`;
    /// one key holds a large value, so a commit spans many pages.
    pub fn generation_ops(generation: u64) -> Vec<StoreOp> {
        let mut ops = Vec::new();
        for table in Table::ALL {
            for k in 0..KEYS {
                ops.push(put(
                    table,
                    &[k],
                    &generation_value(generation, usize::from(k)),
                ));
            }
        }
        ops.push(put(
            Table::Blobs,
            b"large",
            &generation_value(generation, 4096),
        ));
        ops
    }

    fn generation_value(generation: u64, size: usize) -> Vec<u8> {
        generation.to_be_bytes().repeat(1 + size * 16)
    }

    /// The single generation all keys hold, or why there is none.
    ///
    /// # Errors
    /// A [`Failure`] naming a torn value, a missing key or mixed
    /// generations.
    pub async fn single_generation(store: &dyn Store) -> Result<u64, Failure> {
        let mut generations = std::collections::BTreeSet::new();
        let mut count = 0;
        for table in Table::ALL {
            for (key, value) in store.scan(table, &[]).await? {
                count += 1;
                let g = value
                    .get(..8)
                    .and_then(|b| <[u8; 8]>::try_from(b).ok())
                    .map(u64::from_be_bytes)
                    .ok_or_else(|| Failure(format!("{table:?} {key:02x?}: short value")))?;
                let size = match key.as_slice() {
                    [k] if *k < KEYS => usize::from(*k),
                    b"large" => 4096,
                    _ => return Err(Failure(format!("{table:?} {key:02x?}: unknown key"))),
                };
                if value != generation_value(g, size) {
                    return Err(Failure(format!("{table:?} {key:02x?}: torn value")));
                }
                generations.insert(g);
            }
        }
        let want = Table::ALL.len() * usize::from(KEYS) + 1;
        match generations.first() {
            Some(&g) if generations.len() == 1 && count == want => Ok(g),
            _ => Err(Failure(format!(
                "generations {generations:?} over {count} of {want} keys"
            ))),
        }
    }
}

/// The records of the load measurement (ADR 0645).
pub mod load {
    /// Records in the measurement (C-05: "50 000 Records laden < 1 s").
    pub const RECORDS: u32 = 50_000;

    /// The vault prefix of every record key.
    pub const VAULT: [u8; 16] = [0x42; 16];

    /// Record `i`: key = vault id (16 bytes) and record id (16 bytes), as
    /// the client lays it out; value = 600 to 2047 bytes of "ciphertext"
    /// (a sealed body is at least 528 bytes, `SealedBody` in pr-format).
    pub fn record(i: u32) -> (Vec<u8>, Vec<u8>) {
        let mut key = VAULT.to_vec();
        key.extend_from_slice(&[0; 12]);
        key.extend_from_slice(&i.wrapping_mul(2_654_435_761).to_be_bytes());
        let len = 600 + (i.wrapping_mul(7919) % 1448) as usize;
        let value = (0..len)
            .map(|j| (i as usize ^ j.wrapping_mul(131)) as u8)
            .collect();
        (key, value)
    }
}
