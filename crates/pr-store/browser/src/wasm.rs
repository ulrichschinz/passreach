// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The exports for `run/browser.mjs`.

use std::cell::{Cell, RefCell};

use pr_store::suite::{self, CaseResult, Failure, Harness, kill, load};
use pr_store::{BoxFuture, IdbStore, MemoryStore, Store, StoreError, StoreOp, Table};
use serde_json::{Value, json};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

/// Fresh databases `<prefix>-<n>`, deleted first if a former run left them.
struct IdbHarness {
    prefix: String,
    next: Cell<u32>,
    last: RefCell<String>,
}

impl Harness for IdbHarness {
    fn fresh(&self) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
        let n = self.next.get();
        self.next.set(n + 1);
        let name = format!("{}-{n}", self.prefix);
        self.last.replace(name.clone());
        Box::pin(async move {
            IdbStore::delete(&name).await?;
            Ok(Box::new(IdbStore::open(&name).await?) as Box<dyn Store>)
        })
    }

    fn reopen(&self, store: Box<dyn Store>) -> BoxFuture<'_, Result<Box<dyn Store>, StoreError>> {
        drop(store);
        let name = self.last.borrow().clone();
        Box::pin(async move { Ok(Box::new(IdbStore::open(&name).await?) as Box<dyn Store>) })
    }
}

fn js(e: impl core::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn now_ms() -> f64 {
    js_sys::Date::now()
}

/// The state `ops` produce from `start`, by the model.
async fn model(
    start: Vec<StoreOp>,
    ops: Vec<StoreOp>,
) -> Result<Vec<(Table, pr_store::Entries)>, Failure> {
    let m = MemoryStore::new();
    m.commit(start).await?;
    m.commit(ops).await?;
    suite::dump(&m).await
}

/// A fault injected into the commit under test.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Abort the transaction after this write step.
    AbortAfter(usize),
    /// The object store lookup of this write fails.
    FailLookupAt(usize),
}

/// Injects `fault` into the commit under test; the database must hold the
/// old state afterwards, also after reopening. The control commit without
/// a fault must land.
async fn abort_case(prefix: &str, fault: Option<Fault>) -> CaseResult {
    let name = format!("{prefix}-abort-{fault:?}");
    IdbStore::delete(&name).await?;
    let store = IdbStore::open(&name).await?;
    store.commit(kill::old_state()).await?;
    let old = model(Vec::new(), kill::old_state()).await?;
    let new = model(kill::old_state(), kill::new_commit()).await?;
    let (want, label) = match fault {
        Some(fault) => {
            let result = match fault {
                Fault::AbortAfter(step) => {
                    store.commit_aborting_after(kill::new_commit(), step).await
                }
                Fault::FailLookupAt(index) => {
                    store
                        .commit_failing_lookup_at(kill::new_commit(), index)
                        .await
                }
            };
            if result.is_ok() {
                return Err(Failure(format!(
                    "{fault:?}: failed commit reported success"
                )));
            }
            (old, "old")
        }
        None => {
            store.commit(kill::new_commit()).await?;
            (new, "new")
        }
    };
    if suite::dump(&store).await? != want {
        return Err(Failure(format!(
            "{fault:?}: state is not the {label} state"
        )));
    }
    drop(store);
    let store = IdbStore::open(&name).await?;
    if suite::dump(&store).await? != want {
        return Err(Failure(format!(
            "{fault:?}: reopened state is not the {label} state"
        )));
    }
    drop(store);
    IdbStore::delete(&name).await?;
    Ok(())
}

/// Runs the shared suite and the abort tests; returns the JSON report
/// `{ cases: [{ name, ok, error? }], passed, failed }`.
#[wasm_bindgen]
pub async fn run_suite(prefix: String) -> Result<String, JsValue> {
    let harness = IdbHarness {
        prefix: prefix.clone(),
        next: Cell::new(0),
        last: RefCell::new(String::new()),
    };
    let mut results: Vec<(String, CaseResult)> = suite::run_all(&harness)
        .await
        .into_iter()
        .map(|(name, result)| (name.to_owned(), result))
        .collect();
    let writes = kill::new_commit().len();
    let faults = (0..=writes) // begun, each write succeeded
        .map(Fault::AbortAfter)
        .chain((0..writes).map(Fault::FailLookupAt));
    for fault in faults.map(Some).chain([None]) {
        let name = match fault {
            Some(Fault::AbortAfter(step)) => {
                format!("abort_after_write_step_{step}_leaves_old_state")
            }
            Some(Fault::FailLookupAt(index)) => {
                format!("failed_lookup_at_write_{index}_leaves_old_state")
            }
            None => "commit_without_abort_lands".to_owned(),
        };
        results.push((name, abort_case(&prefix, fault).await));
    }
    for n in 0..harness.next.get() {
        IdbStore::delete(&format!("{prefix}-{n}"))
            .await
            .map_err(js)?;
    }
    let failed = results.iter().filter(|r| r.1.is_err()).count();
    let cases: Vec<Value> = results
        .iter()
        .map(|(name, result)| match result {
            Ok(()) => json!({ "name": name, "ok": true }),
            Err(e) => json!({ "name": name, "ok": false, "error": e.0 }),
        })
        .collect();
    Ok(json!({ "cases": cases, "passed": results.len() - failed, "failed": failed }).to_string())
}

/// Writes the first `records` load records in one commit, then opens the
/// database and scans them five times; returns
/// `{ records, write_ms, load_ms: [..] }`.
/// Leaves the database for the harness's comparison measurements; the
/// harness deletes it.
#[wasm_bindgen]
pub async fn measure_load(name: String, records: u32) -> Result<String, JsValue> {
    IdbStore::delete(&name).await.map_err(js)?;
    let store = IdbStore::open(&name).await.map_err(js)?;
    let ops = (0..records)
        .map(|i| {
            let (key, value) = load::record(i);
            StoreOp::Put {
                table: Table::Records,
                key,
                value,
            }
        })
        .collect();
    let t = now_ms();
    store.commit(ops).await.map_err(js)?;
    let write_ms = now_ms() - t;
    drop(store);
    let mut load_ms = Vec::new();
    for _ in 0..5 {
        let t = now_ms();
        let store = IdbStore::open(&name).await.map_err(js)?;
        let found = store.scan(Table::Records, &load::VAULT).await.map_err(js)?;
        load_ms.push(now_ms() - t);
        if found.len() != records as usize {
            return Err(js(format!("scan found {} records", found.len())));
        }
    }
    Ok(json!({ "records": records, "write_ms": write_ms, "load_ms": load_ms }).to_string())
}

/// The result of opening the database `name`: `"ok"` (closed again) or
/// the error as the client would show it.
#[wasm_bindgen]
pub async fn open_result(name: String) -> String {
    match IdbStore::open(&name).await {
        Ok(store) => {
            drop(store);
            "ok".to_owned()
        }
        Err(e) => e.to_string(),
    }
}

/// The durability of a commit transaction on a fresh database `name`
/// (`"strict"`), `"unsupported"` if the browser does not report it.
#[wasm_bindgen]
pub async fn commit_durability(name: String) -> Result<String, JsValue> {
    IdbStore::delete(&name).await.map_err(js)?;
    let store = IdbStore::open(&name).await.map_err(js)?;
    let durability = store.commit_durability().map_err(js)?;
    drop(store);
    IdbStore::delete(&name).await.map_err(js)?;
    Ok(durability.unwrap_or_else(|| "unsupported".to_owned()))
}

thread_local! {
    static HELD: RefCell<Option<IdbStore>> = const { RefCell::new(None) };
}

/// Opens `name` and keeps the store open (an old tab), until
/// [`release_held`].
#[wasm_bindgen]
pub async fn hold_open(name: String) -> Result<(), JsValue> {
    let store = IdbStore::open(&name).await.map_err(js)?;
    HELD.with(|h| h.replace(Some(store)));
    Ok(())
}

/// A read through the held store: `"none"`, `"some"` or the error.
#[wasm_bindgen]
pub async fn held_get() -> String {
    let Some(store) = HELD.with(RefCell::take) else {
        return "no held store".to_owned();
    };
    let result = match store.get(Table::Meta, b"k").await {
        Ok(None) => "none".to_owned(),
        Ok(Some(_)) => "some".to_owned(),
        Err(e) => e.to_string(),
    };
    HELD.with(|h| h.replace(Some(store)));
    result
}

/// Drops the held store.
#[wasm_bindgen]
pub fn release_held() {
    HELD.with(|h| drop(h.take()));
}

/// Kill test, step 1: a fresh database at generation 0.
#[wasm_bindgen]
pub async fn kill_prepare(name: String) -> Result<(), JsValue> {
    IdbStore::delete(&name).await.map_err(js)?;
    let store = IdbStore::open(&name).await.map_err(js)?;
    store.commit(kill::generation_ops(0)).await.map_err(js)
}

/// Kill test, step 2: commits generation after generation until the
/// browser is killed; `globalThis.prGeneration` counts completed commits.
#[wasm_bindgen]
pub async fn kill_write_forever(name: String) -> Result<(), JsValue> {
    let store = IdbStore::open(&name).await.map_err(js)?;
    let mut generation = 0u64;
    loop {
        generation += 1;
        store
            .commit(kill::generation_ops(generation))
            .await
            .map_err(js)?;
        js_sys::Reflect::set(
            &js_sys::global(),
            &"prGeneration".into(),
            &JsValue::from_f64(generation as f64),
        )?;
    }
}

/// Whether the database holds anything: a kill before the first commit
/// leaves an empty store, which is as good as none.
#[wasm_bindgen]
pub async fn has_entries(name: String) -> Result<bool, JsValue> {
    let store = IdbStore::open(&name).await.map_err(js)?;
    for table in Table::ALL {
        if !store.scan(table, b"").await.map_err(js)?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Kill test, step 3 (after a restart): the generation every key holds;
/// rejects on a mixed or torn state.
#[wasm_bindgen]
pub async fn kill_check(name: String) -> Result<f64, JsValue> {
    let store = IdbStore::open(&name).await.map_err(js)?;
    let generation = kill::single_generation(&store).await.map_err(js)?;
    // The recovered database takes writes.
    store.commit(kill::generation_ops(0)).await.map_err(js)?;
    Ok(generation as f64)
}
