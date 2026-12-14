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

/// Aborts the commit under test after every write step; the database must
/// hold the old state afterwards, also after reopening. The control commit
/// without an abort must land.
async fn abort_case(prefix: &str, step: Option<usize>) -> CaseResult {
    let name = format!("{prefix}-abort-{step:?}");
    IdbStore::delete(&name).await?;
    let store = IdbStore::open(&name).await?;
    store.commit(kill::old_state()).await?;
    let old = model(Vec::new(), kill::old_state()).await?;
    let new = model(kill::old_state(), kill::new_commit()).await?;
    let (want, label) = match step {
        Some(step) => {
            let result = store.commit_aborting_after(kill::new_commit(), step).await;
            if result.is_ok() {
                return Err(Failure(format!(
                    "step {step}: aborted commit reported success"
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
            "step {step:?}: state is not the {label} state"
        )));
    }
    drop(store);
    let store = IdbStore::open(&name).await?;
    if suite::dump(&store).await? != want {
        return Err(Failure(format!(
            "step {step:?}: reopened state is not the {label} state"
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
    let steps = kill::new_commit().len() + 1; // begun, each write succeeded
    for step in (0..steps).map(Some).chain([None]) {
        let name = match step {
            Some(step) => format!("abort_after_write_step_{step}_leaves_old_state"),
            None => "commit_without_abort_lands".to_owned(),
        };
        results.push((name, abort_case(&prefix, step).await));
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

/// Writes the load records in one commit, then opens the database and
/// scans them five times; returns `{ records, write_ms, load_ms: [..] }`.
#[wasm_bindgen]
pub async fn measure_load(name: String) -> Result<String, JsValue> {
    IdbStore::delete(&name).await.map_err(js)?;
    let store = IdbStore::open(&name).await.map_err(js)?;
    let ops = (0..load::RECORDS)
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
        let records = store.scan(Table::Records, &load::VAULT).await.map_err(js)?;
        load_ms.push(now_ms() - t);
        if records.len() != load::RECORDS as usize {
            return Err(js(format!("scan found {} records", records.len())));
        }
    }
    IdbStore::delete(&name).await.map_err(js)?;
    Ok(json!({ "records": load::RECORDS, "write_ms": write_ms, "load_ms": load_ms }).to_string())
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
