// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The browser store: one IndexedDB database per account (ADR 0642).

use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    DomException, IdbDatabase, IdbFactory, IdbKeyRange, IdbObjectStore, IdbOpenDbRequest,
    IdbRequest, IdbTransaction, IdbTransactionMode,
};

use crate::{BoxFuture, Entries, Guard, Store, StoreError, StoreOp, Table, prefix_end};

/// The schema version (`indexedDB.open(name, version)`). Version 2 has the
/// object stores of version 1; the rows of the outbox have a new format,
/// which the client converts at the next unlock (ADR 0720). The number keeps
/// an older version of PassReach out of the database.
const SCHEMA_VERSION: u32 = 2;

/// The local store of one account in an IndexedDB database (ADR 0642).
///
/// - One object store per table, out-of-line binary keys (`Uint8Array`,
///   compared byte by byte), `Uint8Array` values.
/// - Every [`Store::commit`] is one `readwrite` transaction over all six
///   object stores with durability `"strict"`: the browser reports
///   completion only after the data is flushed; an abort, an error or a
///   closed page leaves none of the writes.
/// - A database of a newer version, or one without the six object stores,
///   is refused and left untouched.
/// - The connection closes itself when another page wants to upgrade the
///   database, so a newer version is never blocked by an old tab.
#[derive(Debug)]
pub struct IdbStore {
    db: IdbDatabase,
    // Keeps the `versionchange` handler alive as long as the connection.
    _on_version_change: Closure<dyn FnMut()>,
}

impl Drop for IdbStore {
    fn drop(&mut self) {
        self.db.close();
    }
}

impl IdbStore {
    /// The database name of an account:
    /// `passreach-store-<account_id as 32 lowercase hex digits>`.
    pub fn database_name(account_id: &[u8; 16]) -> String {
        let hex: String = account_id.iter().map(|b| format!("{b:02x}")).collect();
        format!("passreach-store-{hex}")
    }

    /// Opens (and on first use creates) the database `name` in the
    /// IndexedDB of the current global (page, worker or extension service
    /// worker).
    ///
    /// # Errors
    /// [`StoreError::Other`] if IndexedDB is unavailable, the database is
    /// of a newer version or not a PassReach store.
    pub async fn open(name: &str) -> Result<Self, StoreError> {
        let factory = factory()?;
        let request: IdbOpenDbRequest = factory
            .open_with_u32(name, SCHEMA_VERSION)
            .map_err(|e| js_err("open", &e))?;
        let upgrade = Closure::<dyn FnMut(JsValue)>::new({
            let request = request.clone();
            move |_event: JsValue| create_object_stores(&request)
        });
        request.set_onupgradeneeded(Some(upgrade.as_ref().unchecked_ref()));
        let result = wait_request(&request).await;
        request.set_onupgradeneeded(None);
        drop(upgrade);
        let db: IdbDatabase = match result {
            Ok(value) => value
                .dyn_into()
                .map_err(|_| StoreError::other("open: no database"))?,
            Err(e) if error_name(&e).as_deref() == Some("VersionError") => {
                return Err(StoreError::other(
                    "open: the database is newer than this version of PassReach",
                ));
            }
            // `create_object_stores` refused to upgrade it.
            Err(e) if error_name(&e).as_deref() == Some("AbortError") => {
                return Err(StoreError::other(
                    "open: the database is not a PassReach store",
                ));
            }
            Err(e) => return Err(js_err("open", &e)),
        };
        let names = db.object_store_names();
        if !Table::ALL.iter().all(|t| names.contains(t.name())) {
            db.close();
            return Err(StoreError::other(
                "open: the database is not a PassReach store",
            ));
        }
        let on_version_change = Closure::<dyn FnMut()>::new({
            let db = db.clone();
            move || db.close()
        });
        db.set_onversionchange(Some(on_version_change.as_ref().unchecked_ref()));
        Ok(IdbStore {
            db,
            _on_version_change: on_version_change,
        })
    }

    /// Deletes the database `name` (all tables). Used when an account is
    /// removed from this browser, and by the tests.
    ///
    /// # Errors
    /// [`StoreError::Other`] if IndexedDB refuses.
    pub async fn delete(name: &str) -> Result<(), StoreError> {
        let request = factory()?
            .delete_database(name)
            .map_err(|e| js_err("delete", &e))?;
        wait_request(&request)
            .await
            .map_err(|e| js_err("delete", &e))?;
        Ok(())
    }

    fn transaction(
        &self,
        tables: &[Table],
        mode: IdbTransactionMode,
    ) -> Result<IdbTransaction, StoreError> {
        let names: Array = tables.iter().map(|t| JsValue::from_str(t.name())).collect();
        if mode == IdbTransactionMode::Readonly {
            return self
                .db
                .transaction_with_str_sequence(&names)
                .map_err(|e| js_err("transaction", &e));
        }
        // `transaction(names, "readwrite", { durability: "strict" })`; the
        // options argument is not in web-sys's stable API, so call it
        // directly. Browsers that do not know the option ignore it.
        let options = Object::new();
        Reflect::set(&options, &"durability".into(), &"strict".into())
            .map_err(|e| js_err("transaction", &e))?;
        let method: Function = Reflect::get(&self.db, &"transaction".into())
            .and_then(JsCast::dyn_into)
            .map_err(|e| js_err("transaction", &e))?;
        method
            .call3(&self.db, &names, &"readwrite".into(), &options)
            .and_then(JsCast::dyn_into)
            .map_err(|e| js_err("transaction", &e))
    }

    async fn get_now(&self, table: Table, key: Vec<u8>) -> Result<Option<Vec<u8>>, StoreError> {
        let tx = self.transaction(&[table], IdbTransactionMode::Readonly)?;
        let request = object_store(&tx, table)?
            .get(&Uint8Array::from(key.as_slice()))
            .map_err(|e| js_err("get", &e))?;
        let value = wait_request(&request)
            .await
            .map_err(|e| js_err("get", &e))?;
        if value.is_undefined() {
            return Ok(None);
        }
        bytes("get", &value).map(Some)
    }

    async fn scan_now(&self, table: Table, prefix: Vec<u8>) -> Result<Entries, StoreError> {
        let tx = self.transaction(&[table], IdbTransactionMode::Readonly)?;
        let store = object_store(&tx, table)?;
        let lower = JsValue::from(Uint8Array::from(prefix.as_slice()));
        let range = match prefix_end(&prefix) {
            Some(end) => IdbKeyRange::bound_with_lower_open_and_upper_open(
                &lower,
                &Uint8Array::from(end.as_slice()),
                false,
                true,
            ),
            None => IdbKeyRange::lower_bound(&lower),
        }
        .map_err(|e| js_err("scan", &e))?;
        // Both requests run in one transaction: a consistent snapshot.
        let keys = store
            .get_all_keys_with_key(&range)
            .map_err(|e| js_err("scan", &e))?;
        let values = store
            .get_all_with_key(&range)
            .map_err(|e| js_err("scan", &e))?;
        let keys: Array = wait_request(&keys)
            .await
            .and_then(JsCast::dyn_into)
            .map_err(|e| js_err("scan", &e))?;
        let values: Array = wait_request(&values)
            .await
            .and_then(JsCast::dyn_into)
            .map_err(|e| js_err("scan", &e))?;
        if keys.length() != values.length() {
            return Err(StoreError::corrupt("scan: key and value counts differ"));
        }
        keys.iter()
            .zip(values.iter())
            .map(|(k, v)| Ok((bytes("scan", &k)?, bytes("scan", &v)?)))
            .collect()
    }

    /// Issues every write in one transaction and waits for its end. The
    /// kill tests inject a `fault` (ADR 0643).
    ///
    /// With a `guard`, its key is read first in the same transaction, and
    /// `false` is returned without a write if it holds something else. The
    /// transaction stays active across that `await`: the promise settles in
    /// the request's own callback, and the writes are issued in a microtask
    /// of it.
    async fn commit_now(
        &self,
        guard: Option<Guard>,
        ops: Vec<StoreOp>,
        fault: Option<Fault>,
    ) -> Result<bool, StoreError> {
        let tx = self.transaction(&Table::ALL, IdbTransactionMode::Readwrite)?;
        let done = transaction_done(&tx);
        if let Some(g) = guard {
            let found = read_in(&tx, &g).await;
            if found.as_ref().ok() != Some(&g.value) {
                let _ = tx.abort();
                let _ = JsFuture::from(done).await;
                return found.map(|_| false);
            }
        }
        let mut hooks = Vec::new();
        let abort_after = match fault {
            Some(Fault::AbortAfter(step)) => Some(step),
            _ => None,
        };
        if abort_after == Some(0) {
            let _ = tx.abort();
        }
        for (i, op) in ops.iter().enumerate() {
            if abort_after.is_some_and(|step| step <= i) {
                break;
            }
            let (table, key) = match op {
                StoreOp::Put { table, key, .. } | StoreOp::Delete { table, key } => (*table, key),
            };
            let name = match fault {
                Some(Fault::FailLookupAt(at)) if at == i => "no such object store",
                _ => table.name(),
            };
            // Every failure of this write, the object store lookup included,
            // takes the same path: abort, so nothing of this commit lands.
            let request = tx.object_store(name).and_then(|store| match op {
                StoreOp::Put { value, .. } => store.put_with_key(
                    &Uint8Array::from(value.as_slice()),
                    &Uint8Array::from(key.as_slice()),
                ),
                StoreOp::Delete { .. } => store.delete(&Uint8Array::from(key.as_slice())),
            });
            let request = match request {
                Ok(request) => request,
                Err(e) => {
                    let _ = tx.abort();
                    let _ = JsFuture::from(done).await;
                    return Err(js_err("write", &e));
                }
            };
            if abort_after == Some(i + 1) {
                let tx = tx.clone();
                let hook = Closure::<dyn FnMut()>::new(move || {
                    let _ = tx.abort();
                });
                request.set_onsuccess(Some(hook.as_ref().unchecked_ref()));
                hooks.push(hook);
            }
        }
        let result = JsFuture::from(done).await;
        drop(hooks);
        result.map(|_| true).map_err(|_| match tx.error() {
            Some(e) if e.name() == "QuotaExceededError" => StoreError::Full,
            Some(e) => StoreError::other(format!("commit: {}", e.name())),
            None => StoreError::other("commit: transaction aborted"),
        })
    }

    /// Kill tests only (ADR 0643): runs `ops` as [`Store::commit`] would,
    /// but aborts the transaction after write step `step` (0: right after
    /// it began; `i`: once write `i` has succeeded). Returns the error the
    /// aborted commit reports.
    ///
    /// # Errors
    /// Every error of [`Store::commit`]; an abort that did happen is
    /// reported as [`StoreError::Other`].
    #[cfg(feature = "fault-injection")]
    pub async fn commit_aborting_after(
        &self,
        ops: Vec<StoreOp>,
        step: usize,
    ) -> Result<(), StoreError> {
        self.commit_now(None, ops, Some(Fault::AbortAfter(step)))
            .await
            .map(|_| ())
    }

    /// Tests only: the `durability` a commit's transaction reports
    /// (`"strict"`; `None` if the browser does not expose the attribute).
    /// The transaction is aborted unused.
    ///
    /// # Errors
    /// As [`Store::commit`] when the transaction cannot be created.
    #[cfg(feature = "fault-injection")]
    pub fn commit_durability(&self) -> Result<Option<String>, StoreError> {
        let tx = self.transaction(&Table::ALL, IdbTransactionMode::Readwrite)?;
        let durability = Reflect::get(&tx, &"durability".into())
            .ok()
            .and_then(|d| d.as_string());
        let _ = tx.abort();
        Ok(durability)
    }

    /// Kill tests only (ADR 0643): runs `ops` as [`Store::commit`] would,
    /// but the object store lookup for write `index` fails (after the
    /// writes before it were issued). Returns the error the commit reports.
    ///
    /// # Errors
    /// Every error of [`Store::commit`]; the failed lookup is reported as
    /// [`StoreError::Other`] naming `NotFoundError`.
    #[cfg(feature = "fault-injection")]
    pub async fn commit_failing_lookup_at(
        &self,
        ops: Vec<StoreOp>,
        index: usize,
    ) -> Result<(), StoreError> {
        self.commit_now(None, ops, Some(Fault::FailLookupAt(index)))
            .await
            .map(|_| ())
    }
}

/// Faults the kill tests inject into a commit (feature `fault-injection`).
#[cfg_attr(
    not(feature = "fault-injection"),
    allow(dead_code, reason = "constructed only with fault-injection")
)]
#[derive(Clone, Copy)]
enum Fault {
    /// Abort the transaction once write `i` has succeeded (`0`: right
    /// after it began).
    AbortAfter(usize),
    /// The object store lookup of write `i` fails.
    FailLookupAt(usize),
}

impl Store for IdbStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let key = key.to_vec();
        Box::pin(self.get_now(table, key))
    }

    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        let prefix = prefix.to_vec();
        Box::pin(self.scan_now(table, prefix))
    }

    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move { self.commit_now(None, ops, None).await.map(|_| ()) })
    }

    fn commit_if(
        &self,
        guard: Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(self.commit_now(Some(guard), ops, None))
    }
}

fn factory() -> Result<IdbFactory, StoreError> {
    Reflect::get(&js_sys::global(), &"indexedDB".into())
        .ok()
        .and_then(|f| f.dyn_into().ok())
        .ok_or_else(|| StoreError::other("open: IndexedDB is not available"))
}

/// The `upgradeneeded` handler: creates the six object stores of a new
/// database; a database of version 1 has them already. Any other database is
/// not ours: the upgrade is aborted and leaves it as it was. Runs inside the
/// version-change transaction.
fn create_object_stores(request: &IdbOpenDbRequest) {
    let Ok(db) = request.result().and_then(JsCast::dyn_into::<IdbDatabase>) else {
        return;
    };
    let names = db.object_store_names();
    if names.length() > 0 && !Table::ALL.iter().all(|t| names.contains(t.name())) {
        if let Some(tx) = request.transaction() {
            let _ = tx.abort();
        }
        return;
    }
    for table in Table::ALL {
        if !names.contains(table.name()) && db.create_object_store(table.name()).is_err() {
            // Failing the upgrade aborts the open: nothing half-made stays.
            if let Some(tx) = request.transaction() {
                let _ = tx.abort();
            }
            return;
        }
    }
}

/// The value of the guard's key, read inside `tx`.
async fn read_in(tx: &IdbTransaction, g: &Guard) -> Result<Option<Vec<u8>>, StoreError> {
    let request = object_store(tx, g.table)?
        .get(&Uint8Array::from(g.key.as_slice()))
        .map_err(|e| js_err("guard", &e))?;
    let value = wait_request(&request)
        .await
        .map_err(|e| js_err("guard", &e))?;
    if value.is_undefined() {
        return Ok(None);
    }
    bytes("guard", &value).map(Some)
}

fn object_store(tx: &IdbTransaction, table: Table) -> Result<IdbObjectStore, StoreError> {
    tx.object_store(table.name())
        .map_err(|e| js_err("object store", &e))
}

/// Resolves with the request's result, rejects with its error.
async fn wait_request(request: &IdbRequest) -> Result<JsValue, JsValue> {
    let promise = Promise::new(&mut |resolve, reject| {
        request.set_onsuccess(Some(&resolve));
        request.set_onerror(Some(&reject));
    });
    let outcome = JsFuture::from(promise).await;
    request.set_onsuccess(None);
    request.set_onerror(None);
    match outcome {
        Ok(_) => request.result(),
        Err(_) => Err(request
            .error()
            .ok()
            .flatten()
            .map_or_else(|| JsValue::from_str("request failed"), JsValue::from)),
    }
}

/// A promise that resolves when `tx` completes and rejects when it aborts.
fn transaction_done(tx: &IdbTransaction) -> Promise {
    Promise::new(&mut |resolve, reject| {
        tx.set_oncomplete(Some(&resolve));
        tx.set_onabort(Some(&reject));
    })
}

fn bytes(op: &str, value: &JsValue) -> Result<Vec<u8>, StoreError> {
    if value.is_instance_of::<Uint8Array>() || value.is_instance_of::<js_sys::ArrayBuffer>() {
        Ok(Uint8Array::new(value).to_vec())
    } else {
        Err(StoreError::corrupt(format!(
            "{op}: a value is not a byte array"
        )))
    }
}

fn error_name(e: &JsValue) -> Option<String> {
    e.dyn_ref::<DomException>().map(DomException::name)
}

/// Maps a JavaScript error to its name only: no keys, values or messages.
fn js_err(op: &str, e: &JsValue) -> StoreError {
    match error_name(e).as_deref() {
        Some("QuotaExceededError") => StoreError::Full,
        Some(name) => StoreError::other(format!("{op}: {name}")),
        None => StoreError::other(format!("{op}: failed")),
    }
}
