// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! One client device as its own process: the real client (`RealClient`) on
//! a SQLite store, driven by JSON lines on stdin. A process of its own,
//! because the soak kills it with SIGKILL in the middle of a write.
//!
//! Before a change is made, the worker prints an `intent` line (what it is
//! about to write and which values it saw), afterwards a `done` line. The
//! parent takes a value as acknowledged only after `done`.

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::real::RealClient;
use pr_client::{
    BoxFuture, Client, ClientError, ClientResult, Connection, DeviceInfo, DevicePlatform,
    FieldDraft, FieldInput, FieldKind, FieldValue, ItemDraft, ItemId, ItemSummary, ItemView,
    ListFilter, ListView, LockState, MatchMode, SecretBytes, SecretString, UriView,
};
use pr_format::{CommitPushRequest, Wire};
use pr_store::{Entries, Guard, SqliteStore, Store, StoreError, StoreOp, Table};
use pr_sync::native::HyperHttp;
use pr_sync::{Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};
use serde_json::{Value, json};

use crate::rng::Rng;
use crate::token::{token, tokens_in};

/// The master password of every test account (synthetic).
pub const PASSWORD: &str = "correct horse battery staple";
/// The database file below a client directory (the CLI's name for it).
pub const DB: &str = "client.sqlite3";

const NET_ON: u8 = 0;
const NET_OFF: u8 = 1;
const NET_FLAKY: u8 = 2;
/// The answers to pushed commits are lost, everything else arrives.
const NET_LOSE_PUSH: u8 = 3;
/// Nothing that changes the vaults or the account chain gets out.
const NET_NO_PUSH: u8 = 4;

/// Slots as files below `<dir>/slots`, like the CLI on Linux (ADR 0695).
struct FileSlots(PathBuf);

impl FileSlots {
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

fn slot_err(e: &std::io::Error) -> PlatformError {
    PlatformError::Other {
        detail: e.kind().to_string(),
    }
}

impl Platform for FileSlots {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        pr_crypto::random_bytes(buf).map_err(|_| PlatformError::Unavailable)
    }
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        let r = match std::fs::read(self.path(name)) {
            Ok(v) => Ok(Some(SecretBytes::from(v))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(slot_err(&e)),
        };
        Box::pin(async move { r })
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        let r = std::fs::create_dir_all(&self.0)
            .and_then(|()| std::fs::write(self.path(name), value.expose()))
            .map_err(|e| slot_err(&e));
        Box::pin(async move { r })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        let _ = std::fs::remove_file(self.path(name));
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}

/// The SQLite store with pauses before every access, as an asynchronous
/// store (IndexedDB) has them: other tasks of the client run in between.
/// `steady` switches the pauses off while the worker looks at an item and
/// changes it, so that what it reports as seen is what the change met.
struct PausingStore {
    inner: SqliteStore,
    steady: AtomicBool,
    pauses: bool,
    rng: AtomicU64,
    /// Requests are served in the order they came, as in `IndexedDB`.
    queue: tokio::sync::Mutex<()>,
}

impl PausingStore {
    async fn pause(&self) {
        if !self.pauses || self.steady.load(Ordering::SeqCst) {
            return;
        }
        let n = Rng::new(self.rng.fetch_add(1, Ordering::SeqCst)).below(8);
        match n {
            0..=3 => tokio::task::yield_now().await,
            _ => tokio::time::sleep(Duration::from_millis(n - 3)).await,
        }
    }
}

impl Store for PausingStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let key = key.to_vec();
        Box::pin(async move {
            let _turn = self.queue.lock().await;
            self.pause().await;
            self.inner.get(table, &key).await
        })
    }
    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        let prefix = prefix.to_vec();
        Box::pin(async move {
            let _turn = self.queue.lock().await;
            self.pause().await;
            self.inner.scan(table, &prefix).await
        })
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let _turn = self.queue.lock().await;
            self.pause().await;
            self.inner.commit(ops).await
        })
    }
    fn commit_if(
        &self,
        guard: Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let _turn = self.queue.lock().await;
            self.pause().await;
            self.inner.commit_if(guard, ops).await
        })
    }
}

/// The client's network, which the test can cut or make unreliable.
struct FaultyHttp {
    inner: HyperHttp,
    mode: Arc<AtomicU8>,
    rng: AtomicU64,
}

impl FaultyHttp {
    /// Whether to lose the (request, response) of the next call.
    fn losses(&self) -> (bool, bool) {
        match self.mode.load(Ordering::SeqCst) {
            NET_OFF => (true, true),
            NET_FLAKY => {
                let mut r = Rng::new(self.rng.fetch_add(1, Ordering::SeqCst));
                (r.chance(10), r.chance(15))
            }
            _ => (false, false),
        }
    }
}

impl Http for FaultyHttp {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let (mut request, mut response) = self.losses();
            let push = req.method == "POST" && req.url.ends_with("/commits");
            let upload = push || req.url.ends_with("/account/restore");
            response |= push && self.mode.load(Ordering::SeqCst) == NET_LOSE_PUSH;
            request |= upload && self.mode.load(Ordering::SeqCst) == NET_NO_PUSH;
            if request {
                return Err(SyncError::Offline);
            }
            // The parent has to know which answers were lost, also when it
            // kills this process in between.
            if push {
                emit(&json!({"push": pushed_items(&req.body)}));
            }
            let r = self.inner.send(req).await;
            // The server has answered, the client never learns it.
            let lost = response || self.mode.load(Ordering::SeqCst) == NET_OFF;
            if push {
                emit(&match &r {
                    Ok(r) if !lost && r.status < 300 => json!({"push_answered": true}),
                    Ok(r) if r.status >= 300 => json!({"push_refused": true}),
                    _ => json!({"push_lost": true}),
                });
            }
            if lost {
                return Err(SyncError::Offline);
            }
            r
        })
    }
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        Box::pin(async move {
            if self.losses().0 {
                return Err(SyncError::Offline);
            }
            self.inner.stream(req).await
        })
    }
}

/// The items a pushed commit changes.
fn pushed_items(body: &[u8]) -> Vec<String> {
    let req = CommitPushRequest::decode(body).ok();
    let records = req.into_iter().flat_map(|r| r.records);
    records.map(|r| pr_sync::hex(&r.item_id)).collect()
}

fn emit(v: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

/// The error as `{kind, detail}`; `kind` is the variant's name.
fn err_json(e: &ClientError) -> Value {
    let detail = format!("{e:?}");
    let kind: String = detail
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    json!({"kind": kind, "detail": detail})
}

/// The tokens of an item by field, as a user sees them.
type Seen = Vec<(String, String)>;

const FIELDS: [&str; 6] = ["name", "username", "password", "notes", "uri", "tag"];

fn seen_json(s: &Seen) -> Value {
    s.iter().map(|(f, t)| json!([f, t])).collect()
}

struct Worker {
    client: Arc<RealClient>,
    store: Arc<PausingStore>,
    net: Arc<AtomicU8>,
    live: Arc<AtomicBool>,
    /// The trust states seen during syncs, until the parent asks.
    trust: Mutex<BTreeSet<String>>,
    /// Names the change while the client goes back to an old revision, so
    /// that it can say after a kill what became of it.
    restoring: PathBuf,
}

/// An item as the device shows it; `committed` is the revision the device
/// has from a commit (0: none).
fn shown_json(v: &ItemView, committed: u64, seen: &Seen) -> Value {
    json!({
        "revision": committed, "tokens": seen_json(seen), "trashed": v.summary.trashed_at.is_some(),
        "archived": v.summary.archived, "favorite": v.summary.favorite,
    })
}

/// Holds the store steady until dropped.
struct Steady<'a>(&'a PausingStore);

impl Drop for Steady<'_> {
    fn drop(&mut self) {
        self.0.steady.store(false, Ordering::SeqCst);
    }
}

fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

fn num_of(v: &Value, key: &str) -> u64 {
    v[key].as_u64().unwrap_or_default()
}

impl Worker {
    fn open(dir: &Path, seed: u64, net: &str) -> Result<Self, String> {
        let inner = SqliteStore::open(&dir.join(DB)).map_err(|e| format!("store: {e:?}"))?;
        let store = Arc::new(PausingStore {
            inner,
            steady: AtomicBool::new(false),
            pauses: seed != 0,
            rng: AtomicU64::new(seed),
            queue: tokio::sync::Mutex::new(()),
        });
        let mode = Arc::new(AtomicU8::new(net_mode(net)));
        let http = Arc::new(FaultyHttp {
            inner: HyperHttp::new(),
            mode: mode.clone(),
            rng: AtomicU64::new(seed ^ 0x5eed),
        });
        let client = Arc::new(RealClient::with_storage(
            http,
            store.clone(),
            Arc::new(FileSlots(dir.join("slots"))),
        ));
        Ok(Self {
            client,
            store,
            net: mode,
            live: Arc::new(AtomicBool::new(false)),
            trust: Mutex::default(),
            restoring: dir.join("restoring"),
        })
    }

    fn steady(&self) -> Steady<'_> {
        self.store.steady.store(true, Ordering::SeqCst);
        Steady(&self.store)
    }

    async fn list(&self, views: &[ListView]) -> ClientResult<Vec<ItemSummary>> {
        let mut out = Vec::new();
        for view in views {
            let filter = ListFilter {
                view: *view,
                ..ListFilter::default()
            };
            out.extend(self.client.vault().list(filter).await?);
        }
        // Names are tokens: an order that a repeated seed gives again.
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn seen(&self, v: &ItemView) -> ClientResult<Seen> {
        let mut out = Vec::new();
        let mut add = |field: &str, text: &str| {
            for t in tokens_in(text.as_bytes()) {
                out.push((field.to_owned(), t));
            }
        };
        add("name", &v.summary.name);
        add("notes", &v.notes);
        for u in &v.uris {
            add("uri", &u.uri);
        }
        for t in &v.summary.tags {
            add("tag", t);
        }
        for f in &v.fields {
            match &f.value {
                FieldValue::Plain { value } => add("username", value),
                FieldValue::Hidden { handle } => {
                    let s = self.client.vault().reveal(handle.clone()).await?;
                    add("password", s.expose());
                }
                FieldValue::Linked { .. } => {}
            }
        }
        out.sort();
        Ok(out)
    }

    /// The committed revision behind a view. A view with an unsent change
    /// has a number of its own from 2^52 on (ADR 0730); the history then has
    /// that change first and the committed content after it.
    async fn committed(&self, v: &ItemView) -> ClientResult<u64> {
        if v.revision < 1 << 52 {
            return Ok(v.revision);
        }
        let history = self.client.vault().history(v.summary.id.clone()).await?;
        Ok(history.get(1).map_or(0, |r| r.revision))
    }

    /// A change of an item; `None` if there was nothing to change.
    async fn act(&self, cmd: &Value) -> ClientResult<Option<Value>> {
        let vault = self.client.vault();
        let (id, pick, base) = (num_of(cmd, "id"), num_of(cmd, "pick"), num_of(cmd, "token"));
        let mut kind = str_of(cmd, "kind").to_owned();
        let steady = self.steady();
        let live = self.list(&[ListView::All, ListView::Archive]).await?;
        // A small set of items: devices meet on the same ones.
        if kind == "create" && live.len() >= num_of(cmd, "max_items") as usize {
            kind = "edit".to_owned();
        } else if kind != "create" && live.len() < 4 {
            kind = "create".to_owned();
        }
        // What is about to happen: `more` has the item as it is shown
        // (`before`) and what else the kind needs.
        let intent = |kind: &str, sets: &Seen, seen: &Seen, more: Value| {
            let mut i = json!({
                "id": id, "kind": kind, "sets": seen_json(sets), "seen": seen_json(seen),
            });
            if let (Value::Object(i), Value::Object(more)) = (&mut i, more) {
                i.extend(more);
            }
            emit(&json!({"intent": i}));
        };
        let none = Seen::new();
        if kind == "create" {
            let sets: Seen = FIELDS
                .iter()
                .zip(base..)
                .map(|(f, n)| ((*f).to_owned(), token(n)))
                .collect();
            let t = |i: usize| sets[i].1.as_str();
            let draft = ItemDraft {
                template: "login".to_owned(),
                name: t(0).to_owned(),
                fields: vec![
                    FieldDraft::new(FieldKind::Username, "Username", t(1)),
                    FieldDraft::new(FieldKind::Password, "Password", t(2)),
                ],
                uris: vec![uri(t(4))],
                tags: vec![t(5).to_owned()],
                notes: t(3).to_owned(),
                ..ItemDraft::default()
            };
            intent("create", &sets, &none, json!({}));
            let write = vault.create(draft);
            drop(steady);
            let v = write.await?;
            return Ok(Some(self.after(id, &v.summary.id).await));
        }
        let pool = match kind.as_str() {
            "restore" | "delete" => self.list(&[ListView::Trash]).await?,
            _ => live,
        };
        let hot = if pick & 1 == 0 {
            pool.len().min(4)
        } else {
            pool.len()
        };
        let Some(item) = (hot > 0).then(|| pool[(pick >> 1) as usize % hot].id.clone()) else {
            return Ok(None);
        };
        // What the change is based on is what was looked at: `reveal` writes
        // the security log and may wait there, while a sync brings a change.
        // `get` and `history` never wait.
        let (view, seen) = loop {
            let view = vault.get(item.clone()).await?;
            let seen = self.seen(&view).await?;
            match vault.get(item.clone()).await {
                Ok(v) if v.revision == view.revision => break (view, seen),
                Ok(_) => {}
                Err(ClientError::NotFound { .. }) => return Ok(None),
                Err(e) => return Err(e),
            }
        };
        let trashed = view.summary.trashed_at.is_some();
        if matches!(kind.as_str(), "restore" | "delete") && !trashed {
            // A sync took the item out of the trash after the list was read.
            return Ok(None);
        }
        let before = shown_json(&view, self.committed(&view).await?, &seen);
        let write: pr_client::ApiFuture<'_, ()> = match kind.as_str() {
            "edit" | "stale" => {
                let (steady, now, before) = if kind == "stale" {
                    // The editor stays open while a sync brings changes.
                    drop(steady);
                    let _ = self.client.sync().now().await;
                    let steady = self.steady();
                    match vault.get(item.clone()).await {
                        Ok(v) => {
                            let now = self.seen(&v).await?;
                            let before = shown_json(&v, self.committed(&v).await?, &now);
                            (steady, now, before)
                        }
                        Err(ClientError::NotFound { .. }) => return Ok(None),
                        Err(e) => return Err(e),
                    }
                } else {
                    (steady, seen.clone(), before)
                };
                let mut fields = vec![(num_of(cmd, "field") % 6) as usize];
                if num_of(cmd, "field").is_multiple_of(7) && fields[0] != 2 {
                    fields.push(2);
                }
                let sets: Seen = fields
                    .iter()
                    .zip(base..)
                    .map(|(f, n)| (FIELDS[*f].to_owned(), token(n)))
                    .collect();
                let mut draft = draft_of(&view);
                for (f, t) in &sets {
                    set(&mut draft, f, t);
                }
                let mine = |f: &String| sets.iter().any(|(g, _)| g == f);
                let replaced: Seen = seen.iter().filter(|(f, _)| mine(f)).cloned().collect();
                // The draft carries every field but the untouched password.
                let clobbers: Seen = now
                    .iter()
                    .filter(|t| !seen.contains(t) && (t.0 != "password" || mine(&t.0)))
                    .cloned()
                    .collect();
                let more = json!({"item": item.as_str(), "before": before,
                                  "clobbers": seen_json(&clobbers)});
                intent(&kind, &sets, &replaced, more);
                let write = vault.update(item.clone(), view.revision, draft);
                drop(steady);
                Box::pin(async move { write.await.map(|_| ()) })
            }
            "revision" => {
                let history = vault.history(item.clone()).await?;
                let old: Vec<u64> = history
                    .iter()
                    .filter(|r| !r.current)
                    .map(|r| r.revision)
                    .collect();
                if old.is_empty() {
                    return Ok(None);
                }
                let rev = old[(pick >> 8) as usize % old.len()];
                let more = json!({"item": item.as_str(), "before": before, "restores": rev});
                intent(&kind, &none, &seen, more);
                let _ = std::fs::write(&self.restoring, format!("{id} {}", item.as_str()));
                let write = vault.restore_revision(item.clone(), rev);
                drop(steady);
                Box::pin(async move {
                    let r = write.await.map(|_| ());
                    let _ = std::fs::remove_file(&self.restoring);
                    r
                })
            }
            other => {
                let gone = if other == "delete" { &seen } else { &none };
                let to = match other {
                    "archive" => !view.summary.archived,
                    "favorite" => !view.summary.favorite,
                    _ => false,
                };
                let more = json!({"item": item.as_str(), "before": before, "to": to});
                intent(other, &none, gone, more);
                let write = match other {
                    "trash" => vault.trash(item.clone()),
                    "restore" => vault.restore(item.clone()),
                    "delete" => vault.delete_forever(item.clone()),
                    "archive" => vault.set_archived(item.clone(), to),
                    _ => vault.set_favorite(item.clone(), to),
                };
                drop(steady);
                write
            }
        };
        match write.await {
            // The client refuses to delete for good what a sync has just
            // taken out of the trash. The refusal counts only if that is so.
            Err(ClientError::InvalidState { .. })
                if kind == "delete" && !self.in_trash(&item).await? =>
            {
                return Ok(None);
            }
            r => r?,
        }
        Ok(Some(self.after(id, &item).await))
    }

    /// After a kill during the return to an old revision: what the device
    /// shows now and whether that is an unsent change (see `committed`).
    async fn reopened(&self) -> ClientResult<()> {
        let Ok(text) = std::fs::read_to_string(&self.restoring) else {
            return Ok(());
        };
        if let Some((id, item)) = text.split_once(' ') {
            let _steady = self.steady();
            let vault = self.client.vault();
            for s in self.list(&[ListView::All, ListView::Archive]).await? {
                if s.id.as_str() == item {
                    let v = vault.get(s.id.clone()).await?;
                    let seen = self.seen(&v).await?;
                    let shown = shown_json(&v, self.committed(&v).await?, &seen);
                    emit(
                        &json!({"reopened": {"id": id.parse::<u64>().unwrap_or_default(),
                                 "item": shown, "unsent": v.revision >= 1 << 52}}),
                    );
                }
            }
        }
        let _ = std::fs::remove_file(&self.restoring);
        Ok(())
    }

    async fn in_trash(&self, item: &ItemId) -> ClientResult<bool> {
        match self.client.vault().get(item.clone()).await {
            Ok(v) => Ok(v.summary.trashed_at.is_some()),
            Err(ClientError::NotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The `done` line of a change: the item as the device shows it now.
    async fn after(&self, id: u64, item: &ItemId) -> Value {
        let _steady = self.steady();
        let now = match self.client.vault().get(item.clone()).await {
            Ok(v) => match (self.seen(&v).await, self.committed(&v).await) {
                (Ok(s), Ok(n)) => shown_json(&v, n, &s),
                _ => Value::Null,
            },
            Err(_) => Value::Null,
        };
        json!({"id": id, "item": item.as_str(), "now": now})
    }

    /// Everything the device shows, for the comparison between devices.
    async fn dump(&self) -> ClientResult<Value> {
        let _steady = self.steady();
        let mut items = Vec::new();
        let views = [ListView::All, ListView::Archive, ListView::Trash];
        for s in self.list(&views).await? {
            let v = self.client.vault().get(s.id.clone()).await?;
            let mut seen = self.seen(&v).await?;
            seen.sort();
            items.push(json!({
                "id": s.id.as_str(), "revision": v.revision, "seen": seen_json(&seen),
                "favorite": s.favorite, "archived": s.archived,
                "trashed": s.trashed_at.is_some(), "conflict": s.has_conflict,
            }));
        }
        let status = self.client.status();
        Ok(json!({"items": items, "pending": status.pending_writes,
                  "trust": format!("{:?}", status.trust)}))
    }

    async fn sync(&self) -> ClientResult<Value> {
        let mut run = self.client.sync().now();
        // A state such as `ServerBehind` lasts only while the client sends
        // what the server lacks, and the client reports no events yet.
        let r = loop {
            let r = tokio::time::timeout(Duration::from_millis(1), &mut run).await;
            if let Ok(mut seen) = self.trust.lock() {
                seen.insert(format!("{:?}", self.client.status().trust));
            }
            if let Ok(r) = r {
                break r;
            }
        };
        let pending = self.client.status().pending_writes;
        r.map(|r| json!({"pulled": r.pulled, "pushed": r.pushed, "pending": pending}))
    }

    async fn run(self: &Arc<Self>, cmd: &Value) -> ClientResult<Value> {
        let pw = || SecretString::from(PASSWORD);
        match str_of(cmd, "op") {
            "init" => {
                self.client.load().await?;
                let kit = self
                    .client
                    .onboarding()
                    .create_account(str_of(cmd, "invite"), pw(), device(str_of(cmd, "name")))
                    .await?;
                Ok(json!({"kit": kit.link.expose()}))
            }
            "join" => {
                self.client.load().await?;
                let kit = SecretString::from(str_of(cmd, "kit"));
                self.client
                    .onboarding()
                    .login_with_emergency_kit(kit, pw(), device(str_of(cmd, "name")))
                    .await?;
                Ok(json!({}))
            }
            "open" => {
                let s = self.client.load().await?;
                if s.lock == LockState::NoAccount {
                    return Err(ClientError::NoAccount);
                }
                let offline = s.connection == Connection::Offline;
                let s = self.client.unlock_with_password(pw()).await?;
                self.reopened().await?;
                Ok(json!({"pending": s.pending_writes, "offline": offline}))
            }
            "net" => {
                self.net
                    .store(net_mode(str_of(cmd, "mode")), Ordering::SeqCst);
                Ok(json!({}))
            }
            "live" => {
                let on = cmd["on"].as_bool().unwrap_or_default();
                if on && !self.live.swap(on, Ordering::SeqCst) {
                    let me = self.clone();
                    tokio::spawn(async move { me.watch().await });
                }
                self.live.store(on, Ordering::SeqCst);
                Ok(json!({}))
            }
            "act" => {
                let sync = cmd["racing_sync_ms"].as_u64().map(|ms| {
                    let me = self.clone();
                    let task = tokio::spawn(async move { me.sync().await });
                    (task, Duration::from_millis(ms))
                });
                if let Some((_, wait)) = &sync {
                    tokio::time::sleep(*wait).await;
                }
                let done = self.act(cmd).await;
                // The change is acknowledged now, whatever the sync does.
                let done = done?.unwrap_or_else(|| json!({"noop": true}));
                if let Some((task, _)) = sync {
                    emit(&json!({"done": done}));
                    return match task.await {
                        Ok(Ok(v)) => Ok(json!({"noop": true, "sync": v})),
                        Ok(Err(e)) => Err(e),
                        Err(e) => Err(ClientError::Internal {
                            detail: format!("sync task: {e}"),
                        }),
                    };
                }
                Ok(done)
            }
            "sync" => self.sync().await,
            // The person who confirms after a restore that no device is
            // missing (SCR-20). `done`: the phase is over.
            "confirm" => {
                let sync = self.client.sync();
                if let Some(p) = sync.restore_phase().await? {
                    if p.devices.iter().any(|d| d.missing) {
                        return Ok(json!({"done": false}));
                    }
                    sync.finish_restore(p.head_seq, Vec::new()).await?;
                }
                Ok(json!({"done": true}))
            }
            "dump" => self.dump().await,
            "trust" => {
                let seen = self.trust.lock().map(|mut t| std::mem::take(&mut *t));
                Ok(json!({"seen": seen.unwrap_or_default()}))
            }
            other => Err(ClientError::InvalidInput {
                argument: format!("op {other}"),
                reason: pr_client::InvalidReason::Malformed,
            }),
        }
    }

    /// The live sync of a running app (`watch_once` in a loop).
    async fn watch(&self) {
        while self.live.load(Ordering::SeqCst) {
            if let Err(e) = self.client.watch_once().await {
                emit(&json!({"live_err": err_json(&e)}));
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

fn net_mode(name: &str) -> u8 {
    match name {
        "off" => NET_OFF,
        "flaky" => NET_FLAKY,
        "lose-push" => NET_LOSE_PUSH,
        "no-push" => NET_NO_PUSH,
        _ => NET_ON,
    }
}

fn uri(t: &str) -> UriView {
    UriView {
        uri: format!("https://{t}.example"),
        match_mode: MatchMode::Host,
    }
}

/// The draft an editor starts from (as `passreach edit` builds it).
fn draft_of(v: &ItemView) -> ItemDraft {
    ItemDraft {
        template: v.summary.template.clone(),
        name: v.summary.name.clone(),
        fields: v
            .fields
            .iter()
            .map(|f| FieldDraft {
                field_id: Some(f.field_id.clone()),
                kind: f.kind.clone(),
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: match &f.value {
                    FieldValue::Plain { value } => {
                        FieldInput::Set(SecretString::from(value.as_str()))
                    }
                    _ => FieldInput::Keep,
                },
            })
            .collect(),
        uris: v.uris.clone(),
        tags: v.summary.tags.clone(),
        notes: v.notes.clone(),
        favorite: v.summary.favorite,
        reprompt: v.summary.reprompt,
        sigil_override: None,
    }
}

fn set(d: &mut ItemDraft, field: &str, t: &str) {
    match field {
        "name" => d.name = t.to_owned(),
        "notes" => d.notes = t.to_owned(),
        "uri" => d.uris = vec![uri(t)],
        "tag" => d.tags = vec![t.to_owned()],
        _ => {
            let kind = if field == "username" {
                FieldKind::Username
            } else {
                FieldKind::Password
            };
            for f in d.fields.iter_mut().filter(|f| f.kind == kind) {
                f.value = FieldInput::Set(SecretString::from(t));
            }
        }
    }
}

/// `pr-soak client --dir D [--seed N] [--net MODE]`: runs until stdin ends.
pub fn main(dir: &Path, seed: u64, net: &str) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
        // The parent is gone: end at once, whatever is under way.
        std::process::exit(0);
    });
    rt.block_on(async {
        let w = Arc::new(Worker::open(dir, seed, net)?);
        while let Some(line) = rx.recv().await {
            let cmd: Value = serde_json::from_str(&line).map_err(|e| format!("command: {e}"))?;
            let done = match w.run(&cmd).await {
                Ok(v) => json!({"done": v, "last": true}),
                Err(e) => json!({"error": err_json(&e), "last": true}),
            };
            emit(&done);
        }
        Ok(())
    })
}
