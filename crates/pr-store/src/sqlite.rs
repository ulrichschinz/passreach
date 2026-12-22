// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The native store: one SQLite file per account (ADR 0641).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Statement, TransactionBehavior, params,
};

use crate::{BoxFuture, Entries, Guard, Store, StoreError, StoreOp, Table, prefix_end};

/// `PRAGMA application_id` of a PassReach store: "PRst".
const APPLICATION_ID: i32 = 0x5052_7374;

/// `PRAGMA user_version`: the schema version this code writes and reads.
const SCHEMA_VERSION: i32 = 2;

/// How long a write waits for another process holding the write lock (the
/// CLI agent and a CLI command may open the same file).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The local store of one account in a SQLite file (ADR 0641).
///
/// - Every [`Store::commit`] is one SQLite transaction in WAL mode with
///   `synchronous = FULL`: when it returns, the writes are on disk; a crash
///   before that leaves none of them.
/// - The file is created owner-only (`0600`, directories `0700`) and
///   deleted content is overwritten (`secure_delete`).
/// - A file that is not a PassReach store, or one written by a newer
///   version, is refused and left untouched.
///
/// The futures do their work synchronously when polled (SQLite blocks);
/// a caller on a multi-threaded async runtime runs the store on a blocking
/// thread if that matters to it.
#[derive(Debug)]
pub struct SqliteStore {
    conn: Mutex<Connection>,
    #[cfg(feature = "fault-injection")]
    abort_after: Mutex<Option<usize>>,
}

impl SqliteStore {
    /// The file of an account below the platform data directory:
    /// `<data_dir>/<account_id as 32 lowercase hex digits>/store.db`
    /// (`08` §10: `~/.local/share/passreach/<account>/store.db`).
    pub fn account_path(data_dir: &Path, account_id: &[u8; 16]) -> PathBuf {
        let hex: String = account_id.iter().map(|b| format!("{b:02x}")).collect();
        data_dir.join(hex).join("store.db")
    }

    /// Opens the store of an account at [`SqliteStore::account_path`]. The
    /// account directory belongs to PassReach: it is created owner-only
    /// (`0700`), and an existing one with wider permissions is narrowed.
    ///
    /// # Errors
    /// As [`SqliteStore::open`].
    pub fn open_account(data_dir: &Path, account_id: &[u8; 16]) -> Result<Self, StoreError> {
        let path = Self::account_path(data_dir, account_id);
        if let Some(dir) = path.parent() {
            create_private_dirs(dir)?;
            #[cfg(unix)]
            narrow_permissions(dir, 0o700)?;
        }
        Self::open(&path)
    }

    /// Opens the store at `path`, creating the file (owner-only) and
    /// missing parent directories (`0700`) if needed. Existing directories
    /// are left as they are; [`SqliteStore::open_account`] narrows the
    /// account directory.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] if the file is not a SQLite database or is
    /// a damaged PassReach store; [`StoreError::Other`] if it belongs to
    /// something else or to a newer version of PassReach, or on an I/O
    /// error. A refused file is left as it was, its permissions included.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            create_private_dirs(dir)?;
        }
        create_file_if_missing(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn = Connection::open_with_flags(path, flags).map_err(|e| map_err("open", &e))?;
        conn.busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| map_err("open", &e))?;
        // Before anything changes the file: is it ours, and can we read it?
        check_header(&conn)?;
        // Ours: narrow wider permissions of the file and of side files left
        // by an earlier run. SQLite gives new `-wal`/`-shm` files the mode
        // of the database file.
        #[cfg(unix)]
        for suffix in ["", "-wal", "-shm"] {
            let mut side = path.as_os_str().to_owned();
            side.push(suffix);
            let side = PathBuf::from(side);
            if suffix.is_empty() || side.exists() {
                narrow_permissions(&side, 0o600)?;
            }
        }
        configure(&conn)?;
        migrate(&mut conn)?;
        Ok(SqliteStore {
            conn: Mutex::new(conn),
            #[cfg(feature = "fault-injection")]
            abort_after: Mutex::new(None),
        })
    }

    /// Kill tests only (ADR 0643): the next [`Store::commit`] aborts the
    /// process after write step `step`. Step 0 is "transaction begun",
    /// step `i` in `1..=n` is "op `i` of `n` written", step `n + 1` is
    /// "transaction committed, not yet returned".
    #[cfg(feature = "fault-injection")]
    pub fn abort_after_write_step(&self, step: usize) {
        *self
            .abort_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(step);
    }

    #[cfg(feature = "fault-injection")]
    fn write_step(&self, step: usize) {
        if *self
            .abort_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            == Some(step)
        {
            std::process::abort();
        }
    }

    #[cfg(not(feature = "fault-injection"))]
    fn write_step(&self, _step: usize) {}

    /// Kill tests only (ADR 0643): limits SQLite's page cache to `pages`
    /// pages, so a large commit spills uncommitted pages into the WAL
    /// before it commits, and an abort leaves them there.
    ///
    /// # Errors
    /// [`StoreError::Other`] if SQLite refuses the setting.
    #[cfg(feature = "fault-injection")]
    pub fn limit_page_cache(&self, pages: u32) -> Result<(), StoreError> {
        self.lock()
            .pragma_update(None, "cache_size", pages)
            .map_err(|e| map_err("configure", &e))
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get_now(&self, table: Table, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self.lock();
        let sql = format!("SELECT v FROM {} WHERE k = ?1", table.name());
        conn.query_row(&sql, params![key], |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(|e| map_err("get", &e))
    }

    fn scan_now(&self, table: Table, prefix: &[u8]) -> Result<Entries, StoreError> {
        let conn = self.lock();
        let t = table.name();
        let rows = match prefix_end(prefix) {
            Some(end) => {
                let sql = format!("SELECT k, v FROM {t} WHERE k >= ?1 AND k < ?2 ORDER BY k");
                collect_rows(&conn, &sql, params![prefix, end])
            }
            None => {
                let sql = format!("SELECT k, v FROM {t} WHERE k >= ?1 ORDER BY k");
                collect_rows(&conn, &sql, params![prefix])
            }
        };
        rows.map_err(|e| map_err("scan", &e))
    }

    /// One immediate transaction; `false` if the guard does not hold.
    fn commit_now(&self, guard: Option<&Guard>, ops: &[StoreOp]) -> Result<bool, StoreError> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| map_err("begin", &e))?;
        if let Some(g) = guard {
            // The write lock is held: no other process can change it now.
            let sql = format!("SELECT v FROM {} WHERE k = ?1", g.table.name());
            let found = tx
                .query_row(&sql, params![g.key], |row| row.get::<_, Vec<u8>>(0))
                .optional()
                .map_err(|e| map_err("guard", &e))?;
            if found != g.value {
                return Ok(false);
            }
        }
        self.write_step(0);
        {
            // One prepared statement per table and kind, made on first use.
            let mut puts: [Option<Statement<'_>>; 6] = Default::default();
            let mut deletes: [Option<Statement<'_>>; 6] = Default::default();
            for (i, op) in ops.iter().enumerate() {
                let result = match op {
                    StoreOp::Put { table, key, value } => statement(
                        &tx,
                        &mut puts,
                        *table,
                        "INSERT OR REPLACE INTO {} (k, v) VALUES (?1, ?2)",
                    )
                    .and_then(|s| s.execute(params![key, value])),
                    StoreOp::Delete { table, key } => {
                        statement(&tx, &mut deletes, *table, "DELETE FROM {} WHERE k = ?1")
                            .and_then(|s| s.execute(params![key]))
                    }
                };
                // On error the transaction rolls back when `tx` is dropped.
                result.map_err(|e| map_err("write", &e))?;
                self.write_step(i + 1);
            }
        }
        tx.commit().map_err(|e| map_err("commit", &e))?;
        self.write_step(ops.len() + 1);
        Ok(true)
    }
}

impl Store for SqliteStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let key = key.to_vec();
        Box::pin(async move { self.get_now(table, &key) })
    }

    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        let prefix = prefix.to_vec();
        Box::pin(async move { self.scan_now(table, &prefix) })
    }

    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move { self.commit_now(None, &ops).map(|_| ()) })
    }

    fn commit_if(
        &self,
        guard: Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move { self.commit_now(Some(&guard), &ops) })
    }
}

/// The statement for `table` from `cache`, prepared from `template` (with
/// `{}` for the table name) on first use.
fn statement<'c, 's>(
    conn: &'c Connection,
    cache: &'s mut [Option<Statement<'c>>; 6],
    table: Table,
    template: &str,
) -> rusqlite::Result<&'s mut Statement<'c>> {
    let slot = &mut cache[table as usize];
    if slot.is_none() {
        *slot = Some(conn.prepare(&template.replace("{}", table.name()))?);
    }
    slot.as_mut().ok_or(rusqlite::Error::InvalidQuery)
}

fn collect_rows(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<Entries> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

fn io_err(what: &str, e: &std::io::Error) -> StoreError {
    StoreError::other(format!("open: {what}: {:?}", e.kind()))
}

/// Creates missing directories owner-only; existing ones stay as they are.
fn create_private_dirs(dir: &Path) -> Result<(), StoreError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .map_err(|e| io_err("create directory", &e))
}

/// Creates the file owner-only if it is missing; an existing file is not
/// touched (it may belong to something else, which `check_header` finds).
fn create_file_if_missing(path: &Path) -> Result<(), StoreError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(io_err("create file", &e)),
    }
}

/// Clears the permission bits of `path` outside `allowed`.
#[cfg(unix)]
fn narrow_permissions(path: &Path, allowed: u32) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| io_err("stat", &e))?
        .permissions()
        .mode();
    if mode & 0o777 & !allowed != 0 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & allowed))
            .map_err(|e| io_err("chmod", &e))?;
    }
    Ok(())
}

/// Refuses files that are not PassReach stores, come from a newer version
/// or miss a table, without writing to them.
fn check_header(conn: &Connection) -> Result<(), StoreError> {
    let read = |pragma: &str| -> Result<i32, StoreError> {
        conn.pragma_query_value(None, pragma, |row| row.get(0))
            .map_err(|e| map_err("open", &e))
    };
    let app = read("application_id")?;
    let version = read("user_version")?;
    if app != 0 && app != APPLICATION_ID {
        return Err(StoreError::other("open: the file is not a PassReach store"));
    }
    if app == 0 {
        // A new file is empty; an old database of something else is not.
        let objects: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
            .map_err(|e| map_err("open", &e))?;
        if objects != 0 || version != 0 {
            return Err(StoreError::other("open: the file is not a PassReach store"));
        }
    }
    if version > SCHEMA_VERSION {
        return Err(StoreError::other(format!(
            "open: store schema {version} is newer than this version of PassReach ({SCHEMA_VERSION})"
        )));
    }
    if app == APPLICATION_ID && version == SCHEMA_VERSION {
        // An older version is checked by its migrations instead.
        // `migrate_0_to_1` sets the id, the version and the tables in one
        // transaction: a PassReach store without all of them is damaged.
        if version < 1 {
            return Err(StoreError::corrupt("open: store schema version missing"));
        }
        for table in Table::ALL {
            let present: bool = conn
                .query_row(
                    "SELECT count(*) = 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1",
                    [table.name()],
                    |row| row.get(0),
                )
                .map_err(|e| map_err("open", &e))?;
            if !present {
                return Err(StoreError::corrupt(format!(
                    "open: table {} is missing",
                    table.name()
                )));
            }
        }
    }
    Ok(())
}

fn configure(conn: &Connection) -> Result<(), StoreError> {
    let set = |name: &str, value: &str| {
        conn.pragma_update(None, name, value)
            .map_err(|e| map_err("configure", &e))
    };
    // Durability: a returned commit is on disk (FULL syncs the WAL on every
    // commit); atomicity comes from the WAL itself.
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
        .map_err(|e| map_err("configure", &e))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::other(format!("configure: journal mode {mode}")));
    }
    set("synchronous", "FULL")?;
    // On Apple platforms fsync does not reach the platter; F_FULLFSYNC does.
    // No effect elsewhere.
    set("fullfsync", "ON")?;
    set("checkpoint_fullfsync", "ON")?;
    // Overwrite deleted content instead of leaving it in free pages.
    set("secure_delete", "ON")?;
    // The schema is ours alone; no functions with side effects in it.
    set("trusted_schema", "OFF")?;
    // Detect damaged pages early instead of returning garbage.
    set("cell_size_check", "ON")?;
    Ok(())
}

/// One schema migration: moves a store from version `i` to `i + 1`, where
/// `i` is its index in [`MIGRATIONS`] (ADR 0699).
type Migration = fn(&rusqlite::Transaction<'_>) -> Result<(), StoreError>;

/// The ordered schema migrations. `MIGRATIONS[i]` lifts version `i` to
/// `i + 1`; the last one ends at [`SCHEMA_VERSION`]. Migrations are only
/// ever appended, never changed: a store written by any released version
/// must still open (CONTRIBUTING.md, "Persisted formats").
const MIGRATIONS: &[Migration] = &[migrate_0_to_1, migrate_1_to_2];

// The list and the version constant move together.
const _: () = assert!(MIGRATIONS.len() == SCHEMA_VERSION as usize);

/// Version 1: one key-value table per [`Table`] and the application id.
fn migrate_0_to_1(tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    for table in Table::ALL {
        let sql = format!(
            "CREATE TABLE {} (k BLOB PRIMARY KEY NOT NULL, v BLOB NOT NULL) STRICT",
            table.name()
        );
        tx.execute(&sql, [])
            .map_err(|e| map_err("migrate 0->1", &e))?;
    }
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|e| map_err("migrate 0->1", &e))
}

/// Version 2: the rows of the outbox have a new format (ADR 0720). The
/// tables stay as they are; the client converts old rows at the next unlock,
/// because only then it has the keys. The new number keeps an older version
/// of PassReach, which would delete rows it does not know, out of the file.
fn migrate_1_to_2(_tx: &rusqlite::Transaction<'_>) -> Result<(), StoreError> {
    Ok(())
}

/// Brings the store to [`SCHEMA_VERSION`] at open: every pending migration
/// and the new `user_version` in ONE immediate transaction, so a crash or a
/// failed step leaves the file at its old version, untouched (fail closed).
fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| map_err("migrate", &e))?;
    // Read again under the write lock: another process may have migrated.
    let version: i32 = tx
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| map_err("migrate", &e))?;
    let from = usize::try_from(version)
        .map_err(|_| StoreError::corrupt("migrate: negative schema version"))?;
    if from > MIGRATIONS.len() {
        return Err(StoreError::other(format!(
            "open: store schema {version} is newer than this version of PassReach ({SCHEMA_VERSION})"
        )));
    }
    if from == MIGRATIONS.len() {
        return Ok(());
    }
    for step in &MIGRATIONS[from..] {
        step(&tx)?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(|e| map_err("migrate", &e))?;
    tx.commit().map_err(|e| map_err("migrate", &e))?;
    Ok(())
}

/// Maps a SQLite error without copying its message: only the operation and
/// the result code, so no key or value can reach a log.
fn map_err(op: &str, err: &rusqlite::Error) -> StoreError {
    match err.sqlite_error_code() {
        Some(ErrorCode::DiskFull) => StoreError::Full,
        Some(code @ (ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)) => {
            StoreError::corrupt(format!("{op}: {code:?}"))
        }
        Some(code) => StoreError::other(format!("{op}: {code:?}")),
        None => match err {
            rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::FromSqlConversionFailure(..) => {
                StoreError::corrupt(format!("{op}: unexpected value type"))
            }
            _ => StoreError::other(format!("{op}: driver error")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: core::future::Future>(f: F) -> F::Output {
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        let mut f = core::pin::pin!(f);
        loop {
            if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    fn temp(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pr-store-unit-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn full_disk_maps_to_full_and_leaves_nothing() {
        let dir = temp("full");
        let store = SqliteStore::open(&dir.join("s.db")).unwrap();
        block_on(store.commit(vec![StoreOp::Put {
            table: Table::Meta,
            key: b"before".to_vec(),
            value: vec![1],
        }]))
        .unwrap();
        // Limit the file to its current size plus a little.
        {
            let conn = store.lock();
            let pages: i64 = conn
                .pragma_query_value(None, "page_count", |r| r.get(0))
                .unwrap();
            conn.pragma_update(None, "max_page_count", pages + 2)
                .unwrap();
        }
        let ops = (0u32..200)
            .map(|i| StoreOp::Put {
                table: Table::Blobs,
                key: i.to_be_bytes().to_vec(),
                value: vec![7; 4096],
            })
            .collect();
        assert_eq!(block_on(store.commit(ops)), Err(StoreError::Full));
        assert!(block_on(store.scan(Table::Blobs, &[])).unwrap().is_empty());
        assert!(
            block_on(store.get(Table::Meta, b"before"))
                .unwrap()
                .is_some()
        );
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The connection settings ADR 0641 rests durability, contention and
    /// confidentiality on; read back from the store's own connection
    /// (they are per connection, so a second connection would not see
    /// them).
    #[test]
    fn connection_settings_are_in_effect() {
        let dir = temp("pragmas");
        let store = SqliteStore::open(&dir.join("s.db")).unwrap();
        {
            let conn = store.lock();
            let int = |name: &str| -> i64 {
                conn.pragma_query_value(None, name, |r| r.get(0))
                    .unwrap_or_else(|e| panic!("{name}: {e}"))
            };
            assert_eq!(int("synchronous"), 2, "synchronous = FULL");
            assert_eq!(int("fullfsync"), 1, "fullfsync");
            assert_eq!(int("checkpoint_fullfsync"), 1, "checkpoint_fullfsync");
            assert_eq!(int("secure_delete"), 1, "secure_delete");
            assert_eq!(int("trusted_schema"), 0, "trusted_schema");
            assert_eq!(int("cell_size_check"), 1, "cell_size_check");
            assert_eq!(int("busy_timeout"), 5000, "busy_timeout in ms");
            let mode: String = conn
                .pragma_query_value(None, "journal_mode", |r| r.get(0))
                .unwrap();
            assert_eq!(mode, "wal");
        }
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn errors_name_only_the_operation_and_code() {
        let err = rusqlite::Error::InvalidParameterName("secret".into());
        assert_eq!(map_err("get", &err), StoreError::other("get: driver error"));
        let err = rusqlite::Error::InvalidColumnType(0, "v".into(), rusqlite::types::Type::Text);
        assert_eq!(
            map_err("get", &err),
            StoreError::corrupt("get: unexpected value type")
        );
    }

    #[test]
    fn wrong_value_type_is_corrupt() {
        let dir = temp("type");
        let store = SqliteStore::open(&dir.join("s.db")).unwrap();
        // STRICT tables refuse wrong types on write, so a wrong type can
        // only come from outside; simulate one by rebuilding the table.
        store
            .lock()
            .execute_batch(
                "DROP TABLE meta; CREATE TABLE meta (k BLOB PRIMARY KEY, v ANY) STRICT;
                 INSERT INTO meta VALUES (x'01', 42);",
            )
            .unwrap();
        let err = block_on(store.get(Table::Meta, &[1])).unwrap_err();
        assert!(matches!(err, StoreError::Corrupt { .. }), "{err:?}");
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
