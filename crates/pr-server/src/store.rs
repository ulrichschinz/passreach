// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SQLite storage of `passreachd`: the server key seed and the state
//! snapshot (one row, replaced atomically after every changing request).

use std::io::Write as _;
use std::path::Path;
use std::sync::Mutex;

use pr_mock_server::domain::{convert_snapshot, has_account_before_scr22, restored};
use pr_mock_server::util::log_line;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

/// `PRAGMA application_id` of a `passreachd` database: "PRsv".
const APPLICATION_ID: i32 = 0x5052_7376;

/// `PRAGMA user_version`: the schema version this code writes and reads.
pub const SCHEMA_VERSION: i32 = 3;

/// One schema migration: version `i` to `i + 1`, `i` its index (ADR 0699).
type Migration = fn(&Transaction<'_>) -> rusqlite::Result<()>;

/// The ordered migrations; only ever appended, never changed
/// (CONTRIBUTING.md, "Persisted formats").
const MIGRATIONS: &[Migration] = &[migrate_0_to_1, migrate_1_to_2, migrate_2_to_3];

const _: () = assert!(MIGRATIONS.len() == SCHEMA_VERSION as usize);

/// Version 1: the alpha tables (which alpha databases at version 0 already
/// have, hence `IF NOT EXISTS`) plus the application id.
fn migrate_0_to_1(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS state (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             snapshot BLOB NOT NULL,
             saved_at INTEGER NOT NULL
         );",
    )?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)
}

/// Version 2 (C-12): completed attachment blobs (client-sealed
/// ciphertext; the server never sees a key).
fn migrate_1_to_2(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute_batch(
        "CREATE TABLE blobs (
             id BLOB PRIMARY KEY CHECK (length(id) = 16),
             account BLOB NOT NULL CHECK (length(account) = 16),
             vault BLOB NOT NULL CHECK (length(vault) = 16),
             size INTEGER NOT NULL,
             data BLOB NOT NULL,
             stored_at INTEGER NOT NULL
         );
         CREATE INDEX blobs_account ON blobs (account);",
    )
}

/// Version 3 (ADR 0737): the state snapshot in its version 2, which holds
/// hashes instead of invitation tokens and of the last rekey request. A
/// snapshot that does not convert stays as it is; the server refuses it
/// when it loads the state.
fn migrate_2_to_3(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let old: Option<Vec<u8>> = tx
        .query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| r.get(0))
        .optional()?;
    if let Some(new) = old.as_deref().and_then(convert_snapshot) {
        tx.execute("UPDATE state SET snapshot = ?1 WHERE id = 1", params![new])?;
    }
    Ok(())
}

/// The schema version of the database (an index into [`MIGRATIONS`]);
/// refuses a foreign or newer one. Changes nothing.
fn version_of(tx: &Connection) -> Result<usize, String> {
    let app: i32 = tx
        .pragma_query_value(None, "application_id", |r| r.get(0))
        .map_err(e)?;
    let version: i32 = tx
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(e)?;
    if app != 0 && app != APPLICATION_ID {
        return Err("the database is not a passreachd database".into());
    }
    if app == 0 {
        // Version 0: a new file, or an alpha database (meta/state only).
        let foreign: i64 = tx
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name NOT IN \
                 ('meta', 'state', 'sqlite_autoindex_meta_1')",
                [],
                |r| r.get(0),
            )
            .map_err(e)?;
        if foreign != 0 || version != 0 {
            return Err("the database is not a passreachd database".into());
        }
    }
    let from = usize::try_from(version).map_err(|_| "negative schema version".to_string())?;
    if from > MIGRATIONS.len() {
        return Err(format!(
            "database schema {version} is newer than this passreachd ({SCHEMA_VERSION})"
        ));
    }
    Ok(from)
}

/// Why a database with an account of the old format is refused (ADR 0804).
const OLD_ACCOUNT: &str = "the database holds an account made by a test version of PassReach \
    before SCR-22. This version cannot use such an account and has changed nothing. Start the \
    version that made it, export the items on a device, then set up this version with an empty \
    data directory, create a new account and import the items";

/// Refuses a database that holds an account of the old format. Changes
/// nothing.
pub fn refuse_old_accounts(conn: &Connection) -> Result<(), String> {
    let tables: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name = 'state'",
            [],
            |r| r.get(0),
        )
        .map_err(e)?;
    if tables == 0 {
        return Ok(());
    }
    let snap: Option<Vec<u8>> = conn
        .query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(e)?;
    if snap.as_deref().is_some_and(has_account_before_scr22) {
        return Err(OLD_ACCOUNT.to_owned());
    }
    Ok(())
}

/// Refuses foreign and newer databases without changing them, then runs
/// every pending migration and the new version in ONE immediate
/// transaction: a failure leaves the file at its old version (fail closed).
fn migrate(conn: &mut Connection) -> Result<(), String> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(e)?;
    let from = version_of(&tx)?;
    if from == MIGRATIONS.len() {
        return Ok(());
    }
    for step in &MIGRATIONS[from..] {
        step(&tx).map_err(e)?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(e)?;
    tx.commit().map_err(e)
}

/// `meta` key of a database that came back from a backup and was not opened
/// since (ADR 0765).
const RESTORED: &str = "restored";

/// `meta` key in the copy a backup is made of: when that was (Unix seconds,
/// 8 bytes, big-endian; ADR 0775).
const BACKUP_AT: &str = "backup-at";

/// Notes in the database copy `file` that a backup of it is made now.
pub fn mark_backup(file: &Path) -> Result<(), String> {
    let conn = Connection::open(file).map_err(e)?;
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
        params![
            BACKUP_AT,
            &pr_mock_server::util::unix_now().to_be_bytes()[..]
        ],
    )
    .map_err(e)?;
    conn.close().map_err(|(_, err)| e(err))
}

/// When the backup this database came from was made, if it says so.
pub fn backup_time(conn: &Connection) -> Result<Option<u64>, String> {
    let v: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![BACKUP_AT],
            |r| r.get(0),
        )
        .optional()
        .map_err(e)?;
    Ok(v.and_then(|v| v.try_into().ok()).map(u64::from_be_bytes))
}

/// Marks a database file as restored from a backup: the next
/// [`Store::open`] puts its accounts into the restore phase. Not done here,
/// because the file may still be of an older release.
///
/// Refuses one with an account of the old format, so that a restore names the
/// reason and not only the next start.
pub fn mark_restored(file: &Path) -> Result<(), String> {
    let conn = Connection::open(file).map_err(e)?;
    refuse_old_accounts(&conn)?;
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, X'01')",
        params![RESTORED],
    )
    .map_err(e)?;
    conn.close().map_err(|(_, err)| e(err))
}

/// Whether [`mark_restored`] is still to be acted on.
pub fn is_marked_restored(conn: &Connection) -> Result<bool, String> {
    conn.query_row(
        "SELECT count(*) FROM meta WHERE key = ?1",
        params![RESTORED],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .map_err(e)
}

/// Acts on [`mark_restored`] and removes the mark, in one transaction. A
/// state that does not load stays as it is; the server refuses it itself.
fn begin_restoring(conn: &mut Connection) -> Result<(), String> {
    if !is_marked_restored(conn)? {
        return Ok(());
    }
    let backup_at = backup_time(conn)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(e)?;
    let old: Option<Vec<u8>> = tx
        .query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(e)?;
    if let Some(old) = old {
        let Some(new) = restored(&old, pr_mock_server::util::unix_now(), backup_at) else {
            return Ok(());
        };
        tx.execute("UPDATE state SET snapshot = ?1 WHERE id = 1", params![new])
            .map_err(e)?;
    }
    tx.execute("DELETE FROM meta WHERE key = ?1", params![RESTORED])
        .map_err(e)?;
    tx.commit().map_err(e)
}

/// The copy that is made of a database before it is migrated to the current
/// schema (ADR 0737).
pub fn copy_name() -> String {
    format!("{COPY_PREFIX}{SCHEMA_VERSION}.sqlite3")
}

const COPY_PREFIX: &str = "passreachd-before-v";

/// How long the copy from before a migration is kept.
pub const COPY_KEEP: std::time::Duration = std::time::Duration::from_secs(14 * 86_400);

/// Every copy from before a migration in `dir`, with its age.
pub fn copies(dir: &Path) -> Vec<(std::path::PathBuf, std::time::Duration)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|f| f.file_name().to_string_lossy().starts_with(COPY_PREFIX))
        .map(|f| {
            let age = f
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .unwrap_or_default();
            (f.path(), age)
        })
        .collect()
}

/// Deletes the copies older than [`COPY_KEEP`].
pub fn drop_old_copies(dir: &Path) {
    for (path, age) in copies(dir) {
        if age > COPY_KEEP {
            log_line(&match std::fs::remove_file(&path) {
                Ok(()) => format!("passreachd: deleted the old copy {}", path.display()),
                Err(err) => format!("passreachd: {}: {err}", path.display()),
            });
        }
    }
}

/// Copies the database beside itself before a migration changes it.
fn copy_before_migration(conn: &Connection, dir: &Path) -> Result<(), String> {
    let tables: i64 = conn
        .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
        .map_err(e)?;
    let to = dir.join(copy_name());
    if tables == 0 {
        return Ok(());
    }
    // An existing copy is replaced: this database is still unmigrated, so it
    // is the state to keep, and the copy may be of one that was put aside.
    // A copy that was cut off is worth nothing.
    for (path, _) in copies(dir) {
        if path.to_string_lossy().contains(".tmp-") {
            let _ = std::fs::remove_file(path);
        }
    }
    let tmp = crate::backup::tmp_beside(&to);
    let res = crate::backup::vacuum_into(conn, &tmp).and_then(|()| {
        std::fs::rename(&tmp, &to)
            .and_then(|()| crate::backup::sync_dir(dir))
            .map_err(|err| format!("{}: {err}", to.display()))
    });
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map_err(|err| format!("no copy before the migration, so nothing was migrated: {err}"))?;
    // Not `eprintln!`, which panics if nobody reads it (ADR 0825).
    let _ = writeln!(
        std::io::stderr(),
        "passreachd: migrating the database; the old one stays at {} for {} days",
        to.display(),
        COPY_KEEP.as_secs() / 86_400
    );
    Ok(())
}

/// The database of one data directory.
pub struct Store {
    conn: Mutex<Connection>,
}

fn e(err: rusqlite::Error) -> String {
    format!("sqlite: {err}")
}

impl Store {
    /// Creates the data directory if it is missing, closed to others.
    pub fn create_dir(dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    /// Opens (and creates) `dir/passreachd.sqlite3` and migrates it. The
    /// caller holds the data directory lock ([`crate::lock`]).
    pub fn open(dir: &Path) -> Result<Store, String> {
        Store::create_dir(dir)?;
        let path = dir.join("passreachd.sqlite3");
        let mut conn = Connection::open(&path).map_err(e)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        // Check and migrate first: a refused file stays byte for byte as it
        // was (switching to WAL would already rewrite its header).
        // secure_delete: freed pages are zeroed, whatever freed them.
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;")
            .map_err(e)?;
        let migrating = version_of(&conn)? < MIGRATIONS.len();
        refuse_old_accounts(&conn)?;
        if migrating {
            copy_before_migration(&conn, dir)?;
            migrate(&mut conn)?;
        }
        begin_restoring(&mut conn)?;
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(e)?;
        let store = Store {
            conn: Mutex::new(conn),
        };
        if migrating && let Err(err) = store.compact() {
            // Tidying only: the migration itself is done.
            let _ = writeln!(std::io::stderr(), "passreachd: after the migration: {err}");
        }
        Ok(store)
    }

    /// Opens an existing database of the current schema without changing
    /// anything; safe beside a running server.
    pub fn open_read_only(dir: &Path) -> Result<Store, String> {
        let conn = Connection::open_with_flags(
            dir.join("passreachd.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(e)?;
        conn.busy_timeout(std::time::Duration::from_secs(10))
            .map_err(e)?;
        if version_of(&conn)? < MIGRATIONS.len() {
            return Err(
                "the database is of an older release; start passreachd of this release once"
                    .to_owned(),
            );
        }
        Ok(Store {
            conn: Mutex::new(conn),
        })
    }

    /// Rewrites the database without free pages and empties the write-ahead
    /// log, so that neither still holds deleted data.
    pub fn compact(&self) -> Result<(), String> {
        let conn = self.conn();
        conn.execute_batch("VACUUM;").map_err(e)?;
        let busy: i64 = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
            .map_err(e)?;
        if busy == 0 {
            Ok(())
        } else {
            Err("the write-ahead log is in use and was not emptied".to_owned())
        }
    }

    /// Whether this data directory belongs to contract tests
    /// (`--test-control`); such a server accepts placeholder signatures.
    pub fn is_test_data(&self) -> Result<bool, String> {
        self.conn()
            .query_row(
                "SELECT count(*) FROM meta WHERE key = 'test_control'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .map_err(e)
    }

    /// Marks this data directory as one of contract tests, for good.
    pub fn mark_test_data(&self) -> Result<(), String> {
        self.conn()
            .execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('test_control', X'01')",
                [],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The stored server signing seed.
    pub fn server_seed(&self) -> Result<Option<Vec<u8>>, String> {
        self.conn()
            .query_row(
                "SELECT value FROM meta WHERE key = 'server_sig_seed'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)
    }

    /// Stores the server signing seed.
    pub fn set_server_seed(&self, seed: &[u8]) -> Result<(), String> {
        self.conn()
            .execute(
                "INSERT INTO meta (key, value) VALUES ('server_sig_seed', ?1)",
                params![seed],
            )
            .map(|_| ())
            .map_err(e)
    }

    /// The wrapped server signing seed (`commit ‖ nonce ‖ ct`, ADR 0694).
    pub fn server_seed_wrapped(&self) -> Result<Option<Vec<u8>>, String> {
        self.conn()
            .query_row(
                "SELECT value FROM meta WHERE key = 'server_sig_seed_wrapped'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)
    }

    /// Stores the wrapped seed and replaces any unwrapped one with a
    /// one-byte tombstone, in one transaction: either both happen or
    /// neither (ADR 0694). The tombstone makes an older passreachd, which
    /// knows only the plaintext row, fail closed ("wrong length") instead of
    /// silently generating a new server identity (h4b review).
    pub fn set_server_seed_wrapped(&self, wrapped: &[u8]) -> Result<(), String> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(e)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('server_sig_seed_wrapped', ?1)",
            params![wrapped],
        )
        .map_err(e)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('server_sig_seed', X'00')",
            [],
        )
        .map_err(e)?;
        tx.commit().map_err(e)
    }

    /// The stored state snapshot.
    pub fn load_snapshot(&self) -> Result<Option<Vec<u8>>, String> {
        self.conn()
            .query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| r.get(0))
            .optional()
            .map_err(e)
    }

    /// Removes the stored blobs of `account` and stores `snap` (the state
    /// without the account) in one transaction. Returns the number of
    /// removed blobs. [`Store::compact`] then clears what earlier versions
    /// left in free pages.
    pub fn delete_account(&self, account: &[u8; 16], snap: &[u8]) -> Result<usize, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(e)?;
        let n = tx
            .execute(
                "DELETE FROM blobs WHERE account = ?1",
                params![&account[..]],
            )
            .map_err(e)?;
        tx.execute(
            "INSERT OR REPLACE INTO state (id, snapshot, saved_at) VALUES (1, ?1, ?2)",
            params![snap, i64::try_from(now).unwrap_or(i64::MAX)],
        )
        .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(n)
    }

    /// Copies the server key rows (`meta`) and the blobs of `account` into
    /// the fresh store `to` (account export). Returns the number of blobs.
    pub fn copy_account_to(&self, to: &Store, account: &[u8; 16]) -> Result<usize, String> {
        let src = self.conn();
        let mut dst = to.conn();
        let tx = dst.transaction().map_err(e)?;
        {
            let mut q = src
                .prepare("SELECT key, value FROM meta WHERE key LIKE 'server_%'")
                .map_err(e)?;
            let rows = q
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .map_err(e)?;
            for row in rows {
                let (k, v) = row.map_err(e)?;
                let v = zeroize::Zeroizing::new(v);
                tx.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
                    params![k, &v[..]],
                )
                .map_err(e)?;
            }
        }
        let mut n = 0;
        {
            let mut q = src
                .prepare(
                    "SELECT id, account, vault, size, data, stored_at FROM blobs WHERE account = ?1",
                )
                .map_err(e)?;
            let mut rows = q.query(params![&account[..]]).map_err(e)?;
            while let Some(r) = rows.next().map_err(e)? {
                tx.execute(
                    "INSERT INTO blobs (id, account, vault, size, data, stored_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        r.get::<_, Vec<u8>>(0).map_err(e)?,
                        r.get::<_, Vec<u8>>(1).map_err(e)?,
                        r.get::<_, Vec<u8>>(2).map_err(e)?,
                        r.get::<_, i64>(3).map_err(e)?,
                        r.get::<_, Vec<u8>>(4).map_err(e)?,
                        r.get::<_, i64>(5).map_err(e)?
                    ],
                )
                .map_err(e)?;
                n += 1;
            }
        }
        tx.commit().map_err(e)?;
        Ok(n)
    }

    /// Replaces the state snapshot.
    pub fn save_snapshot(&self, snap: &[u8]) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.conn()
            .execute(
                "INSERT OR REPLACE INTO state (id, snapshot, saved_at) VALUES (1, ?1, ?2)",
                params![snap, i64::try_from(now).unwrap_or(i64::MAX)],
            )
            .map(|_| ())
            .map_err(e)
    }
}

/// The state as [`pr_mock_server::StateStore`]: durable once SQLite has
/// committed (WAL, `synchronous = FULL`).
#[derive(Clone)]
pub struct SqliteState(pub std::sync::Arc<Store>);

impl std::fmt::Debug for SqliteState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqliteState")
    }
}

impl pr_mock_server::StateStore for SqliteState {
    fn save(&self, snapshot: &[u8]) -> Result<(), String> {
        self.0.save_snapshot(snapshot)
    }
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.0.load_snapshot()
    }
}

/// Completed blobs in the `blobs` table (C-12).
#[derive(Clone)]
pub struct SqliteBlobs(pub std::sync::Arc<Store>);

impl std::fmt::Debug for SqliteBlobs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqliteBlobs")
    }
}

impl pr_mock_server::domain::BlobStore for SqliteBlobs {
    fn put(
        &self,
        blob: &[u8; 16],
        account: &[u8; 16],
        vault: &[u8; 16],
        data: &[u8],
    ) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.0
            .conn()
            .execute(
                "INSERT OR IGNORE INTO blobs (id, account, vault, size, data, stored_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    &blob[..],
                    &account[..],
                    &vault[..],
                    i64::try_from(data.len()).unwrap_or(i64::MAX),
                    data,
                    i64::try_from(now).unwrap_or(i64::MAX)
                ],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn meta(&self, blob: &[u8; 16]) -> Option<([u8; 16], [u8; 16], u64)> {
        self.0
            .conn()
            .query_row(
                "SELECT account, vault, size FROM blobs WHERE id = ?1",
                params![&blob[..]],
                |r| {
                    let a: Vec<u8> = r.get(0)?;
                    let v: Vec<u8> = r.get(1)?;
                    let n: i64 = r.get(2)?;
                    Ok((a, v, n))
                },
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|(a, v, n)| {
                Some((
                    a.try_into().ok()?,
                    v.try_into().ok()?,
                    u64::try_from(n).ok()?,
                ))
            })
    }

    fn get(&self, blob: &[u8; 16]) -> Option<Vec<u8>> {
        self.0
            .conn()
            .query_row(
                "SELECT data FROM blobs WHERE id = ?1",
                params![&blob[..]],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn used(&self, account: &[u8; 16]) -> u64 {
        self.0
            .conn()
            .query_row(
                "SELECT coalesce(sum(size), 0) FROM blobs WHERE account = ?1",
                params![&account[..]],
                |r| r.get::<_, i64>(0),
            )
            .ok()
            .and_then(|n| u64::try_from(n).ok())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::Store;

    #[test]
    fn blobs_survive_a_reopen() {
        use pr_mock_server::domain::BlobStore as _;
        let dir = std::env::temp_dir().join(format!("passreachd-blobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let b = super::SqliteBlobs(std::sync::Arc::new(Store::open(&dir).unwrap()));
            b.put(&[1; 16], &[2; 16], &[3; 16], &[9; 600]).unwrap();
            b.put(&[4; 16], &[2; 16], &[3; 16], &[8; 700]).unwrap();
        }
        let b = super::SqliteBlobs(std::sync::Arc::new(Store::open(&dir).unwrap()));
        assert_eq!(b.meta(&[1; 16]), Some(([2; 16], [3; 16], 600)));
        assert_eq!(b.get(&[1; 16]).unwrap(), vec![9; 600]);
        assert_eq!(b.used(&[2; 16]), 1300);
        assert_eq!(b.used(&[5; 16]), 0);
        assert!(b.meta(&[7; 16]).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What durability and deletion rest on: a commit waits for the disk
    /// (ADR 0735) and freed pages are overwritten (ADR 0737). Killing a
    /// process shows neither.
    #[test]
    fn an_open_store_syncs_fully_and_overwrites_freed_pages() {
        let dir = std::env::temp_dir().join(format!("passreachd-pragma-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // A new database, then an existing one.
        for _ in 0..2 {
            let s = Store::open(&dir).unwrap();
            let pragma = |name: &str| -> String {
                s.conn()
                    .query_row(
                        &format!("SELECT CAST({name} AS TEXT) FROM pragma_{name}"),
                        [],
                        |r| r.get(0),
                    )
                    .unwrap()
            };
            assert_eq!(pragma("synchronous"), "2", "FULL");
            assert_eq!(pragma("secure_delete"), "1");
            assert_eq!(pragma("journal_mode"), "wal");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_trip() {
        let dir = std::env::temp_dir().join(format!("passreachd-store-{}", std::process::id()));
        let s = Store::open(&dir).unwrap();
        assert!(s.load_snapshot().unwrap().is_none());
        s.save_snapshot(b"abc").unwrap();
        s.save_snapshot(b"def").unwrap();
        assert_eq!(s.load_snapshot().unwrap().unwrap(), b"def");
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.load_snapshot().unwrap().unwrap(), b"def");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fixture_dir(name: &str, fixture: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("passreachd-mig-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixture);
        std::fs::copy(src, dir.join("passreachd.sqlite3")).unwrap();
        dir
    }

    /// `fixtures/passreachd-v0-alpha.sqlite3`: written by the alpha
    /// (`main` 1ec85c57, schema without version) with seed "seed" and
    /// snapshot "snap". It must open, migrate and keep both.
    #[test]
    fn alpha_v0_fixture_migrates_and_keeps_data() {
        let dir = fixture_dir("v0", "passreachd-v0-alpha.sqlite3");
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.server_seed().unwrap().unwrap(), b"seed");
        assert_eq!(s.load_snapshot().unwrap().unwrap(), b"snap");
        let v: i32 = s
            .conn()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, super::SCHEMA_VERSION);
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.load_snapshot().unwrap().unwrap(), b"snap");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `fixtures/passreachd-v1.sqlite3`: written by schema version 1.
    #[test]
    fn v1_fixture_opens() {
        let dir = fixture_dir("v1", "passreachd-v1.sqlite3");
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.server_seed().unwrap().unwrap(), b"seed");
        assert_eq!(s.load_snapshot().unwrap().unwrap(), b"snap");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The copy from before a migration goes after its time, not earlier,
    /// and a new database needs none.
    #[test]
    fn the_copy_from_before_a_migration_is_made_and_dropped() {
        let dir = fixture_dir("copy", "passreachd-v1.sqlite3");
        drop(Store::open(&dir).unwrap());
        let copy = dir.join(super::copy_name());
        assert!(copy.exists());
        super::drop_old_copies(&dir);
        assert!(copy.exists());
        let old = std::time::SystemTime::now() - 2 * super::COPY_KEEP;
        std::fs::File::options()
            .write(true)
            .open(&copy)
            .unwrap()
            .set_modified(old)
            .unwrap();
        super::drop_old_copies(&dir);
        assert!(!copy.exists());
        drop(Store::open(&dir).unwrap());
        assert!(!copy.exists(), "nothing left to migrate");
        let _ = std::fs::remove_dir_all(&dir);
        drop(Store::open(&dir).unwrap());
        assert!(!copy.exists(), "a new database");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn newer_and_foreign_databases_are_refused_untouched() {
        for (name, sql) in [
            ("newer", "PRAGMA user_version = 99;"),
            ("foreign", "PRAGMA application_id = 7;"),
            ("other", "CREATE TABLE stuff (x);"),
        ] {
            let dir = fixture_dir(name, "passreachd-v0-alpha.sqlite3");
            let path = dir.join("passreachd.sqlite3");
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(sql)
                .unwrap();
            let before = std::fs::read(&path).unwrap();
            assert!(Store::open(&dir).is_err(), "{name}");
            assert_eq!(std::fs::read(&path).unwrap(), before, "{name}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Writes the v1 fixture; only while version 1 is current:
    /// `cargo test -p pr-server -- --ignored regenerate_v1_fixture`.
    #[test]
    #[ignore = "writes the committed fixture; only for schema version 1"]
    fn regenerate_v1_fixture() {
        let dir = std::env::temp_dir().join(format!("passreachd-gen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = Store::open(&dir).unwrap();
        s.set_server_seed(b"seed").unwrap();
        s.save_snapshot(b"snap").unwrap();
        s.conn()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
            .unwrap();
        drop(s);
        std::fs::copy(
            dir.join("passreachd.sqlite3"),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/passreachd-v1.sqlite3"),
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
