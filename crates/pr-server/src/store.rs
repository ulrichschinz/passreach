// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SQLite storage of `passreachd`: the server key seed and the state
//! snapshot (one row, replaced atomically after every changing request).

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

/// `PRAGMA application_id` of a `passreachd` database: "PRsv".
const APPLICATION_ID: i32 = 0x5052_7376;

/// `PRAGMA user_version`: the schema version this code writes and reads.
pub const SCHEMA_VERSION: i32 = 1;

/// One schema migration: version `i` to `i + 1`, `i` its index (ADR 0699).
type Migration = fn(&Transaction<'_>) -> rusqlite::Result<()>;

/// The ordered migrations; only ever appended, never changed
/// (CONTRIBUTING.md, "Persisted formats").
const MIGRATIONS: &[Migration] = &[migrate_0_to_1];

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

/// Refuses foreign and newer databases without changing them, then runs
/// every pending migration and the new version in ONE immediate
/// transaction: a failure leaves the file at its old version (fail closed).
fn migrate(conn: &mut Connection) -> Result<(), String> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(e)?;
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

/// The database of one data directory.
pub struct Store {
    conn: Mutex<Connection>,
}

fn e(err: rusqlite::Error) -> String {
    format!("sqlite: {err}")
}

impl Store {
    /// Opens (and creates) `dir/passreachd.sqlite3`.
    pub fn open(dir: &Path) -> Result<Store, String> {
        std::fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let path = dir.join("passreachd.sqlite3");
        let mut conn = Connection::open(&path).map_err(e)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        // Check and migrate first: a refused file stays byte for byte as it
        // was (switching to WAL would already rewrite its header).
        conn.execute_batch("PRAGMA synchronous = FULL;")
            .map_err(e)?;
        migrate(&mut conn)?;
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(e)?;
        Ok(Store {
            conn: Mutex::new(conn),
        })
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
        // Overwrite the freed pages of the removed plaintext seed.
        conn.pragma_update(None, "secure_delete", true).map_err(e)?;
        let tx = conn.transaction().map_err(e)?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('server_sig_seed_wrapped', ?1)",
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

#[cfg(test)]
mod tests {
    use super::Store;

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
