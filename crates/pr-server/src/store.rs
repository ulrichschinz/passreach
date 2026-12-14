// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! SQLite storage of `passreachd`: the server key seed and the state
//! snapshot (one row, replaced atomically after every changing request).

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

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
        let conn = Connection::open(&path).map_err(e)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 snapshot BLOB NOT NULL,
                 saved_at INTEGER NOT NULL
             );",
        )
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

    /// Stores the wrapped seed and removes any unwrapped one, in one
    /// transaction: either both happen or neither (ADR 0694).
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
        tx.execute("DELETE FROM meta WHERE key = 'server_sig_seed'", [])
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
}
