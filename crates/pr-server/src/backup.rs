// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Encrypted server backups (H-3, ADR 0688).
//!
//! `passreachd backup-key --out KEYFILE` writes a fresh 32-byte random key
//! (hex, mode 0600, never overwritten). `passreachd backup --data DIR --key
//! KEYFILE --out FILE` takes a consistent snapshot of the running server's
//! database (`VACUUM INTO`, safe while `passreachd` runs) and seals it with
//! the pr-crypto AEAD under that key. `passreachd restore --from FILE --key
//! KEYFILE --data DIR` opens it, checks it (AEAD, SQLite integrity, server
//! identity) and only then puts it in place; it refuses a data directory
//! that already holds a database.
//!
//! File: `MAGIC (8) || server_id (32) || commit (32) || nonce (24) || ct`.
//! AAD: CBOR `[0, "local-sealed", server_id, "server-backup"]` (a
//! server-local file, never on the wire): `ServerSealHeader` of
//! `spec/cddl/50-local.cddl` (ADR 0688, registered with SCR-12).

use std::io::Write;
use std::path::{Path, PathBuf};

use pr_crypto::{COMMIT_LEN, NONCE_LEN, SymmetricKey, aead_open, aead_seal};

/// File magic, version 1.
pub const MAGIC: &[u8; 8] = b"PRDBAK1\0";
/// File name of the database in a data directory.
pub const DB_NAME: &str = "passreachd.sqlite3";
const PURPOSE: &str = "server-backup";

/// AAD for a backup of the server `server_id`.
fn aad(server_id: &[u8; 32]) -> Vec<u8> {
    let mut a = Vec::with_capacity(64);
    a.push(0x84); // array(4)
    a.push(0x00); // suite 0
    a.push(0x60 + 12);
    a.extend_from_slice(b"local-sealed");
    a.extend_from_slice(&[0x58, 0x20]);
    a.extend_from_slice(server_id);
    a.push(0x60 + 13);
    a.extend_from_slice(PURPOSE.as_bytes());
    a
}

/// Creates `path` exclusively with mode 0600.
fn create_private(path: &Path) -> Result<std::fs::File, String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes `bytes` to `path` atomically (temp file in the same directory,
/// fsync, rename); never overwrites an existing `path`.
fn write_new_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} exists; not overwritten", path.display()));
    }
    let tmp = tmp_beside(path);
    let res = (|| {
        let mut f = create_private(&tmp)?;
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn tmp_beside(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".tmp-{}", std::process::id()));
    path.with_file_name(name)
}

/// Generates a new backup key file.
pub fn keygen(out: &Path) -> Result<(), String> {
    let key = SymmetricKey::generate().map_err(|e| format!("random: {e:?}"))?;
    let mut text = zeroize::Zeroizing::new(String::with_capacity(65));
    for b in key.as_bytes() {
        text.push_str(&format!("{b:02x}"));
    }
    text.push('\n');
    write_new_atomic(out, text.as_bytes())
}

/// Reads a key file written by [`keygen`].
pub fn read_key(path: &Path) -> Result<SymmetricKey, String> {
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
    );
    let t = text.trim();
    if t.len() != 64 {
        return Err(format!("{}: not a backup key file", path.display()));
    }
    let mut k = zeroize::Zeroizing::new([0u8; 32]);
    for (i, slot) in k.iter_mut().enumerate() {
        let pair = t.get(2 * i..2 * i + 2).unwrap_or("");
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("{}: not a backup key file", path.display()))?;
    }
    Ok(SymmetricKey::from_bytes(&k))
}

/// Takes a consistent snapshot of `data/passreachd.sqlite3` and returns its
/// bytes. The temporary copy lives in `data` (same protection as the live
/// database) and is removed before returning.
fn snapshot(data: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let db = data.join(DB_NAME);
    if !db.exists() {
        return Err(format!("{}: no database", db.display()));
    }
    let conn = rusqlite::Connection::open_with_flags(
        &db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("sqlite: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(|e| format!("sqlite: {e}"))?;
    let tmp = data.join(format!(".backup-{}.sqlite3", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    drop(create_private(&tmp)?); // empty, 0600: VACUUM INTO accepts it
    let res = (|| {
        let target = tmp
            .to_str()
            .ok_or_else(|| "data path is not UTF-8".to_owned())?;
        conn.execute("VACUUM INTO ?1", [target])
            .map_err(|e| format!("sqlite VACUUM INTO: {e}"))?;
        std::fs::read(&tmp)
            .map(zeroize::Zeroizing::new)
            .map_err(|e| format!("{}: {e}", tmp.display()))
    })();
    let _ = std::fs::remove_file(&tmp);
    res
}

/// Server id stored in a database file.
pub fn server_id_of(db: &Path, seed_key: Option<&SymmetricKey>) -> Result<[u8; 32], String> {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| format!("sqlite: {e}"))?;
    let ok: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|e| format!("sqlite: {e}"))?;
    if ok != "ok" {
        return Err(format!("database integrity check failed: {ok}"));
    }
    let row = |k: &str| -> Result<Option<Vec<u8>>, String> {
        match conn.query_row("SELECT value FROM meta WHERE key = ?1", [k], |r| r.get(0)) {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(format!("sqlite: {e}")),
        }
    };
    // A wrapped seed (ADR 0694) takes precedence, as in `server_key`.
    let seed: Vec<u8> = match (row("server_sig_seed_wrapped")?, seed_key) {
        (Some(w), Some(k)) => crate::seedwrap::unwrap(k, &w)?.expose().to_vec(),
        (Some(_), None) => {
            return Err(
                "the server key in this database is wrapped: pass --seed-key FILE".to_owned(),
            );
        }
        (None, _) => {
            row("server_sig_seed")?.ok_or_else(|| "no server key in the database".to_owned())?
        }
    };
    let seed = zeroize::Zeroizing::new(seed);
    let seed: [u8; pr_crypto::SIGNING_SEED_LEN] = seed
        .as_slice()
        .try_into()
        .map_err(|_| "stored server key has the wrong length".to_owned())?;
    let key =
        pr_crypto::SigningKey::from_seed_bytes(&seed).map_err(|e| format!("server key: {e:?}"))?;
    Ok(pr_crypto::h(key.verifying_key().as_bytes()))
}

/// `passreachd backup`: returns the server id of the saved server.
pub fn backup(
    data: &Path,
    key: &SymmetricKey,
    out: &Path,
    seed_key: Option<&SymmetricKey>,
) -> Result<[u8; 32], String> {
    let plain = snapshot(data)?;
    // Check the copy before sealing it: a broken snapshot is no backup.
    let check = data.join(format!(".backup-check-{}.sqlite3", std::process::id()));
    let _ = std::fs::remove_file(&check);
    let res = (|| {
        create_private(&check)?
            .write_all(&plain)
            .map_err(|e| format!("{}: {e}", check.display()))?;
        server_id_of(&check, seed_key)
    })();
    let _ = std::fs::remove_file(&check);
    let server_id = res?;
    let sealed = aead_seal(key, &aad(&server_id), &plain).map_err(|e| format!("seal: {e:?}"))?;
    let mut file = Vec::with_capacity(8 + 32 + COMMIT_LEN + NONCE_LEN + sealed.ct.len());
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&server_id);
    file.extend_from_slice(&sealed.commit);
    file.extend_from_slice(&sealed.nonce);
    file.extend_from_slice(&sealed.ct);
    write_new_atomic(out, &file)?;
    Ok(server_id)
}

/// `passreachd restore`: returns the server id of the restored server.
pub fn restore(
    from: &Path,
    key: &SymmetricKey,
    data: &Path,
    seed_key: Option<&SymmetricKey>,
) -> Result<[u8; 32], String> {
    let file = std::fs::read(from).map_err(|e| format!("{}: {e}", from.display()))?;
    let head = 8 + 32 + COMMIT_LEN + NONCE_LEN;
    if file.len() < head || file.get(..8) != Some(MAGIC.as_slice()) {
        return Err(format!("{}: not a passreachd backup", from.display()));
    }
    let bad = || format!("{}: malformed backup", from.display());
    let server_id: [u8; 32] = file
        .get(8..40)
        .ok_or_else(bad)?
        .try_into()
        .map_err(|_| bad())?;
    let commit: [u8; COMMIT_LEN] = file
        .get(40..40 + COMMIT_LEN)
        .ok_or_else(bad)?
        .try_into()
        .map_err(|_| bad())?;
    let nonce: [u8; NONCE_LEN] = file
        .get(40 + COMMIT_LEN..head)
        .ok_or_else(bad)?
        .try_into()
        .map_err(|_| bad())?;
    let ct = file.get(head..).ok_or_else(bad)?;
    let plain = aead_open(key, &aad(&server_id), &commit, &nonce, ct)
        .map_err(|_| "backup does not open: wrong key or damaged file".to_owned())?;

    std::fs::create_dir_all(data).map_err(|e| format!("{}: {e}", data.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", data.display()))?;
    }
    let db = data.join(DB_NAME);
    for p in [
        db.clone(),
        data.join(format!("{DB_NAME}-wal")),
        data.join(format!("{DB_NAME}-shm")),
    ] {
        if p.exists() {
            return Err(format!(
                "{} exists; restore only into an empty data directory",
                p.display()
            ));
        }
    }
    let tmp = tmp_beside(&db);
    let res = (|| {
        let mut f = create_private(&tmp)?;
        f.write_all(plain.expose())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        drop(f);
        let restored = server_id_of(&tmp, seed_key)?;
        if restored != server_id {
            return Err("backup header and database name different servers".to_owned());
        }
        std::fs::rename(&tmp, &db).map_err(|e| format!("{}: {e}", db.display()))
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map(|()| server_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("passreachd-bk-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn aad_is_the_registered_header() {
        assert!(pr_crypto::aad_has_registered_prefix(&aad(&[7; 32])));
        let want = pr_format::ServerSealHeader {
            scope: [7; 32],
            purpose: pr_format::ServerSealPurpose::ServerBackup,
        };
        assert_eq!(aad(&[7; 32]), pr_format::Wire::encode(&want).unwrap());
    }

    #[test]
    fn key_file_round_trip_and_no_overwrite() {
        let d = dir("key");
        std::fs::create_dir_all(&d).unwrap();
        let k = d.join("k");
        keygen(&k).unwrap();
        assert!(keygen(&k).is_err());
        let a = read_key(&k).unwrap();
        assert_eq!(a.as_bytes().len(), 32);
        std::fs::write(d.join("bad"), "zz").unwrap();
        assert!(read_key(&d.join("bad")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
