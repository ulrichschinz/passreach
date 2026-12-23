// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Encrypted server backups (H-3, ADR 0688, ADR 0736).
//!
//! `passreachd backup-key --out KEYFILE` writes a fresh 32-byte random key
//! (hex, mode 0600, never overwritten). `passreachd backup --data DIR --key
//! KEYFILE --out FILE` takes a consistent snapshot of the running server's
//! database (`VACUUM INTO`, safe while `passreachd` runs) and seals it in
//! chunks with the pr-crypto AEAD under that key. `passreachd restore --from
//! FILE --key KEYFILE --data DIR` opens it, checks it (AEAD, SQLite
//! integrity, server identity) and only then puts it in place, in a data
//! directory that is missing or empty.
//!
//! File: `MAGIC (8) || server_id (32) || backup_id (16) || chunk ...`, each
//! chunk `commit (32) || nonce (24) || ct`, holding [`CHUNK`] bytes of the
//! database except the last one. AAD of a chunk: CBOR `[0, "server-backup",
//! server_id, backup_id, index, final]` (`ServerBackupChunkHeader`,
//! SCR-13), so chunks cannot be moved, left out, mixed between backups or
//! cut off at the end.
//!
//! Version 1 (one seal, at most 64 MiB) can still be restored: `MAGIC_V1 (8)
//! || server_id (32) || commit (32) || nonce (24) || ct`, AAD
//! `[0, "local-sealed", server_id, "server-backup"]` (`ServerSealHeader`,
//! SCR-12).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use pr_crypto::{COMMIT_LEN, NONCE_LEN, SecretBytes, SymmetricKey, aead_open, aead_seal};
use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::util::log_line;

use crate::lock;

/// File magic, version 2.
pub const MAGIC: &[u8; 8] = b"PRDBAK2\0";
/// File magic, version 1 (read only).
pub const MAGIC_V1: &[u8; 8] = b"PRDBAK1\0";
/// Bytes of the database in every chunk but the last.
pub const CHUNK: usize = 4 << 20;
/// What a chunk is longer than its content: commitment, nonce and tag.
const CHUNK_EXTRA: usize = COMMIT_LEN + NONCE_LEN + 16;
/// Name prefixes of the plaintext scratch files of a backup or an export in
/// the data directory; they belong to the holder of the backup lock.
pub const SCRATCH: [&str; 2] = [".backup-", ".export-"];
/// File name of the database in a data directory.
pub const DB_NAME: &str = "passreachd.sqlite3";
const PURPOSE: &str = "server-backup";

/// AAD of one chunk of a version 2 backup.
fn chunk_aad(server_id: &[u8; 32], backup_id: &[u8; 16], index: u64, last: bool) -> Vec<u8> {
    encode(&Value::Array(vec![
        Value::Uint(pr_crypto::SUITE_ID),
        Value::text("server-backup"),
        Value::bytes(server_id),
        Value::bytes(backup_id),
        Value::Uint(index),
        Value::Bool(last),
    ]))
}

/// AAD of a version 1 backup of the server `server_id`.
fn aad_v1(server_id: &[u8; 32]) -> Vec<u8> {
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
        rename_durably(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Makes a rename, creation or deletion in `dir` durable.
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn rename_durably(from: &Path, to: &Path) -> Result<(), String> {
    let dir = match to.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    std::fs::rename(from, to)
        .and_then(|()| sync_dir(dir))
        .map_err(|e| format!("{}: {e}", to.display()))
}

/// Deletes the [`SCRATCH`] files in `data`; the caller holds the backup lock.
pub fn remove_scratch(data: &Path) {
    let Ok(entries) = std::fs::read_dir(data) else {
        return;
    };
    for f in entries.flatten() {
        let name = f.file_name();
        let name = name.to_string_lossy();
        if SCRATCH.iter().any(|p| name.starts_with(p)) {
            let path = f.path();
            let gone = if f.file_type().is_ok_and(|t| t.is_dir()) {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            if let Err(e) = gone {
                log_line(&format!("{}: not deleted: {e}", path.display()));
            }
        }
    }
}

const TMP: &str = ".tmp-";

pub(crate) fn tmp_beside(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!("{TMP}{}", std::process::id()));
    path.with_file_name(name)
}

/// Whether `file` has the name of an unfinished backup (`<name>.tmp-<pid>`).
/// It starts like a backup but was never completed.
pub fn is_partial(file: &Path) -> bool {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    name.rsplit_once(TMP)
        .is_some_and(|(_, pid)| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

/// Deletes the unfinished backups of the server `server_id` beside `out`.
/// The caller holds the backup lock of that server, so none is being written.
fn remove_partial(out: &Path, server_id: &[u8; 32]) {
    let dir = match out.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let ours = |path: &Path| {
        let mut head = [0u8; 40];
        std::fs::File::open(path)
            .and_then(|mut f| f.read_exact(&mut head))
            .is_ok()
            && head.starts_with(MAGIC)
            && head.ends_with(server_id)
    };
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = f.path();
        if is_partial(&path)
            && f.file_type().is_ok_and(|t| t.is_file())
            && ours(&path)
            && let Err(e) = std::fs::remove_file(&path)
        {
            log_line(&format!("{}: not deleted: {e}", path.display()));
        }
    }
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

/// Writes a consistent copy of the database `conn` to the new file `to`
/// (mode 0600) and makes it durable.
pub(crate) fn vacuum_into(conn: &rusqlite::Connection, to: &Path) -> Result<(), String> {
    let _ = std::fs::remove_file(to);
    // Empty and private: VACUUM INTO accepts it.
    let file = create_private(to)?;
    let target = to
        .to_str()
        .ok_or_else(|| "data path is not UTF-8".to_owned())?;
    conn.execute("VACUUM INTO ?1", [target])
        .map_err(|e| format!("sqlite VACUUM INTO: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("{}: {e}", to.display()))
}

/// Takes a consistent copy of `data/passreachd.sqlite3` as `to`.
fn snapshot(data: &Path, to: &Path) -> Result<(), String> {
    let conn = rusqlite::Connection::open_with_flags(
        data.join(DB_NAME),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("sqlite: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(|e| format!("sqlite: {e}"))?;
    vacuum_into(&conn, to)?;
    crate::store::mark_backup(to)
}

/// Reads until `buf` is full or the input ends; returns the bytes read.
fn fill(from: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while let Some(rest) = buf.get_mut(n..).filter(|r| !r.is_empty()) {
        match from.read(rest) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Content, index and whether it is the last one.
type Piece = (zeroize::Zeroizing<Vec<u8>>, u64, bool);

/// Splits an input into pieces of a fixed size and says which is the last.
struct Pieces<R> {
    from: R,
    next: zeroize::Zeroizing<Vec<u8>>,
    size: usize,
    index: u64,
}

impl<R: Read> Pieces<R> {
    fn new(from: R, size: usize) -> std::io::Result<Self> {
        let mut p = Pieces {
            from,
            next: zeroize::Zeroizing::new(Vec::new()),
            size,
            index: 0,
        };
        p.next = p.read()?;
        Ok(p)
    }

    fn read(&mut self) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut buf = zeroize::Zeroizing::new(vec![0u8; self.size]);
        let n = fill(&mut self.from, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// The next piece, its index and whether it is the last; `None` after it.
    fn next(&mut self) -> std::io::Result<Option<Piece>> {
        if self.next.is_empty() {
            return Ok(None);
        }
        let after = self.read()?;
        let piece = std::mem::replace(&mut self.next, after);
        let index = self.index;
        self.index += 1;
        Ok(Some((piece, index, self.next.is_empty())))
    }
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
    let db = data.join(DB_NAME);
    if !db.exists() {
        return Err(format!("{}: no database", db.display()));
    }
    if out.exists() {
        return Err(format!("{} exists; not overwritten", out.display()));
    }
    let _lock = lock::acquire_backup(data)?;
    remove_scratch(data);
    // The copy lives in `data`: same protection as the live database.
    let copy = data.join(format!("{}{}.sqlite3", SCRATCH[0], std::process::id()));
    let tmp = tmp_beside(out);
    let res = (|| {
        snapshot(data, &copy)?;
        // Check the copy before sealing it: a broken snapshot is no backup.
        let server_id = server_id_of(&copy, seed_key)?;
        remove_partial(out, &server_id);
        seal_file(&copy, &server_id, key, &tmp)?;
        rename_durably(&tmp, out)?;
        Ok(server_id)
    })();
    let _ = std::fs::remove_file(&copy);
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Seals the database file `from` as the new version 2 backup `to`.
fn seal_file(
    from: &Path,
    server_id: &[u8; 32],
    key: &SymmetricKey,
    to: &Path,
) -> Result<(), String> {
    let read_err = |e| format!("{}: {e}", from.display());
    let write_err = |e| format!("{}: {e}", to.display());
    let mut backup_id = [0u8; 16];
    pr_crypto::random_bytes(&mut backup_id).map_err(|e| format!("random: {e:?}"))?;
    let mut out = create_private(to)?;
    out.write_all(MAGIC).map_err(write_err)?;
    out.write_all(server_id).map_err(write_err)?;
    out.write_all(&backup_id).map_err(write_err)?;
    let input = std::fs::File::open(from).map_err(read_err)?;
    let mut pieces = Pieces::new(input, CHUNK).map_err(read_err)?;
    while let Some((plain, index, last)) = pieces.next().map_err(read_err)? {
        let sealed = aead_seal(key, &chunk_aad(server_id, &backup_id, index, last), &plain)
            .map_err(|e| format!("seal: {e:?}"))?;
        for part in [&sealed.commit[..], &sealed.nonce[..], &sealed.ct[..]] {
            out.write_all(part).map_err(write_err)?;
        }
    }
    out.sync_all().map_err(write_err)
}

/// Whether `file` starts like a backup of any version.
pub fn is_backup(file: &Path) -> bool {
    let mut magic = [0u8; 8];
    std::fs::File::open(file)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && (&magic == MAGIC || &magic == MAGIC_V1)
}

/// An opened backup whose first chunk was authentic.
struct Opened {
    server_id: [u8; 32],
    first: SecretBytes,
    /// Version 2: what follows the first chunk.
    rest: Option<(Pieces<std::fs::File>, [u8; 16])>,
}

const DAMAGED: &str = "backup does not open: wrong key, or a damaged or incomplete file";

fn open_chunk(key: &SymmetricKey, aad: &[u8], sealed: &[u8]) -> Result<SecretBytes, String> {
    let parts = sealed
        .split_at_checked(COMMIT_LEN)
        .and_then(|(c, rest)| rest.split_at_checked(NONCE_LEN).map(|(n, ct)| (c, n, ct)));
    let (commit, nonce, ct) = parts.ok_or(DAMAGED)?;
    aead_open(key, aad, commit, nonce, ct).map_err(|_| DAMAGED.to_owned())
}

fn open_backup(from: &Path, key: &SymmetricKey) -> Result<Opened, String> {
    let read_err = |e| format!("{}: {e}", from.display());
    let foreign = |_| format!("{}: not a passreachd backup", from.display());
    let mut file = std::fs::File::open(from).map_err(read_err)?;
    let mut magic = [0u8; 8];
    let mut server_id = [0u8; 32];
    file.read_exact(&mut magic).map_err(foreign)?;
    file.read_exact(&mut server_id).map_err(foreign)?;
    if &magic == MAGIC_V1 {
        let mut sealed = Vec::new();
        file.read_to_end(&mut sealed).map_err(read_err)?;
        return Ok(Opened {
            first: open_chunk(key, &aad_v1(&server_id), &sealed)?,
            server_id,
            rest: None,
        });
    }
    if &magic != MAGIC {
        return Err(format!("{}: not a passreachd backup", from.display()));
    }
    let mut backup_id = [0u8; 16];
    file.read_exact(&mut backup_id).map_err(foreign)?;
    let mut pieces = Pieces::new(file, CHUNK + CHUNK_EXTRA).map_err(read_err)?;
    let (sealed, index, last) = pieces.next().map_err(read_err)?.ok_or(DAMAGED)?;
    let aad = chunk_aad(&server_id, &backup_id, index, last);
    Ok(Opened {
        first: open_chunk(key, &aad, &sealed)?,
        server_id,
        rest: Some((pieces, backup_id)),
    })
}

/// Refuses a restore target that holds anything but the lock files.
fn check_target(data: &Path) -> Result<(), String> {
    let entries = match std::fs::read_dir(data) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        entries => entries.map_err(|e| format!("{}: {e}", data.display()))?,
    };
    for f in entries {
        let name = f
            .map_err(|e| format!("{}: {e}", data.display()))?
            .file_name();
        if name != lock::LOCK_NAME && name != lock::BACKUP_LOCK_NAME {
            return Err(format!(
                "{} is not empty ({} exists); restore only into an empty data directory",
                data.display(),
                name.to_string_lossy()
            ));
        }
    }
    Ok(())
}

/// `passreachd restore`: returns the server id of the restored server.
/// Nothing is created before the key has opened the start of the backup, and
/// on an error everything created is removed again.
pub fn restore(
    from: &Path,
    key: &SymmetricKey,
    data: &Path,
    seed_key: Option<&SymmetricKey>,
) -> Result<[u8; 32], String> {
    check_target(data)?;
    let opened = open_backup(from, key)?;
    let created = !data.exists();
    let had_lock = data.join(lock::LOCK_NAME).exists();
    if created {
        crate::store::Store::create_dir(data)?;
    }
    let res = lock::acquire(data).and_then(|held| {
        // Again under the lock: a server may have started meanwhile.
        let res = check_target(data).and_then(|()| install(opened, key, data, seed_key));
        if res.is_err() && !had_lock {
            let _ = std::fs::remove_file(data.join(lock::LOCK_NAME));
        }
        drop(held);
        res
    });
    if res.is_err() && created {
        let _ = std::fs::remove_dir(data);
    }
    res
}

/// Writes the opened backup as the database of the empty directory `data`.
fn install(
    opened: Opened,
    key: &SymmetricKey,
    data: &Path,
    seed_key: Option<&SymmetricKey>,
) -> Result<[u8; 32], String> {
    let Opened {
        server_id,
        first,
        rest,
    } = opened;
    let db = data.join(DB_NAME);
    let tmp = tmp_beside(&db);
    let write_err = |e| format!("{}: {e}", tmp.display());
    let res = (|| {
        let mut f = create_private(&tmp)?;
        f.write_all(first.expose()).map_err(write_err)?;
        if let Some((mut pieces, backup_id)) = rest {
            while let Some((sealed, index, last)) =
                pieces.next().map_err(|e| format!("backup: {e}"))?
            {
                let aad = chunk_aad(&server_id, &backup_id, index, last);
                let plain = open_chunk(key, &aad, &sealed)?;
                f.write_all(plain.expose()).map_err(write_err)?;
            }
        }
        f.sync_all().map_err(write_err)?;
        drop(f);
        if server_id_of(&tmp, seed_key)? != server_id {
            return Err("backup header and database name different servers".to_owned());
        }
        crate::store::mark_restored(&tmp)?;
        // Closes an existing directory to others, too.
        crate::store::Store::create_dir(data)?;
        rename_durably(&tmp, &db)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    // What SQLite may have left beside it while checking it.
    for end in ["-wal", "-shm"] {
        let mut name = tmp.clone().into_os_string();
        name.push(end);
        let _ = std::fs::remove_file(name);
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
    fn the_aads_are_the_registered_headers() {
        let want = pr_format::ServerSealHeader {
            scope: [7; 32],
            purpose: pr_format::ServerSealPurpose::ServerBackup,
        };
        assert_eq!(aad_v1(&[7; 32]), pr_format::Wire::encode(&want).unwrap());
        assert!(pr_crypto::aad_has_registered_prefix(&aad_v1(&[7; 32])));
        let a = chunk_aad(&[7; 32], &[8; 16], 300, true);
        let want = pr_format::ServerBackupChunkHeader {
            server_id: [7; 32],
            backup_id: [8; 16],
            index: 300,
            last: true,
        };
        assert_eq!(a, pr_format::Wire::encode(&want).unwrap());
        assert!(pr_crypto::aad_has_registered_prefix(&a));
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

    /// Every way to change the order, the number or the origin of the chunks
    /// is refused, and so is a cut at a chunk boundary.
    #[test]
    fn chunks_cannot_be_moved_dropped_repeated_or_mixed() {
        let d = dir("chunks");
        std::fs::create_dir_all(&d).unwrap();
        let key = SymmetricKey::generate().unwrap();
        let sid = [7u8; 32];
        let plain: Vec<u8> = (0..2 * CHUNK + 1000).map(|i| (i % 251) as u8).collect();
        std::fs::write(d.join("db"), &plain).unwrap();
        seal_file(&d.join("db"), &sid, &key, &d.join("a")).unwrap();
        seal_file(&d.join("db"), &sid, &key, &d.join("b")).unwrap();
        let (a, b) = (
            std::fs::read(d.join("a")).unwrap(),
            std::fs::read(d.join("b")).unwrap(),
        );
        let read = |bytes: &[u8]| -> Result<Vec<u8>, String> {
            std::fs::write(d.join("t"), bytes).unwrap();
            let o = open_backup(&d.join("t"), &key)?;
            let mut got = o.first.expose().to_vec();
            let (mut pieces, id) = o.rest.unwrap();
            while let Some((sealed, index, last)) = pieces.next().unwrap() {
                let aad = chunk_aad(&o.server_id, &id, index, last);
                got.extend_from_slice(open_chunk(&key, &aad, &sealed)?.expose());
            }
            Ok(got)
        };
        assert!(read(&a).unwrap() == plain);
        let c = CHUNK + CHUNK_EXTRA;
        let (head, c0, c1, c2) = (
            &a[..56],
            &a[56..56 + c],
            &a[56 + c..56 + 2 * c],
            &a[56 + 2 * c..],
        );
        for (name, file) in [
            ("swapped", [head, c1, c0, c2].concat()),
            ("one left out", [head, c0, c2].concat()),
            ("one repeated", [head, c0, c1, c1, c2].concat()),
            ("cut at a boundary", [head, c0, c1].concat()),
            ("cut after the first", [head, c0].concat()),
            ("cut inside", a[..a.len() - 1].to_vec()),
            ("header only", head.to_vec()),
            ("one byte more", [&a[..], &[0]].concat()),
            (
                "chunk of another backup",
                [head, c0, &b[56 + c..56 + 2 * c], c2].concat(),
            ),
        ] {
            assert!(read(&file).is_err(), "{name}");
        }
        let mut other = a.clone();
        other[8] ^= 1;
        assert!(read(&other).is_err(), "server id changed");
        // A database that ends exactly at a chunk boundary.
        std::fs::write(d.join("db"), &plain[..CHUNK]).unwrap();
        std::fs::remove_file(d.join("a")).unwrap();
        seal_file(&d.join("db"), &sid, &key, &d.join("a")).unwrap();
        assert!(read(&std::fs::read(d.join("a")).unwrap()).unwrap() == plain[..CHUNK]);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn plain_store(d: &Path) {
        let s = crate::store::Store::open(d).unwrap();
        let k = pr_crypto::SigningKey::generate().unwrap();
        s.set_server_seed(&k.to_seed_bytes()[..]).unwrap();
    }

    /// The header names the server that is inside, or nothing is restored.
    #[test]
    fn a_backup_of_another_server_than_its_header_says_is_refused() {
        let d = dir("header");
        plain_store(&d.join("srv"));
        let key = SymmetricKey::generate().unwrap();
        let db = d.join("srv").join(DB_NAME);
        let right = server_id_of(&db, None).unwrap();
        for (name, id, ok) in [("a", [7u8; 32], false), ("b", right, true)] {
            seal_file(&db, &id, &key, &d.join(name)).unwrap();
            let to = d.join("to").join(name);
            assert_eq!(restore(&d.join(name), &key, &to, None).is_ok(), ok);
            assert_eq!(to.join(DB_NAME).exists(), ok);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A database that fails SQLite's integrity check is not restored, even
    /// if it still opens and names the right server. (A backup rewrites the
    /// database with `VACUUM INTO`, which refuses most damage by itself.)
    #[test]
    fn a_broken_database_is_not_restored() {
        let d = dir("broken");
        plain_store(&d.join("srv"));
        let db = d.join("srv").join(DB_NAME);
        let id = server_id_of(&db, None).unwrap();
        // The index disappears from the schema, its page stays behind.
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch(
                "PRAGMA writable_schema = ON;
                 DELETE FROM sqlite_schema WHERE name = 'blobs_account';",
            )
            .unwrap();
        assert!(server_id_of(&db, None).unwrap_err().contains("integrity"));
        let key = SymmetricKey::generate().unwrap();
        seal_file(&db, &id, &key, &d.join("b")).unwrap();
        let err = restore(&d.join("b"), &key, &d.join("to"), None).unwrap_err();
        assert!(err.contains("integrity"), "{err}");
        assert!(!d.join("to").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}
