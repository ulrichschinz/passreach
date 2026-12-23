// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Exclusive lock of a data directory (`DIR/passreachd.lock`).
//!
//! `passreachd` keeps its state in memory and replaces the stored snapshot
//! after every change, so a second writer would be overwritten silently.
//! The daemon holds the lock while it runs; the admin tool takes it before
//! every change and refuses (fail closed) if the daemon holds it.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

/// File name of the lock in the data directory.
pub const LOCK_NAME: &str = "passreachd.lock";

/// File name of the lock of backups and exports, which run beside the server
/// but not beside each other: whoever holds it owns every
/// [`crate::backup::SCRATCH`] file in the directory.
pub const BACKUP_LOCK_NAME: &str = "passreachd-backup.lock";

/// A held lock; released on drop.
#[derive(Debug)]
pub struct DataLock {
    _file: File,
}

/// Takes the lock of `dir` without waiting.
pub fn acquire(dir: &Path) -> Result<DataLock, String> {
    acquire_as(
        dir,
        LOCK_NAME,
        "in use (passreachd running?); stop the server first",
    )
}

/// Takes the lock for a backup or an export of `dir` without waiting.
pub fn acquire_backup(dir: &Path) -> Result<DataLock, String> {
    acquire_as(dir, BACKUP_LOCK_NAME, "another backup or export is running")
}

fn acquire_as(dir: &Path, name: &str, busy: &str) -> Result<DataLock, String> {
    let path = dir.join(name);
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    give_to_owner_of(dir, &file);
    match file.try_lock() {
        Ok(()) => Ok(DataLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(format!("{}: {busy}", dir.display())),
        Err(TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

/// A lock file made by root (`sudo passreachd backup`) would keep the
/// service, the owner of the directory, from ever taking the lock again.
#[cfg(unix)]
fn give_to_owner_of(dir: &Path, file: &File) {
    use std::os::unix::fs::{MetadataExt, fchown};
    if let (Ok(d), Ok(f)) = (std::fs::metadata(dir), file.metadata())
        && f.uid() != d.uid()
    {
        let _ = fchown(file, Some(d.uid()), Some(d.gid()));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn second_holder_is_refused_until_release() {
        let dir = std::env::temp_dir().join(format!("passreachd-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = super::acquire(&dir).unwrap();
        assert!(super::acquire(&dir).unwrap_err().contains("in use"));
        drop(first);
        assert!(super::acquire(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
