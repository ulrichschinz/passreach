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

/// A held lock; released on drop.
#[derive(Debug)]
pub struct DataLock {
    _file: File,
}

/// Takes the lock of `dir` without waiting.
pub fn acquire(dir: &Path) -> Result<DataLock, String> {
    let path = dir.join(LOCK_NAME);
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
    match file.try_lock() {
        Ok(()) => Ok(DataLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(format!(
            "{} is in use (passreachd running?); stop the server first",
            dir.display()
        )),
        Err(TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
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
