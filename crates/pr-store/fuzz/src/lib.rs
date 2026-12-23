// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared parts of the pr-store fuzz targets: a store file in a private
//! directory of this process. tools/fuzz/fuzz.py points `TMPDIR` to memory
//! where the system has `/dev/shm`, and removes what is left there.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "fuzz harness, not shipped: a broken harness must stop the run"
)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The store file this process works on; its directory exists.
#[must_use]
pub fn store_path() -> &'static Path {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("pr-store-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("store.db")
    })
}

/// The path of a side file (`-wal`, `-shm`).
#[must_use]
pub fn side(suffix: &str) -> PathBuf {
    let mut p = store_path().as_os_str().to_owned();
    p.push(suffix);
    p.into()
}

/// Removes the store and its side files.
pub fn clean() {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(side(suffix));
    }
}
