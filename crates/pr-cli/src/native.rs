// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The native platform for the real client (sprint alpha).
//!
//! ALPHA DEVIATION, not reviewed: the "secure slot" (it holds the Account
//! Secret Key) is a plain file per slot in `<data_dir>/slots/`, mode 0600,
//! directory 0700, NOT the OS keychain. Anyone who can read the user's files
//! gets the ASK. Use test data only until an OS-keychain slot replaces this.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::{BoxFuture, SecretBytes};

/// Randomness from the OS, wall-clock time, file-backed slots.
pub struct NativePlatform {
    slots: PathBuf,
}

impl NativePlatform {
    /// Slots live in `<data_dir>/slots`.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            slots: data_dir.join("slots"),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.slots.join(safe)
    }
}

fn other(e: &std::io::Error) -> PlatformError {
    PlatformError::Other {
        detail: e.kind().to_string(),
    }
}

/// Creates `dir` (and parents) with mode 0700.
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl Platform for NativePlatform {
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
        let r = match fs::read(self.path(name)) {
            Ok(v) => Ok(Some(SecretBytes::from(v))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(other(&e)),
        };
        Box::pin(async move { r })
    }

    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        let path = self.path(name);
        let r = (|| -> std::io::Result<()> {
            private_dir(&self.slots)?;
            let mut o = fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&path)?;
            f.write_all(value.expose())?;
            f.sync_all()
        })()
        .map_err(|e| other(&e));
        Box::pin(async move { r })
    }

    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        let r = match fs::remove_file(self.path(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(other(&e)),
        };
        Box::pin(async move { r })
    }

    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}
