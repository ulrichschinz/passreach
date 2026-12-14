// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The native platform for the real client (sprint alpha).
//!
//! The "secure slot" (it holds the Account Secret Key):
//! - macOS: the login keychain (ADR 0695), through `/usr/bin/security`,
//!   with the secret passed on stdin (`security -i`), never in argv. Service
//!   `passreach-cli`, account `<data_dir>/<slot>`. An old slot file is moved
//!   into the keychain on first read and deleted only after a read-back.
//!   `PASSREACH_FILE_SLOTS=1` keeps the file slots (tests, headless use).
//! - elsewhere (Linux): no vetted Secret Service crate is in the lockfile, so
//!   the slot stays a plain file per slot in `<data_dir>/slots/`, mode 0600,
//!   directory 0700 (ADR 0695). Anyone who can read the user's files gets
//!   the ASK.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::{BoxFuture, SecretBytes};

/// Randomness from the OS, wall-clock time, file-backed slots.
pub struct NativePlatform {
    slots: PathBuf,
    data_dir: PathBuf,
}

impl NativePlatform {
    /// Slots live in `<data_dir>/slots`.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            slots: data_dir.join("slots"),
            data_dir: data_dir.to_path_buf(),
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

/// Whether slots live in the macOS keychain (ADR 0695).
fn use_keychain() -> bool {
    cfg!(target_os = "macos") && std::env::var_os("PASSREACH_FILE_SLOTS").is_none()
}

impl NativePlatform {
    /// Keychain account of a slot: `<data_dir>/<slot>`, so several data
    /// directories do not share slots.
    fn account(&self, name: &str) -> String {
        let dir = fs::canonicalize(&self.data_dir).unwrap_or_else(|_| self.data_dir.clone());
        let path = self.path(name);
        let slot = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        format!("{}/{slot}", dir.display())
    }

    /// Reads from the keychain; moves an old slot file into it first. The
    /// file is deleted only after the keychain returns the same bytes.
    fn keychain_get_migrating(&self, name: &str) -> Result<Option<SecretBytes>, PlatformError> {
        let account = self.account(name);
        if let Some(v) = keychain::get(&account)? {
            return Ok(Some(v));
        }
        let path = self.path(name);
        let old = match fs::read(&path) {
            Ok(v) => zeroize::Zeroizing::new(v),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(other(&e)),
        };
        keychain::put(&account, &old)?;
        match keychain::get(&account)? {
            Some(back) if back.expose() == old.as_slice() => {
                fs::remove_file(&path).map_err(|e| other(&e))?;
                Ok(Some(back))
            }
            _ => Err(PlatformError::Other {
                detail: "keychain read-back differs; slot file kept".to_owned(),
            }),
        }
    }
}

/// The macOS keychain through `/usr/bin/security` (no new dependency).
/// Values are hex-encoded; secrets go over stdin only.
mod keychain {
    use std::io::Write;
    use std::process::{Command, Stdio};

    use pr_client::SecretBytes;
    use pr_client::platform::PlatformError;
    use zeroize::Zeroizing;

    const SERVICE: &str = "passreach-cli";
    const SECURITY: &str = "/usr/bin/security";

    fn err(detail: &str) -> PlatformError {
        PlatformError::Other {
            detail: format!("keychain: {detail}"),
        }
    }

    /// `security -i` splits on whitespace and understands quotes: refuse
    /// anything that would need escaping.
    fn check(account: &str) -> Result<(), PlatformError> {
        if account.is_empty()
            || account
                .chars()
                .any(|c| c.is_whitespace() || c == '"' || c == '\\' || c == '\'' || c.is_control())
        {
            return Err(err(
                "data directory path contains spaces or quotes; set PASSREACH_FILE_SLOTS=1",
            ));
        }
        Ok(())
    }

    pub(super) fn put(account: &str, value: &[u8]) -> Result<(), PlatformError> {
        check(account)?;
        let mut hex = Zeroizing::new(String::with_capacity(value.len() * 2));
        for b in value {
            hex.push_str(&format!("{b:02x}"));
        }
        let cmd = Zeroizing::new(format!(
            "add-generic-password -U -s {SERVICE} -a {account} -w {}\n",
            hex.as_str()
        ));
        let mut child = Command::new(SECURITY)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| err(&e.to_string()))?;
        child
            .stdin
            .take()
            .ok_or_else(|| err("no stdin"))?
            .write_all(cmd.as_bytes())
            .map_err(|e| err(&e.to_string()))?;
        let out = child.wait_with_output().map_err(|e| err(&e.to_string()))?;
        // `security -i` exits 0 even when a command fails; it reports on stderr.
        if !out.status.success() || !out.stderr.is_empty() {
            return Err(err("add-generic-password failed"));
        }
        Ok(())
    }

    pub(super) fn get(account: &str) -> Result<Option<SecretBytes>, PlatformError> {
        check(account)?;
        let out = Command::new(SECURITY)
            .args(["find-generic-password", "-s", SERVICE, "-a", account, "-w"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| err(&e.to_string()))?;
        let stdout = Zeroizing::new(out.stdout);
        // 44: errSecItemNotFound.
        if out.status.code() == Some(44) {
            return Ok(None);
        }
        if !out.status.success() {
            return Err(err("find-generic-password failed (keychain locked?)"));
        }
        let text = stdout.trim_ascii();
        if text.len() % 2 != 0 {
            return Err(err("stored value is not hex"));
        }
        let mut v = Zeroizing::new(Vec::with_capacity(text.len() / 2));
        for [a, b] in text.as_chunks::<2>().0 {
            let hi = (*a as char)
                .to_digit(16)
                .ok_or_else(|| err("stored value is not hex"))?;
            let lo = (*b as char)
                .to_digit(16)
                .ok_or_else(|| err("stored value is not hex"))?;
            v.push(u8::try_from(hi * 16 + lo).map_err(|_| err("hex"))?);
        }
        Ok(Some(SecretBytes::from(std::mem::take(&mut *v))))
    }

    pub(super) fn delete(account: &str) -> Result<(), PlatformError> {
        check(account)?;
        let out = Command::new(SECURITY)
            .args(["delete-generic-password", "-s", SERVICE, "-a", account])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| err(&e.to_string()))?;
        if out.success() || out.code() == Some(44) {
            Ok(())
        } else {
            Err(err("delete-generic-password failed"))
        }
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
        if use_keychain() {
            let r = self.keychain_get_migrating(name);
            return Box::pin(async move { r });
        }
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
        if use_keychain() {
            let r = keychain::put(&self.account(name), value.expose());
            return Box::pin(async move { r });
        }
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
        if use_keychain()
            && let Err(e) = keychain::delete(&self.account(name))
        {
            return Box::pin(async move { Err(e) });
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_refuses_accounts_that_need_quoting() {
        assert!(keychain::put("a b", b"x").is_err());
        assert!(keychain::get("a\"b").is_err());
        assert!(keychain::delete("").is_err());
    }

    /// Touches the real login keychain: run by hand on macOS with
    /// `cargo test -p pr-cli -- --ignored keychain_slot`.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "uses the real macOS login keychain"]
    fn keychain_slot_roundtrip_and_migration() {
        let dir = std::env::temp_dir().join(format!("pr-cli-kc-{}", std::process::id()));
        private_dir(&dir.join("slots")).unwrap();
        let p = NativePlatform::new(&dir);
        // An old slot file is moved into the keychain and then deleted.
        fs::write(p.path("ask"), [1u8, 2, 3, 0, 255]).unwrap();
        let got = p.keychain_get_migrating("ask").unwrap().unwrap();
        assert_eq!(got.expose(), &[1u8, 2, 3, 0, 255]);
        assert!(!p.path("ask").exists());
        keychain::put(&p.account("ask"), b"new").unwrap();
        assert_eq!(
            keychain::get(&p.account("ask")).unwrap().unwrap().expose(),
            b"new"
        );
        keychain::delete(&p.account("ask")).unwrap();
        assert!(keychain::get(&p.account("ask")).unwrap().is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
