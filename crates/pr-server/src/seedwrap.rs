// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wrapping of the server key seed at rest (ADR 0694).
//!
//! The seed is sealed with `aead_seal` (protocol §3.2) under a 32-byte
//! uniformly random key read from a file only the service can read
//! (systemd `LoadCredential=`). The key is used for nothing else. The AAD
//! is a `LocalSealedHeader` (`spec/cddl/50-local.cddl`) with the purpose
//! "server-seed" (SCR-13) and a fixed pseudo account id. Until 0.2.0-alpha.1
//! the purpose was "device-keys"; such a seed still opens and is sealed
//! again when the server starts (ADR 0739).

use std::path::{Path, PathBuf};

use pr_crypto::{
    COMMIT_LEN, NONCE_LEN, SIGNING_SEED_LEN, SYMMETRIC_KEY_LEN, SecretBytes, SymmetricKey,
    aead_open_bounded, aead_seal_bounded,
};

/// Credential name looked up in `$CREDENTIALS_DIRECTORY` (systemd).
pub const CREDENTIAL_NAME: &str = "passreachd-seed-key";

const PURPOSE: &str = "server-seed";
/// The purpose of seeds wrapped before SCR-13.
const OLD_PURPOSE: &str = "device-keys";

/// AAD: `[0, "local-sealed", h("passreachd/server-seed"), purpose]`; both
/// purposes have eleven letters (`ServerSealHeader`,
/// `spec/cddl/50-local.cddl`, SCR-12, SCR-13).
fn aad(purpose: &str) -> Vec<u8> {
    let mut a = vec![0x84, 0x00, 0x6c];
    a.extend_from_slice(b"local-sealed");
    a.extend_from_slice(&[0x58, 0x20]);
    a.extend_from_slice(&pr_crypto::h(b"passreachd/server-seed"));
    a.push(0x6b);
    a.extend_from_slice(purpose.as_bytes());
    a
}

/// Where the wrap key comes from: the explicit path, else the systemd
/// credential if `$CREDENTIALS_DIRECTORY` holds one.
pub fn key_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| {
        let dir = std::env::var_os("CREDENTIALS_DIRECTORY")?;
        let p = Path::new(&dir).join(CREDENTIAL_NAME);
        p.exists().then_some(p)
    })
}

/// Reads the wrap key: exactly 32 raw bytes, or 64 hex digits (surrounding
/// whitespace allowed). Refuses a file that group or others can read.
pub fn read_key(path: &Path) -> Result<SymmetricKey, String> {
    let name = path.display();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| format!("seed key {name}: {e}"))?;
        // systemd (since v256 for system services) hands credentials out as
        // 0440 root:root in a directory only the service can enter.
        let allowed = if is_credential(path) { 0o040 } else { 0 };
        if meta.permissions().mode() & 0o077 & !allowed != 0 {
            return Err(format!(
                "seed key {name}: readable by group or others; chmod 600 (or use \
                 systemd LoadCredential=)"
            ));
        }
    }
    let raw =
        zeroize::Zeroizing::new(std::fs::read(path).map_err(|e| format!("seed key {name}: {e}"))?);
    if raw.len() == SYMMETRIC_KEY_LEN {
        return SymmetricKey::from_slice(&raw).map_err(|e| format!("seed key {name}: {e:?}"));
    }
    let text = raw.trim_ascii();
    if text.len() == 2 * SYMMETRIC_KEY_LEN {
        let mut k = zeroize::Zeroizing::new([0u8; SYMMETRIC_KEY_LEN]);
        for (i, [a, b]) in text.as_chunks::<2>().0.iter().enumerate() {
            match (hexval(*a), hexval(*b)) {
                (Some(h), Some(l)) => k[i] = (h << 4) | l,
                _ => return Err(format!("seed key {name}: not hex")),
            }
        }
        return Ok(SymmetricKey::from_zeroizing(k));
    }
    Err(format!(
        "seed key {name}: expected 32 raw bytes or 64 hex digits"
    ))
}

/// Whether `path` lies directly in the credentials directory of systemd.
fn is_credential(path: &Path) -> bool {
    let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY").filter(|d| !d.is_empty()) else {
        return false;
    };
    match (std::fs::canonicalize(dir), std::fs::canonicalize(path)) {
        (Ok(d), Ok(p)) => p.parent() == Some(&d),
        _ => false,
    }
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Seals the seed: `commit ‖ nonce ‖ ct`.
pub fn wrap(key: &SymmetricKey, seed: &[u8]) -> Result<Vec<u8>, String> {
    let s = aead_seal_bounded(key, &aad(PURPOSE), seed, SIGNING_SEED_LEN)
        .map_err(|e| format!("seed wrap: {e:?}"))?;
    let mut out = Vec::with_capacity(COMMIT_LEN + NONCE_LEN + s.ct.len());
    out.extend_from_slice(&s.commit);
    out.extend_from_slice(&s.nonce);
    out.extend_from_slice(&s.ct);
    Ok(out)
}

/// Opens a wrapped seed. Every failure (wrong key, tampering) is one error.
pub fn unwrap(key: &SymmetricKey, wrapped: &[u8]) -> Result<SecretBytes, String> {
    const ERR: &str = "the stored server key does not open with this seed key \
                       (wrong key file, or the database was altered)";
    if wrapped.len() < COMMIT_LEN + NONCE_LEN {
        return Err(ERR.to_owned());
    }
    let (commit, rest) = wrapped.split_at(COMMIT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let open = |purpose| aead_open_bounded(key, &aad(purpose), commit, nonce, ct, SIGNING_SEED_LEN);
    open(PURPOSE)
        .or_else(|_| open(OLD_PURPOSE))
        .map_err(|_| ERR.to_owned())
}

/// Whether `wrapped` was sealed before SCR-13 and should be sealed again.
pub fn is_old(key: &SymmetricKey, wrapped: &[u8]) -> bool {
    wrapped.len() >= COMMIT_LEN + NONCE_LEN && {
        let (commit, rest) = wrapped.split_at(COMMIT_LEN);
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        aead_open_bounded(key, &aad(OLD_PURPOSE), commit, nonce, ct, SIGNING_SEED_LEN).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_roundtrip_and_wrong_key_fails() {
        let k = SymmetricKey::generate().unwrap();
        let seed = [7u8; SIGNING_SEED_LEN];
        let w = wrap(&k, &seed).unwrap();
        assert!(!w.windows(8).any(|x| x == [7u8; 8]));
        assert_eq!(unwrap(&k, &w).unwrap().expose(), &seed[..]);
        let other = SymmetricKey::generate().unwrap();
        assert!(unwrap(&other, &w).is_err());
        let mut t = w.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(unwrap(&k, &t).is_err());
        assert!(unwrap(&k, &w[..10]).is_err());
    }

    #[test]
    fn a_seed_wrapped_with_the_old_purpose_opens_and_is_recognised() {
        let k = SymmetricKey::generate().unwrap();
        let seed = [7u8; SIGNING_SEED_LEN];
        let s = aead_seal_bounded(&k, &aad(OLD_PURPOSE), &seed, SIGNING_SEED_LEN).unwrap();
        let old = [&s.commit[..], &s.nonce[..], &s.ct[..]].concat();
        assert_eq!(unwrap(&k, &old).unwrap().expose(), &seed[..]);
        assert!(is_old(&k, &old));
        assert!(!is_old(&k, &wrap(&k, &seed).unwrap()));
    }

    #[test]
    fn the_aads_are_the_registered_headers() {
        use pr_format::ServerSealPurpose as P;
        for (purpose, registered) in [(PURPOSE, P::ServerSeed), (OLD_PURPOSE, P::OldServerSeed)] {
            assert_eq!(purpose.len(), 11);
            assert!(pr_crypto::aad_has_registered_prefix(&aad(purpose)));
            let want = pr_format::ServerSealHeader {
                scope: pr_crypto::h(b"passreachd/server-seed"),
                purpose: registered,
            };
            assert_eq!(aad(purpose), pr_format::Wire::encode(&want).unwrap());
        }
    }
}
