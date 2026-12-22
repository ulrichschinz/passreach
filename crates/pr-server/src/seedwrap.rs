// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wrapping of the server key seed at rest (ADR 0694).
//!
//! The seed is sealed with `aead_seal` (protocol §3.2) under a 32-byte
//! uniformly random key read from a file only the service can read
//! (systemd `LoadCredential=`). The key is used for nothing else. The AAD
//! reuses the `LocalSealedHeader` shape (`spec/cddl/50-local.cddl`) with a
//! fixed pseudo account id, because the spec has no server-local purpose
//! yet; key separation comes from the dedicated key (ADR 0694).

use std::path::{Path, PathBuf};

use pr_crypto::{
    COMMIT_LEN, NONCE_LEN, SIGNING_SEED_LEN, SYMMETRIC_KEY_LEN, SecretBytes, SymmetricKey,
    aead_open_bounded, aead_seal_bounded,
};

/// Credential name looked up in `$CREDENTIALS_DIRECTORY` (systemd).
pub const CREDENTIAL_NAME: &str = "passreachd-seed-key";

/// AAD: `[0, "local-sealed", h("passreachd/server-seed"), "device-keys"]`
/// (`ServerSealHeader`, `spec/cddl/50-local.cddl`, SCR-12).
fn aad() -> Vec<u8> {
    let mut a = vec![0x84, 0x00, 0x6c];
    a.extend_from_slice(b"local-sealed");
    a.extend_from_slice(&[0x58, 0x20]);
    a.extend_from_slice(&pr_crypto::h(b"passreachd/server-seed"));
    a.push(0x6b);
    a.extend_from_slice(b"device-keys");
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
        if meta.permissions().mode() & 0o077 != 0 {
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
    let s = aead_seal_bounded(key, &aad(), seed, SIGNING_SEED_LEN)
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
    aead_open_bounded(key, &aad(), commit, nonce, ct, SIGNING_SEED_LEN).map_err(|_| ERR.to_owned())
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
    fn aad_is_the_registered_header() {
        assert!(pr_crypto::aad_has_registered_prefix(&aad()));
        let want = pr_format::ServerSealHeader {
            scope: pr_crypto::h(b"passreachd/server-seed"),
            purpose: pr_format::ServerSealPurpose::ServerSeed,
        };
        assert_eq!(aad(), pr_format::Wire::encode(&want).unwrap());
    }
}
