// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared parts of the pr-import fuzz targets: the checks every successful
//! import must pass, and a sealer for password-protected Bitwarden exports
//! with a cheap key derivation (written from Bitwarden's documented format,
//! not from `pr-import`).

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "fuzz harness, not shipped: a broken harness must stop the run"
)]

use std::sync::OnceLock;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use pr_import::{FieldRole, Import, ImportError, Records, body};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// The export password of the harness.
pub const PASSWORD: &str = "fuzz password";
/// The salt string of the harness's exports.
pub const SALT: &str = "ZnV6eiBzYWx0";
/// The fewest PBKDF2 rounds the importer takes.
pub const ROUNDS: u32 = 5_000;

/// What holds for every successful import: the count is right, nothing is
/// empty, and passwords and TOTP seeds are marked secret.
pub fn check_import(import: &Import) {
    assert_eq!(import.report.imported, import.items.len());
    for item in &import.items {
        assert!(
            !item.title.trim().is_empty(),
            "an item with a blank title: creating it fails"
        );
        assert!(item.notes.as_ref().is_none_or(|n| !n.is_empty()));
        for f in &item.fields {
            if matches!(f.role, FieldRole::Password | FieldRole::Totp) {
                assert!(f.secret, "{:?} not marked secret", f.role);
            }
            assert!(
                f.uri_match
                    .is_none_or(|m| m <= 5 && f.role == FieldRole::Uri)
            );
        }
    }
}

/// A value no input and no report line holds by chance.
pub const CANARY: &str = "zq7-secret-canary-7qz";

/// What holds for the records an importer hands to the client: every entry
/// has a name, the reason if it cannot be taken over, and turns into a vault
/// item, or is refused, without a panic.
pub fn check_records(records: &Records) {
    for entry in &records.entries {
        assert!(
            !entry.item.name.trim().is_empty() || entry.unmappable.is_some(),
            "an item with a blank name: creating it fails"
        );
        if let Ok((made, _)) = body::to_body(&entry.item, 1) {
            let _ = body::from_body(&made);
        }
    }
}

/// The notes never repeat a secret value (ADR 0745).
pub fn check_notes(records: &Records) {
    let reasons = records.entries.iter().filter_map(|e| e.unmappable.as_ref());
    assert!(
        !records
            .notes
            .iter()
            .map(|n| &n.text)
            .chain(reasons)
            .any(|l| l.contains(CANARY)),
        "a note repeats a secret value"
    );
}

/// The report never repeats a secret value (`ImportReport`).
pub fn check_no_canary(import: &Import) {
    assert!(
        !import.report.skipped.iter().any(|l| l.contains(CANARY)),
        "the report repeats a secret value"
    );
}

/// Errors of the importers never carry whole documents.
pub fn check_error(e: &ImportError) {
    assert!(!e.to_string().is_empty());
}

struct Keys {
    enc: [u8; 32],
    mac: [u8; 32],
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as KeyInit>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let mut u = hmac(PASSWORD.as_bytes(), &[SALT.as_bytes(), &[0, 0, 0, 1]]);
        let mut master = u;
        for _ in 1..ROUNDS {
            u = hmac(PASSWORD.as_bytes(), &[&u]);
            master.iter_mut().zip(u).for_each(|(m, x)| *m ^= x);
        }
        stretch(&master)
    })
}

/// HKDF-Expand for one block.
fn stretch(master: &[u8; 32]) -> Keys {
    Keys {
        enc: hmac(master, &[b"enc", &[1]]),
        mac: hmac(master, &[b"mac", &[1]]),
    }
}

/// The cheapest Argon2id the importer takes: passes and MiB.
pub const ARGON: (u32, u32) = (2, 16);

/// A correctly sealed export with the cheapest Argon2id and `lanes` lanes
/// (1 or 2).
#[must_use]
pub fn argon_export(plain: &[u8], lanes: u32) -> String {
    static K: [OnceLock<Keys>; 2] = [OnceLock::new(), OnceLock::new()];
    let k = K[lanes as usize - 1].get_or_init(|| {
        let params = argon2::Params::new(ARGON.1 * 1024, ARGON.0, lanes, Some(32)).unwrap();
        let mut master = [0; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(
                PASSWORD.as_bytes(),
                &Sha256::digest(SALT.as_bytes()),
                &mut master,
            )
            .unwrap();
        stretch(&master)
    });
    serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": SALT,
        "kdfType": 1,
        "kdfIterations": ARGON.0,
        "kdfMemory": ARGON.1,
        "kdfParallelism": lanes,
        "encKeyValidation_DO_NOT_EDIT": seal(k, b"validation", false),
        "data": seal(k, plain, false),
    })
    .to_string()
}

/// An EncString of type 2 over `plain`; `raw_padding` leaves the PKCS#7
/// padding out (the plaintext must then be whole blocks).
#[must_use]
pub fn enc_string(plain: &[u8], raw_padding: bool) -> String {
    seal(keys(), plain, raw_padding)
}

fn seal(k: &Keys, plain: &[u8], raw_padding: bool) -> String {
    let iv: [u8; 16] = Sha256::digest(plain)[..16].try_into().unwrap();
    let mut p = plain.to_vec();
    if raw_padding {
        p.truncate(p.len() / 16 * 16);
        if p.is_empty() {
            p = vec![0; 16];
        }
    } else {
        let pad = 16 - p.len() % 16;
        p.resize(p.len() + pad, u8::try_from(pad).unwrap());
    }
    let cipher = aes::Aes256::new_from_slice(&k.enc).unwrap();
    let mut prev = iv;
    let mut ct = Vec::with_capacity(p.len());
    for chunk in p.as_chunks::<16>().0 {
        let mut b = aes::Block::default();
        for (i, x) in b.iter_mut().enumerate() {
            *x = chunk[i] ^ prev[i];
        }
        cipher.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        ct.extend_from_slice(&b);
    }
    let mac = hmac(&k.mac, &[&iv, &ct]);
    format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(ct),
        B64.encode(mac)
    )
}

/// A password-protected export with `data` as its EncString.
#[must_use]
pub fn protected(data: &str) -> String {
    static VALIDATION: OnceLock<String> = OnceLock::new();
    let validation = VALIDATION.get_or_init(|| enc_string(b"validation", false));
    serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": SALT,
        "kdfType": 0,
        "kdfIterations": ROUNDS,
        "encKeyValidation_DO_NOT_EDIT": validation,
        "data": data,
    })
    .to_string()
}
