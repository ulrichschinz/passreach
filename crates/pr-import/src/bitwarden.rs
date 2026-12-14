// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Bitwarden JSON import (ADR 0684).
//!
//! Two variants of Bitwarden's documented JSON export:
//! - unencrypted: `{"encrypted": false, "folders": [...], "items": [...]}`;
//! - password-protected: `{"encrypted": true, "passwordProtected": true,
//!   "salt", "kdfType", "kdfIterations", "kdfMemory", "kdfParallelism",
//!   "encKeyValidation_DO_NOT_EDIT", "data"}`. The key is PBKDF2-SHA256
//!   (`kdfType` 0, salt = the salt string) or Argon2id (`kdfType` 1, salt =
//!   SHA-256 of the salt string, memory in MiB), 32 bytes, stretched with
//!   HKDF-Expand-SHA256 (info `enc` / `mac`) into an AES-256-CBC key and an
//!   HMAC-SHA256 key. `data` is an EncString of type 2
//!   (`2.<iv>|<ct>|<mac>`, MAC over iv || ct); its plaintext is the
//!   unencrypted export.
//!
//! The MAC is verified in constant time before any decryption (fail closed).

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    FieldRole, Import, ImportError, ImportReport, ImportedField, ImportedItem, ImportedKind,
};

type HmacSha256 = Hmac<Sha256>;

/// PBKDF2 iteration bounds accepted from a file (Bitwarden's minimum is
/// 5 000 for exports; the upper bound stops a hostile file from hanging us).
const PBKDF2_MIN: u32 = 5_000;
const PBKDF2_MAX: u32 = 10_000_000;
/// Argon2id bounds: memory 16..=1024 MiB, iterations 2..=10, lanes 1..=16.
const ARGON_MEM_MIB: (u32, u32) = (16, 1024);
const ARGON_T: (u32, u32) = (2, 10);
const ARGON_P: (u32, u32) = (1, 16);

/// Import a Bitwarden JSON export. `password` is needed only for the
/// password-protected variant.
///
/// # Errors
/// See [`ImportError`]; no partial result is returned on error.
pub fn import(json: &[u8], password: Option<&str>) -> Result<Import, ImportError> {
    let root: Value =
        serde_json::from_slice(json).map_err(|e| ImportError::Format(e.to_string()))?;
    let obj = root
        .as_object()
        .ok_or_else(|| ImportError::Format("top level is not an object".into()))?;
    let encrypted = obj
        .get("encrypted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !encrypted {
        return parse_plain(&root);
    }
    if obj.get("passwordProtected").and_then(Value::as_bool) != Some(true) {
        return Err(ImportError::AccountKeyEncrypted);
    }
    let password = password.ok_or(ImportError::PasswordRequired)?;
    let keys = derive_keys(obj, password)?;
    // The validation string first: a wrong password fails here.
    let validation = str_field(obj, "encKeyValidation_DO_NOT_EDIT")?;
    decrypt_encstring(validation, &keys)?;
    let data = str_field(obj, "data")?;
    let plain = decrypt_encstring(data, &keys)?;
    let inner: Value = serde_json::from_slice(&plain)
        .map_err(|e| ImportError::Format(format!("decrypted data: {e}")))?;
    parse_plain(&inner)
}

fn str_field<'a>(obj: &'a serde_json::Map<String, Value>, k: &str) -> Result<&'a str, ImportError> {
    obj.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| ImportError::Format(format!("missing `{k}`")))
}

fn u32_field(obj: &serde_json::Map<String, Value>, k: &str) -> Result<u32, ImportError> {
    obj.get(k)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| ImportError::KdfParams(format!("missing or invalid `{k}`")))
}

fn in_range(name: &str, v: u32, (lo, hi): (u32, u32)) -> Result<u32, ImportError> {
    if (lo..=hi).contains(&v) {
        Ok(v)
    } else {
        Err(ImportError::KdfParams(format!(
            "{name} = {v} outside {lo}..={hi}"
        )))
    }
}

/// AES key and MAC key, wiped on drop.
pub(crate) struct Keys {
    enc: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

fn derive_keys(obj: &serde_json::Map<String, Value>, password: &str) -> Result<Keys, ImportError> {
    let salt = str_field(obj, "salt")?;
    let kdf = obj.get("kdfType").and_then(Value::as_u64).unwrap_or(0);
    let mut master = Zeroizing::new([0u8; 32]);
    match kdf {
        0 => {
            let it = in_range(
                "kdfIterations",
                u32_field(obj, "kdfIterations")?,
                (PBKDF2_MIN, PBKDF2_MAX),
            )?;
            pbkdf2_sha256(password.as_bytes(), salt.as_bytes(), it, &mut master)?;
        }
        1 => {
            let t = in_range("kdfIterations", u32_field(obj, "kdfIterations")?, ARGON_T)?;
            let m = in_range("kdfMemory", u32_field(obj, "kdfMemory")?, ARGON_MEM_MIB)?;
            let p = in_range("kdfParallelism", u32_field(obj, "kdfParallelism")?, ARGON_P)?;
            let salt_hash = Sha256::digest(salt.as_bytes());
            let params = argon2::Params::new(m * 1024, t, p, Some(32))
                .map_err(|e| ImportError::KdfParams(e.to_string()))?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(password.as_bytes(), &salt_hash, master.as_mut())
                .map_err(|e| ImportError::KdfParams(e.to_string()))?;
        }
        other => return Err(ImportError::KdfParams(format!("unknown kdfType {other}"))),
    }
    stretch(&master)
}

/// HKDF-Expand-SHA256 of the 32-byte master key into enc and mac keys.
pub(crate) fn stretch(master: &[u8; 32]) -> Result<Keys, ImportError> {
    let hk = hkdf::Hkdf::<Sha256>::from_prk(master).map_err(|_| internal())?;
    let mut enc = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    hk.expand(b"enc", enc.as_mut()).map_err(|_| internal())?;
    hk.expand(b"mac", mac.as_mut()).map_err(|_| internal())?;
    Ok(Keys { enc, mac })
}

/// PBKDF2-HMAC-SHA256 (RFC 8018 §5.2) for one 32-byte output block.
pub(crate) fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8; 32],
) -> Result<(), ImportError> {
    let prf = <HmacSha256 as KeyInit>::new_from_slice(password).map_err(|_| internal())?;
    let mut u = prf.clone();
    u.update(salt);
    u.update(&1u32.to_be_bytes());
    let mut ui = Zeroizing::new([0u8; 32]);
    ui.copy_from_slice(&u.finalize().into_bytes());
    out.copy_from_slice(ui.as_ref());
    for _ in 1..iterations {
        let mut m = prf.clone();
        m.update(ui.as_ref());
        ui.copy_from_slice(&m.finalize().into_bytes());
        for (o, x) in out.iter_mut().zip(ui.iter()) {
            *o ^= x;
        }
    }
    Ok(())
}

fn internal() -> ImportError {
    ImportError::Format("internal primitive error".into())
}

fn decrypt_encstring(s: &str, keys: &Keys) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let body = s.strip_prefix("2.").ok_or_else(|| {
        ImportError::Format("EncString is not type 2 (AES-CBC-256 + HMAC)".into())
    })?;
    let mut parts = body.split('|');
    let (Some(iv), Some(ct), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ImportError::Format("EncString needs iv|ct|mac".into()));
    };
    let dec = |p: &str| {
        B64.decode(p)
            .map_err(|_| ImportError::Format("EncString is not base64".into()))
    };
    let (iv, ct, mac) = (dec(iv)?, dec(ct)?, dec(mac)?);
    if iv.len() != 16 || ct.is_empty() || ct.len() % 16 != 0 {
        return Err(ImportError::Format("EncString has a bad length".into()));
    }
    let mut m =
        <HmacSha256 as KeyInit>::new_from_slice(keys.mac.as_ref()).map_err(|_| internal())?;
    m.update(&iv);
    m.update(&ct);
    m.verify_slice(&mac)
        .map_err(|_| ImportError::WrongPasswordOrTampered)?;
    let cipher = aes::Aes256::new_from_slice(keys.enc.as_ref()).map_err(|_| internal())?;
    let mut out = Zeroizing::new(Vec::with_capacity(ct.len()));
    let mut prev = [0u8; 16];
    prev.copy_from_slice(&iv);
    for chunk in ct.as_chunks::<16>().0 {
        let mut block = aes::Block::default();
        block.copy_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        out.extend(block.iter().zip(prev.iter()).map(|(b, p)| b ^ p));
        prev.copy_from_slice(chunk);
    }
    // PKCS#7; the MAC already authenticated the ciphertext.
    let pad = usize::from(*out.last().unwrap_or(&0));
    if pad == 0
        || pad > 16
        || out.len() < pad
        || out[out.len() - pad..]
            .iter()
            .any(|&b| usize::from(b) != pad)
    {
        return Err(ImportError::WrongPasswordOrTampered);
    }
    let n = out.len() - pad;
    out.truncate(n);
    Ok(out)
}

// --- export (L-02: parallel use with Bitwarden on the phone) -------------------

/// Argon2id parameters of the export (Bitwarden's defaults: 3 passes,
/// 64 MiB, 4 lanes).
const EXPORT_ARGON: (u32, u32, u32) = (3, 64, 4);

fn rand<const N: usize>() -> Result<[u8; N], ImportError> {
    let mut b = [0u8; N];
    pr_crypto::random_bytes(&mut b)
        .map_err(|e| ImportError::Format(format!("randomness: {e:?}")))?;
    Ok(b)
}

/// AES-256-CBC + HMAC-SHA256 EncString type 2 with a fresh random IV.
fn encrypt_encstring(keys: &Keys, plain: &[u8]) -> Result<String, ImportError> {
    let iv: [u8; 16] = rand()?;
    let cipher = aes::Aes256::new_from_slice(keys.enc.as_ref()).map_err(|_| internal())?;
    let pad = 16 - plain.len() % 16;
    let mut p = Zeroizing::new(Vec::with_capacity(plain.len() + pad));
    p.extend_from_slice(plain);
    p.extend(std::iter::repeat_n(
        u8::try_from(pad).map_err(|_| internal())?,
        pad,
    ));
    let mut prev = iv;
    let mut ct = Vec::with_capacity(p.len());
    for chunk in p.as_chunks::<16>().0 {
        let mut b = aes::Block::default();
        for ((x, c), v) in b.iter_mut().zip(chunk.iter()).zip(prev.iter()) {
            *x = c ^ v;
        }
        cipher.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        ct.extend_from_slice(&b);
    }
    let mut m =
        <HmacSha256 as KeyInit>::new_from_slice(keys.mac.as_ref()).map_err(|_| internal())?;
    m.update(&iv);
    m.update(&ct);
    let mac = m.finalize().into_bytes();
    Ok(format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(&ct),
        B64.encode(mac)
    ))
}

/// Seals an unencrypted Bitwarden JSON export (`plain_json`) as Bitwarden's
/// password-protected JSON export (Argon2id, random salt and IVs), which
/// Bitwarden apps import with the same password. Nothing in clear leaves
/// this function.
///
/// # Errors
/// [`ImportError::KdfParams`] or [`ImportError::Format`] if the KDF or
/// randomness fail.
pub fn seal_protected(plain_json: &[u8], password: &str) -> Result<String, ImportError> {
    let salt = B64.encode(rand::<16>()?);
    let (t, m, p) = EXPORT_ARGON;
    let mut obj = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfType": 1,
        "kdfIterations": t,
        "kdfMemory": m,
        "kdfParallelism": p,
    });
    let map = obj.as_object().ok_or_else(internal)?;
    let keys = derive_keys(map, password)?;
    let validation = uuid_v4()?;
    obj["encKeyValidation_DO_NOT_EDIT"] =
        Value::String(encrypt_encstring(&keys, validation.as_bytes())?);
    obj["data"] = Value::String(encrypt_encstring(&keys, plain_json)?);
    Ok(obj.to_string())
}

/// A random UUID v4 (item ids of the export).
pub fn uuid_v4() -> Result<String, ImportError> {
    let mut b: [u8; 16] = rand()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
}

fn push(fields: &mut Vec<ImportedField>, name: &str, value: Option<String>, secret: bool) {
    let role = match name {
        "username" => FieldRole::Username,
        "password" => FieldRole::Password,
        "totp" => FieldRole::Totp,
        _ => FieldRole::Builtin,
    };
    push_role(fields, name, value, secret, role, None);
}

fn push_role(
    fields: &mut Vec<ImportedField>,
    name: &str,
    value: Option<String>,
    secret: bool,
    role: FieldRole,
    uri_match: Option<u64>,
) {
    if let Some(v) = value {
        fields.push(ImportedField {
            name: name.to_owned(),
            value: Zeroizing::new(v),
            secret,
            role,
            uri_match,
        });
    }
}

fn parse_plain(root: &Value) -> Result<Import, ImportError> {
    let items = root
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| ImportError::Format("missing `items`".into()))?;
    let folders: std::collections::HashMap<String, String> = root
        .get("folders")
        .and_then(Value::as_array)
        .map(|fs| {
            fs.iter()
                .filter_map(|f| Some((s(f, "id")?, s(f, "name")?)))
                .collect()
        })
        .unwrap_or_default();
    let mut report = ImportReport::default();
    if root
        .get("collections")
        .and_then(Value::as_array)
        .is_some_and(|c| !c.is_empty())
    {
        report.skipped.push(
            "organisation collections: not imported (items kept, collection membership dropped)"
                .into(),
        );
    }
    let mut out = Vec::with_capacity(items.len());
    for (idx, it) in items.iter().enumerate() {
        let title = s(it, "name").unwrap_or_else(|| format!("(untitled #{})", idx + 1));
        let ty = it.get("type").and_then(Value::as_u64).unwrap_or(0);
        let mut fields = Vec::new();
        let kind = match ty {
            1 => {
                let l = it.get("login").cloned().unwrap_or(Value::Null);
                push(&mut fields, "username", s(&l, "username"), false);
                push(&mut fields, "password", s(&l, "password"), true);
                push(&mut fields, "totp", s(&l, "totp"), true);
                for u in l
                    .get("uris")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let m = u.get("match").filter(|m| !m.is_null());
                    let uri_match = match m.map(Value::as_u64) {
                        None => None,
                        Some(Some(n)) if n <= 5 => Some(n),
                        Some(_) => {
                            report.skipped.push(format!(
                                "{title}: unknown URI match rule; set to never fill"
                            ));
                            Some(5)
                        }
                    };
                    push_role(
                        &mut fields,
                        "uri",
                        s(u, "uri"),
                        false,
                        FieldRole::Uri,
                        uri_match,
                    );
                }
                if l.get("fido2Credentials")
                    .and_then(Value::as_array)
                    .is_some_and(|c| !c.is_empty())
                {
                    report
                        .skipped
                        .push(format!("{title}: passkeys not imported"));
                }
                ImportedKind::Login
            }
            2 => ImportedKind::Note,
            3 => {
                let c = it.get("card").cloned().unwrap_or(Value::Null);
                push(
                    &mut fields,
                    "card.cardholder",
                    s(&c, "cardholderName"),
                    false,
                );
                push(&mut fields, "card.brand", s(&c, "brand"), false);
                push(&mut fields, "card.number", s(&c, "number"), true);
                push(&mut fields, "card.exp_month", s(&c, "expMonth"), false);
                push(&mut fields, "card.exp_year", s(&c, "expYear"), false);
                push(&mut fields, "card.code", s(&c, "code"), true);
                ImportedKind::Card
            }
            4 => {
                let i = it.get("identity").cloned().unwrap_or(Value::Null);
                for (src, secret) in [
                    ("title", false),
                    ("firstName", false),
                    ("middleName", false),
                    ("lastName", false),
                    ("address1", false),
                    ("address2", false),
                    ("address3", false),
                    ("city", false),
                    ("state", false),
                    ("postalCode", false),
                    ("country", false),
                    ("company", false),
                    ("email", false),
                    ("phone", false),
                    ("ssn", true),
                    ("username", false),
                    ("passportNumber", true),
                    ("licenseNumber", true),
                ] {
                    push(&mut fields, &format!("identity.{src}"), s(&i, src), secret);
                }
                ImportedKind::Identity
            }
            other => {
                report.skipped.push(format!(
                    "{title}: item type {other} not supported (e.g. SSH key); skipped"
                ));
                continue;
            }
        };
        for f in it
            .get("fields")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = s(f, "name").unwrap_or_else(|| "field".into());
            match f.get("type").and_then(Value::as_u64).unwrap_or(0) {
                // text, boolean
                0 | 2 => push_role(
                    &mut fields,
                    &name,
                    s(f, "value"),
                    false,
                    FieldRole::Custom,
                    None,
                ),
                // hidden
                1 => push_role(
                    &mut fields,
                    &name,
                    s(f, "value"),
                    true,
                    FieldRole::Custom,
                    None,
                ),
                3 => report.skipped.push(format!(
                    "{title}: linked custom field `{name}` not imported"
                )),
                n => report.skipped.push(format!(
                    "{title}: custom field `{name}` of unknown type {n} not imported"
                )),
            }
        }
        let mut tags = Vec::new();
        if let Some(fid) = s(it, "folderId") {
            match folders.get(&fid) {
                Some(n) => tags.push(n.clone()),
                None => report
                    .skipped
                    .push(format!("{title}: unknown folder id; no folder tag")),
            }
        }
        if it
            .get("passwordHistory")
            .and_then(Value::as_array)
            .is_some_and(|h| !h.is_empty())
        {
            report
                .skipped
                .push(format!("{title}: password history not imported"));
        }
        if it
            .get("attachments")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            report.skipped.push(format!(
                "{title}: attachments are not part of a Bitwarden JSON export; not imported"
            ));
        }
        out.push(ImportedItem {
            kind,
            title,
            fields,
            notes: s(it, "notes").map(Zeroizing::new),
            tags,
            favorite: it.get("favorite").and_then(Value::as_bool) == Some(true),
            reprompt: it.get("reprompt").and_then(Value::as_u64) == Some(1),
        });
    }
    report.imported = out.len();
    Ok(Import { items: out, report })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockCipherEncrypt;

    const PLAIN: &str = r#"{
      "encrypted": false,
      "folders": [{"id": "f1", "name": "Bank"}],
      "items": [
        {"id":"a","type":1,"name":"Example","folderId":"f1","favorite":true,"notes":"n1",
         "login":{"username":"alice","password":"hunter2","totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
                  "uris":[{"uri":"https://example.com","match":null},{"uri":"https://ex.org","match":3},{"uri":"https://no.example","match":5}]},
         "reprompt":1,
         "fields":[{"name":"pin","value":"1234","type":1},{"name":"note","value":"x","type":0},{"name":"uri","value":"s3cr3t-uri","type":1},{"name":"password","value":"https://other.example","type":0},{"name":"ln","value":null,"type":3,"linkedId":100}],
         "passwordHistory":[{"password":"old","lastUsedDate":"2024-01-01T00:00:00Z"}]},
        {"id":"b","type":2,"name":"Note","notes":"secret text","secureNote":{"type":0}},
        {"id":"c","type":3,"name":"Visa","card":{"cardholderName":"A","brand":"Visa","number":"4111111111111111","expMonth":"1","expYear":"2030","code":"123"}},
        {"id":"d","type":4,"name":"Me","identity":{"firstName":"Alice","lastName":"Doe","ssn":"000"}},
        {"id":"e","type":5,"name":"Key","sshKey":{}}
      ]
    }"#;

    fn field<'a>(i: &'a ImportedItem, n: &str) -> Option<&'a ImportedField> {
        i.fields.iter().find(|f| f.name == n)
    }

    #[test]
    fn plain_maps_all_types_and_reports() {
        let r = import(PLAIN.as_bytes(), None).unwrap();
        assert_eq!(r.items.len(), 4);
        assert_eq!(r.report.imported, 4);
        let l = &r.items[0];
        assert_eq!(l.kind, ImportedKind::Login);
        assert_eq!(l.tags, vec!["Bank".to_owned()]);
        assert!(l.favorite && l.reprompt);
        // Match rules are kept; custom fields never take a built-in role.
        let uris: Vec<_> = l
            .fields
            .iter()
            .filter(|f| f.role == FieldRole::Uri)
            .map(|f| (f.value.as_str(), f.uri_match))
            .collect();
        assert_eq!(
            uris,
            vec![
                ("https://example.com", None),
                ("https://ex.org", Some(3)),
                ("https://no.example", Some(5))
            ]
        );
        let customs: Vec<_> = l
            .fields
            .iter()
            .filter(|f| f.role == FieldRole::Custom)
            .map(|f| (f.name.as_str(), f.secret))
            .collect();
        assert!(customs.contains(&("uri", true)), "{customs:?}");
        assert!(customs.contains(&("password", false)), "{customs:?}");
        assert_eq!(
            l.fields
                .iter()
                .filter(|f| f.role == FieldRole::Password)
                .count(),
            1
        );
        assert_eq!(field(l, "password").unwrap().value.as_str(), "hunter2");
        assert!(field(l, "password").unwrap().secret);
        assert!(field(l, "totp").unwrap().secret);

        assert!(field(l, "pin").unwrap().secret);
        assert!(!field(l, "note").unwrap().secret);
        assert_eq!(r.items[1].kind, ImportedKind::Note);
        assert_eq!(
            r.items[1].notes.as_deref().map(String::as_str),
            Some("secret text")
        );
        assert!(field(&r.items[2], "card.number").unwrap().secret);
        assert_eq!(r.items[3].kind, ImportedKind::Identity);
        let rep = r.report.skipped.join("\n");
        assert!(rep.contains("item type 5"), "{rep}");
        assert!(rep.contains("linked custom field `ln`"), "{rep}");
        assert!(rep.contains("password history"), "{rep}");
        // The report never carries secret values.
        for secret in [
            "hunter2",
            "1234",
            "4111111111111111",
            "old",
            "secret text",
            "s3cr3t-uri",
        ] {
            assert!(!rep.contains(secret));
        }
    }

    fn encstring(keys: &Keys, plain: &[u8], iv: [u8; 16]) -> String {
        let cipher = aes::Aes256::new_from_slice(keys.enc.as_ref()).unwrap();
        let pad = 16 - plain.len() % 16;
        let mut p = plain.to_vec();
        p.extend(std::iter::repeat_n(u8::try_from(pad).unwrap(), pad));
        let mut prev = iv;
        let mut ct = Vec::new();
        for chunk in p.as_chunks::<16>().0 {
            let mut b = aes::Block::default();
            for (i, x) in b.iter_mut().enumerate() {
                *x = chunk[i] ^ prev[i];
            }
            cipher.encrypt_block(&mut b);
            prev.copy_from_slice(&b);
            ct.extend_from_slice(&b);
        }
        let mut m = <HmacSha256 as KeyInit>::new_from_slice(keys.mac.as_ref()).unwrap();
        m.update(&iv);
        m.update(&ct);
        let mac = m.finalize().into_bytes();
        format!(
            "2.{}|{}|{}",
            B64.encode(iv),
            B64.encode(&ct),
            B64.encode(mac)
        )
    }

    fn protected(kdf: u8, password: &str) -> String {
        let salt = "c2FsdHNhbHRzYWx0";
        let mut obj = serde_json::json!({
            "encrypted": true, "passwordProtected": true, "salt": salt, "kdfType": kdf,
            "kdfIterations": if kdf == 0 { 5000 } else { 2 }, "kdfMemory": 16, "kdfParallelism": 1,
        });
        let keys = derive_keys(obj.as_object().unwrap(), password).unwrap();
        obj["encKeyValidation_DO_NOT_EDIT"] =
            Value::String(encstring(&keys, b"validation-uuid", [7; 16]));
        obj["data"] = Value::String(encstring(&keys, PLAIN.as_bytes(), [9; 16]));
        obj.to_string()
    }

    #[test]
    fn sealed_export_opens_with_the_import() {
        let sealed = seal_protected(PLAIN.as_bytes(), "export pw 1").unwrap();
        assert!(!sealed.contains("s3cr3t"));
        let a = import(sealed.as_bytes(), Some("export pw 1")).unwrap();
        let b = import(PLAIN.as_bytes(), None).unwrap();
        assert_eq!(a.items.len(), b.items.len());
        assert!(matches!(
            import(sealed.as_bytes(), Some("wrong")),
            Err(ImportError::WrongPasswordOrTampered)
        ));
        // Fresh salt and IVs every time.
        assert_ne!(
            sealed,
            seal_protected(PLAIN.as_bytes(), "export pw 1").unwrap()
        );
    }

    #[test]
    fn pbkdf2_matches_rfc7914_vector() {
        // RFC 7914 §11: PBKDF2-HMAC-SHA256("passwd", "salt", 1, 64), first 32 bytes.
        let mut out = [0u8; 32];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        // RFC 7914 §11: ("Password", "NaCl", 80000, 64), first 32 bytes.
        pbkdf2_sha256(b"Password", b"NaCl", 80_000, &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn protected_pbkdf2_and_argon2_roundtrip() {
        for kdf in [0, 1] {
            let file = protected(kdf, "correct horse");
            let r = import(file.as_bytes(), Some("correct horse")).unwrap();
            assert_eq!(r.items.len(), 4, "kdf {kdf}");
            assert_eq!(
                field(&r.items[0], "password").unwrap().value.as_str(),
                "hunter2"
            );
            assert_eq!(
                import(file.as_bytes(), Some("wrong")).unwrap_err(),
                ImportError::WrongPasswordOrTampered
            );
            assert_eq!(
                import(file.as_bytes(), None).unwrap_err(),
                ImportError::PasswordRequired
            );
        }
    }

    #[test]
    fn tampered_data_fails_closed() {
        let file = protected(0, "pw");
        let mut v: Value = serde_json::from_str(&file).unwrap();
        let data = v["data"].as_str().unwrap().to_owned();
        let (head, mac) = data.rsplit_once('|').unwrap();
        let mut macb = B64.decode(mac).unwrap();
        macb[0] ^= 1;
        v["data"] = Value::String(format!("{head}|{}", B64.encode(macb)));
        assert_eq!(
            import(v.to_string().as_bytes(), Some("pw")).unwrap_err(),
            ImportError::WrongPasswordOrTampered
        );
    }

    #[test]
    fn rejects_account_key_export_and_hostile_kdf() {
        let acct = r#"{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "2.x|y|z", "items": []}"#;
        assert_eq!(
            import(acct.as_bytes(), Some("p")).unwrap_err(),
            ImportError::AccountKeyEncrypted
        );
        let hostile = r#"{"encrypted": true, "passwordProtected": true, "salt": "s", "kdfType": 0, "kdfIterations": 4000000000, "data": "", "encKeyValidation_DO_NOT_EDIT": ""}"#;
        assert!(matches!(
            import(hostile.as_bytes(), Some("p")).unwrap_err(),
            ImportError::KdfParams(_)
        ));
        assert!(matches!(
            import(b"[1]", None).unwrap_err(),
            ImportError::Format(_)
        ));
    }
}
