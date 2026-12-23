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
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::passreach::ExportItem;
use crate::{ImportError, Records, bitwarden_items};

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
pub fn import(json: &[u8], password: Option<&str>) -> Result<Records, ImportError> {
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
        return bitwarden_items::parse(root);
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
    bitwarden_items::parse(inner)
}

/// Whether `json` is an encrypted Bitwarden export, `None` if it is no
/// Bitwarden export at all.
#[must_use]
pub fn is_encrypted(json: &[u8]) -> Option<bool> {
    let root: Value = serde_json::from_slice(json).ok()?;
    let encrypted = root.get("encrypted").and_then(Value::as_bool);
    encrypted.or_else(|| root.get("items").map(|_| false))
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

/// The Bitwarden JSON of `items`, for the parallel use of Bitwarden apps,
/// with a line for everything it cannot carry (titles and names, never a
/// value). It is meant for [`seal_protected`] only, never for a file.
///
/// Logins, cards and notes keep their type; everything else becomes a
/// secure note. Fields without a place of their own become custom fields.
/// The first tag becomes the folder, further tags the last line of the
/// notes. Items in the trash are left out, as in Bitwarden's own export.
///
/// # Errors
/// [`ImportError::Format`] if randomness (for the ids) fails.
pub fn export_json(items: &[ExportItem]) -> Result<(Zeroizing<String>, Vec<String>), ImportError> {
    let mut left_out = Vec::new();
    let mut folders: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        if it.trashed_at.is_some() {
            left_out.push(format!("{}: is in the trash; not exported", it.name));
            continue;
        }
        left_out.extend(it.left_out().map(|l| format!("{}: {l}", it.name)));
        if !it.passkeys.is_empty() {
            left_out.push(format!(
                "{}: {} passkey(s); they stay in PassReach only",
                it.name,
                it.passkeys.len()
            ));
        }
        if !it.app_links.is_empty() || it.sigil.is_some() {
            left_out.push(format!("{}: app links or own sign", it.name));
        }
        out.push(item_json(it, &mut folders, &mut left_out)?);
    }
    let folders: Vec<Value> = folders
        .iter()
        .map(|(name, id)| json!({"id": id, "name": name}))
        .collect();
    let doc = json!({"encrypted": false, "folders": folders, "items": out});
    Ok((Zeroizing::new(doc.to_string()), left_out))
}

/// What [`item_json`] cannot keep of an item, for one line per kind.
#[derive(Default)]
struct Lost<'a> {
    template: Option<&'a str>,
    sections: Vec<&'a str>,
    labels: Vec<&'a str>,
    visibility: Vec<&'a str>,
    /// Label and kind.
    kinds: Vec<(&'a str, &'a str)>,
    /// Tags beyond the folder.
    tags: usize,
    /// Unknown match rules of a login's addresses.
    rules: Vec<&'a str>,
    /// Match rules of addresses that became text fields.
    addresses: Vec<&'a str>,
}

impl Lost<'_> {
    fn lines(&self) -> Vec<String> {
        /// `"a", "b"`, each once.
        fn list(names: &[&str]) -> String {
            let mut seen: Vec<String> = Vec::new();
            for n in names {
                let n = format!("\"{n}\"");
                if !seen.contains(&n) {
                    seen.push(n);
                }
            }
            seen.join(", ")
        }
        let mut out = Vec::new();
        if let Some(t) = self.template {
            out.push(format!("item type \"{t}\"; it is a secure note there"));
        }
        if !self.sections.is_empty() {
            out.push(format!("section(s) {}", list(&self.sections)));
        }
        if !self.labels.is_empty() {
            out.push(format!(
                "own label(s) {}; Bitwarden shows its own name for the field",
                list(&self.labels)
            ));
        }
        if !self.visibility.is_empty() {
            out.push(format!(
                "whether {} is hidden; Bitwarden decides that itself for this field",
                list(&self.visibility)
            ));
        }
        if !self.kinds.is_empty() {
            let kinds: Vec<String> = self
                .kinds
                .iter()
                .map(|(label, kind)| format!("\"{label}\" ({kind})"))
                .collect();
            out.push(format!(
                "field type of {}; plain or hidden text there",
                kinds.join(", ")
            ));
        }
        if self.tags > 0 {
            out.push(format!(
                "{} further tag(s) are not tags there, but the last line of the notes",
                self.tags
            ));
        }
        if !self.rules.is_empty() {
            out.push(format!(
                "match rule(s) {}; the address is never filled there",
                list(&self.rules)
            ));
        }
        if !self.addresses.is_empty() {
            out.push(format!(
                "match rule(s) {} of {} address(es), which are text fields \"URL\" there",
                list(&self.addresses),
                self.addresses.len()
            ));
        }
        out
    }
}

/// The label an import from Bitwarden gives a built-in field of this kind.
fn own_label<'a>(kind: &str, label: &'a str) -> &'a str {
    match kind {
        "username" => "Username",
        "password" => "Password",
        "totp" => "One-time code",
        "card_number" => "Card number",
        "cvv" => "Security code",
        "month_year" => "Expiry date",
        // Recognised by their label.
        _ => label,
    }
}

fn item_json<'a>(
    it: &'a ExportItem,
    folders: &mut std::collections::BTreeMap<&'a str, String>,
    left_out: &mut Vec<String>,
) -> Result<Value, ImportError> {
    let ty = match it.template.as_str() {
        "login" => 1,
        "card" => 3,
        _ => 2,
    };
    let mut lost = Lost::default();
    let mut own = serde_json::Map::new();
    let mut linked = std::collections::BTreeMap::new();
    let mut custom = Vec::new();
    for (n, f) in it.fields.iter().enumerate() {
        let value = f.value.as_str();
        if let Some(s) = f.section.as_deref().filter(|s| !s.is_empty()) {
            lost.sections.push(s);
        }
        let place: Vec<(&str, &str, u64)> = match (ty, f.kind.as_str(), f.label.as_str()) {
            (1, "username", _) => vec![("username", value, 100)],
            (1, "password", _) => vec![("password", value, 101)],
            (1, "totp", _) => vec![("totp", value, 0)],
            (3, "card_number", _) => vec![("number", value, 305)],
            (3, "cvv", _) => vec![("code", value, 303)],
            (3, "text", "Cardholder name") => vec![("cardholderName", value, 300)],
            (3, "text", "Brand") => vec![("brand", value, 304)],
            (3, "month_year", _) => match month_year(value) {
                Some((month, year)) => vec![("expMonth", month, 301), ("expYear", year, 302)],
                None => Vec::new(),
            },
            _ => Vec::new(),
        };
        if !place.is_empty() && place.iter().all(|(k, ..)| !own.contains_key(*k)) {
            for (k, v, id) in place {
                own.insert(k.to_owned(), Value::String(v.to_owned()));
                linked.insert(n, id);
            }
            if f.label != own_label(&f.kind, &f.label) {
                lost.labels.push(&f.label);
            }
            // Bitwarden hides exactly these three.
            if f.sensitive != matches!(f.kind.as_str(), "password" | "totp" | "card_number" | "cvv")
            {
                lost.visibility.push(&f.label);
            }
            continue;
        }
        custom.push(match f.kind.as_str() {
            "linked" => {
                let target = f.link.and_then(|l| linked.get(&l)).filter(|id| **id != 0);
                let Some(id) = target else {
                    left_out.push(format!(
                        "{}: linked field \"{}\"; Bitwarden cannot link to its target",
                        it.name, f.label
                    ));
                    continue;
                };
                json!({"name": f.label, "value": null, "type": 3, "linkedId": id})
            }
            "boolean" if matches!(value, "true" | "false") => {
                if f.sensitive {
                    lost.visibility.push(&f.label);
                }
                json!({"name": f.label, "value": value, "type": 2, "linkedId": null})
            }
            kind => {
                if kind != crate::record::text_kind(value, f.sensitive) {
                    lost.kinds.push((&f.label, kind));
                }
                json!({
                    "name": f.label,
                    "value": value,
                    "type": u8::from(f.sensitive),
                    "linkedId": null,
                })
            }
        });
    }
    let mut notes = Zeroizing::new(it.notes.as_str().to_owned());
    let folder_id = match it.tags.split_first() {
        None => None,
        Some((first, more)) => {
            if !more.is_empty() {
                lost.tags = more.len();
                if !notes.is_empty() {
                    notes.push('\n');
                }
                notes.push_str(&format!("Tags: {}", more.join(", ")));
            }
            if !folders.contains_key(first.as_str()) {
                folders.insert(first, uuid_v4()?);
            }
            folders.get(first.as_str())
        }
    };
    let mut uris = Vec::new();
    for u in &it.uris {
        let rule = match u.match_mode.as_str() {
            "host" => 1,
            "domain" => 0,
            "prefix" => 2,
            "exact" => 3,
            "regex" => 4,
            "never" => 5,
            _ => {
                if ty == 1 {
                    lost.rules.push(&u.match_mode);
                }
                5
            }
        };
        uris.push(json!({"match": rule, "uri": u.uri}));
    }
    if ty != 1 && !it.uris.is_empty() {
        for u in &it.uris {
            custom.push(json!({"name": "URL", "value": u.uri, "type": 0, "linkedId": null}));
            lost.addresses.push(&u.match_mode);
        }
    }
    if ty == 2 && it.template != "note" {
        lost.template = Some(&it.template);
    }
    left_out.extend(
        lost.lines()
            .into_iter()
            .map(|l| format!("{}: {l}", it.name)),
    );
    let history: Vec<Value> = it
        .password_history
        .iter()
        .map(|h| json!({"password": h.value.as_str(), "lastUsedDate": iso(h.replaced_at.unwrap_or(0))}))
        .collect();
    let mut item = json!({
        "id": uuid_v4()?,
        "organizationId": null,
        "folderId": folder_id,
        "type": ty,
        "reprompt": u8::from(it.reprompt),
        "name": it.name,
        "notes": if notes.is_empty() { Value::Null } else { Value::String(notes.to_string()) },
        "favorite": it.favorite,
        "fields": custom,
        "passwordHistory": if history.is_empty() { Value::Null } else { Value::Array(history) },
        "collectionIds": null,
        "creationDate": it.created_at.map(iso),
        "revisionDate": it.modified_at.map(iso),
    });
    match ty {
        1 => {
            for k in ["username", "password", "totp"] {
                own.entry(k).or_insert(Value::Null);
            }
            own.insert("uris".to_owned(), Value::Array(uris));
            item["login"] = Value::Object(own);
        }
        3 => item["card"] = Value::Object(own),
        _ => item["secureNote"] = json!({"type": 0}),
    }
    if it.archived {
        left_out.push(format!("{}: that it is archived", it.name));
    }
    Ok(item)
}

/// `MM/YYYY` (or `YYYY-MM`) as month without leading zero, and year.
fn month_year(v: &str) -> Option<(&str, &str)> {
    let (m, y) = match v.split_once('/') {
        Some((m, y)) => (m, y),
        None => v.split_once('-').map(|(y, m)| (m, y))?,
    };
    let n: u8 = m.parse().ok()?;
    ((1..=12).contains(&n) && y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
        .then(|| (m.trim_start_matches('0'), y))
}

/// Seconds since 1970 as `YYYY-MM-DDThh:mm:ss.000Z`.
fn iso(secs: u64) -> String {
    let (days, s) = (secs / 86_400, secs % 86_400);
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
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

    /// The first item's password.
    fn password_of(r: &Records) -> Option<&str> {
        r.entries[0]
            .item
            .fields
            .iter()
            .find(|f| f.kind == "password")
            .map(|f| f.value.as_str())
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
        assert_eq!(a, b);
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
            assert_eq!(r.entries.len(), 5, "kdf {kdf}");
            assert_eq!(password_of(&r), Some("hunter2"));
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

    #[test]
    fn dates_and_expiry() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(1_709_210_096), "2024-02-29T12:34:56.000Z");
        assert_eq!(month_year("01/2030"), Some(("1", "2030")));
        assert_eq!(month_year("2030-11"), Some(("11", "2030")));
        for bad in ["", "13/2030", "1/30", "x/2030", "2030"] {
            assert_eq!(month_year(bad), None, "{bad}");
        }
    }

    #[test]
    fn encryption_is_recognised() {
        assert_eq!(is_encrypted(PLAIN.as_bytes()), Some(false));
        assert_eq!(is_encrypted(protected(0, "x").as_bytes()), Some(true));
        assert_eq!(is_encrypted(b"{\"a\":1}"), None);
        assert_eq!(is_encrypted(b"a,b"), None);
    }
}
