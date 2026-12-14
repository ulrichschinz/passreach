// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Encrypted PassReach export **PRX1** (ADR 0685, SCR-09).
//!
//! ```text
//! file   = header ‖ commit (32) ‖ nonce (24) ‖ ct
//! header = CBOR ExportHeader [0, "export", "PRX1", m_kib, t, p, salt: bstr .size 32]
//! a      = Argon2id(password, salt, m_kib, t, p)                 (KdfParams bounds)
//! K      = HKDF-SHA-512(ikm = a, salt = "", info = "passreach/v1/export" ‖ header, 32)
//! ct     = aead_seal(K, aad = header, payload)                  (protocol §3.2)
//! ```
//!
//! The payload is UTF-8 JSON (`format = "passreach-export"`, `version = 1`)
//! padded with trailing spaces to a multiple of 4096 bytes. Every failure
//! after the header (wrong password, any flipped byte) is the one error
//! [`ImportError::WrongPasswordOrTampered`]; nothing is returned partially.
//! KDF parameters outside [`KdfParams`] bounds are refused before Argon2id
//! runs, so a crafted file cannot make the importer allocate gigabytes.

use pr_crypto::{COMMIT_LEN, KdfParams, NONCE_LEN, SymmetricKey, labels};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::ImportError;

/// Magic text inside the header.
pub const MAGIC: &str = "PRX1";
/// AAD struct type of the header (`AAD_STRUCT_TYPES`).
pub const STRUCT_TYPE: &str = "export";
/// Payload format name.
pub const FORMAT: &str = "passreach-export";
/// Payload padding block.
pub const PAD_BLOCK: usize = 4096;

/// One field of an exported item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportField {
    /// Protocol field kind (`text`, `password`, `totp`, ...).
    pub kind: String,
    /// The user's label.
    pub label: String,
    /// Section heading.
    pub section: Option<String>,
    /// Sensitive value.
    pub sensitive: bool,
    /// The value in clear (inside the sealed payload only). Wiped on drop.
    pub value: Zeroizing<String>,
}

/// An address of an exported item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportUri {
    /// The URI.
    pub uri: String,
    /// Match mode (`host`, `domain`, `exact`, `prefix`, `regex`, `never`).
    pub match_mode: String,
}

/// Attachment metadata (the content is not part of PRX1 version 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportAttachment {
    /// File name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
}

/// One exported item.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportItem {
    /// Template id.
    pub template: String,
    /// Name.
    pub name: String,
    /// Fields in display order.
    pub fields: Vec<ExportField>,
    /// Addresses.
    pub uris: Vec<ExportUri>,
    /// Tags (folders are tags with `/`).
    pub tags: Vec<String>,
    /// Notes. Wiped on drop.
    pub notes: Zeroizing<String>,
    /// Favourite.
    pub favorite: bool,
    /// Reprompt.
    pub reprompt: bool,
    /// In the archive.
    pub archived: bool,
    /// Attachment metadata.
    pub attachments: Vec<ExportAttachment>,
    /// Old passwords, newest first. Wiped on drop.
    pub password_history: Vec<Zeroizing<String>>,
}

fn put_uint(out: &mut Vec<u8>, n: u32) {
    // Shortest-form CBOR unsigned integer (major type 0).
    match n {
        0..=23 => out.push(n as u8),
        24..=0xff => out.extend_from_slice(&[0x18, n as u8]),
        0x100..=0xffff => {
            out.push(0x19);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            out.push(0x1a);
            out.extend_from_slice(&n.to_be_bytes());
        }
    }
}

/// Deterministic CBOR of `ExportHeader`.
#[must_use]
pub fn encode_header(params: &KdfParams, salt: &[u8; 32]) -> Vec<u8> {
    let mut h = vec![0x87, 0x00, 0x66];
    h.extend_from_slice(STRUCT_TYPE.as_bytes());
    h.push(0x64);
    h.extend_from_slice(MAGIC.as_bytes());
    put_uint(&mut h, params.m_kib());
    put_uint(&mut h, params.t());
    put_uint(&mut h, params.p());
    h.extend_from_slice(&[0x58, 0x20]);
    h.extend_from_slice(salt);
    h
}

fn take_uint(b: &[u8]) -> Option<(u32, &[u8])> {
    let (&head, rest) = b.split_first()?;
    match head {
        0..=23 => Some((u32::from(head), rest)),
        0x18 => rest.split_first().map(|(&v, r)| (u32::from(v), r)),
        0x19 => {
            let (v, r) = rest.split_first_chunk::<2>()?;
            Some((u32::from(u16::from_be_bytes(*v)), r))
        }
        0x1a => {
            let (v, r) = rest.split_first_chunk::<4>()?;
            Some((u32::from_be_bytes(*v), r))
        }
        _ => None,
    }
}

/// Parses the header: `(params, salt, header length)`. Accepts only the
/// deterministic encoding (re-encoded and compared byte for byte).
///
/// # Errors
/// [`ImportError::Format`] if this is not a PRX1 file,
/// [`ImportError::KdfParams`] if the parameters are out of bounds.
pub fn parse_header(file: &[u8]) -> Result<(KdfParams, [u8; 32], usize), ImportError> {
    let not = || ImportError::Format("not a PassReach export (PRX1)".to_owned());
    let mut prefix = vec![0x87, 0x00, 0x66];
    prefix.extend_from_slice(STRUCT_TYPE.as_bytes());
    prefix.push(0x64);
    prefix.extend_from_slice(MAGIC.as_bytes());
    let rest = file.strip_prefix(prefix.as_slice()).ok_or_else(not)?;
    let (m, rest) = take_uint(rest).ok_or_else(not)?;
    let (t, rest) = take_uint(rest).ok_or_else(not)?;
    let (p, rest) = take_uint(rest).ok_or_else(not)?;
    let rest = rest.strip_prefix(&[0x58, 0x20][..]).ok_or_else(not)?;
    let (salt, _) = rest.split_first_chunk::<32>().ok_or_else(not)?;
    let params = KdfParams::new(m, t, p)
        .map_err(|_| ImportError::KdfParams(format!("m = {m} KiB, t = {t}, p = {p}")))?;
    let header = encode_header(&params, salt);
    if !file.starts_with(&header) {
        return Err(not());
    }
    Ok((params, *salt, header.len()))
}

fn derive_key(
    password: &[u8],
    params: &KdfParams,
    salt: &[u8; 32],
    header: &[u8],
) -> Result<SymmetricKey, ImportError> {
    let a = pr_crypto::argon2id(password, salt, params)
        .map_err(|e| ImportError::Format(format!("key derivation failed: {e:?}")))?;
    let mut k = Zeroizing::new([0u8; 32]);
    pr_crypto::hkdf(a.as_bytes(), &[], labels::EXPORT, &[header], &mut k[..])
        .map_err(|e| ImportError::Format(format!("key derivation failed: {e:?}")))?;
    Ok(SymmetricKey::from_zeroizing(k))
}

fn opt_str(v: Option<&String>) -> Value {
    v.map_or(Value::Null, |s| Value::String(s.clone()))
}

fn item_json(it: &ExportItem) -> Value {
    json!({
        "template": it.template,
        "name": it.name,
        "fields": it.fields.iter().map(|f| json!({
            "kind": f.kind,
            "label": f.label,
            "section": opt_str(f.section.as_ref()),
            "sensitive": f.sensitive,
            "value": f.value.as_str(),
        })).collect::<Vec<_>>(),
        "uris": it.uris.iter().map(|u| json!({"uri": u.uri, "match": u.match_mode})).collect::<Vec<_>>(),
        "tags": it.tags,
        "notes": it.notes.as_str(),
        "favorite": it.favorite,
        "reprompt": it.reprompt,
        "archived": it.archived,
        "attachments": it.attachments.iter().map(|a| json!({"name": a.name, "size": a.size})).collect::<Vec<_>>(),
        "password_history": it.password_history.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
    })
}

/// Serialises `items` into the padded JSON payload.
///
/// # Errors
/// [`ImportError::Format`] if serialisation fails.
pub fn encode_payload(items: &[ExportItem]) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let doc = json!({
        "format": FORMAT,
        "version": 1,
        "items": items.iter().map(item_json).collect::<Vec<_>>(),
    });
    let mut out =
        Zeroizing::new(serde_json::to_vec(&doc).map_err(|e| ImportError::Format(e.to_string()))?);
    let padded = out.len().div_ceil(PAD_BLOCK).max(1) * PAD_BLOCK;
    out.resize(padded, b' ');
    Ok(out)
}

fn bad(m: &str) -> ImportError {
    ImportError::Format(format!("export payload: {m}"))
}

fn s(o: &Map<String, Value>, k: &str) -> Result<String, ImportError> {
    o.get(k)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| bad(&format!("missing text \"{k}\"")))
}

fn b(o: &Map<String, Value>, k: &str) -> bool {
    o.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn arr<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a [Value], ImportError> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(bad(&format!("\"{k}\" is not a list"))),
    }
}

fn obj(v: &Value) -> Result<&Map<String, Value>, ImportError> {
    v.as_object().ok_or_else(|| bad("entry is not an object"))
}

fn item_from(v: &Value) -> Result<ExportItem, ImportError> {
    let o = obj(v)?;
    let mut fields = Vec::new();
    for f in arr(o, "fields")? {
        let f = obj(f)?;
        fields.push(ExportField {
            kind: s(f, "kind")?,
            label: s(f, "label")?,
            section: f.get("section").and_then(Value::as_str).map(str::to_owned),
            sensitive: b(f, "sensitive"),
            value: Zeroizing::new(s(f, "value")?),
        });
    }
    let mut uris = Vec::new();
    for u in arr(o, "uris")? {
        let u = obj(u)?;
        uris.push(ExportUri {
            uri: s(u, "uri")?,
            match_mode: s(u, "match")?,
        });
    }
    let mut tags = Vec::new();
    for t in arr(o, "tags")? {
        tags.push(t.as_str().ok_or_else(|| bad("tag is not text"))?.to_owned());
    }
    let mut attachments = Vec::new();
    for a in arr(o, "attachments")? {
        let a = obj(a)?;
        attachments.push(ExportAttachment {
            name: s(a, "name")?,
            size: a.get("size").and_then(Value::as_u64).unwrap_or(0),
        });
    }
    let mut password_history = Vec::new();
    for p in arr(o, "password_history")? {
        password_history.push(Zeroizing::new(
            p.as_str()
                .ok_or_else(|| bad("history entry is not text"))?
                .to_owned(),
        ));
    }
    Ok(ExportItem {
        template: s(o, "template")?,
        name: s(o, "name")?,
        fields,
        uris,
        tags,
        notes: Zeroizing::new(
            o.get("notes")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        ),
        favorite: b(o, "favorite"),
        reprompt: b(o, "reprompt"),
        archived: b(o, "archived"),
        attachments,
        password_history,
    })
}

/// Parses a payload produced by [`encode_payload`].
///
/// # Errors
/// [`ImportError::Format`] for anything that is not a version-1 payload.
pub fn decode_payload(bytes: &[u8]) -> Result<Vec<ExportItem>, ImportError> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| bad("not JSON"))?;
    let o = obj(&doc)?;
    if o.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(bad("unknown format"));
    }
    if o.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(bad("unsupported version"));
    }
    arr(o, "items")?.iter().map(item_from).collect()
}

/// Seals `items` with `password` (caller passes `UTF-8(NFKC(password))`).
///
/// # Errors
/// [`ImportError::Format`] if randomness, KDF or sealing fail.
pub fn seal(
    items: &[ExportItem],
    password: &[u8],
    params: &KdfParams,
) -> Result<Vec<u8>, ImportError> {
    let mut salt = [0u8; 32];
    pr_crypto::random_bytes(&mut salt)
        .map_err(|e| ImportError::Format(format!("randomness: {e:?}")))?;
    let header = encode_header(params, &salt);
    let key = derive_key(password, params, &salt, &header)?;
    let payload = encode_payload(items)?;
    let sealed = pr_crypto::aead_seal(&key, &header, &payload)
        .map_err(|e| ImportError::Format(format!("sealing failed: {e:?}")))?;
    let mut out = header;
    out.extend_from_slice(&sealed.commit);
    out.extend_from_slice(&sealed.nonce);
    out.extend_from_slice(&sealed.ct);
    Ok(out)
}

/// Whether `file` starts like a PRX1 export.
#[must_use]
pub fn is_prx1(file: &[u8]) -> bool {
    parse_header(file).is_ok()
}

/// Opens a PRX1 file. Fails closed: wrong password and every change to the
/// file give [`ImportError::WrongPasswordOrTampered`].
///
/// # Errors
/// As described; [`ImportError::Format`] / [`ImportError::KdfParams`] for a
/// file that is not PRX1 at all.
pub fn open(file: &[u8], password: &[u8]) -> Result<Vec<ExportItem>, ImportError> {
    let (params, salt, hlen) = parse_header(file)?;
    let (header, rest) = file.split_at(hlen);
    if rest.len() < COMMIT_LEN + NONCE_LEN {
        return Err(ImportError::WrongPasswordOrTampered);
    }
    let (commit, rest) = rest.split_at(COMMIT_LEN);
    let (nonce, ct) = rest.split_at(NONCE_LEN);
    let key = derive_key(password, &params, &salt, header)?;
    let plain = pr_crypto::aead_open(&key, header, commit, nonce, ct)
        .map_err(|_| ImportError::WrongPasswordOrTampered)?;
    decode_payload(plain.expose())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<ExportItem> {
        vec![
            ExportItem {
                template: "login".into(),
                name: "Bank".into(),
                fields: vec![
                    ExportField {
                        kind: "username".into(),
                        label: "Username".into(),
                        section: None,
                        sensitive: false,
                        value: Zeroizing::new("me@bank.test".into()),
                    },
                    ExportField {
                        kind: "password".into(),
                        label: "Password".into(),
                        section: Some("Login".into()),
                        sensitive: true,
                        value: Zeroizing::new("hunter2 äöü".into()),
                    },
                ],
                uris: vec![ExportUri {
                    uri: "https://bank.test".into(),
                    match_mode: "domain".into(),
                }],
                tags: vec!["finance/bank".into()],
                notes: Zeroizing::new("PIN in safe".into()),
                favorite: true,
                reprompt: true,
                archived: false,
                attachments: vec![ExportAttachment {
                    name: "contract.pdf".into(),
                    size: 1234,
                }],
                password_history: vec![Zeroizing::new("old-pw".into())],
            },
            ExportItem {
                template: "note".into(),
                name: "Wifi".into(),
                archived: true,
                ..ExportItem::default()
            },
        ]
    }

    #[test]
    fn roundtrip() {
        let items = sample();
        let file = seal(&items, b"export pw", &KdfParams::PIN).unwrap();
        assert!(is_prx1(&file));
        // No secret in clear.
        assert!(!file.windows(7).any(|w| w == b"hunter2"));
        assert_eq!(open(&file, b"export pw").unwrap(), items);
    }

    #[test]
    fn wrong_password_and_tampering_fail_closed() {
        let file = seal(&sample(), b"export pw", &KdfParams::PIN).unwrap();
        assert_eq!(
            open(&file, b"export pW"),
            Err(ImportError::WrongPasswordOrTampered)
        );
        let hlen = parse_header(&file).unwrap().2;
        // Salt byte (inside the header): key changes, AAD changes.
        let mut t = file.clone();
        t[hlen - 1] ^= 1;
        assert_eq!(
            open(&t, b"export pw"),
            Err(ImportError::WrongPasswordOrTampered)
        );
        // Commit, nonce, ciphertext and tag bytes.
        for pos in [
            hlen,
            hlen + COMMIT_LEN,
            hlen + COMMIT_LEN + NONCE_LEN,
            file.len() - 1,
        ] {
            let mut t = file.clone();
            t[pos] ^= 0x80;
            assert_eq!(
                open(&t, b"export pw"),
                Err(ImportError::WrongPasswordOrTampered),
                "{pos}"
            );
        }
        // Truncation.
        assert_eq!(
            open(&file[..file.len() - 1], b"export pw"),
            Err(ImportError::WrongPasswordOrTampered)
        );
        assert_eq!(
            open(&file[..hlen + 10], b"export pw"),
            Err(ImportError::WrongPasswordOrTampered)
        );
    }

    #[test]
    fn header_is_strict() {
        let salt = [9u8; 32];
        let h = encode_header(&KdfParams::DEFAULT, &salt);
        let (p, s2, n) = parse_header(&h).unwrap();
        assert_eq!((p, s2, n), (KdfParams::DEFAULT, salt, h.len()));
        // Not PRX1.
        assert!(matches!(
            parse_header(b"{\"encrypted\":true}"),
            Err(ImportError::Format(_))
        ));
        // Non-shortest t (0x18 0x03 instead of 0x03).
        let mut long = h.clone();
        let tpos = 3 + 6 + 1 + 4 + 5; // after m (0x1a + 4 bytes)
        assert_eq!(long[tpos], 0x03);
        long.splice(tpos..=tpos, [0x18, 0x03]);
        assert!(matches!(parse_header(&long), Err(ImportError::Format(_))));
        // KDF bounds: m = 1 GiB refused before Argon2id.
        let mut big = h;
        big[3 + 6 + 1 + 4 + 1..3 + 6 + 1 + 4 + 5].copy_from_slice(&(1u32 << 20).to_be_bytes());
        assert!(matches!(parse_header(&big), Err(ImportError::KdfParams(_))));
    }

    #[test]
    fn aad_is_registered() {
        assert!(pr_crypto::aad_has_registered_prefix(&encode_header(
            &KdfParams::PIN,
            &[0; 32]
        )));
    }

    #[test]
    fn payload_is_padded() {
        let p = encode_payload(&sample()).unwrap();
        assert_eq!(p.len() % PAD_BLOCK, 0);
        assert_eq!(decode_payload(&p).unwrap(), sample());
    }
}
