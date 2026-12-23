// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Encrypted PassReach export **PRX1** (ADR 0685, SCR-09).
//!
//! ```text
//! file   = ExportFile   [0, "export", kdf: KdfParams, salt, [commit, nonce, ct]]
//! header = ExportHeader [0, "export", kdf: KdfParams, salt]     (spec/cddl/50-local.cddl)
//! a      = Argon2id(password, salt, kdf)                          (KdfParams bounds)
//! K      = HKDF-SHA-512(ikm = a, salt = "", info = "passreach/v1/export" ‖ header, 32)
//! ct     = aead_seal(K, aad = header, payload)                  (protocol §3.2)
//! ```
//!
//! The payload is UTF-8 JSON (`format = "passreach-export"`, `version = 2`)
//! padded with trailing spaces to a multiple of 4096 bytes. Version 2
//! (ADR 0745) adds times, the trash, passkeys, history times, linked fields,
//! app links, the user's sign and the list of what was left out; version 1
//! files are still read. A reader that knows only version 1 refuses a
//! version 2 file instead of dropping what it does not know. Every failure
//! after the header (wrong password, any flipped byte) is the one error
//! [`ImportError::WrongPasswordOrTampered`]; nothing is returned partially.
//! KDF parameters outside [`KdfParams`] bounds are refused before Argon2id
//! runs, so a crafted file cannot make the importer allocate gigabytes.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use pr_crypto::KdfParams;
use pr_crypto::{SymmetricKey, labels};
use pr_format::Wire as _;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::ImportError;

/// Payload format name.
pub const FORMAT: &str = "passreach-export";
/// Payload version written (ADR 0745); version 1 is still read.
pub const VERSION: u64 = 2;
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
    /// Empty for a `linked` field.
    pub value: Zeroizing<String>,
    /// `linked` fields: position of the target in the item's fields; `None`
    /// for a broken link.
    pub link: Option<usize>,
    /// The stored value is a boolean, not the text `true` / `false`.
    pub is_bool: bool,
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

/// A former password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportHistory {
    /// The old value. Wiped on drop.
    pub value: Zeroizing<String>,
    /// When it was replaced (seconds since 1970); `None` in version 1 files.
    pub replaced_at: Option<u64>,
}

/// A passkey with its private key (inside the sealed payload only).
#[derive(Clone, PartialEq, Eq)]
pub struct ExportPasskey {
    /// Credential id.
    pub credential_id: Vec<u8>,
    /// Relying party id.
    pub rp_id: String,
    /// User handle.
    pub user_handle: Vec<u8>,
    /// User name.
    pub user_name: String,
    /// Display name.
    pub display_name: Option<String>,
    /// COSE algorithm (-7 ES256, -8 EdDSA).
    pub alg: i64,
    /// Private key as the vault stores it. Wiped on drop.
    pub private_key: Zeroizing<Vec<u8>>,
    /// Creation time.
    pub created_at: u64,
}

impl core::fmt::Debug for ExportPasskey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExportPasskey")
            .field("rp_id", &self.rp_id)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

/// A bound Android app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportAppLink {
    /// Package name.
    pub package: String,
    /// SHA-256 of the signing certificate.
    pub cert_sha256: [u8; 32],
    /// `assetlinks` or `user`.
    pub verified_by: String,
}

/// The user's own sign for an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSigil {
    /// Letters or symbol name.
    pub text: String,
    /// Tile colour.
    pub color: u64,
}

/// An opened export.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Export {
    /// The items.
    pub items: Vec<ExportItem>,
    /// What the exporting client could not put into the file, for the whole
    /// vault (English lines without secrets).
    pub omitted: Vec<String>,
}

impl Export {
    /// One line per thing the file does not hold: whole vault first, then
    /// item by item. Names and kinds only, never a value.
    #[must_use]
    pub fn left_out(&self) -> Vec<String> {
        let mut out = self.omitted.clone();
        for it in &self.items {
            out.extend(it.left_out().map(|l| format!("{}: {l}", it.name)));
        }
        out
    }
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
    /// Attachment metadata (the content is not part of an export).
    pub attachments: Vec<ExportAttachment>,
    /// Old passwords, newest first.
    pub password_history: Vec<ExportHistory>,
    /// Creation time, if the source knows it.
    pub created_at: Option<u64>,
    /// Last modification, if the source knows it.
    pub modified_at: Option<u64>,
    /// Time it was moved to the trash, if it is there.
    pub trashed_at: Option<u64>,
    /// Passkeys.
    pub passkeys: Vec<ExportPasskey>,
    /// Android apps.
    pub app_links: Vec<ExportAppLink>,
    /// The user's own sign.
    pub sigil: Option<ExportSigil>,
    /// What the exporting client left out of this item (names and kinds).
    pub omitted: Vec<String>,
}

impl ExportItem {
    /// What the export does not hold of this item.
    pub fn left_out(&self) -> impl Iterator<Item = String> {
        self.attachments
            .iter()
            .map(|a| {
                format!(
                    "attachment \"{}\" ({} bytes): only its name is in the export, not the content",
                    a.name, a.size
                )
            })
            .chain(self.omitted.iter().cloned())
    }
}

fn wire_kdf(params: &KdfParams) -> pr_format::KdfParams {
    pr_format::KdfParams {
        m_kib: u64::from(params.m_kib()),
        t: u64::from(params.t()),
    }
}

/// Deterministic CBOR of `ExportHeader` (`spec/cddl/50-local.cddl`), the AAD.
///
/// # Errors
/// [`ImportError::Format`] if the encoder refuses the values.
pub fn encode_header(params: &KdfParams, salt: &[u8; 32]) -> Result<Vec<u8>, ImportError> {
    pr_format::ExportHeader {
        kdf: wire_kdf(params),
        salt: *salt,
    }
    .encode()
    .map_err(|e| ImportError::Format(format!("export header: {e:?}")))
}

/// Strict decode of a PRX1 file (`ExportFile`) and its KDF parameters.
///
/// # Errors
/// [`ImportError::Format`] if this is not a PRX1 file (the KDF bounds are
/// part of the schema, so out-of-range parameters land here too, before
/// Argon2id runs); [`ImportError::KdfParams`] if pr-crypto refuses them.
pub fn parse_file(file: &[u8]) -> Result<(pr_format::ExportFile, KdfParams), ImportError> {
    let f = pr_format::ExportFile::decode(file)
        .map_err(|e| ImportError::Format(format!("not a PassReach export (PRX1): {e:?}")))?;
    let m = u32::try_from(f.kdf.m_kib).map_err(|_| ImportError::KdfParams("m".to_owned()))?;
    let t = u32::try_from(f.kdf.t).map_err(|_| ImportError::KdfParams("t".to_owned()))?;
    let params = KdfParams::new(m, t, KdfParams::P)
        .map_err(|_| ImportError::KdfParams(format!("m = {m} KiB, t = {t}")))?;
    Ok((f, params))
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
fn derive_key(
    password: &[u8],
    params: &KdfParams,
    salt: &[u8; 32],
    header: &[u8],
) -> Result<SymmetricKey, ImportError> {
    let a = pr_crypto::argon2id(password, salt, params)
        .map_err(|e| ImportError::Format(format!("key derivation failed: {e:?}")))?;
    key_from_argon(a.as_bytes(), header)
}

/// `HKDF(a, EXPORT, header)` for the Argon2id output `a` (32 bytes).
fn key_from_argon(a: &[u8], header: &[u8]) -> Result<SymmetricKey, ImportError> {
    if a.len() != 32 {
        return Err(ImportError::Format(
            "key derivation failed: Argon2id output is not 32 bytes".to_owned(),
        ));
    }
    let mut k = Zeroizing::new([0u8; 32]);
    pr_crypto::hkdf(a, &[], labels::EXPORT, &[header], &mut k[..])
        .map_err(|e| ImportError::Format(format!("key derivation failed: {e:?}")))?;
    Ok(SymmetricKey::from_zeroizing(k))
}

/// A fresh random export salt (for [`seal_derived`]).
///
/// # Errors
/// [`ImportError::Format`] if randomness fails.
pub fn fresh_salt() -> Result<[u8; 32], ImportError> {
    let mut salt = [0u8; 32];
    pr_crypto::random_bytes(&mut salt)
        .map_err(|e| ImportError::Format(format!("randomness: {e:?}")))?;
    Ok(salt)
}

/// Like [`seal`], but the caller ran `a = Argon2id(password, salt, params)`
/// itself (the browser's isolated KDF instance, ADR 0304/0544); the
/// password never reaches this crate. `salt` must come from [`fresh_salt`].
///
/// # Errors
/// [`ImportError::Format`] if `a` is not 32 bytes or sealing fails.
pub fn seal_derived(
    export: &Export,
    params: &KdfParams,
    salt: [u8; 32],
    a: &[u8],
) -> Result<Vec<u8>, ImportError> {
    let header = encode_header(params, &salt)?;
    let key = key_from_argon(a, &header)?;
    seal_with_key(export, params, salt, &header, &key)
}

fn seal_with_key(
    export: &Export,
    params: &KdfParams,
    salt: [u8; 32],
    header: &[u8],
    key: &SymmetricKey,
) -> Result<Vec<u8>, ImportError> {
    let payload = encode_payload(export)?;
    let sealed = pr_crypto::aead_seal(key, header, &payload)
        .map_err(|e| ImportError::Format(format!("sealing failed: {e:?}")))?;
    pr_format::ExportFile {
        kdf: wire_kdf(params),
        salt,
        sealed: pr_format::SealedLocal {
            commit: sealed.commit,
            nonce: sealed.nonce,
            ct: sealed.ct,
        },
    }
    .encode()
    .map_err(|e| ImportError::Format(format!("export file: {e:?}")))
}

/// Like [`open`], but with `a = Argon2id(password, f.salt, params)` from
/// [`parse_file`]'s values, computed by the caller. Fails closed the same
/// way.
///
/// # Errors
/// As [`open`].
pub fn open_derived(file: &[u8], a: &[u8]) -> Result<Export, ImportError> {
    let (f, params) = parse_file(file)?;
    let header = encode_header(&params, &f.salt)?;
    let key = key_from_argon(a, &header)?;
    open_with_key(&f, &header, &key)
}

fn open_with_key(
    f: &pr_format::ExportFile,
    header: &[u8],
    key: &SymmetricKey,
) -> Result<Export, ImportError> {
    let plain = pr_crypto::aead_open(key, header, &f.sealed.commit, &f.sealed.nonce, &f.sealed.ct)
        .map_err(|_| ImportError::WrongPasswordOrTampered)?;
    decode_payload(plain.expose())
}

fn opt_str(v: Option<&String>) -> Value {
    v.map_or(Value::Null, |s| Value::String(s.clone()))
}

pub(crate) fn item_json(it: &ExportItem) -> Value {
    json!({
        "template": it.template,
        "name": it.name,
        "fields": it.fields.iter().map(|f| json!({
            "kind": f.kind,
            "label": f.label,
            "section": opt_str(f.section.as_ref()),
            "sensitive": f.sensitive,
            "value": f.value.as_str(),
            "link": f.link,
            "bool": f.is_bool,
        })).collect::<Vec<_>>(),
        "uris": it.uris.iter().map(|u| json!({"uri": u.uri, "match": u.match_mode})).collect::<Vec<_>>(),
        "tags": it.tags,
        "notes": it.notes.as_str(),
        "favorite": it.favorite,
        "reprompt": it.reprompt,
        "archived": it.archived,
        "attachments": it.attachments.iter().map(|a| json!({"name": a.name, "size": a.size})).collect::<Vec<_>>(),
        "password_history": it.password_history.iter().map(|p| json!({
            "value": p.value.as_str(),
            "replaced_at": p.replaced_at,
        })).collect::<Vec<_>>(),
        "created_at": it.created_at,
        "modified_at": it.modified_at,
        "trashed_at": it.trashed_at,
        "passkeys": it.passkeys.iter().map(|p| json!({
            "credential_id": B64.encode(&p.credential_id),
            "rp_id": p.rp_id,
            "user_handle": B64.encode(&p.user_handle),
            "user_name": p.user_name,
            "display_name": p.display_name,
            "alg": p.alg,
            "private_key": Zeroizing::new(B64.encode(p.private_key.as_slice())).as_str(),
            "created_at": p.created_at,
        })).collect::<Vec<_>>(),
        "app_links": it.app_links.iter().map(|a| json!({
            "package": a.package,
            "cert_sha256": B64.encode(a.cert_sha256),
            "verified_by": a.verified_by,
        })).collect::<Vec<_>>(),
        "sigil": it.sigil.as_ref().map(|s| json!({"text": s.text, "color": s.color})),
        "omitted": it.omitted,
    })
}

/// Serialises `export` into the padded JSON payload.
///
/// # Errors
/// [`ImportError::Format`] if serialisation fails.
pub fn encode_payload(export: &Export) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let doc = json!({
        "format": FORMAT,
        "version": VERSION,
        "omitted": export.omitted,
        "items": export.items.iter().map(item_json).collect::<Vec<_>>(),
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

fn time(o: &Map<String, Value>, k: &str) -> Result<Option<u64>, ImportError> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| bad(&format!("\"{k}\" is not a time"))),
    }
}

fn bytes(o: &Map<String, Value>, k: &str) -> Result<Vec<u8>, ImportError> {
    let text = o
        .get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(&format!("missing \"{k}\"")))?;
    B64.decode(text)
        .map_err(|_| bad(&format!("\"{k}\" is not base64url")))
}

fn texts(o: &Map<String, Value>, k: &str) -> Result<Vec<String>, ImportError> {
    arr(o, k)?
        .iter()
        .map(|t| {
            t.as_str()
                .map(str::to_owned)
                .ok_or_else(|| bad(&format!("an entry of \"{k}\" is not text")))
        })
        .collect()
}

fn passkey_from(v: &Value) -> Result<ExportPasskey, ImportError> {
    let o = obj(v)?;
    Ok(ExportPasskey {
        credential_id: bytes(o, "credential_id")?,
        rp_id: s(o, "rp_id")?,
        user_handle: bytes(o, "user_handle")?,
        user_name: s(o, "user_name")?,
        display_name: o
            .get("display_name")
            .and_then(Value::as_str)
            .map(str::to_owned),
        alg: o
            .get("alg")
            .and_then(Value::as_i64)
            .ok_or_else(|| bad("passkey without algorithm"))?,
        private_key: Zeroizing::new(bytes(o, "private_key")?),
        created_at: time(o, "created_at")?.unwrap_or(0),
    })
}

fn app_link_from(v: &Value) -> Result<ExportAppLink, ImportError> {
    let o = obj(v)?;
    Ok(ExportAppLink {
        package: s(o, "package")?,
        cert_sha256: bytes(o, "cert_sha256")?
            .try_into()
            .map_err(|_| bad("app certificate hash is not 32 bytes"))?,
        verified_by: s(o, "verified_by")?,
    })
}

/// Version 1 wrote the plain old value, version 2 an object with its time.
fn history_from(v: &Value) -> Result<ExportHistory, ImportError> {
    if let Some(old) = v.as_str() {
        return Ok(ExportHistory {
            value: Zeroizing::new(old.to_owned()),
            replaced_at: None,
        });
    }
    let o = obj(v)?;
    Ok(ExportHistory {
        value: Zeroizing::new(s(o, "value")?),
        replaced_at: time(o, "replaced_at")?,
    })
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
            link: match f.get("link") {
                None | Some(Value::Null) => None,
                Some(l) => Some(
                    l.as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or_else(|| bad("link is not a position"))?,
                ),
            },
            is_bool: b(f, "bool"),
        });
    }
    if fields
        .iter()
        .any(|f| f.link.is_some_and(|l| l >= fields.len()))
    {
        return Err(bad("a linked field points outside the item"));
    }
    let mut uris = Vec::new();
    for u in arr(o, "uris")? {
        let u = obj(u)?;
        uris.push(ExportUri {
            uri: s(u, "uri")?,
            match_mode: s(u, "match")?,
        });
    }
    let mut attachments = Vec::new();
    for a in arr(o, "attachments")? {
        let a = obj(a)?;
        attachments.push(ExportAttachment {
            name: s(a, "name")?,
            size: a.get("size").and_then(Value::as_u64).unwrap_or(0),
        });
    }
    Ok(ExportItem {
        template: s(o, "template")?,
        name: s(o, "name")?,
        fields,
        uris,
        tags: texts(o, "tags")?,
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
        password_history: arr(o, "password_history")?
            .iter()
            .map(history_from)
            .collect::<Result<_, _>>()?,
        created_at: time(o, "created_at")?,
        modified_at: time(o, "modified_at")?,
        trashed_at: time(o, "trashed_at")?,
        passkeys: arr(o, "passkeys")?
            .iter()
            .map(passkey_from)
            .collect::<Result<_, _>>()?,
        app_links: arr(o, "app_links")?
            .iter()
            .map(app_link_from)
            .collect::<Result<_, _>>()?,
        sigil: match o.get("sigil") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let g = obj(v)?;
                Some(ExportSigil {
                    text: s(g, "text")?,
                    color: g
                        .get("color")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| bad("sign without colour"))?,
                })
            }
        },
        omitted: texts(o, "omitted")?,
    })
}

/// Parses a payload produced by [`encode_payload`].
///
/// # Errors
/// [`ImportError::Format`] for anything that is not a payload of a known version.
pub fn decode_payload(bytes: &[u8]) -> Result<Export, ImportError> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| bad("not JSON"))?;
    let o = obj(&doc)?;
    if o.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(bad("unknown format"));
    }
    if !o
        .get("version")
        .and_then(Value::as_u64)
        .is_some_and(|v| (1..=VERSION).contains(&v))
    {
        return Err(bad("unsupported version"));
    }
    Ok(Export {
        items: arr(o, "items")?
            .iter()
            .map(item_from)
            .collect::<Result<_, _>>()?,
        omitted: texts(o, "omitted")?,
    })
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
/// Seals `export` with `password` (caller passes `UTF-8(NFKC(password))`)
/// into an `ExportFile`.
///
/// # Errors
/// [`ImportError::Format`] if randomness, KDF or sealing fail.
pub fn seal(export: &Export, password: &[u8], params: &KdfParams) -> Result<Vec<u8>, ImportError> {
    let salt = fresh_salt()?;
    let header = encode_header(params, &salt)?;
    let key = derive_key(password, params, &salt, &header)?;
    seal_with_key(export, params, salt, &header, &key)
}

/// Whether `file` is a well-formed PRX1 export.
#[must_use]
pub fn is_prx1(file: &[u8]) -> bool {
    parse_file(file).is_ok()
}

#[cfg(any(not(target_arch = "wasm32"), feature = "wasm-kdf"))]
/// Opens a PRX1 file. Fails closed: a wrong password and every change to the
/// sealed part or the header values give
/// [`ImportError::WrongPasswordOrTampered`].
///
/// # Errors
/// As described; [`ImportError::Format`] / [`ImportError::KdfParams`] for a
/// file that is not a well-formed PRX1 export.
pub fn open(file: &[u8], password: &[u8]) -> Result<Export, ImportError> {
    let (f, params) = parse_file(file)?;
    let header = encode_header(&params, &f.salt)?;
    let key = derive_key(password, &params, &f.salt, &header)?;
    open_with_key(&f, &header, &key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_path_interoperates_with_password_path() {
        let params = KdfParams::PIN;
        let salt = fresh_salt().expect("salt");
        let a = pr_crypto::argon2id(b"export-pw", &salt, &params).expect("argon");
        let file = seal_derived(&sample(), &params, salt, a.as_bytes()).expect("seal");
        let back = open(&file, b"export-pw").expect("open");
        assert_eq!(back.items.len(), 2);
        let again = open_derived(&file, a.as_bytes()).expect("open derived");
        assert_eq!(again.items[0].name, "Bank");
        assert!(open_derived(&file, &[0u8; 32]).is_err());
        assert!(open_derived(&file, &[0u8; 31]).is_err());
    }

    fn field(kind: &str, value: &str) -> ExportField {
        ExportField {
            kind: kind.into(),
            label: kind.into(),
            section: None,
            sensitive: kind == "password",
            value: Zeroizing::new(value.into()),
            link: None,
            is_bool: false,
        }
    }

    fn sample() -> Export {
        let items = vec![
            ExportItem {
                template: "login".into(),
                name: "Bank".into(),
                fields: vec![
                    field("username", "me@bank.test"),
                    ExportField {
                        section: Some("Login".into()),
                        ..field("password", "hunter2 äöü")
                    },
                    ExportField {
                        link: Some(1),
                        ..field("linked", "")
                    },
                    ExportField {
                        is_bool: true,
                        ..field("boolean", "true")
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
                attachments: vec![ExportAttachment {
                    name: "contract.pdf".into(),
                    size: 1234,
                }],
                password_history: vec![ExportHistory {
                    value: Zeroizing::new("old-pw".into()),
                    replaced_at: Some(1_700_000_000),
                }],
                created_at: Some(1_600_000_000),
                modified_at: Some(1_700_000_001),
                passkeys: vec![ExportPasskey {
                    credential_id: vec![1, 2, 3],
                    rp_id: "bank.test".into(),
                    user_handle: vec![4],
                    user_name: "me".into(),
                    display_name: Some("Me".into()),
                    alg: -7,
                    private_key: Zeroizing::new(vec![7; 32]),
                    created_at: 1_650_000_000,
                }],
                app_links: vec![ExportAppLink {
                    package: "test.bank".into(),
                    cert_sha256: [9; 32],
                    verified_by: "user".into(),
                }],
                sigil: Some(ExportSigil {
                    text: "BK".into(),
                    color: 3,
                }),
                omitted: vec!["1 merge conflict value".into()],
                ..ExportItem::default()
            },
            ExportItem {
                template: "note".into(),
                name: "Wifi".into(),
                archived: true,
                trashed_at: Some(1_700_000_002),
                ..ExportItem::default()
            },
        ];
        Export {
            items,
            omitted: vec!["1 damaged item".into()],
        }
    }

    #[test]
    fn version_1_payloads_are_still_read_and_later_ones_refused() {
        let v1 = br#"{"format":"passreach-export","version":1,"items":[{"template":"login","name":"Old","fields":[{"kind":"password","label":"P","section":null,"sensitive":true,"value":"x"}],"uris":[],"tags":["a"],"notes":"","favorite":false,"reprompt":false,"archived":false,"attachments":[],"password_history":["older"]}]}   "#;
        let e = decode_payload(v1).unwrap();
        assert_eq!(e.items[0].password_history[0].value.as_str(), "older");
        assert_eq!(e.items[0].password_history[0].replaced_at, None);
        assert_eq!(e.items[0].created_at, None);
        let v3 = br#"{"format":"passreach-export","version":3,"items":[]}"#;
        assert!(decode_payload(v3).is_err());
    }

    #[test]
    fn left_out_names_everything_and_debug_hides_the_key() {
        let l = sample().left_out();
        assert_eq!(l.len(), 3, "{l:?}");
        assert_eq!(l[0], "1 damaged item");
        assert!(l[1].contains("contract.pdf") && l[2].contains("conflict"));
        assert!(!format!("{:?}", sample().items[0].passkeys).contains("7, 7"));
    }

    #[test]
    fn malformed_payloads_are_refused() {
        let good = String::from_utf8(encode_payload(&sample()).unwrap().to_vec()).unwrap();
        for (from, to) in [
            ("\"link\":1", "\"link\":9"),
            ("\"link\":1", "\"link\":\"x\""),
            ("\"credential_id\":\"AQID\"", "\"credential_id\":\"!\""),
            ("\"alg\":-7", "\"alg\":\"x\""),
            ("\"color\":3", "\"color\":null"),
            ("\"created_at\":1600000000", "\"created_at\":\"x\""),
            ("\"tags\":[\"finance/bank\"]", "\"tags\":[1]"),
            ("\"uris\":[", "\"uris\":7,\"x\":["),
        ] {
            let broken = good.replacen(from, to, 1);
            assert_ne!(broken, good, "{from}");
            assert!(decode_payload(broken.as_bytes()).is_err(), "{to}");
        }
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
        // ExportFile = 85 00 66 "export" | kdf (1 + 13 + 5 + 1 + 1 = 21 bytes)
        // | 58 20 salt | 83 58 20 commit 58 18 nonce 5a len ct.
        let salt_at = 1 + 1 + 7 + 21 + 2;
        let commit_at = salt_at + 32 + 1 + 2;
        let nonce_at = commit_at + 32 + 2;
        assert_eq!(&file[salt_at - 2..salt_at], &[0x58, 0x20]);
        assert_eq!(&file[nonce_at - 2..nonce_at], &[0x58, 0x18]);
        for pos in [
            salt_at,
            salt_at + 31,
            commit_at,
            nonce_at,
            nonce_at + 30,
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
        // t = 3 -> 4 (still in bounds): different key and AAD.
        let t_at = salt_at - 2 - 2;
        assert_eq!(file[t_at], 0x03);
        let mut t = file.clone();
        t[t_at] = 0x04;
        assert_eq!(
            open(&t, b"export pw"),
            Err(ImportError::WrongPasswordOrTampered)
        );
        // Truncation and trailing bytes are not PRX1 at all.
        assert!(matches!(
            open(&file[..file.len() - 1], b"export pw"),
            Err(ImportError::Format(_))
        ));
        let mut longer = file.clone();
        longer.push(0);
        assert!(matches!(
            open(&longer, b"export pw"),
            Err(ImportError::Format(_))
        ));
    }

    #[test]
    fn header_is_strict() {
        let file = seal(&Export::default(), b"pw", &KdfParams::PIN).unwrap();
        let (f, p) = parse_file(&file).unwrap();
        assert_eq!(p, KdfParams::PIN);
        assert_eq!(
            encode_header(&p, &f.salt).unwrap(),
            [&[0x84u8, 0x00, 0x66][..], b"export", &file[9..9 + 21 + 34]].concat()
        );
        assert!(matches!(
            parse_file(b"{\"encrypted\":true}"),
            Err(ImportError::Format(_))
        ));
        // m = 1 GiB: refused by the schema before Argon2id.
        let m_at = 9 + 1 + 13 + 1;
        assert_eq!(file[m_at - 1], 0x1a);
        let mut big = file.clone();
        big[m_at..m_at + 4].copy_from_slice(&(1u32 << 20).to_be_bytes());
        assert!(matches!(parse_file(&big), Err(ImportError::Format(_))));
    }

    #[test]
    fn aad_is_registered() {
        let h = encode_header(&KdfParams::PIN, &[0; 32]).unwrap();
        assert!(pr_crypto::aad_has_registered_prefix(&h));
    }

    #[test]
    fn payload_is_padded() {
        let p = encode_payload(&sample()).unwrap();
        assert_eq!(p.len() % PAD_BLOCK, 0);
        assert_eq!(decode_payload(&p).unwrap(), sample());
    }
}
