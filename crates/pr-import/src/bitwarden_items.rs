// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The items of a decrypted Bitwarden JSON export (ADR 0684, ADR 0745).
//!
//! Every object is read by taking its keys out ([`Obj`]). What is left at
//! the end is unknown here, and every key of it that holds something is
//! named in the notes: a key this importer forgets, or one that Bitwarden
//! adds later, cannot disappear without a trace.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::ImportError;
use crate::passreach::{ExportField, ExportHistory, ExportItem, ExportPasskey, ExportUri};
use crate::record::{Entry, Note, Records, match_mode, position, text_kind};

/// A key name of the file, safe to print.
pub(crate) fn printable(key: &str) -> String {
    key.chars().filter(|c| !c.is_control()).take(60).collect()
}

fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(false) => true,
        Value::Bool(true) => false,
        Value::Number(n) => n.as_u64() == Some(0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.iter().all(is_empty),
        Value::Object(o) => o.values().all(is_empty),
    }
}

/// An object whose keys are taken out one by one.
struct Obj {
    path: &'static str,
    map: Map<String, Value>,
}

impl Obj {
    /// `None` if `v` is not an object.
    fn new(path: &'static str, v: Value) -> Option<Self> {
        match v {
            Value::Object(map) => Some(Self { path, map }),
            _ => None,
        }
    }

    fn take(&mut self, k: &str) -> Value {
        self.map.remove(k).unwrap_or(Value::Null)
    }

    /// Internal ids and markers of Bitwarden that mean nothing elsewhere.
    fn ignore(&mut self, keys: &[&str]) {
        for k in keys {
            self.map.remove(*k);
        }
    }

    /// A text; numbers and booleans count as their text. Empty is `None`.
    /// Anything else stays in the object and is reported as unknown.
    fn text(&mut self, k: &str) -> Option<String> {
        match self.map.get(k)? {
            Value::String(_) | Value::Number(_) | Value::Bool(_) | Value::Null => {}
            Value::Array(_) | Value::Object(_) => return None,
        }
        match self.map.remove(k)? {
            Value::String(s) if !s.is_empty() => Some(s),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn list(&mut self, k: &str) -> Vec<Value> {
        match self.map.get(k) {
            Some(Value::Array(_)) => match self.map.remove(k) {
                Some(Value::Array(a)) => a,
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn child(&mut self, k: &'static str) -> Self {
        let map = match self.map.get(k) {
            Some(Value::Object(_)) => match self.map.remove(k) {
                Some(Value::Object(m)) => m,
                _ => Map::new(),
            },
            _ => Map::new(),
        };
        Self { path: k, map }
    }

    /// The names of the keys nobody took although they hold something.
    fn rest(self) -> Vec<String> {
        self.map
            .iter()
            .filter(|(_, v)| !is_empty(v))
            .map(|(k, _)| {
                if self.path.is_empty() {
                    printable(k)
                } else {
                    format!("{}.{}", self.path, printable(k))
                }
            })
            .collect()
    }
}

/// Seconds since 1970 of `YYYY-MM-DDThh:mm:ss[.fff](Z|±hh:mm)`.
fn time(s: &str) -> Option<u64> {
    let num = |a: usize, b: usize| -> Option<i64> {
        let part = s.get(a..b)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let sep = s.as_bytes();
    if sep.get(4) != Some(&b'-') || sep.get(7) != Some(&b'-') || sep.get(13) != Some(&b':') {
        return None;
    }
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, min, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || sec > 60 {
        return None;
    }
    let zone = s
        .get(19..)?
        .trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = match zone.as_bytes().first() {
        None | Some(b'Z') => 0,
        Some(sign @ (b'+' | b'-')) => {
            let hh: i64 = zone.get(1..3)?.parse().ok()?;
            let mm: i64 = zone.get(4..6)?.parse().ok()?;
            (hh * 3600 + mm * 60) * if *sign == b'-' { -1 } else { 1 }
        }
        Some(_) => return None,
    };
    // Days from civil (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + h * 3600 + min * 60 + sec - offset).ok()
}

/// The 32-byte scalar of an unencrypted PKCS#8 P-256 key: the outer
/// structure must name id-ecPublicKey and prime256v1, and the ECPrivateKey
/// (RFC 5915) must be version 1 with a 32-byte octet string.
fn p256_scalar(pkcs8: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    /// Splits one DER element off `d`: `(content, rest)`.
    fn der(d: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&t, d) = d.split_first()?;
        let (&l, mut d) = d.split_first()?;
        let len = match l {
            0..=0x7f => usize::from(l),
            0x81 | 0x82 => {
                let (n, rest) = d.split_at_checked(usize::from(l & 0x7f))?;
                d = rest;
                n.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b))
            }
            _ => return None,
        };
        if t != tag {
            return None;
        }
        d.split_at_checked(len)
    }
    const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let (seq, _) = der(pkcs8, 0x30)?;
    let (version, seq) = der(seq, 0x02)?;
    let (alg, seq) = der(seq, 0x30)?;
    let (oid, alg) = der(alg, 0x06)?;
    let (curve, _) = der(alg, 0x06)?;
    let (key, _) = der(seq, 0x04)?;
    let (ec, _) = der(key, 0x30)?;
    let (ec_version, ec) = der(ec, 0x02)?;
    let (d, _) = der(ec, 0x04)?;
    let ok = version == [0] && ec_version == [1] && oid == EC_PUBLIC_KEY && curve == PRIME256V1;
    (ok && pr_crypto::webauthn::Es256Key::from_bytes(d).is_ok()).then(|| Zeroizing::new(d.to_vec()))
}

/// Bitwarden writes a credential id as a UUID, or as `b64.<base64url>` for
/// ids of another length.
fn credential_id(s: &str) -> Option<Vec<u8>> {
    if let Some(b) = s.strip_prefix("b64.") {
        return b64url(b).filter(|b| !b.is_empty());
    }
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    // from_str_radix alone would also take "+f".
    if hex.len() != 32 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    hex.chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    B64URL.decode(s.trim_end_matches('=')).ok()
}

/// Things that are the same for many items and get one line for the file.
#[derive(Default)]
struct Totals {
    default_match: usize,
    prefix_match: usize,
    password_dates: usize,
    passkey_names: usize,
    addresses: usize,
}

/// One item while it is read.
struct Reader<'a> {
    item: ExportItem,
    notes: Vec<String>,
    totals: &'a mut Totals,
    /// Bitwarden's `linkedId` of the built-in fields read so far, with the
    /// position of the field that holds the value.
    linkable: BTreeMap<u64, usize>,
}

impl Reader<'_> {
    fn note(&mut self, text: String) {
        self.notes.push(text);
    }

    fn unknown(&mut self, o: Obj) {
        for k in o.rest() {
            self.note(format!(
                "\"{k}\" is unknown to PassReach and was not taken over"
            ));
        }
    }

    fn field(&mut self, kind: &str, label: &str, value: String, linked: &[u64]) {
        for id in linked {
            self.linkable.insert(*id, self.item.fields.len());
        }
        self.item.fields.push(ExportField {
            kind: kind.to_owned(),
            label: label.to_owned(),
            section: None,
            sensitive: matches!(
                kind,
                "password" | "totp" | "secret" | "card_number" | "cvv" | "ssh_private"
            ),
            value: Zeroizing::new(value),
            link: None,
            is_bool: false,
        });
    }

    /// Takes texts out of `o` as fields: key, kind, label, `linkedId`.
    fn fields(&mut self, o: &mut Obj, spec: &[(&str, &str, &str, u64)]) {
        for (key, kind, label, linked) in spec {
            if let Some(v) = o.text(key) {
                self.field(kind, label, v, &[*linked]);
            }
        }
    }

    fn date(&mut self, o: &mut Obj, key: &str) -> Option<u64> {
        let text = o.text(key)?;
        let t = time(&text);
        if t.is_none() {
            self.note(format!("\"{key}\" is not a readable date"));
        }
        t
    }

    fn login(&mut self, mut o: Obj) {
        self.fields(
            &mut o,
            &[
                ("username", "username", "Username", 100),
                ("password", "password", "Password", 101),
                ("totp", "totp", "One-time code", 102),
            ],
        );
        let code = self.item.fields.iter().find(|f| f.kind == "totp");
        if let Some(note) = code.and_then(|f| crate::otp::code_note(&f.value)) {
            self.note(note);
        }
        for (n, u) in o.list("uris").into_iter().enumerate() {
            let Some(mut u) = Obj::new("login.uris", u) else {
                self.note("an address is not readable".to_owned());
                continue;
            };
            u.ignore(&["uriChecksum"]);
            let rule = u.take("match");
            if let Some(uri) = u.text("uri") {
                let mode = match (rule.is_null(), rule.as_u64()) {
                    (true, _) => {
                        self.totals.default_match += 1;
                        match_mode(None)
                    }
                    (false, Some(rule)) if rule <= 5 => {
                        match rule {
                            2 => self.totals.prefix_match += 1,
                            4 => self.note(format!(
                                "address {} is a regular expression: here it has to match the whole address, upper and lower case as written; Bitwarden is content with a part",
                                n + 1
                            )),
                            _ => {}
                        }
                        match_mode(Some(rule))
                    }
                    _ => {
                        self.note(format!(
                            "address {} has an unknown match rule; it is never filled",
                            n + 1
                        ));
                        "never"
                    }
                };
                self.item.uris.push(ExportUri {
                    uri,
                    match_mode: mode.to_owned(),
                });
            }
            self.unknown(u);
        }
        // Older exports name one address outside the list.
        if let Some(uri) = o.text("uri")
            && !self.item.uris.iter().any(|u| u.uri == uri)
        {
            self.item.uris.push(ExportUri {
                uri,
                match_mode: match_mode(None).to_owned(),
            });
        }
        if o.text("passwordRevisionDate").is_some() {
            self.totals.password_dates += 1;
        }
        for c in o.list("fido2Credentials") {
            self.passkey(c);
        }
        self.unknown(o);
    }

    fn passkey(&mut self, v: Value) {
        let Some(mut o) = Obj::new("login.fido2Credentials", v) else {
            self.note("a passkey is not readable".to_owned());
            return;
        };
        let rp_id = o.text("rpId").unwrap_or_default();
        let id = o.text("credentialId").and_then(|s| credential_id(&s));
        let es256 = o.text("keyType").as_deref() == Some("public-key")
            && o.text("keyAlgorithm").as_deref() == Some("ECDSA")
            && o.text("keyCurve").as_deref() == Some("P-256");
        let key = o
            .text("keyValue")
            .map(Zeroizing::new)
            .and_then(|s| b64url(&s).map(Zeroizing::new));
        let key = key.and_then(|k| p256_scalar(&k));
        let handle = o
            .text("userHandle")
            .map_or(Some(Vec::new()), |s| b64url(&s));
        let user_name = o.text("userName").unwrap_or_default();
        let display_name = o.text("userDisplayName");
        let created = self.date(&mut o, "creationDate");
        // PassReach signs with counter 0 (docs/08 §4). A site that saw a
        // higher one may refuse that.
        let counter = o.text("counter").unwrap_or_default();
        let discoverable = o.text("discoverable");
        if o.text("rpName").is_some() {
            self.totals.passkey_names += 1;
        }
        self.unknown(o);
        let problem = match (&id, &key, &handle) {
            _ if rp_id.is_empty() => "it names no website",
            _ if !es256 => "its key type is not supported",
            (None, ..) => "its credential id is not readable",
            (_, None, _) => "its key is not readable",
            (.., None) => "its user id is not readable",
            _ => "",
        };
        match (id, key, handle) {
            (Some(credential_id), Some(private_key), Some(user_handle)) if problem.is_empty() => {
                if !matches!(counter.as_str(), "" | "0") {
                    self.note(format!(
                        "passkey for {rp_id}: Bitwarden counted its uses ({counter}), PassReach does not; if the site refuses it, register it again"
                    ));
                }
                if discoverable.is_some_and(|d| !d.eq_ignore_ascii_case("true")) {
                    self.note(format!(
                        "passkey for {rp_id}: Bitwarden offers it only after the user name; PassReach also offers it without one"
                    ));
                }
                self.item.passkeys.push(ExportPasskey {
                    credential_id,
                    rp_id,
                    user_handle,
                    user_name,
                    display_name,
                    alg: pr_crypto::webauthn::COSE_ES256,
                    private_key,
                    created_at: created.unwrap_or(0),
                });
            }
            _ => self.note(format!("passkey for {rp_id} not taken over: {problem}")),
        }
    }

    fn card(&mut self, mut o: Obj) {
        self.fields(
            &mut o,
            &[
                ("cardholderName", "text", "Cardholder name", 300),
                ("brand", "text", "Brand", 304),
                ("number", "card_number", "Card number", 305),
            ],
        );
        let month = o.text("expMonth").unwrap_or_default();
        let year = o.text("expYear").unwrap_or_default();
        let date = match (month.is_empty(), year.is_empty()) {
            (true, true) => None,
            (true, false) => Some(year),
            (false, true) => Some(month),
            (false, false) => Some(format!("{month:0>2}/{year}")),
        };
        if let Some(date) = date {
            self.field("month_year", "Expiry date", date, &[301, 302]);
        }
        self.fields(&mut o, &[("code", "cvv", "Security code", 303)]);
        self.unknown(o);
    }

    fn identity(&mut self, mut o: Obj) {
        self.fields(
            &mut o,
            &[
                ("title", "text", "Title", 400),
                ("firstName", "text", "First name", 416),
                ("middleName", "text", "Middle name", 401),
                ("lastName", "text", "Last name", 417),
                ("company", "text", "Company", 409),
                ("email", "email", "Email", 410),
                ("phone", "phone", "Phone", 411),
                ("username", "username", "Username", 413),
                ("ssn", "secret", "Social security number", 412),
                ("passportNumber", "secret", "Passport number", 414),
                ("licenseNumber", "secret", "Licence number", 415),
            ],
        );
        let mut parts = Vec::new();
        let mut linked = Vec::new();
        for (key, id) in [
            ("address1", 402),
            ("address2", 403),
            ("address3", 404),
            ("city", 405),
            ("state", 406),
            ("postalCode", 407),
            ("country", 408),
        ] {
            if let Some(v) = o.text(key) {
                parts.push(v);
                linked.push(id);
            }
        }
        if !parts.is_empty() {
            if parts.len() > 1 {
                self.totals.addresses += 1;
            }
            self.field("multiline", "Address", parts.join("\n"), &linked);
        }
        self.unknown(o);
    }

    fn ssh_key(&mut self, mut o: Obj) {
        self.fields(
            &mut o,
            &[
                ("privateKey", "ssh_private", "Private key", 0),
                ("publicKey", "ssh_public", "Public key", 0),
                ("keyFingerprint", "text", "Fingerprint", 0),
                ("fingerprint", "text", "Fingerprint", 0),
            ],
        );
        self.unknown(o);
    }

    fn custom(&mut self, list: Vec<Value>) {
        let first = self.item.fields.len();
        for f in list {
            let Some(mut o) = Obj::new("fields", f) else {
                self.note("a custom field is not readable".to_owned());
                continue;
            };
            let label = o.text("name").unwrap_or_else(|| {
                self.notes
                    .push("a custom field without a name is now called \"field\"".to_owned());
                "field".to_owned()
            });
            let kind = o.take("type");
            let linked = o.take("linkedId").as_u64();
            let value = o.text("value").unwrap_or_default();
            match kind.as_u64() {
                None if !kind.is_null() => {
                    self.note(format!(
                        "custom field \"{label}\" has an unknown type; taken over as hidden text"
                    ));
                    self.field("secret", &label, value, &[]);
                }
                None | Some(0) => {
                    let kind = text_kind(&value, false);
                    self.field(kind, &label, value, &[]);
                }
                Some(1) => self.field("secret", &label, value, &[]),
                Some(2) if !matches!(value.as_str(), "" | "true" | "false") => {
                    self.note(format!(
                        "custom field \"{label}\" is a checkbox that is neither on nor off; its value is taken over as text"
                    ));
                    self.field(text_kind(&value, false), &label, value, &[]);
                }
                Some(2) => {
                    let on = (value == "true").to_string();
                    self.field("boolean", &label, on, &[]);
                    if let Some(f) = self.item.fields.last_mut() {
                        f.is_bool = true;
                    }
                }
                Some(3) => {
                    if !value.is_empty() {
                        self.note(format!(
                            "linked field \"{label}\" also holds a value of its own; that value was not taken over"
                        ));
                    }
                    match linked.and_then(|id| self.linkable.get(&id).copied()) {
                        Some(target) if target < first => {
                            self.field("linked", &label, String::new(), &[]);
                            if let Some(f) = self.item.fields.last_mut() {
                                f.link = Some(target);
                            }
                            if matches!(linked, Some(301 | 302 | 402..=408)) {
                                self.note(format!(
                                    "linked field \"{label}\" now shows the whole date or address"
                                ));
                            }
                        }
                        _ => self.note(format!(
                            "linked field \"{label}\" not taken over: the field it shows is empty or does not exist in PassReach"
                        )),
                    }
                }
                Some(n) => {
                    self.note(format!(
                        "custom field \"{label}\" has the unknown type {n}; taken over as hidden text"
                    ));
                    self.field("secret", &label, value, &[]);
                }
            }
            self.unknown(o);
        }
    }

    /// An item of a type this importer does not know: a note that holds
    /// every value of the type's own objects as a hidden field.
    fn other_type(&mut self, ty: &str, o: &mut Obj) {
        fn walk(r: &mut Reader<'_>, path: &str, v: Value) {
            match v {
                Value::Object(m) => {
                    for (k, v) in m {
                        walk(r, &format!("{path}.{}", printable(&k)), v);
                    }
                }
                Value::Array(a) => {
                    for (n, v) in a.into_iter().enumerate() {
                        walk(r, &format!("{path}.{}", n + 1), v);
                    }
                }
                Value::Null => {}
                Value::String(s) if s.is_empty() => {}
                Value::String(s) => r.field("secret", path, s, &[]),
                other => r.field("secret", path, other.to_string(), &[]),
            }
        }
        self.note(format!(
            "item type {ty} is unknown to PassReach; taken over as a note with all its values as hidden fields"
        ));
        let own: Vec<String> = o
            .map
            .iter()
            .filter(|(_, v)| v.is_object())
            .map(|(k, _)| k.clone())
            .collect();
        for k in own {
            let v = o.take(&k);
            walk(self, &printable(&k), v);
        }
    }
}

/// Names by id of the folders or collections.
fn names(list: Vec<Value>, path: &'static str, notes: &mut Vec<Note>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for f in list {
        let unreadable = Note {
            position: 0,
            text: format!("an entry of \"{path}\" is not readable"),
        };
        let Some(mut o) = Obj::new(path, f) else {
            notes.push(unreadable);
            continue;
        };
        o.ignore(&["organizationId", "externalId", "object"]);
        match (o.text("id"), o.text("name")) {
            (Some(id), Some(name)) => {
                out.insert(id, name);
            }
            _ => notes.push(unreadable),
        }
        for k in o.rest() {
            notes.push(Note {
                position: 0,
                text: format!("\"{k}\" is unknown to PassReach and was not taken over"),
            });
        }
    }
    out
}

fn entry(
    n: usize,
    v: Value,
    folders: &HashMap<String, String>,
    collections: &HashMap<String, String>,
    used: &mut BTreeSet<String>,
    totals: &mut Totals,
) -> (Entry, Vec<Note>) {
    let position = position(n + 1);
    let Some(mut o) = Obj::new("", v) else {
        let item = ExportItem {
            name: format!("(entry {position})"),
            ..ExportItem::default()
        };
        let entry = Entry {
            position,
            item,
            unmappable: Some("is not a Bitwarden item".to_owned()),
        };
        return (entry, Vec::new());
    };
    let mut r = Reader {
        item: ExportItem::default(),
        notes: Vec::new(),
        totals,
        linkable: BTreeMap::new(),
    };
    r.item.name = o
        .text("name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            r.notes.push("had no name in the file".to_owned());
            format!("(untitled {position})")
        });
    o.ignore(&["id", "organizationId", "object"]);
    let ty = o.text("type").unwrap_or_default();
    r.item.template = match ty.as_str() {
        "1" => "login",
        "3" => "card",
        "4" => "identity",
        "5" => "ssh-key",
        _ => "note",
    }
    .to_owned();
    match ty.as_str() {
        "1" => {
            let login = o.child("login");
            r.login(login);
        }
        "2" => {
            let mut note = o.child("secureNote");
            note.ignore(&["type"]);
            r.unknown(note);
        }
        "3" => {
            let card = o.child("card");
            r.card(card);
        }
        "4" => {
            let identity = o.child("identity");
            r.identity(identity);
        }
        "5" => {
            let key = o.child("sshKey");
            r.ssh_key(key);
        }
        other => r.other_type(if other.is_empty() { "(none)" } else { other }, &mut o),
    }
    let custom = o.list("fields");
    r.custom(custom);
    if let Some(id) = o.text("folderId") {
        match folders.get(&id) {
            Some(name) => {
                used.insert(id);
                r.item.tags.push(name.clone());
            }
            None => r.note("its folder is not in the file; no tag".to_owned()),
        }
    }
    for id in o.list("collectionIds") {
        let id = id.as_str().unwrap_or_default().to_owned();
        match collections.get(&id) {
            Some(name) => {
                used.insert(id);
                if !r.item.tags.contains(name) {
                    r.item.tags.push(name.clone());
                }
            }
            None => r.note("a collection of it is not in the file; no tag".to_owned()),
        }
    }
    let mut history = Vec::new();
    for h in o.list("passwordHistory") {
        let Some(mut h) = Obj::new("passwordHistory", h) else {
            r.note("a former password is not readable".to_owned());
            continue;
        };
        let replaced_at = r.date(&mut h, "lastUsedDate");
        if let Some(value) = h.text("password") {
            history.push(ExportHistory {
                value: Zeroizing::new(value),
                replaced_at,
            });
        }
        r.unknown(h);
    }
    // Newest first; the sort is stable, so entries without a date stay.
    history.sort_by_key(|h| std::cmp::Reverse(h.replaced_at));
    r.item.password_history = history;
    for a in o.list("attachments") {
        let name = Obj::new("attachments", a)
            .and_then(|mut a| a.text("fileName"))
            .unwrap_or_else(|| "(unnamed)".to_owned());
        r.note(format!(
            "attachment \"{name}\" is not part of a Bitwarden JSON export: download it in Bitwarden and add it here"
        ));
    }
    r.item.notes = Zeroizing::new(o.text("notes").unwrap_or_default());
    r.item.favorite = o.take("favorite").as_bool() == Some(true);
    let reprompt = o.take("reprompt");
    r.item.reprompt = !is_empty(&reprompt);
    r.item.created_at = r.date(&mut o, "creationDate");
    r.item.modified_at = r.date(&mut o, "revisionDate");
    r.item.trashed_at = r.date(&mut o, "deletedDate");
    r.item.archived = r.date(&mut o, "archivedDate").is_some();
    r.unknown(o);
    let name = r.item.name.clone();
    let notes = r
        .notes
        .into_iter()
        .map(|t| Note {
            position,
            text: format!("{name}: {t}"),
        })
        .collect();
    let entry = Entry {
        position,
        item: r.item,
        unmappable: None,
    };
    (entry, notes)
}

/// Reads the decrypted (or unencrypted) export.
pub(crate) fn parse(root: Value) -> Result<Records, ImportError> {
    let mut root = Obj::new("", root)
        .ok_or_else(|| ImportError::Format("top level is not an object".into()))?;
    if !root.map.get("items").is_some_and(Value::is_array) {
        return Err(ImportError::Format("missing `items`".into()));
    }
    root.ignore(&["encrypted", "passwordProtected"]);
    let mut out = Records::default();
    let folders = names(root.list("folders"), "folders", &mut out.notes);
    let collections = names(root.list("collections"), "collections", &mut out.notes);
    let mut used = BTreeSet::new();
    let mut totals = Totals::default();
    let mut item_notes = Vec::new();
    for (n, v) in root.list("items").into_iter().enumerate() {
        let (entry, notes) = entry(n, v, &folders, &collections, &mut used, &mut totals);
        out.entries.push(entry);
        item_notes.extend(notes);
    }
    let mut whole = Vec::new();
    let mut unused: Vec<&String> = folders
        .iter()
        .chain(&collections)
        .filter(|(id, _)| !used.contains(*id))
        .map(|(_, name)| name)
        .collect();
    unused.sort_unstable();
    for name in unused {
        whole.push(format!(
            "folder \"{name}\" is empty; PassReach has tags on items instead of folders"
        ));
    }
    for (n, text) in [
        (
            totals.default_match,
            "address(es) use Bitwarden's default match rule; here they match the same host (PassReach's default), not the whole domain",
        ),
        (
            totals.prefix_match,
            "address(es) match by how they begin; here they match the same host only, and whole parts of a path",
        ),
        (
            totals.password_dates,
            "login(s) state when the password was last changed; that date is not taken over",
        ),
        (
            totals.passkey_names,
            "passkey(s) carry a display name of the website; it is not taken over (the address of the website is)",
        ),
        (
            totals.addresses,
            "identity address(es) are now one field with a line for each part",
        ),
    ] {
        if n > 0 {
            whole.push(format!("{n} {text}"));
        }
    }
    whole.extend(
        root.rest()
            .into_iter()
            .map(|k| format!("\"{k}\" is unknown to PassReach and was not taken over")),
    );
    out.notes
        .extend(whole.into_iter().map(|text| Note { position: 0, text }));
    out.notes.extend(item_notes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(time("2024-02-29T12:34:56.789Z"), Some(1_709_210_096));
        assert_eq!(time("2024-02-29T12:34:56+02:00"), Some(1_709_202_896));
        assert_eq!(time("2000-01-01T00:00:00"), Some(946_684_800));
        for bad in [
            "",
            "yesterday",
            "2024-13-01T00:00:00Z",
            "2024-01-01",
            "1960-01-01T00:00:00Z",
            "2024-01-01T00:00:00Q",
            "2024-01-01T+1:00:00Z",
            "äöüäöüäöüäöüäöü",
        ] {
            assert_eq!(time(bad), None, "{bad}");
        }
    }

    #[test]
    fn credential_ids() {
        assert_eq!(
            credential_id("00112233-4455-6677-8899-aabbccddeeff").map(|v| v[15]),
            Some(0xff)
        );
        assert_eq!(credential_id("b64.AQID"), Some(vec![1, 2, 3]));
        for bad in ["", "b64.", "xyz", "0011223344556677-8899-aabbccddeegg"] {
            assert_eq!(credential_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn broken_keys_are_refused() {
        assert!(p256_scalar(&[]).is_none());
        assert!(p256_scalar(&[0x30, 0x82, 0xff]).is_none());
        assert!(p256_scalar(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
    }
}
