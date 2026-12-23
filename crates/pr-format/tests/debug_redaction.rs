// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Debug` never shows a secret (ADR 0523).
//!
//! The oracle is independent of `pr-format`'s types: [`SECRETS`] names, per
//! CDDL structure, the paths of the values that are secret or sensitive
//! (keys, tokens, private keys, the rekey request that carries `k_auth`,
//! and everything a user typed into an item). A small CBOR walker of this
//! file extracts those values from the encoded bytes. Every valid spec
//! vector and the marker samples below are decoded with
//! [`pr_format::describe`], and the `Debug` text must not contain any such
//! value as raw text, lowercase or uppercase hex, standard or URL-safe
//! base64, or a decimal byte list.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

use pr_format::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Secret paths per structure. Segments: a number is a map key, `[n]` an
/// array index, `*` every element of an array or every value of a map.
/// The value at a path is secret with every string inside it.
const SECRETS: &[(&str, &[&str])] = &[
    // 10-account: plaintext keys.
    ("IdentityKeys", &["[2]", "[3]", "[4]", "[5]"]),
    ("VaultRootInput", &["[4]"]),
    ("RekeyGrant", &["[4]", "[5]"]),
    // 30-item: everything a user typed.
    (
        "ItemBody",
        &[
            "3", "4/*/3", "4/*/4", "4/*/6", "5/*/1", "6", "7", "14/*/1", "15/*/2", "15/*/4",
            "16/1", "17/*/1", "18/*/1", "18/*/2", "18/*/3", "18/*/4", "18/*/5", "18/*/7", "99/*/2",
        ],
    ),
    ("Field", &["3", "4", "6"]),
    ("Uri", &["1"]),
    ("PasswordHistoryEntry", &["1"]),
    ("Attachment", &["2", "4"]),
    ("SigilOverride", &["1"]),
    ("AppLink", &["1"]),
    ("Passkey", &["1", "2", "3", "4", "5", "7"]),
    ("Conflict", &["2"]),
    ("AccountSettingsBody", &["3", "30"]),
    ("MatchConfirmation", &["3"]),
    ("ContactBody", &["3"]),
    // 40-pairing-session.
    ("SasInput", &["[2]"]),
    ("PairingPayload", &["[3]", "[4]"]),
    // 50-local.
    ("DeviceKeys", &["[3]", "[4]"]),
    ("RekeyPending", &["[4]", "[5]", "[6]", "[7]", "[8]"]),
    // 70-api: verifiers, tokens.
    ("CreateAccountRequest", &["1", "5"]),
    ("AuthDeviceResponse", &["1"]),
    ("AuthEmergencyKitRequest", &["2"]),
    ("AuthIdentityRequest", &["4"]),
    ("AuthEmergencyKitResponse", &["1"]),
    ("VerifierUpdateRequest", &["1", "2"]),
    ("EnvelopeUpdateRequest", &["2"]),
    ("RecoveryUpdateRequest", &["3"]),
    ("RekeyRequest", &["5"]),
];

// ------------------------------------------------------- a CBOR walker --

#[derive(Debug, Clone)]
enum Item {
    Uint(u64),
    Other,
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Item>),
    Map(Vec<(Item, Item)>),
    Tag(Box<Item>),
}

fn arg(b: &[u8], i: &mut usize) -> u64 {
    let ai = b[*i] & 0x1f;
    *i += 1;
    let n = match ai {
        0..=23 => return u64::from(ai),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => panic!("not in the profile"),
    };
    let v = b[*i..*i + n]
        .iter()
        .fold(0u64, |a, x| (a << 8) | u64::from(*x));
    *i += n;
    v
}

/// Decodes one item of valid deterministic CBOR (the inputs passed the
/// profile already).
fn item(b: &[u8], i: &mut usize) -> Item {
    let major = b[*i] >> 5;
    let n = arg(b, i);
    let len = usize::try_from(n).unwrap();
    match major {
        0 => Item::Uint(n),
        2 | 3 => {
            let s = b[*i..*i + len].to_vec();
            *i += len;
            if major == 2 {
                Item::Bytes(s)
            } else {
                Item::Text(String::from_utf8(s).unwrap())
            }
        }
        4 => Item::Array((0..len).map(|_| item(b, i)).collect()),
        5 => Item::Map((0..len).map(|_| (item(b, i), item(b, i))).collect()),
        6 => Item::Tag(Box::new(item(b, i))),
        _ => Item::Other,
    }
}

fn parse(b: &[u8]) -> Item {
    let mut i = 0;
    let v = item(b, &mut i);
    assert_eq!(i, b.len());
    v
}

/// Every byte and text string inside `v`, as bytes.
fn strings(v: &Item, out: &mut Vec<Vec<u8>>) {
    match v {
        Item::Bytes(b) => out.push(b.clone()),
        Item::Text(t) => out.push(t.as_bytes().to_vec()),
        Item::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Item::Map(m) => m.iter().for_each(|(_, x)| strings(x, out)),
        Item::Tag(t) => strings(t, out),
        Item::Uint(_) | Item::Other => {}
    }
}

/// The items at `path` below `v`.
fn at<'a>(v: &'a Item, path: &[&str], out: &mut Vec<&'a Item>) {
    let Some((seg, rest)) = path.split_first() else {
        out.push(v);
        return;
    };
    match (v, *seg) {
        (Item::Array(a), "*") => a.iter().for_each(|x| at(x, rest, out)),
        (Item::Map(m), "*") => m.iter().for_each(|(_, x)| at(x, rest, out)),
        (Item::Array(a), s) if s.starts_with('[') => {
            let i: usize = s[1..s.len() - 1].parse().unwrap();
            if let Some(x) = a.get(i) {
                at(x, rest, out);
            }
        }
        (Item::Map(m), s) => {
            let k: u64 = s.parse().unwrap();
            for (key, x) in m {
                if matches!(key, Item::Uint(u) if *u == k) {
                    at(x, rest, out);
                }
            }
        }
        _ => {}
    }
}

/// The secret strings of an encoded `structure`.
fn secrets_of(structure: &str, bytes: &[u8]) -> Vec<Vec<u8>> {
    let Some((_, paths)) = SECRETS.iter().find(|(s, _)| *s == structure) else {
        return Vec::new();
    };
    let tree = parse(bytes);
    let mut out = Vec::new();
    for p in *paths {
        let segs: Vec<&str> = p.split('/').collect();
        let mut found = Vec::new();
        at(&tree, &segs, &mut found);
        for f in found {
            strings(f, &mut out);
        }
    }
    out
}

// ------------------------------------------------------- renderings --

fn b64(b: &[u8], url: bool) -> String {
    let abc: &[u8] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = c.iter().fold(0u32, |a, x| (a << 8) | u32::from(*x)) << (8 * (3 - c.len()));
        for k in 0..=c.len() {
            s.push(char::from(abc[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    s
}

/// The forms in which `secret` could show up in a `Debug` text. Secrets
/// that cannot be told apart from public text are skipped (counted by the
/// caller): shorter than 4 bytes, one repeated byte, or a short word of
/// letters only, which may equal a type or variant name in the `Debug`
/// text (a label "Password" and `KnownKind::Password`). The marker samples
/// cover those fields with values that cannot collide.
fn renderings(secret: &[u8]) -> Option<Vec<String>> {
    let word = secret.len() <= 16 && secret.iter().all(u8::is_ascii_alphabetic);
    if secret.len() < 4 || secret.iter().all(|b| *b == secret[0]) || word {
        return None;
    }
    let head = &secret[..secret.len().min(48)];
    let hex: String = head.iter().map(|b| format!("{b:02x}")).collect();
    let dec = head
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mut r = vec![
        hex.clone(),
        hex.to_uppercase(),
        b64(head, false)[..b64(head, false).len().min(32)].to_string(),
        b64(head, true)[..b64(head, true).len().min(32)].to_string(),
        dec,
    ];
    if let Ok(t) = std::str::from_utf8(secret) {
        r.push(t.to_string());
        let escaped = format!("{t:?}");
        r.push(escaped[1..escaped.len() - 1].to_string());
    }
    Some(r)
}

#[derive(Default)]
struct Tally {
    checked: usize,
    secrets: usize,
    skipped: usize,
    leaks: Vec<String>,
}

fn check(t: &mut Tally, what: &str, structure: &str, bytes: &[u8]) {
    let text = describe(structure, bytes)
        .unwrap_or_else(|| panic!("{structure}: unknown"))
        .unwrap_or_else(|e| panic!("{what}: does not decode: {e:?}"));
    t.checked += 1;
    for s in secrets_of(structure, bytes) {
        match renderings(&s) {
            None => t.skipped += 1,
            Some(forms) => {
                t.secrets += 1;
                for f in forms {
                    if text.contains(&f) {
                        t.leaks
                            .push(format!("{what}: Debug shows a secret as {f:?}"));
                    }
                }
            }
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn spec_valid() -> Vec<(String, String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    let m: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let mut out = Vec::new();
    for e in m["structures"].as_array().unwrap() {
        if e["format"] != "cbor" {
            continue;
        }
        let f: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(e["file"].as_str().unwrap())).unwrap(),
        )
        .unwrap();
        for v in f["vectors"].as_array().unwrap() {
            if v["valid"] == true {
                out.push((
                    e["structure"].as_str().unwrap().to_string(),
                    v["id"].as_str().unwrap().to_string(),
                    hex(v["cbor"].as_str().unwrap()),
                ));
            }
        }
    }
    out
}

/// Distinct, non-repeating marker bytes.
fn marker(seed: u8, n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| {
            let x = u32::try_from(i).unwrap() * 131 + u32::from(seed) * 17 + 7;
            u8::try_from(x % 251).unwrap()
        })
        .collect()
}

fn mtext(seed: u8) -> String {
    format!("Geheim-{seed}-Kennwort-7f3a-Notiz")
}

/// `text` as an encoded CBOR text string (24 … 255 bytes).
fn tstr(text: &str) -> Vec<u8> {
    let mut v = vec![0x78, u8::try_from(text.len()).unwrap()];
    v.extend(text.as_bytes());
    v
}

/// An item body with every kind of secret, an unknown entry and a conflict.
fn marker_item() -> Vec<u8> {
    let mut body = ItemBody::new("login".into(), mtext(1).into(), 1, 2);
    body.notes = Some(mtext(2).into());
    body.tags = Some(vec![mtext(3).into()]);
    body.uris = Some(vec![Uri {
        uri: format!("https://{}.example", mtext(4)).into(),
        match_mode: None,
        unknown: Unknown::new(),
    }]);
    body.fields = Some(vec![Field {
        field_id: [9; 8],
        kind: FieldKind::Known(KnownKind::Password),
        label: mtext(5).into(),
        value: FieldValue::Text(mtext(6).into()),
        sensitive: true,
        section: Some(Some(mtext(7).into())),
        unknown: Unknown::new(),
    }]);
    body.password_history = Some(vec![PasswordHistoryEntry {
        value: mtext(8).into(),
        replaced_at: 3,
        unknown: Unknown::new(),
    }]);
    body.attachments = Some(vec![Attachment {
        blob_id: [1; 16],
        file_name: mtext(9).into(),
        size: 10,
        key: Secret::new(marker(10, 32).try_into().unwrap()),
        blob_hash: [2; 32],
        media_type: None,
        unknown: Unknown::new(),
    }]);
    // Sigil letters are at most 16 bytes; not letters only, so the
    // renderings check does not skip them as a possible type name.
    body.sigil_override = Some(Some(SigilOverride {
        letters: "S1g-7q#Z".into(),
        tile: 3,
        unknown: Unknown::new(),
    }));
    body.app_links = Some(vec![AppLink {
        package: mtext(11).into(),
        cert_sha256: [3; 32],
        verified_by: "user".into(),
        unknown: Unknown::new(),
    }]);
    body.passkeys = Some(vec![Passkey {
        credential_id: SecretBytes::new(marker(12, 32)),
        rp_id: mtext(13).into(),
        user_handle: SecretBytes::new(marker(14, 16)),
        user_name: mtext(15).into(),
        display_name: Some(mtext(16).into()),
        alg: -7,
        private_key: SecretBytes::new(marker(17, 138)),
        created_at: 4,
        unknown: Unknown::new(),
    }]);
    let conflict_value = tstr(&mtext(18));
    body.conflicts = Some(vec![Conflict {
        reference: ConflictRef::Key(7),
        value: RawCbor::new(&conflict_value).unwrap(),
        device_id: [4; 16],
        time: 5,
        unknown: Unknown::new(),
    }]);
    body.encode().unwrap()
}

#[test]
fn debug_shows_no_secret() {
    let mut t = Tally::default();
    for (structure, id, bytes) in spec_valid() {
        check(&mut t, &format!("{structure}/{id}"), &structure, &bytes);
    }
    let spec = t.secrets;
    // Marker samples.
    check(&mut t, "marker ItemBody", "ItemBody", &marker_item());
    let unknown = {
        // An unknown entry holding a secret text: its value is not in
        // SECRETS (no path names it), so check it by hand.
        let mut body = ItemBody::new("login".into(), "n".into(), 1, 2);
        body.unknown
            .insert(1000, RawCbor::new(&tstr(&mtext(20))).unwrap());
        format!("{body:?}")
    };
    if unknown.contains(&mtext(20)) {
        t.leaks.push("unknown entry shows its value".into());
    }
    // RekeyPending whose request is a RekeyRequest with a marker k_auth.
    let valid = spec_valid();
    let get = |s: &str| {
        valid
            .iter()
            .find(|v| v.0 == s)
            .map(|v| v.2.clone())
            .unwrap()
    };
    let mut rekey = RekeyRequest::decode(&get("RekeyRequest")).unwrap();
    let k_auth = marker(21, 32);
    rekey.k_auth = Secret::new(k_auth.clone().try_into().unwrap());
    let mut pending = RekeyPending::decode(&get("RekeyPending")).unwrap();
    pending.request = SecretBytes::new(rekey.encode().unwrap());
    let shown = format!("{pending:?}");
    for f in renderings(&k_auth).unwrap() {
        if shown.contains(&f) {
            t.leaks.push(format!(
                "RekeyPending shows the k_auth of its request as {f:?}"
            ));
        }
    }
    check(
        &mut t,
        "marker RekeyPending",
        "RekeyPending",
        &pending.encode().unwrap(),
    );
    println!(
        "Debug of {} values checked: {} secret strings from spec vectors, {} from markers, {} too short or uniform to tell apart",
        t.checked,
        spec,
        t.secrets - spec,
        t.skipped
    );
    for l in &t.leaks {
        println!("LEAK {l}");
    }
    assert!(t.leaks.is_empty(), "{} leaks", t.leaks.len());
    assert!(
        spec > 50,
        "the oracle found only {spec} secrets in the spec vectors"
    );
}

#[test]
fn every_secret_structure_is_named() {
    // Each structure of SECRETS exists, and the walker finds at least one
    // secret in one of its valid spec vectors.
    let valid = spec_valid();
    let mut found: BTreeMap<&str, usize> = BTreeMap::new();
    for (s, _) in SECRETS {
        assert!(STRUCTURES.contains(s), "{s}");
        for (name, _, bytes) in valid.iter().filter(|v| v.0 == *s) {
            *found.entry(s).or_default() += secrets_of(name, bytes).len();
        }
    }
    let empty: Vec<_> = found.iter().filter(|(_, n)| **n == 0).collect();
    assert!(empty.is_empty(), "no secret found for {empty:?}");
}

#[test]
fn secret_types_compare_and_wipe() {
    let a = SecretBytes::from_slice(b"abcd");
    assert_eq!(a, SecretBytes::new(b"abcd".to_vec()));
    assert_ne!(a, SecretBytes::from_slice(b"abce"));
    assert_ne!(a, SecretBytes::from_slice(b"abc"));
    assert_eq!(a.len(), 4);
    assert!(!a.is_empty());
    assert_eq!(a.clone().expose(), b"abcd");
    assert_eq!(format!("{a:?}"), "SecretBytes(4 bytes)");
    let s = SecretString::from("geheim");
    assert_eq!(s, SecretString::new("geheim".into()));
    assert_ne!(s, SecretString::from("geheiM"));
    assert_ne!(s, SecretString::from("gehei"));
    assert_eq!(s.clone().expose(), "geheim");
    assert_eq!((s.len(), s.is_empty()), (6, false));
    assert_eq!(format!("{s:?}"), "SecretString(6 bytes)");
    let k = Secret::new([7u8; 32]);
    assert_eq!(k.clone(), k);
    assert_ne!(k, Secret::new([8u8; 32]));
    assert_eq!(format!("{k:?}"), "Secret<32>(..)");
    // Dropping runs the wipe (its effect on freed memory is not observable
    // in safe code; SEC-02 measures residue).
    drop((a, s, k));
}
