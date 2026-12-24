// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Showing and resolving the `conflicts[]` of an item (`spec/protocol.md`
//! §7.2 "the user resolves them"; ADR 0731).
//!
//! One entry of a field can hold several losing sub-values (value, label,
//! …). Each is one [`ConflictPart`], chosen on its own; an entry goes away
//! with its last part. Like the merge, this works on the canonical
//! encodings (ADR 0622), so values this version does not know are kept and
//! put back byte for byte.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use pr_crypto::h;
use pr_format::{Id16, ItemBody, SecretString, Wire};
use zeroize::Zeroizing;

use crate::error::MergeError;
use crate::merge::{
    APP_LINKS, ATTACHMENTS, CONFLICTS, CREATED_AT, FIELDS, HISTORY, Ident, MAX_HISTORY,
    MODIFIED_AT, Map, PASSKEYS, SCHEMA_VERSION, TAGS, TRASHED_AT, URIS, encode, entries, items,
    keep_newest, normalize, package_and_cert, sub,
};
use crate::raw::{self, Buf};

const FIELD_KIND: u64 = 2;
const FIELD_VALUE: u64 = 4;

/// What a losing value belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictTarget {
    /// An `ItemBody` key; for a list key, one element of that list.
    Key(u64),
    /// A sub-key of a field (`Field` key 4 is its value).
    Field {
        /// The field.
        field_id: [u8; 8],
        /// The `Field` key.
        key: u64,
    },
}

/// One losing value the user can take or drop.
#[derive(Clone)]
pub struct ConflictPart {
    /// Names this part, against the value the item has there now, for
    /// [`resolve_conflict`] under the same salt.
    pub id: [u8; 8],
    /// What it belongs to.
    pub target: ConflictTarget,
    /// The device that wrote the value.
    pub device_id: Id16,
    /// When.
    pub time: u64,
    value: Buf,
}

impl fmt::Debug for ConflictPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConflictPart({:?}, value redacted)", self.target)
    }
}

/// Text of a simple value: text, number, yes/no.
fn simple_text(v: &[u8]) -> Option<SecretString> {
    if let Some(t) = raw::as_text(v) {
        return core::str::from_utf8(t).ok().map(SecretString::from);
    }
    if let Some(n) = raw::as_uint(v) {
        return Some(SecretString::from(alloc::format!("{n}").as_str()));
    }
    match v {
        [0xf4] => Some(SecretString::from("false")),
        [0xf5] => Some(SecretString::from("true")),
        [0xf6] => Some(SecretString::from("")),
        _ => None,
    }
}

impl ConflictPart {
    /// The value as text, if it can be shown: scalars as they are, an
    /// address with its match mode, an attachment by its file name, an app
    /// by its package, a passkey by user and site, a sigil by its letters.
    #[must_use]
    pub fn text(&self) -> Option<SecretString> {
        let ConflictTarget::Key(key) = self.target else {
            return simple_text(&self.value);
        };
        let Some(m) = raw::map_entries(&self.value) else {
            return simple_text(&self.value);
        };
        let get = |k: u64| {
            let v = m.iter().find(|(x, _)| *x == k)?.1;
            simple_text(v)
        };
        match key {
            URIS => {
                let mode = get(2);
                let mode = mode.as_ref().map_or("host", SecretString::expose);
                Some(uri_text(get(1)?.expose(), mode))
            }
            ATTACHMENTS => get(2),
            PASSKEYS => {
                let (site, user) = (get(2)?, get(4)?);
                let s = Zeroizing::new(alloc::format!("{} ({})", site.expose(), user.expose()));
                Some(SecretString::from(s.as_str()))
            }
            APP_LINKS | crate::merge::SIGIL_OVERRIDE => get(1),
            _ => None,
        }
    }
}

/// An address with its match mode, as [`ConflictPart::text`] shows it.
fn uri_text(uri: &str, mode: &str) -> SecretString {
    let s: Zeroizing<String> = Zeroizing::new(alloc::format!("{uri} ({mode})"));
    SecretString::from(s.as_str())
}

/// One `conflicts[]` entry, split.
struct Entry<'a> {
    map: BTreeMap<u64, &'a [u8]>,
    /// The parts: target and value. More than one only for a field.
    parts: Vec<(ConflictTarget, &'a [u8])>,
}

fn split(entry: &[u8]) -> Result<Entry<'_>, MergeError> {
    let map = entries(entry)?;
    let (reference, value) = (
        *map.get(&1).ok_or(MergeError)?,
        *map.get(&2).ok_or(MergeError)?,
    );
    let parts = if let Some(key) = raw::as_uint(reference) {
        alloc::vec![(ConflictTarget::Key(key), value)]
    } else {
        // `ref` is an integer or an 8-byte string (checked by the decoder).
        let field_id: [u8; 8] = reference
            .get(1..)
            .and_then(|b| b.try_into().ok())
            .ok_or(MergeError)?;
        match raw::map_entries(value) {
            Some(m) if !m.is_empty() => m
                .into_iter()
                .map(|(key, v)| (ConflictTarget::Field { field_id, key }, v))
                .collect(),
            // Not what a merge writes: taken as the field's value.
            _ => alloc::vec![(
                ConflictTarget::Field {
                    field_id,
                    key: FIELD_VALUE,
                },
                value
            )],
        }
    };
    Ok(Entry { map, parts })
}

/// Keys a merge never makes a choice: they have rules of their own.
const fn never_a_choice(key: u64) -> bool {
    matches!(
        key,
        SCHEMA_VERSION
            | FIELDS
            | TAGS
            | CREATED_AT
            | MODIFIED_AT
            | TRASHED_AT
            | HISTORY
            | CONFLICTS
    )
}

type Identify = fn(&[u8]) -> Option<Ident>;

/// The identity of an element of the list `key`; `None` for other keys.
fn element_identity(key: u64) -> Option<Identify> {
    match key {
        URIS | ATTACHMENTS | PASSKEYS => Some(|e| sub(1)(e)),
        APP_LINKS => Some(package_and_cert),
        _ => None,
    }
}

/// What the item has now where a losing value belongs.
#[derive(Clone, Copy)]
enum Now<'a> {
    /// Nothing: the field, the list element or the key is not there.
    Absent,
    /// The field is there, without this sub-key.
    Unset,
    Value(&'a [u8]),
}

fn now_at<'a>(body: &Map<'a>, target: ConflictTarget, value: &[u8]) -> Result<Now<'a>, MergeError> {
    match target {
        ConflictTarget::Key(key) if never_a_choice(key) => Ok(Now::Absent),
        ConflictTarget::Key(key) => {
            let current = body.get(&key).copied();
            let Some(identity) = element_identity(key) else {
                return Ok(current.map_or(Now::Absent, Now::Value));
            };
            let wanted = identity(value);
            Ok(items(current)?
                .into_iter()
                .find(|e| wanted.is_some() && identity(e) == wanted)
                .map_or(Now::Absent, Now::Value))
        }
        ConflictTarget::Field { field_id, key } => {
            let id = raw::bytes(&field_id);
            for e in items(body.get(&FIELDS).copied())? {
                let f = entries(e)?;
                if f.get(&1).copied() == Some(&id[..]) {
                    return Ok(f.get(&key).copied().map_or(Now::Unset, Now::Value));
                }
            }
            Ok(Now::Absent)
        }
    }
}

/// The id of a part: `H(salt ‖ target ‖ value ‖ current value)`, 8 bytes.
/// The current value is in it so that a choice made on an old view finds
/// nothing, instead of replacing a value the user never saw. The salt keeps
/// an id from saying anything about a short secret.
fn part_id(
    salt: &[u8; 32],
    body: &Map<'_>,
    target: ConflictTarget,
    value: &[u8],
) -> Result<[u8; 8], MergeError> {
    let now = now_at(body, target, value)?;
    let now_len = match now {
        Now::Value(v) => v.len(),
        Now::Absent | Now::Unset => 0,
    };
    let mut buf = Zeroizing::new(Vec::with_capacity(value.len() + now_len + 64));
    buf.extend_from_slice(salt);
    match target {
        ConflictTarget::Key(k) => {
            buf.push(0);
            buf.extend_from_slice(&k.to_be_bytes());
        }
        ConflictTarget::Field { field_id, key } => {
            buf.push(1);
            buf.extend_from_slice(&field_id);
            buf.extend_from_slice(&key.to_be_bytes());
        }
    }
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value);
    match now {
        Now::Absent => buf.push(0),
        Now::Unset => buf.push(1),
        Now::Value(v) => {
            buf.push(2);
            buf.extend_from_slice(v);
        }
    }
    let hash = h(&buf);
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash[..8]);
    Ok(id)
}

/// The open conflicts of an item, in stored order. The same losing value of
/// the same target appears once. `salt` is a random value the caller keeps
/// as long as it uses the ids.
///
/// # Errors
/// [`MergeError`] if the body does not re-encode (never for a decoded one).
pub fn conflict_parts(body: &ItemBody, salt: &[u8; 32]) -> Result<Vec<ConflictPart>, MergeError> {
    if body.conflicts.as_ref().is_none_or(Vec::is_empty) {
        return Ok(Vec::new());
    }
    let bytes = encode(body)?;
    let map = entries(&bytes)?;
    let mut out: Vec<ConflictPart> = Vec::new();
    for (entry, typed) in items(map.get(&CONFLICTS).copied())?
        .into_iter()
        .zip(body.conflicts.as_deref().unwrap_or_default())
    {
        for (target, value) in split(entry)?.parts {
            let id = part_id(salt, &map, target, value)?;
            if out.iter().all(|p| p.id != id) {
                out.push(ConflictPart {
                    id,
                    target,
                    device_id: typed.device_id,
                    time: typed.time,
                    value: Zeroizing::new(value.to_vec()),
                });
            }
        }
    }
    Ok(out)
}

/// Why a conflict could not be resolved. The item is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// No open conflict has this id: it was resolved, or the item has
    /// another value there than when the id was given out.
    Unknown,
    /// The losing value cannot be put into the item (its field is gone and
    /// it is not the field's value, or a key that is never a choice). It
    /// can only be dropped.
    NotApplicable,
    /// The result is not a valid item.
    Invalid,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "no such conflict",
            Self::NotApplicable => "the other value cannot be used",
            Self::Invalid => "the result is not a valid item",
        })
    }
}

impl core::error::Error for ResolveError {}

impl From<MergeError> for ResolveError {
    fn from(_: MergeError) -> Self {
        Self::Invalid
    }
}

/// Resolves the conflict `id`: takes it out of `conflicts[]` and, with
/// `use_other`, puts the losing value into the item. A password this
/// replaces goes to the password history. Returns the new body.
///
/// # Errors
/// [`ResolveError`].
pub fn resolve_conflict(
    body: &ItemBody,
    salt: &[u8; 32],
    id: &[u8; 8],
    use_other: bool,
    now: u64,
) -> Result<ItemBody, ResolveError> {
    let bytes = encode(body)?;
    let current = entries(&bytes)?;
    let mut map: BTreeMap<u64, Buf> = current
        .iter()
        .map(|(k, v)| (*k, Zeroizing::new(v.to_vec())))
        .collect();
    let list = map.get(&CONFLICTS).cloned();
    let mut chosen: Option<(ConflictTarget, Buf)> = None;
    let mut kept: Vec<Buf> = Vec::new();
    for entry in items(list.as_ref().map(|l| &l[..]))? {
        let Entry { map: e, parts } = split(entry)?;
        let count = parts.len();
        let mut rest = Vec::new();
        for (target, value) in parts {
            if part_id(salt, &current, target, value)? == *id {
                chosen.get_or_insert_with(|| (target, Zeroizing::new(value.to_vec())));
            } else {
                rest.push((target, value));
            }
        }
        if rest.len() == count {
            kept.push(Zeroizing::new(entry.to_vec()));
        } else if !rest.is_empty() {
            let value = raw::map(rest.iter().filter_map(|(t, v)| match t {
                ConflictTarget::Field { key, .. } => Some((*key, *v)),
                ConflictTarget::Key(_) => None,
            }));
            kept.push(raw::map(
                e.iter()
                    .map(|(k, v)| (*k, if *k == 2 { &value[..] } else { *v })),
            ));
        }
    }
    let (target, value) = chosen.ok_or(ResolveError::Unknown)?;
    map.insert(CONFLICTS, raw::array(kept.iter().map(|e| &e[..])));
    if use_other {
        match target {
            ConflictTarget::Key(key) => use_key(&mut map, key, value)?,
            ConflictTarget::Field { field_id, key } => {
                use_field(&mut map, &field_id, key, &value, now)?;
            }
        }
    }
    map.insert(MODIFIED_AT, raw::uint(now.max(body.modified_at)));
    let bytes = normalize(&raw::map(map.iter().map(|(k, v)| (*k, &v[..]))))?;
    ItemBody::decode(&bytes).map_err(|_| ResolveError::Invalid)
}

fn use_key(map: &mut BTreeMap<u64, Buf>, key: u64, value: Buf) -> Result<(), ResolveError> {
    if never_a_choice(key) {
        return Err(ResolveError::NotApplicable);
    }
    let Some(identity) = element_identity(key) else {
        map.insert(key, value);
        return Ok(());
    };
    let list = map.get(&key).cloned();
    let list = items(list.as_ref().map(|l| &l[..]))?;
    let wanted = identity(&value).ok_or(ResolveError::Invalid)?;
    let mut replaced = false;
    let mut out: Vec<&[u8]> = Vec::with_capacity(list.len() + 1);
    for e in list {
        if !replaced && identity(e).as_ref() == Some(&wanted) {
            replaced = true;
            out.push(&value);
        } else {
            out.push(e);
        }
    }
    if !replaced {
        out.push(&value);
    }
    let encoded = raw::array(out);
    map.insert(key, encoded);
    Ok(())
}

fn use_field(
    map: &mut BTreeMap<u64, Buf>,
    field_id: &[u8; 8],
    key: u64,
    value: &[u8],
    now: u64,
) -> Result<(), ResolveError> {
    if key == 1 {
        return Err(ResolveError::NotApplicable);
    }
    let id = raw::bytes(field_id);
    let list = map.get(&FIELDS).cloned();
    let mut out: Vec<Buf> = Vec::new();
    let mut found = false;
    let mut replaced_password: Option<Buf> = None;
    for e in items(list.as_ref().map(|l| &l[..]))? {
        let mut f = entries(e)?;
        if f.get(&1).copied() != Some(&id[..]) {
            out.push(Zeroizing::new(e.to_vec()));
            continue;
        }
        found = true;
        let is_password = f.get(&FIELD_KIND).and_then(|k| raw::as_text(k)) == Some(b"password");
        if key == FIELD_VALUE
            && is_password
            && let Some(old) = f.get(&FIELD_VALUE).copied()
            && old != value
            && raw::as_text(old).is_some_and(|t| !t.is_empty())
        {
            replaced_password = Some(Zeroizing::new(old.to_vec()));
        }
        f.insert(key, value);
        out.push(raw::map(f));
    }
    if !found {
        // The field was deleted meanwhile. Its value comes back as a hidden
        // field; a label or kind alone has nothing to belong to.
        if key != FIELD_VALUE {
            return Err(ResolveError::NotApplicable);
        }
        let mut f: BTreeMap<u64, &[u8]> = BTreeMap::new();
        f.insert(1, &id);
        f.insert(FIELD_KIND, b"\x66secret");
        f.insert(3, b"\x60");
        f.insert(FIELD_VALUE, value);
        f.insert(5, b"\xf5");
        out.push(raw::map(f));
    }
    map.insert(FIELDS, raw::array(out.iter().map(|e| &e[..])));
    if let Some(old) = replaced_password {
        let time = raw::uint(now);
        let list = map.get(&HISTORY).cloned();
        let mut history: Vec<Buf> = items(list.as_ref().map(|l| &l[..]))?
            .into_iter()
            .map(|e| Zeroizing::new(e.to_vec()))
            .collect();
        // As in `remember_passwords`: the one just replaced stays.
        keep_newest(&mut history, MAX_HISTORY - 1)?;
        history.insert(0, raw::map([(1, &old[..]), (2, &time[..])]));
        map.insert(HISTORY, raw::array(history.iter().map(|e| &e[..])));
    }
    Ok(())
}
