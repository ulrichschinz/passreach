// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Three-way merge of one item (`spec/protocol.md` §7.2, `docs/08` §5):
//! base B, local L (this device's outbox), remote R (the server's state).
//!
//! The merge works on the canonical encodings of the three bodies, split
//! into keys and list elements ([`crate::raw`]), so known and unknown keys
//! are handled alike and every value is compared byte for byte (ADR 0622).
//! Per key, first the generic rule: equal on both sides → take it; only one
//! side changed → take that side. Only when both sides changed differently
//! does the key's rule from the table apply:
//!
//! | Key | Both changed |
//! |---|---|
//! | 1 `schema_version`, 11 `modified_at` | maximum (always, not only on conflict) |
//! | 10 `created_at` | minimum (always) |
//! | 4 `fields` | by `field_id`; both changed → per sub-value like a scalar; the losing sub-values go to `conflicts` as one entry `{ref: field_id, value: {subkey: value}}`; a losing `password` value also goes to `password_history` |
//! | 5 `uris`, 15 `attachments`, 17 `app_links`, 18 `passkeys` | sets by `uri`, id, `package`+`cert`, credential id; an element changed on both sides: R wins, the L element goes to `conflicts` (ref = the key) |
//! | 6 `tags` | set by value |
//! | 12 `trashed_at` | trash on one side against a content change on the other: change wins, `null`, notice; otherwise like a scalar, R wins without conflict entry |
//! | 14 `password_history` | set by `(H(value), time)`, the 20 newest |
//! | 99 `conflicts` | set by `(ref, H(value))` |
//! | everything else (also unknown keys) | scalar: R wins, the L value goes to `conflicts` |
//!
//! A local side that emptied a scalar (`notes`, `sigil_override`, a field's
//! section) against a change loses like any other value: the entry holds the
//! empty value (ADR 0730).
//!
//! A deletion inside a set applies unless the other side changed (or
//! re-added) the element. Without a base (`Gone`), B is empty: everything
//! counts as added on both sides. List order: R's, then L's new elements.
//! Conflict entries name the device that wrote the losing value and the
//! losing side's `modified_at`, so the merge is deterministic.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use pr_crypto::h;
use pr_format::{Id16, ItemBody, PasswordHistoryEntry, Wire};
use zeroize::Zeroizing;

use crate::error::MergeError;
use crate::raw::{self, Buf};
use crate::record::RecordContent;

pub(crate) const SCHEMA_VERSION: u64 = 1;
pub(crate) const FIELDS: u64 = 4;
pub(crate) const URIS: u64 = 5;
pub(crate) const TAGS: u64 = 6;
const NOTES: u64 = 7;
const FAVORITE: u64 = 8;
const REPROMPT: u64 = 9;
const ARCHIVED: u64 = 13;
pub(crate) const SIGIL_OVERRIDE: u64 = 16;
pub(crate) const CREATED_AT: u64 = 10;
pub(crate) const MODIFIED_AT: u64 = 11;
pub(crate) const TRASHED_AT: u64 = 12;
pub(crate) const ATTACHMENTS: u64 = 15;
pub(crate) const HISTORY: u64 = 14;
pub(crate) const APP_LINKS: u64 = 17;
pub(crate) const PASSKEYS: u64 = 18;
pub(crate) const CONFLICTS: u64 = 99;
/// At most this many password history entries (`spec/protocol.md` §2.4).
pub(crate) const MAX_HISTORY: usize = pr_format::limits::MAX_PASSWORD_HISTORY;

/// One side of a merge: its body and the device that wrote it.
#[derive(Clone, Copy, Debug)]
pub struct Side<'a> {
    /// The body.
    pub body: &'a ItemBody,
    /// The device that wrote it (named in conflict entries).
    pub device_id: Id16,
}

/// The result of a merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merged {
    /// The merged body.
    pub body: ItemBody,
    /// Conflict entries this merge added.
    pub conflicts_added: usize,
    /// A trash on one side lost against a content change on the other; the
    /// user is told (`docs/08` §5: "Hinweis").
    pub trash_cleared: bool,
}

pub(crate) type Map<'a> = BTreeMap<u64, &'a [u8]>;

/// The canonical encoding with every documented default omitted
/// (`spec/protocol.md` §7, "Defaults: writers omit them", SCR-08): an
/// absent key and its default are the same value, so the merge compares
/// values, not spellings.
pub(crate) fn encode(body: &ItemBody) -> Result<Buf, MergeError> {
    let bytes = Zeroizing::new(body.encode().map_err(|_| MergeError)?);
    normalize(&bytes)
}

/// `[]`, `""`, `false`, `null` and the text `"host"`.
const EMPTY_ARRAY: &[u8] = &[0x80];
const EMPTY_TEXT: &[u8] = &[0x60];
const FALSE: &[u8] = &[0xf4];
const NULL: &[u8] = &[0xf6];
const HOST: &[u8] = &[0x64, b'h', b'o', b's', b't'];

/// The empty value of a key the user can clear, for a conflict entry.
const fn cleared(key: u64) -> Option<&'static [u8]> {
    match key {
        NOTES => Some(EMPTY_TEXT),
        SIGIL_OVERRIDE => Some(NULL),
        _ => None,
    }
}

fn is_default(key: u64, value: &[u8]) -> bool {
    match key {
        FIELDS | URIS | TAGS | HISTORY | ATTACHMENTS | APP_LINKS | PASSKEYS | CONFLICTS => {
            value == EMPTY_ARRAY
        }
        NOTES => value == EMPTY_TEXT,
        FAVORITE | REPROMPT | ARCHIVED => value == FALSE,
        TRASHED_AT | SIGIL_OVERRIDE => value == NULL,
        _ => false,
    }
}

/// Drop `(key, default)` from each map element of a list.
fn without_sub_default(list: &[u8], key: u64, default: &[u8]) -> Result<Buf, MergeError> {
    let elements = items(Some(list))?;
    let mut out: Vec<Buf> = Vec::with_capacity(elements.len());
    for e in elements {
        out.push(match raw::map_entries(e) {
            Some(m) if m.iter().any(|(k, v)| *k == key && *v == default) => {
                raw::map(m.into_iter().filter(|(k, v)| !(*k == key && *v == default)))
            }
            _ => Zeroizing::new(e.to_vec()),
        });
    }
    Ok(raw::array(out.iter().map(|e| &e[..])))
}

/// Omit the defaults of `ItemBody` keys 4–18 and 99, `Field` key 6 and
/// `Uri` key 2.
pub(crate) fn normalize(body: &[u8]) -> Result<Buf, MergeError> {
    let mut out: Vec<(u64, Buf)> = Vec::new();
    for (k, v) in entries(body)? {
        if is_default(k, v) {
            continue;
        }
        let v = match k {
            FIELDS => without_sub_default(v, 6, NULL)?,
            URIS => without_sub_default(v, 2, HOST)?,
            _ => Zeroizing::new(v.to_vec()),
        };
        out.push((k, v));
    }
    Ok(raw::map(out.iter().map(|(k, v)| (*k, &v[..]))))
}

/// Whether two contents are the same value (defaults omitted).
pub(crate) fn same_content(a: &RecordContent, b: &RecordContent) -> bool {
    match (a, b) {
        (RecordContent::Tombstone, RecordContent::Tombstone) => true,
        (RecordContent::Item(x), RecordContent::Item(y)) => {
            x == y || matches!((encode(x), encode(y)), (Ok(p), Ok(q)) if p == q)
        }
        _ => false,
    }
}

pub(crate) fn entries(bytes: &[u8]) -> Result<Map<'_>, MergeError> {
    raw::map_entries(bytes)
        .map(|v| v.into_iter().collect())
        .ok_or(MergeError)
}

pub(crate) fn items(bytes: Option<&[u8]>) -> Result<Vec<&[u8]>, MergeError> {
    bytes.map_or(Ok(Vec::new()), |b| raw::array_items(b).ok_or(MergeError))
}

/// What the merge adds besides the merged keys.
struct Extra {
    conflicts: Vec<Buf>,
    history: Vec<Buf>,
    loser_device: Id16,
    loser_time: u64,
}

impl Extra {
    fn conflict(&mut self, reference: &[u8], value: &[u8]) {
        let device = raw::bytes(&self.loser_device);
        let time = raw::uint(self.loser_time);
        self.conflicts.push(raw::map([
            (1, reference),
            (2, value),
            (3, &device[..]),
            (4, &time[..]),
        ]));
    }
}

/// The three values of one key or element.
#[derive(Clone, Copy)]
struct Three<'a> {
    b: Option<&'a [u8]>,
    l: Option<&'a [u8]>,
    r: Option<&'a [u8]>,
}

impl<'a> Three<'a> {
    /// Whether the key is present after the generic rule (or on either side
    /// when both changed).
    fn present(self) -> bool {
        match self.settled() {
            Some(v) => v.is_some(),
            None => self.l.is_some() || self.r.is_some(),
        }
    }

    /// The generic rule; `None` if both sides changed differently.
    fn settled(self) -> Option<Option<&'a [u8]>> {
        if self.l == self.r || self.l == self.b {
            Some(self.r)
        } else if self.r == self.b {
            Some(self.l)
        } else {
            None
        }
    }
}

/// The identity bytes of a set element (URIs, tags, ids, `H(password)`):
/// item content, so wiped when dropped (ADR 0622, ADR 0627).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Ident(Vec<u8>);

impl Drop for Ident {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Identity of a set element; `occurrence` separates equal identities
/// within one list, so nothing is merged away.
type Identity = (Ident, usize);

fn keyed<'a>(
    list: &[&'a [u8]],
    id: &impl Fn(&[u8]) -> Option<Ident>,
) -> Result<Vec<(Identity, &'a [u8])>, MergeError> {
    let mut seen: BTreeMap<Ident, usize> = BTreeMap::new();
    list.iter()
        .map(|e| {
            let key = id(e).ok_or(MergeError)?;
            let n = seen.entry(key.clone()).or_insert(0);
            let occ = *n;
            *n += 1;
            Ok(((key, occ), *e))
        })
        .collect()
}

/// How a set treats an element changed on both sides.
enum OnBoth<'f> {
    /// R wins, the L element goes to `conflicts` with this ref.
    Conflict(&'f [u8]),
    /// R wins silently (immutable entries such as history and conflicts).
    Remote,
    /// Fields: merge the sub-values.
    Fields,
}

/// Three-way merge of a list as a set of elements with identities.
fn merge_set(
    t: Three<'_>,
    id: &impl Fn(&[u8]) -> Option<Ident>,
    on_both: &OnBoth<'_>,
    extra: &mut Extra,
) -> Result<Vec<Buf>, MergeError> {
    let (b, l, r) = (
        keyed(&items(t.b)?, id)?,
        keyed(&items(t.l)?, id)?,
        keyed(&items(t.r)?, id)?,
    );
    let bm: BTreeMap<_, _> = b.iter().cloned().collect();
    let lm: BTreeMap<_, _> = l.iter().cloned().collect();
    let rm: BTreeMap<_, _> = r.iter().cloned().collect();
    let mut out = Vec::new();
    let order = r
        .iter()
        .map(|(k, _)| k)
        .chain(l.iter().map(|(k, _)| k).filter(|k| !rm.contains_key(*k)));
    for key in order {
        let three = Three {
            b: bm.get(key).copied(),
            l: lm.get(key).copied(),
            r: rm.get(key).copied(),
        };
        let kept: Option<Buf> = match (three.l, three.r) {
            (Some(lv), Some(rv)) => match three.settled() {
                Some(v) => v.map(|v| Zeroizing::new(v.to_vec())),
                None => Some(match on_both {
                    OnBoth::Conflict(reference) => {
                        extra.conflict(reference, lv);
                        Zeroizing::new(rv.to_vec())
                    }
                    OnBoth::Remote => Zeroizing::new(rv.to_vec()),
                    OnBoth::Fields => merge_field(three, extra)?,
                }),
            },
            // Present on one side only: a deletion applies if the other
            // side left the element unchanged; otherwise it is kept.
            (Some(v), None) | (None, Some(v)) => {
                (three.b != Some(v)).then(|| Zeroizing::new(v.to_vec()))
            }
            (None, None) => None,
        };
        out.extend(kept);
    }
    Ok(out)
}

fn em(b: Option<&[u8]>) -> Result<Map<'_>, MergeError> {
    b.map_or(Ok(BTreeMap::new()), entries)
}

/// Both sides changed one field: each sub-value like a scalar.
fn merge_field(t: Three<'_>, extra: &mut Extra) -> Result<Buf, MergeError> {
    let (b, l, r) = (em(t.b)?, em(t.l)?, em(t.r)?);
    let keys: BTreeSet<u64> = b.keys().chain(l.keys()).chain(r.keys()).copied().collect();
    let mut merged: Vec<(u64, &[u8])> = Vec::new();
    let mut lost: Vec<(u64, &[u8])> = Vec::new();
    for k in keys {
        let three = Three {
            b: b.get(&k).copied(),
            l: l.get(&k).copied(),
            r: r.get(&k).copied(),
        };
        let v = match three.settled() {
            Some(v) => v,
            None => {
                // Key 6 `section` is the one a user can clear.
                if let Some(lv) = three.l.or((k == 6).then_some(NULL)) {
                    lost.push((k, lv));
                }
                three.r
            }
        };
        merged.extend(v.map(|v| (k, v)));
    }
    if !lost.is_empty() {
        let reference = l.get(&1).copied().ok_or(MergeError)?;
        extra.conflict(reference, &raw::map(lost.iter().copied()));
        // A losing password value also goes to the password history.
        let is_password = l
            .get(&2)
            .and_then(|k| raw::as_text(k))
            .is_some_and(|k| k == b"password");
        if let Some((_, value)) = lost.iter().find(|(k, _)| *k == 4)
            && is_password
            && raw::as_text(value).is_some()
        {
            let time = raw::uint(extra.loser_time);
            extra.history.push(raw::map([(1, *value), (2, &time[..])]));
        }
    }
    Ok(raw::map(merged))
}

/// Sub-value `key` of a map element, as identity.
pub(crate) fn sub(key: u64) -> impl Fn(&[u8]) -> Option<Ident> {
    move |e| {
        raw::map_entries(e)?
            .into_iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| Ident(v.to_vec()))
    }
}

/// `(H(sub a), sub b)` of a map element: history `(H(value), time)` and
/// conflicts `(ref, H(value))` (with `hash_first` false).
fn pair_identity(a: u64, b: u64, hash_a: bool) -> impl Fn(&[u8]) -> Option<Ident> {
    move |e| {
        let m: Map<'_> = raw::map_entries(e)?.into_iter().collect();
        let (va, vb) = (m.get(&a)?, m.get(&b)?);
        let mut id = Ident(Vec::with_capacity(va.len() + vb.len() + 32));
        if hash_a {
            id.0.extend_from_slice(&h(va));
            id.0.extend_from_slice(vb);
        } else {
            id.0.extend_from_slice(va);
            id.0.extend_from_slice(&h(vb));
        }
        Some(id)
    }
}

fn whole(e: &[u8]) -> Option<Ident> {
    Some(Ident(e.to_vec()))
}

pub(crate) fn package_and_cert(e: &[u8]) -> Option<Ident> {
    let (a, b) = (sub(1)(e)?, sub(2)(e)?);
    let mut id = Ident(Vec::with_capacity(a.0.len() + b.0.len()));
    id.0.extend_from_slice(&a.0);
    id.0.extend_from_slice(&b.0);
    Some(id)
}

/// Append the merge's own entries to a merged list, skipping identities
/// already present.
fn append_new(
    list: &mut Vec<Buf>,
    new: Vec<Buf>,
    id: &impl Fn(&[u8]) -> Option<Ident>,
) -> Result<usize, MergeError> {
    let mut seen: BTreeSet<Ident> = list
        .iter()
        .map(|e| id(e).ok_or(MergeError))
        .collect::<Result<_, _>>()?;
    let mut added = 0;
    for e in new {
        if seen.insert(id(&e).ok_or(MergeError)?) {
            list.push(e);
            added += 1;
        }
    }
    Ok(added)
}

fn uint_of(m: &Map<'_>, key: u64) -> Result<u64, MergeError> {
    m.get(&key).and_then(|v| raw::as_uint(v)).ok_or(MergeError)
}

/// Keys whose change counts as a change of content for the trash rule.
fn content_changed(b: &Map<'_>, side: &Map<'_>) -> bool {
    let skip = [MODIFIED_AT, TRASHED_AT, CONFLICTS];
    b.keys()
        .chain(side.keys())
        .filter(|k| !skip.contains(k))
        .any(|k| b.get(k) != side.get(k))
}

fn is_time(v: Option<&&[u8]>) -> bool {
    v.is_some_and(|v| raw::as_uint(v).is_some())
}

/// Merge one item three-way (`spec/protocol.md` §7.2). `base` is `None`
/// when the base revision is gone: everything then counts as added on both
/// sides.
///
/// # Errors
/// [`MergeError`] if a body does not re-encode or the result is not a valid
/// `ItemBody` (neither happens for bodies decoded by `pr-format`).
pub fn merge_items(
    base: Option<&ItemBody>,
    local: Side<'_>,
    remote: Side<'_>,
) -> Result<Merged, MergeError> {
    let b_buf = base.map(encode).transpose()?;
    let l_buf = encode(local.body)?;
    let r_buf = encode(remote.body)?;
    let bm = match &b_buf {
        Some(b) => entries(b)?,
        None => BTreeMap::new(),
    };
    let lm = entries(&l_buf)?;
    let rm = entries(&r_buf)?;
    let mut extra = Extra {
        conflicts: Vec::new(),
        history: Vec::new(),
        loser_device: local.device_id,
        loser_time: uint_of(&lm, MODIFIED_AT)?,
    };
    let mut out: BTreeMap<u64, Buf> = BTreeMap::new();
    let keys: BTreeSet<u64> = bm
        .keys()
        .chain(lm.keys())
        .chain(rm.keys())
        .copied()
        .collect();
    for &k in &keys {
        let t = Three {
            b: bm.get(&k).copied(),
            l: lm.get(&k).copied(),
            r: rm.get(&k).copied(),
        };
        let value: Option<Buf> = match k {
            HISTORY | CONFLICTS | TRASHED_AT => continue,
            SCHEMA_VERSION | MODIFIED_AT => Some(raw::uint(uint_of(&lm, k)?.max(uint_of(&rm, k)?))),
            CREATED_AT => Some(raw::uint(uint_of(&lm, k)?.min(uint_of(&rm, k)?))),
            _ => match t.settled() {
                Some(v) => v.map(|v| Zeroizing::new(v.to_vec())),
                None => {
                    let reference = raw::uint(k);
                    let list = match k {
                        FIELDS => Some(merge_set(t, &sub(1), &OnBoth::Fields, &mut extra)?),
                        URIS | ATTACHMENTS | PASSKEYS => Some(merge_set(
                            t,
                            &sub(1),
                            &OnBoth::Conflict(&reference),
                            &mut extra,
                        )?),
                        APP_LINKS => Some(merge_set(
                            t,
                            &package_and_cert,
                            &OnBoth::Conflict(&reference),
                            &mut extra,
                        )?),
                        TAGS => Some(merge_set(t, &whole, &OnBoth::Remote, &mut extra)?),
                        _ => None,
                    };
                    match list {
                        Some(list) => list_value(list, t.r.is_some()),
                        None => {
                            if let Some(lv) = t.l.or(cleared(k)) {
                                extra.conflict(&reference, lv);
                            }
                            t.r.map(|v| Zeroizing::new(v.to_vec()))
                        }
                    }
                }
            },
        };
        if let Some(v) = value {
            out.insert(k, v);
        }
    }

    // Password history: set merge, then the losing passwords, the 20 newest.
    let hist = Three {
        b: bm.get(&HISTORY).copied(),
        l: lm.get(&HISTORY).copied(),
        r: rm.get(&HISTORY).copied(),
    };
    let history_id = pair_identity(1, 2, true);
    let mut history = match hist.settled() {
        Some(v) => items(v)?
            .into_iter()
            .map(|e| Zeroizing::new(e.to_vec()))
            .collect(),
        None => merge_set(hist, &history_id, &OnBoth::Remote, &mut extra)?,
    };
    let new_history = core::mem::take(&mut extra.history);
    let history_added = append_new(&mut history, new_history, &history_id)?;
    if history.len() > MAX_HISTORY {
        keep_newest(&mut history, MAX_HISTORY)?;
    }
    if let Some(v) = list_value(history, hist.present() || history_added > 0) {
        out.insert(HISTORY, v);
    }

    // Conflicts: set merge, then this merge's entries.
    let conf = Three {
        b: bm.get(&CONFLICTS).copied(),
        l: lm.get(&CONFLICTS).copied(),
        r: rm.get(&CONFLICTS).copied(),
    };
    let conflict_id = pair_identity(1, 2, false);
    let mut conflicts = match conf.settled() {
        Some(v) => items(v)?
            .into_iter()
            .map(|e| Zeroizing::new(e.to_vec()))
            .collect(),
        None => merge_set(conf, &conflict_id, &OnBoth::Remote, &mut extra)?,
    };
    let new_conflicts = core::mem::take(&mut extra.conflicts);
    let conflicts_added = append_new(&mut conflicts, new_conflicts, &conflict_id)?;
    if let Some(v) = list_value(conflicts, conf.present() || conflicts_added > 0) {
        out.insert(CONFLICTS, v);
    }

    // Trash against a content change: the change wins.
    let trashed_l = is_time(lm.get(&TRASHED_AT)) && !is_time(bm.get(&TRASHED_AT));
    let trashed_r = is_time(rm.get(&TRASHED_AT)) && !is_time(bm.get(&TRASHED_AT));
    let trash_cleared = (trashed_l && !trashed_r && content_changed(&bm, &rm))
        || (trashed_r && !trashed_l && content_changed(&bm, &lm));
    let trash = if trash_cleared {
        Some(raw::null())
    } else {
        let t = Three {
            b: bm.get(&TRASHED_AT).copied(),
            l: lm.get(&TRASHED_AT).copied(),
            r: rm.get(&TRASHED_AT).copied(),
        };
        t.settled()
            .unwrap_or(t.r)
            .map(|v| Zeroizing::new(v.to_vec()))
    };
    if let Some(v) = trash {
        out.insert(TRASHED_AT, v);
    }

    // A new revision: writers omit defaults (the cleared trash's `null`, an
    // emptied list).
    let bytes = normalize(&raw::map(out.iter().map(|(k, v)| (*k, &v[..]))))?;
    let body = ItemBody::decode(&bytes).map_err(|_| MergeError)?;
    Ok(Merged {
        body,
        conflicts_added,
        trash_cleared,
    })
}

/// A merged list as a value: omitted when empty and absent on R.
fn list_value(list: Vec<Buf>, present: bool) -> Option<Buf> {
    (present || !list.is_empty()).then(|| raw::array(list.iter().map(|e| &e[..])))
}

/// Puts passwords that were just replaced in front of an item's history and
/// drops the oldest entries beyond 20, by time as the merge does
/// (`spec/protocol.md` §7.2). A merge appends the entries of one side, so
/// the last entry need not be the oldest. The passwords just replaced stay
/// also if this device's clock is behind (ADR 0834).
///
/// # Errors
/// [`MergeError`] if an entry does not encode.
pub fn remember_passwords(
    history: &mut Vec<PasswordHistoryEntry>,
    replaced: Vec<PasswordHistoryEntry>,
) -> Result<(), MergeError> {
    let old = history
        .iter()
        .map(|e| e.encode().map(Zeroizing::new).map_err(|_| MergeError))
        .collect::<Result<Vec<Buf>, _>>()?;
    let drop = oldest(&old, MAX_HISTORY.saturating_sub(replaced.len()))?;
    let kept = core::mem::take(history).into_iter().enumerate();
    history.extend(replaced.into_iter().take(MAX_HISTORY));
    history.extend(kept.filter(|(i, _)| !drop.contains(i)).map(|(_, e)| e));
    Ok(())
}

/// Drop the oldest history entries until `room` remain, keeping the order
/// of the rest.
pub(crate) fn keep_newest(history: &mut Vec<Buf>, room: usize) -> Result<(), MergeError> {
    let drop = oldest(history, room)?;
    let mut i = 0;
    history.retain(|_| {
        let keep = !drop.contains(&i);
        i += 1;
        keep
    });
    Ok(())
}

/// The places of the oldest entries (by time, then value hash) beyond
/// `room`.
fn oldest(history: &[Buf], room: usize) -> Result<BTreeSet<usize>, MergeError> {
    let mut ranked: Vec<(u64, [u8; 32], usize)> = history
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let m: Map<'_> = raw::map_entries(e).ok_or(MergeError)?.into_iter().collect();
            let time = uint_of(&m, 2)?;
            let value = m.get(&1).ok_or(MergeError)?;
            Ok((time, h(value), i))
        })
        .collect::<Result<_, MergeError>>()?;
    ranked.sort_unstable();
    Ok(ranked
        .iter()
        .take(history.len().saturating_sub(room))
        .map(|(_, _, i)| *i)
        .collect())
}

/// The merge of two record contents, with deletions (`spec/protocol.md`
/// §6.1, §7.2; ADR 0622): a tombstone against a content change loses (the
/// change wins); against an unchanged side it applies, also if that side
/// spells a default in another way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedContent {
    /// The merged content.
    pub content: RecordContent,
    /// Conflict entries added.
    pub conflicts_added: usize,
    /// A trash or a deletion lost against a content change.
    pub deletion_dropped: bool,
}

/// One side of a content merge.
#[derive(Clone, Copy, Debug)]
pub struct ContentSide<'a> {
    /// The content.
    pub content: &'a RecordContent,
    /// The device that wrote it.
    pub device_id: Id16,
}

/// Merge two record contents three-way; see [`MergedContent`].
///
/// # Errors
/// As [`merge_items`].
pub fn merge_content(
    base: Option<&RecordContent>,
    local: ContentSide<'_>,
    remote: ContentSide<'_>,
) -> Result<MergedContent, MergeError> {
    let unchanged = |content| base.is_some_and(|b| same_content(b, content));
    let only = |content: &RecordContent, dropped| MergedContent {
        content: content.clone(),
        conflicts_added: 0,
        deletion_dropped: dropped,
    };
    match (local.content, remote.content) {
        (RecordContent::Tombstone, RecordContent::Tombstone) => {
            Ok(only(&RecordContent::Tombstone, false))
        }
        (RecordContent::Tombstone, RecordContent::Item(_)) => Ok(if unchanged(remote.content) {
            only(&RecordContent::Tombstone, false)
        } else {
            only(remote.content, true)
        }),
        (RecordContent::Item(_), RecordContent::Tombstone) => Ok(if unchanged(local.content) {
            only(&RecordContent::Tombstone, false)
        } else {
            only(local.content, true)
        }),
        (RecordContent::Item(l), RecordContent::Item(r)) => {
            let m = merge_items(
                base.and_then(RecordContent::body),
                Side {
                    body: l,
                    device_id: local.device_id,
                },
                Side {
                    body: r,
                    device_id: remote.device_id,
                },
            )?;
            Ok(MergedContent {
                content: RecordContent::Item(alloc::boxed::Box::new(m.body)),
                conflicts_added: m.conflicts_added,
                deletion_dropped: m.trash_cleared,
            })
        }
    }
}
