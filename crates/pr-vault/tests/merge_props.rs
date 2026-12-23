// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Property tests for the merge properties of `spec/protocol.md` §7.2
//! (`docs/08` §5): idempotence, commutativity, no concurrently written value
//! lost, unknown keys survive. Convergence (equal `state_root` on every
//! device after a full sync) is tested on replicas in `tests/replica.rs`.
//!
//! "Commutativity" is checked as ADR 0622 defines it for a merge in which R
//! wins a conflict: `merge(B, L, R)` and `merge(B, R, L)` hold the same
//! values — every value is in the item or in `conflicts` in both, list
//! order and which side's value is in front aside — and are byte-identical
//! when no conflict arises. The "facts" below make that precise; they are
//! computed with a CBOR splitter independent of the crate's own.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use pr_format::{
    Field, FieldKind, FieldValue, ItemBody, KnownKind, MatchMode, PasswordHistoryEntry, RawCbor,
    SigilOverride, Uri, UriMatch, Wire,
};
use pr_vault::{Merged, Side, merge_items};
use proptest::prelude::*;

const L_DEV: [u8; 16] = [0x11; 16];
const R_DEV: [u8; 16] = [0x22; 16];

// ------------------------------------------------- independent splitter --

fn head(b: &[u8], p: usize) -> (u8, u64, usize) {
    let first = b[p];
    let (major, info) = (first >> 5, first & 0x1f);
    match info {
        0..=23 => (major, u64::from(info), p + 1),
        24 => (major, u64::from(b[p + 1]), p + 2),
        25 => (
            major,
            u64::from(u16::from_be_bytes([b[p + 1], b[p + 2]])),
            p + 3,
        ),
        26 => (
            major,
            u64::from(u32::from_be_bytes(b[p + 1..p + 5].try_into().unwrap())),
            p + 5,
        ),
        27 => (
            major,
            u64::from_be_bytes(b[p + 1..p + 9].try_into().unwrap()),
            p + 9,
        ),
        _ => panic!("unexpected head"),
    }
}

fn end(b: &[u8], p: usize) -> usize {
    let (major, n, mut q) = head(b, p);
    match major {
        0 | 1 | 7 => q,
        2 | 3 => q + n as usize,
        4 => {
            for _ in 0..n {
                q = end(b, q);
            }
            q
        }
        5 => {
            for _ in 0..2 * n {
                q = end(b, q);
            }
            q
        }
        6 => end(b, q),
        _ => unreachable!(),
    }
}

fn map_of(b: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let (major, n, mut p) = head(b, 0);
    assert_eq!(major, 5);
    let mut out = Vec::new();
    for _ in 0..n {
        let (_, k, v) = head(b, p);
        let e = end(b, v);
        out.push((k, b[v..e].to_vec()));
        p = e;
    }
    out
}

fn array_of(b: &[u8]) -> Vec<Vec<u8>> {
    let (major, n, mut p) = head(b, 0);
    assert_eq!(major, 4);
    let mut out = Vec::new();
    for _ in 0..n {
        let e = end(b, p);
        out.push(b[p..e].to_vec());
        p = e;
    }
    out
}

// -------------------------------------------------------------- facts --

/// Every value a body holds, in the item or in `conflicts`, without list
/// order, without the side a conflict entry came from, and without the
/// keys merged by min/max or the trash rule. History is kept apart.
#[derive(Debug, PartialEq, Eq, Default)]
struct Facts {
    values: BTreeSet<Vec<Vec<u8>>>,
    history: BTreeSet<Vec<u8>>,
}

const SETS: [u64; 5] = [5, 6, 15, 17, 18];

/// `body` with every explicit default written as absent (SCR-08:
/// "Defaults: writers omit them"; an absent key and its default are the
/// same value).
fn normal(body: &ItemBody) -> ItemBody {
    fn list<T>(v: &mut Option<Vec<T>>) {
        if v.as_ref().is_some_and(Vec::is_empty) {
            *v = None;
        }
    }
    let mut b = body.clone();
    list(&mut b.fields);
    list(&mut b.uris);
    list(&mut b.tags);
    list(&mut b.password_history);
    list(&mut b.attachments);
    list(&mut b.app_links);
    list(&mut b.passkeys);
    list(&mut b.conflicts);
    if b.notes.as_ref().is_some_and(|n| n.expose().is_empty()) {
        b.notes = None;
    }
    for flag in [&mut b.favorite, &mut b.reprompt, &mut b.archived] {
        if *flag == Some(false) {
            *flag = None;
        }
    }
    if b.trashed_at == Some(None) {
        b.trashed_at = None;
    }
    if b.sigil_override == Some(None) {
        b.sigil_override = None;
    }
    for f in b.fields.iter_mut().flatten() {
        if f.section == Some(None) {
            f.section = None;
        }
    }
    for u in b.uris.iter_mut().flatten() {
        if u.match_mode == Some(UriMatch::Known(MatchMode::Host)) {
            u.match_mode = None;
        }
    }
    b
}

fn facts(body: &ItemBody) -> Facts {
    let mut f = Facts::default();
    let k = |n: u64| n.to_be_bytes().to_vec();
    for (key, v) in map_of(&normal(body).encode().unwrap()) {
        match key {
            1 | 10 | 11 | 12 => {}
            4 => {
                for field in array_of(&v) {
                    let m = map_of(&field);
                    let id = m.iter().find(|(s, _)| *s == 1).unwrap().1.clone();
                    for (s, sv) in m {
                        f.values.insert(vec![b"f".to_vec(), id.clone(), k(s), sv]);
                    }
                }
            }
            14 => f.history.extend(array_of(&v)),
            99 => {
                for c in array_of(&v) {
                    let m: BTreeMap<u64, Vec<u8>> = map_of(&c).into_iter().collect();
                    let (reference, value) = (&m[&1], &m[&2]);
                    // An emptied scalar that lost (ADR 0730) is no value: if
                    // it wins, the key is just absent.
                    let emptied = |key: u64, v: &[u8]| match key {
                        7 => v == [0x60],
                        16 => v == [0xf6],
                        _ => false,
                    };
                    match head(reference, 0) {
                        (0, n, _) if SETS.contains(&n) => {
                            f.values.insert(vec![b"e".to_vec(), k(n), value.clone()]);
                        }
                        (0, n, _) if emptied(n, value) => {}
                        (0, n, _) => {
                            f.values.insert(vec![b"s".to_vec(), k(n), value.clone()]);
                        }
                        _ => {
                            for (s, sv) in map_of(value) {
                                // The same for a field's section.
                                if s == 6 && sv == [0xf6] {
                                    continue;
                                }
                                f.values
                                    .insert(vec![b"f".to_vec(), reference.clone(), k(s), sv]);
                            }
                        }
                    }
                }
            }
            n if SETS.contains(&n) => {
                for e in array_of(&v) {
                    f.values.insert(vec![b"e".to_vec(), k(n), e]);
                }
            }
            n => {
                f.values.insert(vec![b"s".to_vec(), k(n), v]);
            }
        }
    }
    f
}

// ---------------------------------------------------------- generators --

fn txt(s: &str) -> pr_format::SecretString {
    pr_format::SecretString::from(s)
}

#[derive(Clone, Debug)]
enum Edit {
    Name(u8),
    Notes(Option<u8>),
    Favorite(Option<bool>),
    Archived(Option<bool>),
    Sigil(Option<u8>),
    FieldValue(usize, u8),
    FieldLabel(usize, u8),
    FieldSection(usize, Option<u8>),
    FieldUnknown(usize, u8),
    FieldKindToPassword(usize),
    AddField(u8, u8),
    RemoveField(usize),
    AddTag(u8),
    RemoveTag(usize),
    AddUri(u8),
    RemoveUri(usize),
    UriMode(usize, Option<bool>),
    Unknown(u8, Option<u8>),
    Trash(Option<u8>),
    History(u8, u8),
    ResolveConflicts,
    Modified(u8),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        any::<u8>().prop_map(|v| Edit::Name(v % 4)),
        proptest::option::of(0u8..4).prop_map(Edit::Notes),
        proptest::option::of(any::<bool>()).prop_map(Edit::Favorite),
        proptest::option::of(any::<bool>()).prop_map(Edit::Archived),
        proptest::option::of(0u8..3).prop_map(Edit::Sigil),
        (0usize..6, 0u8..4).prop_map(|(i, v)| Edit::FieldValue(i, v)),
        (0usize..6, 0u8..3).prop_map(|(i, v)| Edit::FieldLabel(i, v)),
        (0usize..6, proptest::option::of(0u8..2)).prop_map(|(i, v)| Edit::FieldSection(i, v)),
        (0usize..6, 0u8..3).prop_map(|(i, v)| Edit::FieldUnknown(i, v)),
        (0usize..6).prop_map(Edit::FieldKindToPassword),
        (1u8..9, 0u8..3).prop_map(|(id, v)| Edit::AddField(id, v)),
        (0usize..6).prop_map(Edit::RemoveField),
        (0u8..5).prop_map(Edit::AddTag),
        (0usize..6).prop_map(Edit::RemoveTag),
        (0u8..4).prop_map(Edit::AddUri),
        (0usize..6).prop_map(Edit::RemoveUri),
        (0usize..6, proptest::option::of(any::<bool>())).prop_map(|(i, m)| Edit::UriMode(i, m)),
        (0u8..3, proptest::option::of(0u8..3)).prop_map(|(k, v)| Edit::Unknown(k, v)),
        proptest::option::of(0u8..3).prop_map(Edit::Trash),
        (0u8..4, 0u8..4).prop_map(|(v, t)| Edit::History(v, t)),
        Just(Edit::ResolveConflicts),
        (1u8..50).prop_map(Edit::Modified),
    ]
}

fn new_field(id: u8, v: u8) -> Field {
    field(
        id,
        KnownKind::Text,
        &format!("label{v}"),
        &format!("value{v}"),
    )
}

fn apply(b: &mut ItemBody, e: &Edit) {
    match e {
        Edit::Name(v) => b.name = txt(&format!("name{v}")),
        Edit::Notes(v) => b.notes = v.map(|v| txt(&format!("notes{v}"))),
        Edit::Favorite(v) => b.favorite = *v,
        Edit::Archived(v) => b.archived = *v,
        Edit::Sigil(v) => {
            b.sigil_override = v.map(|v| {
                Some(SigilOverride {
                    letters: txt(&format!("S{v}")),
                    tile: u64::from(v),
                    unknown: BTreeMap::new(),
                })
            });
        }
        Edit::FieldValue(i, v) | Edit::FieldLabel(i, v) | Edit::FieldUnknown(i, v) => {
            if let Some(fields) = b.fields.as_mut().filter(|f| !f.is_empty()) {
                let n = fields.len();
                let f = &mut fields[i % n];
                match e {
                    Edit::FieldValue(..) => f.value = FieldValue::Text(txt(&format!("v{v}"))),
                    Edit::FieldLabel(..) => f.label = txt(&format!("l{v}")),
                    _ => {
                        f.unknown.insert(40, RawCbor::new(&[*v]).unwrap());
                    }
                }
            }
        }
        Edit::FieldSection(i, v) => {
            if let Some(fields) = b.fields.as_mut().filter(|f| !f.is_empty()) {
                let n = fields.len();
                fields[i % n].section = v.map(|v| Some(txt(&format!("sec{v}"))));
            }
        }
        Edit::FieldKindToPassword(i) => {
            if let Some(fields) = b.fields.as_mut().filter(|f| !f.is_empty()) {
                let n = fields.len();
                fields[i % n].kind = FieldKind::Known(KnownKind::Password);
            }
        }
        Edit::AddField(id, v) => {
            let fields = b.fields.get_or_insert_with(Vec::new);
            if fields.iter().all(|f| f.field_id != [*id; 8]) {
                fields.push(new_field(*id, *v));
            }
        }
        Edit::RemoveField(i) => {
            if let Some(fields) = b.fields.as_mut().filter(|f| !f.is_empty()) {
                let n = fields.len();
                fields.remove(i % n);
            }
        }
        Edit::AddTag(v) => {
            let tags = b.tags.get_or_insert_with(Vec::new);
            let t = txt(&format!("tag{v}"));
            if !tags.contains(&t) {
                tags.push(t);
            }
        }
        Edit::RemoveTag(i) => {
            if let Some(tags) = b.tags.as_mut().filter(|t| !t.is_empty()) {
                let n = tags.len();
                tags.remove(i % n);
            }
        }
        Edit::AddUri(v) => {
            let uris = b.uris.get_or_insert_with(Vec::new);
            let u = txt(&format!("https://u{v}.example"));
            if uris.iter().all(|x| x.uri != u) {
                uris.push(Uri {
                    uri: u,
                    match_mode: None,
                    unknown: BTreeMap::new(),
                });
            }
        }
        Edit::RemoveUri(i) => {
            if let Some(uris) = b.uris.as_mut().filter(|t| !t.is_empty()) {
                let n = uris.len();
                uris.remove(i % n);
            }
        }
        Edit::UriMode(i, m) => {
            if let Some(uris) = b.uris.as_mut().filter(|t| !t.is_empty()) {
                let n = uris.len();
                uris[i % n].match_mode = m.map(|exact| {
                    UriMatch::Known(if exact {
                        MatchMode::Exact
                    } else {
                        MatchMode::Domain
                    })
                });
            }
        }
        Edit::Unknown(k, v) => match v {
            Some(v) => {
                b.unknown
                    .insert(50 + u64::from(*k), RawCbor::new(&[*v]).unwrap());
            }
            None => {
                b.unknown.remove(&(50 + u64::from(*k)));
            }
        },
        Edit::Trash(v) => b.trashed_at = v.map(|v| Some(T0 + u64::from(v))),
        Edit::History(v, t) => {
            let h = b.password_history.get_or_insert_with(Vec::new);
            if h.len() < 8 {
                h.push(PasswordHistoryEntry {
                    value: txt(&format!("old{v}")),
                    replaced_at: T0 + u64::from(*t),
                    unknown: BTreeMap::new(),
                });
            }
        }
        Edit::ResolveConflicts => b.conflicts = None,
        Edit::Modified(d) => b.modified_at += u64::from(*d),
    }
}

fn base_body() -> impl Strategy<Value = ItemBody> {
    proptest::collection::vec(edit(), 0..12).prop_map(|edits| {
        let mut b = login("Item", "pw", T0);
        b.tags = Some(vec![txt("tag0"), txt("tag1")]);
        b.uris = Some(vec![Uri {
            uri: txt("https://u0.example"),
            match_mode: None,
            unknown: BTreeMap::new(),
        }]);
        b.unknown.insert(50, RawCbor::new(&[0x07]).unwrap());
        for e in &edits {
            apply(&mut b, e);
        }
        b
    })
}

/// (base, local, remote, whether the base is known).
fn triple() -> impl Strategy<Value = (ItemBody, ItemBody, ItemBody, bool)> {
    (
        base_body(),
        proptest::collection::vec(edit(), 0..8),
        proptest::collection::vec(edit(), 0..8),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(b, le, re, known, seed_conflict)| {
            let mut b = b;
            if seed_conflict {
                // A conflict left by an earlier merge, so that resolving it
                // is part of the space.
                let mut l = b.clone();
                let mut r = b.clone();
                l.name = txt("earlier L");
                r.name = txt("earlier R");
                b = mrg(Some(&b), &l, &r).body;
            }
            let mut l = b.clone();
            let mut r = b.clone();
            for e in &le {
                apply(&mut l, e);
            }
            for e in &re {
                apply(&mut r, e);
            }
            (b, l, r, known)
        })
}

fn mrg(b: Option<&ItemBody>, l: &ItemBody, r: &ItemBody) -> Merged {
    merge_items(
        b,
        Side {
            body: l,
            device_id: L_DEV,
        },
        Side {
            body: r,
            device_id: R_DEV,
        },
    )
    .expect("merge of valid bodies succeeds")
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 512,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    /// Idempotence: merging a body with itself changes nothing, and merging
    /// the same local change into a result that already holds it adds
    /// nothing (a retried merge after `HeadMoved`).
    #[test]
    fn idempotence((b, l, r, known) in triple()) {
        let base = known.then_some(&b);
        for x in [&l, &r] {
            let m = mrg(base, x, x);
            prop_assert_eq!(normal(&m.body), normal(x));
            // The merge writes no explicit default.
            prop_assert_eq!(&normal(&m.body), &m.body);
            prop_assert_eq!(m.conflicts_added, 0);
        }
        let m = mrg(base, &l, &r);
        let again = mrg(base, &l, &m.body);
        prop_assert_eq!(&again.body, &m.body);
        prop_assert_eq!(again.conflicts_added, 0);
    }

    /// Commutativity (ADR 0622): swapping L and R gives the same values,
    /// only the winner and list order differ; with no conflict the bodies
    /// are equal up to list order.
    #[test]
    fn commutativity((b, l, r, known) in triple()) {
        let base = known.then_some(&b);
        let lr = mrg(base, &l, &r);
        let rl = mrg(base, &r, &l);
        let (f1, f2) = (facts(&lr.body), facts(&rl.body));
        prop_assert_eq!(&f1.values, &f2.values);
        // History: what came from L or R is the same; entries the merge
        // adds for a losing password differ by side but their values are
        // in `conflicts` in both (checked by `values`).
        let inputs: BTreeSet<Vec<u8>> = facts(&l).history.union(&facts(&r).history).cloned().collect();
        let h1: BTreeSet<_> = f1.history.intersection(&inputs).cloned().collect();
        let h2: BTreeSet<_> = f2.history.intersection(&inputs).cloned().collect();
        prop_assert_eq!(h1, h2);
        prop_assert_eq!(lr.trash_cleared, rl.trash_cleared);
        prop_assert_eq!((lr.body.created_at, lr.body.modified_at), (rl.body.created_at, rl.body.modified_at));
        if lr.conflicts_added == 0 && rl.conflicts_added == 0 {
            prop_assert_eq!(f1, f2);
        }
    }

    /// No concurrently written value is lost: every value L or R wrote
    /// (not in B) is in the merged item, in `conflicts` or in the password
    /// history. A trash that loses against a content change is a deletion,
    /// not a value (`trashed_at` is outside the facts).
    #[test]
    fn no_concurrent_value_is_lost((b, l, r, known) in triple()) {
        let base = known.then_some(&b);
        let m = mrg(base, &l, &r);
        let fm = facts(&m.body);
        let fb = base.map(facts).unwrap_or_default();
        for side in [&l, &r] {
            let fs = facts(side);
            for v in fs.values.difference(&fb.values) {
                prop_assert!(fm.values.contains(v), "lost value {:?}", v);
            }
            for v in fs.history.difference(&fb.history) {
                prop_assert!(fm.history.contains(v), "lost history entry");
            }
        }
    }

    /// Unknown keys survive: an unknown key (item or field level) that one
    /// side wrote and the other left alone is in the result byte for byte.
    #[test]
    fn unknown_keys_survive((b, l, r, known) in triple(), key in 60u64..70, byte in 0u8..24) {
        let base = known.then_some(&b);
        let mut l = l;
        l.unknown.insert(key, RawCbor::new(&[byte]).unwrap());
        if let Some(f) = l.fields.as_mut().and_then(|f| f.first_mut()) {
            f.unknown.insert(key, RawCbor::new(&[byte]).unwrap());
        }
        let m = mrg(base, &l, &r);
        prop_assert_eq!(m.body.unknown.get(&key).map(RawCbor::as_bytes), Some(&[byte][..]));
        if let Some(f) = l.fields.as_ref().and_then(|f| f.first()) {
            let merged = m.body.fields.as_ref().and_then(|fs| fs.iter().find(|x| x.field_id == f.field_id));
            if let Some(merged) = merged {
                let survived = merged.unknown.get(&key).map(RawCbor::as_bytes) == Some(&[byte][..])
                    || facts(&m.body).values.contains(&vec![
                        b"f".to_vec(), [&[0x48][..], &f.field_id[..]].concat(),
                        key.to_be_bytes().to_vec(), vec![byte]]);
                prop_assert!(survived);
            }
        }
        // And the merged body re-encodes to itself (a valid ItemBody).
        let bytes = m.body.encode().unwrap();
        prop_assert_eq!(ItemBody::decode(&bytes).unwrap(), m.body);
    }
}
