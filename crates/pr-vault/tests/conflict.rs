// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Showing and resolving `conflicts[]` (`spec/protocol.md` §7.2, ADR 0731).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use std::collections::BTreeMap;

use common::*;
use pr_format::{
    AppLink, Conflict, ConflictRef, FieldValue, ItemBody, MatchMode, PasswordHistoryEntry, RawCbor,
    Uri, UriMatch,
};
use pr_vault::{
    ConflictPart, ConflictTarget, ResolveError, Side, conflict_parts, merge_items, resolve_conflict,
};

const SALT: [u8; 32] = [7; 32];
const NOW: u64 = T0 + 500;

fn merge(b: &ItemBody, l: &ItemBody, r: &ItemBody) -> ItemBody {
    let side = |body, n| Side {
        body,
        device_id: [n; 16],
    };
    merge_items(Some(b), side(l, 1), side(r, 2)).unwrap().body
}

fn parts(b: &ItemBody) -> Vec<ConflictPart> {
    conflict_parts(b, &SALT).unwrap()
}

fn part(b: &ItemBody, target: ConflictTarget) -> ConflictPart {
    parts(b).into_iter().find(|p| p.target == target).unwrap()
}

fn shown(p: &ConflictPart) -> String {
    p.text().unwrap().expose().to_owned()
}

fn resolve(b: &ItemBody, p: &ConflictPart, use_other: bool) -> ItemBody {
    resolve_conflict(b, &SALT, &p.id, use_other, NOW).unwrap()
}

fn value(b: &ItemBody, n: usize) -> String {
    match &b.fields.as_ref().unwrap()[n].value {
        FieldValue::Text(t) => t.expose().to_owned(),
        v => panic!("{v:?}"),
    }
}

const PASSWORD: ConflictTarget = ConflictTarget::Field {
    field_id: [2; 8],
    key: 4,
};
const LABEL: ConflictTarget = ConflictTarget::Field {
    field_id: [2; 8],
    key: 3,
};

/// Value and label of one field lost: one entry, two choices.
fn two_parts() -> ItemBody {
    let b = login("Mail", "pw-0", T0);
    let (mut l, mut r) = (login("Mail", "pw-l", T0 + 1), login("Mail", "pw-r", T0 + 2));
    l.fields.as_mut().unwrap()[1].label = text("Label L");
    r.fields.as_mut().unwrap()[1].label = text("Label R");
    let m = merge(&b, &l, &r);
    assert_eq!(m.conflicts.as_ref().unwrap().len(), 1);
    assert_eq!(parts(&m).len(), 2);
    m
}

#[test]
fn sub_values_of_a_field_are_separate_choices() {
    let m = two_parts();
    let (pw, label) = (part(&m, PASSWORD), part(&m, LABEL));
    assert_eq!(
        (shown(&pw), shown(&label)),
        ("pw-l".into(), "Label L".into())
    );
    assert_eq!((pw.device_id, pw.time), ([1; 16], T0 + 1));

    let a = resolve(&m, &label, true);
    assert_eq!(a.fields.as_ref().unwrap()[1].label.expose(), "Label L");
    assert_eq!(value(&a, 1), "pw-r", "the other choice is still open");
    assert_eq!(parts(&a).len(), 1);
    assert_eq!(a.password_history, m.password_history);

    let b = resolve(&a, &part(&a, PASSWORD), true);
    assert_eq!(value(&b, 1), "pw-l");
    assert_eq!(b.conflicts, None);
    assert_eq!(b.modified_at, NOW);
    let newest = &b.password_history.as_ref().unwrap()[0];
    assert_eq!((newest.value.expose(), newest.replaced_at), ("pw-r", NOW));
    assert_eq!(
        resolve_conflict(&b, &SALT, &pw.id, true, NOW),
        Err(ResolveError::Unknown)
    );
}

/// Also with a full history and a clock that is behind (ADR 0834).
#[test]
fn a_password_replaced_by_the_other_value_stays_in_the_history() {
    let mut m = two_parts();
    let entry = |i| PasswordHistoryEntry {
        value: text(&format!("old-{i}")),
        replaced_at: NOW + i,
        unknown: BTreeMap::new(),
    };
    m.password_history = Some((0..20).map(entry).collect());
    let pw = part(&m, PASSWORD);
    let b = resolve_conflict(&m, &SALT, &pw.id, true, 5).unwrap();
    let h = b.password_history.unwrap();
    assert_eq!(h.len(), 20);
    assert_eq!((h[0].value.expose(), h[0].replaced_at), ("pw-r", 5));
    assert!(h.iter().all(|e| e.value.expose() != "old-0"));
}

#[test]
fn keeping_the_current_value_only_drops_the_entry() {
    let m = two_parts();
    let once = resolve(&m, &part(&m, PASSWORD), false);
    let mut twice = resolve(&once, &part(&once, LABEL), false);
    assert_eq!(twice.conflicts, None);
    twice.conflicts.clone_from(&m.conflicts);
    twice.modified_at = m.modified_at;
    assert_eq!(twice, m);
}

#[test]
fn keys_and_list_elements() {
    let uri = |mode| Uri {
        uri: text("https://mail.example"),
        match_mode: Some(UriMatch::Known(mode)),
        unknown: BTreeMap::new(),
    };
    let with = |name: &str, mode, unknown: &[u8]| {
        let mut b = login(name, "pw", T0);
        b.uris = Some(vec![uri(mode)]);
        b.unknown.insert(500, RawCbor::new(unknown).unwrap());
        b
    };
    let m = merge(
        &with("B", MatchMode::Domain, b"\x01"),
        &with("L", MatchMode::Exact, b"\x81\x02"),
        &with("R", MatchMode::Prefix, b"\x81\x03"),
    );
    assert_eq!(parts(&m).len(), 3);
    let mut out = m.clone();
    for (key, text) in [
        (3, Some("L")),
        (5, Some("https://mail.example (exact)")),
        (500, None),
    ] {
        let p = part(&out, ConflictTarget::Key(key));
        assert_eq!(p.text().as_ref().map(|t| t.expose()), text);
        out = resolve(&out, &p, true);
    }
    assert_eq!(out.name.expose(), "L");
    assert_eq!(out.uris, Some(vec![uri(MatchMode::Exact)]));
    assert_eq!(out.unknown[&500].as_bytes(), b"\x81\x02");
    assert_eq!(out.conflicts, None);
}

#[test]
fn a_deleted_field_comes_back_with_its_value_only() {
    let mut m = two_parts();
    m.fields.as_mut().unwrap().remove(1);
    let label = part(&m, LABEL);
    assert_eq!(
        resolve_conflict(&m, &SALT, &label.id, true, NOW),
        Err(ResolveError::NotApplicable)
    );
    let back = resolve(&m, &part(&m, PASSWORD), true);
    let f = &back.fields.as_ref().unwrap()[1];
    assert_eq!((f.field_id, f.sensitive), ([2; 8], true));
    assert_eq!(value(&back, 1), "pw-l");
}

/// Entries no merge writes (another client's) are shown and can be dropped.
#[test]
fn odd_entries_can_be_dropped() {
    let mut b = login("Mail", "pw", T0);
    let entry = |reference, value: &[u8]| Conflict {
        reference,
        value: RawCbor::new(value).unwrap(),
        device_id: [1; 16],
        time: T0,
        unknown: BTreeMap::new(),
    };
    b.conflicts = Some(vec![
        entry(ConflictRef::Key(11), b"\x05"),
        entry(ConflictRef::Field([2; 8]), b"\x62hi"),
        entry(ConflictRef::Field([2; 8]), b"\xa0"),
    ]);
    let all = parts(&b);
    assert_eq!(all.len(), 3);
    assert_eq!(
        resolve_conflict(&b, &SALT, &all[0].id, true, NOW),
        Err(ResolveError::NotApplicable)
    );
    assert_eq!(value(&resolve(&b, &all[1], true), 1), "hi");
    for p in &all {
        b = resolve(&b, p, false);
    }
    assert_eq!(b.conflicts, None);
}

#[test]
fn ids_depend_on_the_salt() {
    let m = two_parts();
    let other = conflict_parts(&m, &[8; 32]).unwrap();
    assert!(parts(&m).iter().zip(&other).all(|(a, b)| a.id != b.id));
    assert!(!format!("{other:?}").contains("pw-l"));
}

/// An id names a losing value against what the item has now: a newer value
/// of the same target makes it unknown, a change elsewhere does not.
#[test]
fn an_id_is_bound_to_the_current_value() {
    let m = two_parts();
    let (pw, label) = (part(&m, PASSWORD), part(&m, LABEL));
    let stale = |b: &ItemBody, p: &ConflictPart| {
        for use_other in [true, false] {
            assert_eq!(
                resolve_conflict(b, &SALT, &p.id, use_other, NOW),
                Err(ResolveError::Unknown)
            );
        }
    };
    let mut newer = m.clone();
    newer.name = text("Other name");
    newer.fields.as_mut().unwrap()[1].value = FieldValue::Text(text("pw-third"));
    stale(&newer, &pw);
    assert_eq!(part(&newer, LABEL).id, label.id);
    let mut gone = m.clone();
    gone.fields.as_mut().unwrap().remove(1);
    stale(&gone, &pw);
    stale(&gone, &label);

    // List elements: the one with the same identity counts.
    let uri = |uri: &str, mode| Uri {
        uri: text(uri),
        match_mode: Some(UriMatch::Known(mode)),
        unknown: BTreeMap::new(),
    };
    let with = |uris| {
        let mut b = login("Mail", "pw", T0);
        b.uris = Some(uris);
        b
    };
    let a = "https://a.test";
    let m = merge(
        &with(vec![uri(a, MatchMode::Domain)]),
        &with(vec![uri(a, MatchMode::Exact)]),
        &with(vec![uri(a, MatchMode::Prefix)]),
    );
    let p = part(&m, ConflictTarget::Key(5));
    let mut more = m.clone();
    let other = uri("https://b.test", MatchMode::Exact);
    more.uris.as_mut().unwrap().insert(0, other.clone());
    assert_eq!(part(&more, ConflictTarget::Key(5)).id, p.id);
    let mut changed = m.clone();
    changed.uris = Some(vec![uri(a, MatchMode::Never)]);
    stale(&changed, &p);

    // A deleted address comes back, next to the others.
    let mut deleted = m;
    deleted.uris = Some(vec![other.clone()]);
    stale(&deleted, &p);
    let back = resolve(&deleted, &part(&deleted, ConflictTarget::Key(5)), true);
    assert_eq!(back.uris, Some(vec![other, uri(a, MatchMode::Exact)]));
}

/// Two links to one package with different certificates are two apps.
#[test]
fn app_links_are_told_apart_by_certificate() {
    let link = |cert: u8, by: &str| AppLink {
        package: text("com.example"),
        cert_sha256: [cert; 32],
        verified_by: by.to_owned(),
        unknown: BTreeMap::new(),
    };
    let with = |by: &str| {
        let mut b = login("Mail", "pw", T0);
        b.app_links = Some(vec![link(1, "user"), link(2, by)]);
        b
    };
    let m = merge(&with("b"), &with("l"), &with("r"));
    assert_eq!(m.app_links, Some(vec![link(1, "user"), link(2, "r")]));
    let out = resolve(&m, &part(&m, ConflictTarget::Key(17)), true);
    assert_eq!(out.app_links, Some(vec![link(1, "user"), link(2, "l")]));
    assert_eq!(out.conflicts, None);
}

/// The same losing value in two entries is one choice and goes as one.
#[test]
fn equal_losing_values_are_shown_once() {
    let mut b = login("Mail", "pw", T0);
    let entry = |value: &[u8]| Conflict {
        reference: ConflictRef::Field([2; 8]),
        value: RawCbor::new(value).unwrap(),
        device_id: [1; 16],
        time: T0,
        unknown: BTreeMap::new(),
    };
    b.conflicts = Some(vec![
        entry(b"\xa1\x04\x61x"),
        entry(b"\xa2\x03\x61L\x04\x61x"),
    ]);
    let all = parts(&b);
    assert_eq!(all.len(), 2);
    let left = resolve(&b, &all[0], false);
    assert_eq!(parts(&left).len(), 1);
    assert_eq!(parts(&left)[0].target, LABEL);
}

/// A side that cleared a value loses it visibly; both cleared is no conflict.
#[test]
fn a_cleared_value_becomes_an_empty_losing_value() {
    let with = |notes: Option<&str>, section: Option<&str>| {
        let mut b = login("Mail", "pw", T0);
        b.notes = notes.map(text);
        b.fields.as_mut().unwrap()[1].section = section.map(|s| Some(text(s)));
        b
    };
    let base = with(Some("n1"), Some("s1"));
    let m = merge(&base, &with(None, None), &with(Some("n2"), Some("s2")));
    let shown_parts: Vec<_> = parts(&m).iter().map(|p| (p.target, shown(p))).collect();
    let section = ConflictTarget::Field {
        field_id: [2; 8],
        key: 6,
    };
    assert_eq!(shown_parts.len(), 2);
    for target in [ConflictTarget::Key(7), section] {
        assert!(shown_parts.contains(&(target, String::new())));
    }
    let out = resolve(&m, &part(&m, ConflictTarget::Key(7)), true);
    let out = resolve(&out, &part(&out, section), true);
    assert_eq!((out.notes, out.conflicts), (None, None));
    assert_eq!(out.fields.unwrap()[1].section, None);
    let none = merge(&base, &with(None, None), &with(None, None));
    assert_eq!(none.conflicts, None);
}
