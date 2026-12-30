// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The merge table of `spec/protocol.md` §7.2, rule by rule.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;
#[path = "common/normal.rs"]
mod normal;

use std::collections::BTreeMap;

use common::*;
use normal::{normal, spelled};
use pr_format::{
    ConflictRef, FieldKind, FieldValue, ItemBody, KnownKind, MatchMode, PasswordHistoryEntry,
    RawCbor, Uri, UriMatch, Wire,
};
use pr_vault::{
    ContentSide, MergeError, RecordContent, Side, merge_content, merge_items, remember_passwords,
};

const L_DEV: [u8; 16] = [0x11; 16];
const R_DEV: [u8; 16] = [0x22; 16];

fn merge(b: Option<&ItemBody>, l: &ItemBody, r: &ItemBody) -> pr_vault::Merged {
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
    .unwrap()
}

fn base() -> ItemBody {
    let mut b = login("Mail", "pw-0", T0);
    b.notes = Some(text("notes"));
    b.tags = Some(vec![text("work"), text("mail")]);
    b.uris = Some(vec![uri("https://mail.example")]);
    b
}

fn uri(s: &str) -> Uri {
    Uri {
        uri: text(s),
        match_mode: None,
        unknown: BTreeMap::new(),
    }
}

fn raw(bytes: &[u8]) -> RawCbor {
    RawCbor::new(bytes).unwrap()
}

/// CBOR text item.
fn t(s: &str) -> Vec<u8> {
    let mut v = vec![0x60 | s.len() as u8];
    v.extend_from_slice(s.as_bytes());
    v
}

fn conflicts(b: &ItemBody) -> Vec<(ConflictRef, Vec<u8>, [u8; 16], u64)> {
    b.conflicts
        .iter()
        .flatten()
        .map(|c| {
            (
                c.reference,
                c.value.as_bytes().to_vec(),
                c.device_id,
                c.time,
            )
        })
        .collect()
}

fn field_value(b: &ItemBody, id: u8) -> Option<String> {
    b.fields
        .as_ref()?
        .iter()
        .find(|f| f.field_id == [id; 8])
        .map(|f| match &f.value {
            FieldValue::Text(s) => s.expose().to_owned(),
            other => panic!("{other:?}"),
        })
}

fn set_field(b: &mut ItemBody, id: u8, value: &str) {
    let f = b
        .fields
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|f| f.field_id == [id; 8])
        .unwrap();
    f.value = FieldValue::Text(text(value));
}

#[test]
fn scalars_one_side_both_equal_both_differ() {
    let b = base();
    let mut l = b.clone();
    let mut r = b.clone();
    l.name = text("Mail L");
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.body.name.expose(), "Mail L");
    assert_eq!(m.conflicts_added, 0);
    r.name = text("Mail L");
    assert_eq!(merge(Some(&b), &l, &r).body.name.expose(), "Mail L");
    r.name = text("Mail R");
    l.modified_at = T0 + 5;
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.body.name.expose(), "Mail R");
    assert_eq!(m.conflicts_added, 1);
    assert_eq!(
        conflicts(&m.body),
        vec![(ConflictRef::Key(3), t("Mail L"), L_DEV, T0 + 5)]
    );
    // favorite absent → true against an explicit false (the default, so
    // unchanged: SCR-08 "Defaults: writers omit them"); notes removed vs
    // changed.
    let mut l = b.clone();
    let mut r = b.clone();
    l.favorite = Some(true);
    r.favorite = Some(false);
    l.notes = None;
    r.notes = Some(text("new notes"));
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.body.favorite, Some(true));
    assert_eq!(m.body.notes.as_ref().unwrap().expose(), "new notes");
    // Emptied notes lose like any other value (ADR 0730); favorite changed
    // on one side only.
    assert_eq!(
        conflicts(&m.body),
        vec![(ConflictRef::Key(7), t(""), L_DEV, T0)]
    );
}

#[test]
fn times_take_min_and_max() {
    let b = base();
    let mut l = b.clone();
    let mut r = b.clone();
    l.created_at = T0 - 10;
    l.modified_at = T0 + 100;
    r.created_at = T0 + 3;
    r.modified_at = T0 + 50;
    let m = merge(Some(&b), &l, &r);
    assert_eq!((m.body.created_at, m.body.modified_at), (T0 - 10, T0 + 100));
    assert_eq!(m.conflicts_added, 0);
    r.schema_version = 2;
    assert_eq!(merge(Some(&b), &l, &r).body.schema_version, 2);
}

#[test]
fn trash_against_content_change() {
    let b = base();
    let mut l = b.clone();
    let mut r = b.clone();
    l.trashed_at = Some(Some(T0 + 1));
    r.notes = Some(text("edited"));
    let m = merge(Some(&b), &l, &r);
    assert!(m.trash_cleared);
    // Cleared: `null`, which a writer omits (SCR-08).
    assert_eq!(m.body.trashed_at, None);
    assert_eq!(m.body.notes.as_ref().unwrap().expose(), "edited");
    // Symmetric.
    let m = merge(Some(&b), &r, &l);
    assert!(m.trash_cleared);
    assert_eq!(m.body.trashed_at, None);
    // A rename alone is a content change too.
    let mut renamed = b.clone();
    renamed.name = text("Mail (renamed)");
    let m = merge(Some(&b), &l, &renamed);
    assert!(m.trash_cleared);
    assert_eq!(m.body.trashed_at, None);
    assert_eq!(m.body.name.expose(), "Mail (renamed)");
    // Trash against a change of modified_at or conflicts only: trash stays.
    let mut r2 = b.clone();
    r2.modified_at = T0 + 9;
    let m = merge(Some(&b), &l, &r2);
    assert!(!m.trash_cleared);
    assert_eq!(m.body.trashed_at, Some(Some(T0 + 1)));
    // Both trashed differently: R wins, no conflict entry.
    let mut r3 = b.clone();
    r3.trashed_at = Some(Some(T0 + 2));
    let m = merge(Some(&b), &l, &r3);
    assert_eq!(m.body.trashed_at, Some(Some(T0 + 2)));
    assert_eq!(m.conflicts_added, 0);
    // Restored on one side, untouched on the other.
    let mut tb = b.clone();
    tb.trashed_at = Some(Some(T0));
    let mut tl = tb.clone();
    tl.trashed_at = Some(None);
    assert_eq!(merge(Some(&tb), &tl, &tb).body.trashed_at, None);
}

#[test]
fn fields_by_id() {
    let b = base();
    // New on one side, deleted on one side.
    let mut l = b.clone();
    l.fields
        .as_mut()
        .unwrap()
        .push(field(7, KnownKind::Text, "PIN hint", "x"));
    let mut r = b.clone();
    r.fields.as_mut().unwrap().remove(0);
    let m = merge(Some(&b), &l, &r);
    let ids: Vec<_> = m
        .body
        .fields
        .as_ref()
        .unwrap()
        .iter()
        .map(|f| f.field_id[0])
        .collect();
    assert_eq!(ids, vec![2, 7], "R's order, new L fields appended");
    // Deleted against changed: the change stays.
    let mut l = b.clone();
    set_field(&mut l, 1, "bob");
    let m = merge(Some(&b), &l, &r);
    assert_eq!(field_value(&m.body, 1).as_deref(), Some("bob"));
    let m = merge(Some(&b), &r, &l);
    assert_eq!(field_value(&m.body, 1).as_deref(), Some("bob"));
    // Both changed: per sub-value; label from L, value from R wins.
    let mut l = b.clone();
    let mut r = b.clone();
    l.fields.as_mut().unwrap()[0].label = text("Login");
    set_field(&mut l, 1, "bob");
    set_field(&mut r, 1, "carol");
    let m = merge(Some(&b), &l, &r);
    let f = &m.body.fields.as_ref().unwrap()[0];
    assert_eq!(f.label.expose(), "Login");
    assert_eq!(field_value(&m.body, 1).as_deref(), Some("carol"));
    let mut lost = vec![0xa1, 0x04];
    lost.extend(t("bob"));
    assert_eq!(
        conflicts(&m.body),
        vec![(ConflictRef::Field([1; 8]), lost, L_DEV, T0)]
    );
    // No password: no history entry.
    assert!(m.body.password_history.is_none());
}

#[test]
fn a_losing_password_also_goes_to_history() {
    let b = base();
    let mut l = b.clone();
    let mut r = b.clone();
    set_field(&mut l, 2, "pw-L");
    set_field(&mut r, 2, "pw-R");
    l.modified_at = T0 + 7;
    let m = merge(Some(&b), &l, &r);
    assert_eq!(field_value(&m.body, 2).as_deref(), Some("pw-R"));
    let h = m.body.password_history.as_ref().unwrap();
    assert_eq!(h.len(), 1);
    assert_eq!((h[0].value.expose(), h[0].replaced_at), ("pw-L", T0 + 7));
    assert_eq!(m.conflicts_added, 1);
}

#[test]
fn sets_of_tags_uris_and_keyed_elements() {
    let b = base();
    let mut l = b.clone();
    let mut r = b.clone();
    l.tags.as_mut().unwrap().push(text("l-new"));
    r.tags.as_mut().unwrap().retain(|t| t.expose() != "work");
    r.tags.as_mut().unwrap().push(text("r-new"));
    let m = merge(Some(&b), &l, &r);
    let tags: Vec<_> = m
        .body
        .tags
        .as_ref()
        .unwrap()
        .iter()
        .map(|t| t.expose().to_owned())
        .collect();
    assert_eq!(tags, vec!["mail", "r-new", "l-new"]);
    // A URI changed on L (match mode) and deleted on R: the change stays.
    let mut l = b.clone();
    let mut r = b.clone();
    l.uris.as_mut().unwrap()[0].match_mode = Some(UriMatch::Known(MatchMode::Exact));
    r.uris = Some(vec![uri("https://other.example")]);
    let m = merge(Some(&b), &l, &r);
    let uris: Vec<_> = m
        .body
        .uris
        .as_ref()
        .unwrap()
        .iter()
        .map(|u| u.uri.expose().to_owned())
        .collect();
    assert_eq!(uris, vec!["https://other.example", "https://mail.example"]);
    // Changed on both sides differently: R wins, L's element to conflicts.
    let mut r = b.clone();
    r.uris.as_mut().unwrap()[0].match_mode = Some(UriMatch::Known(MatchMode::Domain));
    let m = merge(Some(&b), &l, &r);
    assert_eq!(
        m.body.uris.as_ref().unwrap()[0].match_mode,
        Some(UriMatch::Known(MatchMode::Domain))
    );
    let c = conflicts(&m.body);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].0, ConflictRef::Key(5));
    assert_eq!(c[0].1, l.uris.as_ref().unwrap()[0].encode().unwrap());
    // A deletion of an untouched URI applies.
    let mut l = b.clone();
    l.uris = Some(vec![]);
    let m = merge(Some(&b), &l, &b);
    assert_eq!(m.body.uris, None);
}

/// SCR-08 (`spec/protocol.md` §7, "Defaults: writers omit them"): an
/// explicit default and an absent key are the same value; writing or
/// dropping one is never a change and never a conflict.
#[test]
fn explicit_defaults_are_the_absent_value() {
    let b = base();
    assert_eq!(b.favorite, None);
    // L writes an explicit `false`, R sets `true`: only R changed.
    let mut l = b.clone();
    let mut r = b.clone();
    l.favorite = Some(false);
    l.archived = Some(false);
    l.attachments = Some(vec![]);
    r.favorite = Some(true);
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.body.favorite, Some(true));
    assert_eq!(m.body.archived, None);
    assert!(m.body.attachments.is_none());
    assert_eq!(m.conflicts_added, 0);
    // An explicit base default dropped on one side, kept on the other.
    let mut eb = b.clone();
    eb.reprompt = Some(false);
    eb.notes = Some(text(""));
    eb.sigil_override = Some(None);
    let mut l = eb.clone();
    l.reprompt = None;
    l.notes = None;
    l.sigil_override = None;
    let m = merge(Some(&eb), &l, &eb);
    assert_eq!(m.conflicts_added, 0);
    assert_eq!(
        (
            m.body.reprompt,
            m.body.notes.is_none(),
            m.body.sigil_override
        ),
        (None, true, None)
    );
    // A URI with an explicit "host" against a changed match mode on R.
    let mut l = b.clone();
    l.uris.as_mut().unwrap()[0].match_mode = Some(UriMatch::Known(MatchMode::Host));
    let mut r = b.clone();
    r.uris.as_mut().unwrap()[0].match_mode = Some(UriMatch::Known(MatchMode::Domain));
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.conflicts_added, 0);
    assert_eq!(
        m.body.uris.as_ref().unwrap()[0].match_mode,
        Some(UriMatch::Known(MatchMode::Domain))
    );
    // Both sides only respell defaults: the result has none of them.
    let mut r = b.clone();
    r.favorite = Some(false);
    let mut l = b.clone();
    l.uris.as_mut().unwrap()[0].match_mode = Some(UriMatch::Known(MatchMode::Host));
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.conflicts_added, 0);
    assert_eq!(m.body.favorite, None);
    assert_eq!(m.body.uris.as_ref().unwrap()[0].match_mode, None);
}

/// The finding of the nightly fuzz run of 2026-12-29: `conflicts` as an empty
/// list on the wire. The list holds nothing, so the merge writes it as absent,
/// as every writer must, and the same goes for each other key with a default,
/// whichever of the three bodies spells it and with or without a base.
#[test]
fn an_empty_list_on_the_wire_is_the_absent_list() {
    let found = [
        0xa6, 0x01, 0x01, 0x02, 0x65, b'l', b'o', b'g', b'g', b'n', 0x03, 0x61, b'b', 0x0a, 0x01,
        0x0b, 0x01, 0x18, 0x63, 0x80,
    ];
    let found = ItemBody::decode(&found).unwrap();
    assert_eq!(found.conflicts, Some(vec![]));
    let short = base();
    let long = spelled(&short);
    // Every key that may be absent is written out, and nothing else changed.
    let keys = |b: &ItemBody| b.encode().unwrap()[0] & 0x1f;
    assert_eq!((keys(&short), keys(&long)), (9, 19));
    assert_eq!(normal(&long), short);
    for (body, plain) in [(&found, &normal(&found)), (&long, &short)] {
        for b in [None, Some(body), Some(plain)] {
            for (l, r) in [(body, body), (body, plain), (plain, body)] {
                let m = merge(b, l, r);
                assert_eq!(&m.body, plain);
                assert_eq!((m.conflicts_added, m.trash_cleared), (0, false));
            }
        }
    }
}

#[test]
fn password_history_union_keeps_the_20_newest() {
    let entry = |v: &str, time| PasswordHistoryEntry {
        value: text(v),
        replaced_at: time,
        unknown: BTreeMap::new(),
    };
    let mut b = base();
    b.password_history = Some((0..18).map(|i| entry(&format!("b{i}"), T0 + i)).collect());
    let mut l = b.clone();
    let mut r = b.clone();
    l.password_history
        .as_mut()
        .unwrap()
        .extend([entry("l1", T0 + 100), entry("l2", T0 + 101)]);
    r.password_history
        .as_mut()
        .unwrap()
        .extend([entry("r1", T0 + 102), entry("r2", T0 + 103)]);
    let m = merge(Some(&b), &l, &r);
    let h = m.body.password_history.unwrap();
    assert_eq!(h.len(), 20);
    let values: Vec<_> = h.iter().map(|e| e.value.expose().to_owned()).collect();
    for v in ["l1", "l2", "r1", "b17"] {
        assert!(values.contains(&v.to_owned()), "{v} kept");
    }
    assert!(!values.contains(&"b0".to_owned()) && !values.contains(&"b1".to_owned()));
    // A union of exactly 21 entries drops the oldest one.
    let mut r = b.clone();
    r.password_history
        .as_mut()
        .unwrap()
        .push(entry("r1", T0 + 102));
    let m = merge(Some(&b), &l, &r);
    let h = m.body.password_history.unwrap();
    assert_eq!(h.len(), 20);
    assert!(!h.iter().any(|e| e.value.expose() == "b0"));
    assert!(h.iter().any(|e| e.value.expose() == "b1"));
}

#[test]
fn a_replaced_password_pushes_out_the_oldest_entry() {
    let entry = |v: &str, time| PasswordHistoryEntry {
        value: text(v),
        replaced_at: time,
        unknown: BTreeMap::new(),
    };
    let values = |h: &[PasswordHistoryEntry]| -> Vec<String> {
        h.iter().map(|e| e.value.expose().to_owned()).collect()
    };
    // As a merge leaves them: the newest entry stands at the end.
    let mut full: Vec<_> = (0..19)
        .rev()
        .map(|i| entry(&format!("b{i}"), T0 + i))
        .collect();
    full.push(entry("merged", T0 + 50));
    let mut h = full.clone();
    remember_passwords(&mut h, vec![entry("x", T0 + 60)]).unwrap();
    assert_eq!(h.len(), 20);
    assert_eq!(values(&h)[0], "x");
    assert_eq!(values(&h)[19], "merged");
    assert!(!values(&h).contains(&"b0".to_owned()));
    // The clock of this device is behind: what it just replaced stays.
    let mut h = full.clone();
    remember_passwords(&mut h, vec![entry("x", 5), entry("y", 5)]).unwrap();
    assert_eq!(h.len(), 20);
    assert_eq!(values(&h)[..2], ["x", "y"]);
    assert!(values(&h).contains(&"merged".to_owned()));
    // Nothing replaced, or room left: nothing goes.
    let mut h = full.clone();
    remember_passwords(&mut h, Vec::new()).unwrap();
    assert_eq!(h, full);
    let mut h = full[..19].to_vec();
    remember_passwords(&mut h, vec![entry("x", T0 + 60)]).unwrap();
    assert_eq!(h[1..], full[..19]);
}

#[test]
fn conflicts_union_and_resolution() {
    let mut b = base();
    let mut l = b.clone();
    let mut r = b.clone();
    l.name = text("A");
    r.name = text("B");
    // L and R each hold the conflict of an earlier merge.
    let m1 = merge(Some(&b), &l, &r);
    assert_eq!(m1.conflicts_added, 1);
    b = m1.body.clone();
    // One side resolves (removes) it, the other leaves it: resolved.
    let mut resolved = b.clone();
    resolved.conflicts = None;
    let m = merge(Some(&b), &resolved, &b);
    assert!(m.body.conflicts.is_none());
    // The same conflict produced twice is stored once.
    let m2 = merge(Some(&base()), &l, &m1.body);
    assert_eq!(m2.conflicts_added, 0);
    assert_eq!(m2.body, m1.body);
}

/// Each side holds a conflict entry the other has not seen: both stay.
#[test]
fn open_conflicts_of_both_sides_are_kept() {
    let b = base();
    let renamed = |name: &str| {
        let mut x = b.clone();
        x.name = text(name);
        x
    };
    // Each merge loses another name of its L side to `conflicts`.
    let r = renamed("R");
    let l = merge(Some(&b), &renamed("one"), &r).body;
    let r = merge(Some(&b), &renamed("two"), &r).body;
    assert_eq!((conflicts(&l).len(), conflicts(&r).len()), (1, 1));
    for base in [Some(&b), None] {
        for (l, r) in [(&l, &r), (&r, &l)] {
            let mut got: Vec<_> = conflicts(&merge(base, l, r).body)
                .into_iter()
                .map(|c| c.1)
                .collect();
            got.sort();
            assert_eq!(got, [t("one"), t("two")]);
        }
    }
}

#[test]
fn without_base_everything_is_added_on_both_sides() {
    let mut l = base();
    let mut r = base();
    l.name = text("L");
    r.name = text("R");
    set_field(&mut l, 1, "l-user");
    r.tags = Some(vec![text("r-only")]);
    let m = merge(None, &l, &r);
    assert_eq!(m.body.name.expose(), "R");
    assert_eq!(field_value(&m.body, 1).as_deref(), Some("alice"));
    let tags: Vec<_> = m
        .body
        .tags
        .as_ref()
        .unwrap()
        .iter()
        .map(|t| t.expose().to_owned())
        .collect();
    assert_eq!(tags, vec!["r-only", "work", "mail"]);
    assert_eq!(m.conflicts_added, 2, "name and field 1");
}

#[test]
fn unknown_keys_survive_and_merge_as_scalars() {
    let b = base();
    let mut l = b.clone();
    let mut r = b.clone();
    l.unknown.insert(50, raw(&[0x18, 0x2a]));
    r.unknown.insert(51, raw(&[0x81, 0x01]));
    // An unknown sub-key inside a field and an unknown field kind.
    let f = &mut l.fields.as_mut().unwrap()[0];
    f.unknown.insert(9, raw(&[0x63, b'n', b'e', b'w']));
    l.fields.as_mut().unwrap().push(pr_format::Field {
        kind: FieldKind::Unknown("recovery-codes".into()),
        ..field(8, KnownKind::Text, "Codes", "1 2 3")
    });
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.body.unknown.get(&50).unwrap().as_bytes(), &[0x18, 0x2a]);
    assert_eq!(m.body.unknown.get(&51).unwrap().as_bytes(), &[0x81, 0x01]);
    let fields = m.body.fields.as_ref().unwrap();
    assert!(fields[0].unknown.contains_key(&9));
    assert_eq!(fields[2].kind, FieldKind::Unknown("recovery-codes".into()));
    // Changed on both sides: R wins, L to conflicts.
    let mut r = b.clone();
    r.unknown.insert(50, raw(&[0x01]));
    let m = merge(Some(&b), &l, &r);
    assert_eq!(m.body.unknown.get(&50).unwrap().as_bytes(), &[0x01]);
    assert!(
        conflicts(&m.body)
            .iter()
            .any(|c| c.0 == ConflictRef::Key(50))
    );
}

#[test]
fn content_merge_with_deletions() {
    let b = content(base());
    let mut changed = base();
    changed.notes = Some(text("changed"));
    let changed = content(changed);
    let side = |c| ContentSide {
        content: c,
        device_id: L_DEV,
    };
    let t = RecordContent::Tombstone;
    // Deleted on one side, unchanged on the other: deleted.
    let m = merge_content(Some(&b), side(&t), side(&b)).unwrap();
    assert_eq!(
        (m.content, m.deletion_dropped),
        (RecordContent::Tombstone, false)
    );
    let m = merge_content(Some(&b), side(&b), side(&t)).unwrap();
    assert_eq!(m.content, RecordContent::Tombstone);
    // Deleted against changed: the change wins.
    let m = merge_content(Some(&b), side(&t), side(&changed)).unwrap();
    assert_eq!((&m.content, m.deletion_dropped), (&changed, true));
    let m = merge_content(Some(&b), side(&changed), side(&t)).unwrap();
    assert_eq!((&m.content, m.deletion_dropped), (&changed, true));
    // Both deleted.
    let m = merge_content(Some(&b), side(&t), side(&t)).unwrap();
    assert_eq!(m.content, RecordContent::Tombstone);
    // Unchanged is also a side that only writes out or drops a default
    // (SCR-08): the deletion applies.
    let long = content(spelled(&base()));
    for (known, kept) in [(&b, &long), (&long, &b)] {
        for (l, r) in [(&t, kept), (kept, &t)] {
            let m = merge_content(Some(known), side(l), side(r)).unwrap();
            assert_eq!(
                (m.content, m.deletion_dropped),
                (RecordContent::Tombstone, false)
            );
        }
    }
    // Without base a deletion never wins against content.
    let m = merge_content(None, side(&t), side(&b)).unwrap();
    assert_eq!(m.content, b);
    // Two items: the item merge.
    let mut other = base();
    other.name = text("Other");
    let m = merge_content(Some(&b), side(&changed), side(&content(other))).unwrap();
    let body = m.content.body().unwrap();
    assert_eq!(
        (body.name.expose(), body.notes.as_ref().unwrap().expose()),
        ("Other", "changed")
    );
    assert!(!m.deletion_dropped);
    assert!(!MergeError.to_string().is_empty());
}
