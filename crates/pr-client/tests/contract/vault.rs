// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Items: views, secrets, writes, merge, trash, history, attachments,
//! search, conflicts.

use std::collections::BTreeSet;

use pr_client::{
    AccessProof, Client, ClientError, ConflictRef, FieldDraft, FieldInput, FieldKind, FieldValue,
    ItemDraft, ItemView, ListFilter, ListView, NotFoundKind, Resolution, SecretBytes, SecretHandle,
    SecretString, SecretTarget, SecurityEventKind, SigilKind, SigilOverride, SortOrder, UriView,
};

use crate::{Scenario, block_on, draft_of, fixture, item, unlocked};

fn list(c: &dyn Client, view: ListView) -> Vec<pr_client::ItemSummary> {
    block_on(c.vault().list(ListFilter {
        view,
        ..ListFilter::default()
    }))
    .unwrap()
}

fn password_handle(v: &ItemView) -> SecretHandle {
    v.fields
        .iter()
        .find(|f| f.kind == FieldKind::Password)
        .and_then(|f| match &f.value {
            FieldValue::Hidden { handle } => Some(handle.clone()),
            _ => None,
        })
        .unwrap()
}

#[test]
fn views_partition_the_vault() {
    let c = unlocked();
    let all = list(&*c, ListView::All);
    let archive = list(&*c, ListView::Archive);
    let trash = list(&*c, ListView::Trash);
    assert!(!all.is_empty() && !archive.is_empty() && !trash.is_empty());
    let ids: BTreeSet<_> = all
        .iter()
        .chain(&archive)
        .chain(&trash)
        .map(|i| i.id.clone())
        .collect();
    assert_eq!(
        ids.len(),
        all.len() + archive.len() + trash.len(),
        "views do not overlap"
    );
    assert!(all.iter().all(|i| !i.archived && i.trashed_at.is_none()));
    assert!(trash.iter().all(|i| i.trashed_at.is_some()));
    assert!(list(&*c, ListView::Favorites).iter().all(|i| i.favorite));
    let passkeys = list(&*c, ListView::Passkeys);
    assert!(!passkeys.is_empty(), "the sample vault has passkey items");
    assert!(passkeys.iter().all(|i| i.has_passkey));
    let codes = list(&*c, ListView::Codes);
    assert!(!codes.is_empty(), "the sample vault has TOTP items");
    assert!(codes.iter().all(|i| i.has_totp));
    assert!(
        list(&*c, ListView::Cards)
            .iter()
            .all(|i| i.template == "card")
    );
    assert!(
        list(&*c, ListView::Notes)
            .iter()
            .all(|i| i.template == "note")
    );
    // Sorting by name is case-insensitive.
    let names: Vec<String> = all.iter().map(|i| i.name.to_lowercase()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    let by_use = block_on(c.vault().list(ListFilter {
        sort: SortOrder::LastUsed,
        ..ListFilter::default()
    }))
    .unwrap();
    assert!(
        by_use
            .windows(2)
            .all(|w| w[0].last_used_at >= w[1].last_used_at)
    );
    let by_mod = block_on(c.vault().list(ListFilter {
        sort: SortOrder::Modified,
        ..ListFilter::default()
    }))
    .unwrap();
    assert!(
        by_mod
            .windows(2)
            .all(|w| w[0].modified_at >= w[1].modified_at)
    );
}

#[test]
fn tag_filter_includes_sub_tags() {
    let c = unlocked();
    let tags = block_on(c.vault().tags()).unwrap();
    assert!(tags.iter().any(|t| t.tag == "work/dev"));
    let work = block_on(c.vault().list(ListFilter {
        tag: Some("work".into()),
        ..ListFilter::default()
    }))
    .unwrap();
    assert!(
        work.iter()
            .any(|i| i.tags.iter().any(|t| t.starts_with("work/")))
    );
    assert!(
        work.iter()
            .all(|i| i.tags.iter().any(|t| t == "work" || t.starts_with("work/")))
    );
    let cards = block_on(c.vault().list(ListFilter {
        template: Some("card".into()),
        ..ListFilter::default()
    }))
    .unwrap();
    assert!(!cards.is_empty() && cards.iter().all(|i| i.template == "card"));
}

#[test]
fn sensitive_values_are_only_handles() {
    let c = unlocked();
    for summary in list(&*c, ListView::All) {
        let v = block_on(c.vault().get(summary.id.clone())).unwrap();
        for f in &v.fields {
            if f.sensitive {
                assert!(
                    matches!(
                        f.value,
                        FieldValue::Hidden { .. } | FieldValue::Linked { .. }
                    ),
                    "{} {}",
                    v.summary.name,
                    f.label
                );
            }
        }
        for c in &v.conflicts {
            if v.fields.iter().any(|f| {
                f.sensitive
                    && pr_client::ConflictRef::Field {
                        field_id: f.field_id.clone(),
                    } == c.target
            }) {
                assert!(matches!(c.other, FieldValue::Hidden { .. }));
            }
        }
    }
}

#[test]
fn reveal_and_reprompt() {
    let c = unlocked();
    let mail = block_on(c.vault().get(item(&*c, "Mail").id)).unwrap();
    let pw = block_on(c.vault().reveal(password_handle(&mail))).unwrap();
    assert!(!pw.is_empty());
    // `04` §3.1: reveal is audited.
    let log = block_on(c.account().security_log()).unwrap();
    assert_eq!(log[0].kind, SecurityEventKind::SecretRevealed);
    assert_eq!(log[0].item_id.as_ref(), Some(&mail.summary.id));
    let bank = block_on(c.vault().get(item(&*c, "Bank").id)).unwrap();
    assert!(bank.summary.reprompt);
    assert_eq!(
        block_on(c.vault().reveal(password_handle(&bank))).unwrap_err(),
        ClientError::RepromptRequired
    );
    let wrong = block_on(
        c.account()
            .confirm_access(AccessProof::Password(SecretString::from("nope"))),
    )
    .unwrap_err();
    assert!(matches!(wrong, ClientError::WrongPassword { .. }));
    block_on(
        c.account()
            .confirm_access(AccessProof::Password(SecretString::from(
                fixture().password(),
            ))),
    )
    .unwrap();
    assert!(block_on(c.vault().reveal(password_handle(&bank))).is_ok());
    // Locking closes the window.
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(SecretString::from(fixture().password()))).unwrap();
    assert_eq!(
        block_on(c.vault().reveal(password_handle(&bank))).unwrap_err(),
        ClientError::RepromptRequired
    );
    // Unknown targets.
    let bogus = SecretHandle {
        item_id: mail.summary.id.clone(),
        target: SecretTarget::PasswordHistory { index: 999 },
    };
    assert!(matches!(
        block_on(c.vault().reveal(bogus)).unwrap_err(),
        ClientError::NotFound { .. }
    ));
}

/// ADR 0714: an edit must not replace the master password. Switching "ask
/// again" off or unhiding a field needs the "confirm again" window, also by
/// restoring an old revision; other edits do not.
#[test]
fn ask_again_cannot_be_edited_away() {
    let c = unlocked();
    let id = item(&*c, "Mail").id;
    let edit = |reprompt: bool, sensitive: bool| {
        let v = block_on(c.vault().get(id.clone())).unwrap();
        let draft = ItemDraft {
            template: v.summary.template.clone(),
            name: v.summary.name.clone(),
            fields: v
                .fields
                .iter()
                .map(|f| FieldDraft {
                    field_id: Some(f.field_id.clone()),
                    section: f.section.clone(),
                    sensitive: f.sensitive && sensitive,
                    value: FieldInput::Keep,
                    ..FieldDraft::new(f.kind.clone(), &f.label, "")
                })
                .collect(),
            uris: v.uris.clone(),
            reprompt,
            ..ItemDraft::default()
        };
        block_on(c.vault().update(id.clone(), v.revision, draft))
    };
    let before = block_on(c.vault().get(id.clone())).unwrap().revision;
    edit(true, true).unwrap();
    edit(true, true).unwrap();
    let refused = Some(ClientError::RepromptRequired);
    assert_eq!(edit(false, true).err(), refused);
    assert_eq!(edit(true, false).err(), refused);
    let old = block_on(c.vault().restore_revision(id.clone(), before));
    assert_eq!(old.err(), refused);
    block_on(
        c.account()
            .confirm_access(AccessProof::Password(SecretString::from(
                fixture().password(),
            ))),
    )
    .unwrap();
    edit(false, true).unwrap();
}

/// Every restore of an "ask again" item needs the master password: an old
/// revision may show a field the item does not have any more.
#[test]
fn old_revisions_do_not_go_around_ask_again() {
    let c = unlocked();
    let mut open = FieldDraft::new(FieldKind::Password, "Password", "s3cret");
    open.sensitive = false;
    let draft = |fields: Vec<FieldDraft>| ItemDraft {
        template: "login".into(),
        name: "Two steps".into(),
        fields,
        reprompt: true,
        ..ItemDraft::default()
    };
    let v = block_on(c.vault().create(draft(vec![open]))).unwrap();
    let id = v.summary.id.clone();
    let hidden = FieldDraft {
        field_id: Some(v.fields[0].field_id.clone()),
        sensitive: true,
        value: FieldInput::Keep,
        ..FieldDraft::new(FieldKind::Password, "Password", "")
    };
    let mut revision = v.revision;
    for fields in [vec![hidden], Vec::new()] {
        let u = c.vault().update(id.clone(), revision, draft(fields));
        revision = block_on(u).unwrap().revision;
    }
    let r = block_on(c.vault().restore_revision(id, v.revision));
    assert_eq!(r.err(), Some(ClientError::RepromptRequired));
}

#[test]
fn create_validates_and_update_keeps_secrets() {
    let c = unlocked();
    let empty = ItemDraft {
        template: "login".into(),
        ..ItemDraft::default()
    };
    assert!(matches!(
        block_on(c.vault().create(empty)).unwrap_err(),
        ClientError::InvalidInput { .. }
    ));
    let bad_template = ItemDraft {
        template: "spaceship".into(),
        name: "x".into(),
        ..ItemDraft::default()
    };
    assert!(matches!(
        block_on(c.vault().create(bad_template)).unwrap_err(),
        ClientError::InvalidInput { .. }
    ));
    let draft = ItemDraft {
        template: "login".into(),
        name: "Contract".into(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", "me@mail.test"),
            FieldDraft::new(FieldKind::Password, "Password", "first-secret-123"),
        ],
        uris: vec![UriView {
            uri: "https://contract.test".into(),
            match_mode: Default::default(),
        }],
        tags: vec!["work".into()],
        ..ItemDraft::default()
    };
    let v = block_on(c.vault().create(draft)).unwrap();
    assert_eq!(v.summary.subtitle.as_deref(), Some("me@mail.test"));
    assert_eq!(v.summary.host.as_deref(), Some("contract.test"));
    // Edit the name only; the password stays without being revealed.
    let mut d = draft_of(&v);
    d.name = "Contract 2".into();
    let v2 = block_on(c.vault().update(v.summary.id.clone(), v.revision, d)).unwrap();
    assert!(v2.revision > v.revision);
    assert_eq!(
        block_on(c.vault().reveal(password_handle(&v2)))
            .unwrap()
            .expose(),
        "first-secret-123"
    );
    assert!(v2.password_history.is_empty());
    // Replacing the password moves the old one to the history.
    let mut d = draft_of(&v2);
    if let Some(f) = d.fields.iter_mut().find(|f| f.kind == FieldKind::Password) {
        f.value = FieldInput::Set(SecretString::from("second-secret-456"));
    }
    let v3 = block_on(c.vault().update(v.summary.id.clone(), v2.revision, d)).unwrap();
    assert_eq!(v3.password_history.len(), 1);
    assert_eq!(
        block_on(c.vault().reveal(v3.password_history[0].handle.clone()))
            .unwrap()
            .expose(),
        "first-secret-123"
    );
    // A revision from the future is refused.
    assert!(
        block_on(
            c.vault()
                .update(v.summary.id.clone(), v3.revision + 1, draft_of(&v3))
        )
        .is_err()
    );
    // Keep for a field that does not exist.
    let mut d = draft_of(&v3);
    d.fields.push(FieldDraft {
        field_id: Some(pr_client::FieldId::from_bytes([9; 8])),
        value: FieldInput::Keep,
        ..FieldDraft::new(FieldKind::Text, "x", "")
    });
    assert_eq!(
        block_on(c.vault().update(v.summary.id, v3.revision, d)).unwrap_err(),
        ClientError::not_found(NotFoundKind::Field)
    );
}

#[test]
fn edit_on_an_old_revision_merges_instead_of_losing_data() {
    let c = unlocked();
    let draft = ItemDraft {
        template: "note".into(),
        name: "Merge".into(),
        notes: "base".into(),
        ..ItemDraft::default()
    };
    let base = block_on(c.vault().create(draft)).unwrap();
    // Device A (this UI tab) renames; an older form then changes the notes
    // and, conflicting, the name.
    let mut a = draft_of(&base);
    a.name = "Merge A".into();
    let after_a = block_on(c.vault().update(base.summary.id.clone(), base.revision, a)).unwrap();
    let mut b = draft_of(&base);
    b.name = "Merge B".into();
    b.notes = "changed by B".into();
    let merged = block_on(c.vault().update(base.summary.id.clone(), base.revision, b)).unwrap();
    assert!(merged.revision > after_a.revision);
    assert_eq!(
        merged.notes, "changed by B",
        "non-conflicting change is taken"
    );
    assert_eq!(merged.summary.name, "Merge A", "the stored side wins");
    assert!(merged.summary.has_conflict);
    let conflict = merged.conflicts.iter().find(|c| c.label == "name").unwrap();
    assert_eq!(
        conflict.other,
        FieldValue::Plain {
            value: "Merge B".into()
        },
        "the losing value is kept"
    );
    // Resolving with the other value.
    let resolved = block_on(c.conflicts().resolve(
        base.summary.id.clone(),
        conflict.id.clone(),
        Resolution::UseOther,
    ))
    .unwrap();
    assert_eq!(resolved.summary.name, "Merge B");
    assert!(resolved.conflicts.iter().all(|c| c.id != conflict.id));
}

#[test]
fn seeded_conflict_resolves() {
    let c = fixture().seeded(Scenario::Conflict);
    assert!(c.status().conflicts >= 1);
    let list = block_on(c.conflicts().list()).unwrap();
    let entry = list.iter().find(|e| e.item.name == "Mail").unwrap();
    assert!(!entry.conflicts.is_empty());
    let pw = entry
        .conflicts
        .iter()
        .find(|x| matches!(x.target, ConflictRef::Field { .. }));
    assert!(
        matches!(pw.unwrap().other, FieldValue::Hidden { .. }),
        "the other password is a handle"
    );
    let id = entry.item.id.clone();
    for conflict in &entry.conflicts {
        block_on(
            c.conflicts()
                .resolve(id.clone(), conflict.id.clone(), Resolution::KeepCurrent),
        )
        .unwrap();
    }
    assert!(
        !block_on(c.vault().get(id.clone()))
            .unwrap()
            .summary
            .has_conflict
    );
    assert!(
        block_on(
            c.conflicts()
                .resolve(id, entry.conflicts[0].id.clone(), Resolution::KeepCurrent)
        )
        .is_err()
    );
}

#[test]
fn trash_restore_and_delete() {
    let c = unlocked();
    let id = item(&*c, "Shop").id;
    assert!(matches!(
        block_on(c.vault().restore(id.clone())).unwrap_err(),
        ClientError::InvalidState { .. }
    ));
    assert!(matches!(
        block_on(c.vault().delete_forever(id.clone())).unwrap_err(),
        ClientError::InvalidState { .. }
    ));
    block_on(c.vault().trash(id.clone())).unwrap();
    assert!(list(&*c, ListView::Trash).iter().any(|i| i.id == id));
    assert!(!list(&*c, ListView::All).iter().any(|i| i.id == id));
    assert!(
        block_on(c.vault().search("Shop"))
            .unwrap()
            .iter()
            .all(|i| i.id != id),
        "trash is not searched"
    );
    block_on(c.vault().restore(id.clone())).unwrap();
    assert!(list(&*c, ListView::All).iter().any(|i| i.id == id));
    block_on(c.vault().trash(id.clone())).unwrap();
    block_on(c.vault().delete_forever(id.clone())).unwrap();
    assert_eq!(
        block_on(c.vault().get(id)).unwrap_err(),
        ClientError::not_found(NotFoundKind::Item)
    );
    let n = block_on(c.vault().empty_trash()).unwrap();
    assert!(n > 0);
    assert!(list(&*c, ListView::Trash).is_empty());
    assert_eq!(block_on(c.vault().empty_trash()).unwrap(), 0);
}

#[test]
fn archive_favorite_duplicate() {
    let c = unlocked();
    let id = item(&*c, "DevHub").id;
    block_on(c.vault().set_archived(id.clone(), true)).unwrap();
    assert!(list(&*c, ListView::Archive).iter().any(|i| i.id == id));
    block_on(c.vault().set_archived(id.clone(), false)).unwrap();
    block_on(c.vault().set_favorite(id.clone(), true)).unwrap();
    assert!(list(&*c, ListView::Favorites).iter().any(|i| i.id == id));
    let copy = block_on(c.vault().duplicate(id.clone())).unwrap();
    assert_ne!(copy.summary.id, id);
    assert!(copy.summary.name.contains("DevHub"));
    assert!(copy.passkeys.is_empty());
    let orig = block_on(c.vault().get(id)).unwrap();
    assert_eq!(
        block_on(c.vault().reveal(password_handle(&copy)))
            .unwrap()
            .expose(),
        block_on(c.vault().reveal(password_handle(&orig)))
            .unwrap()
            .expose()
    );
}

#[test]
fn history_lists_revisions_and_restores() {
    let c = unlocked();
    let draft = ItemDraft {
        template: "note".into(),
        name: "Hist 1".into(),
        ..ItemDraft::default()
    };
    let v1 = block_on(c.vault().create(draft)).unwrap();
    let mut d = draft_of(&v1);
    d.name = "Hist 2".into();
    let v2 = block_on(c.vault().update(v1.summary.id.clone(), v1.revision, d)).unwrap();
    let h = block_on(c.vault().history(v1.summary.id.clone())).unwrap();
    assert_eq!(h.len(), 2);
    assert!(h[0].current && h[0].revision == v2.revision);
    assert!(h[0].changes.contains(&"name".to_owned()));
    let v3 = block_on(
        c.vault()
            .restore_revision(v1.summary.id.clone(), v1.revision),
    )
    .unwrap();
    assert_eq!(v3.summary.name, "Hist 1");
    assert!(v3.revision > v2.revision);
    assert_eq!(
        block_on(c.vault().restore_revision(v1.summary.id, 999)).unwrap_err(),
        ClientError::not_found(NotFoundKind::Revision)
    );
}

#[test]
fn an_old_revision_keeps_every_password_it_replaces() {
    let c = unlocked();
    let draft = ItemDraft {
        template: "login".into(),
        name: "Two passwords".into(),
        fields: ["Password", "Admin"]
            .map(|label| FieldDraft::new(FieldKind::Password, label, "old"))
            .into(),
        ..ItemDraft::default()
    };
    let v1 = block_on(c.vault().create(draft)).unwrap();
    let mut d = draft_of(&v1);
    for (f, value) in d.fields.iter_mut().zip(["new-1", "new-2"]) {
        f.value = FieldInput::Set(value.into());
    }
    block_on(c.vault().update(v1.summary.id.clone(), v1.revision, d)).unwrap();
    let v3 = block_on(c.vault().restore_revision(v1.summary.id, v1.revision)).unwrap();
    let kept: Vec<String> = v3
        .password_history
        .iter()
        .map(|h| {
            let value = block_on(c.vault().reveal(h.handle.clone())).unwrap();
            value.expose().to_owned()
        })
        .collect();
    for value in ["new-1", "new-2"] {
        assert!(kept.iter().any(|k| k == value), "{value}: {kept:?}");
    }
}

#[test]
fn attachments_round_trip() {
    let c = unlocked();
    let id = item(&*c, "News").id;
    let empty_name = block_on(c.vault().add_attachment(
        id.clone(),
        " ",
        SecretBytes::from(vec![1]),
    ));
    assert!(empty_name.is_err());
    let a = block_on(c.vault().add_attachment(
        id.clone(),
        "notes.txt",
        SecretBytes::from(b"hello".to_vec()),
    ))
    .unwrap();
    assert_eq!(a.size, 5);
    assert_eq!(
        block_on(c.vault().attachment(id.clone(), a.id.clone()))
            .unwrap()
            .expose(),
        b"hello"
    );
    let log = block_on(c.account().security_log()).unwrap();
    assert_eq!(
        log[0].kind,
        SecurityEventKind::AttachmentOpened,
        "opening is audited"
    );
    assert!(
        block_on(c.vault().get(id.clone()))
            .unwrap()
            .attachments
            .iter()
            .any(|x| x.id == a.id)
    );
    block_on(c.vault().remove_attachment(id.clone(), a.id.clone())).unwrap();
    assert_eq!(
        block_on(c.vault().attachment(id, a.id)).unwrap_err(),
        ClientError::not_found(NotFoundKind::Attachment)
    );
}

#[test]
fn search_terms_tags_typos_and_no_secrets() {
    let c = unlocked();
    let hits = block_on(c.vault().search("mail")).unwrap();
    assert_eq!(
        hits.first().map(|i| i.name.as_str()),
        Some("Mail"),
        "name matches rank first"
    );
    let typo = block_on(c.vault().search("devhbu")).unwrap();
    assert!(
        typo.iter().any(|i| i.name == "DevHub"),
        "one transposition tolerated"
    );
    let tagged = block_on(c.vault().search("#finance")).unwrap();
    assert!(
        !tagged.is_empty()
            && tagged
                .iter()
                .all(|i| i.tags.iter().any(|t| t.starts_with("finance")))
    );
    assert!(block_on(c.vault().search("zzzzqqqq")).unwrap().is_empty());
    // A revealed password is not searchable.
    let mail = block_on(c.vault().get(item(&*c, "Mail").id)).unwrap();
    let pw = block_on(c.vault().reveal(password_handle(&mail))).unwrap();
    let hits = block_on(c.vault().search(pw.expose())).unwrap();
    assert!(hits.iter().all(|i| i.id != mail.summary.id));
}

#[test]
fn a_damaged_item_names_the_device_that_wrote_it() {
    let c = fixture().seeded(Scenario::Damaged);
    let note = item(&*c, "Note 1");
    let by = note.damaged_by.expect("Note 1 is damaged");
    let devices = block_on(c.devices().list()).unwrap();
    let writer = devices
        .iter()
        .find(|d| d.id == by)
        .expect("a device of the account");
    assert!(!writer.this_device);
    assert!(
        block_on(c.vault().get(note.id)).is_ok(),
        "the previous revision stays usable"
    );
}

#[test]
fn a_nearly_expired_trash_item_is_still_restorable() {
    let c = fixture().seeded(Scenario::TrashNearlyExpired);
    let atlas = item(&*c, "Atlas");
    assert!(atlas.trashed_at.is_some(), "Atlas is in the trash");
    assert!(list(&*c, ListView::Trash).iter().any(|i| i.id == atlas.id));
    block_on(c.vault().restore(atlas.id.clone())).unwrap();
    assert!(list(&*c, ListView::All).iter().any(|i| i.id == atlas.id));
}

#[test]
fn sigil_overrides_are_stored_and_checked() {
    let c = unlocked();
    let mut d = ItemDraft {
        template: "note".into(),
        name: "With own sign".into(),
        sigil_override: Some(SigilOverride {
            text: "PR".into(),
            color: 3,
        }),
        ..ItemDraft::default()
    };
    let v = block_on(c.vault().create(d.clone())).unwrap();
    assert_eq!(v.sigil_override, d.sigil_override);
    assert_eq!(v.summary.sigil.custom, d.sigil_override);
    assert_eq!(
        v.summary.sigil.kind,
        SigilKind::Item,
        "the computed sigil stays available"
    );
    for bad in [
        SigilOverride {
            text: String::new(),
            color: 0,
        },
        SigilOverride {
            text: "x".repeat(17),
            color: 0,
        },
        SigilOverride {
            text: "A".into(),
            color: SigilOverride::COLORS,
        },
    ] {
        d.sigil_override = Some(bad);
        assert!(matches!(
            block_on(c.vault().create(d.clone())),
            Err(ClientError::InvalidInput { .. })
        ));
    }
    let mut keep = draft_of(&v);
    keep.sigil_override = None;
    let cleared = block_on(c.vault().update(v.summary.id, v.revision, keep)).unwrap();
    assert_eq!(cleared.summary.sigil.custom, None);
}
