// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The default rule of `spec/protocol.md` §7.1 ("Defaults: writers omit
//! them", SCR-08), written on the typed body and without the crate's own
//! code: the oracle of the merge tests and of the fuzz target `merge`.

use pr_format::{ItemBody, MatchMode, UriMatch};

/// `body` with every explicit default written as absent: an absent key and
/// its default are the same value.
pub fn normal(body: &ItemBody) -> ItemBody {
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

/// `body` with every absent known key spelled as its explicit default: the
/// other way to write the same value.
pub fn spelled(body: &ItemBody) -> ItemBody {
    let mut b = body.clone();
    b.fields.get_or_insert_default();
    b.uris.get_or_insert_default();
    b.tags.get_or_insert_default();
    b.password_history.get_or_insert_default();
    b.attachments.get_or_insert_default();
    b.app_links.get_or_insert_default();
    b.passkeys.get_or_insert_default();
    b.conflicts.get_or_insert_default();
    b.notes.get_or_insert_with(|| "".into());
    b.favorite.get_or_insert(false);
    b.reprompt.get_or_insert(false);
    b.archived.get_or_insert(false);
    b.trashed_at.get_or_insert(None);
    b.sigil_override.get_or_insert(None);
    for f in b.fields.iter_mut().flatten() {
        f.section.get_or_insert(None);
    }
    for u in b.uris.iter_mut().flatten() {
        u.match_mode.get_or_insert(UriMatch::Known(MatchMode::Host));
    }
    b
}
