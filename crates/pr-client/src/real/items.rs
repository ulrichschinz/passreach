// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Items of the real client: mapping between `pr-format` item bodies and
//! the API views, and the `Vault` namespace on the personal vault replica.

use std::collections::BTreeMap;

use pr_format::{Field, ItemBody, KnownKind, PasswordHistoryEntry, Uri, UriMatch};
use pr_vault::{Replica, remember_passwords};

use super::{RealClient, internal, now_secs};
use crate::*;

type PSecret = pr_format::SecretString;

pub(super) fn render_sigil(kind: SigilKind, key: &str, size: u32) -> ClientResult<String> {
    if !(8..=2048).contains(&size) {
        return Err(ClientError::invalid("size", InvalidReason::OutOfRange));
    }
    let bad = |_| ClientError::invalid("key", InvalidReason::Malformed);
    let sigil = match kind {
        // The registrable domain, so that all hosts of a site share one
        // sigil (C-08); IP addresses and `localhost` as given.
        SigilKind::Web => {
            let host = key.trim().trim_end_matches('.').to_ascii_lowercase();
            let host = crate::matching::registrable_domain(&host).unwrap_or(host);
            pr_sigil::Sigil::for_website(&host).map_err(bad)?
        }
        SigilKind::App => pr_sigil::Sigil::for_app(key).map_err(bad)?,
        SigilKind::Item => pr_sigil::Sigil::for_item(&ItemId::parse(key)?.to_bytes()),
        SigilKind::Brand => pr_sigil::Sigil::brand(),
    };
    Ok(sigil.to_svg(size))
}

fn kind_to_proto(k: &FieldKind) -> pr_format::FieldKind {
    let name = k.name();
    KnownKind::from_name(name).map_or_else(
        || pr_format::FieldKind::Unknown(name.to_owned()),
        pr_format::FieldKind::Known,
    )
}

fn kind_from_proto(k: &pr_format::FieldKind) -> FieldKind {
    match k {
        pr_format::FieldKind::Known(k) => FieldKind::from_name(k.name()),
        pr_format::FieldKind::Unknown(s) => FieldKind::from_name(s),
    }
}

fn match_to_proto(m: MatchMode) -> Option<UriMatch> {
    use pr_format::MatchMode as P;
    match m {
        MatchMode::Host => None,
        MatchMode::Domain => Some(UriMatch::Known(P::Domain)),
        MatchMode::Exact => Some(UriMatch::Known(P::Exact)),
        MatchMode::Prefix => Some(UriMatch::Known(P::Prefix)),
        MatchMode::Regex => Some(UriMatch::Known(P::Regex)),
        MatchMode::Never => Some(UriMatch::Known(P::Never)),
    }
}

fn match_from_proto(m: Option<&UriMatch>) -> MatchMode {
    use pr_format::MatchMode as P;
    match m {
        Some(UriMatch::Known(P::Domain)) => MatchMode::Domain,
        Some(UriMatch::Known(P::Exact)) => MatchMode::Exact,
        Some(UriMatch::Known(P::Prefix)) => MatchMode::Prefix,
        Some(UriMatch::Known(P::Regex)) => MatchMode::Regex,
        Some(UriMatch::Known(P::Never)) => MatchMode::Never,
        _ => MatchMode::Host,
    }
}

fn host_of(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = host.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn text_of(v: &pr_format::FieldValue) -> String {
    match v {
        pr_format::FieldValue::Text(s) => s.expose().to_owned(),
        pr_format::FieldValue::Bool(b) => b.to_string(),
        pr_format::FieldValue::Other(_) => String::new(),
    }
}

fn is_kind(f: &Field, k: KnownKind) -> bool {
    f.kind == pr_format::FieldKind::Known(k)
}

pub(super) fn summary(id: &[u8; 16], b: &ItemBody) -> ItemSummary {
    let item_id = ItemId::from_bytes(*id);
    let fields = b.fields.as_deref().unwrap_or_default();
    let host = b
        .uris
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find_map(|u| host_of(u.uri.expose()));
    let subtitle = fields
        .iter()
        .find(|f| !f.sensitive && (is_kind(f, KnownKind::Username) || is_kind(f, KnownKind::Email)))
        .map(|f| text_of(&f.value));
    ItemSummary {
        id: item_id.clone(),
        template: b.item_type.clone(),
        name: b.name.expose().to_owned(),
        subtitle,
        sigil: match &host {
            Some(h) => SigilRef {
                kind: SigilKind::Web,
                key: h.clone(),
                custom: None,
            },
            None => SigilRef {
                kind: SigilKind::Item,
                key: item_id.as_str().to_owned(),
                custom: None,
            },
        },
        host,
        tags: b
            .tags
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|t| t.expose().to_owned())
            .collect(),
        favorite: b.favorite.unwrap_or(false),
        archived: b.archived.unwrap_or(false),
        trashed_at: b.trashed_at.flatten(),
        reprompt: b.reprompt.unwrap_or(false),
        has_totp: fields.iter().any(|f| is_kind(f, KnownKind::Totp)),
        has_passkey: b.passkeys.as_ref().is_some_and(|p| !p.is_empty()),
        has_conflict: b.conflicts.as_ref().is_some_and(|c| !c.is_empty()),
        pending: false,
        damaged_by: None,
        modified_at: b.modified_at,
        last_used_at: None,
    }
}

/// [`summary`] of an item of `r`: with the mark "damaged (by device X)" if
/// `b` is only the last readable revision (`spec/protocol.md` §6.4).
pub(super) fn summary_in(r: &Replica, id: &[u8; 16], b: &ItemBody) -> ItemSummary {
    ItemSummary {
        damaged_by: r.unreadable_by(id).copied().map(DeviceId::from_bytes),
        ..summary(id, b)
    }
}

/// What stands for an item that this device never read: a new device, for
/// example, gets only the damaged revision. No name, no content; its
/// `damaged_by` says why.
pub(super) fn unread_body(r: &Replica, id: &[u8; 16]) -> Option<ItemBody> {
    if r.unreadable_by(id).is_none() || r.usable_body(id).is_some() {
        return None;
    }
    let at = r.item(id)?.since();
    Some(ItemBody::new("note".to_owned(), PSecret::from(""), at, at))
}

pub(super) fn view(id: &[u8; 16], revision: u64, b: &ItemBody) -> ItemView {
    let item_id = ItemId::from_bytes(*id);
    let fields = b
        .fields
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|f| {
            let field_id = FieldId::from_bytes(f.field_id);
            FieldView {
                field_id: field_id.clone(),
                kind: kind_from_proto(&f.kind),
                label: f.label.expose().to_owned(),
                section: f.section.clone().flatten().map(|s| s.expose().to_owned()),
                sensitive: f.sensitive,
                value: if is_kind(f, KnownKind::Linked) {
                    let target = f.linked_target();
                    FieldValue::Linked {
                        broken: !target
                            .is_some_and(|t| b.fields.iter().flatten().any(|x| x.field_id == t)),
                        target: target.map(FieldId::from_bytes),
                    }
                } else if f.sensitive {
                    FieldValue::Hidden {
                        handle: SecretHandle {
                            item_id: item_id.clone(),
                            target: SecretTarget::Field { field_id },
                        },
                    }
                } else {
                    FieldValue::Plain {
                        value: text_of(&f.value),
                    }
                },
            }
        })
        .collect();
    ItemView {
        summary: summary(id, b),
        revision,
        fields,
        uris: b
            .uris
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|u| UriView {
                uri: u.uri.expose().to_owned(),
                match_mode: match_from_proto(u.match_mode.as_ref()),
            })
            .collect(),
        app_links: Vec::new(),
        notes: b
            .notes
            .as_ref()
            .map(|n| n.expose().to_owned())
            .unwrap_or_default(),
        password_history: b
            .password_history
            .as_deref()
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(|(i, h)| PasswordHistoryView {
                handle: SecretHandle {
                    item_id: item_id.clone(),
                    target: SecretTarget::PasswordHistory { index: i as u32 },
                },
                replaced_at: h.replaced_at,
            })
            .collect(),
        attachments: super::attach::views(b),
        passkeys: b
            .passkeys
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|p| PasskeyView {
                credential_id: pr_vault::passkey::base64url(p.credential_id.expose()),
                rp_id: p.rp_id.expose().to_owned(),
                user_name: p.user_name.expose().to_owned(),
                created_at: p.created_at,
            })
            .collect(),
        // With the device names: `edits::full_view`.
        conflicts: Vec::new(),
        sigil_override: None,
        created_at: b.created_at,
    }
}

pub(super) fn random_field_id() -> ClientResult<[u8; 8]> {
    let mut id = [0u8; 8];
    pr_crypto::random_bytes(&mut id).map_err(internal)?;
    Ok(id)
}

/// Applies a draft to a body (new item: `base` is a fresh body).
pub(super) fn apply_draft(base: &ItemBody, draft: &ItemDraft, now: u64) -> ClientResult<ItemBody> {
    if draft.name.trim().is_empty() {
        return Err(ClientError::invalid("name", InvalidReason::Empty));
    }
    let mut b = base.clone();
    b.item_type = if draft.template.is_empty() {
        "login".to_owned()
    } else {
        draft.template.clone()
    };
    b.name = PSecret::from(draft.name.as_str());
    let old: BTreeMap<[u8; 8], Field> = base
        .fields
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|f| (f.field_id, f.clone()))
        .collect();
    let mut fields = Vec::with_capacity(draft.fields.len());
    let mut history = base.password_history.clone().unwrap_or_default();
    let mut replaced = Vec::new();
    for d in &draft.fields {
        let existing = d.field_id.as_ref().and_then(|id| old.get(&id.to_bytes()));
        let field_id = match (&d.field_id, existing) {
            (Some(id), _) => id.to_bytes(),
            (None, _) => random_field_id()?,
        };
        let value = match (&d.value, existing) {
            (FieldInput::Keep, Some(e)) => e.value.clone(),
            (FieldInput::Keep, None) => {
                return Err(ClientError::invalid("fields", InvalidReason::NotAllowed));
            }
            // The shown text set again is no change (a field that is not
            // text here keeps its type).
            (FieldInput::Set(s), Some(e)) if text_of(&e.value) == s.expose() => e.value.clone(),
            (FieldInput::Set(s), e) => {
                let v = pr_format::FieldValue::Text(PSecret::from(s.expose()));
                if let Some(e) = e
                    && is_kind(e, KnownKind::Password)
                    && e.value != v
                    && let pr_format::FieldValue::Text(old) = &e.value
                    && !old.expose().is_empty()
                {
                    replaced.push(PasswordHistoryEntry {
                        value: old.clone(),
                        replaced_at: now,
                        unknown: Default::default(),
                    });
                }
                v
            }
        };
        fields.push(Field {
            field_id,
            kind: kind_to_proto(&d.kind),
            label: PSecret::from(d.label.as_str()),
            value,
            sensitive: d.sensitive,
            section: d.section.as_ref().map(|s| Some(PSecret::from(s.as_str()))),
            unknown: existing.map(|e| e.unknown.clone()).unwrap_or_default(),
        });
    }
    remember_passwords(&mut history, replaced).map_err(internal)?;
    b.fields = (!fields.is_empty()).then_some(fields);
    b.password_history = (!history.is_empty()).then_some(history);
    b.uris = (!draft.uris.is_empty()).then(|| {
        draft
            .uris
            .iter()
            .map(|u| {
                // An unchanged address keeps what this version does not know.
                let same = base.uris.as_deref().unwrap_or_default().iter().find(|x| {
                    x.uri.expose() == u.uri
                        && match_from_proto(x.match_mode.as_ref()) == u.match_mode
                });
                same.cloned().unwrap_or_else(|| Uri {
                    uri: PSecret::from(u.uri.as_str()),
                    match_mode: match_to_proto(u.match_mode),
                    unknown: Default::default(),
                })
            })
            .collect()
    });
    b.tags = (!draft.tags.is_empty()).then(|| {
        draft
            .tags
            .iter()
            .map(|t| PSecret::from(t.as_str()))
            .collect()
    });
    b.notes = (!draft.notes.is_empty()).then(|| PSecret::from(draft.notes.as_str()));
    b.favorite = draft.favorite.then_some(true);
    b.reprompt = draft.reprompt.then_some(true);
    b.modified_at = now;
    Ok(b)
}

fn matches_view(s: &ItemSummary, b: &ItemBody, filter: &ListFilter) -> bool {
    let trashed = s.trashed_at.is_some();
    let ok = match filter.view {
        ListView::All => !trashed && !s.archived,
        ListView::Favorites => !trashed && s.favorite,
        ListView::Codes => !trashed && s.has_totp,
        ListView::Passkeys => !trashed && s.has_passkey,
        ListView::Cards => !trashed && b.item_type == "card",
        ListView::Notes => !trashed && b.item_type == "note",
        ListView::Archive => !trashed && s.archived,
        ListView::Trash => trashed,
    };
    ok && filter.tag.as_ref().is_none_or(|t| {
        s.tags
            .iter()
            .any(|x| x == t || x.starts_with(&format!("{t}/")))
    }) && filter.template.as_ref().is_none_or(|t| *t == b.item_type)
}

fn search_doc(s: &ItemSummary, b: &ItemBody) -> crate::search::SearchDoc {
    let mut d = crate::search::SearchDoc {
        name: b.name.expose().to_lowercase(),
        tags: s.tags.iter().map(|t| t.to_lowercase()).collect(),
        template: b.item_type.to_lowercase(),
        favorite: s.favorite,
        has_totp: s.has_totp,
        has_passkey: s.has_passkey,
        ..crate::search::SearchDoc::default()
    };
    for f in b.fields.as_deref().unwrap_or_default() {
        d.rest.push(f.label.expose().to_lowercase());
        if f.sensitive {
            continue;
        }
        let v = text_of(&f.value).to_lowercase();
        if is_kind(f, KnownKind::Username) || is_kind(f, KnownKind::Email) {
            d.usernames.push(v);
        } else {
            d.rest.push(v);
        }
    }
    for u in b.uris.as_deref().unwrap_or_default() {
        d.addresses.push(u.uri.expose().to_lowercase());
    }
    if let Some(n) = &b.notes {
        d.rest.push(n.expose().to_lowercase());
    }
    d
}

pub(super) fn get_body(r: &Replica, id: &ItemId) -> ClientResult<(u64, ItemBody)> {
    let key = id.to_bytes();
    let body = r.usable_body(&key).cloned().ok_or_else(|| {
        if r.unreadable_by(&key).is_some() {
            ClientError::InvalidState {
                reason: "this device cannot read the item".to_owned(),
            }
        } else {
            ClientError::not_found(NotFoundKind::Item)
        }
    })?;
    let rev = r.item(&key).map_or(0, |i| i.record().revision);
    Ok((rev, body))
}

/// `RepromptRequired` for an item with "ask again" outside the "confirm
/// again" window.
pub(super) fn check_reprompt(b: &ItemBody, confirmed: bool) -> ClientResult<()> {
    if b.reprompt.unwrap_or(false) && !confirmed {
        return Err(ClientError::RepromptRequired);
    }
    Ok(())
}

/// The same for a change that would take the protection away (ADR 0714):
/// "ask again" switched off, or a hidden field shown in the clear. Without
/// this, one edit would replace the master password. A new value for such a
/// field counts too, so that the answer never tells whether it equals the
/// stored one. A field the item does not have any more may come back from
/// `base`, the older content a form was filled from (ADR 0730); that is like
/// restoring a revision.
pub(super) fn check_loosened(
    cur: &ItemBody,
    base: Option<&ItemBody>,
    new: &ItemBody,
    confirmed: bool,
) -> ClientResult<()> {
    let sensitive = |b: &ItemBody, id: &[u8; 8]| {
        let mut fields = b.fields.as_deref().unwrap_or_default().iter();
        fields.find(|f| f.field_id == *id).map(|f| f.sensitive)
    };
    let hidden = |id: &[u8; 8]| match sensitive(cur, id) {
        Some(s) => s,
        None => base.is_some_and(|b| sensitive(b, id).is_some()),
    };
    let shows = new
        .fields
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|f| !f.sensitive && hidden(&f.field_id));
    if shows || !new.reprompt.unwrap_or(false) {
        check_reprompt(cur, confirmed)?;
    }
    Ok(())
}

impl RealClient {
    pub(super) fn read_items<T>(
        &self,
        f: impl FnOnce(&Replica) -> ClientResult<T>,
    ) -> ClientResult<T> {
        self.with_vaults(|v, _| f(&v.personal))
    }

    pub(super) fn write_items<T>(
        &self,
        f: impl FnOnce(&mut Replica) -> ClientResult<T>,
    ) -> ClientResult<T> {
        self.with_vaults(|v, _| f(&mut v.personal))
    }

    fn edit_body(
        &self,
        id: &ItemId,
        f: impl FnOnce(&mut ItemBody) -> ClientResult<()>,
    ) -> ClientResult<()> {
        self.write_items(|r| {
            let (_, mut b) = get_body(r, id)?;
            f(&mut b)?;
            b.modified_at = now_secs();
            r.edit(&id.to_bytes(), b).map_err(super::change_err)
        })
    }
}

fn ready<'a, T: crate::MaybeSend + 'a>(r: ClientResult<T>) -> ApiFuture<'a, T> {
    Box::pin(async move { r })
}

impl RealClient {
    /// A local change of the personal vault: reported as done only once the
    /// outbox is on disk (ADR 0720).
    pub(super) fn saved<'a, T: crate::MaybeSend + 'a>(
        &'a self,
        r: ClientResult<T>,
    ) -> ApiFuture<'a, T> {
        Box::pin(async move {
            let v = r?;
            self.flush(true).await?;
            Ok(v)
        })
    }

    /// As [`Self::saved`]; a change that could not be stored is taken back.
    /// Left in memory, the user's own attempt would look like another
    /// change when the form is saved again (ADR 0730).
    pub(super) fn saved_or_undone<'a, T: crate::MaybeSend + 'a>(
        &'a self,
        r: ClientResult<(T, pr_vault::Undo)>,
    ) -> ApiFuture<'a, T> {
        Box::pin(async move {
            let (v, undo) = r?;
            if let Err(e) = self.flush(true).await {
                // Locked meanwhile: the memory is gone anyway.
                let _ = self.write_items(|r| Ok(r.undo(undo)));
                return Err(e);
            }
            Ok(v)
        })
    }
}

impl crate::Vault for RealClient {
    fn list(&self, filter: ListFilter) -> ApiFuture<'_, Vec<ItemSummary>> {
        ready(self.read_items(|r| {
            let unread: Vec<_> = r
                .unreadable()
                .filter_map(|(id, _)| Some((id, unread_body(r, id)?)))
                .collect();
            let mut out: Vec<ItemSummary> = r
                .usable()
                .chain(unread.iter().map(|(id, b)| (*id, b)))
                .map(|(id, b)| (summary_in(r, id, b), b))
                .filter(|(s, b)| matches_view(s, b, &filter))
                .map(|(s, _)| s)
                .collect();
            match filter.sort {
                SortOrder::Name | SortOrder::LastUsed => {
                    out.sort_by_key(|s| s.name.to_lowercase());
                }
                SortOrder::Modified => out.sort_by_key(|s| std::cmp::Reverse(s.modified_at)),
            }
            Ok(out)
        }))
    }

    fn search(&self, query: &str) -> ApiFuture<'_, Vec<ItemSummary>> {
        ready(self.read_items(|r| {
            let mut out: Vec<(u32, ItemSummary)> = r
                .usable()
                .filter(|(_, b)| b.trashed_at.flatten().is_none())
                .filter_map(|(id, b)| {
                    let s = summary_in(r, id, b);
                    crate::search::score(&search_doc(&s, b), query).map(|sc| (sc, s))
                })
                .collect();
            out.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()))
            });
            Ok(out.into_iter().map(|(_, s)| s).collect())
        }))
    }

    fn get(&self, id: ItemId) -> ApiFuture<'_, ItemView> {
        ready(self.view_of(&id))
    }

    fn reveal(&self, handle: SecretHandle) -> ApiFuture<'_, SecretString> {
        let item_id = handle.item_id.clone();
        let confirmed = self.access_confirmed();
        let out = self.with_vaults(|v, _| {
            let (_, b) = get_body(&v.personal, &handle.item_id)?;
            check_reprompt(&b, confirmed)?;
            match &handle.target {
                SecretTarget::Field { field_id } => b
                    .fields
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .find(|f| f.field_id == field_id.to_bytes())
                    .map(|f| SecretString::from(text_of(&f.value)))
                    .ok_or(ClientError::NotFound {
                        what: NotFoundKind::Field,
                    }),
                SecretTarget::PasswordHistory { index } => b
                    .password_history
                    .as_deref()
                    .unwrap_or_default()
                    .get(*index as usize)
                    .map(|h| SecretString::from(h.value.expose()))
                    .ok_or(ClientError::NotFound {
                        what: NotFoundKind::Field,
                    }),
                SecretTarget::Conflict { conflict_id } => {
                    super::edits::conflict_secret(v, &b, conflict_id)
                }
            }
        });
        let Ok(value) = out else {
            return ready(out);
        };
        // `04` §3.1 "explicit, audited": the entry is stored before the
        // value is handed out.
        self.log_local(crate::SecurityEventKind::SecretRevealed, Some(item_id));
        Box::pin(async move {
            self.flush_security_log().await?;
            Ok(value)
        })
    }

    fn create(&self, draft: ItemDraft) -> ApiFuture<'_, ItemView> {
        let r = (|| {
            let now = now_secs();
            let base = ItemBody::new(String::new(), PSecret::from(""), now, now);
            let body = apply_draft(&base, &draft, now)?;
            let (id, undo) =
                self.write_items(|r| r.create_undoable(body).map_err(super::change_err))?;
            Ok((self.view_of(&ItemId::from_bytes(id))?, undo))
        })();
        self.saved_or_undone(r)
    }

    fn update(&self, id: ItemId, base_revision: u64, draft: ItemDraft) -> ApiFuture<'_, ItemView> {
        self.saved_or_undone(self.update_now(&id, base_revision, &draft))
    }

    fn trash(&self, id: ItemId) -> ApiFuture<'_, ()> {
        self.saved(self.edit_body(&id, |b| {
            b.trashed_at = Some(Some(now_secs()));
            Ok(())
        }))
    }

    fn restore(&self, id: ItemId) -> ApiFuture<'_, ()> {
        self.saved(self.edit_body(&id, |b| {
            b.trashed_at = None;
            Ok(())
        }))
    }

    fn delete_forever(&self, id: ItemId) -> ApiFuture<'_, ()> {
        self.saved(self.write_items(|r| {
            let key = id.to_bytes();
            // What this device cannot read it cannot move to the trash.
            if unread_body(r, &key).is_none() {
                let (_, b) = get_body(r, &id)?;
                if b.trashed_at.flatten().is_none() {
                    return Err(ClientError::InvalidState {
                        reason: "item is not in the trash".to_owned(),
                    });
                }
            }
            r.delete(&key).map_err(super::change_err)
        }))
    }

    fn empty_trash(&self) -> ApiFuture<'_, u32> {
        self.saved(self.write_items(|r| {
            let ids: Vec<[u8; 16]> = r
                .usable()
                .filter(|(_, b)| b.trashed_at.flatten().is_some())
                .map(|(id, _)| *id)
                // One that waits for its key cannot be changed yet.
                .filter(|id| {
                    !matches!(
                        r.item(id).map(|i| i.status()),
                        Some(pr_vault::ItemStatus::Locked { .. })
                    )
                })
                .collect();
            for id in &ids {
                r.delete(id).map_err(super::change_err)?;
            }
            Ok(ids.len() as u32)
        }))
    }

    fn set_archived(&self, id: ItemId, archived: bool) -> ApiFuture<'_, ()> {
        self.saved(self.edit_body(&id, |b| {
            b.archived = archived.then_some(true);
            Ok(())
        }))
    }

    fn set_favorite(&self, id: ItemId, favorite: bool) -> ApiFuture<'_, ()> {
        self.saved(self.edit_body(&id, |b| {
            b.favorite = favorite.then_some(true);
            Ok(())
        }))
    }

    fn duplicate(&self, id: ItemId) -> ApiFuture<'_, ItemView> {
        let r = (|| {
            let (new_id, undo) = self.write_items(|r| {
                let (_, mut b) = get_body(r, &id)?;
                let now = now_secs();
                b.name = PSecret::from(format!("{} (copy)", b.name.expose()).as_str());
                b.created_at = now;
                b.modified_at = now;
                b.password_history = None;
                b.conflicts = None;
                b.passkeys = None;
                r.create_undoable(b).map_err(super::change_err)
            })?;
            Ok((self.view_of(&ItemId::from_bytes(new_id))?, undo))
        })();
        self.saved_or_undone(r)
    }

    fn tags(&self) -> ApiFuture<'_, Vec<TagCount>> {
        ready(self.read_items(|r| {
            let mut counts: BTreeMap<String, u32> = BTreeMap::new();
            for (_, b) in r.usable() {
                if b.trashed_at.flatten().is_some() {
                    continue;
                }
                for t in b.tags.as_deref().unwrap_or_default() {
                    *counts.entry(t.expose().to_owned()).or_default() += 1;
                }
            }
            Ok(counts
                .into_iter()
                .map(|(tag, count)| TagCount { tag, count })
                .collect())
        }))
    }

    fn history(&self, id: ItemId) -> ApiFuture<'_, Vec<Revision>> {
        ready(self.with_vaults(|v, a| {
            let names: BTreeMap<[u8; 16], String> = a
                .chain
                .devices()
                .map(|d| (d.cert.device_id, d.name.clone()))
                .collect();
            Ok(item_history(&v.personal, &id, a.device_id, &names)?.0)
        }))
    }

    fn restore_revision(&self, id: ItemId, revision: u64) -> ApiFuture<'_, ItemView> {
        let confirmed = self.access_confirmed();
        let r = (|| {
            self.write_items(|r| {
                let (_, cur) = get_body(r, &id)?;
                let old = kept_revision(r, &id, revision)?;
                let Some(old) = old else {
                    // The current (possibly not yet synced) content.
                    return Ok(());
                };
                // Every one: an old revision may show a field the item does
                // not have any more (ADR 0714).
                check_reprompt(&cur, confirmed)?;
                let body = restored_body(cur, old, now_secs())?;
                r.edit(&id.to_bytes(), body).map_err(super::change_err)
            })?;
            self.view_of(&id)
        })();
        self.saved(r)
    }

    fn add_attachment(
        &self,
        id: ItemId,
        name: &str,
        content: SecretBytes,
    ) -> ApiFuture<'_, AttachmentView> {
        let name = name.to_owned();
        Box::pin(async move { self.add_attachment_impl(id, name, content).await })
    }

    fn attachment(&self, id: ItemId, attachment: AttachmentId) -> ApiFuture<'_, SecretBytes> {
        Box::pin(async move {
            let item = id.clone();
            let bytes = self.attachment_impl(id, attachment).await?;
            self.log_local(crate::SecurityEventKind::AttachmentOpened, Some(item));
            self.flush_security_log().await?;
            Ok(bytes)
        })
    }

    fn remove_attachment(&self, id: ItemId, attachment: AttachmentId) -> ApiFuture<'_, ()> {
        Box::pin(async move { self.remove_attachment_impl(id, attachment).await })
    }
}

fn totp_err(e: pr_totp::Error) -> ClientError {
    let reason = match e {
        pr_totp::Error::Digits | pr_totp::Error::Period => InvalidReason::OutOfRange,
        _ => InvalidReason::Malformed,
    };
    ClientError::invalid("uri", reason)
}

/// `Totp::parse_setup`: checks an otpauth URI (or bare base32 secret) with
/// pr-totp, fail closed.
pub(super) fn totp_setup(uri: &str) -> ApiFuture<'static, TotpSetup> {
    ready(
        pr_totp::Otp::parse(uri)
            .map_err(totp_err)
            .map(|o| TotpSetup {
                issuer: o.issuer.clone(),
                account: o.account.clone(),
                digits: o.digits,
                period: u32::try_from(o.period).unwrap_or(u32::MAX),
                algorithm: o.algorithm.name().to_owned(),
            }),
    )
}

/// `Totp::code`: the current code of the item's first TOTP field.
pub(super) fn totp_code<'a>(c: &'a RealClient, id: &ItemId) -> ApiFuture<'a, TotpCode> {
    let confirmed = c.access_confirmed();
    ready(c.read_items(|r| {
        let (_, b) = get_body(r, id)?;
        check_reprompt(&b, confirmed)?;
        let f = b
            .fields
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|f| is_kind(f, KnownKind::Totp))
            .ok_or(ClientError::NotFound {
                what: NotFoundKind::Field,
            })?;
        let secret = SecretString::from(text_of(&f.value));
        let otp = pr_totp::Otp::parse(secret.expose()).map_err(totp_err)?;
        let code = otp.code_at(now_secs());
        Ok(TotpCode {
            code: SecretString::from(code.code),
            period: u32::try_from(code.period).unwrap_or(u32::MAX),
            remaining: code
                .remaining
                .map_or(0, |r| u32::try_from(r).unwrap_or(u32::MAX)),
        })
    }))
}

/// Matching for the real client (C-08): the same rules as the fake, from
/// `pr-match`, over the decrypted item addresses.
impl RealClient {
    fn uris_of(b: &ItemBody) -> Vec<UriView> {
        b.uris
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|u| UriView {
                uri: u.uri.expose().to_owned(),
                match_mode: match_from_proto(u.match_mode.as_ref()),
            })
            .collect()
    }

    fn classify_body(b: &ItemBody, site: &Site, groups: &[Vec<String>]) -> Classification {
        match site {
            Site::Web { origin, url } => {
                crate::matching::classify_web(&Self::uris_of(b), groups, origin, url.as_deref())
            }
            Site::App { app } => crate::matching::classify_app(&[], app),
        }
    }

    pub(super) fn autofill_classify(
        &self,
        site: &Site,
        item: &ItemId,
    ) -> ClientResult<Classification> {
        crate::matching::check_site(site)?;
        self.read_items(|r| {
            let (_, b) = get_body(r, item)?;
            Ok(Self::classify_body(&b, site, &pr_match::builtin_groups()))
        })
    }

    /// "Fill and remember for this site" (E-03): adds the page's origin as
    /// an address (match mode Host) of an item that is Related to it. Hits
    /// need nothing; Unrelated sites need a manual edit (`08` §6).
    pub(super) fn autofill_remember_site(
        &self,
        site: &Site,
        item: &ItemId,
    ) -> ClientResult<ItemView> {
        crate::matching::check_site(site)?;
        let Site::Web { origin, .. } = site else {
            return Err(ClientError::invalid("site", InvalidReason::NotAllowed));
        };
        let level = self.autofill_classify(site, item)?.level;
        if level != MatchLevel::Related {
            return Err(ClientError::invalid("origin", InvalidReason::NotAllowed));
        }
        let url = origin.to_url();
        self.edit_body(item, |b| {
            let mut uris = b.uris.take().unwrap_or_default();
            uris.push(Uri {
                uri: PSecret::from(url.as_str()),
                match_mode: match_to_proto(MatchMode::Host),
                unknown: Default::default(),
            });
            b.uris = Some(uris);
            Ok(())
        })?;
        self.view_of(item)
    }

    pub(super) fn autofill_candidates(&self, site: &Site) -> ClientResult<Candidates> {
        crate::matching::check_site(site)?;
        // The built-in equivalent domains; the user's own groups are not
        // stored by the real client yet.
        let groups = pr_match::builtin_groups();
        self.read_items(|r| {
            let mut hits = Vec::new();
            let mut related = Vec::new();
            for (id, b) in r.usable() {
                if b.trashed_at.flatten().is_some() || b.archived.unwrap_or(false) {
                    continue;
                }
                let c = Self::classify_body(b, site, &groups);
                let candidate = |level| Candidate {
                    item: summary_in(r, id, b),
                    level,
                    matched_uri: c.matched_uri.clone().unwrap_or_default(),
                };
                match c.level {
                    MatchLevel::Hit => hits.push(candidate(MatchLevel::Hit)),
                    MatchLevel::Related => related.push(candidate(MatchLevel::Related)),
                    MatchLevel::Unrelated => {}
                }
            }
            let by_name = |a: &Candidate, b: &Candidate| {
                a.item.name.to_lowercase().cmp(&b.item.name.to_lowercase())
            };
            hits.sort_by(by_name);
            related.sort_by(by_name);
            Ok(Candidates { hits, related })
        })
    }
}

impl RealClient {
    /// The health report over the personal vault (C-10): logins that are
    /// not trashed and have a non-empty password. Weakness by `pr-gen`'s
    /// estimate; the password's age from its last history entry, else the
    /// item's creation. Passwords are only borrowed inside the read.
    pub(super) fn health_report(&self) -> ClientResult<HealthReport> {
        self.read_items(|r| {
            let logins: Vec<crate::health::Login<'_>> = r
                .usable()
                .filter(|(_, b)| b.trashed_at.flatten().is_none() && b.item_type == "login")
                .filter_map(|(id, b)| {
                    let password =
                        b.fields
                            .as_deref()
                            .unwrap_or_default()
                            .iter()
                            .find_map(|f| match (&f.value, is_kind(f, KnownKind::Password)) {
                                (pr_format::FieldValue::Text(s), true)
                                    if !s.expose().is_empty() =>
                                {
                                    Some(s.expose())
                                }
                                _ => None,
                            })?;
                    let password_since = b
                        .password_history
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .map(|h| h.replaced_at)
                        .max()
                        .unwrap_or(b.created_at);
                    Some(crate::health::Login {
                        summary: summary_in(r, id, b),
                        password,
                        password_since,
                        has_uri: b.uris.as_ref().is_some_and(|u| !u.is_empty()),
                    })
                })
                .collect();
            Ok(crate::health::build(logins, now_secs(), pr_gen::is_weak))
        })
    }

    /// The items, trashed ones left out, that hold `password` in a password
    /// field: the reuse warning for a submitted login (`spec/protocol.md`
    /// §13, "Reuse warning"). The caller already has the password; it learns
    /// only where it is stored. Nothing is revealed, so nothing is logged,
    /// and items that ask again before they are shown count too.
    pub fn items_with_password(&self, password: &str) -> ClientResult<Vec<ItemSummary>> {
        self.read_items(|r| {
            Ok(r.usable()
                .filter(|(_, b)| !password.is_empty() && b.trashed_at.flatten().is_none())
                .filter(|(_, b)| {
                    b.fields.as_deref().unwrap_or_default().iter().any(|f| {
                        is_kind(f, KnownKind::Password)
                            && matches!(&f.value, pr_format::FieldValue::Text(s) if s.expose() == password)
                    })
                })
                .map(|(id, b)| summary_in(r, id, b))
                .collect())
        })
    }
}

/// The revisions of an item, newest first (`08` §4.5): the opened revisions
/// the replica keeps (`spec/protocol.md` §6.7, the last 10) and, on top, a
/// local change not yet committed (revision = newest kept + 1, by this
/// device). Also returns the number of that pending revision, if any.
pub(super) fn item_history(
    r: &Replica,
    id: &ItemId,
    this_device: [u8; 16],
    names: &BTreeMap<[u8; 16], String>,
) -> ClientResult<(Vec<Revision>, Option<u64>)> {
    let key = id.to_bytes();
    let (_, current) = get_body(r, id)?;
    let kept: Vec<(u64, [u8; 16], &ItemBody)> = r
        .item(&key)
        .map(|i| i.history_authored().map(|(n, a, b)| (n, *a, b)).collect())
        .unwrap_or_default();
    let rev = |n: u64, dev: [u8; 16], b: &ItemBody, prev: Option<&ItemBody>| Revision {
        revision: n,
        modified_at: b.modified_at,
        device_id: DeviceId::from_bytes(dev),
        device_name: names.get(&dev).cloned(),
        changes: body_changes(prev, b),
        current: false,
    };
    let mut out = Vec::with_capacity(kept.len() + 1);
    let mut prev: Option<&ItemBody> = None;
    for (n, dev, b) in &kept {
        out.push(rev(*n, *dev, b, prev));
        prev = Some(b);
    }
    let mut pending = None;
    if prev != Some(&current) {
        let n = kept.last().map_or(0, |(n, _, _)| n + 1);
        out.push(rev(n, this_device, &current, prev));
        pending = Some(n);
    }
    if let Some(last) = out.last_mut() {
        last.current = true;
    }
    out.reverse();
    Ok((out, pending))
}

/// The content of a kept revision; `Ok(None)` for the current revision
/// (committed or a pending local change), which needs no restore.
fn kept_revision(r: &Replica, id: &ItemId, revision: u64) -> ClientResult<Option<ItemBody>> {
    let key = id.to_bytes();
    let (_, current) = get_body(r, id)?;
    let kept = r
        .item(&key)
        .and_then(|i| i.history_authored().find(|(n, _, _)| *n == revision))
        .map(|(_, _, b)| b.clone());
    match kept {
        Some(b) if b == current => Ok(None),
        Some(b) => Ok(Some(b)),
        None => {
            let newest = r
                .item(&key)
                .and_then(|i| i.history_authored().last().map(|(n, _, _)| n));
            let pending_rev = newest.map_or(0, |n| n + 1);
            let pending = r
                .item(&key)
                .and_then(|i| i.history_authored().last().map(|(_, _, b)| b != &current))
                .unwrap_or(true);
            if pending && revision == pending_rev {
                Ok(None)
            } else {
                Err(ClientError::not_found(NotFoundKind::Revision))
            }
        }
    }
}

/// An old revision's content written as a new revision: the content
/// (name, fields, addresses, tags, notes, flags) comes back; the item's
/// place (trash, archive), attachments, passkeys, conflicts, creation time
/// and password history stay current. Every password that the restore
/// replaces or takes away with its field goes into the password history, as
/// with an edit, so nothing is lost.
pub(super) fn restored_body(cur: ItemBody, old: ItemBody, now: u64) -> ClientResult<ItemBody> {
    let mut history = cur.password_history.clone().unwrap_or_default();
    let back = old.fields.as_deref().unwrap_or_default();
    let mut replaced = Vec::new();
    for f in cur.fields.as_deref().unwrap_or_default() {
        let stays = |b: &Field| b.field_id == f.field_id && b.value == f.value;
        if is_kind(f, KnownKind::Password)
            && let pr_format::FieldValue::Text(value) = &f.value
            && !value.expose().is_empty()
            && !back.iter().any(stays)
        {
            replaced.push(PasswordHistoryEntry {
                value: value.clone(),
                replaced_at: now,
                unknown: Default::default(),
            });
        }
    }
    remember_passwords(&mut history, replaced).map_err(internal)?;
    Ok(ItemBody {
        trashed_at: cur.trashed_at,
        archived: cur.archived,
        attachments: cur.attachments,
        passkeys: cur.passkeys,
        conflicts: cur.conflicts,
        created_at: cur.created_at,
        password_history: (!history.is_empty()).then_some(history),
        modified_at: now,
        ..old
    })
}

/// What changed between two revisions: key names, or field labels for
/// fields (never values).
fn body_changes(old: Option<&ItemBody>, new: &ItemBody) -> Vec<String> {
    let Some(old) = old else {
        return vec!["created".to_owned()];
    };
    let mut out = Vec::new();
    let mut key = |changed: bool, name: &str| {
        if changed {
            out.push(name.to_owned());
        }
    };
    key(old.name != new.name, "name");
    key(old.notes != new.notes, "notes");
    key(old.uris != new.uris, "uris");
    key(old.tags != new.tags, "tags");
    key(old.favorite != new.favorite, "favorite");
    key(old.reprompt != new.reprompt, "reprompt");
    key(old.archived != new.archived, "archived");
    key(old.trashed_at != new.trashed_at, "trashed");
    key(old.attachments != new.attachments, "attachments");
    key(old.passkeys != new.passkeys, "passkeys");
    let of = old.fields.as_deref().unwrap_or_default();
    let nf = new.fields.as_deref().unwrap_or_default();
    for f in nf {
        if of.iter().find(|g| g.field_id == f.field_id) != Some(f) {
            out.push(f.label.expose().to_owned());
        }
    }
    for f in of {
        if !nf.iter().any(|g| g.field_id == f.field_id) {
            out.push(f.label.expose().to_owned());
        }
    }
    out
}
