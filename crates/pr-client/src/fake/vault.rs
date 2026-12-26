// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Vault` and `Conflicts` of the fake, with the merge of
//! `spec/protocol.md` §7.2 for edits on an outdated revision.

use crate::fake::data::{AttachmentData, ConflictData, FieldData, ItemData, ItemRecord};
use crate::fake::{FakeClient, State, count, search, templates};
use crate::{
    ApiFuture, AttachmentId, AttachmentView, ClientError, ClientResult, ConflictId, ConflictRef,
    Conflicts, DeviceId, FieldId, FieldInput, FieldKind, InvalidReason, ItemConflicts, ItemDraft,
    ItemId, ItemSummary, ItemView, ListFilter, ListView, NotFoundKind, Resolution, Revision,
    SecretBytes, SecretHandle, SecretString, SecretTarget, SecurityEventKind, SortOrder, TagCount,
    Vault,
};

/// `spec/protocol.md` §2.4: item plaintext before padding.
const ITEM_LIMIT: usize = 256 * 1024;
/// `spec/protocol.md` §2.4: attachment size.
const ATTACHMENT_LIMIT: u64 = 100 * 1024 * 1024;
/// `spec/protocol.md` §2.4: password history entries.
const HISTORY_LIMIT: usize = 20;

fn in_view(r: &ItemRecord, view: ListView) -> bool {
    let d = &r.data;
    let trashed = d.trashed_at.is_some();
    let active = !trashed && !d.archived;
    match view {
        ListView::All => active,
        ListView::Favorites => active && d.favorite,
        ListView::Codes => active && d.has_totp(),
        ListView::Passkeys => active && !d.passkeys.is_empty(),
        ListView::Cards => active && d.template == "card",
        ListView::Notes => active && d.template == "note",
        ListView::Archive => !trashed && d.archived,
        ListView::Trash => trashed,
    }
}

/// Whether `tags` contain `tag` or a tag below it.
fn has_tag(tags: &[String], tag: &str) -> bool {
    let tag = tag.to_lowercase();
    tags.iter().any(|t| {
        let t = t.to_lowercase();
        t == tag || t.starts_with(&format!("{tag}/"))
    })
}

pub(crate) fn sort(list: &mut [ItemSummary], order: SortOrder) {
    let by_name = |a: &ItemSummary, b: &ItemSummary| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    };
    match order {
        SortOrder::Name => list.sort_by(by_name),
        SortOrder::LastUsed => list.sort_by(|a, b| {
            b.last_used_at
                .cmp(&a.last_used_at)
                .then_with(|| by_name(a, b))
        }),
        SortOrder::Modified => {
            list.sort_by(|a, b| {
                b.modified_at
                    .cmp(&a.modified_at)
                    .then_with(|| by_name(a, b))
            });
        }
    }
}

/// Builds the item content of a draft. `current` resolves
/// [`FieldInput::Keep`] and keeps everything a draft does not carry.
pub(crate) fn apply_draft(
    s: &mut State,
    current: Option<&ItemData>,
    draft: ItemDraft,
) -> ClientResult<ItemData> {
    let name = draft.name.trim().to_owned();
    if name.is_empty() {
        return Err(ClientError::invalid("name", InvalidReason::Empty));
    }
    if !templates::exists(&draft.template) {
        return Err(ClientError::invalid("template", InvalidReason::NotAllowed));
    }
    let mut data = current.cloned().unwrap_or_default();
    data.template = draft.template;
    data.name = name;
    data.notes = draft.notes;
    data.favorite = draft.favorite;
    data.reprompt = draft.reprompt;
    if let Some(o) = &draft.sigil_override
        && !o.is_valid()
    {
        return Err(ClientError::invalid(
            "sigilOverride",
            InvalidReason::OutOfRange,
        ));
    }
    data.sigil_override = draft.sigil_override;
    let mut uris = Vec::new();
    for u in draft.uris {
        if u.uri.trim().is_empty() {
            return Err(ClientError::invalid("uris", InvalidReason::Empty));
        }
        if !uris.contains(&u) {
            uris.push(u);
        }
    }
    data.uris = uris;
    let mut tags: Vec<String> = Vec::new();
    for t in draft.tags {
        let t = t.trim().trim_matches('/').to_owned();
        if t.is_empty() {
            return Err(ClientError::invalid("tags", InvalidReason::Empty));
        }
        if !tags.contains(&t) {
            tags.push(t);
        }
    }
    data.tags = tags;
    let mut fields = Vec::new();
    for f in draft.fields {
        let id = match &f.field_id {
            Some(id) => {
                if fields.iter().any(|g: &FieldData| &g.id == id) {
                    return Err(ClientError::invalid(
                        "fields.fieldId",
                        InvalidReason::NotAllowed,
                    ));
                }
                id.clone()
            }
            None => FieldId::from_bytes(s.rng.bytes()),
        };
        let stored = current.and_then(|c| c.fields.iter().find(|g| g.id == id));
        if f.field_id.is_some() && stored.is_none() {
            return Err(ClientError::not_found(NotFoundKind::Field));
        }
        let value = match f.value {
            FieldInput::Set(v) => v.expose().to_owned(),
            FieldInput::Keep => match stored {
                Some(g) => g.value.clone(),
                None => return Err(ClientError::invalid("fields.value", InvalidReason::Empty)),
            },
        };
        fields.push(FieldData {
            id,
            kind: f.kind,
            label: f.label,
            section: f.section,
            sensitive: f.sensitive,
            value,
        });
    }
    // A replaced password goes to the history.
    if let Some(cur) = current {
        for old in cur.fields.iter().filter(|g| g.kind == FieldKind::Password) {
            let replaced = fields
                .iter()
                .find(|g| g.id == old.id)
                .is_none_or(|g| g.value != old.value);
            if replaced && !old.value.is_empty() {
                data.password_history.insert(0, (old.value.clone(), s.now));
            }
        }
        data.password_history.truncate(HISTORY_LIMIT);
    }
    data.fields = fields;
    if size_of(&data) > ITEM_LIMIT {
        return Err(ClientError::TooLarge {
            limit: ITEM_LIMIT as u64,
        });
    }
    Ok(data)
}

/// A rough size of the encoded body (sum of the text lengths).
fn size_of(d: &ItemData) -> usize {
    d.name.len()
        + d.notes.len()
        + d.fields
            .iter()
            .map(|f| f.label.len() + f.value.len() + 16)
            .sum::<usize>()
        + d.uris.iter().map(|u| u.uri.len() + 4).sum::<usize>()
        + d.tags.iter().map(String::len).sum::<usize>()
        + d.password_history
            .iter()
            .map(|(p, _)| p.len() + 9)
            .sum::<usize>()
}

/// Merges a local edit `local` made on `base` into the stored `current`
/// (`spec/protocol.md` §7.2 with R = current, L = the edit). Losing local
/// values go to `conflicts[]`, a losing password also to the history.
pub(crate) fn merge(
    s: &mut State,
    base: &ItemData,
    current: &ItemData,
    local: ItemData,
    device: &DeviceId,
) -> ItemData {
    let mut out = current.clone();
    let conflict =
        |s: &mut State, out: &mut ItemData, target, label: String, value: String, sensitive| {
            out.conflicts.push(ConflictData {
                id: ConflictId::from_bytes(s.rng.bytes()),
                target,
                label,
                value,
                sensitive,
                device: device.clone(),
                time: s.now,
            });
        };
    macro_rules! scalar {
        ($key:ident, $text:expr) => {
            if local.$key != base.$key {
                if current.$key == base.$key {
                    out.$key = local.$key.clone();
                } else if local.$key != current.$key {
                    let value = $text(&local.$key);
                    conflict(
                        s,
                        &mut out,
                        ConflictRef::Key {
                            key: stringify!($key).into(),
                        },
                        stringify!($key).into(),
                        value,
                        false,
                    );
                }
            }
        };
    }
    scalar!(name, |v: &String| v.clone());
    scalar!(notes, |v: &String| v.clone());
    scalar!(template, |v: &String| v.clone());
    scalar!(favorite, |v: &bool| v.to_string());
    scalar!(reprompt, |v: &bool| v.to_string());
    scalar!(sigil_override, |v: &Option<crate::SigilOverride>| v
        .as_ref()
        .map_or_else(String::new, |o| format!(
            "{} ({})",
            o.text, o.color
        )));

    // Fields by id.
    let find = |list: &[FieldData], id: &FieldId| list.iter().find(|f| &f.id == id).cloned();
    let mut fields = Vec::new();
    for cur in &current.fields {
        let b = find(&base.fields, &cur.id);
        match (find(&local.fields, &cur.id), b) {
            (None, Some(b)) => {
                // Deleted locally: applies if the remote side did not change it.
                if *cur != b {
                    fields.push(cur.clone());
                }
            }
            (None, None) => fields.push(cur.clone()),
            (Some(l), b) => {
                let b_eq = |x: &FieldData| b.as_ref().is_some_and(|b| b == x);
                if b_eq(&l) || l == *cur {
                    fields.push(cur.clone());
                } else if b_eq(cur) {
                    fields.push(l);
                } else {
                    fields.push(cur.clone());
                    if l.value != cur.value {
                        if cur.kind == FieldKind::Password {
                            out.password_history.insert(0, (l.value.clone(), s.now));
                        }
                        conflict(
                            s,
                            &mut out,
                            ConflictRef::Field {
                                field_id: cur.id.clone(),
                            },
                            l.label.clone(),
                            l.value.clone(),
                            l.sensitive,
                        );
                    }
                }
            }
        }
    }
    for l in &local.fields {
        if current.fields.iter().any(|c| c.id == l.id) {
            continue;
        }
        match find(&base.fields, &l.id) {
            // Deleted remotely, unchanged locally: stays deleted.
            Some(b) if b == *l => {}
            // New locally, or changed locally while deleted remotely.
            _ => fields.push(l.clone()),
        }
    }
    out.fields = fields;

    // Sets: local additions and deletions apply to the current set.
    fn set<T: Clone + PartialEq>(base: &[T], current: &[T], local: &[T]) -> Vec<T> {
        let mut out: Vec<T> = current
            .iter()
            .filter(|x| local.contains(x) || !base.contains(x))
            .cloned()
            .collect();
        for x in local {
            if !base.contains(x) && !out.contains(x) {
                out.push(x.clone());
            }
        }
        out
    }
    out.tags = set(&base.tags, &current.tags, &local.tags);
    out.uris = set(&base.uris, &current.uris, &local.uris);
    let mut history = local.password_history.clone();
    for h in &current.password_history {
        if !history.contains(h) {
            history.push(h.clone());
        }
    }
    for h in &out.password_history {
        if !history.contains(h) {
            history.push(h.clone());
        }
    }
    history.sort_by_key(|h| core::cmp::Reverse(h.1));
    history.truncate(HISTORY_LIMIT);
    out.password_history = history;
    out
}

/// Writes `data` as the item's new revision by this device.
pub(crate) fn write(s: &mut State, id: &ItemId, data: ItemData) -> ClientResult<ItemView> {
    let now = s.now;
    let device = s.this_device();
    let r = s.item_mut(id)?;
    r.push_revision(data, now, &device);
    let view = r.view();
    s.items_changed(vec![id.clone()]);
    Ok(view)
}

/// Changes `id` with `f` and writes a new revision.
fn edit(
    s: &mut State,
    id: &ItemId,
    f: impl FnOnce(&mut ItemData) -> ClientResult<()>,
) -> ClientResult<ItemView> {
    s.need_unlocked()?;
    let r = s.item(id)?;
    if r.never_read() {
        return Err(ClientError::InvalidState {
            reason: "this device cannot read the item".into(),
        });
    }
    let mut data = r.data.clone();
    f(&mut data)?;
    write(s, id, data)
}

/// Inserts a new item and returns its view.
pub(crate) fn insert(s: &mut State, data: ItemData) -> ItemView {
    let id = ItemId::from_bytes(s.rng.bytes());
    let mut data = data;
    data.created_at = s.now;
    data.modified_at = s.now;
    let mut r = ItemRecord {
        id: id.clone(),
        data: ItemData::default(),
        revisions: Vec::new(),
        pending: true,
        damaged_by: None,
        last_used: None,
    };
    let device = s.this_device();
    r.push_revision(data, s.now, &device);
    let view = r.view();
    s.items.insert(id.clone(), r);
    s.items_changed(vec![id]);
    view
}

/// The readable names of what changed between two revisions.
fn changes(old: Option<&ItemData>, new: &ItemData) -> Vec<String> {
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
    for f in &new.fields {
        if old.fields.iter().find(|g| g.id == f.id) != Some(f) {
            out.push(f.label.clone());
        }
    }
    for f in &old.fields {
        if !new.fields.iter().any(|g| g.id == f.id) {
            out.push(f.label.clone());
        }
    }
    out
}

/// The secret value behind a handle.
pub(crate) fn secret_value(s: &State, handle: &SecretHandle) -> ClientResult<String> {
    let d = &s.item(&handle.item_id)?.data;
    match &handle.target {
        SecretTarget::Field { field_id } => {
            let f = d
                .fields
                .iter()
                .find(|f| &f.id == field_id)
                .ok_or(ClientError::not_found(NotFoundKind::Field))?;
            if f.kind == FieldKind::Linked {
                let target = FieldId::parse(&f.value)
                    .ok()
                    .and_then(|t| {
                        d.fields
                            .iter()
                            .find(|g| g.id == t && g.kind != FieldKind::Linked)
                    })
                    .ok_or(ClientError::not_found(NotFoundKind::Field))?;
                return Ok(target.value.clone());
            }
            Ok(f.value.clone())
        }
        SecretTarget::PasswordHistory { index } => d
            .password_history
            .get(usize::try_from(*index).unwrap_or(usize::MAX))
            .map(|(p, _)| p.clone())
            .ok_or(ClientError::not_found(NotFoundKind::Field)),
        SecretTarget::Conflict { conflict_id } => d
            .conflicts
            .iter()
            .find(|c| &c.id == conflict_id)
            .map(|c| c.value.clone())
            .ok_or(ClientError::not_found(NotFoundKind::Conflict)),
    }
}

impl Vault for FakeClient {
    fn list(&self, filter: ListFilter) -> ApiFuture<'_, Vec<ItemSummary>> {
        self.op(move |s| {
            s.need_unlocked()?;
            let mut out: Vec<ItemSummary> = s
                .items
                .values()
                .filter(|r| in_view(r, filter.view))
                .filter(|r| {
                    filter
                        .tag
                        .as_deref()
                        .is_none_or(|t| has_tag(&r.data.tags, t))
                })
                .filter(|r| {
                    filter
                        .template
                        .as_deref()
                        .is_none_or(|t| r.data.template == t)
                })
                .map(ItemRecord::summary)
                .collect();
            sort(&mut out, filter.sort);
            Ok(out)
        })
    }

    fn search(&self, query: &str) -> ApiFuture<'_, Vec<ItemSummary>> {
        let query = query.to_owned();
        self.op(move |s| {
            s.need_unlocked()?;
            let mut hits: Vec<(u32, ItemSummary)> = s
                .items
                .values()
                .filter(|r| r.data.trashed_at.is_none())
                .filter_map(|r| search::score(r, &query).map(|n| (n, r.summary())))
                .collect();
            hits.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()))
                    .then_with(|| a.1.id.cmp(&b.1.id))
            });
            Ok(hits.into_iter().map(|(_, i)| i).collect())
        })
    }

    fn get(&self, id: ItemId) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            Ok(s.item(&id)?.view())
        })
    }

    fn reveal(&self, handle: SecretHandle) -> ApiFuture<'_, SecretString> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.check_reprompt(&handle.item_id)?;
            let value = secret_value(s, &handle)?;
            // `04` §3.1: reveal is explicit and audited.
            s.log_item(
                SecurityEventKind::SecretRevealed,
                Some(handle.item_id.clone()),
            );
            Ok(SecretString::from(value))
        })
    }

    fn create(&self, draft: ItemDraft) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            if draft.fields.iter().any(|f| f.field_id.is_some()) {
                return Err(ClientError::invalid(
                    "fields.fieldId",
                    InvalidReason::NotAllowed,
                ));
            }
            let data = apply_draft(s, None, draft)?;
            Ok(insert(s, data))
        })
    }

    fn update(&self, id: ItemId, base_revision: u64, draft: ItemDraft) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            let r = s.item(&id)?.clone();
            if base_revision > r.revision() || base_revision == 0 {
                return Err(ClientError::invalid(
                    "baseRevision",
                    InvalidReason::OutOfRange,
                ));
            }
            let local = apply_draft(s, Some(&r.data), draft)?;
            s.check_loosened(&id, &local)?;
            let data = if base_revision == r.revision() {
                local
            } else {
                // No base (purged from the local history): B = empty.
                let base = r
                    .revisions
                    .iter()
                    .find(|v| v.revision == base_revision)
                    .map(|v| v.data.clone())
                    .unwrap_or_default();
                let device = s.this_device();
                let merged = merge(s, &base, &r.data, local, &device);
                if merged.conflicts.len() > r.data.conflicts.len() {
                    s.events.push(crate::ClientEvent::ConflictDetected {
                        item_id: id.clone(),
                    });
                }
                merged
            };
            write(s, &id, data)
        })
    }

    fn trash(&self, id: ItemId) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            let now = s.now;
            edit(s, &id, |d| {
                if d.trashed_at.is_some() {
                    return Err(ClientError::InvalidState {
                        reason: "already in the trash".into(),
                    });
                }
                d.trashed_at = Some(now);
                Ok(())
            })
            .map(drop)
        })
    }

    fn restore(&self, id: ItemId) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            edit(s, &id, |d| {
                if d.trashed_at.take().is_none() {
                    return Err(ClientError::InvalidState {
                        reason: "not in the trash".into(),
                    });
                }
                Ok(())
            })
            .map(drop)
        })
    }

    fn delete_forever(&self, id: ItemId) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            s.need_unlocked()?;
            let r = s.item(&id)?;
            if r.data.trashed_at.is_none() && !r.never_read() {
                return Err(ClientError::InvalidState {
                    reason: "not in the trash".into(),
                });
            }
            s.items.remove(&id);
            s.outbox_deletes += 1;
            s.items_changed(vec![id]);
            Ok(())
        })
    }

    fn empty_trash(&self) -> ApiFuture<'_, u32> {
        self.op(|s| {
            s.need_unlocked()?;
            let ids: Vec<ItemId> = s
                .items
                .values()
                .filter(|r| r.data.trashed_at.is_some())
                .map(|r| r.id.clone())
                .collect();
            for id in &ids {
                s.items.remove(id);
            }
            let n = count(ids.len());
            s.outbox_deletes += n;
            if !ids.is_empty() {
                s.items_changed(ids);
            }
            Ok(n)
        })
    }

    fn set_archived(&self, id: ItemId, archived: bool) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            edit(s, &id, |d| {
                d.archived = archived;
                Ok(())
            })
            .map(drop)
        })
    }

    fn set_favorite(&self, id: ItemId, favorite: bool) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            edit(s, &id, |d| {
                d.favorite = favorite;
                Ok(())
            })
            .map(drop)
        })
    }

    fn duplicate(&self, id: ItemId) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            let src = s.item(&id)?.data.clone();
            // Passkeys and attachments are not copied: a credential exists
            // once, and attachment copies would double storage silently.
            let mut data = ItemData {
                name: format!("{} (copy)", src.name),
                password_history: Vec::new(),
                attachments: Vec::new(),
                passkeys: Vec::new(),
                conflicts: Vec::new(),
                trashed_at: None,
                ..src
            };
            let mut renamed = Vec::new();
            for f in &mut data.fields {
                let new_id = FieldId::from_bytes(s.rng.bytes());
                renamed.push((f.id.as_str().to_owned(), new_id.as_str().to_owned()));
                f.id = new_id;
            }
            // Links keep pointing at the same field of the copy.
            for f in data
                .fields
                .iter_mut()
                .filter(|f| f.kind == FieldKind::Linked)
            {
                if let Some((_, new)) = renamed.iter().find(|(old, _)| *old == f.value) {
                    f.value = new.clone();
                }
            }
            Ok(insert(s, data))
        })
    }

    fn tags(&self) -> ApiFuture<'_, Vec<TagCount>> {
        self.op(|s| {
            s.need_unlocked()?;
            let mut counts: std::collections::BTreeMap<String, u32> = Default::default();
            for r in s.items.values().filter(|r| r.data.trashed_at.is_none()) {
                for t in &r.data.tags {
                    *counts.entry(t.clone()).or_default() += 1;
                }
            }
            Ok(counts
                .into_iter()
                .map(|(tag, count)| TagCount { tag, count })
                .collect())
        })
    }

    fn history(&self, id: ItemId) -> ApiFuture<'_, Vec<Revision>> {
        self.op(move |s| {
            s.need_unlocked()?;
            let r = s.item(&id)?;
            let current = r.revision();
            let mut out = Vec::new();
            let mut prev: Option<&ItemData> = None;
            for v in &r.revisions {
                out.push(Revision {
                    revision: v.revision,
                    modified_at: v.data.modified_at,
                    device_id: v.device.clone(),
                    device_name: s
                        .devices
                        .iter()
                        .find(|d| d.id == v.device)
                        .map(|d| d.name.clone()),
                    changes: changes(prev, &v.data),
                    current: v.revision == current,
                });
                prev = Some(&v.data);
            }
            out.reverse();
            Ok(out)
        })
    }

    fn restore_revision(&self, id: ItemId, revision: u64) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            let r = s.item(&id)?;
            let old = r
                .revisions
                .iter()
                .find(|v| v.revision == revision)
                .ok_or(ClientError::not_found(NotFoundKind::Revision))?
                .data
                .clone();
            let cur = r.data.clone();
            s.check_reprompt(&id)?;
            // The content comes back; the item's place (trash, archive), its
            // attachments and passkeys and the history stay current.
            let mut data = ItemData {
                trashed_at: cur.trashed_at,
                archived: cur.archived,
                attachments: cur.attachments.clone(),
                passkeys: cur.passkeys.clone(),
                conflicts: cur.conflicts.clone(),
                password_history: cur.password_history.clone(),
                created_at: cur.created_at,
                ..old
            };
            let fields = cur.fields.iter();
            for p in fields.filter(|f| f.kind == FieldKind::Password && !f.value.is_empty()) {
                if !data
                    .fields
                    .iter()
                    .any(|f| f.id == p.id && f.value == p.value)
                {
                    data.password_history.insert(0, (p.value.clone(), s.now));
                }
            }
            data.password_history.truncate(HISTORY_LIMIT);
            write(s, &id, data)
        })
    }

    fn add_attachment(
        &self,
        id: ItemId,
        name: &str,
        content: SecretBytes,
    ) -> ApiFuture<'_, AttachmentView> {
        let name = name.trim().to_owned();
        self.op(move |s| {
            s.need_unlocked()?;
            if name.is_empty() {
                return Err(ClientError::invalid("name", InvalidReason::Empty));
            }
            if content.len() as u64 > ATTACHMENT_LIMIT {
                return Err(ClientError::TooLarge {
                    limit: ATTACHMENT_LIMIT,
                });
            }
            let att = AttachmentData {
                id: AttachmentId::from_bytes(s.rng.bytes()),
                name,
                content: content.expose().into(),
            };
            let view = AttachmentView {
                id: att.id.clone(),
                name: att.name.clone(),
                size: content.len() as u64,
            };
            edit(s, &id, |d| {
                d.attachments.push(att);
                Ok(())
            })?;
            Ok(view)
        })
    }

    fn attachment(&self, id: ItemId, attachment: AttachmentId) -> ApiFuture<'_, SecretBytes> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.check_reprompt(&id)?;
            let content = s
                .item(&id)?
                .data
                .attachments
                .iter()
                .find(|a| a.id == attachment)
                .map(|a| SecretBytes::from(a.content.to_vec()))
                .ok_or(ClientError::not_found(NotFoundKind::Attachment))?;
            s.log_item(SecurityEventKind::AttachmentOpened, Some(id));
            Ok(content)
        })
    }

    fn remove_attachment(&self, id: ItemId, attachment: AttachmentId) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            edit(s, &id, |d| {
                let before = d.attachments.len();
                d.attachments.retain(|a| a.id != attachment);
                if d.attachments.len() == before {
                    return Err(ClientError::not_found(NotFoundKind::Attachment));
                }
                Ok(())
            })
            .map(drop)
        })
    }
}

impl Conflicts for FakeClient {
    fn list(&self) -> ApiFuture<'_, Vec<ItemConflicts>> {
        self.op(|s| {
            s.need_unlocked()?;
            let mut out: Vec<ItemConflicts> = s
                .items
                .values()
                .filter(|r| !r.data.conflicts.is_empty() && r.data.trashed_at.is_none())
                .map(|r| {
                    let view = r.view();
                    ItemConflicts {
                        item: view.summary,
                        conflicts: view.conflicts,
                    }
                })
                .collect();
            out.sort_by_key(|e| e.item.name.to_lowercase());
            Ok(out)
        })
    }

    fn resolve(
        &self,
        item: ItemId,
        conflict: ConflictId,
        resolution: Resolution,
    ) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            let now = s.now;
            // Every choice, as the real client (ADR 0714).
            s.check_reprompt(&item)?;
            edit(s, &item, |d| {
                let pos = d
                    .conflicts
                    .iter()
                    .position(|c| c.id == conflict)
                    .ok_or(ClientError::not_found(NotFoundKind::Conflict))?;
                let c = d.conflicts.remove(pos);
                if resolution == Resolution::UseOther {
                    match &c.target {
                        ConflictRef::Key { key } => match key.as_str() {
                            "name" => d.name = c.value,
                            "notes" => d.notes = c.value,
                            "template" => d.template = c.value,
                            "favorite" => d.favorite = c.value == "true",
                            "reprompt" => d.reprompt = c.value == "true",
                            // Unknown keys are kept as they are.
                            _ => {}
                        },
                        ConflictRef::Field { field_id } => {
                            if let Some(f) = d.fields.iter_mut().find(|f| &f.id == field_id) {
                                if f.kind == FieldKind::Password && f.value != c.value {
                                    d.password_history.insert(0, (f.value.clone(), now));
                                    d.password_history.truncate(HISTORY_LIMIT);
                                }
                                f.value = c.value;
                            }
                        }
                    }
                }
                Ok(())
            })
        })
    }
}
