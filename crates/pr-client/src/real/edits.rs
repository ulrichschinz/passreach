// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Edits that started from an older revision, and the `Conflicts`
//! namespace of the real client (`spec/protocol.md` §7.2; ADR 0730, 0731).
//!
//! A form is filled from one content and saved later; a sync, another
//! window or the outbox may have changed the item in between. `update`
//! therefore merges the draft three-way against the content the form showed,
//! which the revision number of the view names. If that content is not
//! known any more, the merge has no base: both sides count as added and a
//! difference becomes a conflict entry, never a silent overwrite.

use std::collections::{BTreeMap, VecDeque};

use pr_format::{Id16, ItemBody};
use pr_vault::{ConflictPart, ConflictTarget, Replica, ResolveError, Side, Undo, merge_items};

use super::items::{apply_draft, check_loosened, check_reprompt, get_body, view};
use super::{AccountState, RealClient, Vaults, internal, now_secs};
use crate::*;

/// Views of local changes that have no revision yet are numbered from here
/// on: above every revision a server assigns, below 2^53 (exact in
/// JavaScript).
const LOCAL_REVISIONS: u64 = 1 << 52;
/// So many contents of local changes are remembered as the base of a form.
const MAX_BASES: usize = 64;

/// What the open forms of this session refer to; dropped at lock.
pub(super) struct Forms {
    /// Salt of the conflict ids ([`pr_vault::conflict_parts`]).
    salt: [u8; 32],
    next: u64,
    /// Contents that were shown without having a revision, oldest first.
    bases: VecDeque<(Id16, u64, ItemBody)>,
    /// The vaults were built anew from another branch of the account: a
    /// record's revision number may name another content there than a form
    /// that is still open has shown (ADR 0777).
    renumbered: bool,
}

impl Forms {
    /// These forms after the vaults moved to another branch: views get
    /// numbers of their own from now on, and the revision numbers of the old
    /// branch name nothing, so an edit of such a form is merged without base.
    pub(super) const fn on_another_branch(mut self) -> Self {
        self.renumbered = true;
        self
    }

    pub(super) fn new() -> ClientResult<Self> {
        let mut salt = [0u8; 32];
        pr_crypto::random_bytes(&mut salt).map_err(internal)?;
        // A random start: a number of an earlier session names nothing.
        let mut start = [0u8; 8];
        pr_crypto::random_bytes(&mut start).map_err(internal)?;
        Ok(Self {
            salt,
            next: LOCAL_REVISIONS + (u64::from_be_bytes(start) >> 13),
            bases: VecDeque::new(),
            renumbered: false,
        })
    }

    /// The number a view of `body` carries: the record's revision if that is
    /// what the user sees, else a number for this local content.
    fn revision(&mut self, r: &Replica, id: &Id16, body: &ItemBody) -> u64 {
        if !self.renumbered
            && let Some(item) = r.item(id)
            && let pr_vault::ItemStatus::Open(c) = item.status()
            && c.body() == Some(body)
        {
            return item.record().revision;
        }
        let known = self.bases.iter().position(|(i, _, b)| i == id && b == body);
        let entry = match known.and_then(|i| self.bases.remove(i)) {
            Some(e) => e,
            None => {
                self.next += 1;
                (*id, self.next, body.clone())
            }
        };
        let revision = entry.1;
        self.bases.push_back(entry);
        while self.bases.len() > MAX_BASES {
            self.bases.pop_front();
        }
        revision
    }

    /// The content a view with this number showed, if still known.
    fn base(&self, r: &Replica, id: &Id16, revision: u64) -> Option<ItemBody> {
        if revision >= LOCAL_REVISIONS {
            return self
                .bases
                .iter()
                .find(|(i, n, _)| i == id && *n == revision)
                .map(|(_, _, b)| b.clone());
        }
        if self.renumbered {
            return None;
        }
        r.item(id)?
            .history()
            .find(|(n, _)| *n == revision)
            .map(|(_, b)| b.clone())
    }
}

/// `draft` as an edit of `base`, merged into `current`. The edit is the
/// local side (`Vault::update`).
fn merged(
    device: Id16,
    base: Option<&ItemBody>,
    current: &ItemBody,
    draft: &ItemDraft,
    now: u64,
) -> ClientResult<ItemBody> {
    let local = match base {
        Some(b) if b == current => return apply_draft(current, draft, now),
        Some(b) => apply_draft(b, draft, now)?,
        None => {
            // What the draft leaves out or keeps is taken from the current
            // content. A kept field that is gone was deleted by the other
            // side and not touched here: the deletion stands.
            let mut draft = draft.clone();
            let known = current.fields.as_deref().unwrap_or_default();
            draft.fields.retain(|f| {
                !matches!(f.value, FieldInput::Keep)
                    || f.field_id
                        .as_ref()
                        .is_some_and(|x| known.iter().any(|k| k.field_id == x.to_bytes()))
            });
            let mut local = apply_draft(current, &draft, now)?;
            // The current password stays current: it was not replaced.
            local.password_history = current.password_history.clone();
            local
        }
    };
    let side = |body| Side {
        body,
        device_id: device,
    };
    merge_items(base, side(&local), side(current))
        .map(|m| m.body)
        .map_err(internal)
}

/// The conflicts of an item as the API shows them.
fn conflict_views(
    id: &ItemId,
    body: &ItemBody,
    salt: &[u8; 32],
    names: &BTreeMap<Id16, String>,
) -> ClientResult<Vec<ConflictView>> {
    let parts = pr_vault::conflict_parts(body, salt).map_err(internal)?;
    let field = |field_id: &[u8; 8]| {
        body.fields
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|f| f.field_id == *field_id)
    };
    let secret = |p: &ConflictPart| match p.target {
        ConflictTarget::Field { field_id, key: 4 } => {
            field(&field_id).is_none_or(|f| f.sensitive)
                || parts.iter().any(|q| {
                    q.target == ConflictTarget::Field { field_id, key: 5 }
                        && q.text().is_some_and(|t| t.expose() == "true")
                })
        }
        _ => false,
    };
    Ok(parts
        .iter()
        .map(|p| {
            let conflict_id = ConflictId::from_bytes(p.id);
            let (target, label) = match p.target {
                ConflictTarget::Key(k) => {
                    let key = key_name(k);
                    (ConflictRef::Key { key: key.clone() }, key)
                }
                ConflictTarget::Field { field_id, key } => {
                    let label = field(&field_id).map_or("", |f| f.label.expose()).to_owned();
                    let field_id = FieldId::from_bytes(field_id);
                    match field_key_name(key) {
                        None => (ConflictRef::Field { field_id }, label),
                        Some(what) => (
                            ConflictRef::Key {
                                key: format!("field-{what}:{field_id}"),
                            },
                            format!("{label} ({what})"),
                        ),
                    }
                }
            };
            ConflictView {
                target,
                label,
                other: if secret(p) {
                    FieldValue::Hidden {
                        handle: SecretHandle {
                            item_id: id.clone(),
                            target: SecretTarget::Conflict {
                                conflict_id: conflict_id.clone(),
                            },
                        },
                    }
                } else {
                    FieldValue::Plain {
                        value: p.text().map_or_else(String::new, |t| t.expose().to_owned()),
                    }
                },
                id: conflict_id,
                device_id: DeviceId::from_bytes(p.device_id),
                device_name: names.get(&p.device_id).cloned(),
                time: p.time,
            }
        })
        .collect())
}

/// The name of an `ItemBody` key in [`ConflictRef::Key`].
fn key_name(key: u64) -> String {
    match key {
        2 => "template",
        3 => "name",
        5 => "uris",
        7 => "notes",
        8 => "favorite",
        9 => "reprompt",
        13 => "archived",
        15 => "attachments",
        16 => "sigil_override",
        17 => "app_links",
        18 => "passkeys",
        _ => return format!("unknown-{key}"),
    }
    .to_owned()
}

/// The name of a `Field` key other than its value.
fn field_key_name(key: u64) -> Option<String> {
    Some(
        match key {
            4 => return None,
            2 => "kind",
            3 => "label",
            5 => "sensitive",
            6 => "section",
            _ => return Some(format!("unknown-{key}")),
        }
        .to_owned(),
    )
}

fn device_names(a: &AccountState) -> BTreeMap<Id16, String> {
    a.chain
        .devices()
        .map(|d| (d.cert.device_id, d.name.clone()))
        .collect()
}

/// The view of an item with its conflicts and the number `update` needs.
fn full_view(v: &mut Vaults, a: &AccountState, id: &ItemId) -> ClientResult<ItemView> {
    let key = id.to_bytes();
    let damaged_by = v.personal.unreadable_by(&key).copied();
    let body = match super::items::unread_body(&v.personal, &key) {
        Some(b) => b,
        None => get_body(&v.personal, id)?.1,
    };
    let revision = v.forms.revision(&v.personal, &key, &body);
    let mut out = view(&key, revision, &body);
    out.summary.damaged_by = damaged_by.map(DeviceId::from_bytes);
    if out.summary.has_conflict {
        out.conflicts = conflict_views(id, &body, &v.forms.salt, &device_names(a))?;
    }
    Ok(out)
}

/// The losing value behind a [`SecretTarget::Conflict`].
pub(super) fn conflict_secret(
    v: &Vaults,
    body: &ItemBody,
    conflict: &ConflictId,
) -> ClientResult<SecretString> {
    pr_vault::conflict_parts(body, &v.forms.salt)
        .map_err(internal)?
        .iter()
        .find(|p| p.id == conflict.to_bytes())
        .map(|p| {
            p.text().map_or_else(
                || SecretString::from(""),
                |t| SecretString::from(t.expose()),
            )
        })
        .ok_or(ClientError::not_found(NotFoundKind::Conflict))
}

/// The items with open conflicts and the number of their entries. Items in
/// the trash do not count: nothing in them waits for the user.
pub(super) fn open_conflicts(r: &Replica) -> BTreeMap<Id16, usize> {
    r.usable()
        .filter(|(_, b)| b.trashed_at.flatten().is_none())
        .filter_map(|(id, b)| {
            let n = b.conflicts.as_ref().map_or(0, Vec::len);
            (n > 0).then_some((*id, n))
        })
        .collect()
}

impl RealClient {
    pub(super) fn view_of(&self, id: &ItemId) -> ClientResult<ItemView> {
        self.with_vaults(|v, a| full_view(v, a, id))
    }

    /// `Vault::update` up to the outbox.
    pub(super) fn update_now(
        &self,
        id: &ItemId,
        base_revision: u64,
        draft: &ItemDraft,
    ) -> ClientResult<(ItemView, Undo)> {
        let confirmed = self.access_confirmed();
        self.with_vaults(|v, a| {
            let key = id.to_bytes();
            let (_, current) = get_body(&v.personal, id)?;
            let now = now_secs();
            let base = v.forms.base(&v.personal, &key, base_revision);
            let body = merged(a.device_id, base.as_ref(), &current, draft, now)?;
            check_loosened(&current, base.as_ref(), &body, confirmed)?;
            let undo = v
                .personal
                .edit_undoable(&key, body)
                .map_err(super::change_err)?;
            Ok((full_view(v, a, id)?, undo))
        })
    }

    fn conflicts_now(&self) -> ClientResult<Vec<ItemConflicts>> {
        self.with_vaults(|v, a| {
            let names = device_names(a);
            let mut out = Vec::new();
            for id in open_conflicts(&v.personal).keys() {
                let item_id = ItemId::from_bytes(*id);
                let (_, body) = get_body(&v.personal, &item_id)?;
                out.push(ItemConflicts {
                    item: super::items::summary_in(&v.personal, id, &body),
                    conflicts: conflict_views(&item_id, &body, &v.forms.salt, &names)?,
                });
            }
            out.sort_by_key(|c| c.item.name.to_lowercase());
            Ok(out)
        })
    }

    fn resolve_now(
        &self,
        id: &ItemId,
        conflict: &ConflictId,
        resolution: Resolution,
    ) -> ClientResult<(ItemView, Undo)> {
        let confirmed = self.access_confirmed();
        self.with_vaults(|v, a| {
            let (_, body) = get_body(&v.personal, id)?;
            // Every choice: one may switch "ask again" off or show a value
            // that was hidden, also by dropping the other side (ADR 0714).
            check_reprompt(&body, confirmed)?;
            let body = pr_vault::resolve_conflict(
                &body,
                &v.forms.salt,
                &conflict.to_bytes(),
                resolution == Resolution::UseOther,
                now_secs(),
            )
            .map_err(|e| match e {
                ResolveError::Unknown => ClientError::not_found(NotFoundKind::Conflict),
                ResolveError::NotApplicable => {
                    ClientError::invalid("resolution", InvalidReason::NotAllowed)
                }
                ResolveError::Invalid => internal(e),
            })?;
            let undo = v
                .personal
                .edit_undoable(&id.to_bytes(), body)
                .map_err(super::change_err)?;
            Ok((full_view(v, a, id)?, undo))
        })
    }
}

impl Conflicts for RealClient {
    fn list(&self) -> ApiFuture<'_, Vec<ItemConflicts>> {
        super::extras::ready(self.conflicts_now())
    }

    fn resolve(
        &self,
        item: ItemId,
        conflict: ConflictId,
        resolution: Resolution,
    ) -> ApiFuture<'_, ItemView> {
        self.saved_or_undone(self.resolve_now(&item, &conflict, resolution))
    }
}
