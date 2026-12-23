// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The fake's item storage and its conversion to API views.

use crate::fake::matching;
use crate::{
    AppLink, AttachmentId, AttachmentView, ConflictId, ConflictRef, ConflictView, DeviceId,
    FieldId, FieldKind, FieldValue, FieldView, ItemId, ItemSummary, ItemView, PasskeyView,
    PasswordHistoryView, SecretHandle, SecretTarget, SigilKind, SigilOverride, SigilRef, UriView,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FieldData {
    pub id: FieldId,
    pub kind: FieldKind,
    pub label: String,
    pub section: Option<String>,
    pub sensitive: bool,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConflictData {
    pub id: ConflictId,
    pub target: ConflictRef,
    pub label: String,
    pub value: String,
    pub sensitive: bool,
    pub device: DeviceId,
    pub time: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PasskeyData {
    pub credential_id: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_handle: Vec<u8>,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttachmentData {
    pub id: AttachmentId,
    pub name: String,
    /// Shared, so revisions do not copy large files.
    pub content: std::sync::Arc<[u8]>,
}

/// The content of one revision (the fake's `ItemBody`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ItemData {
    pub template: String,
    pub name: String,
    pub fields: Vec<FieldData>,
    pub uris: Vec<UriView>,
    pub app_links: Vec<AppLink>,
    pub tags: Vec<String>,
    pub notes: String,
    pub favorite: bool,
    pub reprompt: bool,
    pub archived: bool,
    pub trashed_at: Option<u64>,
    pub created_at: u64,
    pub modified_at: u64,
    /// `(password, replaced_at)`, newest first.
    pub password_history: Vec<(String, u64)>,
    pub attachments: Vec<AttachmentData>,
    pub passkeys: Vec<PasskeyData>,
    pub conflicts: Vec<ConflictData>,
    pub sigil_override: Option<SigilOverride>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RevisionData {
    pub revision: u64,
    pub data: ItemData,
    pub device: DeviceId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ItemRecord {
    pub id: ItemId,
    pub data: ItemData,
    /// Oldest first; the last one equals `data`.
    pub revisions: Vec<RevisionData>,
    pub pending: bool,
    pub damaged_by: Option<DeviceId>,
    pub last_used: Option<u64>,
}

impl ItemData {
    pub fn first_of(&self, kinds: &[FieldKind]) -> Option<&FieldData> {
        self.fields.iter().find(|f| kinds.contains(&f.kind))
    }

    pub fn password(&self) -> Option<&FieldData> {
        self.first_of(&[FieldKind::Password])
    }

    pub fn username(&self) -> Option<&FieldData> {
        self.first_of(&[FieldKind::Username, FieldKind::Email])
    }

    pub fn has_totp(&self) -> bool {
        self.first_of(&[FieldKind::Totp]).is_some()
    }

    pub fn first_host(&self) -> Option<String> {
        self.uris
            .iter()
            .find_map(|u| crate::Origin::parse(&u.uri).ok())
            .map(|o| o.host().to_owned())
    }
}

impl ItemRecord {
    /// No version of the item can be read: it can only be deleted.
    pub fn never_read(&self) -> bool {
        self.damaged_by.is_some() && self.revisions.is_empty()
    }

    pub fn summary(&self) -> ItemSummary {
        let d = &self.data;
        let host = d.first_host();
        let custom = d.sigil_override.clone();
        let sigil = match host.as_deref().and_then(matching::registrable_domain) {
            Some(domain) => SigilRef {
                kind: SigilKind::Web,
                key: domain,
                custom,
            },
            None => match d.app_links.first() {
                Some(link) => SigilRef {
                    kind: SigilKind::App,
                    key: link.package.clone(),
                    custom,
                },
                None => SigilRef {
                    kind: SigilKind::Item,
                    key: self.id.as_str().to_owned(),
                    custom,
                },
            },
        };
        ItemSummary {
            id: self.id.clone(),
            template: d.template.clone(),
            name: d.name.clone(),
            subtitle: subtitle(d),
            host,
            sigil,
            tags: d.tags.clone(),
            favorite: d.favorite,
            archived: d.archived,
            trashed_at: d.trashed_at,
            reprompt: d.reprompt,
            has_totp: d.has_totp(),
            has_passkey: !d.passkeys.is_empty(),
            has_conflict: !d.conflicts.is_empty(),
            pending: self.pending,
            damaged_by: self.damaged_by.clone(),
            modified_at: d.modified_at,
            last_used_at: self.last_used,
        }
    }

    pub fn view(&self) -> ItemView {
        let d = &self.data;
        let handle = |target| SecretHandle {
            item_id: self.id.clone(),
            target,
        };
        let fields = d
            .fields
            .iter()
            .map(|f| FieldView {
                field_id: f.id.clone(),
                kind: f.kind.clone(),
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: if f.kind == FieldKind::Linked {
                    let target = FieldId::parse(&f.value).ok();
                    let broken = !target
                        .as_ref()
                        .is_some_and(|t| d.fields.iter().any(|g| &g.id == t));
                    FieldValue::Linked { target, broken }
                } else if f.sensitive {
                    FieldValue::Hidden {
                        handle: handle(SecretTarget::Field {
                            field_id: f.id.clone(),
                        }),
                    }
                } else {
                    FieldValue::Plain {
                        value: f.value.clone(),
                    }
                },
            })
            .collect();
        let password_history = d
            .password_history
            .iter()
            .zip(0u32..)
            .map(|((_, at), index)| PasswordHistoryView {
                handle: handle(SecretTarget::PasswordHistory { index }),
                replaced_at: *at,
            })
            .collect();
        let conflicts = d
            .conflicts
            .iter()
            .map(|c| ConflictView {
                id: c.id.clone(),
                target: c.target.clone(),
                label: c.label.clone(),
                other: if c.sensitive {
                    FieldValue::Hidden {
                        handle: handle(SecretTarget::Conflict {
                            conflict_id: c.id.clone(),
                        }),
                    }
                } else {
                    FieldValue::Plain {
                        value: c.value.clone(),
                    }
                },
                device_id: c.device.clone(),
                device_name: None,
                time: c.time,
            })
            .collect();
        ItemView {
            summary: self.summary(),
            revision: self.revision(),
            fields,
            uris: d.uris.clone(),
            app_links: d.app_links.clone(),
            notes: d.notes.clone(),
            password_history,
            attachments: d
                .attachments
                .iter()
                .map(|a| AttachmentView {
                    id: a.id.clone(),
                    name: a.name.clone(),
                    size: a.content.len() as u64,
                })
                .collect(),
            passkeys: d
                .passkeys
                .iter()
                .map(|p| PasskeyView {
                    credential_id: p.credential_id.clone(),
                    rp_id: p.rp_id.clone(),
                    user_name: p.user_name.clone(),
                    created_at: p.created_at,
                })
                .collect(),
            conflicts,
            sigil_override: d.sigil_override.clone(),
            created_at: d.created_at,
        }
    }

    pub fn revision(&self) -> u64 {
        self.revisions.last().map_or(0, |r| r.revision)
    }

    /// Stores `data` as a new revision written by `device`.
    pub fn push_revision(&mut self, mut data: ItemData, now: u64, device: &DeviceId) {
        data.modified_at = now.max(data.modified_at);
        let revision = self.revision() + 1;
        self.revisions.push(RevisionData {
            revision,
            data: data.clone(),
            device: device.clone(),
        });
        // The local history keeps the last 10 revisions (`08` §4.5).
        if self.revisions.len() > 10 {
            let excess = self.revisions.len() - 10;
            self.revisions.drain(..excess);
        }
        self.data = data;
        self.pending = true;
    }
}

fn subtitle(d: &ItemData) -> Option<String> {
    let value_of = |kind: FieldKind| {
        d.fields
            .iter()
            .find(|f| f.kind == kind && !f.sensitive)
            .map(|f| f.value.clone())
    };
    match d.template.as_str() {
        "card" => d.first_of(&[FieldKind::CardNumber]).map(|f| {
            let digits: String = f.value.chars().filter(char::is_ascii_digit).collect();
            let last4 = digits
                .get(digits.len().saturating_sub(4)..)
                .unwrap_or_default();
            format!("•••• {last4}")
        }),
        "identity" => value_of(FieldKind::Email),
        "wifi" | "license" | "bank_account" | "id_document" | "api_access" => d
            .fields
            .iter()
            .find(|f| !f.sensitive && f.kind == FieldKind::Text)
            .map(|f| f.value.clone()),
        _ => value_of(FieldKind::Username).or_else(|| value_of(FieldKind::Email)),
    }
}
