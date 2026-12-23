// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! [`ExportItem`] from and to the vault's `ItemBody`
//! (`spec/cddl/30-item.cddl`), so that an export and its import keep every
//! key of an item or name what is left out (ADR 0745).

use pr_format::limits::{MAX_ITEM_BODY_BYTES, MAX_PASSWORD_HISTORY};
use pr_format::{
    AppLink, DecodeError, EncodeError, Field, FieldKind, FieldValue, ItemBody, KnownKind,
    MatchMode, Passkey, PasswordHistoryEntry, RawCbor, SecretBytes, SecretString, SigilOverride,
    Uri, UriMatch, Wire as _,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::passreach::{
    ExportAppLink, ExportAttachment, ExportField, ExportHistory, ExportItem, ExportPasskey,
    ExportSigil, ExportUri, item_json,
};

fn known(k: &FieldKind, want: KnownKind) -> bool {
    *k == FieldKind::Known(want)
}

fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

/// The item of a body. Everything that does not fit into an export is named
/// in [`ExportItem::omitted`] and [`ExportItem::attachments`].
#[must_use]
pub fn from_body(b: &ItemBody) -> ExportItem {
    let mut omitted = Vec::new();
    let mut newer = !b.unknown.is_empty() || b.schema_version != 1;
    let fields = b.fields.as_deref().unwrap_or_default();
    let mut out_fields = Vec::with_capacity(fields.len());
    for f in fields {
        newer |= !f.unknown.is_empty();
        let label = f.label.expose();
        let (value, is_bool, link) = match &f.value {
            FieldValue::Text(s) => (s.expose().to_owned(), false, None),
            FieldValue::Bool(v) => (v.to_string(), true, None),
            FieldValue::Other(_) => {
                let target = f
                    .linked_target()
                    .and_then(|id| fields.iter().position(|x| x.field_id == id));
                if target.is_none() {
                    omitted.push(if known(&f.kind, KnownKind::Linked) {
                        format!("target of the broken linked field \"{label}\"")
                    } else {
                        format!("value of the field \"{label}\" (of an unknown type)")
                    });
                }
                (String::new(), false, target)
            }
        };
        out_fields.push(ExportField {
            kind: match &f.kind {
                FieldKind::Known(k) => k.name().to_owned(),
                FieldKind::Unknown(s) => s.clone(),
            },
            label: label.to_owned(),
            section: f.section.clone().flatten().map(|s| s.expose().to_owned()),
            sensitive: f.sensitive,
            value: Zeroizing::new(value),
            link,
            is_bool,
        });
    }
    let uris = b.uris.as_deref().unwrap_or_default();
    let history = b.password_history.as_deref().unwrap_or_default();
    let attachments = b.attachments.as_deref().unwrap_or_default();
    let passkeys = b.passkeys.as_deref().unwrap_or_default();
    let app_links = b.app_links.as_deref().unwrap_or_default();
    let sigil = b.sigil_override.as_ref().and_then(Option::as_ref);
    newer |= uris.iter().any(|u| !u.unknown.is_empty())
        || history.iter().any(|h| !h.unknown.is_empty())
        || passkeys.iter().any(|p| !p.unknown.is_empty())
        || app_links.iter().any(|a| !a.unknown.is_empty())
        || sigil.is_some_and(|s| !s.unknown.is_empty());
    if newer {
        omitted.push("data written by a newer version of PassReach".to_owned());
    }
    let conflicts = b.conflicts.as_ref().map_or(0, Vec::len);
    if conflicts > 0 {
        omitted.push(plural(conflicts, "unresolved conflict value"));
    }
    let mut out_passkeys = Vec::with_capacity(passkeys.len());
    for p in passkeys {
        let Ok(alg) = i64::try_from(p.alg) else {
            omitted.push(format!(
                "passkey for {} (unknown algorithm)",
                p.rp_id.expose()
            ));
            continue;
        };
        out_passkeys.push(ExportPasskey {
            credential_id: p.credential_id.expose().to_vec(),
            rp_id: p.rp_id.expose().to_owned(),
            user_handle: p.user_handle.expose().to_vec(),
            user_name: p.user_name.expose().to_owned(),
            display_name: p.display_name.as_ref().map(|d| d.expose().to_owned()),
            alg,
            private_key: Zeroizing::new(p.private_key.expose().to_vec()),
            created_at: p.created_at,
        });
    }
    ExportItem {
        template: b.item_type.clone(),
        name: b.name.expose().to_owned(),
        fields: out_fields,
        uris: uris
            .iter()
            .map(|u| ExportUri {
                uri: u.uri.expose().to_owned(),
                match_mode: match &u.match_mode {
                    None => MatchMode::Host.name().to_owned(),
                    Some(UriMatch::Known(m)) => m.name().to_owned(),
                    Some(UriMatch::Unknown(s)) => s.clone(),
                },
            })
            .collect(),
        tags: b
            .tags
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|t| t.expose().to_owned())
            .collect(),
        notes: Zeroizing::new(
            b.notes
                .as_ref()
                .map(|n| n.expose().to_owned())
                .unwrap_or_default(),
        ),
        favorite: b.favorite.unwrap_or(false),
        reprompt: b.reprompt.unwrap_or(false),
        archived: b.archived.unwrap_or(false),
        attachments: attachments
            .iter()
            .map(|a| ExportAttachment {
                name: a.file_name.expose().to_owned(),
                size: a.size,
            })
            .collect(),
        password_history: history
            .iter()
            .map(|h| ExportHistory {
                value: Zeroizing::new(h.value.expose().to_owned()),
                replaced_at: Some(h.replaced_at),
            })
            .collect(),
        created_at: Some(b.created_at),
        modified_at: Some(b.modified_at),
        trashed_at: b.trashed_at.flatten(),
        passkeys: out_passkeys,
        app_links: app_links
            .iter()
            .map(|a| ExportAppLink {
                package: a.package.expose().to_owned(),
                cert_sha256: a.cert_sha256,
                verified_by: a.verified_by.clone(),
            })
            .collect(),
        sigil: sigil.map(|s| ExportSigil {
            text: s.letters.expose().to_owned(),
            color: s.tile,
        }),
        omitted,
    }
}

fn field_id(taken: &[[u8; 8]]) -> Result<[u8; 8], String> {
    loop {
        let mut id = [0u8; 8];
        pr_crypto::random_bytes(&mut id).map_err(|e| format!("no randomness: {e:?}"))?;
        if !taken.contains(&id) {
            return Ok(id);
        }
    }
}

/// `list` as an optional key: an empty list is an absent key.
fn opt<T>(list: Vec<T>) -> Option<Vec<T>> {
    (!list.is_empty()).then_some(list)
}

/// The body that `item` becomes, with new field ids, and notes about what
/// changed on the way. Times the source does not know are `now`.
///
/// # Errors
/// A reason (English, no values) if the vault cannot hold the item; nothing
/// of it is then taken over.
pub fn to_body(item: &ExportItem, now: u64) -> Result<(ItemBody, Vec<String>), String> {
    if item.name.trim().is_empty() {
        return Err("has no name".to_owned());
    }
    let mut notes = Vec::new();
    let mut ids: Vec<[u8; 8]> = Vec::with_capacity(item.fields.len());
    for _ in &item.fields {
        let id = field_id(&ids)?;
        ids.push(id);
    }
    let mut fields = Vec::with_capacity(item.fields.len());
    for (f, field_id) in item.fields.iter().zip(&ids) {
        let kind = KnownKind::from_name(&f.kind)
            .map_or_else(|| FieldKind::Unknown(f.kind.clone()), FieldKind::Known);
        let value = if known(&kind, KnownKind::Linked) {
            let Some(target) = f.link.and_then(|l| ids.get(l)) else {
                notes.push(format!(
                    "linked field \"{}\" not taken over: its target is missing",
                    f.label
                ));
                continue;
            };
            let mut raw = vec![0x48u8]; // byte string of length 8
            raw.extend_from_slice(target);
            FieldValue::Other(RawCbor::new(&raw).map_err(|e| format!("link: {e:?}"))?)
        } else if f.is_bool {
            FieldValue::Bool(f.value.as_str() == "true")
        } else {
            FieldValue::Text(SecretString::from(f.value.as_str()))
        };
        fields.push(Field {
            field_id: *field_id,
            kind,
            label: SecretString::from(f.label.as_str()),
            value,
            sensitive: f.sensitive,
            section: f.section.as_deref().map(|s| Some(SecretString::from(s))),
            unknown: Default::default(),
        });
    }
    let created_at = item.created_at.unwrap_or(now);
    let mut b = ItemBody::new(
        item.template.clone(),
        SecretString::from(item.name.as_str()),
        created_at,
        item.modified_at.unwrap_or(now),
    );
    b.fields = opt(fields);
    b.uris = opt(item
        .uris
        .iter()
        .map(|u| Uri {
            uri: SecretString::from(u.uri.as_str()),
            match_mode: match MatchMode::from_name(&u.match_mode) {
                // The default is stored as an absent key.
                Some(MatchMode::Host) => None,
                Some(m) => Some(UriMatch::Known(m)),
                // Kept as written; an unknown mode never matches (§13).
                None => Some(UriMatch::Unknown(u.match_mode.clone())),
            },
            unknown: Default::default(),
        })
        .collect());
    b.tags = opt(item
        .tags
        .iter()
        .map(|t| SecretString::from(t.as_str()))
        .collect());
    b.notes = (!item.notes.is_empty()).then(|| SecretString::from(item.notes.as_str()));
    b.favorite = item.favorite.then_some(true);
    b.reprompt = item.reprompt.then_some(true);
    b.archived = item.archived.then_some(true);
    b.trashed_at = item.trashed_at.map(Some);
    let kept = item.password_history.len().min(MAX_PASSWORD_HISTORY);
    let dropped = item.password_history.len() - kept;
    if dropped > 0 {
        notes.push(format!(
            "{} not taken over: the history holds {MAX_PASSWORD_HISTORY}",
            plural(dropped, "oldest former password")
        ));
    }
    b.password_history = opt(item
        .password_history
        .iter()
        .take(kept)
        .map(|h| PasswordHistoryEntry {
            value: SecretString::from(h.value.as_str()),
            replaced_at: h.replaced_at.unwrap_or(now),
            unknown: Default::default(),
        })
        .collect());
    let mut passkeys = Vec::with_capacity(item.passkeys.len());
    for p in &item.passkeys {
        if !(1..=1023).contains(&p.credential_id.len()) || p.user_handle.len() > 64 {
            notes.push(format!(
                "passkey for {} not taken over: its ids have an invalid length",
                p.rp_id
            ));
            continue;
        }
        passkeys.push(Passkey {
            credential_id: SecretBytes::from_slice(&p.credential_id),
            rp_id: SecretString::from(p.rp_id.as_str()),
            user_handle: SecretBytes::from_slice(&p.user_handle),
            user_name: SecretString::from(p.user_name.as_str()),
            display_name: p.display_name.as_deref().map(SecretString::from),
            alg: i128::from(p.alg),
            private_key: SecretBytes::from_slice(&p.private_key),
            created_at: p.created_at,
            unknown: Default::default(),
        });
    }
    b.passkeys = opt(passkeys);
    b.app_links = opt(item
        .app_links
        .iter()
        .map(|a| AppLink {
            package: SecretString::from(a.package.as_str()),
            cert_sha256: a.cert_sha256,
            verified_by: a.verified_by.clone(),
            unknown: Default::default(),
        })
        .collect());
    if let Some(s) = &item.sigil {
        if (1..=16).contains(&s.text.len()) {
            b.sigil_override = Some(Some(SigilOverride {
                letters: SecretString::from(s.text.as_str()),
                tile: s.color,
                unknown: Default::default(),
            }));
        } else {
            notes.push("own sign not taken over: its text has an invalid length".to_owned());
        }
    }
    b.encode()
        .map(|bytes| drop(Zeroizing::new(bytes)))
        .map_err(|e| match e {
            EncodeError::Invalid(DecodeError::TooLarge) => format!(
                "is too large: an item holds at most {} KiB",
                MAX_ITEM_BODY_BYTES / 1024
            ),
            e => format!("cannot be stored: {e:?}"),
        })?;
    Ok((b, notes))
}

/// Hash of the content of an item, to recognise an entry that is already in
/// the vault. Left out are the things a user changes to organise the vault
/// (tags, favourite, archive, trash), times, field ids and attachments.
#[must_use]
pub fn content_hash(b: &ItemBody) -> [u8; 32] {
    let mut it = from_body(b);
    it.tags = Vec::new();
    it.favorite = false;
    it.archived = false;
    it.trashed_at = None;
    it.created_at = None;
    it.modified_at = None;
    it.attachments = Vec::new();
    it.omitted = Vec::new();
    for f in &mut it.fields {
        f.is_bool = false;
        f.section = f.section.take().filter(|s| !s.is_empty());
    }
    for h in &mut it.password_history {
        h.replaced_at = None;
    }
    let text = Zeroizing::new(item_json(&it).to_string());
    Sha256::digest(text.as_bytes()).into()
}

/// What makes two items look the same to a person: template, name (ignoring
/// case), user name and addresses.
#[must_use]
pub fn identity(b: &ItemBody) -> [u8; 32] {
    let user = b
        .fields
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|f| known(&f.kind, KnownKind::Username))
        .and_then(|f| match &f.value {
            FieldValue::Text(s) => Some(s.expose()),
            _ => None,
        })
        .unwrap_or_default();
    let mut uris: Vec<&str> = b
        .uris
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|u| u.uri.expose())
        .collect();
    uris.sort_unstable();
    let name = b.name.expose().to_lowercase();
    let text = serde_json::json!([b.item_type, name, user, uris]).to_string();
    Sha256::digest(Zeroizing::new(text).as_bytes()).into()
}
