// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What every importer hands to the client: the entries of a file as
//! [`ExportItem`]s, with a note for everything that is not taken over as it
//! was (ADR 0745). Notes hold titles, field names and kinds, never values.

use zeroize::Zeroizing;

use crate::passreach::{Export, ExportField, ExportItem, ExportUri};
use crate::{FieldRole, Import, ImportedItem, ImportedKind};

/// Something that is not taken over, or changed, by an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// 1-based position of the entry in the file; 0 for the whole file.
    pub position: u32,
    /// English text without secret values.
    pub text: String,
}

/// An entry of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// 1-based position in the file.
    pub position: u32,
    /// The item it becomes (only the name if it cannot become one).
    pub item: ExportItem,
    /// Why it cannot be taken over at all.
    pub unmappable: Option<String>,
}

/// A parsed import file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Records {
    /// Every entry, in file order.
    pub entries: Vec<Entry>,
    /// Everything that is not taken over as it was.
    pub notes: Vec<Note>,
}

/// `n` as a position; the format's own limits keep it far below 2^32.
pub(crate) fn position(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl From<Export> for Records {
    fn from(export: Export) -> Self {
        let mut out = Self::default();
        let whole = export.omitted.iter().map(|text| Note {
            position: 0,
            text: format!("not in the export file: {text}"),
        });
        out.notes.extend(whole);
        for (n, mut item) in export.items.into_iter().enumerate() {
            let position = position(n + 1);
            // An item needs a name; without this it would be left out.
            if item.name.trim().is_empty() {
                item.name = format!("(untitled {position})");
                out.notes.push(Note {
                    position,
                    text: format!("{}: had no name in the file", item.name),
                });
            }
            let left_out = item.left_out().map(|l| Note {
                position,
                text: format!("{}: {l}", item.name),
            });
            out.notes.extend(left_out);
            out.entries.push(Entry {
                position,
                item,
                unmappable: None,
            });
        }
        out
    }
}

/// The items of the CSV and KeePass importers.
impl From<Import> for Records {
    fn from(import: Import) -> Self {
        let mut notes: Vec<Note> = import
            .report
            .skipped
            .into_iter()
            .map(|text| Note { position: 0, text })
            .collect();
        for (n, it) in import.items.iter().enumerate() {
            let codes = it.fields.iter().filter(|f| f.role == FieldRole::Totp);
            notes.extend(codes.filter_map(|f| {
                Some(Note {
                    position: position(n + 1),
                    text: format!("{}: {}", it.title, crate::otp::code_note(&f.value)?),
                })
            }));
        }
        Self {
            notes,
            entries: import
                .items
                .into_iter()
                .enumerate()
                .map(|(n, it)| Entry {
                    position: position(n + 1),
                    item: item(it),
                    unmappable: None,
                })
                .collect(),
        }
    }
}

/// The role decides, never the field's name: a custom field called `uri` or
/// `password` stays a custom field.
fn item(it: ImportedItem) -> ExportItem {
    let mut fields = Vec::with_capacity(it.fields.len());
    let mut uris = Vec::new();
    for f in it.fields {
        let (kind, label) = match f.role {
            FieldRole::Uri => {
                uris.push(ExportUri {
                    uri: f.value.to_string(),
                    match_mode: match_mode(f.uri_match).to_owned(),
                });
                continue;
            }
            FieldRole::Username => ("username", "Username".to_owned()),
            FieldRole::Password => ("password", "Password".to_owned()),
            FieldRole::Totp => ("totp", "One-time code".to_owned()),
            FieldRole::Custom => (text_kind(&f.value, f.secret), f.name),
        };
        fields.push(ExportField {
            kind: kind.to_owned(),
            label,
            section: None,
            sensitive: f.secret,
            value: f.value,
            link: None,
            is_bool: false,
        });
    }
    ExportItem {
        template: match it.kind {
            ImportedKind::Login => "login",
            ImportedKind::Note => "note",
        }
        .to_owned(),
        name: it.title,
        fields,
        uris,
        tags: it.tags,
        notes: it.notes.unwrap_or_else(|| Zeroizing::new(String::new())),
        favorite: it.favorite,
        reprompt: it.reprompt,
        ..ExportItem::default()
    }
}

/// Field kind of a free text.
pub(crate) fn text_kind(value: &str, secret: bool) -> &'static str {
    match (secret, value.contains('\n')) {
        (true, _) => "secret",
        (false, true) => "multiline",
        (false, false) => "text",
    }
}

/// Bitwarden's URI match rule as a PassReach match mode; no rule gives
/// PassReach's default, an unknown one never matches (fail closed).
pub(crate) fn match_mode(rule: Option<u64>) -> &'static str {
    match rule {
        None | Some(1) => "host",
        Some(0) => "domain",
        Some(2) => "prefix",
        Some(3) => "exact",
        Some(4) => "regex",
        Some(_) => "never",
    }
}
