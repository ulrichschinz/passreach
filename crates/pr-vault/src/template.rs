// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Item templates (`docs/08` §5, `docs/07` §5): a type is a template that
//! suggests fields; the data is always `fields[]`. Templates are data files
//! in `templates/*.toml`, turned into [`TEMPLATES`] by the build script
//! (ADR 0623). New types need no protocol change.

use alloc::string::String;
use alloc::vec::Vec;
use pr_format::{Field, FieldKind, FieldValue, ItemBody, KnownKind, SecretString};

use crate::error::BuildError;

/// The language of user texts in templates (German and English, `docs/05`
/// §2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Language {
    /// German.
    De,
    /// English.
    En,
}

/// A user text in German and English.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Text {
    /// German.
    pub de: &'static str,
    /// English.
    pub en: &'static str,
}

impl Text {
    /// The text in `lang`.
    #[must_use]
    pub const fn get(&self, lang: Language) -> &'static str {
        match lang {
            Language::De => self.de,
            Language::En => self.en,
        }
    }
}

/// A field a template suggests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateField {
    /// Field kind (`spec/protocol.md` §7.1), e.g. `"password"`.
    pub kind: &'static str,
    /// Label.
    pub label: Text,
    /// Hidden by default.
    pub sensitive: bool,
}

/// An item template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Template {
    /// Template id, stored as the item's `type` (e.g. `"login"`).
    pub id: &'static str,
    /// Position in pickers.
    pub order: i64,
    /// Whether the editor offers URIs for this type.
    pub uris: bool,
    /// Display name.
    pub name: Text,
    /// Suggested fields, in order.
    pub fields: &'static [TemplateField],
}

include!(concat!(env!("OUT_DIR"), "/templates.rs"));

/// Every template, in picker order.
#[must_use]
pub fn templates() -> &'static [Template] {
    TEMPLATES
}

/// The template with this id. Items of an unknown type (written by a newer
/// client) are shown like `custom`.
#[must_use]
pub fn template(id: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.id == id)
}

impl Template {
    /// A new item of this type: the suggested fields with fresh random
    /// `field_id`s, labels in `lang`, empty values.
    ///
    /// # Errors
    /// [`BuildError::Crypto`] if the random source fails;
    /// [`BuildError::InvalidChange`] if a template names an unknown kind
    /// (the template test prevents that).
    pub fn instantiate(
        &self,
        name: SecretString,
        lang: Language,
        now: u64,
    ) -> Result<ItemBody, BuildError> {
        let mut body = ItemBody::new(String::from(self.id), name, now, now);
        let mut fields = Vec::with_capacity(self.fields.len());
        for f in self.fields {
            let kind = KnownKind::from_name(f.kind).ok_or(BuildError::InvalidChange)?;
            fields.push(Field {
                field_id: new_field_id(&fields)?,
                kind: FieldKind::Known(kind),
                label: SecretString::from(f.label.get(lang)),
                value: FieldValue::Text(SecretString::from("")),
                sensitive: f.sensitive,
                section: None,
                unknown: alloc::collections::BTreeMap::new(),
            });
        }
        if !fields.is_empty() {
            body.fields = Some(fields);
        }
        if self.uris {
            body.uris = Some(Vec::new());
        }
        Ok(body)
    }
}

/// A random 8-byte `field_id` not used by `existing`.
///
/// # Errors
/// [`BuildError::Crypto`] if the random source fails.
pub fn new_field_id(existing: &[Field]) -> Result<[u8; 8], BuildError> {
    loop {
        let mut id = [0u8; 8];
        pr_crypto::random_bytes(&mut id)?;
        if existing.iter().all(|f| f.field_id != id) {
            return Ok(id);
        }
    }
}
