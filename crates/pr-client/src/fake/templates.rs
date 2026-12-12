// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The item templates of `07` §5 / `spec/protocol.md` §7.1.
//!
//! The real client reads them from `crates/pr-vault/templates/*.toml`; the
//! fake carries the same set in code (ADR 0577).

use crate::{FieldKind, Template, TemplateField};

/// `(id, name, has_uris, [(kind, label)])`.
type Def = (
    &'static str,
    &'static str,
    bool,
    &'static [(FieldKind, &'static str)],
);

const DEFS: &[Def] = &[
    (
        "login",
        "Login",
        true,
        &[
            (FieldKind::Username, "Username"),
            (FieldKind::Password, "Password"),
            (FieldKind::Totp, "One-time code"),
        ],
    ),
    (
        "card",
        "Card",
        false,
        &[
            (FieldKind::Text, "Cardholder"),
            (FieldKind::CardNumber, "Number"),
            (FieldKind::MonthYear, "Expiry"),
            (FieldKind::Cvv, "Security code"),
            (FieldKind::Pin, "PIN"),
        ],
    ),
    (
        "identity",
        "Identity",
        false,
        &[
            (FieldKind::Text, "Full name"),
            (FieldKind::Email, "Email"),
            (FieldKind::Phone, "Phone"),
            (FieldKind::Date, "Date of birth"),
            (FieldKind::Multiline, "Address"),
        ],
    ),
    (
        "note",
        "Secure note",
        false,
        &[(FieldKind::Multiline, "Note")],
    ),
    (
        "ssh_key",
        "SSH key",
        false,
        &[
            (FieldKind::SshPrivate, "Private key"),
            (FieldKind::SshPublic, "Public key"),
            (FieldKind::Text, "Comment"),
        ],
    ),
    (
        "wifi",
        "Wi-Fi",
        false,
        &[
            (FieldKind::Text, "Network name"),
            (FieldKind::Password, "Password"),
            (FieldKind::Text, "Security"),
        ],
    ),
    (
        "license",
        "Software licence",
        false,
        &[
            (FieldKind::Text, "Product"),
            (FieldKind::Secret, "Licence key"),
            (FieldKind::Email, "Registered to"),
            (FieldKind::Date, "Purchased"),
        ],
    ),
    (
        "bank_account",
        "Bank account",
        false,
        &[
            (FieldKind::Text, "Bank"),
            (FieldKind::Iban, "IBAN"),
            (FieldKind::Text, "BIC"),
            (FieldKind::Pin, "PIN"),
        ],
    ),
    (
        "id_document",
        "ID document",
        false,
        &[
            (FieldKind::Text, "Document number"),
            (FieldKind::Date, "Valid until"),
            (FieldKind::Text, "Issuing country"),
        ],
    ),
    (
        "api_access",
        "API access",
        true,
        &[
            (FieldKind::Url, "Endpoint"),
            (FieldKind::Username, "Key id"),
            (FieldKind::Secret, "Secret"),
        ],
    ),
    ("custom", "Custom", false, &[]),
];

/// All templates.
pub(crate) fn all() -> Vec<Template> {
    DEFS.iter()
        .map(|(id, name, has_uris, fields)| Template {
            id: (*id).to_owned(),
            name: (*name).to_owned(),
            has_uris: *has_uris,
            fields: fields
                .iter()
                .map(|(kind, label)| TemplateField {
                    sensitive: kind.sensitive_by_default(),
                    kind: kind.clone(),
                    label: (*label).to_owned(),
                })
                .collect(),
        })
        .collect()
}

/// Whether `id` names a template.
pub(crate) fn exists(id: &str) -> bool {
    DEFS.iter().any(|(t, ..)| *t == id)
}
