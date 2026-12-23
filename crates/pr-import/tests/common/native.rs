// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! An item made in PassReach with everything an item can hold, for the
//! round-trip tests here and in `pr-client/tests/real_transfer.rs`. A
//! Bitwarden export has no sections, app links or own signs, so its
//! fixture alone cannot show that they survive (ADR 0745).

use pr_import::passreach::{
    ExportAppLink, ExportField, ExportHistory, ExportItem, ExportPasskey, ExportSigil, ExportUri,
};
use zeroize::Zeroizing;

fn field(kind: &str, label: &str, section: Option<&str>, value: &str) -> ExportField {
    ExportField {
        kind: kind.into(),
        label: label.into(),
        section: section.map(Into::into),
        sensitive: matches!(kind, "password" | "totp" | "secret"),
        value: Zeroizing::new(value.into()),
        link: None,
        is_bool: false,
    }
}

/// Every key of [`ExportItem`] is set but `attachments` and `omitted`, which
/// name what a file does *not* hold.
pub fn native() -> ExportItem {
    let item = ExportItem {
        template: "login".into(),
        name: "Made in PassReach".into(),
        fields: vec![
            field("username", "Customer number", Some("Access"), "K-4711"),
            field("password", "Password", Some("Access"), "native-secret-1"),
            field("totp", "One-time code", None, "JBSWY3DPEHPK3PXP"),
            field("email", "Contact", Some("Support"), "help@example.test"),
            field("date", "Valid until", Some("Support"), "2031-04-05"),
            field("secret", "Answer", None, "native-secret-2"),
            ExportField {
                is_bool: true,
                ..field("boolean", "Paid", None, "true")
            },
            ExportField {
                link: Some(5),
                ..field("linked", "Shows answer", Some("Support"), "")
            },
            ExportField {
                sensitive: true,
                ..field("text", "Hidden text", None, "native-secret-3")
            },
            field("future-kind", "From a newer version", None, "plain"),
        ],
        uris: vec![
            ExportUri {
                uri: "https://native.example.test/login".into(),
                match_mode: "exact".into(),
            },
            ExportUri {
                uri: "https://newer.example.test".into(),
                match_mode: "future-rule".into(),
            },
        ],
        tags: vec!["Work/Shop".into(), "Second".into()],
        notes: Zeroizing::new("line 1\nline 2".into()),
        favorite: true,
        reprompt: true,
        archived: true,
        attachments: Vec::new(),
        password_history: vec![ExportHistory {
            value: Zeroizing::new("native-secret-old".into()),
            replaced_at: Some(1_700_000_001),
        }],
        created_at: Some(1_600_000_000),
        modified_at: Some(1_700_000_000),
        trashed_at: Some(1_710_000_000),
        passkeys: vec![ExportPasskey {
            credential_id: vec![9; 32],
            rp_id: "native.example.test".into(),
            user_handle: vec![8; 64],
            user_name: "k-4711".into(),
            display_name: Some("Customer Ä".into()),
            alg: pr_crypto::webauthn::COSE_EDDSA,
            private_key: Zeroizing::new(vec![7; 32]),
            created_at: 1_650_000_000,
        }],
        app_links: vec![ExportAppLink {
            package: "test.example.app".into(),
            cert_sha256: [6; 32],
            verified_by: "user".into(),
        }],
        sigil: Some(ExportSigil {
            text: "ÄB".into(),
            color: 3,
        }),
        omitted: Vec::new(),
    };
    // A new key of the record must be filled above: this stops compiling.
    let ExportItem {
        template: _,
        name: _,
        fields,
        uris,
        tags,
        notes,
        favorite,
        reprompt,
        archived,
        attachments: _,
        password_history,
        created_at,
        modified_at,
        trashed_at,
        passkeys,
        app_links,
        sigil,
        omitted: _,
    } = &item;
    assert!(!fields.is_empty() && !uris.is_empty() && !tags.is_empty() && !notes.is_empty());
    assert!(*favorite && *reprompt && *archived && sigil.is_some());
    assert!(!password_history.is_empty() && !passkeys.is_empty() && !app_links.is_empty());
    assert!(created_at.is_some() && modified_at.is_some() && trashed_at.is_some());
    item
}
