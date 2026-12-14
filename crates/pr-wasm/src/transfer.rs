// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Import (Bitwarden JSON, CSV) and encrypted export (PRX1, ADR 0685) for
//! the extension's vault tab, over the same `pr-import` core functions the
//! CLI uses. Secrets stay in Rust: the page hands in the file bytes and the
//! passwords and gets back only counts, report lines (titles and type names,
//! never a secret value) and, for export, the sealed file.

use std::rc::Rc;

use js_sys::{Function, Promise, Uint8Array};
use pr_client::{
    Client, ClientError, FieldDraft, FieldInput, FieldKind, ItemDraft, MatchMode, SecretString,
    UriView,
};
use pr_client::{FieldValue, ListFilter, ListView};
use pr_import::FieldRole;
use pr_import::passreach::{ExportAttachment, ExportField, ExportItem, ExportUri};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;
use zeroize::Zeroizing;

use crate::{WasmClient, error_to_js, to_js};

/// What an import did, for the report view.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportOutcome {
    imported: usize,
    total: usize,
    skipped: Vec<String>,
    /// Set when the import stopped early (the error's text); the items
    /// before it are created.
    stopped_at: Option<String>,
}

fn format_err(e: &pr_import::ImportError) -> JsValue {
    let kind = match e {
        pr_import::ImportError::PasswordRequired => "PasswordRequired",
        pr_import::ImportError::WrongPasswordOrTampered => "WrongPasswordOrTampered",
        pr_import::ImportError::AccountKeyEncrypted => "AccountKeyEncrypted",
        _ => "ImportFormat",
    };
    let err = js_sys::Error::new(&e.to_string());
    err.set_name(kind);
    err.into()
}

/// Parses an export file. `kind` is `"bitwarden"` or `"csv"`.
pub(crate) fn parse(
    kind: &str,
    bytes: &[u8],
    password: Option<&str>,
) -> Result<pr_import::Import, pr_import::ImportError> {
    match kind {
        "bitwarden" => pr_import::bitwarden::import(bytes, password),
        "csv" => pr_import::csv::import(bytes),
        other => Err(pr_import::ImportError::Format(format!(
            "unknown import kind {other}"
        ))),
    }
}

/// Maps imported items onto drafts, as the CLI does: the role decides,
/// never the field's name; card and identity data become labelled fields
/// of a note.
pub(crate) fn drafts(parsed: pr_import::Import) -> (Vec<ItemDraft>, Vec<String>) {
    let mut skipped = parsed.report.skipped;
    let mut out = Vec::with_capacity(parsed.items.len());
    for it in parsed.items {
        let mut uris = Vec::new();
        let mut fields = Vec::new();
        for f in &it.fields {
            let kind = match f.role {
                FieldRole::Uri => {
                    uris.push(UriView {
                        uri: f.value.to_string(),
                        match_mode: match f.uri_match {
                            None | Some(1) => MatchMode::Host,
                            Some(0) => MatchMode::Domain,
                            Some(2) => MatchMode::Prefix,
                            Some(3) => MatchMode::Exact,
                            Some(4) => MatchMode::Regex,
                            Some(_) => MatchMode::Never,
                        },
                    });
                    continue;
                }
                FieldRole::Username => FieldKind::Username,
                FieldRole::Password => FieldKind::Password,
                FieldRole::Totp => FieldKind::Totp,
                FieldRole::Builtin | FieldRole::Custom if f.secret => FieldKind::Secret,
                FieldRole::Builtin | FieldRole::Custom => FieldKind::Text,
            };
            fields.push(FieldDraft {
                field_id: None,
                kind,
                label: f.name.clone(),
                section: None,
                sensitive: f.secret,
                value: FieldInput::Set(SecretString::new(f.value.as_str())),
            });
        }
        let template = match it.kind {
            pr_import::ImportedKind::Login => "login",
            pr_import::ImportedKind::Note => "note",
            pr_import::ImportedKind::Card | pr_import::ImportedKind::Identity => {
                skipped.push(format!(
                    "{}: card/identity data imported as labelled fields of a note (no autofill)",
                    it.title
                ));
                "note"
            }
        };
        out.push(ItemDraft {
            template: template.to_owned(),
            name: it.title.clone(),
            fields,
            uris,
            tags: it.tags,
            notes: it.notes.as_deref().cloned().unwrap_or_default(),
            favorite: it.favorite,
            reprompt: it.reprompt,
            ..ItemDraft::default()
        });
    }
    (out, skipped)
}

fn match_name(m: MatchMode) -> &'static str {
    match m {
        MatchMode::Host => "host",
        MatchMode::Domain => "domain",
        MatchMode::Exact => "exact",
        MatchMode::Prefix => "prefix",
        MatchMode::Regex => "regex",
        MatchMode::Never => "never",
    }
}

async fn export_items(c: &dyn Client) -> Result<Vec<ExportItem>, ClientError> {
    let mut summaries = c
        .vault()
        .list(ListFilter {
            view: ListView::All,
            ..ListFilter::default()
        })
        .await?;
    summaries.extend(
        c.vault()
            .list(ListFilter {
                view: ListView::Archive,
                ..ListFilter::default()
            })
            .await?,
    );
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(summaries.len());
    for s in summaries {
        if s.trashed_at.is_some() || !seen.insert(s.id.clone()) {
            continue;
        }
        let item = c.vault().get(s.id.clone()).await?;
        let mut fields = Vec::with_capacity(item.fields.len());
        for f in &item.fields {
            let value = match &f.value {
                FieldValue::Plain { value } => value.clone(),
                // A reprompt item fails closed with RepromptRequired: the
                // page confirms access first and calls again.
                FieldValue::Hidden { handle } => {
                    c.vault().reveal(handle.clone()).await?.expose().to_owned()
                }
                FieldValue::Linked { target, .. } => {
                    target.as_ref().map(ToString::to_string).unwrap_or_default()
                }
            };
            fields.push(ExportField {
                kind: f.kind.name().to_owned(),
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: Zeroizing::new(value),
            });
        }
        let mut password_history = Vec::with_capacity(item.password_history.len());
        for h in &item.password_history {
            password_history.push(Zeroizing::new(
                c.vault()
                    .reveal(h.handle.clone())
                    .await?
                    .expose()
                    .to_owned(),
            ));
        }
        out.push(ExportItem {
            template: item.summary.template.clone(),
            name: item.summary.name.clone(),
            fields,
            uris: item
                .uris
                .iter()
                .map(|u| ExportUri {
                    uri: u.uri.clone(),
                    match_mode: match_name(u.match_mode).to_owned(),
                })
                .collect(),
            tags: item.summary.tags.clone(),
            notes: Zeroizing::new(item.notes.clone()),
            favorite: item.summary.favorite,
            reprompt: item.summary.reprompt,
            archived: item.summary.archived,
            attachments: item
                .attachments
                .iter()
                .map(|a| ExportAttachment {
                    name: a.name.clone(),
                    size: a.size,
                })
                .collect(),
            password_history,
        });
    }
    Ok(out)
}

#[wasm_bindgen]
impl WasmClient {
    /// Imports a Bitwarden JSON (`kind = "bitwarden"`, optional export
    /// password) or CSV (`kind = "csv"`) file into the vault. Calls
    /// `progress(done, total)` after each created item. Resolves to
    /// `{ imported, total, skipped, stoppedAt }`; a parse error (wrong
    /// password, tampered or unreadable file) rejects and creates nothing.
    #[wasm_bindgen(
        js_name = "importFile",
        unchecked_return_type = "Promise<{ imported: number; total: number; skipped: string[]; stoppedAt?: string | null }>"
    )]
    pub fn import_file(
        &self,
        kind: String,
        bytes: Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "string | undefined")] password: JsValue,
        #[wasm_bindgen(
            unchecked_param_type = "((done: number, total: number) => void) | undefined"
        )]
        progress: JsValue,
    ) -> Promise {
        let rc: Rc<dyn Client> = Rc::clone(&self.inner);
        let bytes = Zeroizing::new(bytes.to_vec());
        let password = password.as_string().map(Zeroizing::new);
        let progress = progress.dyn_into::<Function>().ok();
        future_to_promise(async move {
            let parsed = parse(&kind, &bytes, password.as_deref().map(String::as_str))
                .map_err(|e| format_err(&e))?;
            let (drafts, skipped) = drafts(parsed);
            let total = drafts.len();
            let mut imported = 0usize;
            let mut stopped_at = None;
            for draft in drafts {
                let title = draft.name.clone();
                if let Err(e) = rc.vault().create(draft).await {
                    stopped_at = Some(format!("{title}: {e}"));
                    break;
                }
                imported += 1;
                if let Some(f) = &progress {
                    let _ = f.call2(
                        &JsValue::NULL,
                        &JsValue::from(imported as u32),
                        &JsValue::from(total as u32),
                    );
                }
            }
            to_js(&ImportOutcome {
                imported,
                total,
                skipped,
                stopped_at,
            })
        })
    }

    /// Seals every item outside the trash with `password` (at least 8
    /// characters) as an encrypted PassReach export (PRX1, ADR 0685).
    /// Resolves to the file bytes. Rejects with `RepromptRequired` when a
    /// reprompt item needs `confirmAccess` first.
    #[wasm_bindgen(js_name = "exportFile", unchecked_return_type = "Promise<Uint8Array>")]
    pub fn export_file(&self, password: String) -> Promise {
        let rc: Rc<dyn Client> = Rc::clone(&self.inner);
        let host = self.kdf_host.clone();
        let password = Zeroizing::new(password);
        future_to_promise(async move {
            if password.chars().count() < 8 {
                return Err(format_err(&pr_import::ImportError::Format(
                    "the export password needs at least 8 characters".to_owned(),
                )));
            }
            if let Some(host) = host {
                return seal_export_isolated(&*rc, &*host, password).await;
            }
            seal_export(&*rc, &password).await
        })
    }
}

/// Export through the isolated KDF host (ADR 0304/0544): the password goes
/// only to the fresh KDF instance; the core gets `Argon2id(password, salt)`.
/// Fails closed when the host offers no KDF.
async fn seal_export_isolated(
    c: &dyn Client,
    host: &dyn pr_client::platform::Platform,
    password: Zeroizing<String>,
) -> Result<JsValue, JsValue> {
    let params = pr_crypto::KdfParams::DEFAULT;
    let salt = pr_import::passreach::fresh_salt().map_err(|e| format_err(&e))?;
    let pw = pr_client::SecretBytes::from(password.as_bytes().to_vec());
    drop(password);
    let Some(fut) = host.password_kdf(pw, salt, params.m_kib(), params.t()) else {
        return Err(error_to_js(&ClientError::Unsupported {
            feature: "export needs the separate KDF instance (ADR 0304)".to_owned(),
        }));
    };
    let a = fut.await.map_err(|e| {
        format_err(&pr_import::ImportError::Format(format!(
            "key derivation failed: {e:?}"
        )))
    })?;
    let items = export_items(c).await.map_err(|e| error_to_js(&e))?;
    let file = pr_import::passreach::seal_derived(&items, &params, salt, a.expose())
        .map_err(|e| format_err(&e))?;
    Ok(Uint8Array::from(file.as_slice()).into())
}

/// Argon2id runs in the long-lived core instance only with the dev
/// in-process KDF (ADR 0304, 0544); otherwise export fails closed with
/// `Unsupported` until the separate KDF instance carries it.
#[cfg(not(target_arch = "wasm32"))]
async fn seal_export(c: &dyn Client, password: &str) -> Result<JsValue, JsValue> {
    let items = export_items(c).await.map_err(|e| error_to_js(&e))?;
    let file =
        pr_import::passreach::seal(&items, password.as_bytes(), &pr_crypto::KdfParams::DEFAULT)
            .map_err(|e| format_err(&e))?;
    Ok(Uint8Array::from(file.as_slice()).into())
}

#[cfg(target_arch = "wasm32")]
async fn seal_export(_c: &dyn Client, _password: &str) -> Result<JsValue, JsValue> {
    Err(error_to_js(&ClientError::Unsupported {
        feature: "export needs the separate KDF instance (ADR 0304)".to_owned(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_import_maps_roles_to_kinds() {
        let csv = b"name,url,username,password\nMail,https://mail.example,alice,s3cret-pw\n";
        let parsed = parse("csv", csv, None).expect("parse");
        let (d, _) = drafts(parsed);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].template, "login");
        assert_eq!(d[0].uris.len(), 1);
        assert!(d[0].fields.iter().any(|f| f.kind == FieldKind::Password));
        assert!(d[0].fields.iter().any(|f| f.kind == FieldKind::Username));
    }

    #[test]
    fn unknown_kind_fails_closed() {
        assert!(parse("lastpass", b"x", None).is_err());
    }

    #[test]
    fn bitwarden_garbage_fails_closed() {
        assert!(parse("bitwarden", b"{not json", None).is_err());
    }
}
