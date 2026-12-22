// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Import (Bitwarden JSON, CSV, PRX1) and encrypted export (PRX1, ADR 0685)
//! for the extension's vault tab, over the same `Transfer` API the CLI uses
//! (ADR 0745). Secrets stay in Rust: the page hands in the file bytes and
//! the passwords and gets back only counts, report lines (titles and type
//! names, never a secret value) and, for export, the sealed file.

use std::rc::Rc;
use std::sync::Arc;

use js_sys::{Object, Promise, Reflect, Uint8Array};
use pr_client::platform::Platform;
use pr_client::{
    AccessProof, Client, ClientError, ExportFormat, ExportRequest, ImportChoice, ImportFormat,
    ImportRequest, InvalidReason, SecretBytes, SecretString,
};
use pr_import::passreach;
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::{WasmClient, error_to_js, to_js};

/// What an import did, for the report view.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportOutcome {
    imported: u32,
    total: usize,
    /// Entries the vault already has; not imported again.
    duplicates: u32,
    skipped: Vec<String>,
}

/// What is in an export file, read from the file itself.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportContents {
    items: usize,
    /// What the file does not carry.
    left_out: Vec<String>,
}

/// The format of a file whose `kind` the user chose: `"bitwarden"`, `"csv"`
/// or `"passreach"`. A file of another kind is refused, not guessed.
fn format_of(kind: &str, content: &[u8]) -> Result<ImportFormat, ClientError> {
    let wrong = || ClientError::invalid("content", InvalidReason::Malformed);
    match kind {
        "bitwarden" => match pr_import::bitwarden::is_encrypted(content) {
            Some(true) => Ok(ImportFormat::BitwardenEncryptedJson),
            Some(false) => Ok(ImportFormat::BitwardenJson),
            None => Err(wrong()),
        },
        "csv" => match pr_import::csv::detect(content) {
            Some(pr_import::csv::Dialect::Bitwarden) => Ok(ImportFormat::BitwardenCsv),
            Some(_) => Ok(ImportFormat::BrowserCsv),
            None => Err(wrong()),
        },
        // Whether it is one says the client that reads it.
        "passreach" => Ok(ImportFormat::PassReachEncrypted),
        _ => Err(ClientError::invalid("kind", InvalidReason::NotAllowed)),
    }
}

async fn import(
    c: &dyn Client,
    kind: &str,
    content: Vec<u8>,
    password: Option<SecretString>,
) -> Result<ImportOutcome, ClientError> {
    let content = SecretBytes::from(content);
    let format = format_of(kind, content.expose())?;
    let plan = c
        .transfer()
        .plan_import(ImportRequest {
            content,
            format: Some(format),
            password,
        })
        .await?;
    let total = plan.entries.len();
    let report = c
        .transfer()
        .apply_import(plan.id, ImportChoice::default())
        .await?;
    Ok(ImportOutcome {
        imported: report.imported,
        total,
        duplicates: report.duplicates_skipped,
        skipped: report.skipped.into_iter().map(|s| s.reason).collect(),
    })
}

/// Opens the finished file with the export password, as an import would, and
/// says what is in it: a file that cannot be read back is never handed out.
/// The key comes from the isolated KDF instance again (ADR 0304).
async fn contents(
    host: &dyn Platform,
    file: &[u8],
    password: &SecretString,
) -> Result<ExportContents, ClientError> {
    let failed = |detail: String| ClientError::Internal {
        detail: format!("the export could not be read back: {detail}"),
    };
    let (f, params) = passreach::parse_file(file).map_err(|e| failed(e.to_string()))?;
    let pw = SecretBytes::from(password.expose().as_bytes().to_vec());
    let a = host
        .password_kdf(pw, f.salt, params.m_kib(), params.t())
        .ok_or_else(|| failed("no KDF instance".to_owned()))?
        .await
        .map_err(|e| failed(format!("{e:?}")))?;
    let export = passreach::open_derived(file, a.expose()).map_err(|e| failed(e.to_string()))?;
    Ok(ExportContents {
        items: export.items.len(),
        left_out: export.left_out(),
    })
}

async fn export(
    c: &dyn Client,
    host: Option<Arc<dyn Platform>>,
    master: SecretString,
    password: SecretString,
) -> Result<(SecretBytes, ExportContents), ClientError> {
    let file = c
        .transfer()
        .export(ExportRequest {
            format: ExportFormat::PassReachEncrypted,
            proof: AccessProof::Password(master),
            export_password: Some(password.clone()),
        })
        .await?
        .content;
    // Without a host only the fake gets here (its file is not PRX1).
    let contents = match host {
        Some(host) => contents(&*host, file.expose(), &password).await?,
        None => ExportContents::default(),
    };
    Ok((file, contents))
}

#[wasm_bindgen]
impl WasmClient {
    /// Imports a Bitwarden JSON (`kind = "bitwarden"`), a CSV (`"csv"`) or an
    /// encrypted PassReach export (`"passreach"`) into the vault, all entries
    /// at once or, on any error, none. Entries the vault already has are
    /// counted in `duplicates` and not imported again. Rejects with
    /// `WrongFilePassword`, or `InvalidInput` for `password` (missing) or
    /// `content` (not such a file).
    #[wasm_bindgen(
        js_name = "importFile",
        unchecked_return_type = "Promise<{ imported: number; total: number; duplicates: number; skipped: string[] }>"
    )]
    pub fn import_file(
        &self,
        kind: String,
        bytes: Uint8Array,
        #[wasm_bindgen(unchecked_param_type = "string | undefined")] password: JsValue,
    ) -> Promise {
        let rc: Rc<dyn Client> = Rc::clone(&self.inner);
        let content = bytes.to_vec();
        let password = password.as_string().map(SecretString::from);
        future_to_promise(async move {
            let outcome = import(&*rc, &kind, content, password)
                .await
                .map_err(|e| error_to_js(&e))?;
            to_js(&outcome)
        })
    }

    /// Seals every item, with history, passkeys and trash, with
    /// `exportPassword` (at least 8 characters) as an encrypted PassReach
    /// export (PRX1, ADR 0685). `masterPassword` proves that the user asks.
    /// Resolves to the file, the number of items in it and what it does not
    /// carry.
    #[wasm_bindgen(
        js_name = "exportFile",
        unchecked_return_type = "Promise<{ file: Uint8Array; items: number; leftOut: string[] }>"
    )]
    pub fn export_file(
        &self,
        #[wasm_bindgen(js_name = "masterPassword")] master_password: String,
        #[wasm_bindgen(js_name = "exportPassword")] export_password: String,
    ) -> Promise {
        let rc: Rc<dyn Client> = Rc::clone(&self.inner);
        let host = self.kdf_host.clone();
        let master = SecretString::from(master_password);
        let password = SecretString::from(export_password);
        future_to_promise(async move {
            let (file, contents) = export(&*rc, host, master, password)
                .await
                .map_err(|e| error_to_js(&e))?;
            let out: Object = to_js(&contents)?.unchecked_into();
            Reflect::set(&out, &"file".into(), &Uint8Array::from(file.expose()))?;
            Ok(out.into())
        })
    }
}

#[cfg(all(test, feature = "fake", not(target_arch = "wasm32")))]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use pr_client::fake::FakeClient;

    use super::*;

    /// The fake's futures are ready at once.
    fn now<T>(f: impl Future<Output = T>) -> T {
        let done = match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        };
        done.unwrap()
    }

    const CSV: &[u8] = b"name,url,username,password\nMail,https://mail.example,alice,s3cret-pw\n";

    #[test]
    fn a_second_import_counts_duplicates() {
        let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
        let first = now(import(&c, "csv", CSV.to_vec(), None)).unwrap();
        assert_eq!((first.imported, first.total, first.duplicates), (1, 1, 0));
        let again = now(import(&c, "csv", CSV.to_vec(), None)).unwrap();
        assert_eq!((again.imported, again.total, again.duplicates), (0, 1, 1));
    }

    #[test]
    fn other_kinds_and_files_fail_closed() {
        for (kind, content) in [
            ("lastpass", CSV),
            ("bitwarden", CSV),
            ("bitwarden", b"{not json"),
            ("csv", b"{\"items\":[]}"),
        ] {
            assert!(matches!(
                format_of(kind, content),
                Err(ClientError::InvalidInput { .. })
            ));
        }
        assert_eq!(
            format_of("bitwarden", b"{\"encrypted\":true}"),
            Ok(ImportFormat::BitwardenEncryptedJson)
        );
        let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
        assert!(now(import(&c, "passreach", b"x".to_vec(), None)).is_err());
    }

    #[test]
    fn export_needs_the_master_password() {
        let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
        let pw = || SecretString::from("export password");
        assert!(now(export(&c, None, "wrong".into(), pw())).is_err());
        let (file, _) = now(export(&c, None, FakeClient::PASSWORD.into(), pw())).unwrap();
        assert!(!file.expose().is_empty());
    }
}
