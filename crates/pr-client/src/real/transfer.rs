// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Transfer` of the real client (ADR 0745): the encrypted export PRX1 and
//! the import of Bitwarden JSON and CSV, browser CSV and PRX1.
//!
//! Both work on whole `ItemBody`s, not on drafts, so times, password
//! history, passkeys, linked fields, archive and trash survive. An import is
//! planned first; applying it creates all items at once and saves them
//! together, so a failure leaves nothing half imported.

use std::collections::{HashMap, HashSet};

use pr_crypto::KdfParams;
use pr_format::ItemBody;
use pr_import::passreach::{self, Export};
use pr_import::{ImportError, Records, bitwarden, body, csv};
use zeroize::Zeroizing;

use super::{RealClient, Vaults, extras, internal, now_secs};
use crate::*;

/// Open plans kept at once: they hold file values in memory.
const MAX_PLANS: usize = 4;
/// Shortest export password.
const MIN_EXPORT_PASSWORD: usize = 8;

/// A planned import.
pub(super) struct Plan {
    id: ImportPlanId,
    entries: Vec<PlannedEntry>,
    /// Report lines about the whole file.
    notes: Vec<String>,
}

struct PlannedEntry {
    position: u32,
    name: String,
    template: String,
    status: ImportEntryStatus,
    /// `None` for an entry that is not mappable.
    body: Option<ItemBody>,
    /// Report lines if the entry is imported.
    notes: Vec<String>,
    /// Report lines if it is left out as a duplicate.
    duplicate_notes: Vec<String>,
}

fn import_err(e: &ImportError) -> ClientError {
    match e {
        ImportError::PasswordRequired => ClientError::invalid("password", InvalidReason::Empty),
        ImportError::WrongPasswordOrTampered => ClientError::WrongFilePassword,
        ImportError::AccountKeyEncrypted => ClientError::Unsupported {
            feature: "import of a Bitwarden export encrypted with the account key".to_owned(),
        },
        ImportError::Format(_) | ImportError::KdfParams(_) => {
            ClientError::invalid("content", InvalidReason::Malformed)
        }
    }
}

fn detect(content: &[u8]) -> Vec<FormatGuess> {
    let format = if passreach::is_prx1(content) {
        ImportFormat::PassReachEncrypted
    } else {
        match (bitwarden::is_encrypted(content), csv::detect(content)) {
            (Some(true), _) => ImportFormat::BitwardenEncryptedJson,
            (Some(false), _) => ImportFormat::BitwardenJson,
            (None, Some(csv::Dialect::Bitwarden)) => ImportFormat::BitwardenCsv,
            (None, Some(_)) => ImportFormat::BrowserCsv,
            (None, None) => return Vec::new(),
        }
    };
    vec![FormatGuess {
        format,
        confidence: 95,
    }]
}

/// The user's order of the vault that an import would have changed.
fn organised(b: &ItemBody) -> (Vec<&str>, bool, bool) {
    let mut tags: Vec<&str> = b.tags.iter().flatten().map(|t| t.expose()).collect();
    tags.sort_unstable();
    (
        tags,
        b.favorite.unwrap_or(false),
        b.archived.unwrap_or(false),
    )
}

/// `Account::confirm_access` of this client is still missing, so an item that
/// asks for the master password again cannot give its secrets: the user must
/// know before the old copy is deleted. Remove this line, its use in [`plan`]
/// and the sentence in both handbooks (05-cli.md) together with the stub;
/// `an_imported_reprompt_item_opens_or_is_named` fails until that is done.
const CANNOT_ASK_AGAIN: &str = "asks for the master password again, and this version cannot do that yet: the item is stored and part of the encrypted export, but its secrets cannot be opened; keep the old copy";

/// Compares the entries of a file with the vault. An entry is a duplicate
/// if an item with the same content exists; each item answers for one entry
/// only, so two equal entries of a file are both kept. Same name, user name
/// and addresses but other content is no duplicate: it is imported, and the
/// report says so (nothing is dropped on a guess).
fn plan(records: Records, v: &Vaults, now: u64) -> (Vec<PlannedEntry>, Vec<String>) {
    let trashed = |b: &ItemBody| b.trashed_at.flatten().is_some();
    let mut same: HashMap<[u8; 32], Vec<(&[u8; 16], &ItemBody)>> = HashMap::new();
    let mut similar = HashSet::new();
    for (id, b) in v.personal.visible() {
        same.entry(body::content_hash(b)).or_default().push((id, b));
        if !trashed(b) {
            similar.insert(body::identity(b));
        }
    }
    let mut file_notes = Vec::new();
    let mut entry_notes: HashMap<u32, Vec<String>> = HashMap::new();
    for n in records.notes {
        if n.position == 0 {
            file_notes.push(n.text);
        } else {
            entry_notes.entry(n.position).or_default().push(n.text);
        }
    }
    let mut out = Vec::with_capacity(records.entries.len());
    for e in records.entries {
        let name = e.item.name.clone();
        let mapped = match e.unmappable {
            Some(reason) => Err(reason),
            None => body::to_body(&e.item, now),
        };
        let mut notes = entry_notes.remove(&e.position).unwrap_or_default();
        let mut duplicate_notes = Vec::new();
        let (status, body) = match mapped {
            Err(reason) => (
                ImportEntryStatus::Unmappable {
                    reason: format!("{name}: not imported: {reason}"),
                },
                None,
            ),
            Ok((b, more)) => {
                notes.extend(more.into_iter().map(|t| format!("{name}: {t}")));
                if b.reprompt.unwrap_or(false) {
                    notes.push(format!("{name}: {CANNOT_ASK_AGAIN}"));
                }
                let candidates = same.get_mut(&body::content_hash(&b));
                // An item in the trash does not stand in for a live entry.
                let hit = candidates.and_then(|c| {
                    let at = c.iter().position(|(_, x)| !trashed(x) || trashed(&b))?;
                    Some(c.remove(at))
                });
                let status = if let Some((id, existing)) = hit {
                    if organised(existing) != organised(&b) {
                        duplicate_notes.push(format!(
                            "{name}: already in the vault; its tags, favourite mark or archive state differ from the file and stay as they are"
                        ));
                    }
                    ImportEntryStatus::Duplicate {
                        existing: ItemId::from_bytes(*id),
                    }
                } else {
                    if !trashed(&b) && similar.contains(&body::identity(&b)) {
                        notes.push(format!(
                            "{name}: the vault already has an item with this name, user name and addresses but other content; imported as a second item, please compare them"
                        ));
                    }
                    ImportEntryStatus::New
                };
                (status, Some(b))
            }
        };
        out.push(PlannedEntry {
            position: e.position,
            name,
            template: e.item.template.clone(),
            status,
            body,
            notes,
            duplicate_notes,
        });
    }
    (out, file_notes)
}

/// Every item of the vault, the trash and the archive included. Of an item
/// whose latest version is damaged the last readable one is taken.
fn collect(personal: &pr_vault::Replica) -> Export {
    let mut out = Export::default();
    for (_, b) in personal.visible() {
        out.items.push(body::from_body(b));
    }
    let mut lost = 0usize;
    for id in personal.state().items().keys() {
        if personal.current(id).is_some() {
            continue;
        }
        let last = personal.item(id).and_then(|i| i.history().last());
        if let Some((_, b)) = last {
            let mut item = body::from_body(b);
            item.omitted
                .push("the latest version is damaged; this is the one before".to_owned());
            out.items.push(item);
        } else {
            lost += 1;
        }
    }
    if lost > 0 {
        out.omitted
            .push(format!("{lost} item(s) that this device cannot read"));
    }
    out.items.sort_by_cached_key(|i| i.name.to_lowercase());
    out
}

impl RealClient {
    /// `Argon2id(password, salt, params)` for a file: in the platform's
    /// separate instance if it has one, else in-process on native targets
    /// (ADR 0304/0544: never in the browser's core).
    async fn file_kdf(
        &self,
        password: &SecretString,
        salt: [u8; 32],
        params: &KdfParams,
    ) -> ClientResult<Zeroizing<Vec<u8>>> {
        let pw = SecretBytes::from(password.expose().as_bytes().to_vec());
        let external = self
            .platform()
            .and_then(|p| p.password_kdf(pw, salt, params.m_kib(), params.t()));
        if let Some(fut) = external {
            let a = fut
                .await
                .map_err(|e| internal(format!("file KDF: {e:?}")))?;
            return Ok(Zeroizing::new(a.expose().to_vec()));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let a = pr_crypto::argon2id(password.expose().as_bytes(), &salt, params)
                .map_err(internal)?;
            Ok(Zeroizing::new(a.as_bytes().to_vec()))
        }
        #[cfg(target_arch = "wasm32")]
        Err(ClientError::Unsupported {
            feature: "encrypted files need the separate KDF instance (ADR 0304)".to_owned(),
        })
    }

    async fn export_impl(&self, request: ExportRequest) -> ClientResult<ExportFile> {
        if request.format != ExportFormat::PassReachEncrypted {
            // Never the vault in clear text.
            return Err(ClientError::Unsupported {
                feature: format!("export as {:?}", request.format),
            });
        }
        let password = request
            .export_password
            .filter(|p| p.expose().chars().count() >= MIN_EXPORT_PASSWORD)
            .ok_or(ClientError::PasswordTooShort {
                min: MIN_EXPORT_PASSWORD as u32,
            })?;
        // Locked is told apart from a wrong password.
        self.with_vaults(|_, _| Ok(()))?;
        drop(self.open_with_password(request.proof).await?);
        let params = KdfParams::DEFAULT;
        let salt = passreach::fresh_salt().map_err(internal)?;
        let a = self.file_kdf(&password, salt, &params).await?;
        let content = self.with_vaults(|v, _| {
            passreach::seal_derived(&collect(&v.personal), &params, salt, &a).map_err(internal)
        })?;
        // The file is handed out only once the entry is stored.
        self.log_local(SecurityEventKind::Exported, None);
        self.flush_security_log().await?;
        Ok(ExportFile {
            file_name: "passreach-export.prx".to_owned(),
            content: SecretBytes::from(content),
        })
    }

    async fn read_file(&self, request: &ImportRequest) -> ClientResult<(ImportFormat, Records)> {
        let content = request.content.expose();
        let malformed = || ClientError::invalid("content", InvalidReason::Malformed);
        let format = match request.format {
            Some(f) => f,
            None => detect(content).first().ok_or_else(malformed)?.format,
        };
        let password = request.password.as_ref().filter(|p| !p.is_empty());
        if format.needs_password() && password.is_none() {
            return Err(ClientError::invalid("password", InvalidReason::Empty));
        }
        let read = match format {
            ImportFormat::BitwardenJson | ImportFormat::BitwardenEncryptedJson => {
                bitwarden::import(content, password.map(SecretString::expose))
            }
            ImportFormat::BitwardenCsv | ImportFormat::BrowserCsv => {
                csv::import(content).map(Records::from)
            }
            ImportFormat::PassReachEncrypted => {
                let (f, params) = passreach::parse_file(content).map_err(|e| import_err(&e))?;
                let password = password.ok_or_else(malformed)?;
                let a = self.file_kdf(password, f.salt, &params).await?;
                passreach::open_derived(content, &a).map(Records::from)
            }
            other => {
                return Err(ClientError::Unsupported {
                    feature: format!("import {other:?} (C-09)"),
                });
            }
        };
        Ok((format, read.map_err(|e| import_err(&e))?))
    }

    async fn plan_impl(&self, request: ImportRequest) -> ClientResult<ImportPlan> {
        self.with_vaults(|_, _| Ok(()))?;
        let (format, records) = self.read_file(&request).await?;
        drop(request);
        let mut id = [0u8; 8];
        pr_crypto::random_bytes(&mut id).map_err(internal)?;
        let id = ImportPlanId::from_bytes(id);
        self.with_vaults(|v, _| {
            let (entries, notes) = plan(records, v, now_secs());
            let shown = entries
                .iter()
                .map(|e| ImportPlanEntry {
                    position: e.position,
                    name: e.name.clone(),
                    template: e.template.clone(),
                    status: e.status.clone(),
                })
                .collect();
            if v.imports.len() >= MAX_PLANS {
                v.imports.remove(0);
            }
            v.imports.push(Plan {
                id: id.clone(),
                entries,
                notes,
            });
            Ok(ImportPlan {
                id,
                format,
                entries: shown,
            })
        })
    }

    async fn apply_impl(
        &self,
        id: ImportPlanId,
        choice: ImportChoice,
    ) -> ClientResult<ImportReport> {
        let (created, report) = self.with_vaults(|v, _| {
            let at = v
                .imports
                .iter()
                .position(|p| p.id == id)
                .ok_or(ClientError::not_found(NotFoundKind::ImportPlan))?;
            let plan = v.imports.remove(at);
            let mut report = ImportReport {
                imported: 0,
                duplicates_skipped: 0,
                skipped: Vec::new(),
            };
            let mut say = |position: u32, lines: Vec<String>| {
                report.skipped.extend(
                    lines
                        .into_iter()
                        .map(|reason| ImportSkip { position, reason }),
                );
            };
            say(0, plan.notes);
            let mut bodies = Vec::new();
            let mut duplicates = 0u32;
            for e in plan.entries {
                match (e.status, e.body) {
                    (ImportEntryStatus::Unmappable { reason }, _) => {
                        say(e.position, vec![reason]);
                    }
                    (ImportEntryStatus::Duplicate { .. }, _) if !choice.include_duplicates => {
                        say(e.position, e.duplicate_notes);
                        duplicates += 1;
                    }
                    (_, Some(b)) => {
                        say(e.position, e.notes);
                        bodies.push(b);
                    }
                    (_, None) => {}
                }
            }
            report.duplicates_skipped = duplicates;
            report.imported = u32::try_from(bodies.len()).unwrap_or(u32::MAX);
            let held = v.personal.state().items().len() + v.personal.pending_count();
            if held + bodies.len() > pr_format::limits::MAX_VAULT_ITEMS {
                return Err(ClientError::InvalidState {
                    reason: format!(
                        "a vault holds at most {} items",
                        pr_format::limits::MAX_VAULT_ITEMS
                    ),
                });
            }
            let mut created = Vec::with_capacity(bodies.len());
            for b in bodies {
                created.push(v.personal.create(b).map_err(internal)?);
            }
            Ok((created, report))
        })?;
        if let Err(e) = self.persist_outbox(true).await {
            // Not on disk, so not imported: nothing half done stays.
            self.with_vaults(|v, _| {
                for id in &created {
                    v.personal.delete(id).map_err(internal)?;
                }
                Ok(())
            })?;
            return Err(e);
        }
        Ok(report)
    }
}

impl Transfer for RealClient {
    fn export(&self, request: ExportRequest) -> ApiFuture<'_, ExportFile> {
        Box::pin(self.export_impl(request))
    }

    fn detect(&self, content: SecretBytes) -> ApiFuture<'_, Vec<FormatGuess>> {
        extras::ready(Ok(detect(content.expose())))
    }

    fn plan_import(&self, request: ImportRequest) -> ApiFuture<'_, ImportPlan> {
        Box::pin(self.plan_impl(request))
    }

    fn apply_import(
        &self,
        plan: ImportPlanId,
        choice: ImportChoice,
    ) -> ApiFuture<'_, ImportReport> {
        Box::pin(self.apply_impl(plan, choice))
    }

    fn discard_import(&self, plan: ImportPlanId) -> ApiFuture<'_, ()> {
        extras::ready(self.with_vaults(|v, _| {
            let before = v.imports.len();
            v.imports.retain(|p| p.id != plan);
            if v.imports.len() == before {
                return Err(ClientError::not_found(NotFoundKind::ImportPlan));
            }
            Ok(())
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use pr_crypto::{SigningKey, SymmetricKey};
    use pr_format::{CommitsResponse, SecretString as Text};
    use pr_vault::{Author, AuthorTable, Keyring, Replica, verify_page};

    use super::*;

    const ACCOUNT: [u8; 16] = [1; 16];
    const WRITER: [u8; 16] = [2; 16];
    const VAULT: [u8; 16] = [3; 16];

    /// Commits the writer's outbox with `keys` and gives it to the reader.
    fn pass_on(
        writer: &mut Replica,
        reader: &mut Replica,
        signer: &SigningKey,
        keys: &Keyring,
        good: &Keyring,
    ) {
        let mut table = AuthorTable::new();
        table.add_device(ACCOUNT, WRITER, signer.verifying_key().clone(), 0);
        table.set_verified_seq(ACCOUNT, 1);
        table.allow_writer(VAULT, ACCOUNT);
        let author = Author {
            account_id: ACCOUNT,
            device_id: WRITER,
            chain_seq: 0,
            key: signer,
        };
        let built = writer.prepare_commit(&author, keys, 0, 10).unwrap();
        let built = built.unwrap();
        writer.commit_accepted(&built, keys).unwrap();
        let page = CommitsResponse {
            commits: vec![built.commit.clone()],
            records: built.records.clone(),
            head: built.head(),
        };
        let page = verify_page(reader.state(), &page, &table).unwrap();
        reader.apply_page(page, good).unwrap();
    }

    fn note(name: &str) -> ItemBody {
        ItemBody::new("note".into(), Text::from(name), 5, 5)
    }

    /// Another device wrote records this one cannot open: the version before
    /// is exported with a note, and an item without one is counted.
    #[test]
    fn an_export_names_what_this_device_cannot_read() {
        let ring = |b| {
            let mut k = Keyring::new();
            k.insert(0, SymmetricKey::from_bytes(&[b; 32]));
            k
        };
        let (good, bad) = (ring(7), ring(8));
        let signer = SigningKey::generate().unwrap();
        let mut writer = Replica::new(WRITER, VAULT);
        let mut reader = Replica::new([4; 16], VAULT);
        writer.create(note("Fine")).unwrap();
        let id = writer.create(note("Before")).unwrap();
        pass_on(&mut writer, &mut reader, &signer, &good, &good);
        assert_eq!(collect(&reader).left_out(), Vec::<String>::new());

        writer.edit(&id, note("After")).unwrap();
        writer.create(note("Never seen")).unwrap();
        pass_on(&mut writer, &mut reader, &signer, &bad, &good);
        assert!(reader.current(&id).is_none());
        let out = collect(&reader);
        let names: Vec<&str> = out.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Before", "Fine"]);
        assert_eq!(
            out.left_out(),
            [
                "1 item(s) that this device cannot read",
                "Before: the latest version is damaged; this is the one before",
            ]
        );
    }
}
