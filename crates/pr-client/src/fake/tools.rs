// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Transfer`, `Generator`, `Diagnostics`, `Health`, `Templates` and
//! `SettingsApi` of the fake.

use std::collections::BTreeMap;

use crate::fake::data::{FieldData, ItemData, ItemRecord};
use crate::fake::vault::insert;
use crate::fake::{FakeClient, PlannedImport, State, count, prx, templates};
use crate::{
    ApiFuture, ClientError, ClientResult, ConnectionProblem, DiagOutcome, DiagResult, DiagStep,
    Diagnostics, ExportFile, ExportFormat, ExportRequest, FieldId, FieldKind, FormatGuess,
    GeneratedValue, Generator, Health, HealthReport, ImportChoice, ImportEntryStatus, ImportFormat,
    ImportPlan, ImportPlanEntry, ImportPlanId, ImportReport, ImportRequest, ImportSkip,
    InvalidReason, ItemSummary, NotFoundKind, Origin, PassphraseOptions, PasswordOptions,
    SecretBytes, SecretString, SecurityEventKind, Settings, SettingsApi, Template, Templates,
    Transfer, UriView, UsernameOptions,
};

/// Open import plans kept at once; a new plan drops the oldest.
const MAX_PLANS: usize = 8;

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!#$%&*+-=?@^_";
const CONFUSABLE: &[u8] = b"l1IO0o";
/// A short stand-in for the EFF word list of the real generator.
const WORDS: &[&str] = &[
    "acorn", "anchor", "basil", "beacon", "cedar", "comet", "delta", "ember", "fable", "falcon",
    "garnet", "harbor", "island", "jasper", "kettle", "lantern", "maple", "meadow", "nectar",
    "orbit", "pepper", "quartz", "raven", "saddle", "timber", "tundra", "umbrella", "velvet",
    "walnut", "willow", "yonder", "zephyr",
];
/// Kept generator history entries.
const GENERATED_LIMIT: usize = 50;

fn remember(s: &mut State, value: &str) {
    if s.lock == crate::LockState::Unlocked {
        s.generated.insert(
            0,
            GeneratedValue {
                value: SecretString::from(value),
                created_at: s.now,
            },
        );
        s.generated.truncate(GENERATED_LIMIT);
    }
}

fn password(s: &mut State, o: &PasswordOptions) -> ClientResult<String> {
    if !(8..=128).contains(&o.length) {
        return Err(ClientError::invalid("length", InvalidReason::OutOfRange));
    }
    let strip = |set: &[u8]| -> Vec<u8> {
        set.iter()
            .copied()
            .filter(|c| !(o.easy_to_type && CONFUSABLE.contains(c)))
            .collect()
    };
    let classes: Vec<Vec<u8>> = [
        (o.uppercase, UPPER),
        (o.lowercase, LOWER),
        (o.digits, DIGITS),
        (o.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, set)| strip(set))
    .collect();
    if classes.is_empty() {
        return Err(ClientError::invalid("classes", InvalidReason::Empty));
    }
    let all: Vec<u8> = classes.concat();
    let len = o.length as usize;
    let mut out: Vec<u8> = classes.iter().map(|c| *s.rng.pick(c)).collect();
    while out.len() < len {
        out.push(*s.rng.pick(&all));
    }
    // Shuffle so the guaranteed classes are not at the front.
    for i in (1..out.len()).rev() {
        let j = usize::try_from(s.rng.below(i as u64 + 1)).unwrap_or(0);
        out.swap(i, j);
    }
    Ok(out.into_iter().map(char::from).collect())
}

fn word(s: &mut State) -> String {
    (*s.rng.pick(WORDS)).to_owned()
}

/// Minimal CSV parsing with quotes.
fn csv_rows(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cell.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => row.push(std::mem::take(&mut cell)),
            ('\n', false) => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            ('\r', false) => {}
            (c, _) => cell.push(c),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows
}

fn csv_cell(v: &str) -> String {
    if v.contains([',', '"', '\n']) {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_owned()
    }
}

pub(crate) fn json_str(v: &str) -> String {
    let mut out = String::from("\"");
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn export_items(s: &State) -> Vec<&ItemRecord> {
    let mut items: Vec<&ItemRecord> = s
        .items
        .values()
        .filter(|r| r.data.trashed_at.is_none())
        .collect();
    items.sort_by(|a, b| a.data.name.cmp(&b.data.name).then_with(|| a.id.cmp(&b.id)));
    items
}

fn value_of(d: &ItemData, kind: FieldKind) -> String {
    d.first_of(&[kind])
        .map(|f| f.value.clone())
        .unwrap_or_default()
}

impl Transfer for FakeClient {
    fn export(&self, request: ExportRequest) -> ApiFuture<'_, ExportFile> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify(&request.proof)?;
            let items = export_items(s);
            let (file_name, content) = match request.format {
                ExportFormat::BitwardenCsv => {
                    let mut out = String::from("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n");
                    for r in items.iter().filter(|r| r.data.template == "login") {
                        let d = &r.data;
                        let row = [
                            String::new(),
                            if d.favorite { "1".into() } else { String::new() },
                            "login".into(),
                            d.name.clone(),
                            d.notes.clone(),
                            String::new(),
                            u8::from(d.reprompt).to_string(),
                            d.uris.first().map(|u| u.uri.clone()).unwrap_or_default(),
                            d.username().map(|f| f.value.clone()).unwrap_or_default(),
                            value_of(d, FieldKind::Password),
                            value_of(d, FieldKind::Totp),
                        ];
                        let cells: Vec<String> = row.iter().map(|c| csv_cell(c)).collect();
                        out.push_str(&cells.join(","));
                        out.push('\n');
                    }
                    ("passreach-export.csv", out.into_bytes())
                }
                ExportFormat::BitwardenJson => {
                    let entries: Vec<String> = items
                        .iter()
                        .map(|r| {
                            let d = &r.data;
                            let fields: Vec<String> = d
                                .fields
                                .iter()
                                .map(|f| format!("{{\"name\":{},\"value\":{},\"type\":{}}}", json_str(&f.label), json_str(&f.value), u8::from(f.sensitive)))
                                .collect();
                            format!(
                                "{{\"id\":{},\"type\":{},\"name\":{},\"notes\":{},\"favorite\":{},\"fields\":[{}]}}",
                                json_str(r.id.as_str()),
                                json_str(&d.template),
                                json_str(&d.name),
                                json_str(&d.notes),
                                d.favorite,
                                fields.join(",")
                            )
                        })
                        .collect();
                    ("passreach-export.json", format!("{{\"encrypted\":false,\"items\":[{}]}}", entries.join(",")).into_bytes())
                }
                ExportFormat::Cxf => {
                    let entries: Vec<String> = items
                        .iter()
                        .map(|r| {
                            let d = &r.data;
                            format!(
                                "{{\"id\":{},\"title\":{},\"username\":{},\"password\":{},\"urls\":[{}]}}",
                                json_str(r.id.as_str()),
                                json_str(&d.name),
                                json_str(&d.username().map(|f| f.value.clone()).unwrap_or_default()),
                                json_str(&value_of(d, FieldKind::Password)),
                                d.uris.iter().map(|u| json_str(&u.uri)).collect::<Vec<_>>().join(",")
                            )
                        })
                        .collect();
                    ("passreach-export.cxf.json", format!("{{\"version\":\"fake-cxf\",\"items\":[{}]}}", entries.join(",")).into_bytes())
                }
                ExportFormat::PassReachEncrypted => {
                    let pw = request.export_password.as_ref().map(SecretString::expose).unwrap_or_default();
                    if pw.chars().count() < FakeClient::MIN_PASSWORD_LEN as usize {
                        return Err(ClientError::PasswordTooShort { min: FakeClient::MIN_PASSWORD_LEN });
                    }
                    // Not encryption: see `fake::prx` (ADR 0577).
                    let data: Vec<ItemData> = items.iter().map(|r| r.data.clone()).collect();
                    ("passreach-export.prx", prx::seal(&data, pw))
                }
            };
            s.log(SecurityEventKind::Exported);
            Ok(ExportFile { file_name: file_name.to_owned(), content: SecretBytes::from(content) })
        })
    }

    fn detect(&self, content: SecretBytes) -> ApiFuture<'_, Vec<FormatGuess>> {
        self.op(move |_| Ok(detect(content.expose())))
    }

    fn plan_import(&self, request: ImportRequest) -> ApiFuture<'_, ImportPlan> {
        self.op(move |s| {
            s.need_unlocked()?;
            let content = request.content.expose();
            let format = match request
                .format
                .or_else(|| detect(content).first().map(|g| g.format))
            {
                Some(f) => f,
                None => return Err(ClientError::invalid("content", InvalidReason::Malformed)),
            };
            let password = request.password.as_ref().map(SecretString::expose);
            if format.needs_password() && password.is_none_or(str::is_empty) {
                return Err(ClientError::invalid("password", InvalidReason::Empty));
            }
            let parsed: Vec<Result<ItemData, String>> = match format {
                ImportFormat::BrowserCsv
                | ImportFormat::BitwardenCsv
                | ImportFormat::LastPassCsv => read_csv(s, content)?,
                ImportFormat::PassReachEncrypted => {
                    if !prx::is_prx(content) {
                        return Err(ClientError::invalid("content", InvalidReason::Malformed));
                    }
                    let rng = &mut s.rng;
                    prx::open(content, password.unwrap_or_default(), || {
                        FieldId::from_bytes(rng.bytes())
                    })
                    .ok_or(ClientError::WrongFilePassword)?
                    .into_iter()
                    .map(Ok)
                    .collect()
                }
                other => {
                    return Err(ClientError::Unsupported {
                        feature: format!("import {other:?} (C-09)"),
                    });
                }
            };
            let mut entries = Vec::new();
            let mut planned = Vec::new();
            for (n, entry) in parsed.into_iter().enumerate() {
                let position = count(n + 1);
                let (data, status) = match entry {
                    Ok(data) => {
                        let status = match duplicate_of(s, &data) {
                            Some(existing) => ImportEntryStatus::Duplicate { existing },
                            None => ImportEntryStatus::New,
                        };
                        (data, status)
                    }
                    Err(reason) => (
                        ItemData::default(),
                        ImportEntryStatus::Unmappable { reason },
                    ),
                };
                entries.push(ImportPlanEntry {
                    position,
                    name: data.name.clone(),
                    template: data.template.clone(),
                    status: status.clone(),
                });
                planned.push((data, status));
            }
            let id = ImportPlanId::from_bytes(s.rng.bytes());
            if s.import_plans.len() >= MAX_PLANS {
                // Open plans hold file values in memory: keep a few only.
                s.import_plans.remove(0);
            }
            s.import_plans.push(PlannedImport {
                id: id.clone(),
                entries: planned,
            });
            Ok(ImportPlan {
                id,
                format,
                entries,
            })
        })
    }

    fn apply_import(
        &self,
        plan: ImportPlanId,
        choice: ImportChoice,
    ) -> ApiFuture<'_, ImportReport> {
        self.op(move |s| {
            s.need_unlocked()?;
            let pos = s
                .import_plans
                .iter()
                .position(|p| p.id == plan)
                .ok_or(ClientError::not_found(NotFoundKind::ImportPlan))?;
            let planned = s.import_plans.remove(pos);
            let mut report = ImportReport {
                imported: 0,
                duplicates_skipped: 0,
                skipped: Vec::new(),
            };
            for (n, (data, status)) in planned.entries.into_iter().enumerate() {
                match status {
                    ImportEntryStatus::Unmappable { reason } => report.skipped.push(ImportSkip {
                        position: count(n + 1),
                        reason,
                    }),
                    ImportEntryStatus::Duplicate { .. } if !choice.include_duplicates => {
                        report.duplicates_skipped += 1;
                    }
                    _ => {
                        insert(s, data);
                        report.imported += 1;
                    }
                }
            }
            Ok(report)
        })
    }

    fn discard_import(&self, plan: ImportPlanId) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            s.need_unlocked()?;
            let before = s.import_plans.len();
            s.import_plans.retain(|p| p.id != plan);
            if s.import_plans.len() == before {
                return Err(ClientError::not_found(NotFoundKind::ImportPlan));
            }
            Ok(())
        })
    }
}

/// An existing login with the same name, user name and addresses.
fn duplicate_of(s: &State, data: &ItemData) -> Option<crate::ItemId> {
    let user = |d: &ItemData| d.username().map(|f| f.value.clone());
    s.items
        .values()
        .filter(|r| r.data.trashed_at.is_none())
        .find(|r| {
            r.data.name == data.name
                && r.data.template == data.template
                && user(&r.data) == user(data)
                && r.data.uris == data.uris
        })
        .map(|r| r.id.clone())
}

/// The entries of a CSV file (browser, Bitwarden or LastPass columns);
/// `Err` for an entry that cannot be taken over.
fn read_csv(s: &mut State, content: &[u8]) -> ClientResult<Vec<Result<ItemData, String>>> {
    let text = std::str::from_utf8(content)
        .map_err(|_| ClientError::invalid("content", InvalidReason::Malformed))?;
    let rows = csv_rows(text);
    let Some((header, body)) = rows.split_first() else {
        return Err(ClientError::invalid("content", InvalidReason::Empty));
    };
    let col = |names: &[&str]| header.iter().position(|h| names.contains(&h.trim()));
    let (name, url, user, pass, notes) = (
        col(&["name"]),
        col(&["url", "login_uri"]),
        col(&["username", "login_username"]),
        col(&["password", "login_password"]),
        col(&["notes", "extra", "note"]),
    );
    let mut out = Vec::new();
    for row in body {
        let get = |c: Option<usize>| {
            c.and_then(|i| row.get(i))
                .map(|v| v.trim().to_owned())
                .unwrap_or_default()
        };
        if row.len() != header.len() {
            out.push(Err("wrong number of columns".to_owned()));
            continue;
        }
        let uri = get(url);
        let host = Origin::parse(&uri).ok().map(|o| o.host().to_owned());
        let item_name = Some(get(name))
            .filter(|v| !v.is_empty())
            .or(host)
            .unwrap_or_default();
        if item_name.is_empty() {
            out.push(Err("no name and no address".to_owned()));
            continue;
        }
        let mut fields = Vec::new();
        for (kind, label, value) in [
            (FieldKind::Username, "Username", get(user)),
            (FieldKind::Password, "Password", get(pass)),
        ] {
            if !value.is_empty() {
                fields.push(FieldData {
                    id: FieldId::from_bytes(s.rng.bytes()),
                    sensitive: kind.sensitive_by_default(),
                    kind,
                    label: label.into(),
                    section: None,
                    value,
                });
            }
        }
        out.push(Ok(ItemData {
            template: "login".into(),
            name: item_name,
            fields,
            uris: if uri.is_empty() {
                Vec::new()
            } else {
                vec![UriView {
                    uri,
                    match_mode: s.settings.default_match_mode,
                }]
            },
            notes: get(notes),
            ..ItemData::default()
        }));
    }
    Ok(out)
}

/// Format guesses for an import file, best first.
fn detect(bytes: &[u8]) -> Vec<FormatGuess> {
    let guess = |format, confidence| FormatGuess { format, confidence };
    if bytes.starts_with(&[0x03, 0xD9, 0xA2, 0x9A]) {
        return vec![guess(ImportFormat::Kdbx, 100)];
    }
    if bytes.starts_with(b"PK") {
        return vec![
            guess(ImportFormat::OnePux, 60),
            guess(ImportFormat::Cxf, 40),
        ];
    }
    if prx::is_prx(bytes) {
        return vec![guess(ImportFormat::PassReachEncrypted, 100)];
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Vec::new();
    };
    let text = text.trim_start();
    if text.starts_with('{') {
        return if text.contains("\"encrypted\": true") || text.contains("\"encrypted\":true") {
            vec![guess(ImportFormat::BitwardenEncryptedJson, 95)]
        } else if text.contains("\"items\"") {
            vec![
                guess(ImportFormat::BitwardenJson, 90),
                guess(ImportFormat::Cxf, 20),
            ]
        } else {
            vec![guess(ImportFormat::Cxf, 50)]
        };
    }
    let header = text.lines().next().unwrap_or_default().to_lowercase();
    if header.starts_with("folder,favorite,type,name") {
        vec![guess(ImportFormat::BitwardenCsv, 95)]
    } else if header.starts_with("url,username,password,totp,extra,name") {
        vec![guess(ImportFormat::LastPassCsv, 95)]
    } else if header.contains("username") && header.contains("password") {
        vec![
            guess(ImportFormat::BrowserCsv, 80),
            guess(ImportFormat::LastPassCsv, 20),
        ]
    } else {
        Vec::new()
    }
}

impl Generator for FakeClient {
    fn password(&self, options: PasswordOptions) -> ApiFuture<'_, SecretString> {
        self.op(move |s| {
            let p = password(s, &options)?;
            remember(s, &p);
            Ok(SecretString::from(p))
        })
    }

    fn passphrase(&self, options: PassphraseOptions) -> ApiFuture<'_, SecretString> {
        self.op(move |s| {
            if !(3..=20).contains(&options.words) {
                return Err(ClientError::invalid("words", InvalidReason::OutOfRange));
            }
            let mut words: Vec<String> = (0..options.words).map(|_| word(s)).collect();
            if options.capitalize {
                for w in &mut words {
                    if let Some(first) = w.get(..1) {
                        *w = format!("{}{}", first.to_uppercase(), &w[1..]);
                    }
                }
            }
            if options.include_number {
                let i = usize::try_from(s.rng.below(words.len() as u64)).unwrap_or(0);
                let digit = s.rng.below(10);
                if let Some(w) = words.get_mut(i) {
                    w.push_str(&digit.to_string());
                }
            }
            let p = words.join(&options.separator);
            remember(s, &p);
            Ok(SecretString::from(p))
        })
    }

    fn username(&self, options: UsernameOptions) -> ApiFuture<'_, String> {
        self.op(move |s| {
            let w = word(s);
            let n = s.rng.below(100);
            let name = match options {
                UsernameOptions::RandomWord => format!("{w}{n:02}"),
                UsernameOptions::PlusAddress { email } => {
                    let (local, domain) = email
                        .trim()
                        .split_once('@')
                        .filter(|(l, d)| !l.is_empty() && d.contains('.'))
                        .ok_or(ClientError::invalid("email", InvalidReason::Malformed))?;
                    format!("{local}+{w}@{domain}")
                }
                UsernameOptions::CatchAll { domain } => {
                    let domain = domain.trim().trim_start_matches('@');
                    if !domain.contains('.') {
                        return Err(ClientError::invalid("domain", InvalidReason::Malformed));
                    }
                    format!("{w}{n:02}@{domain}")
                }
            };
            remember(s, &name);
            Ok(name)
        })
    }

    fn history(&self) -> ApiFuture<'_, Vec<GeneratedValue>> {
        self.op(|s| {
            s.need_unlocked()?;
            Ok(s.generated.clone())
        })
    }
}

impl Diagnostics for FakeClient {
    /// The fake decides by host: the sample server and `*.ok.test` pass;
    /// `dns-fail.*`, `timeout.*`, `refused.*`, `tls-expired.*`,
    /// `tls-name.*`, `intercepted.*`, `wrong-identity.*`, `auth-fail.*`
    /// fail at the named step; any other host fails at DNS.
    fn check_server(&self, url: &str) -> ApiFuture<'_, Vec<DiagResult>> {
        let url = url.to_owned();
        self.op(move |s| {
            let origin = Origin::parse(&url)?;
            if !origin.is_https() {
                return Err(ClientError::invalid("url", InvalidReason::NotAllowed));
            }
            let host = origin.host().to_owned();
            let ok_server = FakeClient::SERVER_URL.ends_with(&host) || host.ends_with(".ok.test");
            let failure: Option<(DiagStep, ClientError)> = if ok_server {
                None
            } else if host.starts_with("timeout.") {
                Some((
                    DiagStep::Tcp,
                    ClientError::Connection {
                        problem: ConnectionProblem::Timeout { host: host.clone() },
                    },
                ))
            } else if host.starts_with("refused.") {
                Some((
                    DiagStep::Tcp,
                    ClientError::Connection {
                        problem: ConnectionProblem::Refused {
                            host: host.clone(),
                            port: origin.port().unwrap_or(443),
                        },
                    },
                ))
            } else if host.starts_with("tls-expired.") {
                Some((
                    DiagStep::Tls,
                    ClientError::Connection {
                        problem: ConnectionProblem::TlsExpired {
                            host: host.clone(),
                            date: "2026-11-30".into(),
                        },
                    },
                ))
            } else if host.starts_with("tls-name.") {
                Some((
                    DiagStep::Tls,
                    ClientError::Connection {
                        problem: ConnectionProblem::TlsName { host: host.clone() },
                    },
                ))
            } else if host.starts_with("intercepted.") {
                Some((
                    DiagStep::Tls,
                    ClientError::Connection {
                        problem: ConnectionProblem::TlsIntercepted,
                    },
                ))
            } else if host.starts_with("wrong-identity.") {
                Some((
                    DiagStep::ServerIdentity,
                    ClientError::ServerIdentityMismatch {
                        expected: FakeClient::FINGERPRINT.join(" "),
                        received: "unknown".into(),
                    },
                ))
            } else if host.starts_with("auth-fail.") {
                Some((DiagStep::Auth, ClientError::SessionExpired))
            } else {
                Some((
                    DiagStep::Dns,
                    ClientError::Connection {
                        problem: ConnectionProblem::Dns { host: host.clone() },
                    },
                ))
            };
            let steps = [
                DiagStep::Dns,
                DiagStep::Tcp,
                DiagStep::Tls,
                DiagStep::PqKex,
                DiagStep::ServerIdentity,
                DiagStep::Auth,
                DiagStep::Vault,
            ];
            let mut failed = false;
            let mut out = Vec::new();
            for step in steps {
                let outcome = if failed {
                    DiagOutcome::Skipped
                } else if let Some((at, err)) = failure.as_ref().filter(|(at, _)| *at == step) {
                    let _ = at;
                    failed = true;
                    DiagOutcome::Failed { error: err.clone() }
                } else if step == DiagStep::PqKex {
                    DiagOutcome::NotObservable
                } else if step == DiagStep::Vault && s.lock != crate::LockState::Unlocked {
                    DiagOutcome::Skipped
                } else {
                    DiagOutcome::Ok
                };
                out.push(DiagResult { step, outcome });
            }
            Ok(out)
        })
    }
}

/// Weak by a crude rule; the real client uses a zxcvbn-style estimate.
fn is_weak(pw: &str) -> bool {
    let n = pw.chars().count();
    let classes = [
        pw.chars().any(|c| c.is_ascii_lowercase()),
        pw.chars().any(|c| c.is_ascii_uppercase()),
        pw.chars().any(|c| c.is_ascii_digit()),
        pw.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    n < 8 || (n < 12 && classes < 3)
}

impl Health for FakeClient {
    fn report(&self) -> ApiFuture<'_, HealthReport> {
        self.op(|s| {
            s.need_unlocked()?;
            let year = 365 * 86_400;
            let logins: Vec<&ItemRecord> = s
                .items
                .values()
                .filter(|r| {
                    r.data.trashed_at.is_none()
                        && r.data.template == "login"
                        && r.data.password().is_some()
                })
                .collect();
            let mut weak = Vec::new();
            let mut old = Vec::new();
            let mut no_2fa = Vec::new();
            let mut by_password: BTreeMap<&str, Vec<ItemSummary>> = BTreeMap::new();
            let mut flagged = std::collections::BTreeSet::new();
            for r in &logins {
                let pw = r
                    .data
                    .password()
                    .map(|f| f.value.as_str())
                    .unwrap_or_default();
                let sum = r.summary();
                if is_weak(pw) {
                    weak.push(sum.clone());
                    flagged.insert(r.id.clone());
                }
                if s.now.saturating_sub(r.data.modified_at) > year {
                    old.push(sum.clone());
                    flagged.insert(r.id.clone());
                }
                if !r.data.uris.is_empty() && !r.data.has_totp() && r.data.passkeys.is_empty() {
                    no_2fa.push(sum.clone());
                }
                by_password.entry(pw).or_default().push(sum);
            }
            let reused: Vec<Vec<ItemSummary>> =
                by_password.into_values().filter(|g| g.len() > 1).collect();
            for g in &reused {
                for i in g {
                    flagged.insert(i.id.clone());
                }
            }
            let checked = count(logins.len());
            let clean = checked.saturating_sub(count(flagged.len()));
            let score = (clean * 100)
                .checked_div(checked)
                .map_or(100, |n| u8::try_from(n).unwrap_or(100));
            Ok(HealthReport {
                score,
                checked,
                weak,
                reused,
                old,
                no_second_factor: no_2fa,
                compromised: None,
            })
        })
    }
}

impl Templates for FakeClient {
    fn list(&self) -> ApiFuture<'_, Vec<Template>> {
        self.op(|_| Ok(templates::all()))
    }
}

fn check_settings(s: &Settings) -> ClientResult<()> {
    if !(60..=604_800).contains(&s.lock_timeout_secs) {
        return Err(ClientError::invalid(
            "lockTimeoutSecs",
            InvalidReason::OutOfRange,
        ));
    }
    if s.clipboard_clear_secs != 0 && !(5..=600).contains(&s.clipboard_clear_secs) {
        return Err(ClientError::invalid(
            "clipboardClearSecs",
            InvalidReason::OutOfRange,
        ));
    }
    for group in &s.equivalent_domains {
        if group.len() < 2
            || group
                .iter()
                .any(|d| d.is_empty() || *d != d.to_ascii_lowercase() || !d.contains('.'))
        {
            return Err(ClientError::invalid(
                "equivalentDomains",
                InvalidReason::Malformed,
            ));
        }
    }
    if s.never_save_hosts
        .iter()
        .any(|h| h.is_empty() || *h != h.to_ascii_lowercase())
    {
        return Err(ClientError::invalid(
            "neverSaveHosts",
            InvalidReason::Malformed,
        ));
    }
    // `spec/protocol.md` §9.3: 1–8 values `https://host[:port]`, no path.
    let endpoint_ok = |u: &String| {
        Origin::parse(u).is_ok_and(|o| o.is_https() && o.to_url() == u.trim_end_matches('/'))
    };
    if s.server_urls.is_empty() || s.server_urls.len() > 8 || !s.server_urls.iter().all(endpoint_ok)
    {
        return Err(ClientError::invalid("serverUrls", InvalidReason::Malformed));
    }
    Ok(())
}

impl SettingsApi for FakeClient {
    fn get(&self) -> ApiFuture<'_, Settings> {
        self.op(|s| {
            s.need_unlocked()?;
            Ok(s.settings.clone())
        })
    }

    fn set(&self, settings: Settings) -> ApiFuture<'_, Settings> {
        self.op(move |s| {
            s.need_unlocked()?;
            check_settings(&settings)?;
            s.settings = settings;
            Ok(s.settings.clone())
        })
    }
}
