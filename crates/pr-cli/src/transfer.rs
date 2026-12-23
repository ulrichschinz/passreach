// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `import` and `export` (ADR 0745). Both go through the client's `Transfer`
//! API, so the same code that serves the extension maps, compares and
//! stores the entries; the CLI adds the sources only it reads (KeePass XML,
//! CSV with a column mapping) and the Bitwarden export.

use pr_client::{
    AccessProof, ClientError, ExportFormat, ExportRequest, ImportChoice, ImportFormat,
    ImportRequest, SecretBytes, SecretString,
};
use pr_import::passreach::{self, Export};
use pr_import::{ImportError, Records, bitwarden, csv, keepass};
use zeroize::Zeroizing;

use crate::args::Args;
use crate::cmd::{
    Ctx, R, api, client_err, ensure_unlocked, io_err, password, unlock_for_proof, write_new_private,
};
use crate::exec::block_on;
use crate::term;

macro_rules! say {
    ($ctx:expr, $($arg:tt)*) => {
        { let _ = writeln!($ctx.out, $($arg)*); }
    };
}

const IMPORT_USAGE: &str = "usage: passreach import --bitwarden <file> | --csv <file> [--map title=..,username=..,password=..,url=..] | --keepass <file> | --passreach <file>  [--include-duplicates]";
const EXPORT_USAGE: &str = "usage: passreach export --out <file> [--format passreach|bitwarden]";

fn text(e: ImportError) -> String {
    e.to_string()
}

/// A random password for a file that exists in memory only.
fn one_time_password() -> R<SecretString> {
    let mut raw = Zeroizing::new([0u8; 32]);
    pr_crypto::random_bytes(raw.as_mut_slice()).map_err(|e| e.to_string())?;
    let hex: Zeroizing<String> = Zeroizing::new(raw.iter().map(|b| format!("{b:02x}")).collect());
    Ok(SecretString::from(hex.as_str()))
}

/// Entries of a source the client has no format for, handed over as an
/// encrypted export in memory: the only form that carries every field.
fn as_request(records: Records) -> R<(ImportRequest, Vec<String>)> {
    let notes = records.notes.into_iter().map(|n| n.text).collect();
    let export = Export {
        items: records.entries.into_iter().map(|e| e.item).collect(),
        omitted: Vec::new(),
    };
    let password = one_time_password()?;
    let file = passreach::seal(
        &export,
        password.expose().as_bytes(),
        &pr_crypto::KdfParams::PIN,
    )
    .map_err(text)?;
    let request = ImportRequest {
        content: SecretBytes::from(file),
        format: Some(ImportFormat::PassReachEncrypted),
        password: Some(password),
    };
    Ok((request, notes))
}

/// `import --bitwarden <file> | --csv <file> [--map spec] | --keepass <file>
/// | --passreach <file>`: Bitwarden JSON export (plain or password-protected,
/// ADR 0684), CSV (Bitwarden, Chrome/Edge, Firefox or generic with a column
/// mapping), KeePass 2.x XML or an encrypted PassReach export. Entries the
/// vault already has are left out unless `--include-duplicates` is given.
/// Prints a report of everything that was not taken over as it was.
pub fn import(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(
        &["include-duplicates"],
        &["bitwarden", "passreach", "csv", "keepass", "map"],
    )?;
    let mut sources = ["bitwarden", "passreach", "csv", "keepass"]
        .into_iter()
        .filter_map(|k| args.value(k).map(|path| (k, path)));
    let (Some((source, path)), None) = (sources.next(), sources.next()) else {
        return Err(IMPORT_USAGE.to_owned());
    };
    if args.value("map").is_some() && source != "csv" {
        return Err("--map applies to --csv only".to_owned());
    }
    let bytes = Zeroizing::new(std::fs::read(path).map_err(io_err)?);
    // Read the file here first where that is cheap: its error says what is
    // wrong with it, and nothing is asked for a file that cannot be read.
    let plain = |format| ImportRequest {
        content: SecretBytes::from(bytes.to_vec()),
        format: Some(format),
        password: None,
    };
    let mut notes = Vec::new();
    let mut clear_text = true;
    let request = match source {
        "bitwarden" => match bitwarden::import(&bytes, None) {
            Ok(_) => plain(ImportFormat::BitwardenJson),
            Err(ImportError::PasswordRequired) => {
                clear_text = false;
                ImportRequest {
                    password: Some(password("Bitwarden export password: ")?),
                    ..plain(ImportFormat::BitwardenEncryptedJson)
                }
            }
            Err(e) => return Err(text(e)),
        },
        "passreach" => {
            passreach::parse_file(&bytes).map_err(text)?;
            clear_text = false;
            ImportRequest {
                password: Some(password("Export password: ")?),
                ..plain(ImportFormat::PassReachEncrypted)
            }
        }
        "csv" => {
            if let Some(spec) = args.value("map") {
                let map = csv::ColumnMap::parse(spec).map_err(text)?;
                let read = csv::import_generic(&bytes, &map).map_err(text)?;
                let (request, more) = as_request(Records::from(read))?;
                notes = more;
                request
            } else {
                csv::import(&bytes).map_err(text)?;
                plain(match csv::detect(&bytes) {
                    Some(csv::Dialect::Bitwarden) => ImportFormat::BitwardenCsv,
                    _ => ImportFormat::BrowserCsv,
                })
            }
        }
        _ => {
            let read = keepass::import(&bytes).map_err(text)?;
            let (request, more) = as_request(Records::from(read))?;
            notes = more;
            request
        }
    };
    ensure_unlocked(ctx)?;
    run_import(ctx, request, notes, args.flag("include-duplicates"))?;
    if clear_text {
        say!(
            ctx,
            "The source file holds your passwords in clear text: delete it securely now."
        );
    }
    Ok(())
}

/// Plans and applies the import and prints the report; `notes` are lines
/// the source's own reader already has.
pub(crate) fn run_import(
    ctx: &mut Ctx<'_>,
    request: ImportRequest,
    mut notes: Vec<String>,
    include_duplicates: bool,
) -> R<()> {
    let transfer = ctx.client.transfer();
    let plan = block_on(transfer.plan_import(request)).map_err(|e| match e {
        ClientError::WrongFilePassword => text(ImportError::WrongPasswordOrTampered),
        e => client_err(&e),
    })?;
    let total = plan.entries.len();
    let report = api(transfer.apply_import(plan.id, ImportChoice { include_duplicates }))?;
    notes.extend(report.skipped.into_iter().map(|s| s.reason));
    say!(ctx, "Imported {} of {total} item(s).", report.imported);
    if report.duplicates_skipped > 0 {
        say!(
            ctx,
            "{} already in the vault, not imported again (--include-duplicates imports them anyway).",
            report.duplicates_skipped
        );
    }
    if !notes.is_empty() {
        say!(ctx, "Not imported or changed ({}):", notes.len());
        for line in &notes {
            say!(ctx, "  - {line}");
        }
    }
    Ok(())
}

/// `export --out <file>`: all items with history, passkeys and trash, sealed
/// with an export password as PRX1 (ADR 0685, SCR-09), or as a
/// password-protected Bitwarden JSON. The file is created new (never
/// overwritten) and readable only by the owner. Asks for the master
/// password even if the vault is unlocked.
pub fn export(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["out", "format"])?;
    let path = args.value("out").ok_or(EXPORT_USAGE)?;
    let bitwarden = match args.value("format") {
        None | Some("passreach" | "prx1") => false,
        Some("bitwarden") => true,
        Some(other) => {
            return Err(format!(
                "usage: unknown export format \"{other}\" (passreach or bitwarden)"
            ));
        }
    };
    if std::path::Path::new(path).exists() {
        return Err(format!("{path} exists; choose a new file name"));
    }
    let master = unlock_for_proof(ctx)?;
    let pw =
        term::read_new_secret("Export password: ", "Export password again: ").map_err(io_err)?;
    run_export(ctx, path, bitwarden, master, &pw)
}

/// Exports, reads the file back before it is written, and says what is in
/// it and what is not.
pub(crate) fn run_export(
    ctx: &mut Ctx<'_>,
    path: &str,
    bitwarden: bool,
    master: SecretString,
    pw: &SecretString,
) -> R<()> {
    if pw.expose().chars().count() < 8 {
        return Err("the export password needs at least 8 characters".to_owned());
    }
    // For Bitwarden the client's export stays in memory.
    let seal_with = if bitwarden {
        one_time_password()?
    } else {
        pw.clone()
    };
    let file = api(ctx.client.transfer().export(ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: AccessProof::Password(master),
        export_password: Some(seal_with.clone()),
    }))?;
    let export = passreach::open(file.content.expose(), seal_with.expose().as_bytes())
        .map_err(|e| format!("the export could not be read back, no file was written: {e}"))?;
    let (count, left_out) = if bitwarden {
        let (json, mut left_out) = bitwarden::export_json(&export.items).map_err(text)?;
        left_out.extend(export.omitted.iter().cloned());
        let sealed = bitwarden::seal_protected(json.as_bytes(), pw.expose()).map_err(text)?;
        write_new_private(path, sealed.as_bytes()).map_err(io_err)?;
        let count = export
            .items
            .iter()
            .filter(|i| i.trashed_at.is_none())
            .count();
        say!(
            ctx,
            "Exported {count} item(s) to {path} (Bitwarden JSON, password-protected)."
        );
        say!(
            ctx,
            "  Import it in Bitwarden: Tools > Import data > Bitwarden (json), with the export password."
        );
        (count, left_out)
    } else {
        write_new_private(path, file.content.expose()).map_err(io_err)?;
        let count = export.items.len();
        say!(ctx, "Exported {count} item(s) to {path} (encrypted, PRX1).");
        (count, export.left_out())
    };
    if !bitwarden && count > 0 {
        let sum =
            |f: fn(&passreach::ExportItem) -> usize| export.items.iter().map(f).sum::<usize>();
        say!(
            ctx,
            "  includes {} in the archive, {} in the trash, {} old password(s), {} passkey(s)",
            sum(|i| usize::from(i.archived && i.trashed_at.is_none())),
            sum(|i| usize::from(i.trashed_at.is_some())),
            sum(|i| i.password_history.len()),
            sum(|i| i.passkeys.len())
        );
    }
    if !left_out.is_empty() {
        say!(ctx, "Not in the file ({}):", left_out.len());
        for line in &left_out {
            say!(ctx, "  - {line}");
        }
    }
    say!(
        ctx,
        "Keep the export password safe: without it the file cannot be opened."
    );
    Ok(())
}
