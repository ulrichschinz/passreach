// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! PassReach local administration tool for the server (card A-01, cut
//! down for the alpha).
//!
//! ```text
//! passreach-admin --data DIR invite create [--for NAME] [--expires-days N] [--url URL] [--seed-key FILE]
//! passreach-admin --data DIR invite list
//! passreach-admin --data DIR invite revoke ID
//! passreach-admin --data DIR accounts list
//! passreach-admin --data DIR accounts quota ID MIB
//! passreach-admin --data DIR accounts delete ID --yes
//! passreach-admin --data DIR accounts export ID --key KEYFILE --out FILE [--seed-key FILE]
//! passreach-admin --data DIR accounts reopen ID|all --yes
//! passreach-admin --data DIR server info [--seed-key FILE]
//! passreach-admin --data DIR backup --key KEYFILE --out FILE [--seed-key FILE]
//! passreach-admin --data DIR doctor [--seed-key FILE] [--backups DIR] [--upstream ADDR] [--no-tailscale]
//! ```
//!
//! It works on the data directory of `passreachd` directly. Reading
//! commands open the database read-only and may run beside the server;
//! changing commands (`invite create`, `invite revoke`) take the data
//! directory lock and refuse while `passreachd` runs, because the server
//! would overwrite their change with its in-memory state. No command
//! prints a secret except the new invitation token, once.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use pr_mock_server::domain::{Ctx, Domain, Settings};
use pr_mock_server::util::{ExternalRng, Rng, hex};
use pr_server::{backup, invite_link, lock, seedwrap, store};

mod doctor;

const USAGE: &str = "usage: passreach-admin --data DIR COMMAND [OPTIONS]

commands:
  invite create [--for NAME] [--expires-days N] [--url URL] [--seed-key FILE]
                     new invitation (for one person); prints token and link once
  invite list        invitations (id, expiry, state, for, used by), no tokens
  invite revoke ID   removes an unused invitation (id prefix, >= 4 digits)
  accounts list      accounts (id, created, devices, vaults, for), no secrets
  accounts quota ID MIB
                     sets an account's storage quota in MiB
  accounts delete ID --yes
                     deletes an account and all its stored data
  accounts export ID --key KEYFILE --out FILE [--seed-key FILE]
                     encrypted one-account copy of the server, for migration
  accounts reopen ID|all --yes
                     lets an account write again after a restore, without
                     waiting for its devices
  server info [--seed-key FILE]
                     server id, version, database schema version
  backup --key KEYFILE --out FILE [--seed-key FILE]
                     encrypted backup, as `passreachd backup`
  doctor [--seed-key FILE] [--backups DIR] [--upstream ADDR] [--no-tailscale]
                     checks permissions, database, server key, backups,
                     disk space, passreachd and tailscale serve
  version            version of this tool

`passreach-admin COMMAND --help` explains one command. Changing commands
refuse while passreachd runs on DIR.";

/// Name and version of this binary, as shown to the user.
fn banner() -> String {
    format!("passreach-admin {}", env!("CARGO_PKG_VERSION"))
}

/// `--help` text of one command.
fn help(cmd: &[&str]) -> &'static str {
    match cmd {
        ["invite", "create", ..] => {
            "usage: passreach-admin --data DIR invite create [--for NAME] [--expires-days N] \
             [--url URL] [--seed-key FILE]\n\n\
             Registers a new invitation and prints its token and the link clients take\n\
             (passreach:invite?...). The token is shown only now. Each invitation creates\n\
             one account; --for notes whom it is for (shown by invite list and accounts\n\
             list, never sent to clients, at most 64 characters). It expires after 7\n\
             days, or --expires-days (1 to 3650). --url is the server's\n\
             base URL in the link (default http://127.0.0.1:8787). --seed-key is needed\n\
             if the server key is stored wrapped. Refuses while passreachd runs."
        }
        ["invite", "list", ..] => {
            "usage: passreach-admin --data DIR invite list\n\n\
             Lists the invitations: id (from the token's hash), expiry, state and the\n\
             account that used it. Tokens are never shown."
        }
        ["invite", "revoke", ..] => {
            "usage: passreach-admin --data DIR invite revoke ID\n\n\
             Removes an unused invitation. ID is its id or a prefix of at least 4 hex\n\
             digits. Used invitations stay (they answer repeated registrations).\n\
             Refuses while passreachd runs."
        }
        ["invite", ..] => "usage: passreach-admin --data DIR invite create|list|revoke ...",
        ["accounts", "delete", ..] => {
            "usage: passreach-admin --data DIR accounts delete ID --yes\n\n\
             Deletes the account ID (or a prefix of at least 4 hex digits) with its\n\
             chain, envelopes, devices, vaults, records, attachments, sessions and\n\
             audit events, and the invitation that created it, and rewrites the\n\
             database file without them. Older backups still hold the account.\n\
             Cannot be undone (except from a backup); without --yes\n\
             it only shows what would be deleted. Refuses while passreachd runs."
        }
        ["accounts", "quota", ..] => {
            "usage: passreach-admin --data DIR accounts quota ID MIB\n\n\
             Sets the storage quota of the account ID (or a prefix of at least 4 hex\n\
             digits) to MIB mebibytes (1 to 1048576). Commits and attachments beyond\n\
             it are refused with QuotaExceeded; nothing stored is removed.\n\
             Refuses while passreachd runs."
        }
        ["accounts", "export", ..] => {
            "usage: passreach-admin --data DIR accounts export ID --key KEYFILE --out FILE \
             [--seed-key FILE]\n\n\
             Writes an encrypted copy of this server that holds only the account ID\n\
             (same server identity, its vaults and attachments), in the backup format.\n\
             `passreachd restore --from FILE --key KEYFILE --data NEWDIR` turns it into\n\
             a server of its own; the account's devices keep working once their server\n\
             URL points there. The content stays end-to-end encrypted; the file is\n\
             additionally sealed with KEYFILE (create it with `passreachd backup-key`).\n\
             Works while the server runs."
        }
        ["accounts", "reopen", ..] => {
            "usage: passreach-admin --data DIR accounts reopen ID|all --yes\n\n\
             After `passreachd restore` an account takes no new changes until its devices\n\
             have connected, uploaded what the backup lacks, and somebody has confirmed\n\
             on one of them that none is missing. This ends that phase from here, for the\n\
             account ID (or a prefix of at least 4 hex digits) or for all accounts: use\n\
             it if no device can confirm, or for a trial copy of the server. Without --yes\n\
             it changes nothing and shows when the backup was made and which devices the\n\
             server knows. A device that was added after the backup is not among them:\n\
             unlock it first. A device that connects later refuses the server until its\n\
             user has brought its changes over (Check connection, or\n\
             `passreach after-restore bring-over`).\n\
             Refuses while passreachd runs."
        }
        ["accounts", ..] => {
            "usage: passreach-admin --data DIR accounts list|quota|delete|export|reopen ...\n\n\
             accounts list shows the accounts: id, created (as the client stated it),\n\
             devices (active/all), vaults, quota, state (open, or restoring since a\n\
             date: see `accounts reopen`) and whom the invitation was for. No keys,\n\
             envelopes or verifiers."
        }
        ["server", ..] => {
            "usage: passreach-admin --data DIR server info [--seed-key FILE]\n\n\
             Shows the server id, the version of this tool, the database schema\n\
             version and the number of accounts and invitations."
        }
        ["backup", ..] => {
            "usage: passreach-admin --data DIR backup --key KEYFILE --out FILE [--seed-key FILE]\n\n\
             Writes an encrypted, consistent backup of DIR to FILE (same format as\n\
             `passreachd backup`, ADR 0688); works while the server runs. Create the\n\
             key with `passreachd backup-key --out KEYFILE`."
        }
        ["doctor", ..] => {
            "usage: passreach-admin --data DIR doctor [--seed-key FILE] [--backups DIR] \
             [--upstream ADDR] [--no-tailscale]\n\n\
             Checks the server and names a fix for every problem: permissions of the\n\
             data directory and database, SQLite integrity, schema version, stored\n\
             state, server key (wrapped? does --seed-key open it?), age of the newest\n\
             backup in --backups (default /var/backups/passreach), free disk space,\n\
             whether passreachd listens on --upstream (default 127.0.0.1:8787) and\n\
             whether `tailscale serve` forwards to it. Read-only; runs beside the\n\
             server. Exit status 1 if a check fails (warnings do not count)."
        }
        _ => USAGE,
    }
}

/// A parsed command line: words and `--option value` pairs.
#[derive(Debug, Default)]
struct Cli {
    words: Vec<String>,
    opts: BTreeMap<String, String>,
    help: bool,
    no_tailscale: bool,
    yes: bool,
}

const VALUE_OPTS: &[&str] = &[
    "--data",
    "--expires-days",
    "--url",
    "--seed-key",
    "--key",
    "--out",
    "--backups",
    "--upstream",
    "--for",
];

fn parse(args: &[String]) -> Result<Cli, String> {
    let mut cli = Cli::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "-h" || a == "--help" {
            cli.help = true;
        } else if a == "--yes" {
            cli.yes = true;
        } else if a == "--no-tailscale" {
            cli.no_tailscale = true;
        } else if VALUE_OPTS.contains(&a.as_str()) {
            let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
            if cli.opts.insert(a.clone(), v.clone()).is_some() {
                return Err(format!("{a} given twice"));
            }
        } else if a.starts_with('-') {
            return Err(format!("unknown option {a}\n{USAGE}"));
        } else {
            cli.words.push(a.clone());
        }
    }
    Ok(cli)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `YYYY-MM-DD HH:MM:SSZ` of a unix time (UTC).
fn utc(t: u64) -> String {
    let days = i64::try_from(t / 86_400).unwrap_or(i64::MAX / 2);
    let secs = t % 86_400;
    // Civil date from days (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

fn db_path(data: &Path) -> Result<PathBuf, String> {
    let p = data.join(backup::DB_NAME);
    if p.is_file() {
        Ok(p)
    } else {
        Err(format!("{}: no passreachd database", p.display()))
    }
}

fn read_only(data: &Path) -> Result<rusqlite::Connection, String> {
    let conn = rusqlite::Connection::open_with_flags(
        db_path(data)?,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("sqlite: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(|e| format!("sqlite: {e}"))?;
    Ok(conn)
}

/// A restored database that was not started since: its accounts as the
/// server will have them.
fn begin_if_marked(data: &Path, d: &mut Domain) -> Result<(), String> {
    let conn = read_only(data)?;
    if store::is_marked_restored(&conn)? {
        d.begin_restoring(unix_now(), store::backup_time(&conn)?);
    }
    Ok(())
}

/// A name a client chose, without control characters.
fn printable(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The stored snapshot, read-only (may run beside the server).
fn read_snapshot(data: &Path) -> Result<Option<Vec<u8>>, String> {
    let conn = read_only(data)?;
    match conn.query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| r.get(0)) {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(format!("sqlite: {e}")),
    }
}

/// A domain holding the stored state, or an empty one (with a fresh,
/// random pepper) if the server has not stored any yet.
fn domain(snapshot: Option<&[u8]>) -> Result<Domain, String> {
    let rng = Rng::external(ExternalRng(Arc::new(|out: &mut [u8]| {
        if pr_crypto::random_bytes(out).is_err() {
            // Never continue with predictable values.
            complain("the OS random generator failed; stopping");
            std::process::abort();
        }
    })));
    let c = pr_mock_server::Config::default();
    let settings = Settings {
        limits: c.limits.clone(),
        quota_bytes: c.quota_bytes,
        pairing_per_hour: c.pairing_per_hour,
    };
    let mut d = Domain::new(settings, rng);
    if let Some(s) = snapshot {
        d.load_snapshot(s).ok_or_else(|| {
            "the stored server state is malformed or newer than this tool".to_owned()
        })?;
    }
    Ok(d)
}

fn seed_key(cli: &Cli) -> Result<Option<pr_crypto::SymmetricKey>, String> {
    seedwrap::key_path(cli.opts.get("--seed-key").map(PathBuf::from))
        .map(|p| seedwrap::read_key(&p))
        .transpose()
}

/// Runs a change on the stored state under the data directory lock.
fn change<T>(data: &Path, f: impl FnOnce(&mut Domain) -> Result<T, String>) -> Result<T, String> {
    db_path(data)?;
    let _lock = lock::acquire(data)?;
    let db = store::Store::open(data)?;
    let mut d = domain(db.load_snapshot()?.as_deref())?;
    let out = f(&mut d)?;
    db.save_snapshot(&d.to_snapshot())?;
    Ok(out)
}

fn opt_path(cli: &Cli, k: &str) -> Result<PathBuf, String> {
    cli.opts
        .get(k)
        .map(PathBuf::from)
        .ok_or_else(|| format!("{k} is required"))
}

/// Runs one command; returns what it prints.
fn run(cli: &Cli) -> Result<String, String> {
    let words: Vec<&str> = cli.words.iter().map(String::as_str).collect();
    if cli.help || words.is_empty() {
        return Ok(help(&words).to_owned());
    }
    if words == ["version"] {
        return Ok(banner());
    }
    let data = opt_path(cli, "--data")?;
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    match words.as_slice() {
        ["invite", "create"] => {
            let days: u64 = match cli.opts.get("--expires-days") {
                None => 7,
                Some(v) => v
                    .parse()
                    .ok()
                    .filter(|d| (1..=3650).contains(d))
                    .ok_or("--expires-days: a number of days from 1 to 3650")?,
            };
            let expires = unix_now() + days * 86_400;
            let url = cli
                .opts
                .get("--url")
                .cloned()
                .unwrap_or_else(|| "http://127.0.0.1:8787".to_owned());
            // The link pins the server id: find it before changing anything.
            let server_id = backup::server_id_of(&db_path(&data)?, seed_key(cli)?.as_ref())?;
            let note = cli
                .opts
                .get("--for")
                .map(|n| pr_mock_server::domain::check_note(n))
                .transpose()?;
            let mut token = zeroize::Zeroizing::new([0u8; 32]);
            pr_crypto::random_bytes(&mut token[..]).map_err(|e| format!("random: {e:?}"))?;
            change(&data, |d| {
                d.add_invite_for(Some(*token), Some(expires), note.clone());
                Ok(())
            })?;
            line(format!(
                "id         {}",
                pr_mock_server::domain::invite_id(&token)
            ));
            if let Some(n) = &note {
                line(format!("for        {n}"));
            }
            line(format!("expires    {}", utc(expires)));
            line(format!("invite     {}", hex(&token[..])));
            line(format!(
                "link       {}",
                invite_link(&url, &server_id, &token)
            ));
            line("The token is shown only now; send the link to the new user.".to_owned());
        }
        ["invite", "list"] => {
            let d = domain(read_snapshot(&data)?.as_deref())?;
            let now = unix_now();
            line(format!(
                "{:<12}  {:<20}  {:<7}  {:<20}  used by",
                "id", "expires", "state", "for"
            ));
            for i in d.invite_infos() {
                let state = match (i.consumed_by, i.expires) {
                    (Some(_), _) => "used",
                    (None, Some(e)) if now > e => "expired",
                    _ => "open",
                };
                line(format!(
                    "{:<12}  {:<20}  {:<7}  {:<20}  {}",
                    i.id,
                    i.expires.map_or_else(|| "never".to_owned(), utc),
                    state,
                    i.note.as_deref().unwrap_or("-"),
                    i.consumed_by.map_or_else(|| "-".to_owned(), |a| hex(&a))
                ));
            }
        }
        ["invite", "revoke", id] => {
            let gone = change(&data, |d| d.revoke_invite(id))?;
            line(format!("revoked    {gone}"));
        }
        ["accounts", "list"] => {
            let mut d = domain(read_snapshot(&data)?.as_deref())?;
            begin_if_marked(&data, &mut d)?;
            line(format!(
                "{:<32}  {:<20}  {:<7}  {:<6}  {:<9}  {:<20}  for",
                "account", "created", "devices", "vaults", "quota", "state"
            ));
            for a in d.account_infos() {
                line(format!(
                    "{:<32}  {:<20}  {:<7}  {:<6}  {:<9}  {:<20}  {}",
                    hex(&a.id),
                    a.created_at.map_or_else(|| "-".to_owned(), utc),
                    format!("{}/{}", a.active_devices, a.devices),
                    a.vaults,
                    format!("{} MiB", a.quota / (1024 * 1024)),
                    a.restoring.map_or_else(
                        || "open".to_owned(),
                        |t| format!("restoring {}", utc(t).split(' ').next().unwrap_or("-"))
                    ),
                    a.note.as_deref().unwrap_or("-")
                ));
            }
        }
        ["accounts", "quota", id, mib] => {
            let mib: u64 = mib
                .parse()
                .ok()
                .filter(|m| (1..=1_048_576).contains(m))
                .ok_or("quota: a number of MiB from 1 to 1048576")?;
            let acc = change(&data, |d| {
                let acc = d.find_account(id)?;
                d.set_quota(&acc, mib * 1024 * 1024)
                    .map_err(|_| format!("no account {id}"))?;
                Ok(acc)
            })?;
            line(format!("account    {}", hex(&acc)));
            line(format!("quota      {mib} MiB"));
        }
        ["accounts", "reopen", id] => {
            let reopen = |d: &mut Domain| {
                let ids: Vec<[u8; 16]> = if *id == "all" {
                    d.account_infos().iter().map(|a| a.id).collect()
                } else {
                    vec![d.find_account(id)?]
                };
                let ctx = Ctx {
                    now: unix_now(),
                    source: None,
                };
                let mut gone = Vec::new();
                for acc in ids {
                    if d.end_restoring(&acc, &ctx)? {
                        gone.push(acc);
                    }
                }
                Ok(gone)
            };
            let mut infos = Vec::new();
            let (word, gone) = if cli.yes {
                ("reopened", change(&data, reopen)?)
            } else {
                let mut d = domain(read_snapshot(&data)?.as_deref())?;
                begin_if_marked(&data, &mut d)?;
                infos = d.account_infos();
                ("restoring", reopen(&mut d)?)
            };
            for acc in &gone {
                line(format!("{word:<10} {}", hex(acc)));
                for a in infos.iter().filter(|a| a.id == *acc) {
                    line(format!(
                        "  backup   {}",
                        a.backup_at
                            .map_or_else(|| "made at an unknown time".to_owned(), utc)
                    ));
                    for (name, seen, missing) in &a.active {
                        line(format!(
                            "  device   {} (last seen {}): {}",
                            printable(name),
                            seen.map_or_else(|| "never".to_owned(), utc),
                            if *missing {
                                "STILL MISSING"
                            } else {
                                "has connected"
                            }
                        ));
                    }
                }
            }
            if gone.is_empty() {
                line("No such account waits for its devices.".to_owned());
            } else if !cli.yes {
                line(
                    "These are the devices the server knows from the backup. Was a device added\n\
                     after the backup was made? It is not in this list. Unlock it first, and every\n\
                     device that is still missing, or their changes since the backup have to be\n\
                     brought over by hand.\n\
                     Nothing changed. Repeat with --yes to let the account write again."
                        .to_owned(),
                );
            }
        }
        ["accounts", "delete", id] => {
            db_path(&data)?;
            if !cli.yes {
                let d = domain(read_snapshot(&data)?.as_deref())?;
                let acc = d.find_account(id)?;
                let info = d
                    .account_infos()
                    .into_iter()
                    .find(|a| a.id == acc)
                    .ok_or("account vanished")?;
                line(format!("account    {}", hex(&acc)));
                line(format!("devices    {}", info.devices));
                line(format!("vaults     {}", info.vaults));
                line(format!(
                    "for        {}",
                    info.note.as_deref().unwrap_or("-")
                ));
                line(
                    "Nothing deleted. Repeat with --yes to delete this account and all its data."
                        .to_owned(),
                );
                return Ok(out);
            }
            let _lock = lock::acquire(&data)?;
            let db = store::Store::open(&data)?;
            let mut d = domain(db.load_snapshot()?.as_deref())?;
            let acc = d.find_account(id)?;
            let gone = d.delete_account(&acc)?;
            let blobs = db.delete_account(&acc, &d.to_snapshot())?;
            line(format!("deleted    {}", hex(&gone.account)));
            line(format!("devices    {}", gone.devices));
            line(format!("vaults     {}", gone.vaults));
            line(format!("blobs      {blobs}"));
            line(format!("sessions   {}", gone.transient));
            if let Err(e) = db.compact() {
                line(format!(
                    "warning    the database file was not rewritten and may still hold \
                     deleted data: {e}"
                ));
            }
            if !store::copies(&data).is_empty() {
                line(format!(
                    "note       a copy from before the last migration ({}) still holds it; \
                     passreachd deletes that after {} days",
                    store::copy_name(),
                    store::COPY_KEEP.as_secs() / 86_400
                ));
            }
        }
        ["accounts", "export", id] => {
            let key = backup::read_key(&opt_path(cli, "--key")?)?;
            let out_file = opt_path(cli, "--out")?;
            if out_file.exists() {
                return Err(format!("{} exists; not overwritten", out_file.display()));
            }
            let d = domain(read_snapshot(&data)?.as_deref())?;
            let acc = d.find_account(id)?;
            let one = d.only_account(&acc)?;
            // A scratch server directory beside the live database (same
            // protection), removed again whatever happens.
            let _lock = lock::acquire_backup(&data)?;
            backup::remove_scratch(&data);
            let tmp = data.join(format!("{}{}", backup::SCRATCH[1], std::process::id()));
            let res = (|| {
                let blobs = {
                    let src = store::Store::open_read_only(&data)?;
                    let dst = store::Store::open(&tmp)?;
                    dst.save_snapshot(&one.to_snapshot())?;
                    src.copy_account_to(&dst, &acc)?
                };
                let sid = backup::backup(&tmp, &key, &out_file, seed_key(cli)?.as_ref())?;
                Ok::<_, String>((blobs, sid))
            })();
            let _ = std::fs::remove_dir_all(&tmp);
            let (blobs, sid) = res?;
            line(format!("export     {}", out_file.display()));
            line(format!("account    {}", hex(&acc)));
            line(format!("blobs      {blobs}"));
            line(format!("server_id  {}", hex(&sid)));
            line(
                "Restore it with `passreachd restore --from FILE --key KEYFILE --data NEWDIR`."
                    .to_owned(),
            );
        }
        ["server", "info"] => {
            let schema: i32 = read_only(&data)?
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .map_err(|e| format!("sqlite: {e}"))?;
            let d = domain(read_snapshot(&data)?.as_deref())?;
            let id = backup::server_id_of(&db_path(&data)?, seed_key(cli)?.as_ref())?;
            line(format!("server_id  {}", hex(&id)));
            line(format!("version    {}", env!("CARGO_PKG_VERSION")));
            line(format!(
                "schema     {schema} (this tool: {})",
                store::SCHEMA_VERSION
            ));
            line(format!("accounts   {}", d.account_infos().len()));
            line(format!("invites    {}", d.invite_infos().len()));
        }
        ["backup"] => {
            let key = backup::read_key(&opt_path(cli, "--key")?)?;
            let out_file = opt_path(cli, "--out")?;
            let id = backup::backup(&data, &key, &out_file, seed_key(cli)?.as_ref())?;
            line(format!("backup     {}", out_file.display()));
            line(format!("server_id  {}", hex(&id)));
        }
        ["doctor"] => {
            let checks = doctor::run(&doctor::Options {
                data: data.clone(),
                seed_key: cli.opts.get("--seed-key").map(PathBuf::from),
                backups: cli.opts.get("--backups").map(PathBuf::from),
                upstream: cli
                    .opts
                    .get("--upstream")
                    .cloned()
                    .unwrap_or_else(|| "127.0.0.1:8787".to_owned()),
                tailscale: !cli.no_tailscale,
            });
            let (text, fails) = doctor::render(&checks);
            if fails > 0 {
                return Err(format!("doctor\n{text}"));
            }
            line(text);
        }
        _ => return Err(format!("unknown command {}\n{USAGE}", words.join(" "))),
    }
    Ok(out)
}

/// A line on standard error. `eprintln!` would panic, and so abort, if nobody
/// reads it any more (ADR 0825).
fn complain(text: &str) {
    let _ = writeln!(std::io::stderr(), "passreach-admin: {text}");
}

/// Prints a result and ends with `code`, or with a failure if the text could
/// not be written. A reader that has gone wanted no more: no failure.
fn show(text: &str, code: ExitCode) -> ExitCode {
    let end = if text.ends_with('\n') { "" } else { "\n" };
    let mut out = std::io::stdout();
    match write!(out, "{text}{end}").and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            complain(&format!(
                "the command was carried out, but its output is not complete: {e}"
            ));
            ExitCode::FAILURE
        }
        _ => code,
    }
}

/// No core files of this process, whatever the limits are: its memory holds
/// keys (ADR 0825).
fn no_core_files() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = Rlimit {
        current: Some(0),
        maximum: getrlimit(Resource::Core).maximum,
    };
    let _ = setrlimit(Resource::Core, limit);
    // The limit does not hold for a handler such as systemd-coredump.
    #[cfg(target_os = "linux")]
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
}

fn main() -> ExitCode {
    no_core_files();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args).and_then(|cli| run(&cli)) {
        Ok(out) => show(&out, ExitCode::SUCCESS),
        // A doctor report with failures: the report on stdout, status 1.
        Err(e) if e.starts_with("doctor\n") => show(&e["doctor\n".len()..], ExitCode::FAILURE),
        Err(e) => {
            complain(&e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
