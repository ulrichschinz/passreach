// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! L-02: the commands that close the gap to the extension (restore,
//! archive, favourites, duplicate, tags, history, empty trash), `--json`
//! output for scripting, `config`, shell completions, the man page and the
//! exit codes.

use std::path::{Path, PathBuf};

use pr_client::{Device, FieldValue, ItemId, ItemSummary, ItemView, ListView, LockState};
use serde_json::{Value, json};

use crate::args::Args;
use crate::cmd::{self, Ctx, R, api, ensure_unlocked, resolve};
use crate::exec::block_on;

macro_rules! say {
    ($ctx:expr, $($arg:tt)*) => {
        let _ = writeln!($ctx.out, $($arg)*);
    };
}

// --- exit codes ----------------------------------------------------------------

/// Exit codes (documented in `passreach help` and the handbook).
pub mod exit {
    // 0 is success (`ExitCode::SUCCESS`).
    /// Any other error (server, store, I/O).
    pub const ERROR: u8 = 1;
    /// Wrong usage: unknown command or option, missing argument.
    pub const USAGE: u8 = 2;
    /// The vault is locked, there is no account, or the password was wrong.
    pub const LOCKED: u8 = 3;
    /// No item (or device) matches, or the match is ambiguous.
    pub const NOT_FOUND: u8 = 4;
    /// The user cancelled (answered no).
    pub const CANCELLED: u8 = 5;
}

/// The exit code for an error text.
pub fn exit_code(err: &str) -> u8 {
    let e = err.to_ascii_lowercase();
    if e.starts_with("usage:")
        || e.starts_with("unknown command")
        || e.starts_with("unknown option")
        || e.starts_with("option --")
        || e.contains("needs a value")
        || e.contains("takes no value")
    {
        exit::USAGE
    } else if e.contains("no item")
        || e.contains("matches several")
        || e.contains("matches no")
        || e.contains("no device")
        || e.contains("not found")
    {
        exit::NOT_FOUND
    } else if e.contains("locked")
        || e.contains("no account")
        || e.contains("wrong password")
        || e.contains("wrongpassword")
    {
        exit::LOCKED
    } else if e.contains("cancelled") || e.contains("canceled") {
        exit::CANCELLED
    } else {
        exit::ERROR
    }
}

// --- JSON ----------------------------------------------------------------------

/// Prints `v` as pretty JSON.
pub fn print_json(ctx: &mut Ctx<'_>, v: &Value) {
    let text = serde_json::to_string_pretty(v).unwrap_or_else(|_| "null".to_owned());
    say!(ctx, "{text}");
}

/// One list row as JSON (no secrets: summaries carry none).
pub fn item_summary_json(i: &ItemSummary) -> Value {
    json!({
        "id": i.id.as_str(),
        "name": i.name,
        "type": i.template.to_string(),
        "subtitle": i.subtitle,
        "host": i.host,
        "tags": i.tags,
        "favorite": i.favorite,
        "has_totp": i.has_totp,
        "pending": i.pending,
        "conflict": i.has_conflict,
    })
}

/// A list as a JSON array.
pub fn items_json(items: &[ItemSummary]) -> Value {
    Value::Array(items.iter().map(item_summary_json).collect())
}

/// Devices as a JSON array.
pub fn devices_json(list: &[Device]) -> Value {
    Value::Array(
        list.iter()
            .map(|d| {
                json!({
                    "id": d.id.to_string(),
                    "name": d.name,
                    "platform": format!("{:?}", d.platform),
                    "last_seen": d.last_seen,
                    "this_device": d.this_device,
                    "revoked": d.revoked,
                })
            })
            .collect(),
    )
}

/// `status --json`.
pub fn status_json(s: &pr_client::Status, last_sync: Option<u64>) -> Value {
    let lock = match s.lock {
        LockState::NoAccount => "no_account",
        LockState::Locked => "locked",
        LockState::Unlocked => "unlocked",
    };
    let account = s.account.as_ref().map(|a| {
        json!({
            "account_id": a.account_id.to_string(),
            "device_id": a.device_id.to_string(),
            "servers": a.server_urls,
            "fingerprint": a.server_fingerprint,
        })
    });
    json!({
        "lock": lock,
        "account": account,
        "trust": format!("{:?}", s.trust),
        "connection": format!("{:?}", s.connection),
        "pending_writes": s.pending_writes,
        "conflicts": s.conflicts,
        "last_sync": last_sync,
    })
}

/// `get --json [--show]`: hidden values only with `--show`.
pub fn item_json(ctx: &Ctx<'_>, item: &ItemView, show: bool) -> R<Value> {
    let mut fields = Vec::new();
    for f in &item.fields {
        let value = match &f.value {
            FieldValue::Plain { value } => Value::String(value.clone()),
            FieldValue::Hidden { .. } if f.kind == pr_client::FieldKind::Totp && show => {
                Value::String(
                    cmd::totp_code(ctx, &item.summary.id)?
                        .code
                        .expose()
                        .to_owned(),
                )
            }
            FieldValue::Hidden { handle } if show => {
                Value::String(cmd::reveal(ctx, handle)?.expose().to_owned())
            }
            FieldValue::Hidden { .. } | FieldValue::Linked { .. } => Value::Null,
        };
        fields.push(json!({
            "label": f.label,
            "kind": format!("{:?}", f.kind),
            "section": f.section,
            "sensitive": f.sensitive,
            "value": value,
        }));
    }
    let mut v = item_summary_json(&item.summary);
    if let Value::Object(m) = &mut v {
        m.insert("revision".into(), json!(item.revision));
        m.insert(
            "urls".into(),
            Value::Array(item.uris.iter().map(|u| json!(u.uri)).collect()),
        );
        m.insert("notes".into(), json!(item.notes));
        m.insert("fields".into(), Value::Array(fields));
        m.insert("attachments".into(), json!(item.attachments.len()));
    }
    Ok(v)
}

// --- item commands -------------------------------------------------------------

fn one_item(ctx: &mut Ctx<'_>, args: &Args, usage: &str, view: ListView) -> R<ItemId> {
    let query = args.rest().ok_or_else(|| format!("usage: {usage}"))?;
    ensure_unlocked(ctx)?;
    resolve(ctx, &query, view)
}

/// `restore <item>`: back from the trash.
pub fn restore(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    if args.value("revision").is_some() {
        return restore_revision(ctx, args, 1);
    }
    args.allow(&[], &[])?;
    let id = one_item(
        ctx,
        args,
        "passreach restore <item in the trash>",
        ListView::Trash,
    )?;
    api(ctx.client.vault().restore(id.clone()))?;
    say!(ctx, "Restored {} from the trash.", cmd::short_id(&id));
    Ok(())
}

/// `archive <item>` / `unarchive <item>`.
pub fn archive(ctx: &mut Ctx<'_>, args: &Args, archived: bool) -> R<()> {
    args.allow(&[], &[])?;
    let (usage, view) = if archived {
        ("passreach archive <item>", ListView::All)
    } else {
        ("passreach unarchive <item>", ListView::Archive)
    };
    let id = one_item(ctx, args, usage, view)?;
    api(ctx.client.vault().set_archived(id.clone(), archived))?;
    if archived {
        say!(ctx, "Archived {}.", cmd::short_id(&id));
    } else {
        say!(ctx, "Moved {} out of the archive.", cmd::short_id(&id));
    }
    Ok(())
}

/// `fav <item>` / `unfav <item>`.
pub fn favorite(ctx: &mut Ctx<'_>, args: &Args, favorite: bool) -> R<()> {
    args.allow(&[], &[])?;
    let id = one_item(ctx, args, "passreach fav|unfav <item>", ListView::All)?;
    api(ctx.client.vault().set_favorite(id.clone(), favorite))?;
    if favorite {
        say!(ctx, "Marked {} as favourite.", cmd::short_id(&id));
    } else {
        say!(ctx, "Removed {} from the favourites.", cmd::short_id(&id));
    }
    Ok(())
}

/// `duplicate <item>`.
pub fn duplicate(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let id = one_item(ctx, args, "passreach duplicate <item>", ListView::All)?;
    let copy = api(ctx.client.vault().duplicate(id))?;
    if args.flag("json") {
        print_json(ctx, &item_summary_json(&copy.summary));
    } else {
        say!(
            ctx,
            "Created {}  {}",
            cmd::short_id(&copy.summary.id),
            copy.summary.name
        );
    }
    Ok(())
}

/// `tags`: every tag with its item count.
pub fn tags(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let list = api(ctx.client.vault().tags())?;
    if args.flag("json") {
        let v = Value::Array(
            list.iter()
                .map(|t| json!({"tag": t.tag, "count": t.count}))
                .collect(),
        );
        print_json(ctx, &v);
        return Ok(());
    }
    if list.is_empty() {
        say!(ctx, "(no tags)");
    }
    for t in &list {
        say!(ctx, "{:>5}  {}", t.count, t.tag);
    }
    Ok(())
}

/// `history restore <item> --revision N` and `restore <item> --revision N`:
/// writes an old revision's content as a new revision. The item name starts
/// at positional `from`.
fn restore_revision(ctx: &mut Ctx<'_>, args: &Args, from: usize) -> R<()> {
    const USAGE: &str = "usage: passreach restore <item> --revision N";
    args.allow(&["yes"], &["revision"])?;
    let rev: u64 = args
        .value("revision")
        .ok_or(USAGE)?
        .parse()
        .map_err(|_| "usage: --revision takes a number".to_owned())?;
    let query = args
        .positional
        .get(from..)
        .filter(|r| !r.is_empty())
        .map(|r| r.join(" "))
        .ok_or(USAGE)?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)?;
    let item = crate::cmd::confirmed(ctx, || {
        block_on(ctx.client.vault().restore_revision(id.clone(), rev))
    })?;
    // The restored content is a pending edit: its revision number is the one
    // the server gives it at the sync (which `history` then lists). Report
    // that number, not the last synced one; without a sync, give none.
    let name = item.summary.name;
    match block_on(ctx.client.sync().now()) {
        Ok(_) => {
            let now = api(ctx.client.vault().get(id))?;
            say!(
                ctx,
                "Restored revision {rev} of {name}; it is now revision {}.",
                now.revision
            );
        }
        Err(_) => {
            say!(
                ctx,
                "Restored revision {rev} of {name}; the change is saved on this device and gets its revision number at the next sync."
            );
        }
    }
    Ok(())
}

/// `history <item>` and `history restore <item> --revision N`.
pub fn history(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    if args.arg(0) == Some("restore") {
        return restore_revision(ctx, args, 2);
    }
    args.allow(&[], &[])?;
    let id = one_item(ctx, args, "passreach history <item>", ListView::All)?;
    let revs = api(ctx.client.vault().history(id))?;
    if args.flag("json") {
        let v = Value::Array(
            revs.iter()
                .map(|r| {
                    json!({
                        "revision": r.revision,
                        "modified_at": r.modified_at,
                        "device_id": r.device_id.to_string(),
                        "device_name": r.device_name,
                        "changes": r.changes,
                        "current": r.current,
                    })
                })
                .collect(),
        );
        print_json(ctx, &v);
        return Ok(());
    }
    for r in &revs {
        let dev = r.device_name.as_deref().unwrap_or("unknown device");
        let cur = if r.current { "  (current)" } else { "" };
        say!(
            ctx,
            "rev {:>3}  {}  {dev}  {}{cur}",
            r.revision,
            utc_time(r.modified_at),
            r.changes.join(", ")
        );
    }
    say!(ctx, "Go back with: passreach restore <item> --revision N");
    Ok(())
}

/// `empty-trash [--yes]`.
pub fn empty_trash(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["yes"], &[])?;
    ensure_unlocked(ctx)?;
    if !args.flag("yes") {
        let answer = crate::term::read_line("Delete every item in the trash for good? [y/N] ")
            .map_err(|e| e.to_string())?;
        if !matches!(
            answer.as_deref().map(str::trim),
            Some("y" | "Y" | "yes" | "j" | "ja")
        ) {
            return Err("cancelled".to_owned());
        }
    }
    let n = api(ctx.client.vault().empty_trash())?;
    say!(ctx, "Deleted {n} item(s) for good.");
    Ok(())
}

// --- health, attachments, emergency kit, run ------------------------------------

/// `health`: weak, reused, old passwords, logins without a second factor
/// (and those whose site offers one), logins without an address. Computed
/// locally; no network lookups.
pub fn health(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let r = api(ctx.client.health().report())?;
    if args.flag("json") {
        let v = json!({
            "score": r.score,
            "checked": r.checked,
            "weak": items_json(&r.weak),
            "reused": Value::Array(r.reused.iter().map(|g| items_json(g)).collect()),
            "old": items_json(&r.old),
            "no_second_factor": items_json(&r.no_second_factor),
            "totp_offered": items_json(&r.totp_offered),
            "no_url": items_json(&r.no_url),
        });
        print_json(ctx, &v);
        return Ok(());
    }
    say!(ctx, "Score: {}/100 ({} logins checked)", r.score, r.checked);
    let section = |ctx: &mut Ctx<'_>, title: &str, items: &[ItemSummary]| {
        say!(ctx, "{title}: {}", items.len());
        for i in items {
            say!(ctx, "  {}  {}", cmd::short_id(&i.id), i.name);
        }
    };
    section(ctx, "Weak passwords", &r.weak);
    say!(ctx, "Reused passwords: {} group(s)", r.reused.len());
    for g in &r.reused {
        let names: Vec<&str> = g.iter().map(|i| i.name.as_str()).collect();
        say!(ctx, "  {}", names.join(", "));
    }
    section(ctx, "Old passwords", &r.old);
    section(ctx, "Without second factor", &r.no_second_factor);
    section(
        ctx,
        "Site offers one-time codes, none stored",
        &r.totp_offered,
    );
    section(
        ctx,
        "Without address (autofill cannot offer them)",
        &r.no_url,
    );
    if r.checked > 0 {
        say!(
            ctx,
            "Change one with: passreach edit <id> --generate (offline check, nothing was sent)"
        );
    }
    Ok(())
}

/// `attach ls|add|get|rm`.
// Superseded by the cmd.rs version (merge w1); kept until the duplicate is removed.
#[allow(
    dead_code,
    reason = "superseded by the cmd.rs version after the w1 merge"
)]
pub fn attach(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    let usage = "usage: passreach attach ls <item> | add <item> --file PATH [--name N] | get <item> --name N --out PATH | rm <item> --name N";
    args.allow(&[], &["file", "name", "out"])?;
    let sub = args.arg(0).ok_or(usage)?;
    let query = args
        .positional
        .get(2..)
        .filter(|r| !r.is_empty())
        .map(|r| r.join(" "))
        .ok_or(usage)?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)?;
    let item = api(ctx.client.vault().get(id.clone()))?;
    let find = |name: &str| {
        item.attachments
            .iter()
            .find(|a| a.name == name || a.id.to_string().starts_with(name))
            .ok_or_else(|| {
                format!(
                    "no attachment \"{name}\" on {} (not found)",
                    item.summary.name
                )
            })
    };
    match sub {
        "ls" | "list" => {
            if args.flag("json") {
                let v = Value::Array(
                    item.attachments
                        .iter()
                        .map(|a| json!({"id": a.id.to_string(), "name": a.name, "size": a.size}))
                        .collect(),
                );
                print_json(ctx, &v);
                return Ok(());
            }
            if item.attachments.is_empty() {
                say!(ctx, "(no attachments)");
            }
            for a in &item.attachments {
                say!(ctx, "{:>10} B  {}", a.size, a.name);
            }
        }
        "add" => {
            let path = args.value("file").ok_or(usage)?;
            let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let name = args.value("name").map(str::to_owned).unwrap_or_else(|| {
                Path::new(path).file_name().map_or_else(
                    || "attachment".to_owned(),
                    |n| n.to_string_lossy().into_owned(),
                )
            });
            let a = api(ctx.client.vault().add_attachment(
                id,
                &name,
                pr_client::SecretBytes::new(bytes),
            ))?;
            say!(ctx, "Attached \"{}\" ({} B).", a.name, a.size);
        }
        "get" => {
            let name = args.value("name").ok_or(usage)?;
            let out = args.value("out").ok_or(usage)?;
            let a = find(name)?;
            let content = crate::cmd::confirmed(ctx, || {
                block_on(ctx.client.vault().attachment(id.clone(), a.id.clone()))
            })?;
            cmd::write_new_private(out, content.expose()).map_err(|e| format!("{out}: {e}"))?;
            say!(ctx, "Saved \"{}\" to {out} (mode 0600).", a.name);
        }
        "rm" | "remove" => {
            let name = args.value("name").ok_or(usage)?;
            let a = find(name)?;
            api(ctx.client.vault().remove_attachment(id, a.id.clone()))?;
            say!(ctx, "Removed \"{}\".", a.name);
        }
        _ => return Err(usage.to_owned()),
    }
    Ok(())
}

/// `emergency-kit [--out PATH]`: the kit again (master password needed).
/// Printed on the terminal or written to a new 0600 file.
// Superseded by the cmd.rs version (merge w1); kept until the duplicate is removed.
#[allow(
    dead_code,
    reason = "superseded by the cmd.rs version after the w1 merge"
)]
pub fn emergency_kit(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["out"])?;
    ensure_unlocked(ctx)?;
    let pw = cmd::password("Master password: ")?;
    let kit = api(ctx
        .client
        .account()
        .emergency_kit(pr_client::AccessProof::Password(pw)))?;
    let text = format!(
        "PassReach Emergency Kit\n\nAccount:      {}\nServers:      {}\nFingerprint:  {}\nGenesis:      {}\nSecret Key:   {}\n\nKeep it on paper or in a safe place. Together with your master password it opens your vault.\n",
        kit.account_id,
        kit.server_urls.join(", "),
        kit.server_fingerprint.join(" "),
        kit.genesis_hash,
        kit.secret_key.expose()
    );
    let text = zeroize::Zeroizing::new(text);
    match args.value("out") {
        Some(path) => {
            cmd::write_new_private(path, text.as_bytes()).map_err(|e| format!("{path}: {e}"))?;
            say!(ctx, "Emergency kit written to {path} (mode 0600).");
        }
        None => {
            let _ = write!(ctx.out, "{}", text.as_str());
        }
    }
    Ok(())
}

/// `run --env VAR=<item>[#field] … -- <command> [args]`: runs a command
/// with secrets in its environment (never on the command line, never on
/// disk). Without `#field` the password is used.
pub fn run(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    let usage = "usage: passreach run --env VAR=<item>[#field] … -- <command> [args]";
    args.allow(&[], &["env"])?;
    let specs = args.all("env");
    let program = args.positional.get(1).ok_or(usage)?;
    if specs.is_empty() {
        return Err(usage.to_owned());
    }
    ensure_unlocked(ctx)?;
    let mut child = std::process::Command::new(program);
    child.args(&args.positional[2..]);
    let mut secrets = Vec::new();
    for spec in specs {
        let (var, target) = spec.split_once('=').ok_or(usage)?;
        if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("usage: invalid variable name \"{var}\""));
        }
        let (query, label) = match target.rsplit_once('#') {
            Some((q, l)) => (q, Some(l)),
            None => (target, None),
        };
        let id = resolve(ctx, query, ListView::All)?;
        let item = api(ctx.client.vault().get(id.clone()))?;
        let field = match label {
            Some(l) => item.fields.iter().find(|f| f.label.eq_ignore_ascii_case(l)),
            None => cmd::first_field(&item, &pr_client::FieldKind::Password),
        }
        .ok_or_else(|| format!("{}: no such field (not found)", item.summary.name))?;
        let value = match &field.value {
            FieldValue::Plain { value } => pr_client::SecretString::from(value.as_str()),
            FieldValue::Hidden { .. } if field.kind == pr_client::FieldKind::Totp => {
                cmd::totp_code(ctx, &id)?.code
            }
            FieldValue::Hidden { handle } => cmd::reveal(ctx, handle)?,
            FieldValue::Linked { .. } => return Err("cannot use a linked field".to_owned()),
        };
        child.env(var, value.expose());
        secrets.push(value);
    }
    let status = child
        .status()
        .map_err(|e| format!("cannot start {program}: {e}"))?;
    drop(secrets);
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} exited with status {}",
            status
                .code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        ))
    }
}

/// `run` with a CLI session: the values come from the agent (`get --show
/// --json`, `totp --json` for a one-time code field); the command starts
/// here, in the caller's directory and environment. `None`: no agent.
pub fn run_via_agent(
    opts: &crate::backend::Options,
    args: &Args,
    global: &[String],
) -> Option<R<()>> {
    let usage = "usage: passreach run --env VAR=<item>[#field] … -- <command> [args]";
    if let Err(e) = args.allow(&[], &["env"]) {
        return Some(Err(e));
    }
    let specs = args.all("env");
    let (Some(program), false) = (args.positional.get(1), specs.is_empty()) else {
        return Some(Err(usage.to_owned()));
    };
    let ask = |extra: &[&str]| {
        let mut words = global.to_vec();
        words.extend(extra.iter().map(|w| (*w).to_owned()));
        crate::agent::forward_words(opts, &words)
    };
    let mut secrets = Vec::new();
    let mut env = Vec::new();
    for spec in specs {
        let Some((var, target)) = spec.split_once('=') else {
            return Some(Err(usage.to_owned()));
        };
        if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Some(Err(format!("usage: invalid variable name \"{var}\"")));
        }
        let (query, label) = match target.rsplit_once('#') {
            Some((q, l)) => (q, Some(l)),
            None => (target, None),
        };
        let json = match ask(&["get", query, "--show", "--json"])? {
            Ok(j) => zeroize::Zeroizing::new(j),
            Err(e) => return Some(Err(e)),
        };
        let Ok(item) = serde_json::from_str::<serde_json::Value>(&json) else {
            return Some(Err("the session answered with unreadable data".to_owned()));
        };
        let name = item["name"].as_str().unwrap_or(query).to_owned();
        let field = item["fields"].as_array().and_then(|fs| {
            fs.iter().find(|f| match label {
                Some(l) => f["label"]
                    .as_str()
                    .is_some_and(|x| x.eq_ignore_ascii_case(l)),
                None => f["kind"] == "Password",
            })
        });
        let Some(field) = field else {
            return Some(Err(format!("{name}: no such field (not found)")));
        };
        let value = if field["kind"] == "Totp" {
            let code = match ask(&["totp", query, "--json"])? {
                Ok(j) => zeroize::Zeroizing::new(j),
                Err(e) => return Some(Err(e)),
            };
            serde_json::from_str::<serde_json::Value>(&code)
                .ok()
                .and_then(|v| v["code"].as_str().map(pr_client::SecretString::from))
        } else {
            field["value"].as_str().map(pr_client::SecretString::from)
        };
        let Some(value) = value else {
            return Some(Err(format!("{name}: the field has no value")));
        };
        env.push(var.to_owned());
        secrets.push(value);
    }
    let mut child = std::process::Command::new(program);
    child.args(&args.positional[2..]);
    for (var, value) in env.iter().zip(&secrets) {
        child.env(var, value.expose());
    }
    let status = child.status();
    drop(secrets);
    Some(match status {
        Err(e) => Err(format!("cannot start {program}: {e}")),
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!(
            "{program} exited with status {}",
            s.code()
                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
        )),
    })
}

// --- conflicts, doctor, account security ---------------------------------------

/// `conflicts [--json]` and `conflicts resolve <item> --keep|--use-other`.
pub fn conflicts(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    if args.arg(0) == Some("resolve") {
        let usage = "usage: passreach conflicts resolve <item> --keep|--use-other";
        args.allow(&["keep", "use-other"], &[])?;
        let resolution = match (args.flag("keep"), args.flag("use-other")) {
            (true, false) => pr_client::Resolution::KeepCurrent,
            (false, true) => pr_client::Resolution::UseOther,
            _ => return Err(usage.to_owned()),
        };
        let query = args
            .positional
            .get(2..)
            .filter(|r| !r.is_empty())
            .map(|r| r.join(" "))
            .ok_or(usage)?;
        ensure_unlocked(ctx)?;
        let id = resolve(ctx, &query, ListView::All)?;
        let all = api(ctx.client.conflicts().list())?;
        let entry = all
            .iter()
            .find(|c| c.item.id == id)
            .ok_or("this item has no conflicts (not found)")?;
        let mut n = 0;
        for c in &entry.conflicts {
            api(ctx
                .client
                .conflicts()
                .resolve(id.clone(), c.id.clone(), resolution))?;
            n += 1;
        }
        say!(ctx, "Resolved {n} conflict(s) of {}.", entry.item.name);
        return Ok(());
    }
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let all = api(ctx.client.conflicts().list())?;
    if args.flag("json") {
        let v = Value::Array(
            all.iter()
                .map(|c| {
                    json!({
                        "item": item_summary_json(&c.item),
                        "conflicts": c.conflicts.iter().map(|x| json!({
                            "label": x.label,
                            "device_name": x.device_name,
                            "time": x.time,
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect(),
        );
        print_json(ctx, &v);
        return Ok(());
    }
    if all.is_empty() {
        say!(ctx, "No conflicts.");
    }
    for c in &all {
        say!(ctx, "{}  {}", cmd::short_id(&c.item.id), c.item.name);
        for x in &c.conflicts {
            let dev = x.device_name.as_deref().unwrap_or("another device");
            say!(ctx, "    {}: changed on {dev} at {}", x.label, x.time);
        }
    }
    if !all.is_empty() {
        say!(
            ctx,
            "Resolve with: passreach conflicts resolve <item> --keep|--use-other"
        );
    }
    Ok(())
}

/// What one connection step means, and what to do when it fails.
fn doctor_step(step: pr_client::DiagStep) -> (&'static str, &'static str) {
    use pr_client::DiagStep as S;
    match step {
        S::Dns => (
            "name",
            "check the host name in the URL; on a tailnet, is Tailscale up (tailscale status)?",
        ),
        S::Tcp => (
            "connection",
            "is passreachd running, and does `tailscale serve status` forward to it? \
             On the server: passreach-admin --data DIR doctor",
        ),
        S::Tls => (
            "secure connection",
            "the certificate was refused; with tailscale serve, run `tailscale cert` on the server",
        ),
        S::PqKex => ("post-quantum key exchange", "nothing to do"),
        S::ServerIdentity => (
            "server identity",
            "the server answered with another identity than the one this account trusts. \
             Do not sign in; ask the server admin whether the server was replaced \
             (passreach-admin server info shows its id)",
        ),
        S::Auth => (
            "sign-in",
            "unlock again (passreach unlock); if this device was removed, pair it again",
        ),
        S::Vault => (
            "local vault",
            "the local copy is damaged: export what you can, then set up this device again \
             (passreach pair) to load a fresh copy from the server",
        ),
    }
}

/// Why a step was not checked, in words.
fn doctor_not_observable(step: pr_client::DiagStep, has_account: bool) -> &'static str {
    use pr_client::DiagStep as S;
    match step {
        S::Dns => "not visible separately (see connection)",
        S::Tls => "not used (plain http on this computer only)",
        S::PqKex => "not visible to this client",
        S::ServerIdentity => {
            "no account trusts this server yet; it signs its answers consistently \
             (compare its fingerprint with the invitation)"
        }
        S::Auth if has_account => "not signed in now (locked)",
        S::Vault if has_account => "locked; unlock to check the local copy",
        _ => "only checked for the server of your account",
    }
}

/// `doctor [<server-url>]`: checks the connection to a server step by step
/// and this device's local state; every problem names its remedy.
pub fn doctor(ctx: &mut Ctx<'_>, args: &Args, configured: Option<String>) -> R<()> {
    use pr_client::DiagOutcome as O;
    args.allow(&[], &[])?;
    let status = ctx.client.status();
    let account_url = status
        .account
        .as_ref()
        .and_then(|a| a.server_urls.first().cloned());
    let has_account = status.account.is_some();
    let url = match args.arg(0) {
        Some(u) => u.to_owned(),
        None => account_url.or(configured).ok_or(
            "usage: passreach doctor <server-url> (or set one: passreach config set server URL)",
        )?,
    };
    let results = api(ctx.client.diagnostics().check_server(&url))?;
    let failed = results
        .iter()
        .filter(|r| matches!(r.outcome, O::Failed { .. }))
        .count();
    if args.flag("json") {
        let v = json!({
            "server": url,
            "account": has_account,
            "unlocked": status.is_unlocked(),
            "pending_writes": status.pending_writes,
            "conflicts": status.conflicts,
            "steps": results.iter().map(|r| {
                let (outcome, error) = match &r.outcome {
                    O::Ok => ("ok", None),
                    O::Failed { error } => ("failed", Some(error.code())),
                    O::Skipped => ("skipped", None),
                    O::NotObservable => ("not_checked", None),
                };
                json!({
                    "step": format!("{:?}", r.step),
                    "outcome": outcome,
                    "error": error,
                    "remedy": error.map(|_| doctor_step(r.step).1),
                })
            }).collect::<Vec<_>>(),
            "problems": failed,
        });
        print_json(ctx, &v);
        return if failed == 0 {
            Ok(())
        } else {
            Err(format!("doctor found {failed} problem(s)"))
        };
    }
    say!(ctx, "Checking {url}");
    for r in &results {
        let (label, remedy) = doctor_step(r.step);
        match &r.outcome {
            O::Ok => {
                say!(ctx, "  ok       {label}");
            }
            O::Skipped => {
                say!(ctx, "  skipped  {label} (an earlier step failed)");
            }
            O::NotObservable => {
                say!(
                    ctx,
                    "  -        {label}: {}",
                    doctor_not_observable(r.step, has_account)
                );
            }
            O::Failed { error } => {
                say!(ctx, "  FAILED   {label}: {}", cmd::client_err(error));
                say!(ctx, "           fix: {remedy}");
            }
        }
    }
    say!(ctx, "This device");
    if has_account {
        say!(ctx, "  ok       local store opened and verified");
        if status.pending_writes > 0 {
            say!(
                ctx,
                "  note     {} change(s) not yet on the server; run: passreach sync",
                status.pending_writes
            );
        }
        if status.conflicts > 0 {
            say!(
                ctx,
                "  note     {} conflict(s); see: passreach conflicts",
                status.conflicts
            );
        }
    } else {
        say!(
            ctx,
            "  -        no account yet (passreach setup or passreach pair)"
        );
    }
    say!(
        ctx,
        "  -        clock: not checked (the protocol carries no server time)"
    );
    if failed == 0 {
        say!(ctx, "No problems found.");
        Ok(())
    } else {
        Err(format!(
            "doctor found {failed} problem(s); see the fixes above"
        ))
    }
}

/// `change-password`: asks for the current and the new master password.
// Superseded by the cmd.rs version (merge w1); kept until the duplicate is removed.
#[allow(
    dead_code,
    reason = "superseded by the cmd.rs version after the w1 merge"
)]
pub fn change_password(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let old = cmd::password("Current master password: ")?;
    let new = cmd::password("New master password: ")?;
    let again = cmd::password("New master password again: ")?;
    if new.expose() != again.expose() {
        return Err("the new passwords differ; nothing changed".to_owned());
    }
    api(ctx.client.account().change_password(old, new))?;
    say!(
        ctx,
        "Master password changed. Your emergency kit stays valid."
    );
    Ok(())
}

/// `recovery-code [status] | create | remove`.
// Superseded by the cmd.rs version (merge w1); kept until the duplicate is removed.
#[allow(
    dead_code,
    reason = "superseded by the cmd.rs version after the w1 merge"
)]
pub fn recovery_code(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["yes"], &[])?;
    ensure_unlocked(ctx)?;
    match args.arg(0) {
        None | Some("status") => {
            let has = api(ctx.client.account().has_recovery_code())?;
            if args.flag("json") {
                print_json(ctx, &json!({"recovery_code": has}));
            } else if has {
                say!(ctx, "A recovery code is set.");
            } else {
                say!(
                    ctx,
                    "No recovery code is set. Create one: passreach recovery-code create"
                );
            }
        }
        Some("create") => {
            let pw = cmd::password("Master password: ")?;
            let code = api(ctx
                .client
                .account()
                .create_recovery_code(pr_client::AccessProof::Password(pw)))?;
            say!(
                ctx,
                "Recovery code (shown once; write it down and keep it apart from your emergency kit):\n\n  {}\n",
                code.expose()
            );
        }
        Some("remove") => {
            let pw = cmd::password("Master password: ")?;
            api(ctx
                .client
                .account()
                .remove_recovery_code(pr_client::AccessProof::Password(pw)))?;
            say!(ctx, "Recovery code removed.");
        }
        Some(_) => return Err("usage: passreach recovery-code [status|create|remove]".to_owned()),
    }
    Ok(())
}

/// The user-facing label of a security-log entry.
pub fn event_label(k: pr_client::SecurityEventKind) -> &'static str {
    use pr_client::SecurityEventKind as K;
    match k {
        K::DeviceAdded => "Device added",
        K::DeviceRevoked => "Device revoked",
        K::KeysRotated => "Keys rotated",
        K::PasswordChanged => "Master password changed",
        K::RecoveryCodeCreated => "Recovery code created",
        K::EmergencyKitUsed => "Signed in with the emergency kit",
        K::Exported => "Vault exported",
        K::Reanchored => "Server state taken over",
        K::RecoveryCodeRemoved => "Recovery code removed",
        K::RecoveryCodeUsed => "Signed in with the recovery code",
        K::SecretRevealed => "Secret revealed",
        K::AttachmentOpened => "Attachment opened",
        K::EmergencyKitShown => "Emergency kit shown",
    }
}

/// `YYYY-MM-DD HH:MM` (UTC) of Unix seconds.
pub fn utc_minutes(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// `log [--json] [--limit N]` (alias `security-log`): the account's
/// security events, newest first: devices added and revoked, password
/// changed, recovery code, key rotation (from the verified account chain)
/// and, on this device, emergency kit shown, secrets revealed and
/// attachments opened.
pub fn security_log(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["limit"])?;
    ensure_unlocked(ctx)?;
    let mut events = api(ctx.client.account().security_log())?;
    if let Some(n) = args.value("limit") {
        let n: usize = n.parse().map_err(|_| "--limit needs a number".to_owned())?;
        events.truncate(n);
    }
    let devices = api(ctx.client.devices().list()).unwrap_or_default();
    let name_of =
        |id: &pr_client::DeviceId| devices.iter().find(|d| &d.id == id).map(|d| d.name.clone());
    if args.flag("json") {
        let v = Value::Array(
            events
                .iter()
                .map(|e| {
                    json!({
                        "kind": format!("{:?}", e.kind),
                        "label": event_label(e.kind),
                        "time": e.time,
                        "device_id": e.device_id.to_string(),
                        "device_name": name_of(&e.device_id),
                        "item_id": e.item_id.as_ref().map(ItemId::to_string),
                    })
                })
                .collect(),
        );
        print_json(ctx, &v);
        return Ok(());
    }
    if events.is_empty() {
        say!(ctx, "(no events)");
    }
    for e in &events {
        let dev = e.device_id.to_string();
        let short = dev.get(..8).unwrap_or(&dev).to_owned();
        let who = match name_of(&e.device_id) {
            Some(n) => format!("{n} ({short})"),
            None => short,
        };
        let item = e
            .item_id
            .as_ref()
            .map(|i| {
                let s = i.to_string();
                format!("  item {}", s.get(..8).unwrap_or(&s))
            })
            .unwrap_or_default();
        say!(
            ctx,
            "{} UTC  {:<34} {}{}",
            utc_minutes(e.time),
            event_label(e.kind),
            who,
            item
        );
    }
    Ok(())
}

// --- Bitwarden export ------------------------------------------------------------

/// The unencrypted Bitwarden JSON of `items` (only ever passed on to
/// `pr_import::bitwarden::seal_protected`, never written). Logins become
/// type 1 with username, password, one-time code and URIs; everything else
/// becomes a secure note (type 2). Remaining fields are custom fields
/// (hidden ones as type 1); tags go to the notes' last line.
pub fn bitwarden_json(items: &[pr_import::passreach::ExportItem]) -> R<zeroize::Zeroizing<String>> {
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        let login = it.template == "login";
        let mut username = Value::Null;
        let mut password = Value::Null;
        let mut totp = Value::Null;
        let mut custom = Vec::new();
        for f in &it.fields {
            let v = Value::String(f.value.as_str().to_owned());
            match f.kind.as_str() {
                "username" if login && username.is_null() => username = v,
                "password" if login && password.is_null() => password = v,
                "totp" if login && totp.is_null() => totp = v,
                _ => custom.push(json!({
                    "name": f.label,
                    "value": v,
                    "type": u8::from(f.sensitive),
                })),
            }
        }
        let mut notes = it.notes.as_str().to_owned();
        if !it.tags.is_empty() {
            if !notes.is_empty() {
                notes.push('\n');
            }
            notes.push_str(&format!("Tags: {}", it.tags.join(", ")));
        }
        let id = pr_import::bitwarden::uuid_v4().map_err(|e| e.to_string())?;
        let mut item = json!({
            "id": id,
            "organizationId": null,
            "folderId": null,
            "type": if login { 1 } else { 2 },
            "reprompt": u8::from(it.reprompt),
            "name": it.name,
            "notes": if notes.is_empty() { Value::Null } else { Value::String(notes) },
            "favorite": it.favorite,
            "fields": custom,
            "collectionIds": null,
        });
        if login {
            item["login"] = json!({
                "username": username,
                "password": password,
                "totp": totp,
                "uris": it.uris.iter().map(|u| json!({"match": null, "uri": u.uri})).collect::<Vec<_>>(),
            });
        } else {
            item["secureNote"] = json!({"type": 0});
        }
        out.push(item);
    }
    let doc = json!({"encrypted": false, "folders": [], "items": out});
    Ok(zeroize::Zeroizing::new(doc.to_string()))
}

// --- account settings (shared with the extension) -------------------------------

/// `settings` (list) | `settings set default-match <mode>` |
/// `settings set servers <url>[,<url>…]` | `settings never-save add|rm <host>`.
/// These are the account-wide settings the extension shows too.
pub fn settings(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    let usage = "usage: passreach settings [set default-match host|domain|exact|prefix|never | set servers URL[,URL…] | never-save add|rm HOST]";
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let mut st = api(ctx.client.settings().get())?;
    match (args.arg(0), args.arg(1), args.arg(2)) {
        (None, _, _) => {
            if args.flag("json") {
                let v = json!({
                    "default_match": cmd::match_name(st.default_match_mode),
                    "servers": st.server_urls,
                    "never_save": st.never_save_hosts,
                    "equivalent_domains": st.equivalent_domains,
                });
                print_json(ctx, &v);
                return Ok(());
            }
            say!(
                ctx,
                "Default match:      {}",
                cmd::match_name(st.default_match_mode)
            );
            say!(ctx, "Servers:            {}", st.server_urls.join(", "));
            let never = if st.never_save_hosts.is_empty() {
                cmd::tr("cli-none")
            } else {
                st.never_save_hosts.join(", ")
            };
            say!(ctx, "Never save on:      {never}");
            for g in &st.equivalent_domains {
                say!(ctx, "Equivalent domains: {}", g.join(" = "));
            }
            return Ok(());
        }
        (Some("set"), Some("default-match"), Some(m)) => {
            st.default_match_mode = cmd::match_from(m).ok_or(usage)?;
        }
        (Some("set"), Some("servers"), Some(list)) => {
            let urls: Vec<String> = list
                .split(',')
                .map(|u| u.trim().trim_end_matches('/').to_owned())
                .filter(|u| !u.is_empty())
                .collect();
            if urls.is_empty() || urls.len() > 8 || urls.iter().any(|u| !u.starts_with("https://"))
            {
                return Err(
                    "usage: servers takes 1 to 8 https:// URLs, separated by commas".to_owned(),
                );
            }
            st.server_urls = urls;
        }
        (Some("never-save"), Some("add"), Some(host)) => {
            let h = host.trim().to_ascii_lowercase();
            if !st.never_save_hosts.contains(&h) {
                st.never_save_hosts.push(h);
            }
        }
        (Some("never-save"), Some("rm" | "remove"), Some(host)) => {
            let h = host.trim().to_ascii_lowercase();
            st.never_save_hosts.retain(|x| *x != h);
        }
        _ => return Err(usage.to_owned()),
    }
    api(ctx.client.settings().set(st))?;
    say!(
        ctx,
        "Settings saved (account-wide, synced to your other devices)."
    );
    Ok(())
}

// --- config --------------------------------------------------------------------

/// Settings the CLI keeps in `<data dir>/config` (`key = value` lines; no
/// secrets).
pub const CONFIG_KEYS: &[(&str, &str)] = &[
    (
        "server",
        "server URL for `doctor` before an account exists (account endpoints: `settings set servers`)",
    ),
    (
        "lock-minutes",
        "idle minutes until a CLI session locks (1 to 480, default 15)",
    ),
];

/// The config file in `dir`.
pub fn config_path(dir: &Path) -> PathBuf {
    dir.join("config")
}

/// Reads the config (missing file = empty).
pub fn read_config(dir: &Path) -> Vec<(String, String)> {
    let Ok(text) = std::fs::read_to_string(config_path(dir)) else {
        return Vec::new();
    };
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

/// One config value.
pub fn config_value(dir: &Path, key: &str) -> Option<String> {
    read_config(dir)
        .into_iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

/// Checks a value before it is stored (fail closed: nothing invalid is kept).
pub fn validate_config(key: &str, value: &str) -> R<String> {
    match key {
        "server" => {
            let v = value.trim().trim_end_matches('/');
            let local = v.starts_with("http://localhost") || v.starts_with("http://127.0.0.1");
            if !(v.starts_with("https://") || local) || v.contains(char::is_whitespace) {
                return Err("server: needs an https:// URL (http:// only for localhost)".to_owned());
            }
            Ok(v.to_owned())
        }
        "lock-minutes" => match value.trim().parse::<u64>() {
            Ok(n) if (1..=480).contains(&n) => Ok(n.to_string()),
            _ => Err("lock-minutes: a number from 1 to 480".to_owned()),
        },
        other => Err(format!(
            "unknown config key \"{other}\"; known: server, lock-minutes"
        )),
    }
}

fn write_config(dir: &Path, entries: &[(String, String)]) -> R<()> {
    crate::native::private_dir(dir).map_err(|e| e.to_string())?;
    let mut text = String::from("# PassReach CLI settings (passreach config)\n");
    for (k, v) in entries {
        text.push_str(&format!("{k} = {v}\n"));
    }
    std::fs::write(config_path(dir), text).map_err(|e| e.to_string())
}

/// The session idle timeout from the config, if set.
pub fn config_idle(dir: &Path) -> Option<std::time::Duration> {
    let v = config_value(dir, "lock-minutes")?;
    let n = validate_config("lock-minutes", &v)
        .ok()?
        .parse::<u64>()
        .ok()?;
    Some(std::time::Duration::from_secs(n * 60))
}

/// `config [list] | get <key> | set <key> <value> | unset <key> | path`.
/// Needs no backend.
pub fn config(out: &mut dyn std::io::Write, dir: &Path, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let usage =
        "usage: passreach config [list | get <key> | set <key> <value> | unset <key> | path]";
    let mut entries = read_config(dir);
    match args.arg(0) {
        None | Some("list" | "ls") => {
            if args.flag("json") {
                let mut m = serde_json::Map::new();
                for (k, _) in CONFIG_KEYS {
                    m.insert(
                        (*k).to_owned(),
                        config_value(dir, k).map_or(Value::Null, Value::String),
                    );
                }
                let _ = writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&Value::Object(m)).unwrap_or_default()
                );
                return Ok(());
            }
            for (k, help) in CONFIG_KEYS {
                let v = config_value(dir, k).unwrap_or_else(|| "(not set)".to_owned());
                let _ = writeln!(out, "{k:<13} = {v:<30} # {help}");
            }
        }
        Some("get") => {
            let key = args.arg(1).ok_or(usage)?;
            validate_key(key)?;
            match config_value(dir, key) {
                Some(v) => {
                    let _ = writeln!(out, "{v}");
                }
                None => return Err(format!("config key \"{key}\" is not set (not found)")),
            }
        }
        Some("set") => {
            let key = args.arg(1).ok_or(usage)?;
            let value = args.arg(2).ok_or(usage)?;
            let value = validate_config(key, value)?;
            entries.retain(|(k, _)| k != key);
            entries.push((key.to_owned(), value.clone()));
            write_config(dir, &entries)?;
            let _ = writeln!(out, "{key} = {value}");
        }
        Some("unset") => {
            let key = args.arg(1).ok_or(usage)?;
            validate_key(key)?;
            entries.retain(|(k, _)| k != key);
            write_config(dir, &entries)?;
            let _ = writeln!(out, "{key} removed");
        }
        Some("path") => {
            let _ = writeln!(out, "{}", config_path(dir).display());
        }
        Some(_) => return Err(usage.to_owned()),
    }
    Ok(())
}

fn validate_key(key: &str) -> R<()> {
    if CONFIG_KEYS.iter().any(|(k, _)| *k == key) {
        Ok(())
    } else {
        Err(format!(
            "unknown config key \"{key}\"; known: server, lock-minutes"
        ))
    }
}

// --- completions and man page ------------------------------------------------

/// Every command (for completions and the man page).
pub const COMMANDS: &[(&str, &str)] = &[
    ("init", "create an account"),
    ("login", "join an existing account with the emergency kit"),
    (
        "pair",
        "add a device (start) or join from another device (join)",
    ),
    ("devices", "list or revoke devices"),
    ("unlock", "start a CLI session"),
    ("lock", "end the session"),
    ("status", "account, lock, server trust, sync state"),
    ("sync", "sync now"),
    ("ls", "list items"),
    ("search", "full-text search"),
    ("get", "show an item"),
    ("totp", "current one-time code"),
    ("copy", "copy a password or field"),
    ("pick", "fuzzy-find an item and copy it"),
    ("open", "open an item's web address in the browser"),
    ("ssh-add", "add an SSH key item to the ssh-agent"),
    ("ssh-key", "print the public key of an SSH key item"),
    ("wifi-qr", "show a Wi-Fi item as a QR code"),
    (
        "type",
        "type user name and password into the focused window",
    ),
    ("add", "add a login"),
    ("edit", "change an item"),
    ("rm", "move to the trash or delete for good"),
    ("restore", "restore an item from the trash"),
    ("empty-trash", "delete everything in the trash"),
    ("archive", "move an item to the archive"),
    ("unarchive", "move an item out of the archive"),
    ("fav", "mark as favourite"),
    ("unfav", "remove from favourites"),
    ("duplicate", "copy an item"),
    ("tags", "tags with item counts"),
    ("history", "revisions of an item, restore an old one"),
    ("health", "weak, reused and old passwords"),
    ("attach", "list, add, save or remove attachments"),
    ("emergency-kit", "show the emergency kit again"),
    ("run", "run a command with secrets in its environment"),
    ("conflicts", "items changed on two devices; resolve them"),
    ("doctor", "check the connection to a server"),
    ("change-password", "change the master password"),
    ("rotate", "rotate the account keys, new emergency kit"),
    (
        "recovery-code",
        "status, create or remove the recovery code",
    ),
    (
        "log",
        "security log: devices, password, recovery, rotation, kit shown",
    ),
    ("security-log", "same as log"),
    ("import", "import Bitwarden, PassReach, CSV or KeePass"),
    ("export", "encrypted export"),
    ("generate", "password, passphrase or user name"),
    ("settings", "account settings shared with the extension"),
    ("config", "CLI settings (server, lock-minutes)"),
    ("completions", "shell completions (bash, zsh, fish)"),
    ("man", "print the man page"),
    ("shell", "interactive session"),
    ("help", "help"),
    ("version", "version"),
];

const OPTIONS: &[&str] = &[
    "--json",
    "--show",
    "--fake",
    "--data-dir",
    "--lang",
    "--help",
    "--yes",
    "--url",
    "--username",
    "--generate",
    "--tag",
    "--notes",
    "--favorite",
    "--no-favorite",
    "--field",
    "--favorites",
    "--archive",
    "--trash",
    "--codes",
    "--forever",
    "--revision",
    "--bitwarden",
    "--passreach",
    "--csv",
    "--keepass",
    "--map",
    "--out",
    "--length",
    "--words",
    "--separator",
    "--capitalize",
    "--number",
    "--easy",
    "--user",
    "--email",
    "--domain",
    "--env",
    "--keep",
    "--note",
    "--totp",
    "--reprompt",
    "--no-reprompt",
    "--use-other",
    "--file",
    "--name",
    "--format",
];

/// The completion script for `shell`.
pub fn completion_script(shell: &str) -> R<String> {
    let words: Vec<&str> = COMMANDS.iter().map(|(c, _)| *c).collect();
    let cmds = words.join(" ");
    let opts = OPTIONS.join(" ");
    match shell {
        "bash" => Ok(format!(
            "# bash completion for passreach\n\
_passreach() {{\n\
  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
  if [[ $cur == -* ]]; then\n\
    COMPREPLY=($(compgen -W \"{opts}\" -- \"$cur\"))\n\
  elif [[ $COMP_CWORD -eq 1 ]]; then\n\
    COMPREPLY=($(compgen -W \"{cmds}\" -- \"$cur\"))\n\
  else\n\
    case \"${{COMP_WORDS[1]}}\" in\n\
      completions) COMPREPLY=($(compgen -W \"bash zsh fish\" -- \"$cur\")) ;;\n\
      config) COMPREPLY=($(compgen -W \"list get set unset path server lock-minutes\" -- \"$cur\")) ;;\n\
      attach) COMPREPLY=($(compgen -W \"ls add get rm\" -- \"$cur\")) ;;\n\
      pair) COMPREPLY=($(compgen -W \"start join\" -- \"$cur\")) ;;\n\
      devices) COMPREPLY=($(compgen -W \"list revoke\" -- \"$cur\")) ;;\n\
      history) COMPREPLY=($(compgen -W \"restore\" -- \"$cur\")) ;;\n\
      import|export) COMPREPLY=($(compgen -f -- \"$cur\")) ;;\n\
    esac\n\
  fi\n\
}}\n\
complete -F _passreach passreach\n"
        )),
        "zsh" => {
            let described: Vec<String> = COMMANDS
                .iter()
                .map(|(c, d)| format!("    '{c}:{}'", d.replace('\'', "")))
                .collect();
            Ok(format!(
                "#compdef passreach\n\
_passreach() {{\n\
  local -a commands\n\
  commands=(\n{}\n  )\n\
  if (( CURRENT == 2 )); then\n\
    _describe 'command' commands\n\
  elif [[ $words[CURRENT] == -* ]]; then\n\
    compadd -- {opts}\n\
  else\n\
    case $words[2] in\n\
      completions) compadd bash zsh fish ;;\n\
      config) compadd list get set unset path server lock-minutes ;;\n\
      pair) compadd start join ;;\n\
      devices) compadd list revoke ;;\n\
      history) compadd restore ;;\n\
      import|export) _files ;;\n\
    esac\n\
  fi\n\
}}\n\
compdef _passreach passreach\n",
                described.join("\n")
            ))
        }
        "fish" => {
            let mut s = String::from("# fish completion for passreach\ncomplete -c passreach -f\n");
            for (c, d) in COMMANDS {
                s.push_str(&format!(
                    "complete -c passreach -n __fish_use_subcommand -a {c} -d '{}'\n",
                    d.replace('\'', "")
                ));
            }
            for o in OPTIONS {
                s.push_str(&format!(
                    "complete -c passreach -l {}\n",
                    o.trim_start_matches("--")
                ));
            }
            s.push_str("complete -c passreach -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish'\n");
            s.push_str("complete -c passreach -n '__fish_seen_subcommand_from config' -a 'list get set unset path server lock-minutes'\n");
            s.push_str(
                "complete -c passreach -n '__fish_seen_subcommand_from pair' -a 'start join'\n",
            );
            s.push_str("complete -c passreach -n '__fish_seen_subcommand_from import export' -F\n");
            Ok(s)
        }
        _ => Err("usage: passreach completions bash|zsh|fish".to_owned()),
    }
}

/// The man page (roff) from the help text.
pub fn man_page(help: &str, version: &str) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('-', "\\-");
    let mut s = format!(
        ".TH PASSREACH 1 \"\" \"passreach {version}\" \"PassReach Manual\"\n\
.SH NAME\npassreach \\- PassReach password manager command-line client\n\
.SH SYNOPSIS\n.B passreach\n[\\fIglobal options\\fR] \\fIcommand\\fR [\\fIargs\\fR]\n\
.SH DESCRIPTION\nThe end-to-end encrypted PassReach vault on the command line. \
Read commands accept \\fB\\-\\-json\\fR for scripting.\n.SH COMMANDS\n"
    );
    for (c, d) in COMMANDS {
        s.push_str(&format!(".TP\n.B {}\n{}\n", esc(c), esc(d)));
    }
    s.push_str(".SH USAGE\n.nf\n");
    for line in help.lines() {
        let l = esc(line);
        let l = if l.starts_with('.') || l.starts_with('\'') {
            format!("\\&{l}")
        } else {
            l
        };
        s.push_str(&l);
        s.push('\n');
    }
    s.push_str(".fi\n");
    s.push_str(
        ".SH EXIT STATUS\n.TP\n0\nsuccess\n.TP\n1\nother error (server, store, I/O)\n\
.TP\n2\nwrong usage\n.TP\n3\nlocked, no account or wrong password\n\
.TP\n4\nno item or device matches, or the match is ambiguous\n.TP\n5\ncancelled\n\
.SH FILES\n.TP\n~/.passreach\ndata directory (\\fB$PASSREACH_DIR\\fR or \\fB\\-\\-data\\-dir\\fR)\n\
.TP\n~/.passreach/config\nsettings written by \\fBpassreach config\\fR\n\
.SH SEE ALSO\nThe PassReach handbook, chapter \"The command line\".\n",
    );
    s
}

/// `pick [<terms>] [--field LABEL] [--show]`: fuzzy search over item names,
/// choose one from a numbered list, then copy its password (or the field)
/// like `copy`; `--show` prints the item like `get` instead.
pub fn pick(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["show"], &["field"])?;
    ensure_unlocked(ctx)?;
    let query = args.rest().unwrap_or_default();
    let items = cmd::all_items(ctx, ListView::All)?;
    let candidates: Vec<(String, String, String)> = items
        .into_iter()
        .map(|i| {
            (
                i.name,
                i.subtitle.unwrap_or_default(),
                i.id.as_str().to_owned(),
            )
        })
        .collect();
    let id = pick_choose(ctx.out, &query, candidates)?;
    let mut next = Args {
        positional: vec![String::new(), id],
        ..Args::default()
    };
    if args.flag("show") {
        next.positional[0] = "get".to_owned();
        return cmd::get(ctx, &next);
    }
    next.positional[0] = "copy".to_owned();
    if let Some(f) = args.value("field") {
        next.values.insert("field".to_owned(), vec![f.to_owned()]);
    }
    cmd::copy(ctx, &next)
}

/// Ranks `(name, subtitle, id)` candidates by fuzzy match against `query`
/// and returns the chosen id: the only match, or the user's numbered choice.
pub(crate) fn pick_choose(
    out: &mut dyn std::io::Write,
    query: &str,
    candidates: Vec<(String, String, String)>,
) -> R<String> {
    let mut ranked: Vec<(i64, (String, String, String))> = candidates
        .into_iter()
        .filter_map(|c| crate::lineedit::fuzzy_score(query, &c.0).map(|s| (s, c)))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.0.cmp(&b.1.0)));
    ranked.truncate(PICK_MAX);
    match ranked.as_slice() {
        [] => Err(format!("no item matches \"{query}\"")),
        [(_, one)] => Ok(one.2.clone()),
        many => {
            for (n, (_, (name, sub, _))) in many.iter().enumerate() {
                let _ = writeln!(out, "{:>2}  {name}  {sub}", n + 1);
            }
            let _ = out.flush();
            let answer =
                crate::term::read_line(&format!("Number (1-{}, empty cancels): ", many.len()))
                    .map_err(cmd::io_err)?
                    .unwrap_or_default();
            let answer = answer.trim();
            if answer.is_empty() {
                return Err("cancelled".to_owned());
            }
            let n: usize = answer
                .parse()
                .ok()
                .filter(|n| (1..=many.len()).contains(n))
                .ok_or_else(|| format!("not a number from 1 to {}", many.len()))?;
            Ok(many[n - 1].1.2.clone())
        }
    }
}

/// Most candidates `pick` lists.
const PICK_MAX: usize = 15;

/// `YYYY-MM-DD HH:MM UTC` for Unix seconds (civil calendar, no time zone
/// data needed).
pub fn utc_time(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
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
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_classify() {
        assert_eq!(exit_code("usage: passreach get <item>"), exit::USAGE);
        assert_eq!(exit_code("unknown option --x"), exit::USAGE);
        assert_eq!(exit_code("no item matches \"x\""), exit::NOT_FOUND);
        assert_eq!(exit_code("the vault is locked"), exit::LOCKED);
        assert_eq!(exit_code("cancelled"), exit::CANCELLED);
        assert_eq!(exit_code("server unreachable"), exit::ERROR);
    }

    #[test]
    fn config_validates_and_roundtrips() {
        assert!(validate_config("server", "http://evil.test").is_err());
        assert_eq!(
            validate_config("server", "https://vault.test/").as_deref(),
            Ok("https://vault.test")
        );
        assert!(validate_config("lock-minutes", "0").is_err());
        assert!(validate_config("lock-minutes", "481").is_err());
        assert!(validate_config("nope", "1").is_err());
        let dir = std::env::temp_dir().join(format!("pr-cli-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let set = |w: &str| {
            let a = Args::parse(w.split_whitespace().map(str::to_owned)).unwrap_or_default();
            let mut out = Vec::new();
            config(&mut out, &dir, &a).map(|()| String::from_utf8(out).unwrap_or_default())
        };
        assert!(set("config set lock-minutes 30").is_ok());
        assert_eq!(set("config get lock-minutes").as_deref(), Ok("30\n"));
        assert_eq!(
            config_idle(&dir),
            Some(std::time::Duration::from_secs(1800))
        );
        assert!(set("config set lock-minutes abc").is_err());
        assert!(set("config unset lock-minutes").is_ok());
        assert!(set("config get lock-minutes").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn completions_cover_every_shell() {
        for sh in ["bash", "zsh", "fish"] {
            let s = completion_script(sh).unwrap_or_default();
            assert!(s.contains("passreach") && s.contains("history"), "{sh}");
        }
        assert!(completion_script("tcsh").is_err());
    }

    #[test]
    fn man_page_has_sections() {
        let m = man_page("Usage: passreach\n.dot line", "1.0");
        assert!(m.starts_with(".TH PASSREACH 1"));
        assert!(m.contains(".SH EXIT STATUS") && m.contains("\\&.dot line"));
    }
}
