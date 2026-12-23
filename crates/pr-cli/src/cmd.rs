// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The commands. Each works on `&dyn Client` only.

use std::fmt::Write as _;

use pr_client::{
    AccessProof, AddedBy, ApiFuture, Client, ClientError, ClientResult, Device, DeviceId,
    DeviceInfo, DevicePlatform, FieldDraft, FieldInput, FieldKind, FieldValue, ItemDraft, ItemId,
    ItemSummary, ItemView, ListFilter, ListView, LockState, MatchMode, PassphraseOptions,
    PasswordOptions, SecretHandle, SecretString, StayChoice, StayDevice, StayDoubt, StayPreview,
    TrustState, UriView, UsernameOptions, WasUnlocked,
};

use crate::args::Args;
use crate::exec::block_on;
use crate::term;

/// Result of a command; the error is the text shown to the user.
pub type R<T> = Result<T, String>;

/// Seconds a copied password stays in the clipboard.
pub const CLIPBOARD_SECS: u64 = 30;

/// What a command runs against.
pub struct Ctx<'a> {
    /// The client.
    pub client: &'a dyn Client,
    /// `true` inside `passreach shell`: the vault stays unlocked between
    /// commands until `lock` or the client's idle timeout.
    pub shell: bool,
    /// Where normal output goes.
    pub out: &'a mut dyn std::io::Write,
}

/// The user texts (I-01 Fluent files) in the language chosen at start.
static L10N: std::sync::OnceLock<pr_i18n::Localizer> = std::sync::OnceLock::new();

/// Picks the language: `--lang`, else `LC_ALL`/`LC_MESSAGES`/`LANG`
/// (`de_DE.UTF-8` counts as `de-DE`); English otherwise.
pub fn init_language(explicit: Option<&str>) {
    let mut requested: Vec<String> = Vec::new();
    if let Some(l) = explicit {
        requested.push(l.to_owned());
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(var) {
            let tag = v.split('.').next().unwrap_or_default().replace('_', "-");
            if !tag.is_empty() && tag != "C" && tag != "POSIX" {
                requested.push(tag);
            }
        }
    }
    let _ = L10N.set(pr_i18n::Localizer::negotiate(&requested));
}

/// The user text of an error (English or German), with its stable code.
pub fn client_err(e: &ClientError) -> String {
    // Alpha diagnostics: the error's developer detail (no secrets).
    if std::env::var_os("PASSREACH_DEBUG").is_some() {
        eprintln!("debug: {e:?}");
    }
    match e {
        ClientError::Server { code } if code == "RateLimited" => {
            return format!("{} [RateLimited]", tr("cli-rate-limited"));
        }
        ClientError::Unsupported { feature } => {
            let mut args = pr_i18n::FluentArgs::new();
            args.set("feature", feature.to_string());
            return format!("{} [Unsupported]", tr_args("cli-unsupported", &args));
        }
        _ => {}
    }
    let l10n = L10N.get_or_init(|| pr_i18n::Localizer::new(pr_i18n::Locale::En));
    let text = e.message().and_then(|msg| {
        let mut args = pr_i18n::FluentArgs::new();
        for a in &msg.args {
            match &a.value {
                pr_client::ArgValue::Text(t) => args.set(a.name.clone(), t.clone()),
                pr_client::ArgValue::Number(n) => args.set(a.name.clone(), *n),
            }
        }
        l10n.try_format(&msg.id, Some(&args))
    });
    match text {
        Some(t) => format!("{t} [{}]", e.code()),
        None => format!("{e}"),
    }
}

fn l10n() -> &'static pr_i18n::Localizer {
    L10N.get_or_init(|| pr_i18n::Localizer::new(pr_i18n::Locale::En))
}

/// A CLI user text from the I-01 catalogue.
pub(crate) fn tr(id: &str) -> String {
    plain(l10n().format(id, None))
}

/// Drops Fluent's isolation marks (U+2068, U+2069): terminal output.
fn plain(s: String) -> String {
    s.replace(['\u{2068}', '\u{2069}'], "")
}

/// A CLI user text with arguments.
pub(crate) fn tr_args(id: &str, args: &pr_i18n::FluentArgs<'_>) -> String {
    plain(l10n().format(id, Some(args)))
}

/// A CLI user text with one text argument.
pub(crate) fn tr_arg(id: &str, name: &str, value: &str) -> String {
    let mut a = pr_i18n::FluentArgs::new();
    a.set(name.to_owned(), value.to_owned());
    tr_args(id, &a)
}

/// A CLI user text with one number argument.
pub(crate) fn tr_num(id: &str, name: &str, value: usize) -> String {
    let mut a = pr_i18n::FluentArgs::new();
    a.set(name.to_owned(), value);
    tr_args(id, &a)
}

/// Waits for an API call and maps its error to a user text.
pub fn api<T>(f: ApiFuture<'_, T>) -> R<T> {
    block_on(f).map_err(|e| client_err(&e))
}

pub(crate) fn io_err(e: std::io::Error) -> String {
    format!("input/output error: {e}")
}

macro_rules! say {
    ($ctx:expr, $($arg:tt)*) => {
        { let _ = writeln!($ctx.out, $($arg)*); }
    };
}

/// Set when a prompt found no input (the session agent then lets the
/// calling process run the command, which can ask).
pub(crate) static NO_INPUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn password(prompt: &str) -> R<SecretString> {
    term::read_secret(prompt).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            NO_INPUT.store(true, std::sync::atomic::Ordering::SeqCst);
            // A newline after the prompt keeps the message on its own line.
            eprintln!();
            let mut args = pr_i18n::FluentArgs::new();
            args.set("prompt", prompt.trim().trim_end_matches(':').to_owned());
            tr_args("cli-no-secret-input", &args)
        } else {
            io_err(e)
        }
    })
}

/// The local vault opens whatever the server answers (ADR 0726); say so when
/// its answers were rejected.
fn warn_untrusted(s: &pr_client::Status) {
    if matches!(
        s.trust,
        TrustState::ServerUntrusted { .. } | TrustState::ServerIdentityMismatch
    ) {
        eprintln!("{} (`passreach status`).", tr("status-untrusted"));
    }
}

/// Makes sure the vault is unlocked; asks for the master password if not.
pub(crate) fn ensure_unlocked(ctx: &mut Ctx<'_>) -> R<()> {
    match ctx.client.status().lock {
        LockState::Unlocked => Ok(()),
        LockState::NoAccount => Err(
            "no account on this device: run `passreach init` or `passreach login` first".to_owned(),
        ),
        LockState::Locked => {
            for attempt in 0..3 {
                let pw = password("Master password: ")?;
                match block_on(ctx.client.unlock_with_password(pw)) {
                    Ok(s) => {
                        warn_untrusted(&s);
                        return Ok(());
                    }
                    Err(ClientError::WrongPassword { .. }) if attempt < 2 => {
                        eprintln!("Wrong password, try again.");
                    }
                    Err(e) => return Err(client_err(&e)),
                }
            }
            Err("unlock failed".to_owned())
        }
    }
}

/// The master password as proof for a sensitive action (ADR 0572). If the
/// vault is locked, the same entry unlocks it, so the user types it once.
pub(crate) fn unlock_for_proof(ctx: &mut Ctx<'_>) -> R<SecretString> {
    if ctx.client.status().lock != LockState::Locked {
        ensure_unlocked(ctx)?;
        return password("Master password: ");
    }
    for attempt in 0..3 {
        let pw = password("Master password: ")?;
        match block_on(ctx.client.unlock_with_password(pw.clone())) {
            Ok(s) => {
                warn_untrusted(&s);
                return Ok(pw);
            }
            Err(ClientError::WrongPassword { .. }) if attempt < 2 => {
                eprintln!("Wrong password, try again.");
            }
            Err(e) => return Err(client_err(&e)),
        }
    }
    Err("unlock failed".to_owned())
}

/// Opens the "confirm again" window for items with reprompt.
pub(crate) fn confirm_access(ctx: &Ctx<'_>) -> R<()> {
    eprintln!("This item asks for your master password again.");
    let pw = password("Master password: ")?;
    api(ctx
        .client
        .account()
        .confirm_access(AccessProof::Password(pw)))
}

/// Runs a call; if the item asks for the master password again, asks for it
/// and runs the call once more.
pub(crate) fn confirmed<T>(ctx: &Ctx<'_>, call: impl Fn() -> ClientResult<T>) -> R<T> {
    let r = match call() {
        Err(ClientError::RepromptRequired) => {
            confirm_access(ctx)?;
            call()
        }
        other => other,
    };
    r.map_err(|e| client_err(&e))
}

pub(crate) fn reveal(ctx: &Ctx<'_>, handle: &SecretHandle) -> R<SecretString> {
    confirmed(ctx, || block_on(ctx.client.vault().reveal(handle.clone())))
}

pub(crate) fn totp_code(ctx: &Ctx<'_>, id: &ItemId) -> R<pr_client::TotpCode> {
    confirmed(ctx, || block_on(ctx.client.totp().code(id.clone())))
}

fn this_device(args: &Args) -> DeviceInfo {
    let name = args.value("device-name").map_or_else(
        || {
            let host = std::process::Command::new("hostname")
                .arg("-s")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            match host {
                Some(h) => format!("PassReach CLI on {h}"),
                None => "PassReach CLI".to_owned(),
            }
        },
        str::to_owned,
    );
    let name: String = name.chars().take(DeviceInfo::MAX_NAME_CHARS).collect();
    DeviceInfo {
        name,
        platform: DevicePlatform::Cli,
    }
}

// --- item lookup -----------------------------------------------------------

pub(crate) fn all_items(ctx: &Ctx<'_>, view: ListView) -> R<Vec<ItemSummary>> {
    api(ctx.client.vault().list(ListFilter {
        view,
        ..ListFilter::default()
    }))
}

/// Finds one item by id, unique id prefix (at least 4 characters), exact
/// name (case-insensitive) or a search with exactly one hit.
pub(crate) fn resolve(ctx: &Ctx<'_>, query: &str, view: ListView) -> R<ItemId> {
    if let Ok(id) = ItemId::parse(query) {
        return Ok(id);
    }
    let items = all_items(ctx, view)?;
    let lower = query.to_lowercase();
    let by_name: Vec<&ItemSummary> = items
        .iter()
        .filter(|i| i.name.to_lowercase() == lower)
        .collect();
    if let [one] = by_name.as_slice() {
        return Ok(one.id.clone());
    }
    if by_name.len() > 1 {
        return Err(ambiguous(query, by_name.into_iter()));
    }
    if query.len() >= 4 && query.bytes().all(|b| b.is_ascii_hexdigit()) {
        let by_prefix: Vec<&ItemSummary> = items
            .iter()
            .filter(|i| i.id.as_str().starts_with(&lower))
            .collect();
        if let [one] = by_prefix.as_slice() {
            return Ok(one.id.clone());
        }
    }
    if view == ListView::All {
        let hits = api(ctx.client.vault().search(query))?;
        if let [one] = hits.as_slice() {
            return Ok(one.id.clone());
        }
        if !hits.is_empty() {
            return Err(ambiguous(query, hits.iter()));
        }
    }
    Err(format!("no item matches \"{query}\""))
}

fn ambiguous<'a>(query: &str, items: impl Iterator<Item = &'a ItemSummary>) -> String {
    let mut s = format!("\"{query}\" matches several items; use the id:\n");
    for i in items.take(20) {
        let _ = writeln!(s, "  {}  {}", short_id(&i.id), i.name);
    }
    s
}

pub(crate) fn short_id(id: &ItemId) -> &str {
    id.as_str().get(..8).unwrap_or(id.as_str())
}

// --- commands ----------------------------------------------------------------

/// `status`
pub fn status(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    let s = ctx.client.status();
    if args.flag("json") {
        let last_ok = if s.is_unlocked() {
            block_on(ctx.client.sync().state())
                .ok()
                .and_then(|st| st.last_ok)
        } else {
            None
        };
        crate::extra::print_json(ctx, &crate::extra::status_json(&s, last_ok));
        return Ok(());
    }
    let lock = match s.lock {
        LockState::NoAccount => "no account",
        LockState::Locked => "locked",
        LockState::Unlocked => "unlocked",
    };
    say!(ctx, "Vault:        {lock}");
    if let Some(a) = &s.account {
        say!(ctx, "Account:      {}", a.account_id);
        say!(ctx, "This device:  {}", a.device_id);
        say!(ctx, "Servers:      {}", a.server_urls.join(", "));
        say!(ctx, "Fingerprint:  {}", a.server_fingerprint.join(" "));
    }
    let trust = match &s.trust {
        TrustState::Ok => "ok".to_owned(),
        TrustState::ServerBehind => "server behind (re-uploading)".to_owned(),
        TrustState::Restoring => "restoring".to_owned(),
        TrustState::ServerUntrusted { reason } => format!("SERVER UNTRUSTED ({reason:?})"),
        TrustState::ServerIdentityMismatch => "SERVER IDENTITY MISMATCH".to_owned(),
        TrustState::GrantRejected => "key grant rejected".to_owned(),
    };
    say!(ctx, "Server trust: {trust}");
    let last_ok = if s.is_unlocked() {
        block_on(ctx.client.sync().state())
            .ok()
            .and_then(|st| st.last_ok)
    } else {
        None
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for line in sync_lines(&s, last_ok, now) {
        say!(ctx, "{line}");
    }
    // R-02: an open rotation is reminded until its new kit is confirmed.
    if s.is_unlocked()
        && let Ok(Some(p)) = block_on(ctx.client.account().rotation_state())
    {
        say!(
            ctx,
            "Key rotation: open ({} of {} items re-encrypted); the new emergency kit is not \
             confirmed yet: `passreach kit`, then `passreach rotate confirm-kit`.",
            p.done,
            p.total
        );
    }
    Ok(())
}

/// The sync part of `status` in plain words (I-01 status texts): connection,
/// changes waiting for the server, last successful sync and conflicts.
pub(crate) fn sync_lines(s: &pr_client::Status, last_ok: Option<u64>, now: u64) -> Vec<String> {
    use pr_client::Connection;
    let mut out = Vec::new();
    let conn = match s.connection {
        Connection::Online => "online, connected to the server",
        Connection::Syncing => "online, syncing now",
        Connection::Offline => "offline, changes will be sent later",
    };
    out.push(format!("Connection:   {conn}"));
    if !s.is_unlocked() {
        return out;
    }
    out.push(match s.pending_writes {
        0 => "Pending:      none, the server has all changes".to_owned(),
        1 => "Pending:      1 change waiting for the server".to_owned(),
        n => format!("Pending:      {n} changes waiting for the server"),
    });
    out.push(format!("Last sync:    {}", ago(last_ok, now)));
    out.push(match s.conflicts {
        0 => "Conflicts:    none".to_owned(),
        1 => "Conflicts:    1 item changed on two devices, please check it".to_owned(),
        n => format!("Conflicts:    {n} items changed on two devices, please check them"),
    });
    out
}

/// "never", "just now", "5 minutes ago", ...
fn ago(last_ok: Option<u64>, now: u64) -> String {
    let Some(t) = last_ok else {
        return "not yet on this device".to_owned();
    };
    let d = now.saturating_sub(t);
    let unit = |n: u64, one: &str, many: &str| {
        if n == 1 {
            format!("1 {one} ago")
        } else {
            format!("{n} {many} ago")
        }
    };
    match d {
        0..=59 => "just now".to_owned(),
        60..=3599 => unit(d / 60, "minute", "minutes"),
        3600..=86_399 => unit(d / 3600, "hour", "hours"),
        _ => unit(d / 86_400, "day", "days"),
    }
}

/// `init [<invite-link>]`
pub fn init(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["yes"], &["device-name"])?;
    let link = match args.arg(0) {
        Some(l) => l.to_owned(),
        None => default_invite(ctx)?,
    };
    if link.starts_with("https://") || link.starts_with("http://") {
        return Err(
            "PassReach accounts are created with an invitation link from your server \
             (passreach:invite?u=…&f=…&t=…), not a plain URL. Ask your server admin for one \
             (`passreach-admin invite`)."
                .to_owned(),
        );
    }
    let info = api(ctx.client.onboarding().inspect_invite(&link))?;
    say!(ctx, "Server:       {}", info.server_urls.join(", "));
    say!(ctx, "Fingerprint:  {}", info.fingerprint.join(" "));
    say!(
        ctx,
        "Compare the fingerprint with the one your server admin gave you."
    );
    if !args.flag("yes") && !term::confirm("Does it match?", false).map_err(io_err)? {
        return Err("aborted: fingerprint not confirmed".to_owned());
    }
    let pw = term::read_new_secret("New master password: ", "Repeat master password: ")
        .map_err(io_err)?;
    let kit = api(ctx
        .client
        .onboarding()
        .create_account(&link, pw, this_device(args)))?;
    say!(ctx, "");
    say!(
        ctx,
        "Account created. EMERGENCY KIT — store it offline (print it or write it down):"
    );
    say!(ctx, "  Account ID:          {}", kit.account_id);
    say!(ctx, "  Servers:             {}", kit.server_urls.join(", "));
    say!(
        ctx,
        "  Server fingerprint:  {}",
        kit.server_fingerprint.join(" ")
    );
    say!(ctx, "  Account Secret Key:  {}", kit.secret_key.expose());
    say!(ctx, "  Kit link:            {}", kit.link.expose());
    say!(ctx, "");
    say!(
        ctx,
        "To sign in on a new device without another device at hand you need the whole"
    );
    say!(
        ctx,
        "kit link and your master password. Nobody, not even the server, can recover them."
    );
    say!(
        ctx,
        "`passreach kit` shows the kit again later (it asks for the master password)."
    );
    let _ = ctx.out.flush();
    loop {
        match term::read_line("Type \"saved\" once the kit is stored: ").map_err(io_err)? {
            Some(s) if s.trim().eq_ignore_ascii_case("saved") => break,
            Some(_) => {}
            None => {
                eprintln!(
                    "Kit not confirmed. The account works; `passreach kit` shows the kit again."
                );
                return Ok(());
            }
        }
    }
    api(ctx.client.onboarding().confirm_kit_stored())?;
    say!(
        ctx,
        "Done. Next: `passreach unlock` starts a session (15 min), \
         `passreach add <name> --url <address>` adds a login."
    );
    Ok(())
}

#[cfg(feature = "fake")]
fn default_invite(ctx: &Ctx<'_>) -> R<String> {
    let _ = ctx;
    eprintln!("(no invitation given; using the fake server's demo invitation)");
    Ok(pr_client::fake::FakeClient::INVITE_LINK.to_owned())
}

#[cfg(not(feature = "fake"))]
fn default_invite(_ctx: &Ctx<'_>) -> R<String> {
    Err("usage: passreach init <invitation-link>".to_owned())
}

/// The kit link in `text`: the `passreach:kit?…` word if there is one (a
/// file from `passreach kit --out` or the extension's kit file), else the
/// trimmed text.
pub(crate) fn kit_link_in(text: &str) -> &str {
    text.split_whitespace()
        .find(|w| w.starts_with("passreach:kit?"))
        .unwrap_or_else(|| text.trim())
}

/// `login [--kit-file <path>]`: a further device with the emergency kit.
pub fn login(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["device-name", "kit-file"])?;
    let kit = match args.value("kit-file") {
        Some(path) => {
            let raw = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(io_err)?);
            SecretString::from(kit_link_in(&raw).to_owned())
        }
        None => {
            eprintln!(
                "Enter the kit link (passreach:kit?…) from your emergency kit; on a signed-in \
                 device `passreach kit` shows it."
            );
            password("Kit link: ")?
        }
    };
    let bare = !kit.expose().starts_with("passreach:kit?");
    let pw = password("Master password: ")?;
    let status = block_on(ctx.client.onboarding().login_with_emergency_kit(
        kit,
        pw,
        this_device(args),
    ))
    .map_err(|e| match e {
        ClientError::InvalidInput { .. } if bare => format!(
            "{}: this needs the whole kit link (it starts with passreach:kit?); the Account \
             Secret Key alone does not name the server and account",
            client_err(&e)
        ),
        e => client_err(&e),
    })?;
    say!(ctx, "Signed in; this device has joined the account.");
    if let Some(a) = status.account {
        say!(ctx, "Account: {}  Device: {}", a.account_id, a.device_id);
    }
    Ok(())
}

const DEVICES_USAGE: &str = "usage: passreach devices [list] | passreach devices revoke <device> \
     [--yes] [--revoke-only] [--keep <device>]... [--drop <device>]... [--out PATH]";

/// `devices [list] | devices revoke <device> …` (`08` §7.3).
pub fn devices(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    match args.arg(0) {
        None | Some("list" | "ls") => devices_list(ctx, args),
        Some("revoke" | "rm") => devices_revoke(ctx, args),
        _ => Err(DEVICES_USAGE.to_owned()),
    }
}

fn devices_list(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let list = api(ctx.client.devices().list())?;
    if args.flag("json") {
        crate::extra::print_json(ctx, &crate::extra::devices_json(&list));
        return Ok(());
    }
    for d in &list {
        let id = d.id.to_string();
        let seen = d.last_seen.map_or_else(|| "-".to_owned(), seen_ago);
        let mut mark = String::new();
        if d.this_device {
            mark.push_str("  (this device)");
        }
        if d.revoked {
            mark.push_str("  (revoked)");
        }
        say!(
            ctx,
            "{}  {:<24} {:<9} last seen {seen}{mark}",
            id.get(..8).unwrap_or(&id),
            d.name,
            format!("{:?}", d.platform),
        );
    }
    Ok(())
}

/// "just now", "5 min ago", "3 h ago", "2 days ago" from Unix seconds.
fn seen_ago(t: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match now.saturating_sub(t) {
        s if s < 60 => "just now".to_owned(),
        s if s < 3600 => format!("{} min ago", s / 60),
        s if s < 86_400 => format!("{} h ago", s / 3600),
        s => format!("{} days ago", s / 86_400),
    }
}

fn find_device<'a>(list: &'a [Device], query: &str) -> R<&'a Device> {
    let q = query.to_lowercase();
    let hits: Vec<&Device> = list
        .iter()
        .filter(|d| {
            let id = d.id.to_string();
            id == q || (q.len() >= 4 && id.starts_with(&q)) || d.name.to_lowercase() == q
        })
        .collect();
    match hits.as_slice() {
        [d] => Ok(d),
        [] => Err(format!(
            "no device matches \"{query}\" (see `passreach devices`)"
        )),
        _ => Err(format!("\"{query}\" matches several devices: use the id")),
    }
}

/// The UTC day of a Unix time, `2026-01-31` (days to civil date after
/// Howard Hinnant).
pub(crate) fn day(t: u64) -> String {
    let z = t / 86_400 + 719_468;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = z / 146_097 * 400 + yoe + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Shows the devices that stay and those that are removed, each with the
/// date it was added and by whom, and returns the choice after `--keep` and
/// `--drop` (SCR-15). Asks for confirmation unless `yes`.
pub(crate) fn choose_stay(
    ctx: &mut Ctx<'_>,
    args: &Args,
    preview: &StayPreview,
    yes: bool,
) -> R<StayChoice> {
    let all: Vec<Device> = preview.devices.iter().map(|d| d.device.clone()).collect();
    let picked = |name: &str| -> R<Vec<DeviceId>> {
        args.all(name)
            .iter()
            .map(|q| find_device(&all, q).map(|d| d.id.clone()))
            .collect()
    };
    let (keep, drop) = (picked("keep")?, picked("drop")?);
    if keep.iter().any(|d| drop.contains(d)) {
        return Err("a device cannot be in both --keep and --drop".to_owned());
    }
    if all.iter().any(|d| d.this_device && drop.contains(&d.id)) {
        return Err("this device always stays; revoke it from another device".to_owned());
    }
    let stays =
        |d: &StayDevice| (d.stays || keep.contains(&d.device.id)) && !drop.contains(&d.device.id);
    for (title, staying) in [
        ("These devices stay:", true),
        ("These are removed too:", false),
    ] {
        let group: Vec<_> = preview
            .devices
            .iter()
            .filter(|d| stays(d) == staying)
            .collect();
        if group.is_empty() {
            continue;
        }
        say!(ctx, "{title}");
        for d in group {
            let id = d.device.id.to_string();
            let by = match &d.added_by {
                AddedBy::FirstDevice => "the first device".to_owned(),
                AddedBy::Device { name, id } => {
                    let id = id.to_string();
                    format!("added by \"{name}\" ({})", id.get(..8).unwrap_or(&id))
                }
                AddedBy::KitOrRecoveryCode => {
                    "signed in with the emergency kit or recovery code".to_owned()
                }
            };
            let why = match d.doubt {
                Some(StayDoubt::AddedBySuspect) => "  (added through a removed device)",
                Some(StayDoubt::Unattributed) => "  (a removed device could have added it)",
                None if d.device.this_device => "  (this device)",
                None => "",
            };
            say!(
                ctx,
                "  {}  {:<24} {}, {by}{why}",
                id.get(..8).unwrap_or(&id),
                d.device.name,
                day(d.added_at),
            );
        }
    }
    if !yes
        && !term::confirm(
            "Do you know every device that stays, and is the list right?",
            false,
        )
        .map_err(io_err)?
    {
        return Err(
            "nothing was changed; choose with --keep <device> and --drop <device>".to_owned(),
        );
    }
    Ok(StayChoice {
        head_seq: preview.head_seq,
        remaining: preview
            .devices
            .iter()
            .filter(|d| stays(d))
            .map(|d| d.device.id.clone())
            .collect(),
    })
}

fn devices_revoke(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["yes", "revoke-only"], &["keep", "drop", "out"])?;
    let query = args.arg(1).ok_or(DEVICES_USAGE)?;
    ensure_unlocked(ctx)?;
    let list = api(ctx.client.devices().list())?;
    let d = find_device(&list, query)?.clone();
    if d.this_device {
        return Err("this is the device you are using; revoke it from another device".to_owned());
    }
    if d.revoked {
        return Err(format!("\"{}\" is already revoked", d.name));
    }
    let yes = args.flag("yes");
    // Without an answer the safe variant: new keys.
    let was_unlocked = if args.flag("revoke-only") {
        WasUnlocked::No
    } else if yes {
        WasUnlocked::Unsure
    } else {
        let locked = term::confirm(
            &format!(
                "Was \"{}\" surely locked (nobody could open the vault on it)?",
                d.name
            ),
            false,
        )
        .map_err(io_err)?;
        if locked {
            WasUnlocked::No
        } else {
            WasUnlocked::Yes
        }
    };
    if was_unlocked == WasUnlocked::No {
        say!(
            ctx,
            "Revoke only: \"{}\" can no longer reach the server, but the keys stay the same. \
             This does not stop anyone who already has the keys from that device: they can \
             still read what they copied. If in doubt, run this again without that answer \
             (or without --revoke-only) to rotate the keys.",
            d.name
        );
    } else {
        say!(
            ctx,
            "\"{}\" may have been unlocked: the account keys are rotated, every item \
             is re-encrypted, and you get a new emergency kit.",
            d.name
        );
    }
    let preview = api(ctx.client.devices().stay_preview(Some(d.id.clone())))?;
    let stay = choose_stay(ctx, args, &preview, yes)?;
    eprintln!("Revoking needs the master password (not a PIN or passkey).");
    let pw = password("Master password: ")?;
    let out = api(ctx.client.devices().revoke(
        d.id.clone(),
        was_unlocked,
        stay,
        AccessProof::Password(pw.clone()),
    ))?;
    if out.rotation_started {
        say!(ctx, "Device \"{}\" revoked and the keys rotated.", d.name);
        let file = args.value("out");
        finish_rotation(ctx, pw, file, yes && file.is_some())?;
        if !out.change_passwords.is_empty() {
            say!(
                ctx,
                "The revoked device could read these passwords; change them on their sites:"
            );
            for i in &out.change_passwords {
                say!(ctx, "  {}", i.name);
            }
        }
    } else {
        say!(
            ctx,
            "Device \"{}\" revoked: the server refuses it from now on. The keys were not changed.",
            d.name
        );
    }
    if out.offer_new_recovery_code {
        say!(
            ctx,
            "A recovery code is set up: if it was ever typed on that device, replace it."
        );
    }
    Ok(())
}

/// `pair start | pair join [--link-file PATH]`: device pairing
/// (`spec/protocol.md` §9.1).
pub fn pair(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    match args.arg(0) {
        Some("start") => pair_start(ctx, args),
        Some("join") => pair_join(ctx, args),
        _ => Err("usage: passreach pair start | passreach pair join [--link-file PATH]".to_owned()),
    }
}

fn pair_start(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let offer = api(ctx.client.devices().start_pairing())?;
    say!(
        ctx,
        "Open this pairing link on the new device (`passreach pair join`):"
    );
    say!(ctx, "");
    say!(ctx, "  {}", offer.link.expose());
    say!(ctx, "");
    say!(
        ctx,
        "The link is a secret for 10 minutes: share it only with your new device."
    );
    eprintln!("Waiting for the new device to answer (Ctrl-C cancels)…");
    let peer = loop {
        // The mailbox is polled without a session: at most 30 such
        // requests a minute per address (spec/api.md §1.6).
        match block_on(ctx.client.devices().pairing_status(offer.id.clone())) {
            Ok(st) => {
                if let Some(p) = st.peer {
                    break p;
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Err(ClientError::Server { code }) if code == "RateLimited" => {
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
            Err(e) => return Err(client_err(&e)),
        }
    };
    say!(ctx, "New device: {} ({:?})", peer.name, peer.platform);
    say!(ctx, "Safety number: {}", peer.safety_number);
    let same = term::confirm(
        "Does the new device show exactly the same safety number?",
        false,
    )
    .map_err(io_err)?;
    if !same {
        let _ = block_on(ctx.client.devices().confirm_pairing(
            offer.id,
            false,
            AccessProof::Password(SecretString::from(String::new())),
        ));
        return Err("pairing cancelled; nothing was handed over".to_owned());
    }
    eprintln!("Approving hands the account keys to the new device.");
    for attempt in 0..3 {
        let pw = password("Master password: ")?;
        eprintln!("Waiting for the new device to confirm too…");
        match block_on(ctx.client.devices().confirm_pairing(
            offer.id.clone(),
            true,
            AccessProof::Password(pw),
        )) {
            Ok(dev) => {
                say!(ctx, "Device \"{}\" added to the account.", dev.name);
                return Ok(());
            }
            Err(ClientError::WrongPassword { .. }) if attempt < 2 => {
                eprintln!("Wrong password, try again.");
            }
            Err(e) => return Err(client_err(&e)),
        }
    }
    Err("pairing not approved".to_owned())
}

fn pair_join(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["device-name", "link-file"])?;
    let link = match args.value("link-file") {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(io_err)?;
            SecretString::from(raw.trim().to_owned())
        }
        None => password("Pairing link (passreach:pair?…): ")?,
    };
    let session = api(ctx
        .client
        .onboarding()
        .pair_as_new_device(link, this_device(args)))?;
    say!(ctx, "Safety number: {}", session.safety_number);
    let same = term::confirm(
        "Does the other device show exactly the same safety number?",
        false,
    )
    .map_err(io_err)?;
    if same {
        eprintln!("Now approve on the other device with the master password…");
    }
    let status = api(ctx.client.onboarding().confirm_pairing(session.id, same))?;
    say!(
        ctx,
        "Paired; this device has joined the account and is unlocked."
    );
    if let Some(a) = status.account {
        say!(ctx, "Account: {}  Device: {}", a.account_id, a.device_id);
    }
    Ok(())
}

/// `unlock`
pub fn unlock(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    if ctx.client.status().is_unlocked() {
        say!(ctx, "Already unlocked.");
        return Ok(());
    }
    ensure_unlocked(ctx)?;
    if ctx.shell {
        say!(ctx, "Unlocked.");
    } else {
        say!(
            ctx,
            "Password correct. Each command asks again; use `passreach shell` to stay unlocked."
        );
    }
    Ok(())
}

/// `lock`
pub fn lock(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    api(ctx.client.lock())?;
    say!(ctx, "Locked.");
    Ok(())
}

pub(crate) fn print_list(ctx: &mut Ctx<'_>, args: &Args, items: &[ItemSummary]) {
    if args.flag("json") {
        crate::extra::print_json(ctx, &crate::extra::items_json(items));
        return;
    }
    if items.is_empty() {
        say!(ctx, "(no items)");
        return;
    }
    let width = items
        .iter()
        .map(|i| i.name.chars().count())
        .max()
        .unwrap_or(0)
        .min(40);
    for i in items {
        let mut marks = String::new();
        if i.favorite {
            marks.push('*');
        }
        if i.has_totp {
            marks.push('T');
        }
        if i.pending {
            marks.push('^');
        }
        if i.has_conflict {
            marks.push('!');
        }
        let name: String = i.name.chars().take(40).collect();
        let sub = i.subtitle.as_deref().unwrap_or("");
        let host = i.host.as_deref().unwrap_or("");
        say!(
            ctx,
            "{}  {:<width$}  {:<4} {:<10} {}  {}",
            short_id(&i.id),
            name,
            marks,
            i.template,
            sub,
            host
        );
    }
    say!(ctx, "{} item(s)", items.len());
}

/// `ls [--favorites|--archive|--trash] [--tag <tag>]`
pub fn ls(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["favorites", "archive", "trash", "codes"], &["tag"])?;
    ensure_unlocked(ctx)?;
    let view = if args.flag("trash") {
        ListView::Trash
    } else if args.flag("archive") {
        ListView::Archive
    } else if args.flag("favorites") {
        ListView::Favorites
    } else if args.flag("codes") {
        ListView::Codes
    } else {
        ListView::All
    };
    let items = api(ctx.client.vault().list(ListFilter {
        view,
        tag: args.value("tag").map(str::to_owned),
        ..ListFilter::default()
    }))?;
    print_list(ctx, args, &items);
    Ok(())
}

/// `search <terms…>`
pub fn search(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let query = args.rest().ok_or("usage: passreach search <terms…>")?;
    ensure_unlocked(ctx)?;
    let items = api(ctx.client.vault().search(&query))?;
    print_list(ctx, args, &items);
    Ok(())
}

/// `match <url>`: the items for a page address by the autofill rules
/// (`spec/protocol.md` §13, `pr-match`): "Here" (fill at once) and
/// "Related" (same site or an equivalent domain; fill after a confirmation).
pub fn match_url(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let url = args.rest().ok_or("usage: passreach match <url>")?;
    let url = if url.contains("://") {
        url
    } else {
        format!("https://{url}")
    };
    let origin = pr_client::Origin::parse(&url).map_err(|_| format!("not a web address: {url}"))?;
    ensure_unlocked(ctx)?;
    let c = api(ctx.client.autofill().candidates(pr_client::Site::Web {
        origin,
        url: Some(url.clone()),
    }))?;
    let hits: Vec<ItemSummary> = c.hits.into_iter().map(|x| x.item).collect();
    let related: Vec<ItemSummary> = c.related.into_iter().map(|x| x.item).collect();
    say!(ctx, "Here:");
    print_list(ctx, args, &hits);
    if !related.is_empty() {
        say!(ctx, "Related sites (fill only after confirming):");
        print_list(ctx, args, &related);
    }
    Ok(())
}

/// `get <item> [--show]`
/// `passreach totp <item>`: the current one-time code with the seconds it
/// stays valid.
pub fn totp(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let query = args.rest().ok_or("usage: passreach totp <item>")?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)?;
    let code = totp_code(ctx, &id).map_err(|e| {
        if e.contains("NotFound") {
            let mut a = pr_i18n::FluentArgs::new();
            a.set("item", query.clone());
            a.set("option", "--totp");
            tr_args("cli-totp-none", &a)
        } else {
            e
        }
    })?;
    if args.flag("json") {
        crate::extra::print_json(
            ctx,
            &serde_json::json!({
                "code": code.code.expose(),
                "remaining": code.remaining,
                "period": code.period,
            }),
        );
        return Ok(());
    }
    say!(
        ctx,
        "{}  ({} s left of {} s)",
        code.code.expose(),
        code.remaining,
        code.period
    );
    Ok(())
}

pub fn get(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["show"], &[])?;
    let query = args.rest().ok_or("usage: passreach get <item> [--show]")?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)?;
    let item = api(ctx.client.vault().get(id.clone()))?;
    let show = args.flag("show");
    if args.flag("json") {
        let v = crate::extra::item_json(ctx, &item, show)?;
        crate::extra::print_json(ctx, &v);
        return Ok(());
    }
    let s = &item.summary;
    say!(ctx, "Name:      {}", s.name);
    say!(ctx, "ID:        {}", s.id);
    say!(ctx, "Type:      {}", s.template);
    for u in &item.uris {
        say!(ctx, "URL:       {}", u.uri);
    }
    if !s.tags.is_empty() {
        say!(ctx, "Tags:      {}", s.tags.join(", "));
    }
    for f in &item.fields {
        let label = format!("{}:", f.label);
        let value = match &f.value {
            FieldValue::Plain { value } => value.clone(),
            FieldValue::Hidden { handle } => {
                if f.kind == FieldKind::Totp && !show {
                    // The current code is short-lived; it shows without
                    // --show unless the item asks to confirm access first.
                    match block_on(ctx.client.totp().code(id.clone())) {
                        Ok(code) => format!("{} ({} s left)", code.code.expose(), code.remaining),
                        Err(_) => "******** (--show to reveal)".to_owned(),
                    }
                } else if !show {
                    "******** (--show to reveal)".to_owned()
                } else if f.kind == FieldKind::Totp {
                    let code = totp_code(ctx, &id)?;
                    format!("{} ({} s left)", code.code.expose(), code.remaining)
                } else {
                    reveal(ctx, handle)?.expose().to_owned()
                }
            }
            FieldValue::Linked { broken, .. } => {
                if *broken {
                    "(broken link)".to_owned()
                } else {
                    "(linked field)".to_owned()
                }
            }
        };
        say!(ctx, "{label:<10} {value}");
    }
    if !item.notes.is_empty() {
        say!(ctx, "Notes:");
        for line in item.notes.lines() {
            say!(ctx, "  {line}");
        }
    }
    for p in &item.passkeys {
        say!(ctx, "Passkey:   {} ({})", p.rp_id, p.user_name);
    }
    if !item.attachments.is_empty() {
        say!(ctx, "Attachments: {}", item.attachments.len());
        for a in &item.attachments {
            say!(ctx, "  {} ({} bytes)", a.name, a.size);
        }
    }
    if !item.conflicts.is_empty() {
        say!(
            ctx,
            "Conflicts:   {} (see: passreach conflicts)",
            item.conflicts.len()
        );
    }
    if s.trashed_at.is_some() {
        say!(ctx, "(in the trash)");
    }
    Ok(())
}

pub(crate) fn first_field<'a>(
    item: &'a ItemView,
    kind: &FieldKind,
) -> Option<&'a pr_client::FieldView> {
    item.fields.iter().find(|f| &f.kind == kind)
}

/// `copy <item> [--field <label>]`: the password (or another field) to the
/// clipboard, cleared after 30 s.
pub fn copy(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["field"])?;
    let query = args
        .rest()
        .ok_or("usage: passreach copy <item> [--field <label>]")?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)?;
    let item = api(ctx.client.vault().get(id.clone()))?;
    let field = match args.value("field") {
        Some(label) => item
            .fields
            .iter()
            .find(|f| f.label.eq_ignore_ascii_case(label))
            .ok_or_else(|| format!("the item has no field \"{label}\""))?,
        None => first_field(&item, &FieldKind::Password)
            .ok_or("the item has no password field; use --field <label>")?,
    };
    let value = match &field.value {
        FieldValue::Plain { value } => SecretString::from(value.as_str()),
        FieldValue::Hidden { .. } if field.kind == FieldKind::Totp => totp_code(ctx, &id)?.code,
        FieldValue::Hidden { handle } => reveal(ctx, handle)?,
        FieldValue::Linked { .. } => return Err("cannot copy a linked field".to_owned()),
    };
    term::copy_with_timeout(&value, CLIPBOARD_SECS).map_err(io_err)?;
    say!(
        ctx,
        "{} of \"{}\" copied; the clipboard is cleared in {CLIPBOARD_SECS} s.",
        field.label,
        item.summary.name
    );
    Ok(())
}

/// Generator flags shared by `generate`, `add` and `edit`.
const GEN_FLAGS: &[&str] = &[
    "no-symbols",
    "no-upper",
    "no-lower",
    "no-digits",
    "easy",
    "capitalize",
    "number",
];
/// Generator options with a value.
const GEN_VALUES: &[&str] = &["length", "words", "separator"];

fn with<'a>(base: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
    base.iter().chain(extra).copied().collect()
}

fn num(args: &Args, key: &str) -> R<Option<u32>> {
    args.value(key)
        .map(|v| v.parse().map_err(|_| format!("--{key}: not a number: {v}")))
        .transpose()
}

/// What the generator flags ask for: a passphrase if `--words` (or a
/// passphrase-only flag) is given, else a password.
enum GenSpec {
    Password(PasswordOptions),
    Passphrase(PassphraseOptions),
}

fn gen_spec(args: &Args) -> R<GenSpec> {
    let phrase = args.value("words").is_some()
        || args.value("separator").is_some()
        || args.flag("capitalize")
        || args.flag("number");
    let pw_only = args.value("length").is_some()
        || ["no-symbols", "no-upper", "no-lower", "no-digits", "easy"]
            .iter()
            .any(|f| args.flag(f));
    if phrase && pw_only {
        return Err(
            "choose either a password (--length, --no-…, --easy) or a passphrase (--words, --separator, --capitalize, --number)"
                .to_owned(),
        );
    }
    if phrase {
        let mut o = PassphraseOptions::default();
        if let Some(w) = num(args, "words")? {
            o.words = w;
        }
        if let Some(s) = args.value("separator") {
            o.separator = s.to_owned();
        }
        o.capitalize = args.flag("capitalize");
        o.include_number = args.flag("number");
        return Ok(GenSpec::Passphrase(o));
    }
    let mut o = PasswordOptions::default();
    if let Some(l) = num(args, "length")? {
        o.length = l;
    }
    o.symbols = !args.flag("no-symbols");
    o.uppercase = !args.flag("no-upper");
    o.lowercase = !args.flag("no-lower");
    o.digits = !args.flag("no-digits");
    o.easy_to_type = args.flag("easy");
    Ok(GenSpec::Password(o))
}

/// Entropy estimate in bits for a spec (pr-gen; the client generates the
/// value, this only describes the options).
fn gen_entropy(spec: &GenSpec) -> Option<f64> {
    match spec {
        GenSpec::Password(o) => pr_gen::password_entropy(&pr_gen::PasswordSpec {
            length: o.length,
            upper: o.uppercase,
            lower: o.lowercase,
            digits: o.digits,
            symbols: o.symbols,
            avoid_ambiguous: o.easy_to_type,
        })
        .ok(),
        GenSpec::Passphrase(o) => pr_gen::passphrase_entropy(&pr_gen::PassphraseSpec {
            words: o.words,
            separator: o.separator.clone(),
            capitalize: o.capitalize,
            include_number: o.include_number,
        })
        .ok(),
    }
}

fn run_gen(ctx: &Ctx<'_>, spec: &GenSpec) -> R<SecretString> {
    match spec {
        GenSpec::Password(o) => api(ctx.client.generator().password(o.clone())),
        GenSpec::Passphrase(o) => api(ctx.client.generator().passphrase(o.clone())),
    }
}

fn generated_password(ctx: &Ctx<'_>, args: &Args) -> R<SecretString> {
    run_gen(ctx, &gen_spec(args)?)
}

/// `add --type T <name> [--field Label=value]…`: an item of any template.
/// `Label` is the field's label or its kind (`card_number`, `email`, ...).
/// Template fields not given with `--field` are asked for (empty leaves the
/// field empty). Hidden fields (card number, PIN, private key, ...) are never
/// taken from the command line, where shell history would keep them; they
/// are always read without echo.
fn add_typed(ctx: &mut Ctx<'_>, args: &Args, t: &str, name: String) -> R<()> {
    let templates = api(ctx.client.templates().list())?;
    let Some(tpl) = templates.iter().find(|x| x.id == t) else {
        let ids: Vec<_> = templates.iter().map(|x| x.id.as_str()).collect();
        return Err(format!("unknown type \"{t}\"; types: {}", ids.join(", ")));
    };
    let mut given: Vec<(String, String)> = Vec::new();
    for f in args.all("field") {
        let (l, v) = f
            .split_once('=')
            .ok_or_else(|| format!("--field needs Label=value, got \"{f}\""))?;
        given.push((l.trim().to_owned(), v.to_owned()));
    }
    // `--key-file PATH`: an SSH key item from a key file (and `PATH.pub`).
    let mut key_file = match args.value("key-file") {
        Some(path) => {
            if !tpl.fields.iter().any(|f| f.kind == FieldKind::SshPrivate) {
                return Err(format!(
                    "usage: --key-file needs an SSH key type, not \"{t}\""
                ));
            }
            let private = zeroize::Zeroizing::new(
                std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?,
            );
            let public = std::fs::read_to_string(format!("{path}.pub")).ok();
            Some((SecretString::new(private.trim_end()), public))
        }
        None => None,
    };
    let mut fields = Vec::new();
    for tf in &tpl.fields {
        let pos = given
            .iter()
            .position(|(l, _)| l.eq_ignore_ascii_case(&tf.label) || l == tf.kind.name());
        let from_file = match (&mut key_file, &tf.kind) {
            (Some((private, _)), FieldKind::SshPrivate) if pos.is_none() => {
                Some(std::mem::replace(private, SecretString::new("")))
            }
            (Some((_, public)), FieldKind::SshPublic) if pos.is_none() => {
                public.take().map(|p| SecretString::new(p.trim()))
            }
            _ => None,
        };
        let value = if let Some(v) = from_file {
            v
        } else if key_file.is_some() && pos.is_none() {
            // `--key-file` asks nothing: fields not in the file or a
            // `--field` stay empty (the same in the CLI session agent).
            SecretString::new("")
        } else if tf.sensitive {
            if pos.is_some() {
                return Err(format!(
                    "\"{}\" is a hidden field; leave out --field and type it at the prompt",
                    tf.label
                ));
            }
            match term::read_secret(&format!("{} (hidden, empty to skip): ", tf.label)) {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => SecretString::new(""),
                Err(e) => return Err(io_err(e)),
            }
        } else if let Some(i) = pos {
            SecretString::new(given.remove(i).1.as_str())
        } else {
            let line = term::read_line(&format!("{} (empty to skip): ", tf.label))
                .map_err(io_err)?
                .unwrap_or_default();
            SecretString::new(line.as_str())
        };
        fields.push(FieldDraft {
            field_id: None,
            kind: tf.kind.clone(),
            label: tf.label.clone(),
            section: None,
            sensitive: tf.sensitive,
            value: FieldInput::Set(value),
        });
    }
    // Extra `--field`s become custom text fields.
    for (l, v) in given {
        fields.push(FieldDraft::new(FieldKind::Text, &l, &v));
    }
    let draft = ItemDraft {
        template: tpl.id.clone(),
        name,
        fields,
        uris: if tpl.has_uris {
            args.all("url")
                .iter()
                .map(|u| UriView {
                    uri: u.clone(),
                    match_mode: MatchMode::Host,
                })
                .collect()
        } else {
            Vec::new()
        },
        tags: args.all("tag").to_vec(),
        notes: args.value("notes").unwrap_or_default().to_owned(),
        favorite: args.flag("favorite"),
        ..ItemDraft::default()
    };
    let item = api(ctx.client.vault().create(draft))?;
    say!(
        ctx,
        "Added {} \"{}\" ({}).",
        tpl.name,
        item.summary.name,
        short_id(&item.summary.id)
    );
    Ok(())
}

/// Asks for a new item password; empty means "generate one".
fn new_password(ctx: &Ctx<'_>, args: &Args) -> R<(SecretString, bool)> {
    if args.flag("generate") {
        return Ok((generated_password(ctx, args)?, true));
    }
    let pw = term::read_new_secret("Password (empty to generate one): ", "Repeat password: ")
        .map_err(io_err)?;
    if pw.is_empty() {
        Ok((generated_password(ctx, args)?, true))
    } else {
        Ok((pw, false))
    }
}

/// `add <name> [--url U] [--username U] [--generate [--length N]] [--tag T]… [--notes N]`
pub fn add(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(
        &with(
            &["generate", "favorite", "note", "totp", "reprompt"],
            GEN_FLAGS,
        ),
        &with(
            &[
                "url", "username", "tag", "notes", "type", "field", "key-file",
            ],
            GEN_VALUES,
        ),
    )?;
    let name = args.rest().ok_or(
        "usage: passreach add <name> [--type T] [--field Label=value]… [--key-file PATH] [--note] [--url U] \
         [--username U] [--generate] [--totp] [--tag T] [--notes N]",
    )?;
    ensure_unlocked(ctx)?;
    if let Some(t) = args.value("type")
        && t != "login"
    {
        return add_typed(ctx, args, t, name);
    }
    let note = args.flag("note");
    if note && (args.value("username").is_some() || args.flag("generate") || args.flag("totp")) {
        return Err("usage: a --note has no username, password or one-time code".to_owned());
    }
    let mut fields = Vec::new();
    if let Some(u) = args.value("username") {
        fields.push(FieldDraft::new(FieldKind::Username, "Username", u));
    }
    let generated = if note {
        false
    } else {
        let (pw, generated) = new_password(ctx, args)?;
        fields.push(FieldDraft {
            field_id: None,
            kind: FieldKind::Password,
            label: "Password".to_owned(),
            section: None,
            sensitive: true,
            value: FieldInput::Set(pw),
        });
        generated
    };
    if args.flag("totp") {
        fields.push(FieldDraft {
            field_id: None,
            kind: FieldKind::Totp,
            label: "One-time code".to_owned(),
            section: None,
            sensitive: true,
            value: FieldInput::Set(totp_secret()?),
        });
    }
    let draft = ItemDraft {
        reprompt: args.flag("reprompt"),
        template: if note { "note" } else { "login" }.to_owned(),
        name,
        fields,
        uris: args
            .all("url")
            .iter()
            .map(|u| UriView {
                uri: u.clone(),
                match_mode: MatchMode::Host,
            })
            .collect(),
        tags: args.all("tag").to_vec(),
        notes: args.value("notes").unwrap_or_default().to_owned(),
        favorite: args.flag("favorite"),
        ..ItemDraft::default()
    };
    let item = api(ctx.client.vault().create(draft))?;
    say!(
        ctx,
        "Added \"{}\" ({}).",
        item.summary.name,
        short_id(&item.summary.id)
    );
    if generated {
        say!(
            ctx,
            "A password was generated; `passreach copy {}` copies it.",
            short_id(&item.summary.id)
        );
    }
    Ok(())
}

/// Asks for a one-time code secret (base32) or an `otpauth://` link,
/// hidden like a password so it stays out of the shell history.
fn totp_secret() -> R<SecretString> {
    let s = password("One-time code secret or otpauth:// link: ")?;
    if s.expose().trim().is_empty() {
        return Err("cancelled: no one-time code secret given".to_owned());
    }
    Ok(SecretString::from(s.expose().trim()))
}

/// `import --bitwarden <file> | --csv <file> [--map spec] | --keepass <file>
/// | --passreach <file>`: Bitwarden JSON export (plain or password-protected,
/// ADR 0684), CSV (Bitwarden, Chrome/Edge, Firefox or generic with a column
/// mapping), KeePass 2.x XML or an encrypted PassReach export. Prints a
/// report of what was not taken over.
pub fn import(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["bitwarden", "passreach", "csv", "keepass", "map"])?;
    let sources = ["bitwarden", "passreach", "csv", "keepass"]
        .into_iter()
        .filter(|k| args.value(k).is_some())
        .count();
    if sources != 1 {
        return Err("usage: passreach import --bitwarden <file> | --csv <file> [--map title=..,username=..,password=..,url=..] | --keepass <file> | --passreach <file>".to_owned());
    }
    if args.value("map").is_some() && args.value("csv").is_none() {
        return Err("--map applies to --csv only".to_owned());
    }
    if let Some(path) = args.value("passreach") {
        return import_passreach(ctx, path);
    }
    let mut plaintext_note = false;
    let parsed = if let Some(path) = args.value("bitwarden") {
        let bytes = std::fs::read(path).map_err(io_err)?;
        match pr_import::bitwarden::import(&bytes, None) {
            Err(pr_import::ImportError::PasswordRequired) => {
                let pw = password("Bitwarden export password: ")?;
                pr_import::bitwarden::import(&bytes, Some(pw.expose()))
            }
            other => other,
        }
    } else if let Some(path) = args.value("csv") {
        let bytes = zeroize::Zeroizing::new(std::fs::read(path).map_err(io_err)?);
        plaintext_note = true;
        match args.value("map") {
            Some(spec) => pr_import::csv::ColumnMap::parse(spec)
                .and_then(|m| pr_import::csv::import_generic(&bytes, &m)),
            None => pr_import::csv::import(&bytes),
        }
    } else {
        let path = args.value("keepass").unwrap_or_default();
        let bytes = zeroize::Zeroizing::new(std::fs::read(path).map_err(io_err)?);
        plaintext_note = true;
        pr_import::keepass::import(&bytes)
    }
    .map_err(|e| e.to_string())?;
    import_items(ctx, parsed)?;
    if plaintext_note {
        say!(
            ctx,
            "The source file holds your passwords in clear text: delete it securely now."
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Typed {
    Card,
    Identity,
}

/// Maps the importer's built-in card/identity fields (`card.number`,
/// `identity.firstName`, ...) onto the kinds and labels of the typed
/// templates. Expiry month and year join into one `month_year` field
/// (`MM/YYYY`); address lines join into one `multiline` field. Unknown
/// fields stay as they are; secrecy is never lowered.
fn typed_import_fields(fields: Vec<FieldDraft>, typed: Typed) -> Vec<FieldDraft> {
    fn value(f: &FieldDraft) -> Option<String> {
        match &f.value {
            FieldInput::Set(v) => Some(v.expose().to_owned()),
            _ => None,
        }
    }
    fn mk(kind: FieldKind, label: &str, sensitive: bool, v: String) -> FieldDraft {
        FieldDraft {
            field_id: None,
            sensitive: sensitive || kind.sensitive_by_default(),
            kind,
            label: label.to_owned(),
            section: None,
            value: FieldInput::Set(SecretString::new(v.as_str())),
        }
    }
    let mut out = Vec::with_capacity(fields.len());
    let (mut month, mut year) = (None, None);
    let mut address: Vec<String> = Vec::new();
    let mut address_at = None;
    for f in fields {
        let mapped = match (typed, f.label.as_str()) {
            (Typed::Card, "card.cardholder") => Some((FieldKind::Text, "Cardholder name")),
            (Typed::Card, "card.number") => Some((FieldKind::CardNumber, "Card number")),
            (Typed::Card, "card.code") => Some((FieldKind::Cvv, "Security code")),
            (Typed::Card, "card.brand") => Some((FieldKind::Text, "Brand")),
            (Typed::Card, "card.exp_month") => {
                month = value(&f);
                continue;
            }
            (Typed::Card, "card.exp_year") => {
                year = value(&f);
                continue;
            }
            (Typed::Identity, "identity.firstName") => Some((FieldKind::Text, "First name")),
            (Typed::Identity, "identity.middleName") => Some((FieldKind::Text, "Middle name")),
            (Typed::Identity, "identity.lastName") => Some((FieldKind::Text, "Last name")),
            (Typed::Identity, "identity.title") => Some((FieldKind::Text, "Title")),
            (Typed::Identity, "identity.company") => Some((FieldKind::Text, "Company")),
            (Typed::Identity, "identity.email") => Some((FieldKind::Email, "Email")),
            (Typed::Identity, "identity.phone") => Some((FieldKind::Phone, "Phone")),
            (Typed::Identity, "identity.username") => Some((FieldKind::Username, "Username")),
            (Typed::Identity, "identity.ssn") => {
                Some((FieldKind::Secret, "Social security number"))
            }
            (Typed::Identity, "identity.passportNumber") => {
                Some((FieldKind::Secret, "Passport number"))
            }
            (Typed::Identity, "identity.licenseNumber") => {
                Some((FieldKind::Secret, "Licence number"))
            }
            (
                Typed::Identity,
                "identity.address1"
                | "identity.address2"
                | "identity.address3"
                | "identity.city"
                | "identity.state"
                | "identity.postalCode"
                | "identity.country",
            ) => {
                if let Some(v) = value(&f) {
                    address_at.get_or_insert(out.len());
                    address.push(v);
                }
                continue;
            }
            _ => None,
        };
        match (mapped, value(&f)) {
            (Some((kind, label)), Some(v)) => out.push(mk(kind, label, f.sensitive, v)),
            _ => out.push(f),
        }
    }
    if month.is_some() || year.is_some() {
        let m = month.unwrap_or_default();
        let m = if m.len() == 1 { format!("0{m}") } else { m };
        let y = year.unwrap_or_default();
        let v = match (m.is_empty(), y.is_empty()) {
            (false, false) => format!("{m}/{y}"),
            (true, _) => y,
            (_, true) => m,
        };
        out.push(mk(FieldKind::MonthYear, "Expiry date", false, v));
    }
    if let Some(at) = address_at {
        out.insert(
            at,
            mk(FieldKind::Multiline, "Address", false, address.join("\n")),
        );
    }
    out
}

/// Seals imported items into the vault and prints the report.
fn import_items(ctx: &mut Ctx<'_>, parsed: pr_import::Import) -> R<()> {
    ensure_unlocked(ctx)?;
    use pr_import::FieldRole;
    let skipped = parsed.report.skipped.clone();
    let mut drafts = Vec::with_capacity(parsed.items.len());
    for it in parsed.items {
        let mut uris = Vec::new();
        let mut fields = Vec::new();
        for f in &it.fields {
            // The role decides, never the field's name: a custom field named
            // `uri` or `password` stays a custom field (h2 review blocker).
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
                            // 5 = never, and anything unknown fails closed.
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
        // Card and identity data map onto the typed template fields
        // (`templates/card.toml`, `templates/identity.toml`) so autofill and
        // the editor treat them like items created here.
        let template = match it.kind {
            pr_import::ImportedKind::Login => "login",
            pr_import::ImportedKind::Note => "note",
            pr_import::ImportedKind::Card => {
                fields = typed_import_fields(fields, Typed::Card);
                "card"
            }
            pr_import::ImportedKind::Identity => {
                fields = typed_import_fields(fields, Typed::Identity);
                "identity"
            }
        };
        drafts.push(ItemDraft {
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
    let total = drafts.len();
    let mut created = 0usize;
    for draft in drafts {
        let title = draft.name.clone();
        if let Err(e) = api(ctx.client.vault().create(draft)) {
            say!(
                ctx,
                "Imported {created} of {total}; stopped at \"{title}\": {e}. \
                 A second run creates the first {created} again."
            );
            return Err(e);
        }
        created += 1;
    }
    let parsed = pr_import::Import {
        items: Vec::new(),
        report: pr_import::ImportReport {
            imported: created,
            skipped,
        },
    };
    say!(ctx, "Imported {created} item(s).");
    if !parsed.report.skipped.is_empty() {
        say!(
            ctx,
            "Not imported or changed ({}):",
            parsed.report.skipped.len()
        );
        for line in &parsed.report.skipped {
            say!(ctx, "  - {line}");
        }
    }
    Ok(())
}

/// The draft that leaves `item` unchanged: plain values are set again,
/// hidden ones kept (so nothing has to be revealed to edit the rest).
pub(crate) fn draft_of(item: &ItemView) -> ItemDraft {
    ItemDraft {
        template: item.summary.template.clone(),
        name: item.summary.name.clone(),
        fields: item
            .fields
            .iter()
            .map(|f| FieldDraft {
                field_id: Some(f.field_id.clone()),
                kind: f.kind.clone(),
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: match &f.value {
                    FieldValue::Plain { value } => {
                        FieldInput::Set(SecretString::from(value.as_str()))
                    }
                    FieldValue::Hidden { .. } | FieldValue::Linked { .. } => FieldInput::Keep,
                },
            })
            .collect(),
        uris: item.uris.clone(),
        tags: item.summary.tags.clone(),
        notes: item.notes.clone(),
        favorite: item.summary.favorite,
        reprompt: item.summary.reprompt,
        sigil_override: item.sigil_override.clone(),
    }
}

fn set_field(draft: &mut ItemDraft, kind: FieldKind, label: &str, value: SecretString) {
    if let Some(f) = draft.fields.iter_mut().find(|f| f.kind == kind) {
        f.value = FieldInput::Set(value);
    } else {
        draft.fields.push(FieldDraft {
            field_id: None,
            sensitive: kind.sensitive_by_default(),
            kind,
            label: label.to_owned(),
            section: None,
            value: FieldInput::Set(value),
        });
    }
}

/// `edit <item> [--name N] [--url U]… [--username U] [--password|--generate] [--tag T]… [--notes N]`
pub fn edit(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(
        &with(
            &[
                "password",
                "generate",
                "favorite",
                "no-favorite",
                "totp",
                "reprompt",
                "no-reprompt",
            ],
            GEN_FLAGS,
        ),
        &with(&["name", "url", "username", "tag", "notes"], GEN_VALUES),
    )?;
    let query = args.rest().ok_or(
        "usage: passreach edit <item> [--name N] [--url U] [--username U] [--password|--generate] [--tag T] [--notes N]",
    )?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)?;
    let item = api(ctx.client.vault().get(id.clone()))?;
    let mut draft = draft_of(&item);
    let mut changed = false;
    if let Some(n) = args.value("name") {
        draft.name = n.to_owned();
        changed = true;
    }
    if !args.all("url").is_empty() {
        draft.uris = args
            .all("url")
            .iter()
            .map(|u| UriView {
                uri: u.clone(),
                match_mode: MatchMode::Host,
            })
            .collect();
        changed = true;
    }
    if let Some(u) = args.value("username") {
        set_field(
            &mut draft,
            FieldKind::Username,
            "Username",
            SecretString::from(u),
        );
        changed = true;
    }
    if args.flag("password") || args.flag("generate") {
        let (pw, _) = new_password(ctx, args)?;
        set_field(&mut draft, FieldKind::Password, "Password", pw);
        changed = true;
    }
    if !args.all("tag").is_empty() {
        draft.tags = args.all("tag").to_vec();
        changed = true;
    }
    if let Some(n) = args.value("notes") {
        draft.notes = n.to_owned();
        changed = true;
    }
    if args.flag("favorite") || args.flag("no-favorite") {
        draft.favorite = args.flag("favorite");
        changed = true;
    }
    if args.flag("reprompt") || args.flag("no-reprompt") {
        draft.reprompt = args.flag("reprompt");
        changed = true;
    }
    if args.flag("totp") {
        set_field(&mut draft, FieldKind::Totp, "One-time code", totp_secret()?);
        changed = true;
    }
    if !changed {
        return Err("nothing to change; see `passreach help`".to_owned());
    }
    let wanted = draft.uris.clone();
    // Switching "ask again" off needs the master password (ADR 0714).
    let updated = confirmed(ctx, || {
        block_on(
            ctx.client
                .vault()
                .update(id.clone(), item.revision, draft.clone()),
        )
    })?;
    say!(ctx, "Updated \"{}\".", updated.summary.name);
    if updated.conflicts.len() > item.conflicts.len() {
        say!(
            ctx,
            "Another change to this item arrived meanwhile and stays; \
             your differing values are kept as conflicts, see: passreach conflicts"
        );
    }
    // A removed address that changed elsewhere stays (spec §7.2).
    for u in &item.uris {
        let has = |list: &[UriView]| list.iter().any(|x| x.uri == u.uri);
        if !has(&wanted) && has(&updated.uris) {
            say!(
                ctx,
                "The address {} was changed elsewhere meanwhile and is still there.",
                u.uri
            );
        }
    }
    Ok(())
}

/// `rm <item> [--forever]`
pub fn rm(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["forever", "yes"], &[])?;
    let query = args
        .rest()
        .ok_or("usage: passreach rm <item> [--forever]")?;
    ensure_unlocked(ctx)?;
    let forever = args.flag("forever");
    let id = match resolve(ctx, &query, ListView::All) {
        Ok(id) => id,
        Err(e) if forever => resolve(ctx, &query, ListView::Trash).map_err(|_| e)?,
        Err(e) => return Err(e),
    };
    let item = api(ctx.client.vault().get(id.clone()))?;
    if forever {
        if !args.flag("yes")
            && !term::confirm(
                &format!("Delete \"{}\" for good?", item.summary.name),
                false,
            )
            .map_err(io_err)?
        {
            return Err("aborted".to_owned());
        }
        if item.summary.trashed_at.is_none() {
            api(ctx.client.vault().trash(id.clone()))?;
        }
        api(ctx.client.vault().delete_forever(id))?;
        say!(ctx, "Deleted \"{}\" for good.", item.summary.name);
    } else {
        api(ctx.client.vault().trash(id))?;
        say!(
            ctx,
            "Moved \"{}\" to the trash (kept 30 days).",
            item.summary.name
        );
    }
    Ok(())
}

/// `sync`
pub fn sync(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["watch"], &[])?;
    ensure_unlocked(ctx)?;
    if args.flag("watch") {
        return sync_watch(ctx);
    }
    let r = api(ctx.client.sync().now())?;
    say!(
        ctx,
        "Synced: {} received, {} sent, {} new conflict(s).",
        r.pulled,
        r.pushed,
        r.new_conflicts
    );
    Ok(())
}

/// `sync --watch` (S-07): follows the server's event stream and syncs on
/// every change until stopped (Ctrl-C). Connection errors back off from
/// 1 s to 60 s; a lock or a server that cannot be trusted ends it.
fn sync_watch(ctx: &mut Ctx<'_>) -> R<()> {
    let r = api(ctx.client.sync().now())?;
    say!(
        ctx,
        "Synced: {} received, {} sent, {} new conflict(s). Watching for changes (Ctrl-C ends).",
        r.pulled,
        r.pushed,
        r.new_conflicts
    );
    let mut delay = std::time::Duration::from_secs(1);
    loop {
        match block_on(ctx.client.watch_once()) {
            Ok(Some(r)) => {
                delay = std::time::Duration::from_secs(1);
                if r.pulled > 0 || r.new_conflicts > 0 {
                    say!(
                        ctx,
                        "Changed: {} received, {} new conflict(s).",
                        r.pulled,
                        r.new_conflicts
                    );
                }
            }
            Ok(None) => delay = std::time::Duration::from_secs(1),
            Err(
                e @ (pr_client::ClientError::Locked
                | pr_client::ClientError::ServerUntrusted { .. }
                | pr_client::ClientError::Unsupported { .. }),
            ) => return Err(client_err(&e)),
            Err(e) => {
                eprintln!(
                    "Connection lost ({}); retrying in {} s.",
                    client_err(&e),
                    delay.as_secs()
                );
                std::thread::sleep(delay);
                delay = (delay * 2).min(std::time::Duration::from_secs(60));
            }
        }
    }
}

/// `generate --user [--email ADDRESS | --domain DOMAIN]`: a random user
/// name, a plus address or a catch-all address.
fn generate_username(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["user"], &["email", "domain"])?;
    let options = match (args.value("email"), args.value("domain")) {
        (None, None) => UsernameOptions::RandomWord,
        (Some(e), None) => UsernameOptions::PlusAddress {
            email: e.to_owned(),
        },
        (None, Some(d)) => UsernameOptions::CatchAll {
            domain: d.to_owned(),
        },
        (Some(_), Some(_)) => return Err("give --email or --domain, not both".to_owned()),
    };
    let name = api(ctx.client.generator().username(options))?;
    say!(ctx, "{name}");
    Ok(())
}

/// `generate [--length N] [--no-symbols|--no-upper|--no-lower|--no-digits]
/// [--easy]` or `generate --words N [--separator S] [--capitalize]
/// [--number]`: prints the value on stdout and its entropy estimate on
/// stderr (the user asked for it explicitly; nothing is stored).
pub fn generate(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    if args.flag("user") {
        return generate_username(ctx, args);
    }
    args.allow(GEN_FLAGS, GEN_VALUES)?;
    let spec = gen_spec(args)?;
    let pw = run_gen(ctx, &spec)?;
    say!(ctx, "{}", pw.expose());
    if let Some(bits) = gen_entropy(&spec) {
        eprintln!(
            "about {bits:.0} bits of entropy ({})",
            pr_gen::Strength::of(bits).name()
        );
    }
    Ok(())
}

pub(crate) fn match_name(m: MatchMode) -> &'static str {
    match m {
        MatchMode::Host => "host",
        MatchMode::Domain => "domain",
        MatchMode::Exact => "exact",
        MatchMode::Prefix => "prefix",
        MatchMode::Regex => "regex",
        MatchMode::Never => "never",
    }
}

pub(crate) fn match_from(name: &str) -> Option<MatchMode> {
    Some(match name {
        "host" => MatchMode::Host,
        "domain" => MatchMode::Domain,
        "exact" => MatchMode::Exact,
        "prefix" => MatchMode::Prefix,
        "regex" => MatchMode::Regex,
        "never" => MatchMode::Never,
        _ => return None,
    })
}

/// Every item outside the trash with all values in clear, for the sealed
/// export. Hidden values are revealed one by one (reprompt items ask for
/// the master password once).
pub(crate) fn export_items(ctx: &Ctx<'_>) -> R<Vec<pr_import::passreach::ExportItem>> {
    use pr_import::passreach::{ExportAttachment, ExportField, ExportItem, ExportUri};
    use zeroize::Zeroizing;
    let mut summaries = all_items(ctx, ListView::All)?;
    summaries.extend(all_items(ctx, ListView::Archive)?);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(summaries.len());
    for s in summaries {
        if s.trashed_at.is_some() || !seen.insert(s.id.clone()) {
            continue;
        }
        let item = api(ctx.client.vault().get(s.id.clone()))?;
        let mut fields = Vec::with_capacity(item.fields.len());
        for f in &item.fields {
            let value = match &f.value {
                FieldValue::Plain { value } => value.clone(),
                FieldValue::Hidden { handle } => reveal(ctx, handle)?.expose().to_owned(),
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
            password_history.push(Zeroizing::new(reveal(ctx, &h.handle)?.expose().to_owned()));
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

/// `export --out <file>`: all items (outside the trash), sealed with an
/// export password as PRX1 (ADR 0685, SCR-09). The file is created new
/// (never overwritten) and readable only by the owner.
pub fn export(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["out", "format"])?;
    let path = args
        .value("out")
        .ok_or("usage: passreach export --out <file> [--format passreach|bitwarden]")?;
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
    ensure_unlocked(ctx)?;
    // One master-password confirmation for all reprompt items, instead of
    // one per item.
    if all_items(ctx, ListView::All)?
        .iter()
        .chain(all_items(ctx, ListView::Archive)?.iter())
        .any(|s| s.reprompt)
    {
        confirm_access(ctx)?;
    }
    let items = export_items(ctx)?;
    let pw =
        term::read_new_secret("Export password: ", "Export password again: ").map_err(io_err)?;
    if pw.expose().chars().count() < 8 {
        return Err("the export password needs at least 8 characters".to_owned());
    }
    if bitwarden {
        let plain = crate::extra::bitwarden_json(&items)?;
        let sealed = pr_import::bitwarden::seal_protected(plain.as_bytes(), pw.expose())
            .map_err(|e| e.to_string())?;
        write_new_private(path, sealed.as_bytes()).map_err(io_err)?;
        say!(
            ctx,
            "Exported {} item(s) to {path} (Bitwarden JSON, password-protected).",
            items.len()
        );
        say!(
            ctx,
            "  Import it in Bitwarden: Tools > Import data > Bitwarden (json), with the export password."
        );
        return Ok(());
    }
    let file = pr_import::passreach::seal(
        &items,
        pw.expose().as_bytes(),
        &pr_crypto::KdfParams::DEFAULT,
    )
    .map_err(|e| e.to_string())?;
    write_new_private(path, &file).map_err(io_err)?;
    let history: usize = items.iter().map(|i| i.password_history.len()).sum();
    let attachments: usize = items.iter().map(|i| i.attachments.len()).sum();
    say!(
        ctx,
        "Exported {} item(s) to {path} (encrypted, PRX1).",
        items.len()
    );
    if history > 0 {
        say!(ctx, "  includes {history} old password(s) from the history");
    }
    if attachments > 0 {
        say!(
            ctx,
            "  {attachments} attachment(s): names and sizes only, not the content"
        );
    }
    say!(
        ctx,
        "Keep the export password safe: without it the file cannot be opened."
    );
    Ok(())
}

pub(crate) fn write_new_private(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Creates the items of a PRX1 export in the vault. Returns
/// `(created, report lines)`; stops at the first failure.
pub(crate) fn import_export_items(
    ctx: &Ctx<'_>,
    items: Vec<pr_import::passreach::ExportItem>,
) -> R<(usize, Vec<String>)> {
    let mut report = Vec::new();
    let total = items.len();
    let mut created = 0usize;
    for it in items {
        let mut fields = Vec::with_capacity(it.fields.len());
        for f in &it.fields {
            let kind = FieldKind::from_name(&f.kind);
            if kind == FieldKind::Linked {
                report.push(format!(
                    "{}: linked field \"{}\" not restored (links point to old field ids)",
                    it.name, f.label
                ));
                continue;
            }
            fields.push(FieldDraft {
                field_id: None,
                kind,
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: FieldInput::Set(SecretString::new(f.value.as_str())),
            });
        }
        let mut uris = Vec::with_capacity(it.uris.len());
        for u in &it.uris {
            // Unknown match modes fail closed to "never".
            let match_mode = match_from(&u.match_mode).unwrap_or_else(|| {
                report.push(format!(
                    "{}: unknown match mode \"{}\" for {} set to never",
                    it.name, u.match_mode, u.uri
                ));
                MatchMode::Never
            });
            uris.push(UriView {
                uri: u.uri.clone(),
                match_mode,
            });
        }
        if !it.password_history.is_empty() {
            report.push(format!(
                "{}: {} old password(s) in the export not restored into the history",
                it.name,
                it.password_history.len()
            ));
        }
        if !it.attachments.is_empty() {
            report.push(format!(
                "{}: {} attachment(s) listed, content not part of the export",
                it.name,
                it.attachments.len()
            ));
        }
        let draft = ItemDraft {
            template: it.template.clone(),
            name: it.name.clone(),
            fields,
            uris,
            tags: it.tags.clone(),
            notes: it.notes.as_str().to_owned(),
            favorite: it.favorite,
            reprompt: it.reprompt,
            ..ItemDraft::default()
        };
        let view = match block_on(ctx.client.vault().create(draft)) {
            Ok(v) => v,
            Err(e) => {
                report.push(format!(
                    "stopped at \"{}\" after {created} of {total}: {}",
                    it.name,
                    client_err(&e)
                ));
                return Err(format!(
                    "Imported {created} of {total}; stopped at \"{}\": {}",
                    it.name,
                    client_err(&e)
                ));
            }
        };
        if it.archived {
            api(ctx
                .client
                .vault()
                .set_archived(view.summary.id.clone(), true))?;
        }
        created += 1;
    }
    Ok((created, report))
}

/// `import --passreach <file>`: an encrypted PassReach export (PRX1).
fn import_passreach(ctx: &mut Ctx<'_>, path: &str) -> R<()> {
    let bytes = std::fs::read(path).map_err(io_err)?;
    // Header check before asking for anything.
    pr_import::passreach::parse_file(&bytes).map_err(|e| e.to_string())?;
    let pw = password("Export password: ")?;
    let items =
        pr_import::passreach::open(&bytes, pw.expose().as_bytes()).map_err(|e| e.to_string())?;
    ensure_unlocked(ctx)?;
    let (created, report) = import_export_items(ctx, items)?;
    say!(ctx, "Imported {created} item(s).");
    if !report.is_empty() {
        say!(ctx, "Not imported or changed ({}):", report.len());
        for line in &report {
            say!(ctx, "  - {line}");
        }
    }
    Ok(())
}

/// `attach ls|add|get|rm` (C-12): encrypted file attachments of an item.
pub fn attach(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    const USAGE: &str = "usage: passreach attach ls <item>\n       passreach attach add <item> <file> [--name N]\n       passreach attach get <item> <attachment> [--out PATH] [--force]\n       passreach attach rm <item> <attachment> [--yes]";
    args.allow(&["force", "yes"], &["name", "out"])?;
    let sub = args.arg(0).ok_or(USAGE)?;
    let item = args.arg(1).ok_or(USAGE)?.to_owned();
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &item, ListView::All)?;
    let view = api(ctx.client.vault().get(id.clone()))?;
    let pick = |q: &str| -> R<pr_client::AttachmentView> {
        let lower = q.to_lowercase();
        let hits: Vec<_> = view
            .attachments
            .iter()
            .filter(|a| {
                a.name.to_lowercase() == lower
                    || (q.len() >= 4 && a.id.to_string().starts_with(&lower))
            })
            .collect();
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(format!(
                "no attachment \"{q}\" on \"{}\"",
                view.summary.name
            )),
            _ => Err(format!("\"{q}\" names several attachments; use the id")),
        }
    };
    match sub {
        "ls" | "list" => {
            if view.attachments.is_empty() {
                say!(ctx, "\"{}\" has no attachments.", view.summary.name);
            }
            for a in &view.attachments {
                say!(
                    ctx,
                    "{}  {:>10}  {}",
                    a.id.to_string().get(..8).unwrap_or_default(),
                    a.size,
                    a.name
                );
            }
            Ok(())
        }
        "add" => {
            let path = args.arg(2).ok_or(USAGE)?;
            let meta = std::fs::metadata(path).map_err(io_err)?;
            if meta.len() > 100 * 1024 * 1024 {
                return Err("an attachment is at most 100 MiB".to_owned());
            }
            let data = zeroize::Zeroizing::new(std::fs::read(path).map_err(io_err)?);
            let name = match args.value("name") {
                Some(n) => n.to_owned(),
                None => std::path::Path::new(path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or("the file has no usable name; give --name")?
                    .to_owned(),
            };
            let a = api(ctx.client.vault().add_attachment(
                id,
                &name,
                pr_client::SecretBytes::new(data.to_vec()),
            ))?;
            say!(
                ctx,
                "Attached \"{}\" ({} bytes, encrypted) to \"{}\".",
                a.name,
                a.size,
                view.summary.name
            );
            Ok(())
        }
        "get" => {
            let a = pick(args.arg(2).ok_or(USAGE)?)?;
            let out = match args.value("out") {
                Some(o) => std::path::PathBuf::from(o),
                None => {
                    // Only the last path part of the stored name.
                    let base = std::path::Path::new(&a.name)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|n| !n.starts_with('.') && *n != "..")
                        .unwrap_or("attachment.bin");
                    std::path::PathBuf::from(base)
                }
            };
            let content = confirmed(ctx, || {
                block_on(ctx.client.vault().attachment(id.clone(), a.id.clone()))
            })?;
            write_private(&out, content.expose(), args.flag("force"))?;
            say!(ctx, "Saved \"{}\" to {}.", a.name, out.display());
            Ok(())
        }
        "rm" | "remove" => {
            let a = pick(args.arg(2).ok_or(USAGE)?)?;
            if !args.flag("yes")
                && !term::confirm(
                    &format!("Remove \"{}\" from \"{}\"?", a.name, view.summary.name),
                    false,
                )
                .map_err(io_err)?
            {
                return Err("aborted".to_owned());
            }
            api(ctx.client.vault().remove_attachment(id, a.id))?;
            say!(ctx, "Removed \"{}\".", a.name);
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    }
}

/// Writes a decrypted file readable only by the user; never replaces an
/// existing file unless `force`.
fn write_private(path: &std::path::Path, data: &[u8], force: bool) -> R<()> {
    use std::io::Write as _;
    let mut o = std::fs::OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true);
    } else {
        o.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("{} exists; give --out or --force", path.display())
        } else {
            io_err(e)
        }
    })?;
    f.write_all(data).map_err(io_err)
}

/// `recovery-code [status] | recovery-code create [--yes] | recovery-code
/// remove [--yes]` (R-01, ADR 0126: the master password each time).
/// `passwd`: changes the master password (`08` §5: new password envelope,
/// `pw_envelope_hash` chain entry).
pub fn passwd(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
    let old = password("Current master password: ")?;
    let new = term::read_new_secret("New master password: ", "Repeat new master password: ")
        .map_err(io_err)?;
    block_on(ctx.client.account().change_password(old, new)).map_err(|e| match e {
        ClientError::InvalidState { .. } => {
            "the server did not answer; the change may have taken effect. Try the new master \
             password first, then the old one."
                .to_owned()
        }
        e => client_err(&e),
    })?;
    say!(
        ctx,
        "Master password changed. Your other devices unlock with the new password after \
         their next sync; the emergency kit and the recovery code stay valid."
    );
    Ok(())
}

/// The emergency kit as printable text (`08` §11).
fn kit_text(kit: &pr_client::EmergencyKit) -> zeroize::Zeroizing<String> {
    let mut t = zeroize::Zeroizing::new(String::new());
    t.push_str("PassReach Emergency Kit\n=======================\n\n");
    t.push_str("Keep this sheet somewhere safe (not on this computer). With your master\n");
    t.push_str("password it signs you in on a new device. Anyone holding this sheet AND\n");
    t.push_str("your master password can open your vault.\n\n");
    t.push_str(&format!("Account ID:          {}\n", kit.account_id));
    t.push_str(&format!(
        "Servers:             {}\n",
        kit.server_urls.join(", ")
    ));
    t.push_str(&format!(
        "Server fingerprint:  {}\n",
        kit.server_fingerprint.join(" ")
    ));
    t.push_str(&format!(
        "Account Secret Key:  {}\n",
        kit.secret_key.expose()
    ));
    t.push_str(&format!("Kit link:            {}\n\n", kit.link.expose()));
    t.push_str("Master password:     ______________________________ (optional, by hand)\n");
    t
}

/// `kit [--out <path>]`: the emergency kit again, on screen or as a file.
pub fn kit(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["out"])?;
    let pw = unlock_for_proof(ctx)?;
    let kit = api(ctx
        .client
        .account()
        .emergency_kit(AccessProof::Password(pw)))?;
    let text = kit_text(&kit);
    match args.value("out") {
        Some(path) => {
            write_new_private(path, text.as_bytes())
                .map_err(|e| format!("cannot write {path}: {e}"))?;
            say!(
                ctx,
                "Emergency kit written to {path}. Print it, then delete the file: it holds \
                 your Account Secret Key."
            );
        }
        None => say!(ctx, "{}", text.as_str()),
    }
    Ok(())
}

/// After the keys were rotated: the new emergency kit, then the user's
/// confirmation that it is printed or saved (`spec/protocol.md` §8.1),
/// which finishes the rotation (`rotation_end`).
fn finish_rotation(ctx: &mut Ctx<'_>, pw: SecretString, out: Option<&str>, yes: bool) -> R<()> {
    let kit = api(ctx
        .client
        .account()
        .emergency_kit(AccessProof::Password(pw)))?;
    let text = kit_text(&kit);
    say!(
        ctx,
        "Your keys have changed, so you need a new emergency kit. Print or save it now. \
         Then destroy the old kit: it no longer opens your account."
    );
    match out {
        Some(path) => {
            write_new_private(path, text.as_bytes())
                .map_err(|e| format!("cannot write {path}: {e}"))?;
            say!(
                ctx,
                "New emergency kit written to {path}. Print it, then delete the file."
            );
        }
        None => say!(ctx, "{}", text.as_str()),
    }
    let confirmed = yes
        || term::confirm("Is the new emergency kit printed or saved?", false).map_err(io_err)?;
    if !confirmed {
        say!(
            ctx,
            "The key rotation stays open until you confirm the new kit: \
             `passreach rotate confirm-kit` (show it again with `passreach kit`)."
        );
        return Ok(());
    }
    api(ctx.client.account().confirm_rotation_kit())?;
    say!(ctx, "Key rotation finished.");
    Ok(())
}

/// `rotate [--yes] [--out PATH] | rotate status | rotate confirm-kit`: key
/// rotation on demand (R-02, `08` §4.8).
pub fn rotate(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    const USAGE: &str = "usage: passreach rotate [--yes] [--keep <device>]... \
         [--drop <device>]... [--out PATH] | rotate status | rotate confirm-kit";
    args.allow(&["yes"], &["out", "keep", "drop"])?;
    ensure_unlocked(ctx)?;
    match args.arg(0) {
        Some("status") => {
            match api(ctx.client.account().rotation_state())? {
                None => say!(ctx, "No key rotation is open."),
                Some(p) => say!(
                    ctx,
                    "A key rotation is open: {} of {} items re-encrypted; it waits for the \
                     new emergency kit (`passreach rotate confirm-kit`).",
                    p.done,
                    p.total
                ),
            }
            Ok(())
        }
        Some("confirm-kit") => {
            if !args.flag("yes")
                && !term::confirm("Is the new emergency kit printed or saved?", false)
                    .map_err(io_err)?
            {
                return Err("nothing was changed".to_owned());
            }
            api(ctx.client.account().confirm_rotation_kit())?;
            say!(ctx, "Key rotation finished.");
            Ok(())
        }
        Some(_) => Err(USAGE.to_owned()),
        None => {
            // After a sync, so that a rotation of another device counts.
            api(ctx.client.sync().now())?;
            if let Some(p) = api(ctx.client.account().rotation_state())? {
                // Its list of devices is fixed; confirming its kit also
                // re-encrypts what is left.
                if !args.all("keep").is_empty() || !args.all("drop").is_empty() {
                    return Err(
                        "a key rotation is already open and its list of devices is fixed, so \
                         --keep and --drop have no effect and nothing was changed; finish it \
                         with `passreach rotate`, then use `passreach devices revoke <device>`"
                            .to_owned(),
                    );
                }
                say!(
                    ctx,
                    "A key rotation is already open ({} of {} items re-encrypted); no new one is \
                     started. The devices that stay were chosen when it began: check them with \
                     `passreach devices`.",
                    p.done,
                    p.total
                );
                let pw = password("Master password: ")?;
                return finish_rotation(ctx, pw, args.value("out"), args.flag("yes"));
            }
            if !args.flag("yes")
                && !term::confirm(
                    "Rotate the account keys? Every item is re-encrypted, every remaining \
                     device gets the new keys, and you need a new emergency kit.",
                    false,
                )
                .map_err(io_err)?
            {
                return Err("nothing was changed".to_owned());
            }
            let preview = api(ctx.client.devices().stay_preview(None))?;
            let stay = choose_stay(ctx, args, &preview, args.flag("yes"))?;
            eprintln!("Rotating needs the master password (not a PIN or passkey).");
            let pw = password("Master password: ")?;
            let p = api(ctx
                .client
                .account()
                .rotate_keys(stay, AccessProof::Password(pw.clone())))?;
            say!(
                ctx,
                "Keys rotated: {} of {} items re-encrypted.",
                p.done,
                p.total
            );
            finish_rotation(ctx, pw, args.value("out"), args.flag("yes"))
        }
    }
}

pub fn recovery_code(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    const USAGE: &str = "usage: passreach recovery-code [status] | create [--yes] | remove [--yes]";
    args.allow(&["yes"], &[])?;
    match args.arg(0) {
        None | Some("status") => {
            ensure_unlocked(ctx)?;
            if api(ctx.client.account().has_recovery_code())? {
                say!(ctx, "A recovery code is set up.");
            } else {
                say!(
                    ctx,
                    "No recovery code is set up: if you forget the master password, only \
                     another device of this account can help (`passreach recovery-code create`)."
                );
            }
            Ok(())
        }
        Some("create" | "new" | "replace") => {
            ensure_unlocked(ctx)?;
            let had = api(ctx.client.account().has_recovery_code())?;
            if had
                && !args.flag("yes")
                && !term::confirm(
                    "A recovery code is set up. Replace it (the old code stops working)?",
                    false,
                )
                .map_err(io_err)?
            {
                return Err("cancelled".to_owned());
            }
            let pw = password("Master password: ")?;
            let code = api(ctx
                .client
                .account()
                .create_recovery_code(AccessProof::Password(pw)))?;
            say!(
                ctx,
                "Your recovery code (shown only now; write it down, keep it with the emergency kit):\n"
            );
            say!(ctx, "  {}\n", code.expose());
            say!(
                ctx,
                "With this code and your emergency kit you can set a new master password \
                 (`passreach recover`). Anyone who has both can open your vault."
            );
            if had {
                say!(ctx, "The old recovery code no longer works.");
            }
            Ok(())
        }
        Some("remove" | "rm") => {
            ensure_unlocked(ctx)?;
            if !args.flag("yes")
                && !term::confirm(
                    "Remove the recovery code? A forgotten master password then cannot be reset.",
                    false,
                )
                .map_err(io_err)?
            {
                return Err("cancelled".to_owned());
            }
            let pw = password("Master password: ")?;
            api(ctx
                .client
                .account()
                .remove_recovery_code(AccessProof::Password(pw)))?;
            say!(ctx, "The recovery code is removed.");
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    }
}

/// `recover [--kit-file PATH] [--device-name N]`: forgotten master
/// password. With an account on this device (locked) the recovery code and
/// a new password are enough; otherwise the emergency kit names the
/// account and this device joins it.
pub fn recover(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["device-name", "kit-file"])?;
    let new_device = match ctx.client.status().lock {
        LockState::Unlocked => {
            return Err(
                "the vault is unlocked: nothing to recover (to set up a code: \
                 `passreach recovery-code create`)"
                    .to_owned(),
            );
        }
        LockState::Locked => None,
        LockState::NoAccount => {
            let kit = match args.value("kit-file") {
                Some(path) => {
                    let raw =
                        zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(io_err)?);
                    SecretString::from(kit_link_in(&raw).to_owned())
                }
                None => {
                    eprintln!("Enter the kit link (passreach:kit?…) from your emergency kit.");
                    password("Emergency kit: ")?
                }
            };
            Some(pr_client::NewDevice {
                kit,
                device: this_device(args),
            })
        }
    };
    let code = password("Recovery code: ")?;
    let pw = password("New master password: ")?;
    let again = password("New master password again: ")?;
    if pw.expose() != again.expose() {
        return Err("the two passwords differ".to_owned());
    }
    let joined = new_device.is_some();
    let status = api(ctx
        .client
        .onboarding()
        .login_with_recovery_code(new_device, code, pw))?;
    say!(ctx, "Recovered: the new master password is set.");
    if joined {
        say!(ctx, "This device has joined the account.");
    }
    if let Some(a) = status.account {
        say!(ctx, "Account: {}  Device: {}", a.account_id, a.device_id);
    }
    say!(
        ctx,
        "Your recovery code still works. If someone else may have seen it, create a new one \
         (`passreach recovery-code create`)."
    );
    Ok(())
}

#[cfg(test)]
mod typed_import_tests {
    use super::*;

    fn f(label: &str, v: &str, sensitive: bool) -> FieldDraft {
        FieldDraft {
            field_id: None,
            kind: if sensitive {
                FieldKind::Secret
            } else {
                FieldKind::Text
            },
            label: label.to_owned(),
            section: None,
            sensitive,
            value: FieldInput::Set(SecretString::new(v)),
        }
    }

    fn val(d: &FieldDraft) -> String {
        match &d.value {
            FieldInput::Set(v) => v.expose().to_owned(),
            _ => String::new(),
        }
    }

    #[test]
    fn card_fields_become_typed() {
        let out = typed_import_fields(
            vec![
                f("card.cardholder", "A", false),
                f("card.number", "4111111111111111", true),
                f("card.exp_month", "1", false),
                f("card.exp_year", "2030", false),
                f("card.code", "123", true),
            ],
            Typed::Card,
        );
        let kinds: Vec<_> = out.iter().map(|d| d.kind.clone()).collect();
        assert_eq!(
            kinds,
            [
                FieldKind::Text,
                FieldKind::CardNumber,
                FieldKind::Cvv,
                FieldKind::MonthYear
            ]
        );
        assert_eq!(val(&out[3]), "01/2030");
        assert!(out[1].sensitive && out[2].sensitive);
    }

    #[test]
    fn identity_address_joins_and_secrets_stay_hidden() {
        let out = typed_import_fields(
            vec![
                f("identity.firstName", "Ada", false),
                f("identity.address1", "Main St 1", false),
                f("identity.city", "Berlin", false),
                f("identity.email", "a@example.org", false),
                f("identity.ssn", "123", true),
                f("other", "x", false),
            ],
            Typed::Identity,
        );
        assert_eq!(out[1].kind, FieldKind::Multiline);
        assert_eq!(val(&out[1]), "Main St 1\nBerlin");
        assert_eq!(out[2].kind, FieldKind::Email);
        assert!(out[3].sensitive);
        assert_eq!(out[4].label, "other");
    }
}
