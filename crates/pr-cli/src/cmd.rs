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
    let text = pr_client::real::message_of(e).and_then(|msg| {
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

/// This device was removed; what it has stays readable (SCR-20).
fn was_removed(t: &TrustState) -> bool {
    let reason = pr_client::UntrustedReason::DeviceRemoved;
    *t == TrustState::ServerUntrusted { reason }
}

/// The local vault opens whatever the server answers (ADR 0726); say so when
/// its answers were rejected.
/// So also if this device was removed or lacks the new keys, which is not
/// the server's fault, or if another device changed the master password.
fn warn_untrusted(ctx: &Ctx<'_>, s: &pr_client::Status) {
    let (what, how) = match &s.trust {
        t if was_removed(t) => ("removed-title", "after-restore"),
        TrustState::ServerUntrusted { .. } | TrustState::ServerIdentityMismatch => {
            ("status-untrusted", "status")
        }
        TrustState::GrantRejected => ("status-grant-rejected-title", "status"),
        _ => ("", ""),
    };
    if !what.is_empty() {
        eprintln!("{} (`passreach {how}`).", tr(what));
    }
    if let Some(text) = password_changed(ctx) {
        eprintln!("{text}");
    }
    if let Some(text) = new_keys_due() {
        eprintln!("{text}");
    }
}

/// Another device changed the master password, alone or with new keys, and
/// nobody has entered the one that counts now here yet (ADR 0805, 0808): who,
/// and what to do if it was not the user.
fn password_changed(ctx: &Ctx<'_>) -> Option<String> {
    let live = crate::backend::live()?;
    let e = block_on(live.password_changed_by()).ok()??;
    let devices = block_on(ctx.client.devices().list()).ok()?;
    let name = devices.into_iter().find(|d| d.id == e.device_id)?.name;
    let mut args = pr_i18n::FluentArgs::new();
    args.set("name", shown(&name));
    let date = crate::extra::utc_minutes(e.time);
    args.set("date", format!("{date} UTC"));
    let (by, help) = if e.kind == pr_client::SecurityEventKind::KeysRotated {
        ("passwd-renewed-by", "passwd-renewed-help-cli")
    } else {
        ("passwd-changed-by", "passwd-changed-help-cli")
    };
    Some(format!("{} {}", tr_args(by, &args), tr_args(help, &args)))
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
                        warn_untrusted(ctx, &s);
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
                warn_untrusted(ctx, &s);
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

/// A device name for the terminal. Another device chose it, so whatever could
/// forge a line or steer the terminal is shown as an escape. The formats
/// refuse such names already (rule `device-name-text`); this is the second
/// line of defence for the list the owner reads before a revocation.
pub(crate) fn shown(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if DeviceInfo::name_char_ok(c) {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

/// A device name the user typed, or why it cannot be one.
fn device_name(name: &str) -> R<&str> {
    DeviceInfo::parse_name(name).map_err(|r| match r {
        pr_client::InvalidReason::Malformed => {
            "a device name must not contain line breaks, control characters or \
             text-direction characters"
                .to_owned()
        }
        _ => "a device name is 1 to 64 bytes long".to_owned(),
    })
}

/// `name` without refused characters, cut to the longest device name.
fn fit_device_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars().filter(|c| DeviceInfo::name_char_ok(*c)) {
        if out.len() + c.len_utf8() > DeviceInfo::MAX_NAME_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

fn this_device(args: &Args) -> R<DeviceInfo> {
    let name = match args.value("device-name") {
        Some(n) => device_name(n)?.to_owned(),
        None => {
            let host = std::process::Command::new("hostname")
                .arg("-s")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            match host {
                Some(h) => fit_device_name(&format!("PassReach CLI on {h}")),
                None => "PassReach CLI".to_owned(),
            }
        }
    };
    Ok(DeviceInfo {
        name,
        platform: DevicePlatform::Cli,
    })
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
        TrustState::Restoring => {
            "restoring (waits for your devices: `passreach after-restore`)".to_owned()
        }
        t if was_removed(t) => tr("status-removed"),
        TrustState::ServerUntrusted { reason } => format!("SERVER UNTRUSTED ({reason:?})"),
        TrustState::ServerIdentityMismatch => "SERVER IDENTITY MISMATCH".to_owned(),
        TrustState::GrantRejected => tr("status-grant-rejected"),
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
    match &s.trust {
        TrustState::GrantRejected => say!(ctx, "{}", tr("diag-grant-rejected")),
        t if was_removed(t) => say!(ctx, "{}", tr("removed-body")),
        _ => {}
    }
    if s.is_unlocked()
        && let Some(text) = password_changed(ctx)
    {
        say!(ctx, "{text}");
    }
    if s.is_unlocked()
        && let Some(text) = new_keys_due()
    {
        say!(ctx, "{text}");
    }
    // R-02: an open rotation is reminded until its new kit is confirmed.
    if s.is_unlocked()
        && let Ok(Some(p)) = block_on(ctx.client.account().rotation_state())
    {
        if rotation_outdated() {
            say!(ctx, "Key rotation: open. {ROTATE_AGAIN}");
            return Ok(());
        }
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
    let device = this_device(args)?;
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
    let kit = api(ctx.client.onboarding().create_account(&link, pw, device))?;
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
    let link = zeroize::Zeroizing::new(format!("  Kit link:            {}", kit.link.expose()));
    hand_over(ctx, &link).map_err(|e| {
        format!(
            "the account is created, but its emergency kit could not be shown: {e}. \
             `passreach kit` shows it again."
        )
    })?;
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
    let device = this_device(args)?;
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
    let status = block_on(
        ctx.client
            .onboarding()
            .login_with_emergency_kit(kit, pw, device),
    )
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

const DEVICES_USAGE: &str = "usage: passreach devices [list] | passreach devices rename <name> | \
     passreach devices revoke <device> \
     [--yes] [--revoke-only] [--keep <device>]... [--drop <device>]... [--out PATH]";

/// `devices [list] | devices rename <name> | devices revoke <device> …`
/// (`08` §7.3, SCR-10).
pub fn devices(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    match args.arg(0) {
        None | Some("list" | "ls") => devices_list(ctx, args),
        Some("rename") => devices_rename(ctx, args),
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
        say!(ctx, "{}", device_line(d));
    }
    Ok(())
}

/// One line of the device list.
pub(crate) fn device_line(d: &Device) -> String {
    let id = d.id.to_string();
    let seen = d.last_seen.map_or_else(|| "-".to_owned(), seen_ago);
    let mut mark = String::new();
    if d.this_device {
        mark.push_str("  (this device)");
    }
    if d.revoked {
        mark.push_str("  (revoked)");
    }
    format!(
        "{}  {:<24} {:<9} last seen {seen}{mark}",
        id.get(..8).unwrap_or(&id),
        shown(&d.name),
        format!("{:?}", d.platform),
    )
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

pub(crate) fn find_device<'a>(list: &'a [Device], query: &str) -> R<&'a Device> {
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
                    format!(
                        "added by \"{}\" ({})",
                        shown(name),
                        id.get(..8).unwrap_or(&id)
                    )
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
                shown(&d.device.name),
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

/// `devices rename <name>`: only this device, as only a device may name itself.
fn devices_rename(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    const USAGE: &str =
        "usage: passreach devices rename <name>   (renames this device; quote a name with spaces)";
    args.allow(&[], &[])?;
    let name = args.arg(1).ok_or(USAGE)?.trim().to_owned();
    if args.arg(2).is_some() {
        return Err(USAGE.to_owned());
    }
    let name = device_name(&name)?.to_owned();
    ensure_unlocked(ctx)?;
    api(ctx.client.devices().rename_this_device(&name))?;
    say!(ctx, "This device is now called \"{name}\".");
    Ok(())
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
        return Err(format!("\"{}\" is already revoked", shown(&d.name)));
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
                shown(&d.name)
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
            shown(&d.name)
        );
    } else {
        say!(
            ctx,
            "\"{}\" may have been unlocked: the account keys are rotated, every item \
             is re-encrypted, and you get a new emergency kit.",
            shown(&d.name)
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
    let mut kit = Ok(());
    if out.rotation_started {
        say!(
            ctx,
            "Device \"{}\" revoked and the keys rotated.",
            shown(&d.name)
        );
        let file = args.value("out");
        kit = finish_rotation(ctx, pw, file, yes && file.is_some());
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
            shown(&d.name)
        );
    }
    if out.offer_new_recovery_code {
        say!(
            ctx,
            "A recovery code is set up: if it was ever typed on that device, replace it."
        );
    }
    kit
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
    say!(
        ctx,
        "New device: {} ({:?})",
        shown(&peer.name),
        peer.platform
    );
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
                say!(ctx, "Device \"{}\" added to the account.", shown(&dev.name));
                return Ok(());
            }
            Err(ClientError::WrongPassword { .. }) if attempt < 2 => {
                eprintln!("Wrong password, try again.");
            }
            // The password this device still knows; the newer one is needed.
            Err(e @ ClientError::InvalidState { .. })
                if attempt < 2 && pr_client::real::message_of(&e).is_some() =>
            {
                eprintln!("{}", client_err(&e));
            }
            Err(e) => return Err(client_err(&e)),
        }
    }
    Err("pairing not approved".to_owned())
}

fn pair_join(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["device-name", "link-file"])?;
    let device = this_device(args)?;
    let link = match args.value("link-file") {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(io_err)?;
            SecretString::from(raw.trim().to_owned())
        }
        None => password("Pairing link (passreach:pair?…): ")?,
    };
    let session = api(ctx.client.onboarding().pair_as_new_device(link, device))?;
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

/// No version of the item can be read on this device: there is nothing to
/// change or to keep in the trash, only to delete for good.
fn never_read(i: &ItemSummary) -> bool {
    i.name.is_empty() && i.damaged_by.is_some()
}

/// An item this device never could read has no name.
fn shown_name(i: &ItemSummary) -> &str {
    if never_read(i) { "(damaged)" } else { &i.name }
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
        .map(|i| shown_name(i).chars().count())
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
        if i.damaged_by.is_some() {
            marks.push('D');
        }
        let name: String = shown_name(i).chars().take(40).collect();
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
    if items.iter().any(|i| i.damaged_by.is_some()) {
        say!(
            ctx,
            "D: damaged; the last readable version is shown (`show` names the device that wrote it)"
        );
    }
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
        crate::extra::print_secret_json(
            ctx,
            serde_json::json!({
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
        crate::extra::print_secret_json(ctx, v);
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
        let value = zeroize::Zeroizing::new(match &f.value {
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
        });
        say!(ctx, "{label:<10} {}", value.as_str());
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
    if let Some(by) = &s.damaged_by {
        let devices = block_on(ctx.client.devices().list()).unwrap_or_default();
        let name = devices
            .iter()
            .find(|d| d.id == *by)
            .map_or_else(|| by.to_string(), |d| d.name.clone());
        say!(
            ctx,
            "Damaged (by {name}). The last readable version is shown, if there is one."
        );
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
    let name = shown_name(&item.summary);
    if forever {
        if !args.flag("yes")
            && !term::confirm(&format!("Delete \"{name}\" for good?"), false).map_err(io_err)?
        {
            return Err("aborted".to_owned());
        }
        if item.summary.trashed_at.is_none() && !never_read(&item.summary) {
            api(ctx.client.vault().trash(id.clone()))?;
        }
        api(ctx.client.vault().delete_forever(id))?;
        say!(ctx, "Deleted \"{name}\" for good.");
    } else if never_read(&item.summary) {
        return Err(format!(
            "no version of this item can be read here, so the trash cannot keep it; \
             delete it for good with `passreach rm {} --forever`",
            short_id(&id)
        ));
    } else {
        api(ctx.client.vault().trash(id))?;
        say!(ctx, "Moved \"{name}\" to the trash (kept 30 days).");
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
    let r = block_on(ctx.client.sync().now()).map_err(|e| {
        // What a person can do about it (SCR-20).
        let hint = match ctx.client.status().trust {
            TrustState::Restoring | TrustState::ServerUntrusted { .. } => {
                "\nMore: `passreach after-restore`"
            }
            _ => "",
        };
        client_err(&e) + hint
    })?;
    say!(
        ctx,
        "Synced: {} received, {} sent, {} new conflict(s).",
        r.pulled,
        r.pushed,
        r.new_conflicts
    );
    if let Some(text) = password_changed(ctx) {
        say!(ctx, "{text}");
    }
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
    let known = term::confirm(&tr("passwd-known-question"), false).map_err(io_err)?;
    let changed = match crate::backend::live().filter(|_| known) {
        Some(live) => block_on(live.change_known_password(old, new.clone())),
        None => block_on(ctx.client.account().change_password(old, new.clone())),
    };
    changed.map_err(|e| match e {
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
    if !known {
        return Ok(());
    }
    say!(ctx, "{}", tr("passwd-known-note"));
    let renewed = api(ctx.client.sync().now())
        .map(drop)
        .and_then(|()| rotate_now(ctx, args, Some(new), true));
    // Not renewed, or an older open rotation was finished instead.
    if let Some(text) = new_keys_due() {
        say!(ctx, "{text}");
    }
    renewed
}

/// The reminder that the user wanted new keys after a password change and the
/// account does not have them yet (ADR 0830).
fn new_keys_due() -> Option<String> {
    let live = crate::backend::live()?;
    let due = block_on(live.new_keys_due()).unwrap_or(false);
    due.then(|| tr("rotate-due-cli"))
}

/// The emergency kit as printable text (`08` §11).
pub(crate) fn kit_text(kit: &pr_client::EmergencyKit) -> zeroize::Zeroizing<String> {
    let mut t = zeroize::Zeroizing::new(String::with_capacity(4096));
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
    t.push_str(&format!("Kit link:            {}\n", kit.link.expose()));
    t
}

/// Writes what nobody can do without. An error, also of a closed pipe, says
/// that nobody has it (ADR 0836).
fn hand_over(ctx: &mut Ctx<'_>, text: &str) -> std::io::Result<()> {
    writeln!(ctx.out, "{text}")?;
    ctx.out.flush()
}

/// The kit as text, with a word on it if the server has not confirmed that
/// it opens the account (ADR 0836), and that word. It says which password
/// belongs to the kit if that is not the present one (ADR 0838).
fn shown_kit(kit: &pr_client::EmergencyKit) -> (zeroize::Zeroizing<String>, Option<String>) {
    let live = crate::backend::live();
    let doubt = live
        .filter(|c| !c.kit_checked())
        .map(|c| match c.kit_password_set() {
            Some(at) => {
                let date = format!("{} UTC", crate::extra::utc_minutes(at));
                tr_arg("kit-older-password", "date", &date)
            }
            None => tr("kit-unchecked"),
        });
    let mut text = kit_text(kit);
    if let Some(doubt) = &doubt {
        text.push_str(&format!("\n{doubt}\n"));
    }
    (text, doubt)
}

/// `kit [--out <path>]`: the emergency kit again, on screen or as a file.
pub fn kit(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["out"])?;
    let pw = unlock_for_proof(ctx)?;
    let kit = api(ctx
        .client
        .account()
        .emergency_kit(AccessProof::Password(pw)))?;
    let (text, doubt) = shown_kit(&kit);
    match args.value("out") {
        Some(path) => {
            write_new_private(path, text.as_bytes())
                .map_err(|e| format!("cannot write {path}: {e}"))?;
            say!(
                ctx,
                "Emergency kit written to {path}. Print it, then delete the file: it holds \
                 your Account Secret Key."
            );
            if let Some(doubt) = doubt {
                say!(ctx, "{doubt}");
            }
        }
        None => say!(ctx, "{}", text.as_str()),
    }
    Ok(())
}

/// What to do if the kit of a key rotation did not reach the user.
const KIT_IS_DUE: &str = "Your keys have changed all the same, so the old kit no longer opens \
     your account. Show the new one with `passreach kit`, then finish with \
     `passreach rotate confirm-kit`.";

/// After the keys were rotated: the new emergency kit, then the user's
/// confirmation that it is printed or saved (`spec/protocol.md` §8.1),
/// which finishes the rotation (`rotation_end`). Only a kit that was written
/// and that the server has confirmed counts (ADR 0836); until then the
/// rotation stays open, and the reminder with it.
fn finish_rotation(ctx: &mut Ctx<'_>, pw: SecretString, out: Option<&str>, yes: bool) -> R<()> {
    let kit = api(ctx
        .client
        .account()
        .emergency_kit(AccessProof::Password(pw)))
    .map_err(|e| format!("{e} {KIT_IS_DUE}"))?;
    let (text, doubt) = shown_kit(&kit);
    say!(
        ctx,
        "Your keys have changed, so you need a new emergency kit. Print or save it now. \
         The old kit no longer opens your account, but server backups made before this \
         open only with it. Mark it as old and keep it until a new backup is stored away \
         from the server; then destroy it."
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
        None => hand_over(ctx, &text)
            .map_err(|e| format!("the new emergency kit could not be shown: {e}. {KIT_IS_DUE}"))?,
    }
    if let Some(doubt) = doubt {
        return Err(format!(
            "{doubt} The key rotation stays open until you confirm the new kit: `passreach kit`, \
             then `passreach rotate confirm-kit`."
        ));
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

/// Whether a device has left since the open rotation began (ADR 0809).
fn rotation_outdated() -> bool {
    crate::backend::live().is_some_and(|c| c.open_rotation_is_outdated())
}

/// The reminder in that case: nobody has confirmed the kit of these keys.
const ROTATE_AGAIN: &str = "A device was removed after it began, and no emergency kit is confirmed \
     for the new keys: an older kit no longer opens the account. Run `passreach rotate` to renew \
     the keys again and get a new kit.";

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
                Some(_) if rotation_outdated() => {
                    say!(ctx, "A key rotation is open. {ROTATE_AGAIN}");
                }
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
            // After a sync, so that a rotation of another device counts. An
            // open one whose keys a removed device has is replaced (ADR 0809).
            api(ctx.client.sync().now())?;
            rotate_now(ctx, args, None, args.flag("yes"))
        }
    }
}

/// `rotate` after its sync. `pw`: the master password, if it was typed
/// already. `sure`: the user has said that the keys are to be renewed.
fn rotate_now(ctx: &mut Ctx<'_>, args: &Args, pw: Option<SecretString>, sure: bool) -> R<()> {
    let other_devices = !args.all("keep").is_empty() || !args.all("drop").is_empty();
    if let Some(p) = api(ctx.client.account().rotation_state())?
        && !other_devices
        && !rotation_outdated()
    {
        // Its list of devices is fixed; confirming its kit also
        // re-encrypts what is left. For other devices a new rotation
        // replaces it.
        say!(
            ctx,
            "A key rotation is already open ({} of {} items re-encrypted); no new one is \
                     started. The devices that stay were chosen when it began: check them with \
                     `passreach devices`. To choose others, use --keep and --drop.",
            p.done,
            p.total
        );
        let pw = pw.map_or_else(|| password("Master password: "), Ok)?;
        return finish_rotation(ctx, pw, args.value("out"), args.flag("yes"));
    }
    if !sure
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
    let pw = match pw {
        Some(pw) => pw,
        None => {
            eprintln!("Rotating needs the master password (not a PIN or passkey).");
            password("Master password: ")?
        }
    };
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

pub fn recovery_code(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    const USAGE: &str = "usage: passreach recovery-code [status] | create [--yes] | remove [--yes]";
    args.allow(&["yes"], &[])?;
    match args.arg(0) {
        None | Some("status") => {
            ensure_unlocked(ctx)?;
            let has = api(ctx.client.account().has_recovery_code())?;
            if args.flag("json") {
                crate::extra::print_json(ctx, &serde_json::json!({ "recovery_code": has }));
            } else if has {
                say!(ctx, "A recovery code is set up.");
            } else if api(ctx.client.account().recovery_code_lost())? {
                say!(ctx, "{}", tr("recovery-lost"));
                say!(ctx, "  passreach recovery-code create");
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
            hand_over(ctx, &recovery_code_text(code.expose(), had)).map_err(|e| {
                format!(
                    "the new recovery code could not be shown: {e}. Nobody has it, and an older \
                     one no longer works. Create another one: `passreach recovery-code create`."
                )
            })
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

/// What `recovery-code create` prints: the code, and where it belongs.
pub(crate) fn recovery_code_text(code: &str, replaced: bool) -> zeroize::Zeroizing<String> {
    let end = if replaced {
        "\nThe old recovery code no longer works."
    } else {
        ""
    };
    let text = format!(
        "Your recovery code (shown only now; write it down and keep it apart from your emergency kit):\n\n  \
         {code}\n\n\
         With this code and your emergency kit you can set a new master password \
         (`passreach recover`). Anyone who has both can open your vault, so keep them \
         in different places.{end}"
    );
    text.into()
}

/// `recover [--kit-file PATH] [--device-name N]`: forgotten master
/// password. With an account on this device (locked) the recovery code and
/// a new password are enough; otherwise the emergency kit names the
/// account and this device joins it.
pub fn recover(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["device-name", "kit-file"])?;
    let device = this_device(args)?;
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
            Some(pr_client::NewDevice { kit, device })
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
