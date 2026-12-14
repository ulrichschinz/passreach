// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The commands. Each works on `&dyn Client` only.

use std::fmt::Write as _;

use pr_client::{
    AccessProof, ApiFuture, Client, ClientError, DeviceInfo, DevicePlatform, FieldDraft,
    FieldInput, FieldKind, FieldValue, ItemDraft, ItemId, ItemSummary, ItemView, ListFilter,
    ListView, LockState, MatchMode, PassphraseOptions, PasswordOptions, SecretHandle, SecretString,
    TrustState, UriView, UsernameOptions,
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

/// Waits for an API call and maps its error to a user text.
pub fn api<T>(f: ApiFuture<'_, T>) -> R<T> {
    block_on(f).map_err(|e| client_err(&e))
}

fn io_err(e: std::io::Error) -> String {
    format!("input/output error: {e}")
}

macro_rules! say {
    ($ctx:expr, $($arg:tt)*) => {
        { let _ = writeln!($ctx.out, $($arg)*); }
    };
}

fn password(prompt: &str) -> R<SecretString> {
    term::read_secret(prompt).map_err(io_err)
}

/// Makes sure the vault is unlocked; asks for the master password if not.
fn ensure_unlocked(ctx: &mut Ctx<'_>) -> R<()> {
    match ctx.client.status().lock {
        LockState::Unlocked => Ok(()),
        LockState::NoAccount => Err(
            "no account on this device: run `passreach init` or `passreach login` first".to_owned(),
        ),
        LockState::Locked => {
            for attempt in 0..3 {
                let pw = password("Master password: ")?;
                match block_on(ctx.client.unlock_with_password(pw)) {
                    Ok(_) => return Ok(()),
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

/// Opens the "confirm again" window for items with reprompt.
fn confirm_access(ctx: &Ctx<'_>) -> R<()> {
    eprintln!("This item asks for your master password again.");
    let pw = password("Master password: ")?;
    api(ctx
        .client
        .account()
        .confirm_access(AccessProof::Password(pw)))
}

fn reveal(ctx: &Ctx<'_>, handle: &SecretHandle) -> R<SecretString> {
    match block_on(ctx.client.vault().reveal(handle.clone())) {
        Err(ClientError::RepromptRequired) => {
            confirm_access(ctx)?;
            api(ctx.client.vault().reveal(handle.clone()))
        }
        other => other.map_err(|e| client_err(&e)),
    }
}

fn totp_code(ctx: &Ctx<'_>, id: &ItemId) -> R<pr_client::TotpCode> {
    match block_on(ctx.client.totp().code(id.clone())) {
        Err(ClientError::RepromptRequired) => {
            confirm_access(ctx)?;
            api(ctx.client.totp().code(id.clone()))
        }
        other => other.map_err(|e| client_err(&e)),
    }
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

fn all_items(ctx: &Ctx<'_>, view: ListView) -> R<Vec<ItemSummary>> {
    api(ctx.client.vault().list(ListFilter {
        view,
        ..ListFilter::default()
    }))
}

/// Finds one item by id, unique id prefix (at least 4 characters), exact
/// name (case-insensitive) or a search with exactly one hit.
fn resolve(ctx: &Ctx<'_>, query: &str, view: ListView) -> R<ItemId> {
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

fn short_id(id: &ItemId) -> &str {
    id.as_str().get(..8).unwrap_or(id.as_str())
}

// --- commands ----------------------------------------------------------------

/// `status`
pub fn status(ctx: &mut Ctx<'_>, _args: &Args) -> R<()> {
    let s = ctx.client.status();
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
    say!(ctx, "Connection:   {:?}", s.connection);
    if s.is_unlocked() {
        say!(
            ctx,
            "Pending:      {} change(s) not yet synced",
            s.pending_writes
        );
        say!(ctx, "Conflicts:    {}", s.conflicts);
    }
    Ok(())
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
        "You need the Account Secret Key and your master password to sign in on a new"
    );
    say!(
        ctx,
        "device when no other device is at hand. Nobody, not even the server, can recover it."
    );
    let _ = ctx.out.flush();
    loop {
        match term::read_line("Type \"saved\" once the kit is stored: ").map_err(io_err)? {
            Some(s) if s.trim().eq_ignore_ascii_case("saved") => break,
            Some(_) => {}
            None => {
                eprintln!("Kit not confirmed; `passreach status` keeps working, confirm later.");
                return Ok(());
            }
        }
    }
    api(ctx.client.onboarding().confirm_kit_stored())?;
    say!(ctx, "Done. The vault is unlocked and empty.");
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

/// `login [--kit-file <path>]`: a further device with the emergency kit.
pub fn login(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["device-name", "kit-file"])?;
    let kit = match args.value("kit-file") {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(io_err)?;
            SecretString::from(raw.trim().to_owned())
        }
        None => {
            eprintln!(
                "Enter the kit link (passreach:kit?…, contains server and account) or the \
                 Account Secret Key from your emergency kit."
            );
            password("Emergency kit: ")?
        }
    };
    let pw = password("Master password: ")?;
    let status = api(ctx
        .client
        .onboarding()
        .login_with_emergency_kit(kit, pw, this_device(args)))?;
    say!(ctx, "Signed in; this device has joined the account.");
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

fn print_list(ctx: &mut Ctx<'_>, items: &[ItemSummary]) {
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
    print_list(ctx, &items);
    Ok(())
}

/// `search <terms…>`
pub fn search(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let query = args.rest().ok_or("usage: passreach search <terms…>")?;
    ensure_unlocked(ctx)?;
    let items = api(ctx.client.vault().search(&query))?;
    print_list(ctx, &items);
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
    let code = totp_code(ctx, &id)?;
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
    if !item.attachments.is_empty() {
        say!(ctx, "Attachments: {}", item.attachments.len());
    }
    if !item.conflicts.is_empty() {
        say!(
            ctx,
            "Conflicts:   {} (resolve in the app)",
            item.conflicts.len()
        );
    }
    if s.trashed_at.is_some() {
        say!(ctx, "(in the trash)");
    }
    Ok(())
}

fn first_field<'a>(item: &'a ItemView, kind: &FieldKind) -> Option<&'a pr_client::FieldView> {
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
        &with(&["generate", "favorite"], GEN_FLAGS),
        &with(&["url", "username", "tag", "notes"], GEN_VALUES),
    )?;
    let name = args.rest().ok_or(
        "usage: passreach add <name> [--url U] [--username U] [--generate] [--tag T] [--notes N]",
    )?;
    ensure_unlocked(ctx)?;
    let mut fields = Vec::new();
    if let Some(u) = args.value("username") {
        fields.push(FieldDraft::new(FieldKind::Username, "Username", u));
    }
    let (pw, generated) = new_password(ctx, args)?;
    fields.push(FieldDraft {
        field_id: None,
        kind: FieldKind::Password,
        label: "Password".to_owned(),
        section: None,
        sensitive: true,
        value: FieldInput::Set(pw),
    });
    let draft = ItemDraft {
        template: "login".to_owned(),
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

/// `import --bitwarden <file>`: Bitwarden JSON export, unencrypted or
/// password-protected (ADR 0684). Prints a report of what was not taken over.
pub fn import(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &["bitwarden"])?;
    let path = args
        .value("bitwarden")
        .ok_or("usage: passreach import --bitwarden <file>")?;
    let bytes = std::fs::read(path).map_err(io_err)?;
    let parsed = match pr_import::bitwarden::import(&bytes, None) {
        Err(pr_import::ImportError::PasswordRequired) => {
            let pw = password("Bitwarden export password: ")?;
            pr_import::bitwarden::import(&bytes, Some(pw.expose()))
        }
        other => other,
    }
    .map_err(|e| e.to_string())?;
    ensure_unlocked(ctx)?;
    use pr_import::FieldRole;
    let mut skipped = parsed.report.skipped.clone();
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
        // Card and identity data are not yet mapped onto the typed template
        // fields; keep them as labelled fields of a note so nothing is
        // rejected by template validation or silently unusable.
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
    say!(ctx, "Imported {created} items.");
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
fn draft_of(item: &ItemView) -> ItemDraft {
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
            &["password", "generate", "favorite", "no-favorite"],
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
    if !changed {
        return Err("nothing to change; see `passreach help`".to_owned());
    }
    let updated = api(ctx.client.vault().update(id, item.revision, draft))?;
    say!(ctx, "Updated \"{}\".", updated.summary.name);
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
    args.allow(&[], &[])?;
    ensure_unlocked(ctx)?;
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
