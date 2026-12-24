// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Item actions beyond copy: `ssh-add` (an SSH key item into the running
//! ssh-agent, never through a file), `ssh-key` (print the public key),
//! `open` (the item's web address in the browser, optionally copying the
//! password) and `wifi-qr` (the Wi-Fi network as a QR code to scan).

use std::io::Write as _;
use std::process::{Command, Stdio};

use pr_client::{FieldKind, FieldValue, FieldView, ItemId, ItemView, ListView, SecretString};

use crate::args::Args;
use crate::cmd::{self, CLIPBOARD_SECS, Ctx, R, api, ensure_unlocked, resolve};
use crate::term;

macro_rules! say {
    ($ctx:expr, $($arg:tt)*) => {
        let _ = writeln!($ctx.out, $($arg)*);
    };
}

fn load(ctx: &mut Ctx<'_>, args: &Args, usage: &str) -> R<(ItemId, ItemView)> {
    let query = args.rest().ok_or_else(|| format!("usage: {usage}"))?;
    ensure_unlocked(ctx)?;
    let id = resolve(ctx, &query, ListView::All)?;
    let item = api(ctx.client.vault().get(id.clone()))?;
    Ok((id, item))
}

/// The value of one field (reveals hidden values; asks again for items
/// with reprompt).
fn value_of(ctx: &Ctx<'_>, id: &ItemId, field: &FieldView) -> R<SecretString> {
    match &field.value {
        FieldValue::Plain { value } => Ok(SecretString::from(value.as_str())),
        FieldValue::Hidden { .. } if field.kind == FieldKind::Totp => {
            Ok(cmd::totp_code(ctx, id)?.code)
        }
        FieldValue::Hidden { handle } => cmd::reveal(ctx, handle),
        FieldValue::Linked { .. } => Err("cannot use a linked field".to_owned()),
    }
}

fn by_label<'a>(item: &'a ItemView, label: &str) -> Option<&'a FieldView> {
    item.fields
        .iter()
        .find(|f| f.label.eq_ignore_ascii_case(label))
}

// --- SSH -------------------------------------------------------------------------

/// `ssh-add <item> [--lifetime SECONDS] [--confirm]`: hands the private key
/// to `ssh-add -` on its standard input. The key never touches the disk;
/// a passphrase-protected key makes ssh-add ask for its passphrase.
pub fn ssh_add(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    let usage = "passreach ssh-add <item> [--lifetime SECONDS] [--confirm]";
    args.allow(&["confirm"], &["lifetime"])?;
    let lifetime = match args.value("lifetime") {
        Some(v) => Some(
            v.parse::<u32>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| format!("usage: --lifetime needs whole seconds, got \"{v}\""))?,
        ),
        None => None,
    };
    if std::env::var_os("SSH_AUTH_SOCK").is_none_or(|s| s.is_empty()) {
        return Err(
            "no ssh-agent is running (SSH_AUTH_SOCK is not set); start one with `eval \"$(ssh-agent)\"`"
                .to_owned(),
        );
    }
    let (id, item) = load(ctx, args, usage)?;
    let field = cmd::first_field(&item, &FieldKind::SshPrivate)
        .ok_or_else(|| format!("\"{}\" has no SSH private key field", item.summary.name))?;
    let key = value_of(ctx, &id, field)?;
    let mut input = zeroize::Zeroizing::new(key.expose().trim().to_owned());
    if !input.starts_with("-----BEGIN ") {
        return Err(format!(
            "the private key of \"{}\" is not in PEM/OpenSSH form (-----BEGIN …)",
            item.summary.name
        ));
    }
    input.push('\n');
    let mut command = Command::new("ssh-add");
    if let Some(t) = lifetime {
        command.args(["-t", &t.to_string()]);
    }
    if args.flag("confirm") {
        command.arg("-c");
    }
    command.arg("-");
    let mut child = command
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start ssh-add: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("cannot pass the key to ssh-add: {e}"))?;
    }
    drop(input);
    let status = child.wait().map_err(cmd::io_err)?;
    if !status.success() {
        return Err(format!(
            "ssh-add did not accept the key of \"{}\"",
            item.summary.name
        ));
    }
    match lifetime {
        Some(t) => {
            say!(
                ctx,
                "SSH key \"{}\" added to the agent for {t} s.",
                item.summary.name
            );
        }
        None => {
            say!(
                ctx,
                "SSH key \"{}\" added to the agent until it stops (`ssh-add -D` removes all keys).",
                item.summary.name
            );
        }
    }
    Ok(())
}

/// `ssh-key <item>`: prints the public key (for `authorized_keys`).
pub fn ssh_key(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let (id, item) = load(ctx, args, "passreach ssh-key <item>")?;
    let field = cmd::first_field(&item, &FieldKind::SshPublic)
        .ok_or_else(|| format!("\"{}\" has no SSH public key field", item.summary.name))?;
    let key = value_of(ctx, &id, field)?;
    if args.flag("json") {
        crate::extra::print_json(
            ctx,
            &serde_json::json!({ "name": item.summary.name, "public_key": key.expose().trim() }),
        );
    } else {
        say!(ctx, "{}", key.expose().trim());
    }
    Ok(())
}

// --- open --------------------------------------------------------------------------

/// Only web addresses open: never `file:`, `javascript:` or app schemes
/// from a synced (possibly attacker-shared) item.
pub(crate) fn web_address(uri: &str) -> Option<String> {
    let t = uri.trim();
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Some(t.to_owned())
    } else if !t.is_empty()
        && !t.contains(':')
        && !t.contains(char::is_whitespace)
        && t.contains('.')
    {
        // A bare host ("example.com/login") as many vaults store it.
        Some(format!("https://{t}"))
    } else {
        None
    }
}

/// `open <item> [--copy]`: opens the item's first web address in the
/// default browser; `--copy` also copies the password (cleared after 30 s).
pub fn open(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&["copy"], &[])?;
    let (id, item) = load(ctx, args, "passreach open <item> [--copy]")?;
    let url = item
        .uris
        .iter()
        .find_map(|u| web_address(&u.uri))
        .ok_or_else(|| format!("\"{}\" has no web address to open", item.summary.name))?;
    if args.flag("copy") {
        let field = cmd::first_field(&item, &FieldKind::Password)
            .ok_or_else(|| format!("\"{}\" has no password field", item.summary.name))?;
        let value = value_of(ctx, &id, field)?;
        term::copy_with_timeout(&value, CLIPBOARD_SECS).map_err(cmd::io_err)?;
    }
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let status = Command::new(opener)
        .arg(&url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("cannot start {opener}: {e}"))?;
    if !status.success() {
        return Err(format!("{opener} could not open {url}"));
    }
    if args.flag("copy") {
        say!(
            ctx,
            "Opened {url}; the password is in the clipboard for {CLIPBOARD_SECS} s."
        );
    } else {
        say!(ctx, "Opened {url}.");
    }
    Ok(())
}

// --- Wi-Fi QR ------------------------------------------------------------------------

/// Escapes `\ ; , " :` for the `WIFI:` QR payload.
fn wifi_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ';' | ',' | '"' | ':') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The `WIFI:T:…;S:…;P:…;;` payload phones read from a QR code.
pub(crate) fn wifi_payload(ssid: &str, security: &str, password: &str) -> String {
    let sec = security.to_ascii_uppercase();
    let t = if password.is_empty() || sec == "NONE" || sec == "OPEN" {
        "nopass"
    } else if sec.contains("WEP") {
        "WEP"
    } else {
        "WPA"
    };
    if t == "nopass" {
        format!("WIFI:T:nopass;S:{};;", wifi_escape(ssid))
    } else {
        format!(
            "WIFI:T:{t};S:{};P:{};;",
            wifi_escape(ssid),
            wifi_escape(password)
        )
    }
}

/// `wifi-qr <item>`: shows the network as a QR code in the terminal (needs
/// `qrencode`); guests scan it to join. The password is inside the code,
/// so it is shown only on request.
pub fn wifi_qr(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(&[], &[])?;
    let (id, item) = load(ctx, args, "passreach wifi-qr <item>")?;
    let ssid_field = by_label(&item, "Network name")
        .or_else(|| by_label(&item, "SSID"))
        .ok_or_else(|| format!("\"{}\" has no network name field", item.summary.name))?;
    let ssid = value_of(ctx, &id, ssid_field)?;
    let security = match by_label(&item, "Security") {
        Some(f) => value_of(ctx, &id, f)?.expose().to_owned(),
        None => "WPA".to_owned(),
    };
    let password = match cmd::first_field(&item, &FieldKind::Password) {
        Some(f) => value_of(ctx, &id, f)?,
        None => SecretString::from(""),
    };
    let payload =
        zeroize::Zeroizing::new(wifi_payload(ssid.expose(), &security, password.expose()));
    let mut child = Command::new("qrencode")
        .args(["-t", "ansiutf8", "-o", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!("cannot start qrencode ({e}); install it (brew install qrencode, apt install qrencode)")
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes()).map_err(cmd::io_err)?;
    }
    let out = child.wait_with_output().map_err(cmd::io_err)?;
    let code = zeroize::Zeroizing::new(out.stdout);
    if !out.status.success() {
        return Err("qrencode failed".to_owned());
    }
    let _ = ctx.out.write_all(&code);
    say!(ctx, "Scan to join \"{}\".", ssid.expose());
    Ok(())
}
