// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `passreach type <item>`: types the user name and password (or one field)
//! into the window that has the keyboard focus, for apps and dialogs the
//! browser extension cannot reach.
//!
//! The keystrokes go through the platform's own tool: `osascript` (System
//! Events, macOS), `xdotool` (X11) or `wtype` (Wayland). Values never travel
//! in a command line (other users and processes could read it in the process
//! list): `xdotool` and `wtype` read them on stdin, and the AppleScript is
//! sent on stdin too. The script buffer is wiped after use. A value with a
//! line break, tab or other control character is refused (it would press
//! keys the user did not ask for); `copy` still works for those.
//!
//! Limits (documented in the handbook): the target is whatever window has
//! the focus when the countdown ends, PassReach cannot check which one that
//! is; keyboard layouts may change characters outside ASCII; on macOS the
//! terminal app needs the Accessibility permission.

use std::io::{self, Write as _};
use std::process::{Command, Stdio};
use std::time::Duration;

use pr_client::{FieldKind, FieldValue, ItemView, SecretString};
use zeroize::Zeroizing;

use crate::args::Args;
use crate::cmd::{self, Ctx, R};
use crate::term;

/// Seconds between the confirmation and the first keystroke (default).
pub const DELAY_DEFAULT: u64 = 3;
/// Longest countdown accepted by `--delay`.
pub const DELAY_MAX: u64 = 30;

/// The flags and options of `type`.
pub const FLAGS: &[&str] = &["yes", "enter", "dry-run", "no-tab"];
/// Options with a value.
pub const VALUES: &[&str] = &["field", "delay"];

/// A key other than text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// Tab: to the next input.
    Tab,
    /// Return: submit.
    Enter,
}

/// What a field is, as far as typing cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The user name.
    Username,
    /// The password.
    Password,
    /// The one-time code (already computed).
    Totp,
    /// Any other field.
    Other,
}

/// A field with its value, ready to type.
pub struct Field {
    /// Its label.
    pub label: String,
    /// Its kind.
    pub kind: Kind,
    /// The value (the current code for a TOTP field).
    pub value: SecretString,
}

/// One step of the typing plan.
pub enum Step {
    /// Type this text.
    Text {
        /// Label shown in `--dry-run` and the confirmation.
        label: String,
        /// The value.
        value: SecretString,
    },
    /// Press a key.
    Key(Key),
}

/// Options of one `type` run.
#[derive(Debug, Default, Clone)]
pub struct Options {
    /// `--field`: a label, or `username`, `password`, `totp`/`code`.
    pub field: Option<String>,
    /// `--enter`: press Return at the end.
    pub enter: bool,
    /// `--no-tab`: type user name and password without Tab between them
    /// (forms that show one input at a time; then only the first is typed).
    pub no_tab: bool,
}

impl Options {
    /// Reads the options from `args`.
    pub fn from_args(args: &Args) -> Self {
        Self {
            field: args.value("field").map(str::to_owned),
            enter: args.flag("enter"),
            no_tab: args.flag("no-tab"),
        }
    }
}

fn kind_of(k: &FieldKind) -> Kind {
    match k {
        FieldKind::Username => Kind::Username,
        FieldKind::Password => Kind::Password,
        FieldKind::Totp => Kind::Totp,
        _ => Kind::Other,
    }
}

/// Whether a field is needed for `opts` (so only those are revealed).
fn wanted(opts: &Options, label: &str, kind: Kind) -> bool {
    match &opts.field {
        Some(f) => label.eq_ignore_ascii_case(f) || keyword(f) == Some(kind),
        None => matches!(kind, Kind::Username | Kind::Password),
    }
}

fn keyword(f: &str) -> Option<Kind> {
    match f.to_ascii_lowercase().as_str() {
        "username" | "user" | "benutzername" => Some(Kind::Username),
        "password" | "pass" | "passwort" => Some(Kind::Password),
        "totp" | "code" | "otp" => Some(Kind::Totp),
        _ => None,
    }
}

/// The fields of a local item that `opts` needs, revealed (asks for the
/// master password again for an item with reprompt).
pub fn fields_of(ctx: &Ctx<'_>, item: &ItemView, opts: &Options) -> R<Vec<Field>> {
    let mut out = Vec::new();
    for f in &item.fields {
        let kind = kind_of(&f.kind);
        if !wanted(opts, &f.label, kind) {
            continue;
        }
        let value = match &f.value {
            FieldValue::Plain { value } => SecretString::from(value.as_str()),
            FieldValue::Hidden { .. } if f.kind == FieldKind::Totp => {
                cmd::totp_code(ctx, &item.summary.id)?.code
            }
            FieldValue::Hidden { handle } => cmd::reveal(ctx, handle)?,
            FieldValue::Linked { .. } => continue,
        };
        out.push(Field {
            label: f.label.clone(),
            kind,
            value,
        });
    }
    Ok(out)
}

/// The fields from `get --show --json` (the CLI session agent's answer).
pub fn fields_of_json(json: &str, opts: &Options) -> R<(String, Vec<Field>)> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|_| "unexpected answer from the session".to_owned())?;
    let name = v
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut out = Vec::new();
    for f in v
        .get("fields")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let label = f
            .get("label")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let kind = match f.get("kind").and_then(serde_json::Value::as_str) {
            Some("Username") => Kind::Username,
            Some("Password") => Kind::Password,
            Some("Totp") => Kind::Totp,
            _ => Kind::Other,
        };
        let Some(value) = f.get("value").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if wanted(opts, label, kind) {
            out.push(Field {
                label: label.to_owned(),
                kind,
                value: SecretString::from(value),
            });
        }
    }
    Ok((name, out))
}

/// Builds the steps: by default user name, Tab, password (whichever exist);
/// with `--field` that one field; `--enter` adds Return.
pub fn plan(fields: Vec<Field>, opts: &Options) -> R<Vec<Step>> {
    let mut steps = Vec::new();
    let mut fields = fields;
    if let Some(f) = &opts.field {
        // A label match wins over a keyword match.
        let pos = fields
            .iter()
            .position(|x| x.label.eq_ignore_ascii_case(f))
            .or_else(|| {
                let k = keyword(f)?;
                fields.iter().position(|x| x.kind == k)
            })
            .ok_or_else(|| cmd::tr_arg("cli-type-no-field", "label", f))?;
        let x = fields.swap_remove(pos);
        steps.push(Step::Text {
            label: x.label,
            value: x.value,
        });
    } else {
        let user = fields.iter().position(|x| x.kind == Kind::Username);
        let user = user.map(|i| fields.swap_remove(i));
        let pass = fields.iter().position(|x| x.kind == Kind::Password);
        let pass = pass.map(|i| fields.swap_remove(i));
        match (user, pass) {
            (None, None) => return Err(cmd::tr("cli-type-nothing")),
            (Some(u), Some(_)) if opts.no_tab => steps.push(Step::Text {
                label: u.label,
                value: u.value,
            }),
            (u, p) => {
                let both = u.is_some() && p.is_some();
                if let Some(u) = u {
                    steps.push(Step::Text {
                        label: u.label,
                        value: u.value,
                    });
                }
                if both {
                    steps.push(Step::Key(Key::Tab));
                }
                if let Some(p) = p {
                    steps.push(Step::Text {
                        label: p.label,
                        value: p.value,
                    });
                }
            }
        }
    }
    if opts.enter {
        steps.push(Step::Key(Key::Enter));
    }
    for s in &steps {
        if let Step::Text { label, value } = s
            && value.expose().chars().any(char::is_control)
        {
            return Err(cmd::tr_arg("cli-type-control", "label", label));
        }
    }
    Ok(steps)
}

/// The plan in words, without any value: "Username, Tab, Password".
pub fn describe(steps: &[Step]) -> String {
    steps
        .iter()
        .map(|s| match s {
            Step::Text { label, value } => format!(
                "{label} ({})",
                cmd::tr_num("cli-type-chars", "count", value.expose().chars().count())
            ),
            Step::Key(Key::Tab) => "Tab".to_owned(),
            Step::Key(Key::Enter) => "Return".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Escapes a value for an AppleScript string literal (control characters
/// were refused before).
pub fn applescript_quote(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len() + 2));
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The AppleScript that types `steps` through System Events.
pub fn applescript(steps: &[Step]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::from("tell application \"System Events\"\n"));
    for step in steps {
        match step {
            Step::Text { value, .. } => {
                s.push_str("keystroke ");
                s.push_str(&applescript_quote(value.expose()));
                s.push('\n');
            }
            // Key codes of the US layout position (independent of layout).
            Step::Key(Key::Tab) => s.push_str("key code 48\n"),
            Step::Key(Key::Enter) => s.push_str("key code 36\n"),
        }
        s.push_str("delay 0.1\n");
    }
    s.push_str("end tell\n");
    s
}

/// The keystroke tool of this desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// macOS System Events.
    Osascript,
    /// X11.
    Xdotool,
    /// Wayland (wlroots compositors).
    Wtype,
}

fn have(tool: &str) -> bool {
    Command::new("sh")
        .args(["-c", "command -v \"$0\" >/dev/null 2>&1", tool])
        .status()
        .is_ok_and(|s| s.success())
}

/// Finds the tool, or explains what to install.
pub fn detect() -> R<Tool> {
    if cfg!(target_os = "macos") {
        return Ok(Tool::Osascript);
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_some() && have("wtype") {
        return Ok(Tool::Wtype);
    }
    if std::env::var_os("DISPLAY").is_some() && have("xdotool") {
        return Ok(Tool::Xdotool);
    }
    Err(cmd::tr("cli-type-no-tool"))
}

/// Runs `prog args` with `input` on stdin; output is discarded (it could
/// echo the input), only success counts.
fn run_with_stdin(prog: &str, args: &[&str], input: &[u8]) -> io::Result<std::process::Output> {
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input)?;
    }
    child.wait_with_output()
}

fn key_name(k: Key) -> &'static str {
    match k {
        Key::Tab => "Tab",
        Key::Enter => "Return",
    }
}

/// Sends `steps` as keystrokes.
pub fn send(tool: Tool, steps: &[Step]) -> R<()> {
    let failed = |what: &str| cmd::tr_arg("cli-type-failed", "tool", what);
    match tool {
        Tool::Osascript => {
            let script = applescript(steps);
            let out = run_with_stdin("osascript", &["-"], script.as_bytes())
                .map_err(|_| failed("osascript"))?;
            if !out.status.success() {
                // stderr may quote the script, so it is only searched,
                // never shown.
                let err = Zeroizing::new(String::from_utf8_lossy(&out.stderr).into_owned());
                if err.contains("1002") || err.contains("-1719") || err.contains("-25211") {
                    return Err(cmd::tr("cli-type-macos-permission"));
                }
                return Err(failed("osascript"));
            }
        }
        Tool::Xdotool | Tool::Wtype => {
            let prog = if tool == Tool::Xdotool {
                "xdotool"
            } else {
                "wtype"
            };
            for step in steps {
                let out = match step {
                    Step::Text { value, .. } => {
                        let args: &[&str] = if tool == Tool::Xdotool {
                            &["type", "--clearmodifiers", "--delay", "12", "--file", "-"]
                        } else {
                            &["-"]
                        };
                        run_with_stdin(prog, args, value.expose().as_bytes())
                    }
                    Step::Key(k) => {
                        let args: Vec<&str> = if tool == Tool::Xdotool {
                            vec!["key", "--clearmodifiers", key_name(*k)]
                        } else {
                            vec!["-k", key_name(*k)]
                        };
                        run_with_stdin(prog, &args, b"")
                    }
                }
                .map_err(|_| failed(prog))?;
                if !out.status.success() {
                    return Err(failed(prog));
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        }
    }
    Ok(())
}

/// The `--delay` value, bounded.
pub fn delay(args: &Args) -> R<u64> {
    match args.value("delay") {
        None => Ok(DELAY_DEFAULT),
        Some(v) => match v.trim().parse::<u64>() {
            Ok(n) if n <= DELAY_MAX => Ok(n),
            _ => Err(cmd::tr_num("cli-type-bad-delay", "max", DELAY_MAX as usize)),
        },
    }
}

/// Confirmation, countdown, keystrokes. `name` is the item's name.
pub fn confirm_and_type(out: &mut dyn io::Write, args: &Args, name: &str, steps: &[Step]) -> R<()> {
    let wait = delay(args)?;
    let what = describe(steps);
    if args.flag("dry-run") {
        let mut a = pr_i18n::FluentArgs::new();
        a.set("name", name.to_owned());
        a.set("steps", what);
        let _ = writeln!(out, "{}", cmd::tr_args("cli-type-dry-run", &a));
        return Ok(());
    }
    let tool = detect()?;
    if !args.flag("yes") {
        let mut a = pr_i18n::FluentArgs::new();
        a.set("name", name.to_owned());
        a.set("steps", what);
        a.set("seconds", wait);
        let question = cmd::tr_args("cli-type-confirm", &a);
        if !term::confirm(&question, false).map_err(cmd::io_err)? {
            return Err(cmd::tr("cli-type-cancelled"));
        }
    }
    for left in (1..=wait).rev() {
        eprint!(
            "\r{}   ",
            cmd::tr_num("cli-type-countdown", "seconds", left as usize)
        );
        let _ = io::stderr().flush();
        std::thread::sleep(Duration::from_secs(1));
    }
    if wait > 0 {
        eprintln!();
    }
    send(tool, steps)?;
    let _ = writeln!(out, "{}", cmd::tr("cli-type-done"));
    Ok(())
}

/// `type <item> [--field F] [--enter] [--no-tab] [--delay S] [--yes] [--dry-run]`.
pub fn type_item(ctx: &mut Ctx<'_>, args: &Args) -> R<()> {
    args.allow(FLAGS, VALUES)?;
    let query = args.rest().ok_or_else(|| cmd::tr("cli-type-usage"))?;
    // Bad options fail before the vault is touched.
    delay(args)?;
    cmd::ensure_unlocked(ctx)?;
    let id = cmd::resolve(ctx, &query, pr_client::ListView::All)?;
    let item = cmd::api(ctx.client.vault().get(id))?;
    let opts = Options::from_args(args);
    let fields = fields_of(ctx, &item, &opts)?;
    let steps = plan(fields, &opts)?;
    confirm_and_type(ctx.out, args, &item.summary.name, &steps)
}

/// `type` with a running CLI session: the agent reveals the item
/// (`get --show --json`), this process asks, counts down and types.
pub fn type_via_agent(
    opts: &crate::backend::Options,
    args: &Args,
    global: Vec<String>,
) -> Option<R<()>> {
    if let Err(e) = args
        .allow(FLAGS, VALUES)
        .and_then(|()| delay(args).map(|_| ()))
    {
        return Some(Err(e));
    }
    let Some(query) = args.rest() else {
        return Some(Err(cmd::tr("cli-type-usage")));
    };
    let mut words = global;
    words.extend([
        "get".to_owned(),
        query,
        "--show".to_owned(),
        "--json".to_owned(),
    ]);
    let answer = crate::agent::forward_words(opts, &words)?;
    Some((|| {
        let json = Zeroizing::new(answer?);
        let topts = Options::from_args(args);
        let (name, fields) = fields_of_json(&json, &topts)?;
        let steps = plan(fields, &topts)?;
        confirm_and_type(&mut crate::output::Stdout, args, &name, &steps)
    })())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;

    fn field(label: &str, kind: Kind, value: &str) -> Field {
        Field {
            label: label.to_owned(),
            kind,
            value: SecretString::from(value),
        }
    }

    #[test]
    fn applescript_escapes_quotes_and_backslashes() {
        let q = applescript_quote(r#"a"b\c"#);
        assert_eq!(q.as_str(), r#""a\"b\\c""#);
        let steps = plan(
            vec![
                field("Username", Kind::Username, "u"),
                field("Password", Kind::Password, "p\"w"),
            ],
            &Options {
                enter: true,
                ..Options::default()
            },
        )
        .unwrap();
        let s = applescript(&steps);
        assert!(s.starts_with("tell application \"System Events\"\n"));
        assert!(s.contains("keystroke \"u\"\n"));
        assert!(s.contains("key code 48\n"));
        assert!(s.contains("keystroke \"p\\\"w\"\n"));
        assert!(s.contains("key code 36\n"));
        assert!(s.ends_with("end tell\n"));
    }

    #[test]
    fn control_characters_are_refused() {
        for bad in ["a\nb", "a\tb", "a\rb", "\u{1b}[A"] {
            let r = plan(
                vec![field("Password", Kind::Password, bad)],
                &Options::default(),
            );
            assert!(r.is_err(), "{bad:?}");
        }
    }

    #[test]
    fn field_keyword_and_label() {
        let fields = || {
            vec![
                field("Username", Kind::Username, "u"),
                field("PIN", Kind::Other, "1234"),
                field("Code", Kind::Totp, "123456"),
            ]
        };
        let opts = |f: &str| Options {
            field: Some(f.to_owned()),
            ..Options::default()
        };
        let s = plan(fields(), &opts("pin")).unwrap();
        assert_eq!(describe(&s), "PIN (4 characters)");
        let s = plan(fields(), &opts("totp")).unwrap();
        assert_eq!(describe(&s), "Code (6 characters)");
        // Only a user name: no Tab.
        let s = plan(fields(), &Options::default()).unwrap();
        assert_eq!(describe(&s), "Username (1 character)");
    }

    #[test]
    fn json_from_the_session_agent() {
        let json = r#"{"name":"Mail","fields":[
            {"label":"Username","kind":"Username","value":"a"},
            {"label":"Password","kind":"Password","value":"b"},
            {"label":"Note","kind":"Text","value":"c"},
            {"label":"Locked","kind":"Password","value":null}]}"#;
        let (name, fields) = fields_of_json(json, &Options::default()).unwrap();
        assert_eq!(name, "Mail");
        let s = plan(fields, &Options::default()).unwrap();
        assert_eq!(
            describe(&s),
            "Username (1 character), Tab, Password (1 character)"
        );
        assert!(fields_of_json("not json", &Options::default()).is_err());
    }
}
