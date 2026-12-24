// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach command-line client (`passreach`).
//!
//! Works against the public client API (`&dyn pr_client::Client`) only, so
//! the same commands run on the fake backend (`--fake`) and on the real
//! client once it is wired into [`backend`].

#![forbid(unsafe_code)]

// First: its macros replace the ones of the standard library everywhere below.
#[macro_use]
mod output;

mod agent;
mod args;
mod autotype;
mod backend;
mod cmd;
mod conflicts;
mod exec;
mod extra;
mod fdio;
mod keys;
mod lineedit;
mod native;
mod restored;
mod term;
mod transfer;

use std::process::ExitCode;

use args::Args;
use cmd::{Ctx, R};
use fdio::Output;

/// Name and version of this binary, as shown to the user.
fn banner() -> String {
    format!("passreach {}", env!("CARGO_PKG_VERSION"))
}

const HELP: &str = "\
Usage: passreach [--fake [--empty] [--seed N]] [--data-dir DIR] [--lang en|de] <command> [args]

Account
  init [<invite-link>] [--yes] [--device-name N]
                                  create an account (prints the emergency kit)
  login [--kit-file PATH]         join an existing account on this device
                                  (emergency kit + master password)
  pair start                      add a new device: shows a pairing link,
                                  then the safety number; approve with the
                                  master password
  pair join [--link-file PATH]    join an account from another device's
                                  pairing link (asks for it if no file)
  devices                         the account's devices (name, platform, last seen)
  devices rename <name>           give this device a new name, shown on all
                                  devices (update passreach on them first)
  devices revoke <device> [--yes] remove a device (name, id or id prefix);
                                  needs the master password. Rotates the keys
                                  unless the device was surely locked; --yes
                                  asks nothing and rotates (--out: the new kit
                                  as a file). Shows every device that stays;
                                  --keep / --drop <device> change that list.
                                  --revoke-only keeps the keys: this does not
                                  stop anyone who already has them
  rotate [--yes] [--out PATH]     rotate the account keys (lost device, or
                                  on demand): re-encrypts the vault, shows
                                  the new emergency kit (--out: as a file)
  rotate status                   whether a key rotation waits for its kit
  rotate confirm-kit              the new kit is printed or saved: finish
  recovery-code [status]          whether a recovery code is set up
  recovery-code create [--yes]    create (or replace) the recovery code; shown
                                  once; needs the master password
  recovery-code remove [--yes]    remove the recovery code (master password)
  passwd                          change the master password (asks for the
                                  current and the new one; other devices then
                                  unlock with the new one)
  kit [--out PATH]                show the emergency kit again (master
                                  password); --out writes it as a text file
                                  (mode 600) to print and then delete
  recover [--kit-file PATH]       forgot the master password: recovery code +
                                  new password (a new device also needs the kit)
  unlock                          start a CLI session (15 min idle): reads
                                  and simple changes then need no password
  lock                            end the session / lock the vault
  status                          account, lock, server trust, sync state
  sync [--watch]                  sync now; --watch follows changes live
  after-restore [status]          after the server was restored from a backup:
                                  which devices are missing
  after-restore confirm [--lost DEVICE]… [--yes]
                                  no device is missing: let them sync again
                                  (--lost: go on without this one)
  after-restore bring-over        on a device the others went on without:
                                  bring its changes over (master password)
  log [--limit N]                 security log: devices added/revoked, password,
                                  recovery code, key rotation, kit shown (alias security-log)
  doctor [<server-url>]           check the connection to the server step by step

Items
  ls [--favorites|--archive|--trash|--codes] [--tag T]
  search <terms…>                 full-text search (#tag, prefixes)
  match <url>                     items for a page address (autofill rules)
  get <item> [--show]             show fields; secrets only with --show
  totp <item>                     show the current one-time code and seconds left
  copy <item> [--field LABEL]     copy the password (or a field); cleared after 30 s
  type <item> [--field LABEL] [--enter] [--no-tab] [--delay S] [--yes] [--dry-run]
                                  type user name, Tab, password (or one field) into
                                  the window that has the focus after a countdown
                                  (osascript on macOS, xdotool/wtype on Linux)
  pick [<terms>] [--field LABEL] [--show]
                                  fuzzy-find an item, choose it from a numbered list,
                                  then copy it (or show it with --show)
  open <item> [--copy]            open the item's web address in the browser;
                                  --copy also copies the password (30 s)
  ssh-add <item> [--lifetime S] [--confirm]
                                  add an SSH key item to the running ssh-agent
                                  (through ssh-add's stdin, never a file)
  ssh-key <item>                  print the public key of an SSH key item
  add <name> --type ssh_key --key-file PATH
                                  store an SSH key from its file (and PATH.pub);
                                  asks nothing: other fields only from --field
  wifi-qr <item>                  show a Wi-Fi item as a QR code to join (needs qrencode)
  add <name> [--url U]… [--username U] [--generate [generator options]]
             [--tag T]… [--notes N] [--favorite] [--totp] [--reprompt]
                                  add a login; asks for the password, empty = generate;
                                  --totp asks for the one-time code secret or otpauth:// link
  add <name> --note --notes TEXT [--tag T]…
                                  add a secure note
  add <name> --type card|identity|… [--field Label=value]…
                                  add another item type (an unknown type lists
                                  them); hidden fields are asked for
  edit <item> [--name N] [--url U]… [--username U] [--password|--generate]
              [--tag T]… [--notes N] [--favorite|--no-favorite] [--totp]
              [--reprompt|--no-reprompt]
  rm <item> [--forever [--yes]]   move to the trash (or delete for good)
  attach ls <item>                list an item's attachments
  attach add <item> <file> [--name N]
                                  encrypt and upload a file (at most 100 MiB)
  attach get <item> <attachment> [--out PATH] [--force]
                                  download and decrypt (file mode 0600)
  attach rm <item> <attachment> [--yes]
                                  remove an attachment from the item
  restore <item>                  bring an item back from the trash
  restore <item> --revision N     bring back an old version (see history)
  empty-trash [--yes]             delete everything in the trash for good
  archive <item> / unarchive <item>
                                  move into / out of the archive
  fav <item> / unfav <item>       mark / unmark as favourite
  duplicate <item>                copy an item (\"… (copy)\")
  tags                            every tag with its item count
  conflicts [--show]              items changed on two devices, with both values
  conflicts resolve <item> [--number N] --keep|--use-other
                                  keep the values the item has now or take the
                                  other ones; --number: only this one
  health                          weak, reused and old passwords, logins without 2FA
                                  (and sites that offer it), logins without address;
                                  offline, nothing is sent
  run --env VAR=<item>[#field]… -- <command> [args]
                                  run a command with secrets in its environment
                                  (password unless #field names another field)
  history <item>                  revisions of an item (who, when, what)
  history restore <item> --revision N
                                  go back to an older revision (as a new one)
  import --bitwarden <file>       import a Bitwarden JSON export (plain or password-protected)
  import --passreach <file>       import an encrypted PassReach export (PRX1)
  import --csv <file> [--map M]   import a CSV (Bitwarden, Chrome/Edge, Firefox; others with
                                  --map title=Name,url=URL,username=User,password=Pass,...)
  import --keepass <file>         import a KeePass 2.x XML export
                                  every import leaves out what the vault already has and
                                  says so (--include-duplicates imports it anyway), and
                                  names everything it could not take over
  export --out <file>             encrypted export of all items with history, passkeys and
                                  trash (PRX1); asks for master and export password
  export --format bitwarden --out <file>
                                  password-protected Bitwarden JSON (for Bitwarden apps)
  generate [--length N] [--no-symbols] [--no-upper] [--no-lower] [--no-digits] [--easy]
                                  random password (default 20 characters, all classes;
                                  --easy leaves out 0 O 1 l I and quotes)
  generate --words N [--separator S] [--capitalize] [--number]
                                  passphrase from the EFF large word list (default 5 words, separator -)
  generate --user [--email ADDRESS | --domain DOMAIN]
                                  user name: random word, plus address or catch-all address

  shell                           interactive session: stays unlocked between commands;
                                  Tab completes commands and item names, up/down
                                  recalls earlier lines (kept in memory only)

Settings and tools
  settings                        account settings (shared with the extension)
  settings set default-match host|domain|exact|prefix|never
  settings set servers URL[,URL…] server endpoints (https://, 1 to 8)
  settings never-save add|rm HOST never offer to save logins on HOST
  config [list]                   show the CLI settings
  config set <key> <value>        server (URL), lock-minutes (1-480, session idle time)
  config get|unset <key>, config path
  completions bash|zsh|fish       print a shell completion script
  man                             print the man page (roff)
  help, version

Scripting
  --json                          JSON output for ls, search, get, totp, status,
                                  devices, tags, history, duplicate, health,
                                  attach ls, conflicts,
                                  log, recovery-code, doctor, settings, config
                                  (get --json shows hidden values only with --show)
  Exit codes: 0 ok, 1 error, 2 wrong usage, 3 locked / no account / wrong
  password, 4 no or ambiguous match, 5 cancelled

<item> is a name, an id, a unique id prefix (8 hex digits as `ls` shows) or a
search with one hit.

Backends: without --fake the real client (your account on passreachd) is used.
--fake runs pr-client's in-memory demo: sample vault, master password
\"correct horse battery staple\", nothing is kept after the process ends —
use `passreach --fake shell` for a session. --empty starts without account
(try `init` and `login`; demo kit key: see `passreach --fake demo-info`).
";

fn backend_options(args: &Args) -> R<backend::Options> {
    Ok(backend::Options {
        fake: args.flag("fake"),
        empty: args.flag("empty"),
        seed: args
            .value("seed")
            .map(|s| s.parse().map_err(|_| format!("--seed: not a number: {s}")))
            .transpose()?,
        data_dir: args.value("data-dir").map(Into::into),
    })
}

/// Runs one command on `ctx`. Returns `Ok(false)` for `quit` (shell).
fn dispatch(ctx: &mut Ctx<'_>, args: &Args) -> R<bool> {
    let command = args
        .positional
        .first()
        .map(String::as_str)
        .unwrap_or("help");
    if args.flag("help") {
        let _ = write!(ctx.out, "{HELP}");
        return Ok(true);
    }
    match command {
        "help" => {
            let _ = write!(ctx.out, "{HELP}");
        }
        "version" => {
            let _ = writeln!(ctx.out, "{}", banner());
        }
        "status" => cmd::status(ctx, args)?,
        "init" => cmd::init(ctx, args)?,
        "login" => cmd::login(ctx, args)?,
        "pair" => cmd::pair(ctx, args)?,
        "devices" => cmd::devices(ctx, args)?,
        "recovery-code" => cmd::recovery_code(ctx, args)?,
        "after-restore" => restored::after_restore(ctx, args)?,
        "recover" => cmd::recover(ctx, args)?,
        "passwd" | "change-password" => cmd::passwd(ctx, args)?,
        "kit" | "emergency-kit" => cmd::kit(ctx, args)?,
        "rotate" | "rotate-keys" => cmd::rotate(ctx, args)?,
        "unlock" => cmd::unlock(ctx, args)?,
        "lock" => cmd::lock(ctx, args)?,
        "ls" | "list" => cmd::ls(ctx, args)?,
        "search" | "find" => cmd::search(ctx, args)?,
        "match" | "for" => cmd::match_url(ctx, args)?,
        "get" | "show" => cmd::get(ctx, args)?,
        "copy" | "cp" => cmd::copy(ctx, args)?,
        "type" => autotype::type_item(ctx, args)?,
        "pick" => extra::pick(ctx, args)?,
        "ssh-add" => keys::ssh_add(ctx, args)?,
        "ssh-key" => keys::ssh_key(ctx, args)?,
        "open" => keys::open(ctx, args)?,
        "wifi-qr" => keys::wifi_qr(ctx, args)?,
        "totp" | "code" => cmd::totp(ctx, args)?,
        "add" => cmd::add(ctx, args)?,
        "import" => transfer::import(ctx, args)?,
        "export" => transfer::export(ctx, args)?,
        "edit" => cmd::edit(ctx, args)?,
        "rm" | "remove" | "delete" => cmd::rm(ctx, args)?,
        "attach" | "attachment" => cmd::attach(ctx, args)?,
        "sync" => cmd::sync(ctx, args)?,
        "generate" | "gen" => cmd::generate(ctx, args)?,
        "restore" | "untrash" => extra::restore(ctx, args)?,
        "empty-trash" => extra::empty_trash(ctx, args)?,
        "archive" => extra::archive(ctx, args, true)?,
        "unarchive" => extra::archive(ctx, args, false)?,
        "fav" | "favorite" => extra::favorite(ctx, args, true)?,
        "unfav" | "unfavorite" => extra::favorite(ctx, args, false)?,
        "duplicate" | "dup" => extra::duplicate(ctx, args)?,
        "tags" => extra::tags(ctx, args)?,
        "history" => extra::history(ctx, args)?,
        "health" => extra::health(ctx, args)?,
        "run" => extra::run(ctx, args)?,
        "conflicts" => conflicts::conflicts(ctx, args)?,
        "settings" => extra::settings(ctx, args)?,
        "doctor" => {
            let dir = backend_options(args)?.data_dir();
            extra::doctor(ctx, args, extra::config_value(&dir, "server"))?;
        }
        "log" | "security-log" => extra::security_log(ctx, args)?,
        "config" => {
            let dir = backend_options(args)?.data_dir();
            extra::config(ctx.out, &dir, args)?;
        }
        "completions" => {
            args.allow(&[], &[])?;
            let sh = args.arg(0).unwrap_or_default();
            let _ = write!(ctx.out, "{}", extra::completion_script(sh)?);
        }
        "man" => {
            let _ = write!(
                ctx.out,
                "{}",
                extra::man_page(HELP, env!("CARGO_PKG_VERSION"))
            );
        }
        "demo-info" => demo_info(ctx),
        "quit" | "exit" if ctx.shell => return Ok(false),
        "shell" if ctx.shell => return Err("already in the shell".to_owned()),
        other => return Err(format!("unknown command \"{other}\"; see `passreach help`")),
    }
    Ok(true)
}

#[cfg(feature = "fake")]
fn demo_info(ctx: &mut Ctx<'_>) {
    use pr_client::fake::FakeClient;
    let _ = writeln!(
        ctx.out,
        "Fake backend demo values (not secrets):\n  master password: {}\n  invite link:     {}\n  emergency kit:   {}",
        FakeClient::PASSWORD,
        FakeClient::INVITE_LINK,
        FakeClient::EMERGENCY_KIT
    );
}

#[cfg(not(feature = "fake"))]
fn demo_info(ctx: &mut Ctx<'_>) {
    let _ = writeln!(ctx.out, "this build has no fake backend");
}

/// `passreach shell`: one client, many commands.
fn shell(client: &dyn pr_client::Client) -> ExitCode {
    let mut stdout = Output;
    eprintln!(
        "{} shell — `help` lists commands, Tab completes, up/down recalls, `quit` ends.",
        banner()
    );
    let mut editor = lineedit::Editor::default();
    loop {
        let prompt = match client.status().lock {
            pr_client::LockState::Unlocked => "passreach (unlocked)> ",
            pr_client::LockState::Locked => "passreach (locked)> ",
            pr_client::LockState::NoAccount => "passreach (no account)> ",
        };
        let complete = |words: &[String], word: &str| complete_word(client, words, word);
        let line = match lineedit::read_line(&mut editor, prompt, &complete) {
            Ok(Some(l)) => {
                editor.remember(&l);
                l
            }
            Ok(None) => {
                eprintln!();
                break;
            }
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        let words = match term::split_words(&line) {
            Ok(w) if w.is_empty() => continue,
            Ok(w) => w,
            Err(e) => {
                eprintln!("error: {e}");
                continue;
            }
        };
        let args = match Args::parse(words) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("error: {e}");
                continue;
            }
        };
        let mut ctx = Ctx {
            client,
            shell: true,
            out: &mut stdout,
        };
        match dispatch(&mut ctx, &args) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => eprintln!("error: {e}"),
        }
        // Nothing of a command stays behind while the shell waits.
        let _ = std::io::Write::flush(&mut stdout);
    }
    let _ = exec::block_on(client.lock());
    ExitCode::SUCCESS
}

/// Commands offered by Tab at the start of a shell line.
const SHELL_COMMANDS: &[&str] = &[
    "add",
    "after-restore",
    "archive",
    "attach",
    "change-password",
    "config",
    "conflicts",
    "copy",
    "devices",
    "doctor",
    "duplicate",
    "edit",
    "emergency-kit",
    "empty-trash",
    "exit",
    "export",
    "fav",
    "generate",
    "get",
    "health",
    "help",
    "history",
    "import",
    "lock",
    "log",
    "ls",
    "open",
    "pair",
    "pick",
    "quit",
    "recovery-code",
    "restore",
    "rm",
    "rotate",
    "run",
    "search",
    "security-log",
    "settings",
    "ssh-add",
    "ssh-key",
    "status",
    "sync",
    "tags",
    "totp",
    "type",
    "unarchive",
    "unfav",
    "unlock",
    "wifi-qr",
];

/// Commands whose first argument is an item name.
const ITEM_COMMANDS: &[&str] = &[
    "get",
    "show",
    "copy",
    "cp",
    "totp",
    "code",
    "edit",
    "rm",
    "remove",
    "delete",
    "restore",
    "untrash",
    "archive",
    "unarchive",
    "fav",
    "favorite",
    "unfav",
    "unfavorite",
    "duplicate",
    "dup",
    "history",
    "pick",
    "open",
    "ssh-add",
    "ssh-key",
    "wifi-qr",
    "type",
];

/// Tab completion in the shell: commands for the first word, item names
/// (only while unlocked; names only, never field values) after an item
/// command.
fn complete_word(client: &dyn pr_client::Client, words: &[String], word: &str) -> Vec<String> {
    let lower = word.trim_start_matches(['"', '\'']).to_lowercase();
    let Some(first) = words.first() else {
        return SHELL_COMMANDS
            .iter()
            .filter(|c| c.starts_with(&lower))
            .map(|c| (*c).to_owned())
            .collect();
    };
    let wants_item = ITEM_COMMANDS.contains(&first.as_str())
        || (first == "attach" && words.len() >= 2)
        || (first == "history" && words.get(1).is_some_and(|w| w == "restore"));
    if !wants_item
        || word.starts_with("--")
        || client.status().lock != pr_client::LockState::Unlocked
    {
        return Vec::new();
    }
    let view = match first.as_str() {
        "restore" | "untrash" => pr_client::ListView::Trash,
        "unarchive" => pr_client::ListView::Archive,
        _ => pr_client::ListView::All,
    };
    let Ok(items) = exec::block_on(client.vault().list(pr_client::ListFilter {
        view,
        ..pr_client::ListFilter::default()
    })) else {
        return Vec::new();
    };
    let mut names: Vec<String> = items
        .into_iter()
        .map(|i| i.name)
        .filter(|n| n.to_lowercase().starts_with(&lower))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// `(name, subtitle, id)` of every item in an `ls --json` listing.
fn pick_candidates(listing: &str) -> cmd::R<Vec<(String, String, String)>> {
    let value: serde_json::Value =
        serde_json::from_str(listing).map_err(|e| format!("unexpected listing: {e}"))?;
    let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
    Ok(value
        .as_array()
        .map(|a| {
            a.iter()
                .map(|v| (text(v, "name"), text(v, "subtitle"), text(v, "id")))
                .collect()
        })
        .unwrap_or_default())
}

/// The global options to pass on to the session agent.
fn global_args(args: &Args) -> Vec<String> {
    let mut g = Vec::new();
    for f in ["fake", "empty"] {
        if args.flag(f) {
            g.push(format!("--{f}"));
        }
    }
    for v in ["seed", "data-dir", "lang"] {
        if let Some(x) = args.value(v) {
            g.push(format!("--{v}"));
            g.push(x.to_owned());
        }
    }
    g
}

fn run() -> R<ExitCode> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.first().map(String::as_str) == Some("__clear-clipboard") {
        let secs = raw
            .get(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(cmd::CLIPBOARD_SECS);
        term::clear_clipboard_later(secs).map_err(|e| e.to_string())?;
        return Ok(ExitCode::SUCCESS);
    }
    let args = Args::parse(raw.clone())?;
    cmd::init_language(args.value("lang"));
    let command = args
        .positional
        .first()
        .map(String::as_str)
        .unwrap_or("help");
    if matches!(command, "help" | "version") || args.flag("help") {
        // `help` and `version` need no backend.
        if command == "version" {
            println!("{}", banner());
        } else {
            print!("{HELP}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let opts = backend_options(&args)?;
    if let Some(idle) = extra::config_idle(&opts.data_dir()) {
        let _ = agent::CONFIG_IDLE.set(idle);
    }
    // Commands that need no backend.
    match command {
        "config" => {
            extra::config(&mut Output, &opts.data_dir(), &args)?;
            return Ok(ExitCode::SUCCESS);
        }
        "completions" => {
            args.allow(&[], &[])?;
            print!(
                "{}",
                extra::completion_script(args.arg(0).unwrap_or_default())?
            );
            return Ok(ExitCode::SUCCESS);
        }
        "man" => {
            args.allow(&[], &[])?;
            print!("{}", extra::man_page(HELP, env!("CARGO_PKG_VERSION")));
            return Ok(ExitCode::SUCCESS);
        }
        _ => {}
    }
    if command == "__agent" {
        return Ok(agent::serve(&opts));
    }
    // `pick` with a CLI session: list and copy through the agent, choose here.
    if command == "pick" && agent::running(&opts) {
        args.allow(&["show"], &["field"])?;
        let mut words = global_args(&args);
        words.extend(["ls".to_owned(), "--json".to_owned()]);
        if let Some(listing) = agent::forward_words(&opts, &words) {
            let listing = listing?;
            let candidates = pick_candidates(&listing)?;
            let id = extra::pick_choose(&mut Output, &args.rest().unwrap_or_default(), candidates)?;
            let mut words = global_args(&args);
            if args.flag("show") {
                words.extend(["get".to_owned(), id]);
            } else {
                words.extend(["copy".to_owned(), id]);
                if let Some(f) = args.value("field") {
                    words.extend(["--field".to_owned(), f.to_owned()]);
                }
            }
            if let Some(r) = agent::forward_words(&opts, &words) {
                let text = zeroize::Zeroizing::new(r?);
                print!("{}", text.as_str());
                return Ok(ExitCode::SUCCESS);
            }
        }
    }
    // `type` with a CLI session: reveal through the agent, type here.
    if command == "type"
        && agent::running(&opts)
        && let Some(r) = autotype::type_via_agent(&opts, &args, global_args(&args))
    {
        r?;
        return Ok(ExitCode::SUCCESS);
    }
    // `run` with a CLI session: values through the agent, command here.
    if command == "run"
        && agent::running(&opts)
        && let Some(r) = extra::run_via_agent(&opts, &args, &global_args(&args))
    {
        r?;
        return Ok(ExitCode::SUCCESS);
    }
    // CLI session (H-5): read commands go to the running agent.
    if let Some(r) = agent::try_forward(&opts, command, &raw) {
        let text = zeroize::Zeroizing::new(r?);
        print!("{}", text.as_str());
        return Ok(ExitCode::SUCCESS);
    }
    if command == "lock" {
        if agent::stop(&opts) {
            println!("Locked. The session has ended.");
            return Ok(ExitCode::SUCCESS);
        }
        // Fail closed (h5 review): a socket that exists but did not answer
        // may belong to a busy or stopped agent that is still unlocked.
        if agent::running(&opts) {
            return Err(
                "the session agent did not respond; it may still be running and unlocked"
                    .to_owned(),
            );
        }
    }
    if command == "unlock" {
        args.allow(&[], &[])?;
        return agent::start(&opts, &global_args(&args)).map(|()| ExitCode::SUCCESS);
    }
    let onboarding =
        matches!(command, "init" | "login") || (command == "pair" && args.arg(0) == Some("join"));
    let client = backend::open(&opts, onboarding)?;
    if command == "shell" {
        return Ok(shell(client.as_ref()));
    }
    let mut stdout = Output;
    let mut ctx = Ctx {
        client: client.as_ref(),
        shell: false,
        out: &mut stdout,
    };
    dispatch(&mut ctx, &args)?;
    // ADR 0680: the change is in the stored outbox before the command
    // returned; send it now if the server is reachable, else at the next
    // sync. Never an error: nothing is lost.
    if !opts.use_fake()
        && matches!(
            command,
            "add"
                | "edit"
                | "rm"
                | "import"
                | "restore"
                | "untrash"
                | "empty-trash"
                | "archive"
                | "unarchive"
                | "fav"
                | "favorite"
                | "unfav"
                | "unfavorite"
                | "duplicate"
                | "dup"
                | "history"
                | "attach"
                | "attachment"
                | "conflicts"
                | "settings"
        )
        && let Err(e) = exec::block_on(client.sync().now())
    {
        eprintln!(
            "note: the change is saved on this device and goes to the server at the next sync ({e:?})"
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// No core files of this process, whatever the user's limits are: its memory
/// holds keys and passwords (ADR 0825). A program started by `run` inherits
/// the limit and may raise it again.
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
    let result = run();
    let written = output::finish();
    match result.and_then(|code| written.map(|()| code)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(extra::exit_code(&e))
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod transfer_tests;
