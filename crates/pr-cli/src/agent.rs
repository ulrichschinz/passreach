// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI session agent (H-5, ADR 0697).
//!
//! `passreach unlock` asks for the master password once and starts a
//! per-user background process (`passreach __agent`) that holds the unlocked
//! client (keys and server session) in memory only. It listens on a Unix
//! socket `<data_dir>/run/agent.sock` (`agent-fake.sock` for the fake
//! backend, so a `--fake` session never answers real commands or the
//! reverse); the directory is mode 0700, so only
//! the owner can connect. One-shot read commands are forwarded to it, so
//! they neither ask for the password nor log in to the server again.
//!
//! - Idle timeout: 15 min without a request (`07`/`08`); then the agent
//!   locks the client, removes the socket and exits.
//!   `PASSREACH_AGENT_IDLE_SECS` changes it (at most [`IDLE_MAX`], 8 h).
//!   The deadline is checked against the wall clock as well as the
//!   monotonic clock: time the machine spends asleep counts, and a session
//!   whose deadline passed during sleep is locked on wake.
//! - `passreach lock` ends the agent (and locks it).
//! - Fail closed: if the agent is missing, not reachable, or its client is
//!   no longer unlocked, the command falls back to asking for the password.
//! - Only commands that need no terminal input and change nothing are
//!   forwarded ([`forwardable`]); the agent checks the list again.
//! - Nothing is written to disk: the password goes to the child over a pipe
//!   and is dropped after the unlock. Protocol buffers (requests, replies,
//!   the password line) are zeroized when dropped.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};

use zeroize::{Zeroize, Zeroizing};

use pr_client::{LockState, SecretString};

use crate::args::Args;
use crate::backend;
use crate::cmd::{Ctx, R};
use crate::exec::block_on;

/// Default idle timeout of the session (`07`/`08`: 15 min).
pub const IDLE_DEFAULT: Duration = Duration::from_secs(15 * 60);

/// Upper bound of `PASSREACH_AGENT_IDLE_SECS` (8 h).
pub const IDLE_MAX: Duration = Duration::from_secs(8 * 60 * 60);

/// Reply codes (first byte of the reply).
const OK: u8 = b'0';
const ERR: u8 = b'1';
const FALLBACK: u8 = b'2';

/// The pseudo-command that ends the agent.
const LOCK: &str = "__lock";

/// Commands the agent runs: no terminal input, no change to the vault.
pub fn forwardable(command: &str) -> bool {
    matches!(
        command,
        "ls" | "list"
            | "search"
            | "find"
            | "match"
            | "for"
            | "get"
            | "show"
            | "copy"
            | "cp"
            | "ssh-key"
            | "wifi-qr"
            | "totp"
            | "code"
            | "status"
            | "sync"
            | "generate"
            | "gen"
            | "tags"
            | "history"
            | "health"
    )
}

/// Writes the agent runs (ADR 0697 follow-up): only when they need no
/// terminal input, so the agent never waits for or guesses an answer.
/// `add` only with `--generate` or `--note` (else it asks for the
/// password) and without `--type` (hidden fields) or `--totp`; `edit`
/// without `--password`/`--totp`; `rm` without `--forever` (moves to the
/// trash, which `restore` undoes). After the change the agent syncs.
pub fn session_write(command: &str, args: &Args) -> bool {
    let no = |names: &[&str]| {
        !names
            .iter()
            .any(|n| args.flag(n) || args.value(n).is_some())
    };
    match command {
        "fav" | "favorite" | "unfav" | "unfavorite" | "archive" | "unarchive" | "restore"
        | "untrash" | "duplicate" | "dup" => true,
        "rm" | "remove" | "delete" => no(&["forever"]),
        "edit" => no(&["password", "totp"]),
        "add" if args.value("key-file").is_some() => {
            // `add --type T --key-file PATH` asks nothing (the key comes from
            // the file, other fields from `--field`). The caller makes PATH
            // absolute before forwarding; a relative path stays here (fail
            // closed: the agent's working directory is not the caller's).
            args.value("type").is_some()
                && args
                    .value("key-file")
                    .is_some_and(|p| Path::new(p).is_absolute())
                && no(&["totp", "generate", "note"])
        }
        "add" => (args.flag("generate") || args.flag("note")) && no(&["type", "totp", "field"]),
        _ => false,
    }
}

/// Read commands with subcommands the agent runs only in their read
/// form: `devices` (not `rename`, `revoke`), `security-log`, `recovery-code`
/// (`status` only), `conflicts` (not `resolve`), `settings` (the list),
/// `attach ls` (not `add`/`get`, whose paths are relative to the caller),
/// `rotate status` (not the rotation itself or `confirm-kit`).
pub fn session_read(command: &str, args: &Args) -> bool {
    let sub = args.positional.get(1).map(String::as_str);
    match command {
        "devices" => sub.is_none(),
        "security-log" | "log" => true,
        "rotate" | "rotate-keys" => sub == Some("status"),
        "recovery-code" => matches!(sub, None | Some("status")),
        "conflicts" => sub.is_none(),
        "settings" => sub.is_none(),
        "attach" | "attachment" => sub == Some("ls"),
        _ => false,
    }
}

/// Whether the command line `raw` goes to the agent: a forwardable
/// command or a [`session_write`], and not `sync --watch`, which runs until
/// stopped (S-07).
/// Makes the value of `--key-file` absolute (relative to the caller's
/// working directory) so the agent reads the file the caller meant.
fn absolute_key_file(raw: &[String]) -> Vec<String> {
    let abs = |p: &str| {
        std::path::absolute(p).map_or_else(|_| p.to_owned(), |a| a.to_string_lossy().into_owned())
    };
    let mut out = Vec::with_capacity(raw.len());
    let mut it = raw.iter();
    while let Some(w) = it.next() {
        if w == "--key-file" {
            out.push(w.clone());
            if let Some(p) = it.next() {
                out.push(abs(p));
            }
        } else if let Some(p) = w.strip_prefix("--key-file=") {
            out.push(format!("--key-file={}", abs(p)));
        } else {
            out.push(w.clone());
        }
    }
    out
}

fn may_forward(command: &str, raw: &[String]) -> bool {
    if raw.iter().any(|w| w == "--watch") {
        return false;
    }
    // `history restore` writes: it runs in this process (with the sync
    // after a change), not in the read-only session path.
    if forwardable(command) {
        return !(command == "history" && raw.iter().any(|w| w == "restore"));
    }
    Args::parse(raw.iter().cloned()).is_ok_and(|a| {
        let command = a.positional.first().map_or("", String::as_str);
        session_write(command, &a) || session_read(command, &a)
    })
}

/// `<data_dir>/run`, mode 0700.
fn run_dir(opts: &backend::Options) -> PathBuf {
    opts.data_dir().join("run")
}

/// The agent's socket.
pub fn socket_path(opts: &backend::Options) -> PathBuf {
    run_dir(opts).join(socket_name(opts.use_fake()))
}

/// One socket per backend: a fake session and a real one never share it.
fn socket_name(fake: bool) -> &'static str {
    if fake {
        "agent-fake.sock"
    } else {
        "agent.sock"
    }
}

fn idle_timeout() -> Duration {
    match std::env::var("PASSREACH_AGENT_IDLE_SECS").ok() {
        Some(v) => parse_idle(Some(&v)),
        None => CONFIG_IDLE
            .get()
            .copied()
            .unwrap_or(IDLE_DEFAULT)
            .min(IDLE_MAX),
    }
}

/// The idle timeout from `passreach config set lock-minutes` (the
/// environment variable wins).
pub static CONFIG_IDLE: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();

/// The idle timeout from `PASSREACH_AGENT_IDLE_SECS`: unset or invalid
/// gives the default, values above [`IDLE_MAX`] are capped to it.
fn parse_idle(v: Option<&str>) -> Duration {
    v.and_then(|s| s.trim().parse::<u64>().ok())
        .map_or(IDLE_DEFAULT, Duration::from_secs)
        .min(IDLE_MAX)
}

/// When the last request came in, on both clocks.
#[derive(Clone, Copy)]
struct Activity {
    mono: Instant,
    wall: SystemTime,
}

impl Activity {
    fn now() -> Self {
        Self {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// Whether `idle` has passed. The monotonic clock may stop while the
    /// machine sleeps (macOS), so the wall clock is checked too; a wall
    /// clock that went backwards counts as expired (fail closed).
    fn expired(&self, idle: Duration, mono_now: Instant, wall_now: SystemTime) -> bool {
        if mono_now.saturating_duration_since(self.mono) >= idle {
            return true;
        }
        wall_now
            .duration_since(self.wall)
            .map_or(true, |d| d >= idle)
    }
}

fn encode(words: &[String]) -> Zeroizing<Vec<u8>> {
    let cap = words.iter().map(|w| w.len() + 1).sum();
    let mut v = Zeroizing::new(Vec::with_capacity(cap));
    for w in words {
        v.extend_from_slice(w.as_bytes());
        v.push(0);
    }
    v
}

fn decode(bytes: &[u8]) -> Option<Vec<String>> {
    let body = bytes.strip_suffix(&[0])?;
    body.split(|b| *b == 0)
        .map(|w| String::from_utf8(w.to_vec()).ok())
        .collect()
}

/// Sends `words` to the agent. `None`: no agent or it cannot serve the
/// request; the caller does the work itself.
fn request(sock: &Path, words: &[String]) -> Option<Result<String, String>> {
    let mut s = UnixStream::connect(sock).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(120)));
    s.write_all(&encode(words)).ok()?;
    s.shutdown(std::net::Shutdown::Write).ok()?;
    let mut reply = Zeroizing::new(Vec::new());
    s.read_to_end(&mut reply).ok()?;
    let (code, rest) = reply.split_first()?;
    let text = String::from_utf8_lossy(rest).into_owned();
    match *code {
        OK => Some(Ok(text)),
        ERR => Some(Err(text)),
        _ => None,
    }
}

/// Runs a one-shot command through the agent if one is running.
pub fn try_forward(
    opts: &backend::Options,
    command: &str,
    raw: &[String],
) -> Option<Result<String, String>> {
    let raw = absolute_key_file(raw);
    if !may_forward(command, &raw) {
        return None;
    }
    request(&socket_path(opts), &raw)
}

/// Sends `words` (global options, then a forwardable read command) to the
/// running agent. `None`: no agent.
pub fn forward_words(opts: &backend::Options, words: &[String]) -> Option<Result<String, String>> {
    request(&socket_path(opts), words)
}

/// Whether an agent answers on the socket.
pub fn running(opts: &backend::Options) -> bool {
    UnixStream::connect(socket_path(opts)).is_ok()
}

/// Ends the agent (`passreach lock`). Returns whether one was running.
pub fn stop(opts: &backend::Options) -> bool {
    request(&socket_path(opts), &[LOCK.to_owned()]).is_some()
}

/// `passreach unlock` outside the shell: asks for the password and starts
/// the agent with it. `global` are the global options to pass on.
pub fn start(opts: &backend::Options, global: &[String]) -> R<()> {
    if running(opts) {
        println!("Already unlocked (session running). `passreach lock` ends it.");
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot find own binary: {e}"))?;
    let mut tries = 0;
    loop {
        tries += 1;
        let pw = crate::term::read_secret("Master password: ").map_err(|e| e.to_string())?;
        let mut cmd = Command::new(&exe);
        cmd.args(global)
            .arg("__agent")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            // Own process group: Ctrl-C and the terminal's hangup in the
            // calling shell do not end the session; the idle timeout does.
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot start the session agent: {e}"))?;
        {
            let mut stdin = child.stdin.take().ok_or("agent stdin")?;
            stdin
                .write_all(pw.expose().as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .map_err(|e| format!("cannot reach the session agent: {e}"))?;
        }
        drop(pw);
        let out = child.stdout.take().ok_or("agent stdout")?;
        let mut line = String::new();
        let _ = BufReader::new(out).read_line(&mut line);
        let line = line.trim_end();
        if line == "ok" {
            let secs = idle_timeout().as_secs();
            let span = if secs.is_multiple_of(60) {
                format!("{} min", secs / 60)
            } else {
                format!("{secs} s")
            };
            println!(
                "Unlocked. The session stays open for {span} after the last command; `passreach lock` ends it."
            );
            return Ok(());
        }
        let _ = child.wait();
        match line.strip_prefix("wrong-password") {
            Some(_) if tries < 3 => eprintln!("Wrong password, try again."),
            _ => {
                let msg = line.strip_prefix("err ").unwrap_or(line);
                return Err(if msg.is_empty() || line.starts_with("wrong-password") {
                    "unlock failed".to_owned()
                } else {
                    msg.to_owned()
                });
            }
        }
    }
}

/// The agent process (`passreach __agent`).
pub fn serve(opts: &backend::Options) -> ExitCode {
    let mut stdout = std::io::stdout();
    let report = |out: &mut std::io::Stdout, line: &str| {
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    };
    let client = match backend::open(opts, false) {
        Ok(c) => c,
        Err(e) => {
            report(&mut stdout, &format!("err {e}"));
            return ExitCode::FAILURE;
        }
    };
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        report(&mut stdout, "err no password");
        return ExitCode::FAILURE;
    }
    let pw = SecretString::from(line.trim_end_matches(['\n', '\r']).to_owned());
    // Wipe the read buffer's copy.
    line.zeroize();
    match block_on(client.unlock_with_password(pw)) {
        Ok(_) => {}
        Err(pr_client::ClientError::WrongPassword { .. }) => {
            report(&mut stdout, "wrong-password");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            report(&mut stdout, &format!("err {}", crate::cmd::client_err(&e)));
            return ExitCode::FAILURE;
        }
    }
    let dir = run_dir(opts);
    let sock = socket_path(opts);
    let listener = match bind(&dir, &sock) {
        Ok(l) => l,
        Err(e) => {
            let _ = block_on(client.lock());
            report(
                &mut stdout,
                &format!("err cannot open the session socket: {e}"),
            );
            return ExitCode::FAILURE;
        }
    };
    report(&mut stdout, "ok");
    let idle = idle_timeout();
    let mut last = Activity::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // A request right after wake must not reset an expired
                // deadline: lock instead of serving it.
                if last.expired(idle, Instant::now(), SystemTime::now()) {
                    drop(stream);
                    break;
                }
                last = Activity::now();
                if !handle(client.as_ref(), stream) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if last.expired(idle, Instant::now(), SystemTime::now()) || !sock.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => break,
        }
    }
    let _ = block_on(client.lock());
    let _ = std::fs::remove_file(&sock);
    ExitCode::SUCCESS
}

fn bind(dir: &Path, sock: &Path) -> std::io::Result<UnixListener> {
    crate::native::private_dir(dir)?;
    if sock.exists() {
        if UnixStream::connect(sock).is_ok() {
            return Err(std::io::Error::other("another session agent is running"));
        }
        std::fs::remove_file(sock)?;
    }
    let l = UnixListener::bind(sock)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))?;
    }
    l.set_nonblocking(true)?;
    Ok(l)
}

/// Serves one request. Returns `false` when the agent should end.
fn handle(client: &dyn pr_client::Client, mut s: UnixStream) -> bool {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut req = Zeroizing::new(Vec::new());
    if (&mut s).take(1 << 16).read_to_end(&mut req).is_err() {
        return true;
    }
    let reply = |s: &mut UnixStream, code: u8, text: &[u8]| {
        let _ = s.write_all(&[code]);
        let _ = s.write_all(text);
    };
    let Some(words) = decode(&req) else {
        reply(&mut s, ERR, b"bad request");
        return true;
    };
    if words.first().map(String::as_str) == Some(LOCK) {
        let _ = block_on(client.lock());
        reply(&mut s, OK, b"");
        return false;
    }
    if client.status().lock != LockState::Unlocked {
        // The client locked itself (e.g. its own timeout): fail closed.
        reply(&mut s, FALLBACK, b"");
        return false;
    }
    let args = match Args::parse(words) {
        Ok(a) => a,
        Err(e) => {
            reply(&mut s, ERR, e.as_bytes());
            return true;
        }
    };
    let command = args.positional.first().map_or("", String::as_str);
    let write = session_write(command, &args);
    if (!forwardable(command) && !write && !session_read(command, &args))
        || args.flag("watch")
        || (command == "history" && args.positional.iter().any(|w| w == "restore"))
    {
        reply(&mut s, FALLBACK, b"");
        return true;
    }
    // Commands in processes of their own write to the same store. Without a
    // look at it this session would answer from an older state (ADR 0827).
    // If the store cannot be read, the caller's process does the work or
    // says why it cannot.
    if let Some(live) = backend::live()
        && block_on(live.take_from_disk()).is_err()
    {
        reply(&mut s, FALLBACK, b"");
        return true;
    }
    // What other devices sent, for the commands that show items. A failed
    // sync (server down) still serves the replica.
    if matches!(
        command,
        "ls" | "list" | "search" | "find" | "match" | "for" | "get" | "show" | "copy" | "cp"
    ) {
        let _ = block_on(client.sync().now());
    }
    let mut out = Zeroizing::new(Vec::new());
    crate::cmd::NO_INPUT.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = {
        let mut ctx = Ctx {
            client,
            shell: false,
            out: &mut *out,
        };
        crate::dispatch(&mut ctx, &args)
    };
    if write && r.is_ok() {
        // ADR 0680: the change is in the outbox; send it now if possible.
        if let Err(e) = block_on(client.sync().now()) {
            let _ = writeln!(
                out,
                "note: the change is saved on this device and goes to the server at the next sync ({})",
                crate::cmd::client_err(&e)
            );
        }
    }
    match r {
        // A prompt the agent cannot answer (e.g. an item that asks for the
        // master password again): let the calling process run it.
        Err(_) if write && crate::cmd::NO_INPUT.load(std::sync::atomic::Ordering::SeqCst) => {
            reply(&mut s, FALLBACK, b"");
            return true;
        }
        Ok(_) => reply(&mut s, OK, &out),
        Err(e) => {
            // Keep what was printed before the error.
            let _ = s.write_all(&[ERR]);
            let _ = s.write_all(e.as_bytes());
        }
    }
    true
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use std::time::Duration;

    use super::{
        Activity, IDLE_DEFAULT, IDLE_MAX, decode, encode, forwardable, may_forward, parse_idle,
        socket_name,
    };

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// Writes without terminal input and the read forms of account commands
    /// run in the session; anything that would prompt or destroy does not.
    #[test]
    fn session_forwards_safe_writes_and_reads_only() {
        for line in [
            "fav Bank",
            "unarchive Bank",
            "rm Bank",
            "restore Bank",
            "duplicate Bank",
            "edit Bank --username bob",
            "edit Bank --generate",
            "add Bank --generate --url https://bank.test",
            "add Memo --note --notes hi",
            "--data-dir /x devices",
            "security-log",
            "recovery-code status",
            "settings",
            "attach ls Bank",
            "log",
            "log --limit 5",
            "rotate status",
            "rotate-keys status",
            "add Deploy --type ssh_key --key-file /home/u/.ssh/id",
            "add Deploy --type ssh_key --key-file /k --field Comment=ci",
        ] {
            let w = words(line);
            let cmd = w
                .iter()
                .find(|x| !x.starts_with("--") && *x != "/x")
                .unwrap();
            assert!(may_forward(cmd, &w), "{line}");
        }
        for line in [
            "rm Bank --forever --yes",
            "edit Bank --password",
            "edit Bank --totp",
            "add Bank --url https://bank.test",
            "add Visa --type card --generate",
            "add Bank --generate --totp",
            "devices revoke abc --yes",
            "devices rename laptop",
            "recovery-code create --yes",
            "settings set default-match host",
            "conflicts resolve Bank --keep",
            "conflicts resolve Bank --number 1 --use-other",
            "history restore Bank --revision 1",
            "sync --watch",
            "empty-trash --yes",
            "import --csv x.csv",
            "attach add Bank f.txt",
            "attach get Bank f.txt",
            "rotate",
            "rotate --yes",
            "rotate confirm-kit --yes",
            "add Deploy --type ssh_key --key-file rel/id",
            "add Deploy --key-file /k",
            "add Deploy --type ssh_key --key-file /k --totp",
        ] {
            let w = words(line);
            assert!(!may_forward(&w[0], &w), "{line}");
        }
    }

    /// The caller makes `--key-file` absolute, so the agent reads the file
    /// the caller meant; other words stay as they are.
    #[test]
    fn key_file_becomes_absolute() {
        let cwd = std::env::current_dir().unwrap();
        let out = super::absolute_key_file(&words("add K --type ssh_key --key-file id --tag x"));
        assert_eq!(out[5], cwd.join("id").to_string_lossy());
        assert_eq!(out[6..], ["--tag".to_owned(), "x".to_owned()]);
        assert!(may_forward("add", &out));
        let out = super::absolute_key_file(&words("add K --type ssh_key --key-file=a/id"));
        assert_eq!(
            out[4],
            format!("--key-file={}", cwd.join("a/id").to_string_lossy())
        );
        let out = super::absolute_key_file(&words("add K --key-file /abs/id"));
        assert_eq!(out[3], "/abs/id");
    }

    #[test]
    fn idle_env_is_bounded() {
        assert_eq!(parse_idle(None), IDLE_DEFAULT);
        assert_eq!(parse_idle(Some("x")), IDLE_DEFAULT);
        assert_eq!(parse_idle(Some("-5")), IDLE_DEFAULT);
        assert_eq!(parse_idle(Some("2")), Duration::from_secs(2));
        assert_eq!(parse_idle(Some("28800")), IDLE_MAX);
        assert_eq!(parse_idle(Some("28801")), IDLE_MAX);
        assert_eq!(parse_idle(Some("18446744073709551615")), IDLE_MAX);
    }

    #[test]
    fn sleep_counts_toward_idle() {
        let idle = Duration::from_secs(900);
        let a = Activity::now();
        // Monotonic clock barely moved (machine slept), wall clock moved 1 h.
        let mono = a.mono + Duration::from_secs(1);
        assert!(a.expired(idle, mono, a.wall + Duration::from_secs(3600)));
        assert!(!a.expired(idle, mono, a.wall + Duration::from_secs(60)));
        // Monotonic past the deadline alone also expires.
        assert!(a.expired(idle, a.mono + idle, a.wall));
        // Wall clock set back: fail closed.
        let back = a.wall.checked_sub(Duration::from_secs(10)).unwrap();
        assert!(a.expired(idle, mono, back));
    }

    #[test]
    fn fake_and_real_sockets_differ() {
        assert_ne!(socket_name(true), socket_name(false));
    }

    #[test]
    fn wire_buffers_are_zeroizing() {
        // Type check: encode's buffer wipes itself on drop.
        let v: zeroize::Zeroizing<Vec<u8>> = encode(&["get".to_owned()]);
        assert_eq!(&v[..], b"get\0");
    }

    #[test]
    fn wire_roundtrip() {
        let w = vec!["get".to_owned(), "a b".to_owned(), String::new()];
        assert_eq!(decode(&encode(&w)).unwrap(), w);
        assert!(decode(b"no-terminator").is_none());
    }

    #[test]
    fn only_read_commands_are_forwarded() {
        for c in ["ls", "get", "copy", "search", "status", "sync", "wifi-qr"] {
            assert!(forwardable(c), "{c}");
        }
        for c in [
            "add", "edit", "rm", "init", "login", "unlock", "lock", "shell", "__lock", "kit",
            "passwd", "export", "import", "open", "ssh-add",
        ] {
            assert!(!forwardable(c), "{c}");
        }
        let words = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(super::may_forward("sync", &words(&["sync"])));
        assert!(!super::may_forward("sync", &words(&["sync", "--watch"])));
    }
}
