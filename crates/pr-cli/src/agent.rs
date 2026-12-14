// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI session agent (H-5, ADR 0697).
//!
//! `passreach unlock` asks for the master password once and starts a
//! per-user background process (`passreach __agent`) that holds the unlocked
//! client (keys and server session) in memory only. It listens on a Unix
//! socket `<data_dir>/run/agent.sock`; the directory is mode 0700, so only
//! the owner can connect. One-shot read commands are forwarded to it, so
//! they neither ask for the password nor log in to the server again.
//!
//! - Idle timeout: 15 min without a request (`07`/`08`); then the agent
//!   locks the client, removes the socket and exits.
//!   `PASSREACH_AGENT_IDLE_SECS` shortens it (tests).
//! - `passreach lock` ends the agent (and locks it).
//! - Fail closed: if the agent is missing, not reachable, or its client is
//!   no longer unlocked, the command falls back to asking for the password.
//! - Only commands that need no terminal input and change nothing are
//!   forwarded ([`forwardable`]); the agent checks the list again.
//! - Nothing is written to disk: the password goes to the child over a pipe
//!   and is dropped after the unlock.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use pr_client::{LockState, SecretString};

use crate::args::Args;
use crate::backend;
use crate::cmd::{Ctx, R};
use crate::exec::block_on;

/// Default idle timeout of the session (`07`/`08`: 15 min).
pub const IDLE_DEFAULT: Duration = Duration::from_secs(15 * 60);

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
            | "get"
            | "show"
            | "copy"
            | "cp"
            | "status"
            | "sync"
            | "generate"
            | "gen"
    )
}

/// `<data_dir>/run`, mode 0700.
fn run_dir(opts: &backend::Options) -> PathBuf {
    opts.data_dir().join("run")
}

/// The agent's socket.
pub fn socket_path(opts: &backend::Options) -> PathBuf {
    run_dir(opts).join("agent.sock")
}

fn idle_timeout() -> Duration {
    std::env::var("PASSREACH_AGENT_IDLE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(IDLE_DEFAULT, Duration::from_secs)
}

fn encode(words: &[String]) -> Vec<u8> {
    let mut v = Vec::new();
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
    let mut reply = Vec::new();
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
    if !forwardable(command) {
        return None;
    }
    request(&socket_path(opts), raw)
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
    line.clear();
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
    let mut last = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                last = Instant::now();
                if !handle(client.as_ref(), stream) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if last.elapsed() >= idle || !sock.exists() {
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
    let mut req = Vec::new();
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
    if !forwardable(command) {
        reply(&mut s, FALLBACK, b"");
        return true;
    }
    // Writes go through other processes; fetch them first so reads are
    // current. A failed sync (server down) still serves the replica.
    if matches!(
        command,
        "ls" | "list" | "search" | "find" | "get" | "show" | "copy" | "cp"
    ) {
        let _ = block_on(client.sync().now());
    }
    let mut out = Vec::new();
    let r = {
        let mut ctx = Ctx {
            client,
            shell: false,
            out: &mut out,
        };
        crate::dispatch(&mut ctx, &args)
    };
    match r {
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

    use super::{decode, encode, forwardable};

    #[test]
    fn wire_roundtrip() {
        let w = vec!["get".to_owned(), "a b".to_owned(), String::new()];
        assert_eq!(decode(&encode(&w)).unwrap(), w);
        assert!(decode(b"no-terminator").is_none());
    }

    #[test]
    fn only_read_commands_are_forwarded() {
        for c in ["ls", "get", "copy", "search", "status", "sync"] {
            assert!(forwardable(c), "{c}");
        }
        for c in [
            "add", "edit", "rm", "init", "login", "unlock", "lock", "shell", "__lock",
        ] {
            assert!(!forwardable(c), "{c}");
        }
    }
}
