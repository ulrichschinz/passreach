// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The processes of a run: `passreachd`, the client workers and the CLI.
//! Every process started here is killed when its handle is dropped. If this
//! process is killed itself and cannot do that, they end on their own: each
//! notices that its standard input was closed (the server through [`guard`]).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// How long one command may take before it counts as hanging (Argon2id on
/// a loaded machine, and a sync after a long time offline).
const COMMAND_LIMIT: Duration = Duration::from_secs(180);

fn io(what: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{what}: {e}")
}

fn append(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(io("log file"))
}

/// A loopback port nothing listens on right now.
pub fn free_port() -> Result<u16, String> {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(io("free port"))
}

/// `pr-soak guard PROGRAM ARGS`: runs a program that does not watch its
/// standard input itself and kills it (SIGKILL) as soon as the guard's own
/// input ends, which it does whatever way the parent dies. True if the
/// program was still running then.
pub fn guard(command: &[String]) -> Result<bool, String> {
    let (program, args) = command.split_first().ok_or("guard: no program")?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .spawn()
        .map_err(io(program))?;
    let (tx, closed) = channel::<()>();
    std::thread::spawn(move || {
        let _ = std::io::stdin().lock().read_to_end(&mut Vec::new());
        drop(tx);
    });
    loop {
        let wait = closed.recv_timeout(Duration::from_millis(20));
        if let Some(status) = child.try_wait().map_err(io(program))? {
            eprintln!("{program} ended by itself ({status})");
            return Ok(false);
        }
        if !matches!(wait, Err(RecvTimeoutError::Timeout)) {
            child.kill().map_err(io(program))?;
            child.wait().map_err(io(program))?;
            return Ok(true);
        }
    }
}

/// A `passreachd` on its own data directory.
pub struct Server {
    bin: PathBuf,
    /// The data directory.
    pub data: PathBuf,
    /// The port, the same after every restart.
    pub port: u16,
    log: PathBuf,
    /// The [`guard`] of the server.
    child: Option<Child>,
}

/// Lets the guard kill the server; true if it was still running.
fn end_guarded(mut guard: Child) -> std::io::Result<bool> {
    drop(guard.stdin.take());
    guard.wait().map(|s| s.success())
}

impl Server {
    /// Starts a server on a new data directory; returns it with the
    /// invitation link.
    pub fn create(bin_dir: &Path, data: &Path, log: &Path) -> Result<(Self, String), String> {
        let mut s = Self {
            bin: bin_dir.join("passreachd"),
            data: data.to_path_buf(),
            port: free_port()?,
            log: log.to_path_buf(),
            child: None,
        };
        let link = s.launch(true)?.ok_or("passreachd printed no invitation")?;
        Ok((s, link))
    }

    /// The base URL.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn launch(&mut self, invite: bool) -> Result<Option<String>, String> {
        let mut cmd = Command::new(std::env::current_exe().map_err(io("own path"))?);
        cmd.arg("guard").arg(&self.bin);
        cmd.arg("--data").arg(&self.data);
        cmd.args(["--port", &self.port.to_string()]);
        // Every restart of a client signs in again; the limits are meant
        // for people (as in tools/ci/pair-e2e.py).
        cmd.args(["--no-rate-limits", "--no-request-log"]);
        if invite {
            cmd.arg("--new-invite");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(append(&self.log)?)
            .spawn()
            .map_err(io("start passreachd"))?;
        let out = child.stdout.take().ok_or("no stdout")?;
        self.child = Some(child);
        let mut link = None;
        for line in BufReader::new(out).lines() {
            let line = line.map_err(io("passreachd output"))?;
            if let Some(l) = line.strip_prefix("link") {
                link = Some(l.trim().to_owned());
            }
            if line.starts_with("Ctrl-C") {
                break;
            }
        }
        let start = Instant::now();
        while TcpStream::connect(("127.0.0.1", self.port)).is_err() {
            self.check_alive()?;
            if start.elapsed() > Duration::from_secs(30) {
                return Err("passreachd does not answer".to_owned());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(link)
    }

    /// Starts the stopped server again on the same data and port.
    pub fn start(&mut self) -> Result<(), String> {
        self.launch(false).map(|_| ())
    }

    /// Fails if the server has ended although nobody stopped it.
    pub fn check_alive(&mut self) -> Result<(), String> {
        let Some(c) = &mut self.child else {
            return Ok(());
        };
        match c.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(s)) => Err(format!("passreachd ended by itself ({s})")),
            Err(e) => Err(format!("passreachd: {e}")),
        }
    }

    /// SIGKILL.
    pub fn kill(&mut self) -> Result<(), String> {
        self.check_alive()?;
        match self.child.take().map(end_guarded).transpose() {
            Ok(None | Some(true)) => Ok(()),
            Ok(Some(false)) => Err("passreachd ended by itself".to_owned()),
            Err(e) => Err(format!("kill passreachd: {e}")),
        }
    }

    /// Runs `passreachd <args>` (backup, restore) and returns its output.
    pub fn tool(bin_dir: &Path, args: &[&str]) -> Result<String, String> {
        let out = Command::new(bin_dir.join("passreachd"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(io("passreachd"))?;
        if !out.status.success() {
            return Err(format!(
                "passreachd {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.take().map(end_guarded);
    }
}

/// How a command to a worker ended.
#[derive(Debug)]
pub enum Reply {
    /// The result.
    Done(Value),
    /// The client reported an error: kind and detail.
    Error(String, String),
    /// The worker was killed before it answered.
    Killed,
}

/// A client worker process (`pr-soak client`).
pub struct ClientProc {
    /// Its name (also the device name).
    pub name: String,
    /// Its data directory.
    pub dir: PathBuf,
    log: PathBuf,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    /// Lines that came on the way to an answer: intents, early `done`s and
    /// errors of the live sync. The caller takes them.
    pub events: Vec<Value>,
}

impl ClientProc {
    /// Starts a worker on `dir`; `seed` 0 means no artificial pauses.
    pub fn spawn(name: &str, dir: &Path, seed: u64, net: &str) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(io("client directory"))?;
        let log = dir.join("stderr.log");
        let exe = std::env::current_exe().map_err(io("own path"))?;
        let mut child = Command::new(exe)
            .args(["client", "--net", net, "--seed", &seed.to_string(), "--dir"])
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(append(&log)?)
            .spawn()
            .map_err(io("start a client"))?;
        let out = child.stdout.take().ok_or("no stdout")?;
        let stdin = child.stdin.take();
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                // A line cut off by SIGKILL does not parse: never answered.
                if let Ok(v) = serde_json::from_str(&line)
                    && tx.send(v).is_err()
                {
                    break;
                }
            }
        });
        Ok(Self {
            name: name.to_owned(),
            dir: dir.to_path_buf(),
            log,
            child,
            stdin,
            lines,
            events: Vec::new(),
        })
    }

    /// Sends a command without waiting for its answer.
    pub fn send(&mut self, cmd: &Value) -> Result<(), String> {
        let r = self
            .stdin
            .as_mut()
            .ok_or("no stdin")
            .map(|s| writeln!(s, "{cmd}").and_then(|()| s.flush()));
        match r {
            Ok(Ok(())) => Ok(()),
            _ => Err(self.crashed()),
        }
    }

    /// Waits for the answer to the last command, at most `limit`; `None`
    /// if it did not come in time, or with `until_saved` as soon as the
    /// client reports the change as saved while it still works.
    fn wait(&mut self, limit: Duration, until_saved: bool) -> Result<Option<Reply>, String> {
        let end = Instant::now() + limit;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(v) if v["last"] == true => {
                    let e = &v["error"];
                    if e.is_object() {
                        let text = |k: &str| e[k].as_str().unwrap_or_default().to_owned();
                        return Ok(Some(Reply::Error(text("kind"), text("detail"))));
                    }
                    self.events.push(json!({"done": v["done"]}));
                    return Ok(Some(Reply::Done(v["done"].clone())));
                }
                Ok(v) => {
                    let saved = v["done"]["id"].is_u64();
                    self.events.push(v);
                    if saved && until_saved {
                        return Ok(None);
                    }
                }
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => return Err(self.crashed()),
            }
        }
    }

    /// Sends a command and waits for the answer.
    pub fn call(&mut self, cmd: &Value) -> Result<Reply, String> {
        self.send(cmd)?;
        self.wait(COMMAND_LIMIT, false)?
            .ok_or_else(|| format!("client {}: no answer to {cmd} (hanging)", self.name))
    }

    /// As [`ClientProc::call`]; an error of the client is an error here.
    pub fn ok(&mut self, cmd: &Value) -> Result<Value, String> {
        match self.call(cmd)? {
            Reply::Done(v) => Ok(v),
            Reply::Error(_, detail) => Err(format!("client {}: {cmd}: {detail}", self.name)),
            Reply::Killed => Err(format!("client {}: killed", self.name)),
        }
    }

    /// Sends a command and kills the process with SIGKILL after `delay`,
    /// or right after the answer if that comes first. Without a delay the
    /// kill comes the moment the change is reported as saved.
    pub fn call_and_kill(&mut self, cmd: &Value, delay: Option<Duration>) -> Result<Reply, String> {
        self.send(cmd)?;
        let r = self.wait(delay.unwrap_or(COMMAND_LIMIT), delay.is_none())?;
        self.kill()?;
        Ok(r.unwrap_or(Reply::Killed))
    }

    /// SIGKILL; what the process had printed is kept in `events`.
    pub fn kill(&mut self) -> Result<(), String> {
        if let Ok(Some(_)) = self.child.try_wait() {
            return Err(self.crashed());
        }
        self.child.kill().map_err(io("kill a client"))?;
        self.child.wait().map_err(io("wait for a client"))?;
        while let Ok(v) = self.lines.recv_timeout(Duration::from_secs(10)) {
            if v["last"] == true {
                self.events.push(json!({"done": v["done"]}));
            } else {
                self.events.push(v);
            }
        }
        self.events.push(json!({"killed": true}));
        Ok(())
    }

    fn crashed(&mut self) -> String {
        let status = self.child.wait().map(|s| s.to_string());
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        let tail: Vec<&str> = log.lines().rev().take(8).collect();
        format!(
            "client {} ended by itself ({}): {}",
            self.name,
            status.unwrap_or_default(),
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
        )
    }
}

impl Drop for ClientProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The real CLI (`passreach`), one process per command.
pub struct Cli {
    bin: PathBuf,
    /// Its data directory.
    pub dir: PathBuf,
}

impl Cli {
    /// The CLI of `bin_dir` on the data directory `dir`.
    pub fn new(bin_dir: &Path, dir: &Path) -> Self {
        Self {
            bin: bin_dir.join("passreach"),
            dir: dir.to_path_buf(),
        }
    }

    /// A command, not started yet.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.bin);
        c.arg("--data-dir").arg(&self.dir).args(args);
        // Never the user's keychain, session or language.
        c.env("PASSREACH_FILE_SLOTS", "1").env("LC_ALL", "C");
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// Runs a command with `input` on stdin; an exit code other than 0 is
    /// an error.
    pub fn run(&self, args: &[&str], input: &str) -> Result<String, String> {
        let mut child = self.command(args).spawn().map_err(io("start passreach"))?;
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(input.as_bytes());
        }
        let out = child.wait_with_output().map_err(io("passreach"))?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if out.status.success() {
            Ok(text)
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(format!("passreach {args:?} failed: {text} {err}"))
        }
    }
}
