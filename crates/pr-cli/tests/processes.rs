// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The program itself with the real client against the in-process mock
//! server: a session beside other processes on one data directory
//! (ADR 0827), output nobody reads and no core files (ADR 0825).

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use pr_client::real::invite_link;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};

const PW: &str = "correct horse battery staple";

#[derive(Debug)]
struct Signer(pr_crypto::SigningKey, Vec<u8>);

impl ResponseSigner for Signer {
    fn public(&self) -> &[u8] {
        &self.1
    }
    fn server_id(&self) -> [u8; 32] {
        pr_crypto::h(&self.1)
    }
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.0
            .sign(pr_crypto::labels::SERVER_RESPONSE, input)
            .unwrap()
    }
}

/// An account in a data directory of its own.
struct Bench {
    dir: PathBuf,
    server: Option<(tokio::runtime::Runtime, MockServer)>,
}

impl Bench {
    fn new(name: &str) -> Self {
        let key = pr_crypto::SigningKey::generate().unwrap();
        let public = key.verifying_key().as_bytes().to_vec();
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            signer: Some(Arc::new(Signer(key, public))),
            ..Config::default()
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mock = rt.block_on(MockServer::start(config)).unwrap();
        let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
        let dir = std::env::temp_dir().join(format!("pr-cli-p-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = Self {
            dir,
            server: Some((rt, mock)),
        };
        b.ok(&["init", &link, "--yes"], &format!("{PW}\nsaved\n"));
        b
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_passreach"));
        c.arg("--data-dir")
            .arg(self.dir.join("d"))
            .args(["--lang", "en"])
            .args(args)
            .env("PASSREACH_FILE_SLOTS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        finish(self.command(args), stdin)
    }

    /// Standard output of a command that has to succeed.
    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let o = self.run(args, stdin);
        assert!(o.status.success(), "{args:?}: {o:?}");
        String::from_utf8(o.stdout).unwrap()
    }

    /// The server goes away.
    fn unplug(&mut self) {
        self.server = None;
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = self.run(&["lock"], "");
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn finish(mut c: Command, stdin: &str) -> Output {
    let mut child = c.spawn().unwrap();
    // The command may end without reading all of it.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

/// The write end of a pipe that nobody reads.
fn closed_pipe() -> Stdio {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer.into()
}

/// A command that asks something runs in its own process, not in the
/// session. The session has to know at once what it wrote, with a server or
/// without one.
#[test]
fn a_session_knows_what_other_processes_wrote() {
    let mut b = Bench::new("fresh");
    b.ok(&["unlock"], &format!("{PW}\n"));
    assert!(b.dir.join("d/run/agent.sock").exists());
    let file = b.dir.join("note.txt");
    std::fs::write(&file, "attached").unwrap();
    let file = file.to_str().unwrap();
    // Two processes of their own: the password proves it.
    let add = |b: &Bench, name: &str| {
        b.ok(
            &["add", name, "--username", "ann", "--totp"],
            &format!("{PW}\nsecret-{name}\nJBSWY3DPEHPK3PXP\n"),
        );
    };

    add(&b, "Forum");
    b.ok(&["history", "Forum"], "");
    b.ok(&["totp", "Forum"], "");
    add(&b, "Shop");
    b.ok(&["fav", "Shop"], "");
    b.ok(&["attach", "add", "Shop", file], &format!("{PW}\n"));
    let list = b.ok(&["attach", "ls", "Shop"], "");
    assert!(list.contains("note.txt"), "{list}");
    b.ok(
        &["settings", "set", "default-match", "exact"],
        &format!("{PW}\n"),
    );
    let settings = b.ok(&["settings"], "");
    assert!(settings.contains("exact"), "{settings}");

    b.unplug();
    add(&b, "Offline");
    for args in [
        &["totp", "Offline"][..],
        &["history", "Offline"],
        &["get", "Offline"],
        &["fav", "Offline"],
    ] {
        b.ok(args, "");
    }
    let list = b.ok(&["ls", "--favorites"], "");
    assert!(list.contains("Shop") && list.contains("Offline"), "{list}");
}

/// Nobody reads the messages of an export: the file is written, complete,
/// and the status says so.
#[test]
fn an_export_survives_closed_pipes() {
    let b = Bench::new("pipe");
    b.ok(&["add", "Forum"], &format!("{PW}\nsecret-forum\n"));
    let input = format!("{PW}\nexport password 1\n");
    for (name, out, err) in [
        ("err.prx", false, true),
        ("out.prx", true, false),
        ("both.prx", true, true),
    ] {
        let path = b.dir.join(name);
        let mut c = b.command(&["export", "--out", path.to_str().unwrap()]);
        if out {
            c.stdout(closed_pipe());
        }
        if err {
            c.stderr(closed_pipe());
        }
        let o = finish(c, &input);
        assert_eq!(o.status.code(), Some(0), "{name}: {o:?}");
        let file = std::fs::read(&path).unwrap();
        let export = pr_import::passreach::open(&file, b"export password 1").unwrap();
        assert_eq!(export.items.len(), 1, "{name}");
    }
    // The same for a command that changes something, and for texts printed
    // before any of it.
    let mut c = b.command(&["add", "Shop"]);
    c.stdout(closed_pipe()).stderr(closed_pipe());
    let o = finish(c, &format!("{PW}\nsecret-shop\n"));
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(b.ok(&["ls"], &format!("{PW}\n")).contains("Shop"));
    for args in [
        &["help"][..],
        &["export", "--help"],
        &["man"],
        &["nonsense"],
    ] {
        let mut c = b.command(args);
        c.stdout(closed_pipe()).stderr(closed_pipe());
        let want = if args == ["nonsense"] { 2 } else { 0 };
        assert_eq!(finish(c, "").status.code(), Some(want), "{args:?}");
    }
}

/// Output that somebody wanted and did not get is no success.
#[cfg(target_os = "linux")]
#[test]
fn a_full_disk_behind_the_output_is_an_error() {
    let full = || std::fs::OpenOptions::new().write(true).open("/dev/full");
    let mut c = Command::new(env!("CARGO_BIN_EXE_passreach"));
    c.arg("man")
        .stdin(Stdio::piped())
        .stdout(full().unwrap())
        .stderr(Stdio::piped());
    let o = finish(c, "");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    let text = String::from_utf8(o.stderr).unwrap();
    assert!(text.contains("output is not complete"), "{text}");
}

/// Neither a command nor the session may leave its memory in a core file.
#[cfg(target_os = "linux")]
#[test]
fn no_process_leaves_a_core_file() {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;

    let dir = std::env::temp_dir().join(format!("pr-cli-p-core-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut child = Command::new(env!("CARGO_BIN_EXE_passreach"))
        .args(["--fake", "--data-dir"])
        .arg(&dir)
        .arg("ls")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It has started once it asks for the password.
    let mut first = [0u8; 1];
    child
        .stderr
        .as_mut()
        .unwrap()
        .read_exact(&mut first)
        .unwrap();
    let proc = PathBuf::from(format!("/proc/{}", child.id()));
    let limits = std::fs::read_to_string(proc.join("limits")).unwrap();
    // The kernel gives these files to root once a process is not dumpable.
    let owner = std::fs::metadata(proc.join("limits")).unwrap().uid();
    let me = std::fs::metadata("/proc/self/limits").unwrap().uid();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    let core = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    assert_eq!(core.split_whitespace().nth(4), Some("0"), "{core}");
    assert!(me == 0 || owner != me, "the process is dumpable");
}
