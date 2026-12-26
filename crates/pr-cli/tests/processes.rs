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
use pr_mock_server::server::{Config, ForcedError, MockServer, ResponseSigner};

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

    /// The server does not take the value of the kit login, or does again.
    fn refuse_kit_login(&self, refuse: bool) {
        let (_, mock) = self.server.as_ref().unwrap();
        mock.faults(|f| {
            f.forced.clear();
            if refuse {
                f.forced.push(ForcedError {
                    code: "Unavailable",
                    count: u32::MAX,
                    path_prefix: Some("/v1/account/verifiers".to_owned()),
                    method: None,
                    unsigned: false,
                    retry_after: None,
                });
            }
        });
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

/// A password change with new keys in a process of its own, beside an open
/// session (ADR 0827, ADR 0830): the session says what is still to be done,
/// and it does not go on with keys that were replaced.
#[test]
fn a_session_after_a_known_password() {
    const NEW: &str = "a master password only I know";
    const DUE: &str = "Your keys are not renewed yet";
    let b = Bench::new("newkeys");
    b.ok(
        &["add", "Forum", "--username", "ann"],
        &format!("{PW}\nsecret-forum\n"),
    );
    b.ok(&["unlock"], &format!("{PW}\n"));

    // The input ends after the first "yes": changed, but no new keys yet.
    b.run(&["passwd"], &format!("{PW}\n{PW}\n{NEW}\nyes\n"));
    let status = b.ok(&["status"], "");
    assert!(status.contains(DUE), "{status}");
    // The password alone changes nothing for the session.
    b.ok(&["fav", "Forum"], "");
    b.ok(&["rotate", "--yes"], &format!("{NEW}\n{NEW}\n"));

    // The new keys open with the master password only, so the session ends
    // at the next command, which asks for it.
    let item = b.ok(&["get", "Forum", "--show"], &format!("{NEW}\n"));
    assert!(item.contains("secret-forum"), "{item}");
    let sock = b.dir.join("d/run/agent.sock");
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while sock.exists() && std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!sock.exists(), "the session holds old keys and goes on");

    b.ok(&["unlock"], &format!("{NEW}\n"));
    let status = b.ok(&["status"], "");
    assert!(!status.contains(DUE), "{status}");
    b.ok(&["add", "Memo", "--note", "--notes", "hi"], "");
    b.ok(&["unfav", "Forum"], "");
    let list = b.ok(&["ls"], "");
    assert!(list.contains("Forum") && list.contains("Memo"), "{list}");
}

/// New keys from another device reach an open session with the next sync, so
/// that one goes on and asks for nothing.
#[test]
fn a_session_follows_new_keys_of_another_device() {
    let b = Bench::new("follow");
    b.ok(&["add", "Forum"], &format!("{PW}\nsecret-forum\n"));
    let kit = b.dir.join("kit.txt");
    let kit = kit.to_str().unwrap();
    b.ok(&["kit", "--out", kit], &format!("{PW}\n"));
    let other = b.dir.join("other");
    let on_other = |args: &[&str], input: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_passreach"));
        c.arg("--data-dir").arg(&other).args(["--lang", "en"]);
        c.args(args).env("PASSREACH_FILE_SLOTS", "1");
        c.stdin(Stdio::piped()).stdout(Stdio::piped());
        let o = finish(c, input);
        assert!(o.status.success(), "{args:?}: {o:?}");
    };
    on_other(&["login", "--kit-file", kit], &format!("{PW}\n"));
    b.ok(&["unlock"], &format!("{PW}\n"));
    on_other(&["rotate", "--yes"], &format!("{PW}\n{PW}\n"));

    b.ok(&["sync"], "");
    let item = b.ok(&["get", "Forum", "--show"], "");
    assert!(item.contains("secret-forum"), "{item}");
    b.ok(&["fav", "Forum"], "");
    assert!(b.dir.join("d/run/agent.sock").exists());
}

/// A shown password keeps to the same rules (ADR 0825, ADR 0831), from the
/// session as well as from a process of its own.
#[cfg(target_os = "linux")]
#[test]
fn a_shown_password_nobody_reads() {
    let b = Bench::new("shown");
    b.ok(&["add", "Forum"], &format!("{PW}\nsecret-forum\n"));
    let get = ["get", "Forum", "--show"];
    for session in [false, true] {
        let input = if session {
            b.ok(&["unlock"], &format!("{PW}\n"));
            String::new()
        } else {
            format!("{PW}\n")
        };
        assert!(b.ok(&get, &input).contains("secret-forum"));
        let mut c = b.command(&get);
        c.stdout(closed_pipe());
        let o = finish(c, &input);
        assert_eq!(o.status.code(), Some(0), "session {session}: {o:?}");
        let mut c = b.command(&get);
        let full = std::fs::OpenOptions::new().write(true).open("/dev/full");
        c.stdout(full.unwrap());
        let o = finish(c, &input);
        assert_eq!(o.status.code(), Some(1), "session {session}: {o:?}");
        let text = String::from_utf8(o.stderr).unwrap();
        assert!(text.contains("output is not complete"), "{text}");
        assert!(!text.contains("secret-forum"), "{text}");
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

/// A new kit or recovery code counts as handed over only if it was written
/// (ADR 0836): neither a full disk nor a closed pipe confirms the kit.
#[cfg(target_os = "linux")]
#[test]
fn a_kit_nobody_got_is_not_confirmed() {
    const NEW: &str = "another master password";
    let b = Bench::new("kit");
    b.ok(&["add", "Forum"], &format!("{PW}\nsecret-forum\n"));
    b.ok(&["unlock"], &format!("{PW}\n"));
    let full = || {
        let f = std::fs::OpenOptions::new().write(true).open("/dev/full");
        Stdio::from(f.unwrap())
    };
    let lost = |args: &[&str], input: &str, out: Stdio| {
        let mut c = b.command(args);
        c.stdout(out);
        let o = finish(c, input);
        let text = String::from_utf8(o.stderr).unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}: {text}");
        assert!(text.contains("could not be shown"), "{args:?}: {text}");
    };
    // The password also starts the session anew: new keys end it.
    let open = |pw: &str| {
        let text = b.ok(&["rotate", "status"], &format!("{pw}\n"));
        assert!(text.contains("waits for the new emergency kit"), "{text}");
        b.ok(&["unlock"], &format!("{pw}\n"));
        let kit = b.ok(&["kit"], &format!("{pw}\n{pw}\n"));
        assert!(kit.contains("Kit link:"), "{kit}");
        b.ok(&["rotate", "confirm-kit", "--yes"], &format!("{pw}\n"));
        let text = b.ok(&["rotate", "status"], &format!("{pw}\n"));
        assert!(text.contains("No key rotation is open"), "{text}");
    };
    for out in [full(), closed_pipe()] {
        lost(&["rotate", "--yes"], &format!("{PW}\n{PW}\n"), out);
        open(PW);
    }
    // "yes": somebody else may know the old password.
    let input = format!("{PW}\n{PW}\n{NEW}\nyes\nyes\nyes\n");
    lost(&["passwd"], &input, closed_pipe());
    open(NEW);
    let create = ["recovery-code", "create", "--yes"];
    lost(&create, &format!("{NEW}\n{NEW}\n"), closed_pipe());
}

/// What the CLI says if the server does not confirm a kit (ADR 0836): on the
/// kit itself and next to a file. Such a kit does not finish a key rotation,
/// and if there is none yet, the user hears what has changed and what to do.
#[test]
fn a_kit_the_server_does_not_confirm() {
    const DOUBT: &str = "has not confirmed that this emergency kit opens your account now";
    let b = Bench::new("unconfirmed");
    let twice = format!("{PW}\n{PW}\n");
    let open = |text: &str| {
        let state = b.ok(&["rotate", "status"], &format!("{PW}\n"));
        assert!(state.contains(text), "{state}");
    };
    let path = |name: &str| b.dir.join(name).to_str().unwrap().to_owned();
    let kit = b.ok(&["kit"], &twice);
    assert!(kit.contains("Kit link:") && !kit.contains(DOUBT), "{kit}");

    b.refuse_kit_login(true);
    let kit = b.ok(&["kit"], &twice);
    assert!(kit.contains("Kit link:") && kit.contains(DOUBT), "{kit}");
    let file = path("kit.txt");
    let said = b.ok(&["kit", "--out", &file], &twice);
    assert!(said.contains(DOUBT), "{said}");
    assert!(std::fs::read_to_string(&file).unwrap().contains(DOUBT));

    // New keys, and this device has never set the value for them.
    let file = path("new.txt");
    let o = b.run(&["rotate", "--yes", "--out", &file], &twice);
    let text = String::from_utf8(o.stderr).unwrap();
    assert_eq!(o.status.code(), Some(1), "{text}");
    for part in [
        "old kit no longer opens your account",
        "`passreach kit`",
        "`passreach rotate confirm-kit`",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!std::path::Path::new(&file).exists());
    open("waits for the new emergency kit");

    // It has set the value now, but the server does not confirm it again.
    b.refuse_kit_login(false);
    b.ok(&["kit"], &twice);
    b.refuse_kit_login(true);
    let o = b.run(&["rotate", "--yes", "--out", &file], &twice);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(std::fs::read_to_string(&file).unwrap().contains(DOUBT));
    open("waits for the new emergency kit");

    b.refuse_kit_login(false);
    let again = path("again.txt");
    b.ok(&["rotate", "--yes", "--out", &again], &twice);
    open("No key rotation is open");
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
