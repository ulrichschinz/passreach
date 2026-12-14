// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! CLI session agent (H-5) end to end on the fake backend: `unlock` starts
//! the agent, read commands need no password, `lock` and the idle timeout
//! end it, and without it commands fall back to asking (fail closed).

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PW: &str = "correct horse battery staple";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pr-agent-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn run(d: &Path, args: &[&str], stdin: &str, idle: Option<&str>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_passreach"));
    c.arg("--fake")
        .arg("--data-dir")
        .arg(d)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(s) = idle {
        c.env("PASSREACH_AGENT_IDLE_SECS", s);
    }
    let mut ch = c.spawn().unwrap();
    ch.stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    ch.wait_with_output().unwrap()
}

#[test]
fn session_serves_reads_and_lock_ends_it() {
    let d = dir("lock");
    let o = run(&d, &["unlock"], &format!("{PW}\n"), None);
    assert!(o.status.success(), "{o:?}");
    let sock = d.join("run").join("agent-fake.sock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.join("run"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
    assert!(sock.exists());
    // The real backend's socket stays free (H-5b: one socket per backend).
    assert!(!d.join("run").join("agent.sock").exists());
    for _ in 0..30 {
        let o = run(&d, &["ls"], "", None);
        assert!(o.status.success(), "{o:?}");
        assert!(String::from_utf8_lossy(&o.stdout).contains("item(s)"));
    }
    // Writes are not served by the agent: they ask (and fail without input).
    let o = run(&d, &["add", "x"], "", None);
    assert!(!o.status.success());
    let o = run(&d, &["lock"], "", None);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("session has ended"));
    // Fail closed: no agent, no password -> no output.
    let o = run(&d, &["ls"], "", None);
    assert!(!o.status.success());
    assert!(!String::from_utf8_lossy(&o.stdout).contains("item(s)"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn wrong_password_starts_no_agent() {
    let d = dir("wrong");
    let o = run(&d, &["unlock"], "nope\nnope\nnope\n", None);
    assert!(!o.status.success());
    assert!(!d.join("run").join("agent-fake.sock").exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn idle_timeout_ends_session() {
    let d = dir("idle");
    let o = run(&d, &["unlock"], &format!("{PW}\n"), Some("1"));
    assert!(o.status.success(), "{o:?}");
    std::thread::sleep(std::time::Duration::from_millis(2500));
    assert!(!d.join("run").join("agent-fake.sock").exists());
    let o = run(&d, &["ls"], "", None);
    assert!(!o.status.success());
    let _ = std::fs::remove_dir_all(&d);
}

/// Simple changes run in the session without a password, and `run` gets
/// its values through it; prompts and destructive forms still ask.
#[test]
fn session_serves_simple_changes_and_run() {
    let d = dir("writes");
    let o = run(&d, &["unlock"], &format!("{PW}\n"), None);
    assert!(o.status.success(), "{o:?}");
    let o = run(
        &d,
        &["add", "Session Test", "--generate", "--username", "sam"],
        "",
        None,
    );
    assert!(o.status.success(), "{o:?}");
    for args in [
        &["fav", "Session Test"][..],
        &["edit", "Session Test", "--notes", "n1"],
        &["rm", "Session Test"],
        &["restore", "Session Test"],
    ] {
        let o = run(&d, args, "", None);
        assert!(o.status.success(), "{args:?}: {o:?}");
    }
    let o = run(&d, &["ls", "--favorites"], "", None);
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("Session Test"),
        "{o:?}"
    );
    let o = run(
        &d,
        &[
            "run",
            "--env",
            "U=Session Test#username",
            "--",
            "sh",
            "-c",
            "test \"$U\" = sam",
        ],
        "",
        None,
    );
    assert!(o.status.success(), "{o:?}");
    // Needs an answer on the terminal: not served, fails without input.
    let o = run(&d, &["rm", "Session Test", "--forever"], "", None);
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("for good"),
        "{o:?}"
    );
    let _ = run(&d, &["lock"], "", None);
    let _ = std::fs::remove_dir_all(&d);
}
