// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The tool as a process (ADR 0825): output nobody reads is no abort,
//! output that is lost is no success, and there are no core files.

#![cfg(target_os = "linux")]
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests"
)]

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn data(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("passreach-admin-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    drop(pr_server::store::Store::open(&dir).unwrap());
    dir
}

fn admin(data: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_passreach-admin"));
    c.arg("--data").arg(data).args(args);
    c
}

#[test]
fn lost_output_is_no_abort_and_no_silent_success() {
    let dir = data("out");
    let closed = || {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        Stdio::from(writer)
    };
    let mut c = admin(&dir, &["accounts", "list"]);
    let status = c.stdout(closed()).stderr(closed()).status().unwrap();
    assert_eq!(status.code(), Some(0));
    let mut c = admin(&dir, &["nonsense"]);
    let status = c.stdout(closed()).stderr(closed()).status().unwrap();
    assert_eq!(status.code(), Some(1));
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full");
    let mut c = admin(&dir, &["accounts", "list"]);
    let o = c.stdout(full.unwrap()).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not complete"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn it_leaves_no_core_file() {
    let dir = data("core");
    // Reading a pipe in place of the key keeps the tool waiting.
    let key = dir.join("key");
    let made = Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&key)
        .status();
    assert!(made.unwrap().success());
    let mut c = admin(
        &dir,
        &["server", "info", "--seed-key", key.to_str().unwrap()],
    );
    let mut child = c
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Open for both directions, so that this test never waits for the tool.
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&key)
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let limits = format!("/proc/{}/limits", child.id());
    let text = std::fs::read_to_string(&limits).unwrap();
    // The kernel gives these files to root once a process is not dumpable.
    let owner = std::fs::metadata(&limits).unwrap().uid();
    let me = std::fs::metadata("/proc/self/limits").unwrap().uid();
    drop(writer);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    let core = text
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    assert_eq!(core.split_whitespace().nth(4), Some("0"), "{core}");
    assert!(me == 0 || owner != me, "the process is dumpable");
}
