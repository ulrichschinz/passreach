// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The daemon as a process (ADR 0825): it goes on when nobody reads its
//! output, and its memory, which holds the server key, never ends up in a
//! core file.

#![cfg(target_os = "linux")]
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers: a failed expectation is a test failure"
)]

use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn no_core_file_and_no_abort_without_a_reader() {
    let dir = std::env::temp_dir().join(format!("passreachd-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let closed = || {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        Stdio::from(writer)
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_passreachd"))
        .arg("--data")
        .arg(&dir)
        .args(["--port", &port.to_string(), "--new-invite"])
        .stdout(closed())
        .stderr(closed())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert_eq!(child.try_wait().unwrap(), None, "the server has ended");
        assert!(t.elapsed() < Duration::from_secs(20), "did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Its first lines come right after it listens.
    std::thread::sleep(Duration::from_millis(500));
    let ended = child.try_wait().unwrap();
    let limits = format!("/proc/{}/limits", child.id());
    let text = std::fs::read_to_string(&limits).unwrap_or_default();
    // The kernel gives these files to root once a process is not dumpable.
    let owner = std::fs::metadata(&limits).map(|m| m.uid()).ok();
    let me = std::fs::metadata("/proc/self/limits").unwrap().uid();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(ended, None, "the server has ended");
    let core = text
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .unwrap();
    assert_eq!(core.split_whitespace().nth(4), Some("0"), "{core}");
    assert!(me == 0 || owner != Some(me), "the process is dumpable");
}
