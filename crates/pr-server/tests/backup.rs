// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! H-3: a backup taken while passreachd runs restores to the same server
//! (same server_id, same stored state) and the restored server starts.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_passreachd");

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, port: u16, invite: bool) -> Daemon {
    let mut cmd = Command::new(BIN);
    cmd.args(["--data", dir.to_str().unwrap(), "--port", &port.to_string()]);
    if invite {
        cmd.arg("--new-invite");
    }
    let d = Daemon(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20), "did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn stdout_server_id(o: &Output) -> String {
    let s = String::from_utf8_lossy(&o.stdout);
    s.lines()
        .find_map(|l| l.strip_prefix("server_id"))
        .unwrap()
        .trim()
        .to_owned()
}

fn db_rows(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let c = rusqlite::Connection::open(dir.join("passreachd.sqlite3")).unwrap();
    let seed: Vec<u8> = c
        .query_row(
            "SELECT value FROM meta WHERE key='server_sig_seed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let snap: Vec<u8> = c
        .query_row("SELECT snapshot FROM state WHERE id=1", [], |r| r.get(0))
        .unwrap();
    (seed, snap)
}

/// `GET /v1/server` gets a signed answer.
fn server_ok(port: u16) -> bool {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::io::Write::write_all(
        &mut s,
        b"GET /v1/server HTTP/1.1\r\nHost: 127.0.0.1\r\npassreach-nonce: AAAAAAAAAAAAAAAAAAAAAA\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let buf = String::from_utf8_lossy(&raw);
    buf.starts_with("HTTP/1.1 ") && buf.contains("passreach-server-sig:")
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("passreachd-h3-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn backup_while_running_restores_identical_server() {
    let root = tmp("rt");
    let live = root.join("live");
    let key = root.join("backup.key");
    let file = root.join("srv.prbak");
    let s = |p: &Path| p.to_str().unwrap().to_owned();

    assert!(run(&["backup-key", "--out", &s(&key)]).status.success());
    assert!(!run(&["backup-key", "--out", &s(&key)]).status.success());

    let port = free_port();
    let daemon = start(&live, port, true);
    assert!(server_ok(port));
    let b = run(&[
        "backup",
        "--data",
        &s(&live),
        "--key",
        &s(&key),
        "--out",
        &s(&file),
    ]);
    assert!(b.status.success(), "{}", String::from_utf8_lossy(&b.stderr));
    let id = stdout_server_id(&b);
    drop(daemon);

    // The file holds no plaintext database.
    let raw = std::fs::read(&file).unwrap();
    assert!(!raw.windows(15).any(|w| w == b"SQLite format 3"));

    // Wrong key: refused, nothing written.
    let other = root.join("other.key");
    assert!(run(&["backup-key", "--out", &s(&other)]).status.success());
    let bad = root.join("bad");
    let r = run(&[
        "restore",
        "--from",
        &s(&file),
        "--key",
        &s(&other),
        "--data",
        &s(&bad),
    ]);
    assert!(!r.status.success());
    assert!(!bad.join("passreachd.sqlite3").exists());

    // Damaged file: refused.
    let mut broken = raw.clone();
    let last = broken.len() - 1;
    broken[last] ^= 1;
    let bfile = root.join("broken.prbak");
    std::fs::write(&bfile, &broken).unwrap();
    let r = run(&[
        "restore",
        "--from",
        &s(&bfile),
        "--key",
        &s(&key),
        "--data",
        &s(&bad),
    ]);
    assert!(!r.status.success());

    // Restore: same server_id, same key seed, same state.
    let back = root.join("restored");
    let r = run(&[
        "restore",
        "--from",
        &s(&file),
        "--key",
        &s(&key),
        "--data",
        &s(&back),
    ]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(stdout_server_id(&r), id);
    assert_eq!(db_rows(&live), db_rows(&back));

    // Never over an existing database.
    let r = run(&[
        "restore",
        "--from",
        &s(&file),
        "--key",
        &s(&key),
        "--data",
        &s(&back),
    ]);
    assert!(!r.status.success());

    // The restored server starts and answers with the same identity.
    let port2 = free_port();
    let d2 = Command::new(BIN)
        .args(["--data", &s(&back), "--port", &port2.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut d2 = Daemon(d2);
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port2)).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "restored did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(server_ok(port2));
    let _ = d2.0.kill();
    let mut out = String::new();
    d2.0.stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert!(out.contains(&id), "restored server_id differs: {out}");
    drop(d2);
    let _ = std::fs::remove_dir_all(&root);
}
