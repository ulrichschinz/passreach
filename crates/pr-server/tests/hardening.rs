// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What `passreachd` promises when something goes wrong or someone is
//! hostile: durability, backups, limits, sessions, deployment (ADR 0735 to
//! 0739). The tests run the real binary on a data directory of their own.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod ports;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ports::free_port;
use pr_mock_server::cbor::{Value, decode, encode};
use pr_mock_server::util::{b64url, hex};

const BIN: &str = env!("CARGO_BIN_EXE_passreachd");

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, port: u16) -> Daemon {
    start_with(dir, port, &[])
}

fn start_with(dir: &Path, port: u16, more: &[&str]) -> Daemon {
    let child = Command::new(BIN)
        .args(["--data", dir.to_str().unwrap(), "--port", &port.to_string()])
        .args(more)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let d = Daemon(child);
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "passreachd did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    d
}

/// One request; returns (status, body).
fn request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    token: Option<&[u8]>,
) -> (u16, Vec<u8>) {
    request_via(port, method, path, body, token, None)
}

/// [`request`] with an `X-Forwarded-For` header.
fn request_via(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    token: Option<&[u8]>,
    forwarded: Option<&str>,
) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\npassreach-nonce: {}\r\nConnection: close\r\n",
        b64url(&[9u8; 16])
    );
    if let Some(t) = token {
        head.push_str(&format!("Authorization: PassReach {}\r\n", b64url(t)));
    }
    if let Some(f) = forwarded {
        head.push_str(&format!("X-Forwarded-For: {f}\r\n"));
    }
    if let Some(b) = body {
        let ct = "application/cbor";
        head.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).unwrap();
    if let Some(b) = body {
        s.write_all(b).unwrap();
    }
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let status: u16 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut len = 0usize;
    loop {
        line.clear();
        r.read_line(&mut line).unwrap();
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':').unwrap();
        if k.eq_ignore_ascii_case("content-length") {
            len = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).unwrap();
    (status, body)
}

fn start_with_invite(dir: &Path, port: u16) -> (Daemon, [u8; 32]) {
    let mut child = Command::new(BIN)
        .args([
            "--data",
            dir.to_str().unwrap(),
            "--port",
            &port.to_string(),
            "--new-invite",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let d = Daemon(child);
    let mut r = BufReader::new(out);
    let mut line = String::new();
    loop {
        line.clear();
        assert!(r.read_line(&mut line).unwrap() > 0, "no invite printed");
        if let Some(t) = line.strip_prefix("invite") {
            let bytes = pr_mock_server::util::unhex(t.trim()).unwrap();
            // Keep draining stdout in the background.
            std::thread::spawn(move || {
                let mut sink = String::new();
                while r.read_line(&mut sink).map(|n| n > 0).unwrap_or(false) {
                    sink.clear();
                }
            });
            return (d, bytes.try_into().unwrap());
        }
    }
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("passreachd-hard-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

struct Acct {
    a: pr_account::NewAccount,
    personal: pr_vault::VaultState,
    personal_id: [u8; 16],
    server_id: [u8; 32],
}

fn account_request(invite: [u8; 32], server_id: [u8; 32]) -> (Acct, Vec<u8>) {
    use pr_account::{DeviceKeys, NewAccountInput, Password, new_account};
    use pr_crypto::KdfParams;
    use pr_format::{CreateAccountRequest, Secret, VaultGenesis};
    use pr_vault::{Author, Changes, VaultState, build_commit};
    let password = Password::new("correct horse battery staple");
    let a = new_account(NewAccountInput {
        device: DeviceKeys::generate().unwrap(),
        device_name: "test".to_owned(),
        platform: "test".to_owned(),
        password: &password,
        kdf: KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, KdfParams::P).unwrap(),
        time: 1_700_000_000,
    })
    .unwrap();
    let author = Author {
        account_id: a.account_id,
        device_id: a.device.device_id,
        chain_seq: 0,
        key: &a.device.sig,
    };
    let genesis = |vault| {
        build_commit(
            &VaultState::empty(vault),
            Changes {
                records: Vec::new(),
                purged: Vec::new(),
                epoch: 0,
                time: 1_700_000_000,
                author: &author,
            },
        )
        .unwrap()
    };
    let personal_id = a.personal_vault_id;
    let av = genesis(a.account_vault_id);
    let pv = genesis(personal_id);
    let req = CreateAccountRequest {
        invite_token: Secret::new(invite),
        genesis_entry: a.genesis.clone(),
        pw_envelope: a.pw_envelope.clone(),
        key_envelope: a.key_envelope.clone(),
        k_auth: Secret::new(*a.k_auth.as_bytes()),
        account_vault: VaultGenesis {
            commit: av.commit,
            records: av.records,
        },
        personal_vault: VaultGenesis {
            commit: pv.commit,
            records: pv.records,
        },
    };
    let personal = pv.state;
    let body = pr_format::Wire::encode(&req).unwrap();
    (
        Acct {
            a,
            personal,
            personal_id,
            server_id,
        },
        body,
    )
}

fn server_id(port: u16) -> [u8; 32] {
    let (_, body) = request(port, "GET", "/v1/server", None, None);
    decode(&body)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .try_into()
        .unwrap()
}

fn login(port: u16, x: &Acct) -> Vec<u8> {
    let ch = encode(&Value::map([(1, Value::bytes(&x.a.device.device_id))]));
    let (s, r) = request(port, "POST", "/v1/auth/challenge", Some(&ch), None);
    assert_eq!(s, 200);
    let nonce = decode(&r)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .to_vec();
    let input = encode(&Value::Array(vec![
        Value::Uint(0),
        Value::text("auth"),
        Value::bytes(&x.server_id),
        Value::bytes(&x.a.device.device_id),
        Value::bytes(&nonce),
    ]));
    let sig =
        x.a.device
            .sig
            .sign(pr_crypto::labels::AUTH, &input)
            .unwrap();
    let req = encode(&Value::map([
        (1, Value::bytes(&x.a.device.device_id)),
        (2, Value::bytes(&nonce)),
        (3, Value::bytes(&sig)),
    ]));
    let (s, r) = request(port, "POST", "/v1/auth/device", Some(&req), None);
    assert_eq!(s, 200, "{:?}", decode(&r));
    decode(&r)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .to_vec()
}

fn next_commit(x: &Acct) -> Vec<u8> {
    let author = pr_vault::Author {
        account_id: x.a.account_id,
        device_id: x.a.device.device_id,
        chain_seq: 0,
        key: &x.a.device.sig,
    };
    let c = pr_vault::build_commit(
        &x.personal,
        pr_vault::Changes {
            records: Vec::new(),
            purged: Vec::new(),
            epoch: 0,
            time: 1_700_000_001,
            author: &author,
        },
    )
    .unwrap();
    pr_format::Wire::encode(&pr_format::CommitPushRequest {
        commit: c.commit,
        records: c.records,
    })
    .unwrap()
}

/// A server with one account; the device is not signed in yet.
fn server_with_account(dir: &Path) -> (Daemon, u16, Acct) {
    let port = free_port();
    let (d, invite) = start_with_invite(dir, port);
    let (x, body) = account_request(invite, server_id(port));
    assert_eq!(
        request(port, "POST", "/v1/accounts", Some(&body), None).0,
        200
    );
    (d, port, x)
}

fn bootstrap_path(x: &Acct) -> String {
    format!("/v1/account/bootstrap?account_id={}", hex(&x.a.account_id))
}

fn commits_path(x: &Acct) -> String {
    format!("/v1/vaults/{}/commits", hex(&x.personal_id))
}

fn db(dir: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(dir.join("passreachd.sqlite3")).unwrap()
}

fn snapshot(dir: &Path) -> Vec<u8> {
    db(dir)
        .query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| r.get(0))
        .unwrap()
}

/// Every file of `dir` holds `needle` nowhere.
fn assert_nowhere(dir: &Path, needle: &[u8], what: &str) {
    for f in std::fs::read_dir(dir).unwrap() {
        let p = f.unwrap().path();
        if p.is_file() {
            let bytes = std::fs::read(&p).unwrap();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "{what} in {}",
                p.display()
            );
        }
    }
}

fn passreachd(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().unwrap()
}

// ------------------------------------------------- durability (ADR 0735) --

/// A change that cannot be stored is answered with 503 and forgotten: the
/// same request succeeds as if it were the first, once storing works again.
#[test]
fn a_change_that_cannot_be_stored_is_refused_and_forgotten() {
    let dir = tmp("store");
    let port = free_port();
    let (d, invite) = start_with_invite(&dir, port);
    let (x, body) = account_request(invite, server_id(port));
    // Any storage error does; a held write lock is the easiest to stage.
    let c = db(&dir);
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (status, _) = request(port, "POST", "/v1/accounts", Some(&body), None);
    assert_eq!(status, 503);
    // Nobody can see it, in memory either.
    assert_ne!(request(port, "GET", &bootstrap_path(&x), None, None).0, 200);
    c.execute_batch("ROLLBACK").unwrap();
    let (status, _) = request(port, "POST", "/v1/accounts", Some(&body), None);
    assert_eq!(status, 200, "the invitation is still unused");
    drop(d); // SIGKILL
    let port = free_port();
    let _d = start(&dir, port);
    assert_eq!(request(port, "GET", &bootstrap_path(&x), None, None).0, 200);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A commit that was answered with 200 survives a kill right after it.
#[test]
fn an_acknowledged_commit_survives_a_kill() {
    let dir = tmp("kill");
    let (d, port, x) = server_with_account(&dir);
    let t = login(port, &x);
    let push = next_commit(&x);
    let p = commits_path(&x);
    assert_eq!(request(port, "POST", &p, Some(&push), Some(&t)).0, 200);
    drop(d); // SIGKILL
    let port = free_port();
    let _d = start(&dir, port);
    let (status, body) = request(port, "GET", &p, None, Some(&t));
    assert_eq!(status, 200);
    let page = decode(&body).unwrap();
    assert_eq!(page.get(1).and_then(|v| v.as_array()).unwrap().len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// While a commit is being stored, no device gets to see it (bug T02-7, found
/// by the soak test): after a kill it would hold a commit the server never
/// had, and refuse the next one with this counter.
#[test]
fn no_device_sees_a_commit_before_it_is_stored() {
    let dir = tmp("early");
    let (d, port, x) = server_with_account(&dir);
    let t = login(port, &x);
    let p = commits_path(&x);
    let commits = |body: &[u8]| {
        let page = decode(body).unwrap();
        page.get(1).and_then(|v| v.as_array()).unwrap().len()
    };
    // Another writer holds the database, so storing takes until the kill.
    let c = db(&dir);
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    let push = next_commit(&x);
    let most = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        // Devices that ask again and again; the kill ends them.
        for _ in 0..8 {
            s.spawn(|| {
                let get = || request(port, "GET", &p, None, Some(&t));
                while let Ok((status, body)) = std::panic::catch_unwind(get) {
                    if status == 200 {
                        most.fetch_max(commits(&body), std::sync::atomic::Ordering::SeqCst);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
        }
        std::thread::sleep(Duration::from_millis(50));
        s.spawn(|| {
            // Ends without an answer.
            let _ = std::panic::catch_unwind(|| request(port, "POST", &p, Some(&push), Some(&t)));
        });
        std::thread::sleep(Duration::from_secs(1));
        drop(d); // SIGKILL
    });
    assert_eq!(
        most.into_inner(),
        1,
        "a commit that is not stored was handed out"
    );
    c.execute_batch("ROLLBACK").unwrap();
    let port = free_port();
    let _d = start(&dir, port);
    let (status, body) = request(port, "GET", &p, None, Some(&t));
    assert_eq!((status, commits(&body)), (200, 1), "it was not stored");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A log that cannot be written (full disk) does not stop the server.
#[cfg(target_os = "linux")]
#[test]
fn a_log_that_cannot_be_written_does_not_stop_the_server() {
    let dir = tmp("log");
    let port = free_port();
    let full = std::fs::File::options()
        .write(true)
        .open("/dev/full")
        .unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("seed-key");
    passreachd(&["backup-key", "--out", key.to_str().unwrap()]);
    // With a seed key there is no warning to print before the first request.
    let _d = Daemon(
        Command::new(BIN)
            .args(["--data", dir.join("data").to_str().unwrap()])
            .args(["--port", &port.to_string()])
            .args(["--seed-key", key.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(full)
            .spawn()
            .unwrap(),
    );
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20), "did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    for _ in 0..2 {
        assert_eq!(request(port, "GET", "/v1/server", None, None).0, 200);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Refused requests do not write to the database, and the daemon limits
/// their number.
#[test]
fn refused_requests_do_not_write_and_are_rate_limited() {
    let dir = tmp("refused");
    let port = free_port();
    let _d = start(&dir, port);
    let c = db(&dir);
    let version = || -> i64 {
        c.query_row("PRAGMA data_version", [], |r| r.get(0))
            .unwrap()
    };
    // The daemon stores its first state just after it opens the port. That
    // write belongs to the start, not to a request.
    let t = Instant::now();
    let stored = || -> i64 {
        c.query_row("SELECT count(*) FROM state", [], |r| r.get(0))
            .unwrap()
    };
    while stored() == 0 {
        assert!(t.elapsed() < Duration::from_secs(20), "no first state");
        std::thread::sleep(Duration::from_millis(10));
    }
    let before = version();
    // This one is refused by its handler, not before it.
    let ch = encode(&Value::map([(1, Value::bytes(&[7; 16]))]));
    assert_eq!(
        request(port, "POST", "/v1/auth/challenge", Some(&ch), None).0,
        403
    );
    let mut statuses = Vec::new();
    for _ in 0..40 {
        statuses.push(request(port, "POST", "/v1/nothing", Some(b"x"), None).0);
        let bad = request(port, "POST", "/v1/blobs", Some(b"x"), Some(&[1; 32])).0;
        assert!([401, 429].contains(&bad), "{bad}");
    }
    assert!(statuses.contains(&429), "{statuses:?}");
    assert_eq!(version(), before, "a refused request wrote to the database");
    let _ = std::fs::remove_dir_all(&dir);
}

// ----------------------------------------------------- backup (ADR 0736) --

/// 65 MiB of attachments, more than one seal can hold, there and back.
#[test]
fn a_backup_larger_than_one_seal_restores() {
    use pr_mock_server::domain::BlobStore;
    let dir = tmp("big");
    let data = dir.join("data");
    drop(start(&data, free_port()));
    let blob: Vec<u8> = (0..65u32 << 20).map(|i| (i % 251) as u8).collect();
    {
        let st = std::sync::Arc::new(pr_server::store::Store::open(&data).unwrap());
        let b = pr_server::store::SqliteBlobs(st);
        b.put(&[1; 16], &[2; 16], &[3; 16], &blob).unwrap();
    }
    let key = pr_crypto::SymmetricKey::generate().unwrap();
    let file = dir.join("x.prdbak");
    let id = pr_server::backup::backup(&data, &key, &file, None).unwrap();
    let back = dir.join("back");
    assert_eq!(
        pr_server::backup::restore(&file, &key, &back, None).unwrap(),
        id
    );
    let st = std::sync::Arc::new(pr_server::store::Store::open(&back).unwrap());
    assert!(pr_server::store::SqliteBlobs(st).get(&[1; 16]).unwrap() == blob);
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a restore the account takes only what a device has stated that it
/// holds, also across a restart, until every device has reconciled
/// and a person has ended the phase (protocol.md §6.9, ADR 0765, ADR 0775).
#[test]
fn a_restored_account_waits_for_its_devices() {
    let dir = tmp("phase");
    let data = dir.join("data");
    let (d, port, x) = server_with_account(&data);
    let key = pr_crypto::SymmetricKey::generate().unwrap();
    let file = dir.join("x.prdbak");
    pr_server::backup::backup(&data, &key, &file, None).unwrap();
    let t = login(port, &x);
    let p = commits_path(&x);
    let (state, lost) = edit(&x, &x.personal, 1);
    let push = |port, t: &[u8], body: &[u8]| request(port, "POST", &p, Some(body), Some(t));
    assert_eq!(push(port, &t, &lost).0, 200);
    drop(d);

    let back = dir.join("back");
    pr_server::backup::restore(&file, &key, &back, None).unwrap();
    let port = free_port();
    let d = start(&back, port);
    let t = login(port, &x);
    let code = |body: &[u8]| {
        let v = decode(body).unwrap();
        v.get(1).and_then(Value::as_text).unwrap().to_owned()
    };
    // Another change at the place of the lost one: the fork to prevent.
    let (status, body) = push(port, &t, &next_commit(&x));
    assert_eq!((status, code(&body).as_str()), (503, "Restoring"));

    let v = decode(&request(port, "GET", "/v1/account", None, Some(&t)).1).unwrap();
    let chain = v.get(2).unwrap().clone();
    let head = state.head().unwrap();
    let head = Value::Array(vec![
        Value::Uint(head.counter),
        Value::bytes(&head.commit_hash),
    ]);
    let vaults = Value::Map(vec![(Value::bytes(&x.personal_id), head)]);
    let heads = encode(&Value::map([(1, chain.clone()), (2, vaults.clone())]));
    let finish = Value::map([(1, chain), (2, vaults), (3, Value::Array(vec![]))]);
    let finish = encode(&finish);
    let reconcile = |port, t: &[u8], req: &[u8]| {
        let path = "/v1/account/reconcile";
        let (status, body) = request(port, "POST", path, Some(req), Some(t));
        assert_eq!(status, 200, "{:?}", decode(&body));
        let v = decode(&body).unwrap();
        let on = v.get(1) == Some(&Value::Bool(true));
        // The time of the backup, for the person who decides.
        let made = v.get(4).and_then(|p| p.get(2)).and_then(Value::as_uint);
        assert_eq!(on, made.is_some_and(|t| t > 1_700_000_000), "{v:?}");
        on
    };
    assert!(reconcile(port, &t, &finish), "a commit is missing");
    drop(d); // SIGKILL
    let port = free_port();
    let d = start(&back, port);
    let (status, body) = push(port, &t, &next_commit(&x));
    assert_eq!((status, code(&body).as_str()), (503, "Restoring"));
    assert_eq!(push(port, &t, &lost).0, 200, "what the device had stated");
    assert!(reconcile(port, &t, &heads), "nobody has ended it");
    assert!(!reconcile(port, &t, &finish));
    let (_, next) = edit(&x, &state, 2);
    assert_eq!(push(port, &t, &next).0, 200);
    drop(d);
    // The phase does not come back with a restart.
    let port = free_port();
    let _d = start(&back, port);
    assert!(!reconcile(port, &login(port, &x), &heads));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `fixtures/backup-v1.prdbak`: made by 0.2.0-alpha.1 (backup format 1,
/// schema 2, state snapshot 1) of a server with one account, whose keys were
/// rotated, and one unused invitation. The account is of the format before
/// SCR-22: the restore refuses it, names the reason and leaves nothing
/// behind, and a server refuses to start on such a database and leaves it
/// byte for byte as it is (ADR 0804).
#[test]
fn an_account_of_the_old_format_is_refused_untouched() {
    let dir = tmp("old-account");
    std::fs::create_dir_all(&dir).unwrap();
    let (key, fixture) = fixture_v1(&dir);
    let data = dir.join("data");
    let err = pr_server::backup::restore(&fixture, &key, &data, None).unwrap_err();
    assert!(err.contains("changed nothing"), "{err}");
    assert!(err.contains("export"), "{err}");
    assert!(!data.exists());

    std::fs::create_dir_all(&data).unwrap();
    let db = data.join("passreachd.sqlite3");
    std::fs::write(&db, database_in(&fixture, &key)).unwrap();
    let before = std::fs::read(&db).unwrap();
    let err = pr_server::store::Store::open(&data).err().unwrap();
    assert!(err.contains("before SCR-22"), "{err}");
    let out = Command::new(BIN)
        .args(["--port", &free_port().to_string(), "--data"])
        .arg(&data)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let told = String::from_utf8_lossy(&out.stderr);
    assert!(told.contains("before SCR-22"), "{told}");
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert!(!data.join(pr_server::store::copy_name()).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same database without its account migrates: the invitation still
/// works, and no file but the copy from before the migration still holds its
/// token.
#[test]
fn a_version_1_database_migrates() {
    let dir = tmp("v1");
    std::fs::create_dir_all(&dir).unwrap();
    let (key, fixture) = fixture_v1(&dir);
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let db = data.join("passreachd.sqlite3");
    std::fs::write(&db, database_in(&fixture, &key)).unwrap();
    let token = pr_mock_server::util::unhex(
        "c29374757eeb8eba38b4e72d4f34fc1f8c943bb744083a79c00d049a797a5d30",
    )
    .unwrap();
    let token: [u8; 32] = token.try_into().unwrap();
    let Value::Array(mut root) = decode(&snapshot(&data)).unwrap() else {
        panic!("no snapshot");
    };
    for i in [2, 3] {
        root[i] = Value::Array(Vec::new());
    }
    let old = encode(&Value::Array(root));
    assert!(old.windows(32).any(|w| w == token), "fixture as described");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute("UPDATE state SET snapshot = ?1", [&old]).unwrap();
    c.close().unwrap();

    let port = free_port();
    let d = start(&data, port);
    let (x, body) = account_request(token, server_id(port));
    assert_eq!(
        request(port, "POST", "/v1/accounts", Some(&body), None).0,
        200
    );
    assert_eq!(request(port, "GET", &bootstrap_path(&x), None, None).0, 200);
    drop(d);
    let new = snapshot(&data);
    assert_eq!(pr_mock_server::domain::snapshot_version(&new), Some(2));
    let copy = data.join(pr_server::store::copy_name());
    let kept: Vec<u8> = rusqlite::Connection::open(&copy)
        .unwrap()
        .query_row("SELECT snapshot FROM state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, old, "the copy is the database before the migration");
    std::fs::remove_file(&copy).unwrap();
    assert_nowhere(&data, &token, "the invitation token");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The database inside a version 1 backup.
fn database_in(backup: &Path, key: &pr_crypto::SymmetricKey) -> Vec<u8> {
    let bytes = std::fs::read(backup).unwrap();
    let (server_id, sealed) = bytes[8..].split_at(32);
    let (commit, sealed) = sealed.split_at(32);
    let (nonce, ct) = sealed.split_at(24);
    let aad = pr_format::ServerSealHeader {
        scope: server_id.try_into().unwrap(),
        purpose: pr_format::ServerSealPurpose::ServerBackup,
    };
    let aad = pr_format::Wire::encode(&aad).unwrap();
    pr_crypto::aead_open(key, &aad, commit, nonce, ct)
        .unwrap()
        .expose()
        .to_vec()
}

/// The key and the path of the version 1 backup.
fn fixture_v1(dir: &Path) -> (pr_crypto::SymmetricKey, PathBuf) {
    let key_file = dir.join("key");
    std::fs::write(
        &key_file,
        "dead6b53d7f4a8140abbe53870bdd6ae93c67b189d3837d034e99906a92de4e9",
    )
    .unwrap();
    let key = pr_server::backup::read_key(&key_file).unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/backup-v1.prdbak");
    (key, fixture)
}

/// Restore wants a missing or empty directory, and one that is refused, or
/// a key that does not fit, changes nothing on disk.
#[cfg(unix)]
#[test]
fn a_refused_restore_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = tmp("restore");
    let data = dir.join("data");
    drop(start(&data, free_port()));
    let key = pr_crypto::SymmetricKey::generate().unwrap();
    let file = dir.join("x.prdbak");
    pr_server::backup::backup(&data, &key, &file, None).unwrap();

    let foreign = dir.join("foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(foreign.join("notes"), "x").unwrap();
    for d in [&foreign, &data] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pr_server::backup::restore(&file, &key, d, None).is_err());
        assert_eq!(mode(d), 0o755);
    }
    assert_eq!(std::fs::read_dir(&foreign).unwrap().count(), 1);

    let other = pr_crypto::SymmetricKey::generate().unwrap();
    let fresh = dir.join("fresh");
    assert!(pr_server::backup::restore(&file, &other, &fresh, None).is_err());
    assert!(!fresh.exists());
    // Damage behind the first chunk is noticed only while writing.
    let mut raw = std::fs::read(&file).unwrap();
    raw.push(0);
    let bad = dir.join("bad.prdbak");
    std::fs::write(&bad, &raw).unwrap();
    assert!(pr_server::backup::restore(&bad, &key, &fresh, None).is_err());
    assert!(!fresh.exists());

    // An empty directory is taken, unless a server is using it.
    std::fs::create_dir_all(&fresh).unwrap();
    let held = pr_server::lock::acquire(&fresh).unwrap();
    assert!(pr_server::backup::restore(&file, &key, &fresh, None).is_err());
    drop(held);
    pr_server::backup::restore(&file, &key, &fresh, None).unwrap();
    assert_eq!(mode(&fresh), 0o700);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The plaintext copy of a backup that was killed goes with the next backup
/// or the next start of the server.
#[test]
fn plaintext_leftovers_of_a_killed_backup_are_removed() {
    let dir = tmp("stray");
    drop(start(&dir, free_port()));
    let stray = dir.join(".backup-1.sqlite3");
    let export = dir.join(".export-1");
    let leave = || {
        std::fs::copy(dir.join("passreachd.sqlite3"), &stray).unwrap();
        std::fs::create_dir_all(&export).unwrap();
        std::fs::write(export.join("passreachd.sqlite3"), "x").unwrap();
    };
    leave();
    let key = pr_crypto::SymmetricKey::generate().unwrap();
    pr_server::backup::backup(&dir, &key, &dir.join("x.prdbak"), None).unwrap();
    assert!(!stray.exists() && !export.exists());
    leave();
    drop(start(&dir, free_port()));
    assert!(!stray.exists() && !export.exists());
    // Another backup that is running keeps its files.
    leave();
    let held = pr_server::lock::acquire_backup(&dir).unwrap();
    assert!(pr_server::backup::backup(&dir, &key, &dir.join("y.prdbak"), None).is_err());
    assert!(stray.exists());
    drop(held);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An unfinished backup goes with the next backup of the same server into
/// that directory; whatever else has such a name stays.
#[test]
fn an_unfinished_backup_goes_with_the_next_one() {
    let dir = tmp("partial");
    let (data, other) = (dir.join("data"), dir.join("other"));
    drop(start(&data, free_port()));
    drop(start(&other, free_port()));
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let key = pr_crypto::SymmetricKey::generate().unwrap();
    let make = |from: &Path, name: &str| {
        let file = out.join(name);
        pr_server::backup::backup(from, &key, &file, None).unwrap();
        std::fs::read(file).unwrap()
    };
    let ours = make(&data, "a.prbak");
    let theirs = make(&other, "other.prbak");
    let partial = out.join("a.prbak.tmp-77");
    std::fs::write(&partial, &ours[..3000]).unwrap();
    let keep = [
        // Another server may be writing it right now.
        ("other.prbak.tmp-77", &theirs[..3000]),
        ("notes.tmp-77", b"not a backup".as_slice()),
        ("a.prbak.tmp-old", &ours[..3000]),
    ];
    for (name, bytes) in keep {
        std::fs::write(out.join(name), bytes).unwrap();
    }
    make(&data, "b.prbak");
    assert!(!partial.exists());
    for (name, bytes) in keep {
        assert_eq!(std::fs::read(out.join(name)).unwrap(), bytes, "{name}");
    }
    assert_eq!(std::fs::read(out.join("a.prbak")).unwrap(), ours);
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------- stored state (ADR 0737) --

/// Commit `counter` + 1 on `state`, which writes the next revision of one
/// item; the new state and the request.
fn edit(x: &Acct, state: &pr_vault::VaultState, revision: u64) -> (pr_vault::VaultState, Vec<u8>) {
    let meta = pr_vault::RecordMeta {
        vault_id: x.personal_id,
        item_id: [5; 16],
        revision,
        base_revision: (revision > 1).then(|| revision - 1),
        epoch: 0,
    };
    let key = pr_crypto::SymmetricKey::generate().unwrap();
    let record = pr_vault::seal_record(&key, &meta, &pr_vault::RecordContent::Tombstone).unwrap();
    let author = pr_vault::Author {
        account_id: x.a.account_id,
        device_id: x.a.device.device_id,
        chain_seq: 0,
        key: &x.a.device.sig,
    };
    let c = pr_vault::build_commit(
        state,
        pr_vault::Changes {
            records: vec![record],
            purged: Vec::new(),
            epoch: 0,
            time: 1_700_000_001,
            author: &author,
        },
    )
    .unwrap();
    let push = pr_format::CommitPushRequest {
        commit: c.commit,
        records: c.records,
    };
    (c.state, pr_format::Wire::encode(&push).unwrap())
}

/// The daily cleaning runs in the daemon and deletes old audit events, but
/// no commit and no superseded record: a new device still pages the history
/// from the first commit and has no other way in (ADR 0737).
#[test]
fn the_daemon_deletes_old_audit_events_but_no_history() {
    fn array(v: &mut Value, i: usize) -> &mut Vec<Value> {
        let Value::Array(a) = v else {
            panic!("not an array")
        };
        let Value::Array(inner) = &mut a[i] else {
            panic!("element {i} is not an array")
        };
        inner
    }
    fn set(v: &mut Value, i: usize, to: u64) {
        let Value::Array(a) = v else {
            panic!("not an array")
        };
        assert!(matches!(a[i], Value::Uint(_)), "element {i} is no time");
        a[i] = Value::Uint(to);
    }
    let dir = tmp("aged");
    let (d, port, x) = server_with_account(&dir);
    let t = login(port, &x);
    let p = commits_path(&x);
    let (one, push) = edit(&x, &x.personal, 1);
    assert_eq!(request(port, "POST", &p, Some(&push), Some(&t)).0, 200);
    let (_, push) = edit(&x, &one, 2);
    assert_eq!(request(port, "POST", &p, Some(&push), Some(&t)).0, 200);
    drop(d);

    // Everything the server has a time of happened 500 days ago.
    let then = pr_mock_server::util::unix_now() - 500 * 86_400;
    let mut state = decode(&snapshot(&dir)).unwrap();
    let mut superseded = 0;
    for v in array(&mut state, 3) {
        for c in array(v, 3) {
            set(c, 7, then);
        }
        for r in array(v, 6) {
            if r.at(3).is_some_and(|t| !t.is_null()) {
                set(r, 3, then);
                superseded += 1;
            }
        }
    }
    assert_eq!(superseded, 1, "revision 1 of the item");
    let events = array(&mut state, 6);
    let old = events.len();
    assert!(old > 0);
    for e in events {
        set(e, 5, then);
    }
    db(&dir)
        .execute("UPDATE state SET snapshot = ?1", [encode(&state)])
        .unwrap();

    let port = free_port();
    let _d = start(&dir, port);
    let begin = Instant::now();
    let left = || {
        let mut now = decode(&snapshot(&dir)).unwrap();
        let old = |e: &&mut Value| e.at(5).and_then(|t| t.as_uint()) == Some(then);
        array(&mut now, 6).iter_mut().filter(old).count()
    };
    while left() > 0 {
        assert!(
            begin.elapsed() < Duration::from_secs(20),
            "the old audit events stay"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // The page of commit 1 alone needs the superseded revision 1.
    let t = login(port, &x);
    for page in ["", "?after=0&limit=1"] {
        let (status, _) = request(port, "GET", &format!("{p}{page}"), None, Some(&t));
        assert_eq!(status, 200, "commits{page}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The start deletes the copy from before a migration once it is 14 days
/// old: it still holds what the migration removed.
#[test]
fn the_daemon_deletes_the_old_copy_after_its_time() {
    let dir = tmp("oldcopy");
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join(pr_server::store::copy_name());
    for (days, stays) in [(13, true), (15, false)] {
        std::fs::write(&copy, "x").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&copy)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(days * 86_400))
            .unwrap();
        drop(start(&dir, free_port()));
        assert_eq!(copy.exists(), stays, "{days} days");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The stored state holds only a hash of an open invitation token, and the
/// invitation of `--new-invite` ends after seven days.
#[test]
fn an_open_invitation_is_stored_as_a_hash_and_expires() {
    let dir = tmp("invite");
    let (d, invite) = start_with_invite(&dir, free_port());
    drop(d);
    assert_nowhere(&dir, &invite, "the invitation token");
    let snap = decode(&snapshot(&dir)).unwrap();
    let inv = snap.at(4).and_then(|v| v.at(0)).unwrap();
    assert_eq!(
        inv.at(0).and_then(|v| v.as_bytes()).unwrap(),
        pr_crypto::h(&invite)
    );
    let left = inv.at(1).and_then(|v| v.as_uint()).unwrap() - pr_mock_server::util::unix_now();
    assert!((6 * 86_400..=7 * 86_400).contains(&left), "{left}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ----------------------------------------------- limits, proxy (ADR 0738) --

/// An event stream ends with the session that opened it.
#[test]
fn an_event_stream_ends_at_logout() {
    let dir = tmp("events");
    let (_d, port, x) = server_with_account(&dir);
    let (t1, t2) = (login(port, &x), login(port, &x));
    let open = |token: &[u8]| {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            s,
            "GET /v1/events HTTP/1.1\r\nHost: h\r\npassreach-nonce: {}\r\nAuthorization: PassReach {}\r\nConnection: close\r\n\r\n",
            b64url(&[9; 16]),
            b64url(token)
        )
        .unwrap();
        let mut head = [0u8; 12];
        s.read_exact(&mut head).unwrap();
        assert_eq!(&head, b"HTTP/1.1 200");
        s
    };
    let (mut gone, mut stays) = (open(&t1), open(&t2));
    assert_eq!(
        request(port, "POST", "/v1/auth/logout", None, Some(&t1)).0,
        200
    );
    let mut got = Vec::new();
    gone.read_to_end(&mut got)
        .expect("the stream ends at logout");
    assert!(!String::from_utf8_lossy(&got).contains("event: vault"));
    // The other session's stream goes on.
    let push = next_commit(&x);
    assert_eq!(
        request(port, "POST", &commits_path(&x), Some(&push), Some(&t2)).0,
        200
    );
    let mut got = String::new();
    let mut buf = [0u8; 4096];
    while !got.contains("event: vault") {
        let n = stays.read(&mut buf).expect("the event arrives");
        assert!(n > 0, "the other stream ended: {got}");
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `X-Forwarded-For` counts only with `--trusted-proxy`, and then only the
/// entry the proxy itself added, the last one.
#[test]
fn forwarded_addresses_count_only_behind_a_trusted_proxy() {
    let limited = |port: u16, from: &dyn Fn(u8) -> String| {
        (0..40u8)
            .any(|i| request_via(port, "GET", "/v1/server", None, None, Some(&from(i))).0 == 429)
    };
    let dir = tmp("xff");
    let port = free_port();
    {
        let _d = start(&dir, port);
        assert!(limited(port, &|i| format!("192.0.2.{i}")), "ignored");
    }
    let port = free_port();
    let _d = start_with(&dir, port, &["--trusted-proxy"]);
    assert!(!limited(port, &|i| format!("203.0.113.1, 192.0.2.{i}")));
    assert!(limited(port, &|i| format!("192.0.2.{i}, 203.0.113.1")));
    assert!(limited(port, &|i| format!("nonsense-{i}")), "peer instead");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Many sources together get no more signed answers than the server's
/// budget; above it the answer is an unsigned 503 (api.md §1.3).
#[test]
fn many_sources_together_exhaust_the_signing_budget() {
    let dir = tmp("budget");
    let port = free_port();
    let _d = start_with(&dir, port, &["--trusted-proxy"]);
    // Status line and headers of one answer to source `n`.
    let head = |n: u32| {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            s,
            "GET /v1/server HTTP/1.1\r\nHost: h\r\npassreach-nonce: {}\r\nX-Forwarded-For: {}\r\nConnection: close\r\n\r\n",
            b64url(&[9; 16]),
            std::net::Ipv4Addr::from(0x0a00_0000 + n)
        )
        .unwrap();
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).unwrap();
        String::from_utf8_lossy(&answer).to_ascii_lowercase()
    };
    let next = std::sync::atomic::AtomicU32::new(1);
    let refused = std::sync::Mutex::new(None);
    let begin = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                // The budget is per minute: a slow machine needs longer than
                // one, but never this many requests.
                while refused.lock().unwrap().is_none() && begin.elapsed() < Duration::from_secs(90)
                {
                    let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n > 5000 {
                        break;
                    }
                    let answer = head(n);
                    if !answer.starts_with("http/1.1 200") {
                        *refused.lock().unwrap() = Some((n, answer));
                    }
                }
            });
        }
    });
    let (n, answer) = refused.into_inner().unwrap().expect("no budget");
    assert!(answer.starts_with("http/1.1 503"), "{answer}");
    assert!(!answer.contains("passreach-server-sig"), "{answer}");
    assert!(n > 1000, "refused after {n} requests already");
    let _ = std::fs::remove_dir_all(&dir);
}

// --------------------------------------------- test control, key (ADR 0739) --

fn mock_reset(port: u16) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST /mock/reset HTTP/1.1\r\nHost: 127.0.0.1\r\npassreach-nonce: {}\r\npassreach-mock-control: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        b64url(&[9; 16])
    )
    .unwrap();
    let mut answer = Vec::new();
    let _ = s.read_to_end(&mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

/// A server that was started normally has no `/mock/*` endpoints.
#[test]
fn a_real_server_has_no_control_endpoints() {
    let dir = tmp("nomock");
    let (_d, port, x) = server_with_account(&dir);
    let answer = mock_reset(port);
    assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    assert_eq!(request(port, "GET", &bootstrap_path(&x), None, None).0, 200);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(not(feature = "test-control"))]
#[test]
fn test_control_is_not_compiled_in() {
    let o = passreachd(&["--data", "/nonexistent/x", "--test-control"]);
    assert_eq!(o.status.code(), Some(2));
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(err.contains("unknown argument --test-control"), "{err}");
}

/// `--test-control` and real data never meet, in either direction.
#[cfg(feature = "test-control")]
#[test]
fn test_control_and_real_data_are_kept_apart() {
    let real = tmp("tc-real");
    drop(start(&real, free_port()));
    let port = free_port().to_string();
    let o = passreachd(&[
        "--data",
        real.to_str().unwrap(),
        "--port",
        &port,
        "--test-control",
    ]);
    assert_eq!(o.status.code(), Some(1));
    let test = tmp("tc-test");
    for _ in 0..2 {
        let port = free_port();
        let _d = start_with(&test, port, &["--test-control"]);
        assert!(mock_reset(port).starts_with("HTTP/1.1 200"));
    }
    let o = passreachd(&["--data", test.to_str().unwrap(), "--port", &port]);
    assert_eq!(o.status.code(), Some(1));
    for d in [real, test] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// systemd hands a credential out as 0440 in a directory only the service
/// can enter; group-readable is accepted there and nowhere else.
#[cfg(unix)]
#[test]
fn a_systemd_credential_may_be_group_readable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp("cred");
    let creds = dir.join("creds");
    std::fs::create_dir_all(&creds).unwrap();
    let set = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let key = creds.join("passreachd-seed-key");
    std::fs::write(&key, [5u8; 32]).unwrap();
    let outside = dir.join("seed-key");
    std::fs::write(&outside, [5u8; 32]).unwrap();
    let data = dir.join("data");
    drop(start_with(&data, free_port(), &[]));
    let bk = dir.join("bk");
    assert!(
        passreachd(&["backup-key", "--out", bk.to_str().unwrap()])
            .status
            .success()
    );
    // `backup` reads the seed key first and then works in either case.
    let run = |n: &str, more: &[&str]| {
        Command::new(BIN)
            .args(["backup", "--data", data.to_str().unwrap()])
            .args(["--key", bk.to_str().unwrap()])
            .args(["--out", dir.join(n).to_str().unwrap()])
            .args(more)
            .env("CREDENTIALS_DIRECTORY", &creds)
            .output()
            .unwrap()
            .status
            .success()
    };
    set(&key, 0o440);
    assert!(run("a", &[]));
    set(&key, 0o444);
    assert!(!run("b", &[]), "readable by everyone");
    set(&outside, 0o440);
    let outside = outside.to_str().unwrap();
    assert!(!run("c", &["--seed-key", outside]), "not a credential");
    let _ = std::fs::remove_dir_all(&dir);
}
