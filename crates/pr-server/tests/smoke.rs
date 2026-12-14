// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Smoke test: passreachd starts on a data directory, signs its responses
//! with a real composite signature over `ServerResponseSigInput`, and keeps
//! its identity across restarts.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pr_crypto::VerifyingKey;
use pr_crypto::labels::SERVER_RESPONSE;
use pr_mock_server::cbor::decode;
use pr_mock_server::sign::response_sig_input;
use pr_mock_server::util::{b64url, unb64url};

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

fn start(dir: &std::path::Path, port: u16) -> Daemon {
    let child = Command::new(env!("CARGO_BIN_EXE_passreachd"))
        .args(["--data", dir.to_str().unwrap(), "--port", &port.to_string()])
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

/// GET /v1/server; returns (status, signature header, body).
fn get_server(port: u16, nonce: &[u8; 16]) -> (u16, Option<String>, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "GET /v1/server HTTP/1.1\r\nHost: 127.0.0.1\r\npassreach-nonce: {}\r\nConnection: close\r\n\r\n",
        b64url(nonce)
    )
    .unwrap();
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let status: u16 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut sig = None;
    let mut len = 0usize;
    loop {
        line.clear();
        r.read_line(&mut line).unwrap();
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':').unwrap();
        match k.to_ascii_lowercase().as_str() {
            "passreach-server-sig" => sig = Some(v.trim().to_owned()),
            "content-length" => len = v.trim().parse().unwrap(),
            _ => {}
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).unwrap();
    (status, sig, body)
}

/// One request; returns (status, body).
fn request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    token: Option<&[u8]>,
) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\npassreach-nonce: {}\r\nConnection: close\r\n",
        b64url(&[9u8; 16])
    );
    if let Some(t) = token {
        head.push_str(&format!("Authorization: PassReach {}\r\n", b64url(t)));
    }
    if let Some(b) = body {
        // Blob chunks are raw bytes (spec/api.md §2.8).
        let ct = if path.contains("/chunks/") {
            "application/octet-stream"
        } else {
            "application/cbor"
        };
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

fn start_with_invite(dir: &std::path::Path, port: u16) -> (Daemon, [u8; 32]) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_passreachd"))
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

#[test]
fn signed_identity_survives_restart() {
    let dir = std::env::temp_dir().join(format!("passreachd-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let nonce = [7u8; 16];
    let first_id;
    {
        let port = free_port();
        let _d = start(&dir, port);
        let (status, sig, body) = get_server(port, &nonce);
        assert_eq!(status, 200);
        let info = decode(&body).unwrap();
        let public = info.get(2).and_then(|v| v.as_bytes()).unwrap().to_vec();
        let server_id = info.get(1).and_then(|v| v.as_bytes()).unwrap().to_vec();
        assert_eq!(pr_crypto::h(&public).to_vec(), server_id);
        let caps: Vec<&str> = info
            .get(5)
            .and_then(|v| v.as_array())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_text())
            .collect();
        assert!(!caps.contains(&"mock"), "{caps:?}");
        let sig = unb64url(&sig.expect("signed response")).unwrap();
        let input = response_sig_input("GET", "/v1/server", b"", 200, &body, &nonce);
        let vk = VerifyingKey::from_bytes(&public).unwrap();
        vk.verify(SERVER_RESPONSE, &input, &sig)
            .expect("real composite response signature");
        assert!(vk.verify(SERVER_RESPONSE, b"other", &sig).is_err());
        first_id = server_id;
    }
    let port = free_port();
    let _d = start(&dir, port);
    let (_, _, body) = get_server(port, &nonce);
    let info = decode(&body).unwrap();
    assert_eq!(
        info.get(1).and_then(|v| v.as_bytes()).unwrap(),
        &first_id[..],
        "server identity must persist"
    );
    drop(_d);
    let _ = std::fs::remove_dir_all(&dir);
}

/// End to end with real keys: create an account (pr-account, pr-vault),
/// log in with the device signature, read the chain back after a restart;
/// a login with a wrong signature is refused.
#[test]
fn real_account_create_login_and_restart() {
    use pr_account::{DeviceKeys, NewAccountInput, Password, new_account, random_id};
    use pr_crypto::KdfParams;
    use pr_format::{CreateAccountRequest, Secret, VaultGenesis};
    use pr_mock_server::cbor::Value;
    use pr_vault::{Author, Changes, VaultState, build_commit};

    let dir = std::env::temp_dir().join(format!("passreachd-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let port = free_port();
    let (daemon, invite) = start_with_invite(&dir, port);
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    let (_, sig, body) = get_server(port, &[7; 16]);
    assert!(sig.is_some());
    let server_id: [u8; 32] = decode(&body)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();

    let password = Password::from_nfkc("correct horse battery staple".to_owned());
    let acct = new_account(NewAccountInput {
        device: DeviceKeys::generate().unwrap(),
        device_name: "smoke".to_owned(),
        platform: "test".to_owned(),
        password: &password,
        kdf: KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, KdfParams::P).unwrap(),
        time: 1_700_000_000,
    })
    .unwrap();
    let author = Author {
        account_id: acct.account_id,
        device_id: acct.device.device_id,
        chain_seq: 0,
        key: &acct.device.sig,
    };
    let build = |state: &VaultState| {
        build_commit(
            state,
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
    let personal_id = random_id().unwrap();
    let personal = build(&VaultState::empty(personal_id));
    let genesis = |vault| {
        let c = build_commit(
            &VaultState::empty(vault),
            Changes {
                records: Vec::new(),
                purged: Vec::new(),
                epoch: 0,
                time: 1_700_000_000,
                author: &author,
            },
        )
        .unwrap();
        VaultGenesis {
            commit: c.commit,
            records: c.records,
        }
    };
    let mut req = CreateAccountRequest {
        invite_token: Secret::new(invite),
        genesis_entry: acct.genesis.clone(),
        pw_envelope: acct.pw_envelope.clone(),
        key_envelope: acct.key_envelope.clone(),
        k_auth: Secret::new(*acct.k_auth.as_bytes()),
        account_vault: genesis(acct.account_vault_id),
        personal_vault: VaultGenesis {
            commit: personal.commit.clone(),
            records: personal.records.clone(),
        },
    };
    // A tampered vault genesis signature is refused.
    req.personal_vault.commit.signature.0[20] ^= 1;
    let body = pr_format::Wire::encode(&req).unwrap();
    let (status, _) = request(port, "POST", "/v1/accounts", Some(&body), None);
    assert_eq!(
        status, 422,
        "tampered commit signature must be BadSignature"
    );
    req.personal_vault.commit.signature.0[20] ^= 1;
    let body = pr_format::Wire::encode(&req).unwrap();
    let (status, resp) = request(port, "POST", "/v1/accounts", Some(&body), None);
    assert_eq!(status, 200, "create account: {:?}", decode(&resp));

    let login = |port: u16, good: bool| -> (u16, Vec<u8>) {
        let ch =
            pr_mock_server::cbor::encode(&Value::map([(1, Value::bytes(&acct.device.device_id))]));
        let (status, resp) = request(port, "POST", "/v1/auth/challenge", Some(&ch), None);
        assert_eq!(status, 200, "challenge: {:?}", decode(&resp));
        let nonce: [u8; 32] = decode(&resp)
            .unwrap()
            .get(1)
            .and_then(|v| v.as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let input = pr_mock_server::cbor::encode(&Value::Array(vec![
            Value::Uint(0),
            Value::text("auth"),
            Value::bytes(&server_id),
            Value::bytes(&acct.device.device_id),
            Value::bytes(&nonce),
        ]));
        let msg: &[u8] = if good { &input } else { b"wrong message" };
        let sig = acct.device.sig.sign(pr_crypto::labels::AUTH, msg).unwrap();
        let req = pr_mock_server::cbor::encode(&Value::map([
            (1, Value::bytes(&acct.device.device_id)),
            (2, Value::bytes(&nonce)),
            (3, Value::bytes(&sig)),
        ]));
        request(port, "POST", "/v1/auth/device", Some(&req), None)
    };
    let (status, _) = login(port, false);
    assert_eq!(
        status, 422,
        "a wrong login signature must be refused (BadSignature)"
    );
    let (status, resp) = login(port, true);
    assert_eq!(status, 200, "login: {:?}", decode(&resp));
    let token = decode(&resp)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .to_vec();
    let (status, _) = request(port, "GET", "/v1/account/chain", None, Some(&token));
    assert_eq!(status, 200);
    // Push a second (empty) commit to the personal vault.
    let next = build(&personal.state);
    let push = pr_format::Wire::encode(&pr_format::CommitPushRequest {
        commit: next.commit.clone(),
        records: next.records.clone(),
    })
    .unwrap();
    let commits_path = format!(
        "/v1/vaults/{}/commits",
        pr_mock_server::util::hex(&personal_id)
    );
    let (status, resp) = request(port, "POST", &commits_path, Some(&push), Some(&token));
    assert_eq!(status, 200, "commit push: {:?}", decode(&resp));
    // A blob (C-12): created, one chunk, completed; it must survive the
    // restart (stored in SQLite, not in memory).
    let blob_id = [0x5au8; 16];
    let blob: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let create = pr_mock_server::cbor::encode(&Value::map([
        (1, Value::bytes(&blob_id)),
        (2, Value::bytes(&personal_id)),
        (3, Value::Uint(blob.len() as u64)),
    ]));
    let (status, resp) = request(port, "POST", "/v1/blobs", Some(&create), Some(&token));
    assert_eq!(status, 200, "blob create: {:?}", decode(&resp));
    let blob_path = format!("/v1/blobs/{}", pr_mock_server::util::hex(&blob_id));
    let (status, resp) = request(
        port,
        "PUT",
        &format!("{blob_path}/chunks/0"),
        Some(&blob),
        Some(&token),
    );
    assert_eq!(status, 200, "blob chunk: {:?}", decode(&resp));
    let complete = pr_mock_server::cbor::encode(&Value::map([(
        1,
        Value::bytes(&pr_mock_server::util::sha512(&blob)),
    )]));
    let (status, resp) = request(
        port,
        "POST",
        &format!("{blob_path}/complete"),
        Some(&complete),
        Some(&token),
    );
    assert_eq!(status, 200, "blob complete: {:?}", decode(&resp));
    drop(daemon);

    // What passreach-admin shows of the stored state: no secrets, the
    // account with its device and vaults, the used invitation.
    let snap = pr_server::store::Store::open(&dir)
        .unwrap()
        .load_snapshot()
        .unwrap()
        .unwrap();
    let c = pr_mock_server::Config::default();
    let mut dom = pr_mock_server::domain::Domain::new(
        pr_mock_server::domain::Settings {
            limits: c.limits.clone(),
            quota_bytes: c.quota_bytes,
            pairing_per_hour: c.pairing_per_hour,
        },
        pr_mock_server::util::Rng::from_seed(&[1]),
    );
    dom.load_snapshot(&snap).unwrap();
    let accounts = dom.account_infos();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].id, acct.account_id);
    assert_eq!(accounts[0].created_at, Some(1_700_000_000));
    assert_eq!((accounts[0].devices, accounts[0].active_devices), (1, 1));
    assert_eq!(accounts[0].vaults, 2);
    let invites = dom.invite_infos();
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0].id, pr_mock_server::domain::invite_id(&invite));
    assert_eq!(invites[0].consumed_by, Some(acct.account_id));
    assert!(
        dom.revoke_invite(&invites[0].id).is_err(),
        "used invitations stay"
    );

    // After a restart the account, its chain and the session survive.
    let port = free_port();
    let _d = start(&dir, port);
    // The running daemon holds the data directory lock.
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(pr_server::lock::acquire(&dir).is_err());
    let (status, resp) = request(port, "GET", "/v1/account/chain", None, Some(&token));
    assert_eq!(status, 200, "chain after restart: {:?}", decode(&resp));
    let entries = decode(&resp).unwrap();
    assert_eq!(entries.get(1).and_then(|v| v.as_array()).unwrap().len(), 1);
    let (status, _) = login(port, true);
    assert_eq!(status, 200, "login after restart");
    let (status, resp) = request(port, "GET", &commits_path, None, Some(&token));
    assert_eq!(status, 200, "commits after restart: {:?}", decode(&resp));
    let page = decode(&resp).unwrap();
    assert_eq!(page.get(1).and_then(|v| v.as_array()).unwrap().len(), 2);
    let (status, got) = request(port, "GET", &blob_path, None, Some(&token));
    assert_eq!(status, 200, "blob after restart");
    assert_eq!(got, blob, "blob bytes after restart");
    // A repeat of create reports the completed blob (resume point = count).
    let (status, resp) = request(port, "POST", "/v1/blobs", Some(&create), Some(&token));
    assert_eq!(status, 200, "blob create repeat: {:?}", decode(&resp));
    drop(_d);

    // Account export (passreach-admin accounts export): a one-account copy
    // of the server, sealed in the backup format, restores as a server of
    // its own with the same identity; the device logs in and reads its
    // commits and attachment there.
    let src = pr_server::store::Store::open(&dir).unwrap();
    dom.load_snapshot(&src.load_snapshot().unwrap().unwrap())
        .unwrap();
    let one = dom.only_account(&acct.account_id).unwrap();
    let scratch = dir.with_extension("export-scratch");
    let _ = std::fs::remove_dir_all(&scratch);
    {
        let dst = pr_server::store::Store::open(&scratch).unwrap();
        dst.save_snapshot(&one.to_snapshot()).unwrap();
        assert_eq!(src.copy_account_to(&dst, &acct.account_id).unwrap(), 1);
    }
    let key_file = dir.with_extension("export-key");
    let export = dir.with_extension("export");
    let _ = std::fs::remove_file(&key_file);
    let _ = std::fs::remove_file(&export);
    pr_server::backup::keygen(&key_file).unwrap();
    let key = pr_server::backup::read_key(&key_file).unwrap();
    assert_eq!(
        pr_server::backup::backup(&scratch, &key, &export, None).unwrap(),
        server_id
    );
    let moved = dir.with_extension("moved");
    let _ = std::fs::remove_dir_all(&moved);
    pr_server::backup::restore(&export, &key, &moved, None).unwrap();
    {
        let port = free_port();
        let _m = start(&moved, port);
        let t = Instant::now();
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(t.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(50));
        }
        let (status, resp) = login(port, true);
        assert_eq!(
            status,
            200,
            "login on the moved server: {:?}",
            decode(&resp)
        );
        let token = decode(&resp)
            .unwrap()
            .get(1)
            .and_then(|v| v.as_bytes())
            .unwrap()
            .to_vec();
        let (status, _) = request(port, "GET", &commits_path, None, Some(&token));
        assert_eq!(status, 200, "commits on the moved server");
        let (status, got) = request(port, "GET", &blob_path, None, Some(&token));
        assert_eq!(
            (status, got),
            (200, blob.clone()),
            "blob on the moved server"
        );
    }

    // Account deletion (passreach-admin accounts delete): the account, its
    // blobs and its invitation are gone; the device can no longer log in.
    dom.set_quota(&acct.account_id, 5 << 20).unwrap();
    assert_eq!(dom.account_infos()[0].quota, 5 << 20);
    let gone = dom.delete_account(&acct.account_id).unwrap();
    assert_eq!((gone.devices, gone.vaults), (1, 2));
    assert_eq!(
        src.delete_account(&acct.account_id, &dom.to_snapshot())
            .unwrap(),
        1
    );
    assert!(dom.account_infos().is_empty());
    assert!(dom.invite_infos().is_empty());
    drop(src);
    let port = free_port();
    let _d = start(&dir, port);
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    let (status, _) = request(port, "GET", &blob_path, None, Some(&token));
    assert_eq!(status, 401, "the deleted account's session is gone");
    let ch = pr_mock_server::cbor::encode(&Value::map([(1, Value::bytes(&acct.device.device_id))]));
    let (status, resp) = request(port, "POST", "/v1/auth/challenge", Some(&ch), None);
    if status == 200 {
        // Unknown devices may get a dummy challenge; the login must fail.
        let (status, _) = login(port, true);
        assert_ne!(status, 200, "a deleted account must not log in");
    } else {
        assert_ne!(status, 200, "challenge: {:?}", decode(&resp));
    }
    drop(_d);
    for p in [&scratch, &moved, &dir] {
        let _ = std::fs::remove_dir_all(p);
    }
    let _ = std::fs::remove_file(&key_file);
    let _ = std::fs::remove_file(&export);
}
