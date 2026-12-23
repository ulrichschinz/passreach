// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What `passreachd` itself has to check with real keys (the contract suite
//! signs with placeholders): the chain's signatures, the `IK_sig` signature
//! at the identity login, and that `POST /v1/account/restore` gives a
//! revoked device no way back into the account (SCR-14, `spec/protocol.md`
//! §4.4, §5.6, §6.9).

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pr_account::{
    Composite, DeviceKeys, NewAccount, NewAccountInput, Password, new_account, random_id,
};
use pr_crypto::KdfParams;
use pr_format::{
    CreateAccountRequest, Secret, SignedChainEntry, VaultGenesis, VaultHead, VaultHeads, Wire,
};
use pr_mock_server::cbor::{Value, decode, encode};
use pr_mock_server::util::b64url;
use pr_vault::{Author, Changes, VaultState, build_commit};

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

const T: u64 = 1_700_000_000;

/// Device login; the session token, or the refused answer's status.
fn login(port: u16, server_id: &[u8], d: &DeviceKeys) -> Result<Vec<u8>, (u16, String)> {
    let ch = encode(&Value::map([(1, Value::bytes(&d.device_id))]));
    let (status, resp) = request(port, "POST", "/v1/auth/challenge", Some(&ch), None);
    if status != 200 {
        return Err((status, format!("{:?}", decode(&resp))));
    }
    let nonce = decode(&resp)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .to_vec();
    let input = encode(&Value::Array(vec![
        Value::Uint(0),
        Value::text("auth"),
        Value::bytes(server_id),
        Value::bytes(&d.device_id),
        Value::bytes(&nonce),
    ]));
    let sig = d.sig.sign(pr_crypto::labels::AUTH, &input).unwrap();
    let req = encode(&Value::map([
        (1, Value::bytes(&d.device_id)),
        (2, Value::bytes(&nonce)),
        (3, Value::bytes(&sig)),
    ]));
    let (status, resp) = request(port, "POST", "/v1/auth/device", Some(&req), None);
    if status != 200 {
        return Err((status, format!("{:?}", decode(&resp))));
    }
    Ok(decode(&resp)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .to_vec())
}

/// A running `passreachd` with one account.
struct Setup {
    daemon: Daemon,
    dir: std::path::PathBuf,
    port: u16,
    server_id: Vec<u8>,
    acct: NewAccount,
    /// A session of the owner's first device.
    owner: Vec<u8>,
    /// Both vaults at their genesis commit.
    heads: VaultHeads,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = self.daemon.0.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Setup {
    fn append(&self, e: &SignedChainEntry) -> (u16, Vec<u8>) {
        let b = pr_format::ChainAppendRequest { entry: e.clone() }
            .encode()
            .unwrap();
        request(
            self.port,
            "POST",
            "/v1/account/chain",
            Some(&b),
            Some(&self.owner),
        )
    }

    fn restore(&self, e: SignedChainEntry, token: Option<&[u8]>) -> (u16, Vec<u8>) {
        let b = pr_format::RestoreUploadRequest {
            entries: vec![e],
            pw_envelope: None,
            key_envelope: None,
            recovery_envelope: None,
        }
        .encode()
        .unwrap();
        request(self.port, "POST", "/v1/account/restore", Some(&b), token)
    }
}

fn setup(name: &str) -> Setup {
    let dir = std::env::temp_dir().join(format!("passreachd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let port = free_port();
    let (daemon, invite) = start_with_invite(&dir, port);
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    let (_, _, info) = get_server(port, &[7; 16]);
    let server_id = decode(&info)
        .unwrap()
        .get(1)
        .and_then(|v| v.as_bytes())
        .unwrap()
        .to_vec();

    let acct = new_account(NewAccountInput {
        device: DeviceKeys::generate().unwrap(),
        device_name: "laptop".to_owned(),
        platform: "test".to_owned(),
        password: &Password::new("correct horse battery staple"),
        kdf: KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, KdfParams::P).unwrap(),
        time: T,
    })
    .unwrap();
    let author = Author {
        account_id: acct.account_id,
        device_id: acct.device.device_id,
        chain_seq: 0,
        key: &acct.device.sig,
    };
    let genesis = |vault| {
        build_commit(
            &VaultState::empty(vault),
            Changes {
                records: Vec::new(),
                purged: Vec::new(),
                epoch: 0,
                time: T,
                author: &author,
            },
        )
        .unwrap()
    };
    let personal_id = random_id().unwrap();
    let (av, pv) = (genesis(acct.account_vault_id), genesis(personal_id));
    let mut heads = std::collections::BTreeMap::new();
    for (id, c) in [(acct.account_vault_id, &av), (personal_id, &pv)] {
        let h = c.state.head().unwrap();
        heads.insert(
            id,
            VaultHead {
                counter: h.counter,
                commit_hash: h.commit_hash,
            },
        );
    }
    let req = CreateAccountRequest {
        invite_token: Secret::new(invite),
        genesis_entry: acct.genesis.clone(),
        pw_envelope: acct.pw_envelope.clone(),
        key_envelope: acct.key_envelope.clone(),
        k_auth: Secret::new(*acct.k_auth.as_bytes()),
        account_vault: VaultGenesis {
            commit: av.commit.clone(),
            records: Vec::new(),
        },
        personal_vault: VaultGenesis {
            commit: pv.commit.clone(),
            records: Vec::new(),
        },
    };
    let (st, r) = request(
        port,
        "POST",
        "/v1/accounts",
        Some(&req.encode().unwrap()),
        None,
    );
    assert_eq!(st, 200, "{:?}", decode(&r));
    let owner = login(port, &server_id, &acct.device).unwrap();
    Setup {
        daemon,
        dir,
        port,
        server_id,
        acct,
        owner,
        heads: VaultHeads(heads),
    }
}

/// Review finding B2: like every device, a paired phone holds `IK_sig`, and
/// keeps it when it is revoked ("revoke only"). It signs a helper in with it
/// and uploads the entry as a "restore" to the honest server.
#[test]
fn a_revoked_device_cannot_enrol_a_helper_through_restore() {
    let s = setup("restore");
    let phone = DeviceKeys::generate().unwrap();
    let (e, chain) = pr_account::device_add(
        &s.acct.state,
        s.acct.device.signer(),
        phone.cert("phone", "test").unwrap(),
        T,
        &Composite,
    )
    .unwrap();
    assert_eq!(s.append(&e).0, 200);
    let session = login(s.port, &s.server_id, &phone).unwrap();
    let (e, chain) = pr_account::device_revoke(
        &chain,
        s.acct.device.signer(),
        phone.device_id,
        s.heads.clone(),
        T,
        &Composite,
    )
    .unwrap();
    assert_eq!(s.append(&e).0, 200);
    assert!(login(s.port, &s.server_id, &phone).is_err(), "revoked");

    let helper = DeviceKeys::generate().unwrap();
    let (e, _) = pr_account::device_add_recovery(
        &chain,
        &s.acct.identity_sig,
        helper.cert("helper", "test").unwrap(),
        T,
        &Composite,
    )
    .unwrap();
    // Without a token, and with the session it had before the revocation.
    for token in [None, Some(session.as_slice())] {
        let (st, r) = s.restore(e.clone(), token);
        assert!(st == 401 || st == 403, "{st} {:?}", decode(&r));
        assert!(login(s.port, &s.server_id, &helper).is_err());
    }
    // The same upload by a device that is active here (after a restore from
    // a backup) puts the entry back.
    let (st, r) = s.restore(e, Some(&s.owner));
    assert_eq!(st, 200, "{:?}", decode(&r));
    assert!(login(s.port, &s.server_id, &helper).is_ok());
}

/// The chain's signatures are checked for real: an entry with every field
/// right and one flipped signature bit is refused, on both upload paths.
#[test]
fn an_entry_with_a_wrong_signature_is_refused() {
    let s = setup("chain-sig");
    let (good, _) = pr_account::device_add(
        &s.acct.state,
        s.acct.device.signer(),
        DeviceKeys::generate()
            .unwrap()
            .cert("phone", "test")
            .unwrap(),
        T,
        &Composite,
    )
    .unwrap();
    let mut bad = good.clone();
    bad.signatures[0].0[100] ^= 1;
    for (st, r) in [s.append(&bad), s.restore(bad.clone(), None)] {
        assert_eq!(st, 422, "{:?}", decode(&r));
        assert!(format!("{:?}", decode(&r)).contains("BadSignature"));
    }
    assert_eq!(s.append(&good).0, 200);
}

/// The recovery code alone does not open the gate: the identity login also
/// needs a signature by the account's `IK_sig` over the server's nonce.
#[test]
fn the_identity_login_needs_the_identity_key() {
    let s = setup("identity");
    let code = pr_account::RecoveryCode::generate().unwrap();
    let (req, chain) = pr_account::set_recovery(
        &s.acct.state,
        s.acct.device.signer(),
        &s.acct.urk,
        &code,
        T,
        &Composite,
    )
    .unwrap();
    let (st, r) = request(
        s.port,
        "PUT",
        "/v1/account/recovery",
        Some(&req.encode().unwrap()),
        Some(&s.owner),
    );
    assert_eq!(st, 200, "{:?}", decode(&r));
    let login = |key: &pr_crypto::SigningKey| {
        let ch = encode(&Value::map([(1, Value::bytes(&s.acct.account_id))]));
        let (st, r) = request(
            s.port,
            "POST",
            "/v1/auth/identity-challenge",
            Some(&ch),
            None,
        );
        assert_eq!(st, 200);
        let nonce = decode(&r)
            .unwrap()
            .get(1)
            .unwrap()
            .as_bytes()
            .unwrap()
            .to_vec();
        let input = encode(&Value::Array(vec![
            Value::Uint(0),
            Value::text("auth-identity"),
            Value::bytes(&s.server_id),
            Value::bytes(&s.acct.account_id),
            Value::bytes(&nonce),
        ]));
        let sig = key.sign(pr_crypto::labels::RECOVERY_LOGIN, &input).unwrap();
        let auth = encode(&Value::map([
            (1, Value::bytes(&s.acct.account_id)),
            (2, Value::bytes(&nonce)),
            (3, Value::bytes(&sig)),
            (4, Value::bytes(code.recovery_auth().unwrap().as_bytes())),
        ]));
        request(s.port, "POST", "/v1/auth/identity", Some(&auth), None)
    };
    let (st, r) = login(&s.acct.device.sig);
    assert_eq!(st, 403, "{:?}", decode(&r));
    let (st, r) = login(&s.acct.identity_sig);
    assert_eq!(st, 200, "{:?}", decode(&r));
    // Its enrolment token carries a restore upload, once.
    let token = decode(&r)
        .unwrap()
        .get(1)
        .unwrap()
        .as_bytes()
        .unwrap()
        .to_vec();
    let phone = DeviceKeys::generate().unwrap();
    let (e, chain) = pr_account::device_add_recovery(
        &chain,
        &s.acct.identity_sig,
        phone.cert("phone", "test").unwrap(),
        T,
        &Composite,
    )
    .unwrap();
    assert_eq!(s.restore(e, Some(&token)).0, 200);
    let (e, _) = pr_account::device_add_recovery(
        &chain,
        &s.acct.identity_sig,
        DeviceKeys::generate().unwrap().cert("two", "test").unwrap(),
        T,
        &Composite,
    )
    .unwrap();
    assert_eq!(s.restore(e, Some(&token)).0, 401, "spent");
}
