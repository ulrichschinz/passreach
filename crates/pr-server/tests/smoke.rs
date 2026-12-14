// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Smoke test: passreachd starts on a data directory, signs its responses
//! with a real composite signature over `ServerResponseSigInput`, and keeps
//! its identity across restarts.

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
        assert!(t.elapsed() < Duration::from_secs(20), "passreachd did not start");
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
