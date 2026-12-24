// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `passreach passwd` as scripts and people use it: several lines piped in at
//! once, and the question whether somebody else may know the old password
//! (ADR 0830, 0831).

#![allow(clippy::unwrap_used, clippy::panic, reason = "tests")]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use pr_client::real::invite_link;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};

const A: &str = "the first master password";
const B: &str = "the second master password";
const DUE: &str = "Your keys are not renewed yet";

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

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    /// Runs the program with `lines` as its whole input: whether it
    /// succeeded, and what it said.
    fn run(&self, args: &[&str], lines: &[&str]) -> (bool, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_passreach"))
            .arg("--data-dir")
            .arg(&self.0)
            .args(["--lang", "en"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let o = child.wait_with_output().unwrap();
        let text = [o.stdout, o.stderr].concat();
        (o.status.success(), String::from_utf8(text).unwrap())
    }

    fn ok(&self, args: &[&str], lines: &[&str]) -> String {
        let (ok, text) = self.run(args, lines);
        assert!(ok, "{args:?}: {text}");
        text
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_question_after_a_password_change() {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(Signer(key, public))),
        ..Config::default()
    })
    .await
    .unwrap();
    let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
    let name = format!("pr-kp-{}", std::process::id());
    let d = Dir(std::env::temp_dir().join(name));
    d.ok(&["init", &link, "--yes"], &[A, "saved"]);

    // A script that knows nothing of the question: as before.
    let text = d.ok(&["passwd"], &[A, A, B]);
    assert!(text.contains("Master password changed."), "{text}");
    assert!(!text.contains("Emergency Kit"), "{text}");
    assert!(!d.ok(&["status"], &[]).contains(DUE));
    assert!(
        d.ok(&["rotate", "status"], &[B])
            .contains("No key rotation is open")
    );

    // "yes": the new keys and their kit follow in the same run.
    let text = d.ok(&["passwd"], &[B, B, A, "yes", "yes", "yes"]);
    assert!(text.contains("PassReach Emergency Kit"), "{text}");
    assert!(text.contains("Key rotation finished."), "{text}");
    assert!(!text.contains(DUE), "{text}");
    let text = d.ok(&["ls"], &[A]);
    assert!(!text.contains(DUE), "{text}");

    // The input ends after "yes": the password is changed, and every start
    // says what is missing until the keys are renewed.
    let (_, text) = d.run(&["passwd"], &[A, A, B, "yes"]);
    assert!(text.contains("Master password changed."), "{text}");
    assert!(text.contains(DUE), "{text}");
    assert!(d.ok(&["ls"], &[B]).contains(DUE));
    d.ok(&["rotate", "--yes"], &[B, B]);
    let text = d.ok(&["ls"], &[B]);
    assert!(!text.contains(DUE), "{text}");
}
