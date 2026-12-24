// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `passreachd` checks the signature of every commit itself: of one that is
//! pushed, and of one it kept aside until its chain entries came
//! (`spec/protocol.md` §6.7, §6.9). The contract suite cannot see this, it
//! signs with placeholders.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test"
)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use pr_account::{Composite, DeviceKeys, NewAccount, NewAccountInput, Password, new_account};
use pr_crypto::KdfParams;
use pr_format::{
    CommitPushRequest, CreateAccountRequest, RestoreUploadRequest, Secret, SignedChainEntry,
    VaultGenesis, VaultHead, VaultHeads,
};
use pr_sync::native::HyperHttp;
use pr_sync::{Api, SyncError};
use pr_vault::{Author, BuiltCommit, Changes, VaultState, build_commit};

const T: u64 = 1_700_000_000;

struct Server {
    dir: PathBuf,
    child: Child,
    api: Api,
    acct: NewAccount,
    personal: VaultState,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A commit without records on `state`, by the first device, which says it
/// has seen the chain up to `chain_seq`.
fn commit(acct: &NewAccount, state: &VaultState, chain_seq: u64) -> BuiltCommit {
    let author = Author {
        account_id: acct.account_id,
        device_id: acct.device.device_id,
        chain_seq,
        key: &acct.device.sig,
    };
    let changes = Changes {
        records: Vec::new(),
        purged: Vec::new(),
        epoch: 0,
        time: T,
        author: &author,
    };
    build_commit(state, changes).unwrap()
}

fn head(state: &VaultState) -> VaultHead {
    let h = state.head().unwrap();
    VaultHead {
        counter: h.counter,
        commit_hash: h.commit_hash,
    }
}

impl Server {
    /// A daemon with one account whose first device is signed in.
    async fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pr-commit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_passreachd"))
            .arg("--data")
            .arg(&dir)
            .args(["--port", &port.to_string(), "--new-invite"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (mut id, mut invite) = (None, None);
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        while id.is_none() || invite.is_none() {
            let line = lines.next().expect("invite printed").unwrap();
            let hex = |p: &str| pr_mock_server::util::unhex(line.strip_prefix(p)?.trim());
            id = id.or_else(|| hex("server_id"));
            invite = invite.or_else(|| hex("invite"));
        }
        std::thread::spawn(move || lines.for_each(drop));
        let base = format!("http://127.0.0.1:{port}");
        let id = id.unwrap().try_into().unwrap();
        let api = Api::new(&base, Arc::new(HyperHttp::new()), id);
        while api.server_info().await.is_err() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let acct = new_account(NewAccountInput {
            device: DeviceKeys::generate().unwrap(),
            device_name: "laptop".to_owned(),
            platform: "test".to_owned(),
            password: &Password::new("correct horse battery staple"),
            kdf: KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, KdfParams::P).unwrap(),
            time: T,
        })
        .unwrap();
        let genesis = |vault| commit(&acct, &VaultState::empty(vault), 0);
        let account_vault = genesis(acct.account_vault_id);
        let personal = genesis(acct.personal_vault_id);
        let vault = |b: &BuiltCommit| VaultGenesis {
            commit: b.commit.clone(),
            records: Vec::new(),
        };
        let req = CreateAccountRequest {
            invite_token: Secret::new(invite.unwrap().try_into().unwrap()),
            genesis_entry: acct.genesis.clone(),
            pw_envelope: acct.pw_envelope.clone(),
            key_envelope: acct.key_envelope.clone(),
            k_auth: Secret::new(*acct.k_auth.as_bytes()),
            account_vault: vault(&account_vault),
            personal_vault: vault(&personal),
        };
        api.create_account(&req).await.unwrap();
        api.login_device(&id, &acct.device).await.unwrap();
        Server {
            dir,
            child,
            api,
            acct,
            personal: personal.state,
        }
    }

    /// Pushes `c`, with one bit of its signature turned if `bad`.
    async fn push(&self, c: &BuiltCommit, bad: bool) -> Result<u64, SyncError> {
        let mut commit = c.commit.clone();
        if bad {
            commit.signature.0[100] ^= 1;
        }
        let req = CommitPushRequest {
            commit,
            records: Vec::new(),
        };
        let vault = &self.acct.personal_vault_id;
        Ok(self.api.push(vault, &req).await?.head.counter)
    }

    async fn counter(&self) -> u64 {
        let page = self.api.commits(&self.acct.personal_vault_id, None);
        page.await.unwrap().head.counter
    }
}

fn code<T: core::fmt::Debug>(r: Result<T, SyncError>) -> String {
    match r {
        Err(SyncError::Api { code, .. }) => code,
        r => panic!("not refused: {r:?}"),
    }
}

#[tokio::test]
async fn a_pushed_commit_with_a_wrong_signature_is_refused() {
    let s = Server::start("push").await;
    let c = commit(&s.acct, &s.personal, 0);
    assert_eq!(code(s.push(&c, true).await), "BadSignature");
    assert_eq!(s.counter().await, 0);
    assert_eq!(s.push(&c, false).await, Ok(1));
}

/// A commit ahead of the server's chain cannot be checked when it arrives.
/// It is checked when the entries come that name it, and one with a wrong
/// signature does not stand in the way of the right one: they have the same
/// hash, and a lost removal must come back (`spec/protocol.md` §6.9).
#[tokio::test]
async fn a_kept_commit_with_a_wrong_signature_never_counts() {
    let s = Server::start("kept").await;
    let (acct, signer) = (&s.acct, s.acct.device.signer());
    let phone = DeviceKeys::generate().unwrap();
    let cert = phone.cert("phone", "test").unwrap();
    let (add, chain) = pr_account::device_add(&acct.state, signer, cert, T, &Composite).unwrap();
    let c = commit(acct, &s.personal, 1);
    let account_vault = commit(acct, &VaultState::empty(acct.account_vault_id), 0);
    let heads = BTreeMap::from([
        (acct.account_vault_id, head(&account_vault.state)),
        (acct.personal_vault_id, head(&c.state)),
    ]);
    let (id, heads) = (phone.device_id, VaultHeads(heads));
    let (revoke, _) = pr_account::device_revoke(&chain, signer, id, heads, T, &Composite).unwrap();
    let upload = async |entries: &[SignedChainEntry]| {
        let req = RestoreUploadRequest {
            entries: entries.to_vec(),
            pw_envelope: None,
            key_envelope: None,
            recovery_envelope: None,
        };
        s.api.restore_upload(&req).await
    };
    let lost = [add, revoke];
    assert_eq!(code(s.push(&c, true).await), "Restoring");
    assert_eq!(code(upload(&lost).await), "Restoring");
    assert_eq!(s.counter().await, 0);
    assert_eq!(code(s.push(&c, false).await), "Restoring");
    assert_eq!(upload(&lost).await, Ok(2));
    assert_eq!(s.counter().await, 1);
}
