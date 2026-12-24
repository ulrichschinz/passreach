// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Records `fixture/server.bin` with the real client on the in-process
//! server: an account with two devices, a recovery code, synced items and an
//! open pairing, and another account with its own items, a revoked device and
//! an open pairing; then, from that state on, the requests of a push, an
//! attachment, a pairing, a password change, a key rotation and both
//! recovery logins. Also writes one seed per recorded request and a few
//! sequences; those with tokens that must not work (`keep-*`) stay in the
//! committed corpus when it is minimised. Usage: fixture FILE CORPUS_DIR

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "fixture writer, not shipped"
)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use pr_client::real::{RealClient, invite_link};
use pr_client::{AccessProof, Client, SecretBytes, SecretString, WasUnlocked};
use pr_client_fuzz::{BASE, CheapPlatform, Direct, PASSWORD, RealSigner, device, login};
use pr_mock_server::cbor::{Value, decode, encode};
use pr_mock_server::parse::Entry;
use pr_mock_server::routes::ENDPOINTS;
use pr_mock_server::util::{h, unb64url, unix_now};
use pr_mock_server::{Config, InProcess, ResponseSigner};
use pr_server::verify::RealVerifier;
use pr_server_fuzz::oracle::{State, Table};
use pr_server_fuzz::{Fixture, Recorded, Req, Session, fixture, ids, run, send, server};
use pr_store::MemoryStore;

fn client(http: &Arc<Direct>) -> Arc<RealClient> {
    Arc::new(RealClient::with_storage(
        http.clone(),
        Arc::new(MemoryStore::new()),
        Arc::new(CheapPlatform::default()),
    ))
}

fn proof() -> AccessProof {
    AccessProof::Password(PASSWORD.into())
}

async fn pair(a: &Arc<RealClient>, http: &Arc<Direct>, name: &str) -> Arc<RealClient> {
    let offer = a.devices().start_pairing().await.unwrap();
    let b = client(http);
    let info = pr_client::DeviceInfo {
        name: name.to_owned(),
        ..device()
    };
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), info)
        .await
        .unwrap();
    // Two threads: the client waits between two polls with a blocking sleep.
    let (a2, b2) = (a.clone(), b.clone());
    let joined =
        tokio::spawn(async move { b2.onboarding().confirm_pairing(session.id, true).await });
    let added =
        tokio::spawn(async move { a2.devices().confirm_pairing(offer.id, true, proof()).await });
    added.await.unwrap().unwrap();
    joined.await.unwrap().unwrap();
    b
}

/// The session token of the last request that carried one.
fn last_token(http: &Direct) -> Vec<u8> {
    let sent = http.sent.lock().unwrap();
    let auth = sent
        .iter()
        .rev()
        .flat_map(|r| &r.headers)
        .find(|(k, _)| k == "authorization")
        .unwrap();
    unb64url(auth.1.strip_prefix("PassReach ").unwrap()).unwrap()
}

/// All other devices stay.
async fn stay(a: &RealClient, removing: pr_client::DeviceId) -> pr_client::StayChoice {
    let preview = a.devices().stay_preview(Some(removing)).await.unwrap();
    pr_client::StayChoice {
        head_seq: preview.head_seq,
        remaining: preview.devices.into_iter().map(|d| d.device.id).collect(),
    }
}

/// The other account: its first device's session and the one of a device it
/// has revoked.
async fn other_account(server: &InProcess, http: &Arc<Direct>) -> (Vec<u8>, Vec<u8>) {
    let link = invite_link(BASE, &server.server_id(), &server.add_invite(None));
    let a = client(http);
    a.onboarding()
        .create_account(&link, SecretString::from(PASSWORD), device())
        .await
        .unwrap();
    a.vault().create(login("Shop", "eve", "q1")).await.unwrap();
    a.sync().now().await.unwrap();
    let lost = pair(&a, http, "lost").await;
    lost.sync().now().await.unwrap();
    let revoked = last_token(http);
    // Not locked first: that would log it out, and its session is to stay.
    let devices = a.devices().list().await.unwrap();
    let id = devices.into_iter().find(|d| d.name == "lost").unwrap().id;
    a.devices()
        .revoke(id.clone(), WasUnlocked::Yes, stay(&a, id).await, proof())
        .await
        .unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    a.devices().start_pairing().await.unwrap();
    a.sync().now().await.unwrap();
    (last_token(http), revoked)
}

/// The requests of a login with the recovery code from before the snapshot,
/// on a server of its own: the main recording replaces the code first.
async fn old_code_login(
    config: Config,
    snapshot: &[u8],
    kit: SecretString,
    code: SecretString,
) -> Vec<Recorded> {
    let server = InProcess::new(Config {
        initial_snapshot: Some(snapshot.to_vec()),
        ..config
    });
    let http = Arc::new(Direct {
        server: Arc::new(server.unwrap()),
        sent: Mutex::default(),
    });
    let nd = pr_client::NewDevice {
        kit,
        device: device(),
    };
    client(&http)
        .onboarding()
        .login_with_recovery_code(Some(nd), code, SecretString::from("another password"))
        .await
        .unwrap();
    let mut requests = recorded(&http);
    requests.retain(|r| r.target.starts_with("/v1/auth/identity"));
    assert_eq!(requests.len(), 2);
    requests
}

fn recorded(http: &Direct) -> Vec<Recorded> {
    let sent = http.sent.lock().unwrap();
    sent.iter()
        .map(|r| Recorded {
            method: r.method.to_owned(),
            target: r.url.strip_prefix(BASE).unwrap().to_owned(),
            body: r.body.clone(),
        })
        .collect()
}

async fn record() -> Fixture {
    let signer = RealSigner::generate();
    let server_id = signer.server_id();
    let now = unix_now();
    let config = || Config {
        signer: Some(signer.clone()),
        client_verifier: Some(Arc::new(RealVerifier { server_id })),
        ..Config::default()
    };
    let server = Arc::new(InProcess::new(config()).unwrap());
    let link = invite_link(BASE, &server_id, &server.add_invite(None));
    let http = Arc::new(Direct {
        server: server.clone(),
        sent: Mutex::default(),
    });
    let (other, revoked) = other_account(&server, &http).await;
    let a = client(&http);
    let kit = a
        .onboarding()
        .create_account(&link, SecretString::from(PASSWORD), device())
        .await
        .unwrap();
    let mail = a.vault().create(login("Mail", "ann", "p1")).await.unwrap();
    a.sync().now().await.unwrap();
    let b = pair(&a, &http, "second").await;
    b.sync().now().await.unwrap();
    let token_b = last_token(&http);
    let old_code = a.account().create_recovery_code(proof()).await.unwrap();
    a.devices().start_pairing().await.unwrap();
    a.sync().now().await.unwrap();
    let token_a = last_token(&http);
    server.add_invite(Some([0x77; 32]));

    // The state, with an enroll token of a recovery login for each account
    // and with an expired session.
    let state = State::read(server.snapshot(), now);
    let first = state.principal(&token_a).unwrap();
    let first_device = first.device.unwrap();
    let (enroll, other_enroll, expired) = (vec![0x99; 32], vec![0x9a; 32], vec![0x9b; 32]);
    let other_id = state.principal(&other).unwrap().account;
    assert_ne!(other_id, first.account);
    let revoked_session = state
        .table(Table::Sessions)
        .iter()
        .find(|s| s.at(0).unwrap().as_bytes() == Some(&h(&revoked)[..]));
    assert!(revoked_session.is_some() && state.principal(&revoked).is_none());
    let mut v = decode(&state.bytes).unwrap();
    if let Value::Array(root) = &mut v {
        root[9] = Value::Array(
            [(&enroll, &first.account), (&other_enroll, &other_id)]
                .map(|(token, account)| {
                    Value::Array(vec![
                        Value::bytes(&h(token)),
                        Value::bytes(account),
                        Value::Uint(now + 600),
                    ])
                })
                .to_vec(),
        );
        if let Value::Array(sessions) = &mut root[5] {
            sessions.push(Value::Array(vec![
                Value::bytes(&h(&expired)),
                Value::bytes(&first.account),
                Value::bytes(&first_device),
                Value::Uint(now - 1),
            ]));
        }
    }
    let snapshot = encode(&v);
    let identity = old_code_login(config(), &snapshot, kit.link.clone(), old_code).await;
    http.sent.lock().unwrap().clear();

    let change = login("Mail", "ann", "p2");
    a.vault()
        .update(mail.summary.id.clone(), mail.revision, change)
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    a.vault()
        .add_attachment(mail.summary.id, "a.txt", SecretBytes::from(vec![1; 100]))
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    let d = client(&http);
    d.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PASSWORD), device())
        .await
        .unwrap();
    a.sync().now().await.unwrap();
    let c = pair(&a, &http, "lost").await;
    c.lock().await.unwrap();
    let devices = a.devices().list().await.unwrap();
    let lost = devices.into_iter().find(|d| d.name == "lost").unwrap();
    a.devices()
        .revoke(
            lost.id.clone(),
            WasUnlocked::Yes,
            stay(&a, lost.id).await,
            proof(),
        )
        .await
        .unwrap();
    a.account().confirm_rotation_kit().await.unwrap();
    b.sync().now().await.unwrap();
    let code = a.account().create_recovery_code(proof()).await.unwrap();
    let e = client(&http);
    let nd = pr_client::NewDevice {
        kit: kit.link,
        device: device(),
    };
    e.onboarding()
        .login_with_recovery_code(Some(nd), code, SecretString::from("another password"))
        .await
        .unwrap();

    let mut requests = recorded(&http);
    // Logins that need nothing but a signature: with the old recovery code,
    // and of the first device.
    requests.extend(identity);
    let login = requests
        .iter()
        .find(|r| r.target == "/v1/auth/device")
        .and_then(|r| decode(&r.body).ok())
        .unwrap();
    let device = Value::bytes(&first_device);
    for (target, body) in [
        ("/v1/auth/challenge", vec![(1, device.clone())]),
        (
            "/v1/auth/device",
            vec![
                (1, device),
                (2, login.get(2).unwrap().clone()),
                (3, login.get(3).unwrap().clone()),
            ],
        ),
    ] {
        requests.push(Recorded {
            method: "POST".to_owned(),
            target: target.to_owned(),
            body: encode(&Value::map(body)),
        });
    }
    // The heads of the first account in the snapshot (ADR 0765).
    let account = state
        .table(Table::Accounts)
        .iter()
        .find(|a| a.at(0).unwrap().as_bytes() == Some(&first.account[..]))
        .unwrap();
    let last = account.at(1).unwrap().as_array().unwrap().last().unwrap();
    let last = Entry::parse(last).unwrap();
    let head = |n: Value, hash: &[u8]| Value::Array(vec![n, Value::bytes(hash)]);
    let vaults = state
        .table(Table::Vaults)
        .iter()
        .filter(|v| v.at(1).unwrap().as_bytes() == Some(&first.account[..]))
        .map(|v| {
            let c = v.at(3).unwrap().as_array().unwrap().last().unwrap();
            let hash = c.at(1).unwrap().as_bytes().unwrap();
            (
                v.at(0).unwrap().clone(),
                head(c.at(0).unwrap().clone(), hash),
            )
        })
        .collect();
    let mut heads = vec![
        (1, head(Value::Uint(last.seq), &last.hash)),
        (2, Value::Map(vaults)),
    ];
    let reconcile = |heads: &[(u64, Value)]| Recorded {
        method: "POST".to_owned(),
        target: "/v1/account/reconcile".to_owned(),
        body: encode(&Value::map(heads.to_vec())),
    };
    requests.push(reconcile(&heads));
    // What the client does not ask for (yet).
    let id = |prefix: &str| {
        requests
            .iter()
            .find_map(|r| r.target.strip_prefix(prefix))
            .and_then(|t| t.get(..32))
            .unwrap()
            .to_owned()
    };
    let (vault, blob) = (id("/v1/vaults/"), id("/v1/blobs/"));
    for target in [
        "/v1/health".to_owned(),
        "/v1/audit".to_owned(),
        "/v1/events".to_owned(),
        format!("/v1/vaults/{vault}/snapshot"),
        format!("/v1/blobs/{blob}"),
    ] {
        requests.push(Recorded {
            method: "GET".to_owned(),
            target,
            body: Vec::new(),
        });
    }
    // The same heads end the phase without the second device (SCR-20). Last,
    // so that the requests before it keep their numbers in the corpus.
    let second = state.principal(&token_b).unwrap().device.unwrap();
    heads.push((3, Value::Array(vec![Value::bytes(&second)])));
    requests.push(reconcile(&heads));
    Fixture {
        now,
        server_id,
        tokens: vec![
            token_a,
            token_b,
            enroll,
            other,
            revoked,
            expired,
            other_enroll,
        ],
        snapshot,
        requests,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [file, corpus] = args.as_slice() else {
        panic!("usage: fixture FILE CORPUS_DIR");
    };
    if !args.is_empty() && std::env::var_os("SEEDS_ONLY").is_none() {
        let mut f = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(record());
        // One of each kind of request is enough, except for the changes.
        let mut seen = std::collections::BTreeSet::new();
        f.requests
            .retain(|r| r.method != "GET" || seen.insert(r.target.clone()));
        assert!(f.requests.len() < 256);
        assert_eq!(Fixture::decode(&f.encode()), f);
        std::fs::write(file, f.encode()).unwrap();
        for r in &f.requests {
            println!("{} {} ({} bytes)", r.method, r.target, r.body.len());
        }
        println!("{file} written; build again and run with SEEDS_ONLY=1 for the corpus");
        return;
    }
    // Seeds: every recorded request by itself, then runs of twelve.
    let n = u8::try_from(fixture().requests.len()).unwrap();
    let one = |i: u8| {
        let target = |i: usize| fixture().requests[i].target.as_str();
        let token = match (target(usize::from(i)), i.checked_sub(1)) {
            // The second device logs out, so that the first one can go on.
            ("/v1/auth/logout", _) => 2,
            // The enroll token a recovery login has just got.
            ("/v1/account/chain", Some(before))
                if matches!(
                    target(usize::from(before)),
                    "/v1/auth/emergency-kit" | "/v1/auth/identity"
                ) =>
            {
                4
            }
            _ => 0,
        };
        [1, i, token]
    };
    for (target, flags) in [
        ("open_api", 0),
        ("auth_api", 0),
        ("auth_api", 2),
        ("snapshot", 0),
    ] {
        let dir = Path::new(corpus).join(target);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..n {
            let seed = [&[flags][..], &one(i)].concat();
            std::fs::write(dir.join(format!("seed-{flags}-{i}")), seed).unwrap();
        }
        for start in (0..n).step_by(6) {
            let mut seed = vec![flags];
            for i in start..n.min(start.saturating_add(12)) {
                seed.extend(one(i));
            }
            std::fs::write(dir.join(format!("seed-{flags}-run-{start}")), seed).unwrap();
        }
    }
    // Every request with tokens that must not work for it: the enroll token,
    // then those from 64 on (see `Req::read`).
    for token in [3, 64, 65, 66, 67] {
        for start in (0..n).step_by(12) {
            let mut seed = vec![0];
            for i in start..n.min(start.saturating_add(12)) {
                seed.extend([1, i, token]);
            }
            let name = format!("keep-token-{token}-{start}");
            std::fs::write(Path::new(corpus).join("auth_api").join(name), seed).unwrap();
        }
    }
    // Every recorded login by itself, without a token.
    for (i, pair) in fixture().requests.windows(2).enumerate() {
        if pair[0].target.ends_with("challenge") || pair[1].target == "/v1/auth/emergency-kit" {
            let i = u8::try_from(i).unwrap();
            let seed = [0, 1, i, 7, 1, i + 1, 7];
            let name = format!("keep-login-{i}");
            std::fs::write(Path::new(corpus).join("open_api").join(name), seed).unwrap();
            // And with one bit of one field changed (see `mutate`): the
            // secret, the signature, the nonce or the account.
            let Value::Map(fields) = decode(&pair[1].body).unwrap() else {
                unreachable!()
            };
            for field in 0..u8::try_from(fields.len()).unwrap() {
                let edit = [5, i + 1, 1 | field << 1, 0, 0, 0, 9, 2, 1, 7];
                let seed = [&[0, 1, i, 7][..], &edit].concat();
                let name = format!("keep-login-{i}-field-{field}");
                for target in ["open_api", "auth_api"] {
                    std::fs::write(Path::new(corpus).join(target).join(&name), &seed).unwrap();
                }
            }
        }
    }
    // Every id at every endpoint that takes one in its path, for a session of
    // each account.
    let mut requests = Vec::new();
    for (e, endpoint) in ENDPOINTS.iter().enumerate() {
        let places = endpoint.pattern.matches('*').count();
        if places == 0 || !endpoint.auth.is_token() {
            continue;
        }
        for id in 0..u8::try_from(ids().len()).unwrap() {
            for token in [0, 64] {
                let mut r = vec![0, u8::try_from(e).unwrap(), 4, id];
                // The other places hold 0; no query, no body.
                r.extend([1, 0].repeat(places - 1));
                r.extend(vec![0; endpoint.params.len() + 2]);
                r.push(token);
                requests.push(r);
            }
        }
    }
    for (i, run) in requests.chunks(12).enumerate() {
        let seed = [&[0][..], &run.concat()].concat();
        let name = format!("keep-id-{i}");
        std::fs::write(Path::new(corpus).join("auth_api").join(name), seed).unwrap();
    }
    // A login verifier with the envelope it belongs to, and with another one:
    // what a device of another branch sends (SCR-23).
    let place = |e: &pr_mock_server::routes::Endpoint| e.pattern == "/v1/account/verifiers";
    let verifiers = u8::try_from(ENDPOINTS.iter().position(place).unwrap()).unwrap();
    let state = State::read(fixture().snapshot.clone(), fixture().now);
    let owner = state.principal(&fixture().tokens[0]).unwrap().account;
    let mut accounts = state.table(Table::Accounts).iter();
    let own = accounts.find(|a| a.at(0).unwrap().as_bytes() == Some(&owner[..]));
    let current = h(&encode(own.unwrap().at(2).unwrap()));
    for (name, envelope) in [("fits", current), ("late", [7; 32])] {
        let body = Value::map([(1, Value::bytes(&[9; 32])), (3, Value::bytes(&envelope))]);
        let body = encode(&body);
        let len = u16::try_from(body.len()).unwrap();
        let seed = [&[0, 0, verifiers][..], &len.to_be_bytes(), &body, &[0]].concat();
        let name = format!("keep-verifier-{name}");
        std::fs::write(Path::new(corpus).join("auth_api").join(name), seed).unwrap();
    }
    // The recorded hand-over at every id: a mailbox takes one only after a
    // hello, which anybody may leave.
    let place = |end: &str| {
        let is = |r: &Recorded| r.target.starts_with("/v1/pairing/") && r.target.ends_with(end);
        u8::try_from(fixture().requests.iter().position(is).unwrap()).unwrap()
    };
    let (hello, payload) = (place("/hello"), place("/payload"));
    let all: Vec<u8> = (0..u8::try_from(ids().len()).unwrap()).collect();
    for (i, some) in all.chunks(6).enumerate() {
        let mut seed = vec![0];
        for id in some {
            seed.extend([17, hello, 4, *id, 7, 17, payload, 4, *id, 0]);
        }
        let name = format!("keep-mailbox-{i}");
        std::fs::write(Path::new(corpus).join("auth_api").join(name), seed).unwrap();
    }
    // Every request in the restore phase, then after the second device has
    // reported and the first one has ended it.
    let is = |r: &Recorded| r.target == "/v1/account/reconcile";
    let reconcile = u8::try_from(fixture().requests.iter().position(is).unwrap()).unwrap();
    for i in 0..n {
        let ended = [4, 1, reconcile, 1, 1, n - 1, 0];
        for (name, start) in [("phase", &ended[..1]), ("ended", &ended[..])] {
            // With the request before it: a chain entry needs the token of
            // the login it was recorded after.
            let before = i.checked_sub(1).map(one).unwrap_or_default();
            let seed = [start, &before, &one(i)].concat();
            let name = format!("keep-{name}-{i}");
            std::fs::write(Path::new(corpus).join("auth_api").join(name), seed).unwrap();
        }
    }
    // How far the honest requests get: the seeds are worth something only if
    // many succeed.
    let s = server(&fixture().snapshot, false, false).unwrap();
    run(async {
        let mut session = Session::new(false, false);
        for i in 0..n {
            let input = one(i);
            let r = Req::read(&mut pr_fuzz_support::Cursor(&input), &session);
            let status = send(&s, &mut session, &r, true).await;
            println!("{status} {} {}", r.method, r.target);
        }
    });
}
