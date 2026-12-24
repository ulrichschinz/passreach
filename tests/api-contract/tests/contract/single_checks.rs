// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Server checks that a second one usually covers: each request here breaks
//! one rule only, so that a test fails if just this check is missing.

use http::Method;
use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::domain::{Ctx, Domain, Limits, Settings};
use pr_mock_server::error::ApiResult;
use pr_mock_server::util::{Rng, b64url, h};

use crate::fixtures::{
    Account, Ids, VaultModel, b, content_hash, hexs, key_env, login, rec_env, record, sig, u,
};
use crate::harness::{Cap, Client, Env, Resp};
use crate::rekey_restore::{head_seq, rekey_request};
use crate::require;
use crate::sample::vv;

/// A challenge belongs to the device that asked for it (protocol.md §10.1).
#[tokio::test]
async fn a_challenge_opens_a_session_for_its_own_device_only() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let d2 = acc.add_device(&client).await;
    let c = env.client();
    let ask = Value::map([(1, b(&acc.device))]);
    let answer = async |device: &[u8; 16]| {
        let ch = c.post_v("/v1/auth/challenge", &ask).await;
        let nonce = ch.ok("AuthChallengeResponse").get(1).cloned().unwrap();
        let req = Value::map([(1, b(device)), (2, nonce), (3, b(&sig(device)))]);
        c.post_v("/v1/auth/device", &req).await
    };
    answer(&d2).await.err("ChallengeExpired");
    answer(&acc.device).await.ok("AuthDeviceResponse");
}

/// The key envelope of a rotation is the one `identity_rotate` names. One of
/// the right account and epoch with other contents would lock every other
/// device and the kit out (api.md §2.6).
#[tokio::test]
async fn a_rekey_takes_only_the_key_envelope_its_entry_names() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let (good, _, _) = rekey_request(&acc, &[acc.device], Ids::new().key());
    let mut other = key_env(&acc.id, 1);
    if let Value::Array(fields) = &mut other {
        // The sealed part of the envelope of another epoch.
        fields[4] = key_env(&acc.id, 2).at(4).cloned().unwrap();
    }
    let mut bad = good.clone();
    if let Value::Map(fields) = &mut bad {
        fields[3].1 = other;
    }
    let path = "/v1/account/rekey";
    client.put_v(path, &bad).await.err("BadRequest");
    assert_eq!(head_seq(&client).await, 0);
    client.put_v(path, &good).await.ok_empty();
}

/// A rotation ends the recovery code: its envelope holds the old key, so the
/// server forgets envelope and login (protocol.md §8.1).
#[tokio::test]
async fn a_rotation_ends_the_recovery_login() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (mut acc, client) = Account::create(&env).await;
    let (rec, code) = (rec_env(&acc.id, 1), [5; 32]);
    let named = Value::map([(1, b(&h(&encode(&rec))))]);
    let set = acc.entry("recovery_set", named, Some(&acc.device));
    let req = Value::map([(1, rec.clone()), (2, set.clone()), (3, b(&code))]);
    client.put_v("/v1/account/recovery", &req).await.ok_empty();
    acc.chain.push(set);

    let nobody = env.client();
    let recover = async || {
        let ask = Value::map([(1, b(&acc.id))]);
        let ch = nobody.post_v("/v1/auth/identity-challenge", &ask).await;
        let nonce = ch.ok("AuthChallengeResponse").get(1).cloned().unwrap();
        let fields = [(1, b(&acc.id)), (2, nonce), (3, b(&sig(b"ik")))];
        let req = Value::map(fields.into_iter().chain([(4, b(&code))]));
        nobody.post_v("/v1/auth/identity", &req).await
    };
    let path = format!("/v1/account/bootstrap?account_id={}", hexs(&acc.id));
    let envelope = async || {
        let boot = nobody.get(&path).await.ok("BootstrapResponse");
        boot.get(5).cloned()
    };
    recover().await.ok("AuthEmergencyKitResponse");
    assert_eq!(envelope().await, Some(rec));
    let (rekey, _, _) = rekey_request(&acc, &[acc.device], Ids::new().key());
    client.put_v("/v1/account/rekey", &rekey).await.ok_empty();
    recover().await.err("BadCredentials");
    assert_eq!(envelope().await, Some(Value::Null));
}

/// In the restore phase a vault is created only if it is one the device has
/// stated, so one the server lost (protocol.md §6.9).
#[tokio::test]
async fn the_restore_phase_takes_only_vaults_the_server_lost() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let vault = || VaultModel::genesis(Ids::new().id(), acc.id, acc.device, Vec::new());
    let create = async |v: &VaultModel| {
        let records = Value::Array(Vec::new());
        let req = Value::map([
            (1, Value::text("shared")),
            (2, v.commits[0].clone()),
            (3, records),
        ]);
        client.post_v("/v1/vaults", &req).await
    };
    let (lost, new) = (vault(), vault());
    let backup = env.backup().await;
    create(&lost).await.ok_empty();
    env.restore_with_phase(backup).await;

    create(&lost).await.err("Restoring");
    let head = |hash: [u8; 32]| Value::Array(vec![u(0), b(&hash)]);
    let state = Value::map([
        (1, head(content_hash(&acc.chain[0]))),
        (2, Value::Map(vec![(b(&lost.id), head(lost.hash))])),
    ]);
    let path = "/v1/account/reconcile";
    client.post_v(path, &state).await.ok("ReconcileResponse");
    create(&new).await.err("Restoring");
    create(&lost).await.ok_empty();
    let account = client.get("/v1/account").await.ok("AccountResponse");
    let vaults = account.get(3).and_then(Value::as_array).unwrap();
    assert_eq!(vaults.len(), 3);
}

/// An account on a server that lost the entry of its third device, the
/// commits by it and the removal of the second one, which names the first of
/// these commits (protocol.md §6.9, ADR 0797).
struct Behind {
    acc: Account,
    client: Client,
    lost: Value,
}

async fn behind(env: &Env) -> Behind {
    let (mut acc, client) = Account::create(env).await;
    let me = acc.device;
    let d2 = acc.add_device(&client).await;
    let backup = env.backup().await;
    let d3 = acc.add_device(&client).await;
    (acc.personal.device, acc.personal.chain_seq) = (d3, 2);
    acc.personal.push_new_items(&client, 1, 1).await;
    let payload = Value::map([(1, b(&d2)), (2, acc.vault_heads())]);
    let removal = acc.entry("device_revoke", payload, Some(&me));
    acc.personal.push_new_items(&client, 1, 2).await;
    env.restore(backup).await;
    let client = env.client().with_token(&login(env, &me).await);
    let entries = vec![acc.chain[2].clone(), removal];
    let lost = Value::map([(1, Value::Array(entries))]);
    Behind { acc, client, lost }
}

impl Behind {
    async fn push(&self, commit: &Value, records: &[Value]) -> Resp {
        let path = format!("/v1/vaults/{}/commits", hexs(&self.acc.personal.id));
        let body = VaultModel::push_body(commit, records);
        self.client.post_v(&path, &body).await
    }
    /// Commit `n` of the personal vault as it was.
    async fn upload(&self, n: usize) -> Resp {
        let p = &self.acc.personal;
        self.push(&p.commits[n], &p.records[n]).await
    }
    /// The personal vault after commit 0, for another commit 1.
    fn before(&self) -> VaultModel {
        let mut v = self.acc.personal.clone();
        v.commits.truncate(1);
        (v.counter, v.hash) = (0, content_hash(&v.commits[0]));
        v.state.clear();
        v
    }
    async fn restore(&self) -> Resp {
        let path = "/v1/account/restore";
        self.client.post_v(path, &self.lost).await
    }
}

/// What is kept is one line of commits: a commit with the next number but
/// another parent is not kept, and does not disturb the ones that are.
#[tokio::test]
async fn a_commit_on_another_parent_is_not_kept() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = behind(&env).await;
    s.upload(1).await.err("Restoring");
    let mut fork = s.before();
    let item = |n: u8, rev| record(&fork.id, &[n; 16], rev, None, 0, n);
    let (one, two) = (vec![item(7, 1)], vec![item(8, 1)]);
    let first = fork.next(&one, &[]);
    fork.apply(first, one);
    s.push(&fork.next(&two, &[]), &two).await.err("HeadMoved");
    s.upload(2).await.err("Restoring");
    s.restore().await.ok("ChainAppendResponse");
}

/// A device that kept another branch of the vault does not keep the lost
/// removal out: the branch that comes later replaces it.
#[tokio::test]
async fn a_new_branch_replaces_the_kept_one() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = behind(&env).await;
    let fork = s.before();
    let other = [record(&fork.id, &[7; 16], 1, None, 0, 7)];
    let branch = fork.next(&other, &[]);
    s.push(&branch, &other).await.err("Restoring");
    s.upload(1).await.err("Restoring");
    s.restore().await.ok("ChainAppendResponse");
    s.upload(2).await.ok("CommitPushResponse");
}

fn body(r: ApiResult<pr_mock_server::domain::Done>) -> Value {
    r.expect("accepted").body
}

/// Nothing of a deleted account lets a device in, also not the entries the
/// server kept of a refused upload. Only `passreach-admin` deletes accounts,
/// so this runs on the server's state itself.
#[test]
fn a_deleted_account_leaves_no_kept_entries() {
    let settings = Settings {
        limits: Limits::default(),
        quota_bytes: 1 << 30,
        pairing_per_hour: 10,
    };
    let mut d = Domain::new(settings, Rng::from_entropy());
    let ctx = Ctx {
        now: 1_765_000_000,
        source: None,
    };
    let mut acc = Account::build();
    let create = acc.create_request(&d.add_invite(None, None));
    body(d.create_account(&create, &encode(&create), &ctx));
    // A recovery entry is refused without a token, the device before it kept.
    let (d2, d3) = ([2; 16], [3; 16]);
    let cert = |id| crate::fixtures::cert(id, "x");
    acc.chain
        .push(acc.entry("device_add", cert(&d2), Some(&acc.device)));
    let recovery = acc.entry("device_add_recovery", cert(&d3), None);
    let lost = Value::map([(1, Value::Array(vec![acc.chain[1].clone(), recovery]))]);
    let refused = d.restore(None, &lost, &ctx).map(|r| r.body);
    assert_eq!(refused.unwrap_err().code, "Forbidden");
    let prove = |d: &mut Domain| {
        let ask = Value::map([(1, b(&acc.id))]);
        let nonce = body(d.auth_identity_challenge(&ask, &ctx)).get(1).cloned();
        let req = Value::map([(1, b(&d2)), (2, nonce.unwrap()), (3, b(&sig(&d2)))]);
        d.auth_device(&req, &ctx).map(|r| r.body)
    };
    let token = prove(&mut d).expect("a device of the kept entries");
    let token = token.get(1).and_then(Value::as_bytes).unwrap().to_vec();
    d.delete_account(&acc.id).unwrap();
    assert_eq!(prove(&mut d).unwrap_err().code, "BadSignature");
    let header = format!("PassReach {}", b64url(&token));
    assert!(d.authenticate(Some(&header), &ctx).is_err());
}

/// Every login step has the limit per key and source, not only the first
/// one: each of them can be used to guess (api.md §1.6).
#[tokio::test]
async fn every_login_step_is_limited_per_key_and_source() {
    let env = Env::start().await;
    require!(env, Cap::Control);
    env.control_raw("/mock/rate-limits?on=1&pair=2&xff=1").await;
    env.freeze_clock().await;
    let c = env.client();
    for (path, structure) in [
        ("/v1/auth/challenge", "AuthChallengeRequest"),
        ("/v1/auth/device", "AuthDeviceRequest"),
        ("/v1/auth/emergency-kit", "AuthEmergencyKitRequest"),
        (
            "/v1/auth/identity-challenge",
            "AuthIdentityChallengeRequest",
        ),
        ("/v1/auth/identity", "AuthIdentityRequest"),
    ] {
        // A key of its own for each step, so that no step uses up another's.
        let body = |key: [u8; 16]| {
            let Value::Map(mut fields) = vv(structure, "basic") else {
                panic!("{structure} is a map");
            };
            assert_eq!(fields[0].0, u(1), "the id comes first");
            fields[0].1 = b(&key);
            encode(&Value::Map(fields))
        };
        let (key, other) = (Ids::new().id(), Ids::new().id());
        let send = async |key, source: &str| {
            let from = [("x-forwarded-for", source.to_owned())];
            c.send(Method::POST, path, Some(&body(key)), &from)
                .await
                .unwrap()
        };
        for _ in 0..2 {
            assert_ne!(send(key, "10.0.0.1").await.status, 429, "{path}");
        }
        send(key, "10.0.0.1").await.err("RateLimited");
        assert_ne!(send(other, "10.0.0.1").await.status, 429, "{path}");
        assert_ne!(send(key, "10.0.0.2").await.status, 429, "{path}");
    }
}
