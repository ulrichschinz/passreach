// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Builders for chain entries, commits, records and envelopes with
//! placeholder cryptography (correct sizes, hashes and links; signatures are
//! non-zero filler). Used where the spec vectors cannot serve: fresh ids per
//! test, many commits, and requests whose vault heads must be current.

use std::collections::BTreeMap;

use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::util::{Rng, h, sha512};

use crate::harness::{Client, Env};

pub type Id = [u8; 16];
pub type Hash = [u8; 32];

pub const T0: u64 = 1_765_000_000;

/// Placeholder signature: 4635 non-zero bytes derived from the content.
pub fn sig(content: &[u8]) -> Vec<u8> {
    let seed = sha512(content);
    let mut out = Vec::with_capacity(4635);
    while out.len() < 4635 {
        out.extend_from_slice(&seed);
    }
    out.truncate(4635);
    out[0] |= 1;
    out
}

/// A signature of zeros: the mock (and any verifier) rejects it.
pub fn zero_sig() -> Vec<u8> {
    vec![0; 4635]
}

pub fn filler(len: usize, tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut i = 0u32;
    while out.len() < len {
        let mut input = tag.to_vec();
        input.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(&sha512(&input));
        i += 1;
    }
    out.truncate(len);
    out
}

pub fn b(x: &[u8]) -> Value {
    Value::bytes(x)
}

pub fn t(x: &str) -> Value {
    Value::text(x)
}

pub fn u(x: u64) -> Value {
    Value::Uint(x)
}

/// Fresh random ids.
pub struct Ids(Rng);

impl Ids {
    pub fn new() -> Ids {
        Ids(Rng::from_entropy())
    }

    pub fn id(&mut self) -> Id {
        self.0.array()
    }

    pub fn key(&mut self) -> [u8; 32] {
        self.0.array()
    }
}

fn sealed_key(tag: &[u8]) -> Value {
    Value::Array(vec![
        b(&filler(32, tag)),
        b(&filler(24, tag)),
        b(&filler(48, tag)),
    ])
}

/// `PwEnvelope` of an account; `version` makes it distinct.
pub fn pw_env(account: &Id, version: u64) -> Value {
    let tag = [&account[..], &version.to_be_bytes()].concat();
    Value::Array(vec![
        u(0),
        t("pw-envelope"),
        b(account),
        Value::Array(vec![t("argon2id-v13"), u(131_072), u(3), u(1)]),
        b(&filler(32, &tag)),
        u(T0),
        u(version),
        sealed_key(&tag),
    ])
}

/// `KeyEnvelope` of an account for `epoch`.
pub fn key_env(account: &Id, epoch: u64) -> Value {
    let tag = [&account[..], b"key", &epoch.to_be_bytes()].concat();
    Value::Array(vec![
        u(0),
        t("key-envelope"),
        b(account),
        u(epoch),
        Value::Array(vec![
            b(&filler(32, &tag)),
            b(&filler(24, &tag)),
            b(&filler(183, &tag)),
        ]),
    ])
}

/// `RecoveryEnvelope` of an account.
pub fn rec_env(account: &Id, created: u64) -> Value {
    let tag = [&account[..], b"rec", &created.to_be_bytes()].concat();
    Value::Array(vec![
        u(0),
        t("recovery-envelope"),
        b(account),
        u(created),
        sealed_key(&tag),
    ])
}

/// `DeviceCert`.
pub fn cert(device: &Id, name: &str) -> Value {
    Value::map([
        (1, b(device)),
        (2, b(&filler(2689, &[&device[..], b"sig"].concat()))),
        (3, b(&filler(1665, &[&device[..], b"kem"].concat()))),
        (4, t(name)),
        (5, t("cli")),
    ])
}

/// `SealedTo` placeholder.
pub fn sealed_to(tag: &[u8]) -> Value {
    Value::Array(vec![b(&filler(1665, tag)), b(&filler(120, tag))])
}

/// Signs `content` with `n` placeholder signatures.
pub fn signed(content: Value, n: usize) -> Value {
    let embedded = Value::embed(content);
    let bytes = match &embedded {
        Value::Embedded { bytes, .. } => bytes.clone(),
        _ => Vec::new(),
    };
    Value::Array(vec![
        embedded,
        Value::Array(
            (0..n)
                .map(|i| b(&sig(&[&bytes[..], &[i as u8]].concat())))
                .collect(),
        ),
    ])
}

/// Replaces every signature of a signed entry or commit by zeros.
pub fn zero_signed(v: &Value) -> Value {
    let mut a = v.as_array().expect("signed object").to_vec();
    a[1] = match &a[1] {
        Value::Array(sigs) => Value::Array(sigs.iter().map(|_| b(&zero_sig())).collect()),
        _ => b(&zero_sig()),
    };
    Value::Array(a)
}

/// `H(embedded bytes)` of a signed entry or commit.
pub fn content_hash(signed: &Value) -> Hash {
    match signed.at(0) {
        Some(Value::Embedded { bytes, .. }) => h(bytes),
        _ => panic!("not a signed object"),
    }
}

/// The embedded content of a signed object.
pub fn content(signed: &Value) -> &Value {
    match signed.at(0) {
        Some(Value::Embedded { inner, .. }) => inner,
        _ => panic!("not a signed object"),
    }
}

/// A `Record` with a 512-byte padded body (`pad_kib` × 16 KiB if non-zero).
pub fn record(vault: &Id, item: &Id, rev: u64, base: Option<u64>, kind: u64, tag: u8) -> Value {
    record_sized(vault, item, rev, base, kind, tag, 512)
}

pub fn record_sized(
    vault: &Id,
    item: &Id,
    rev: u64,
    base: Option<u64>,
    kind: u64,
    tag: u8,
    padded: usize,
) -> Value {
    let seed = [&vault[..], &item[..], &rev.to_be_bytes(), &[tag]].concat();
    Value::Array(vec![
        u(0),
        t("record"),
        b(vault),
        b(item),
        u(rev),
        base.map_or(Value::Null, u),
        u(kind),
        u(0),
        sealed_key(&seed),
        Value::Array(vec![
            b(&filler(32, &seed)),
            b(&filler(24, &seed)),
            b(&filler(padded + 16, &seed)),
        ]),
    ])
}

/// Model of a vault, enough to build the next commit.
#[derive(Clone, Debug)]
pub struct VaultModel {
    pub id: Id,
    pub account: Id,
    pub device: Id,
    pub counter: u64,
    pub hash: Hash,
    pub state: BTreeMap<Id, (u64, Hash)>,
    pub commits: Vec<Value>,
    pub records: Vec<Vec<Value>>,
    /// `author_chain_seq` of the commits it builds: 0 by default, which is
    /// right for genesis commits made at account creation and stays valid
    /// for an author that has been active since seq 0.
    pub chain_seq: u64,
}

pub fn state_root(state: &BTreeMap<Id, (u64, Hash)>) -> Hash {
    let list = state
        .iter()
        .map(|(i, (r, hh))| Value::Array(vec![b(i), u(*r), b(hh)]))
        .collect();
    h(&encode(&Value::Array(list)))
}

impl VaultModel {
    /// Genesis commit of a new vault, with `records`.
    pub fn genesis(id: Id, account: Id, device: Id, records: Vec<Value>) -> VaultModel {
        let m = VaultModel {
            id,
            account,
            device,
            counter: 0,
            hash: [0; 32],
            state: BTreeMap::new(),
            commits: Vec::new(),
            records: Vec::new(),
            chain_seq: 0,
        };
        Self::genesis_at(m, records)
    }

    /// Genesis commit of the empty model `m` (its ids and `chain_seq`).
    pub fn genesis_at(mut m: VaultModel, records: Vec<Value>) -> VaultModel {
        let (c, _) = m.build(0, [0; 32], &records, &[], 1);
        m.apply(c, records);
        m
    }

    fn build(
        &self,
        counter: u64,
        parent: Hash,
        records: &[Value],
        purged: &[Id],
        salt: u64,
    ) -> (Value, BTreeMap<Id, (u64, Hash)>) {
        let mut ops: Vec<(Id, u64, Hash)> = records
            .iter()
            .map(|r| {
                let item: Id = r
                    .at(3)
                    .and_then(Value::as_bytes)
                    .expect("item")
                    .try_into()
                    .expect("16");
                (
                    item,
                    r.at(4).and_then(Value::as_uint).expect("rev"),
                    h(&encode(r)),
                )
            })
            .collect();
        ops.sort();
        let mut state = self.state.clone();
        for (i, r, hh) in &ops {
            state.insert(*i, (*r, *hh));
        }
        let mut purged = purged.to_vec();
        purged.sort();
        for p in &purged {
            state.remove(p);
        }
        let c = Value::Array(vec![
            u(0),
            t("commit"),
            b(&self.id),
            u(counter),
            b(&parent),
            u(0),
            b(&self.account),
            b(&self.device),
            u(self.chain_seq),
            Value::Array(
                ops.iter()
                    .map(|(i, r, hh)| Value::Array(vec![b(i), u(*r), b(hh)]))
                    .collect(),
            ),
            Value::Array(purged.iter().map(|p| b(p)).collect()),
            b(&state_root(&state)),
            u(T0 + counter + salt),
        ]);
        (signed_commit(c), state)
    }

    /// The next commit on this model's head (does not advance the model).
    pub fn next(&self, records: &[Value], purged: &[Id]) -> Value {
        self.next_salted(records, purged, 0)
    }

    /// Like [`next`](Self::next) with a salt in the commit time, so that
    /// concurrent writers build different commits.
    pub fn next_salted(&self, records: &[Value], purged: &[Id], salt: u64) -> Value {
        self.build(self.counter + 1, self.hash, records, purged, salt)
            .0
    }

    /// Advances the model by an accepted commit.
    pub fn apply(&mut self, commit: Value, records: Vec<Value>) {
        let c = content(&commit);
        for op in c.at(9).and_then(Value::as_array).expect("ops") {
            let item: Id = op
                .at(0)
                .and_then(Value::as_bytes)
                .expect("item")
                .try_into()
                .expect("16");
            let rev = op.at(1).and_then(Value::as_uint).expect("rev");
            let hh: Hash = op
                .at(2)
                .and_then(Value::as_bytes)
                .expect("hash")
                .try_into()
                .expect("32");
            self.state.insert(item, (rev, hh));
        }
        for p in c.at(10).and_then(Value::as_array).expect("purged") {
            let p: Id = p.as_bytes().expect("id").try_into().expect("16");
            self.state.remove(&p);
        }
        self.counter = c.at(3).and_then(Value::as_uint).expect("counter");
        self.hash = content_hash(&commit);
        self.commits.push(commit);
        self.records.push(records);
    }

    /// `CommitPushRequest`.
    pub fn push_body(commit: &Value, records: &[Value]) -> Value {
        Value::map([(1, commit.clone()), (2, Value::Array(records.to_vec()))])
    }

    /// `VaultGenesis` of the first commit.
    pub fn genesis_body(&self) -> Value {
        Value::map([
            (1, self.commits[0].clone()),
            (2, Value::Array(self.records[0].clone())),
        ])
    }

    /// Commits a batch of new items through the API and advances the model.
    pub async fn push_new_items(&mut self, client: &Client, n: usize, tag: u8) -> Value {
        let mut ids = Ids::new();
        let recs: Vec<Value> = (0..n)
            .map(|_| record(&self.id, &ids.id(), 1, None, 0, tag))
            .collect();
        let c = self.next(&recs, &[]);
        let r = client
            .post_v(
                &format!("/v1/vaults/{}/commits", hexs(&self.id)),
                &Self::push_body(&c, &recs),
            )
            .await;
        let v = r.ok("CommitPushResponse");
        self.apply(c, recs);
        v
    }
}

pub fn signed_commit(c: Value) -> Value {
    let embedded = Value::embed(c);
    let bytes = match &embedded {
        Value::Embedded { bytes, .. } => bytes.clone(),
        _ => Vec::new(),
    };
    Value::Array(vec![embedded, b(&sig(&bytes))])
}

pub fn hexs(x: &[u8]) -> String {
    pr_mock_server::util::hex(x)
}

/// An account built from fixtures.
#[derive(Clone, Debug)]
pub struct Account {
    pub id: Id,
    pub device: Id,
    pub chain: Vec<Value>,
    pub k_auth: [u8; 32],
    pub pw_env: Value,
    pub key_env: Value,
    pub account_vault: VaultModel,
    pub personal: VaultModel,
    pub epoch: u64,
}

impl Account {
    /// Builds a new account (not yet uploaded).
    pub fn build() -> Account {
        let mut ids = Ids::new();
        Account::build_from(ids.id(), ids.id(), ids.id(), ids.id())
    }

    /// Builds a new account with these ids: account, first device,
    /// account vault, personal vault (the vaults may coincide, for tests of
    /// the rules that forbid it).
    pub fn build_from(id: Id, device: Id, avid: Id, pvid: Id) -> Account {
        let mut ids = Ids::new();
        let arec = record(&avid, &ids.id(), 1, None, 0, 1);
        let mut acc = Account {
            id,
            device,
            chain: Vec::new(),
            k_auth: ids.key(),
            pw_env: pw_env(&id, 1),
            key_env: key_env(&id, 0),
            account_vault: VaultModel::genesis(avid, id, device, vec![arec]),
            personal: VaultModel::genesis(pvid, id, device, Vec::new()),
            epoch: 0,
        };
        acc.chain = vec![acc.genesis_entry(&avid)];
        acc
    }

    /// The genesis entry of this account as its fields stand: the envelope
    /// hashes of `pw_env` and `key_env`, the first device, and
    /// `payload_avid` as the account vault id of the payload.
    pub fn genesis_entry(&self, payload_avid: &Id) -> Value {
        let id = self.id;
        let payload = Value::map([
            (1, b(&filler(2689, &[&id[..], b"ik"].concat()))),
            (2, b(&filler(1665, &[&id[..], b"ikk"].concat()))),
            (3, cert(&self.device, "Laptop")),
            (4, b(&h(&encode(&self.pw_env)))),
            (5, b(&h(&encode(&self.key_env)))),
            (6, b(payload_avid)),
            (7, b(&self.personal.id)),
            (8, b(&filler(32, &[&id[..], b"vault-root"].concat()))),
        ]);
        let g = Value::Array(vec![
            u(0),
            t("chain"),
            b(&id),
            u(0),
            b(&[0; 32]),
            t("genesis"),
            payload,
            u(T0),
            b(&self.device),
        ]);
        signed(g, 2)
    }

    /// `CreateAccountRequest`.
    pub fn create_request(&self, invite: &[u8; 32]) -> Value {
        Value::map([
            (1, b(invite)),
            (2, self.chain[0].clone()),
            (3, self.pw_env.clone()),
            (4, self.key_env.clone()),
            (5, b(&self.k_auth)),
            (6, self.account_vault.genesis_body()),
            (7, self.personal.genesis_body()),
        ])
    }

    /// The next chain entry (not appended to the model).
    pub fn entry(&self, typ: &str, payload: Value, signer: Option<&Id>) -> Value {
        self.entry_at(self.chain.len() as u64, typ, payload, signer)
    }

    pub fn entry_at(&self, seq: u64, typ: &str, payload: Value, signer: Option<&Id>) -> Value {
        let prev = self
            .chain
            .get(seq as usize - 1)
            .map(content_hash)
            .unwrap_or([0; 32]);
        let e = Value::Array(vec![
            u(0),
            t("chain"),
            b(&self.id),
            u(seq),
            b(&prev),
            t(typ),
            payload,
            u(T0 + 60 * seq),
            signer.map_or(Value::Null, |s| b(s)),
        ]);
        let n = if typ == "identity_rotate" { 3 } else { 1 };
        signed(e, n)
    }

    pub fn head(&self) -> (u64, Hash) {
        (
            self.chain.len() as u64 - 1,
            content_hash(self.chain.last().expect("chain")),
        )
    }

    /// `vault_heads` of both vaults as the model knows them.
    pub fn vault_heads(&self) -> Value {
        let mut heads = vec![
            (
                self.account_vault.id,
                (self.account_vault.counter, self.account_vault.hash),
            ),
            (
                self.personal.id,
                (self.personal.counter, self.personal.hash),
            ),
        ];
        heads.sort();
        Value::Map(
            heads
                .into_iter()
                .map(|(id, (c, hh))| (b(&id), Value::Array(vec![u(c), b(&hh)])))
                .collect(),
        )
    }

    /// Creates the account on the server and logs the device in.
    pub async fn create(env: &Env) -> (Account, Client) {
        let acc = Account::build();
        let invite = env.invite(None).await;
        let r = env
            .client()
            .post_v("/v1/accounts", &acc.create_request(&invite))
            .await;
        let v = r.ok("CreateAccountResponse");
        assert_eq!(v.get(1).and_then(Value::as_bytes), Some(&acc.id[..]));
        let token = login(env, &acc.device).await;
        (acc, env.client().with_token(&token))
    }

    /// Appends a `device_add` for a new device through the API.
    pub async fn add_device(&mut self, client: &Client) -> Id {
        let d = Ids::new().id();
        let e = self.entry("device_add", cert(&d, "Phone"), Some(&self.device.clone()));
        client
            .post_v("/v1/account/chain", &Value::map([(1, e.clone())]))
            .await
            .ok("ChainAppendResponse");
        self.chain.push(e);
        d
    }
}

/// Device login: challenge, then a placeholder signature.
pub async fn login(env: &Env, device: &Id) -> Vec<u8> {
    let c = env.client();
    let ch = c
        .post_v("/v1/auth/challenge", &Value::map([(1, b(device))]))
        .await
        .ok("AuthChallengeResponse");
    let nonce = ch.get(1).cloned().expect("nonce");
    let req = Value::map([(1, b(device)), (2, nonce), (3, b(&sig(device)))]);
    let tok = c
        .post_v("/v1/auth/device", &req)
        .await
        .ok("AuthDeviceResponse");
    assert_eq!(tok.get(2).and_then(Value::as_uint), Some(900));
    tok.get(1)
        .and_then(Value::as_bytes)
        .expect("token")
        .to_vec()
}
