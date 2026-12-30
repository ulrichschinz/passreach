// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared fixture of the pr-vault fuzz targets: three device keys, an
//! author table, and an honest commit chain (genesis, edits, a tombstone
//! and its purge) with every intermediate state, built once.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "fuzz fixture: a failure while building it is a bug in the harness"
)]

/// The default rule of the specification, shared with the tests.
#[path = "../../tests/common/normal.rs"]
pub mod normal;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use pr_crypto::{SigningKey, SymmetricKey};
use pr_format::{CommitPushRequest, CommitsResponse, Id16, ItemBody, Record, SecretString, Wire};
use pr_vault::{
    Author, AuthorTable, BuiltCommit, Changes, Keyring, RecordContent, RecordMeta, VaultState,
    build_commit, seal_record, verify_page,
};

/// Environment variable naming the chain file the `seeds` binary wrote:
/// the targets must use the very chain the seeds were made from (signatures
/// and nonces are random, so a fresh chain would be another valid one).
pub const CHAIN_ENV: &str = "PR_VAULT_FUZZ_CHAIN";

/// The chain as length-prefixed `CommitPushRequest` encodings.
pub fn chain_bytes(fx: &Fixture) -> Vec<u8> {
    let mut out = Vec::new();
    for c in &fx.chain {
        let p = CommitPushRequest {
            commit: c.commit.clone(),
            records: c.records.clone(),
        };
        let b = p.encode().unwrap();
        out.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&b);
    }
    out
}

/// Rebuild the chain from [`chain_bytes`], verifying every commit.
fn load(bytes: &[u8], table: &AuthorTable) -> Vec<BuiltCommit> {
    let mut rest = bytes;
    let mut state = VaultState::empty(VAULT);
    let mut chain = Vec::new();
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        let (b, tail) = tail.split_at(u32::from_be_bytes(*len) as usize);
        rest = tail;
        let p = CommitPushRequest::decode(b).unwrap();
        let page = CommitsResponse {
            commits: vec![p.commit.clone()],
            records: p.records.clone(),
            head: pr_format::VaultHead {
                counter: p.commit.content.value().counter,
                commit_hash: pr_vault::commit_hash(&p.commit),
            },
        };
        state = verify_page(&state, &page, table).unwrap().state;
        chain.push(BuiltCommit {
            commit: p.commit,
            records: p.records,
            state: state.clone(),
        });
    }
    chain
}

pub const ACCOUNT: Id16 = [0xa1; 16];
pub const VAULT: Id16 = [0xb1; 16];
pub const T0: u64 = 1_765_000_000;

pub struct Fixture {
    pub table: AuthorTable,
    pub keys: Keyring,
    /// The honest chain: `chain[c]` is the commit with counter `c`.
    pub chain: Vec<BuiltCommit>,
}

impl Fixture {
    /// The verified state after commit `c` (the empty state for `None`).
    pub fn state(&self, c: Option<usize>) -> VaultState {
        c.map_or_else(|| VaultState::empty(VAULT), |c| self.chain[c].state.clone())
    }

    /// The page of commits `from..=to` with the latest records.
    pub fn page(&self, from: usize, to: usize) -> CommitsResponse {
        let mut latest: BTreeMap<Id16, Record> = BTreeMap::new();
        for c in &self.chain[from..=to] {
            for p in &c.commit.content.value().purged {
                latest.remove(p);
            }
            for r in &c.records {
                latest.insert(r.item_id, r.clone());
            }
        }
        CommitsResponse {
            commits: self.chain[from..=to]
                .iter()
                .map(|c| c.commit.clone())
                .collect(),
            records: latest.into_values().collect(),
            head: self.chain[to].head(),
        }
    }
}

fn key(n: u8) -> SigningKey {
    let mut seed = [0u8; 80];
    seed[..32].fill(0x40 + n);
    seed[32..].fill(0x20 + n);
    SigningKey::from_seed_bytes(&seed).unwrap()
}

fn item(n: u8) -> Id16 {
    let mut id = [0x10; 16];
    id[15] = n;
    id
}

fn body(name: &str, t: u64) -> RecordContent {
    let mut b = ItemBody::new("login".into(), SecretString::from(name), T0, T0 + t);
    b.notes = Some(SecretString::from("notes"));
    RecordContent::Item(Box::new(b))
}

fn rec(n: u8, rev: u64, c: &RecordContent) -> Record {
    let meta = RecordMeta {
        vault_id: VAULT,
        item_id: item(n),
        revision: rev,
        base_revision: (rev > 1).then(|| rev - 1),
        epoch: 0,
    };
    seal_record(&SymmetricKey::from_bytes(&[0x5a; 32]), &meta, c).unwrap()
}

pub fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let keys: Vec<SigningKey> = (0..3).map(key).collect();
        let mut table = AuthorTable::new();
        for (n, k) in keys.iter().enumerate() {
            table.add_device(
                ACCOUNT,
                [0xd0 + n as u8; 16],
                k.verifying_key().clone(),
                n as u64,
            );
        }
        table.set_verified_seq(ACCOUNT, 10);
        table.add_epoch(ACCOUNT, 0, 0);
        table.allow_writer(VAULT, ACCOUNT);
        let mut ring = Keyring::new();
        ring.insert(0, SymmetricKey::from_bytes(&[0x5a; 32]));
        let steps: Vec<(Vec<Record>, Vec<Id16>, u8)> = vec![
            (
                vec![rec(1, 1, &body("a", 0)), rec(2, 1, &body("b", 0))],
                vec![],
                0,
            ),
            (vec![rec(1, 2, &body("a2", 1))], vec![], 1),
            (
                vec![
                    rec(2, 2, &RecordContent::Tombstone),
                    rec(3, 1, &body("c", 2)),
                ],
                vec![],
                2,
            ),
            (vec![rec(3, 2, &body("c2", 3))], vec![item(2)], 0),
            (vec![rec(1, 3, &body("a3", 4))], vec![], 1),
        ];
        let mut chain: Vec<BuiltCommit> = Vec::new();
        let mut state = VaultState::empty(VAULT);
        for (i, (records, purged, dev)) in steps.into_iter().enumerate() {
            let author = Author {
                account_id: ACCOUNT,
                device_id: [0xd0 + dev; 16],
                chain_seq: u64::from(dev),
                key: &keys[dev as usize],
            };
            let built = build_commit(
                &state,
                Changes {
                    records,
                    purged,
                    epoch: 0,
                    time: T0 + i as u64,
                    author: &author,
                },
            )
            .unwrap();
            state = built.state.clone();
            chain.push(built);
        }
        if let Some(path) = std::env::var_os(CHAIN_ENV)
            && let Ok(bytes) = std::fs::read(path)
        {
            chain = load(&bytes, &table);
        }
        Fixture {
            table,
            keys: ring,
            chain,
        }
    })
}
