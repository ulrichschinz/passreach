// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared test fixtures: deterministic device keys, an author table, item
//! bodies, and helpers that build (and forge) commits and pages.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    reason = "each test file uses a different part of the fixtures; a failed expectation is a test failure"
)]

use std::collections::BTreeMap;

use pr_crypto::{SigningKey, SymmetricKey, labels};
use pr_format::{
    Commit, CommitsResponse, Embedded, Field, FieldKind, FieldValue, Id16, ItemBody, KnownKind,
    Record, SecretString, Signature, Signed, SignedCommit, VaultHead,
};
use pr_vault::{
    Author, AuthorTable, BuiltCommit, Changes, Keyring, RecordContent, RecordMeta, VaultState,
    build_commit, commit_hash, seal_record,
};

pub const ACCOUNT: Id16 = [0xa1; 16];
pub const OTHER_ACCOUNT: Id16 = [0xa2; 16];
pub const VAULT: Id16 = [0xb1; 16];
pub const OTHER_VAULT: Id16 = [0xb2; 16];
pub const T0: u64 = 1_765_000_000;
pub const DAY: u64 = 86_400;

/// Device `n`'s id.
pub fn device(n: u8) -> Id16 {
    [0xd0 + n; 16]
}

/// Item `n`'s id.
pub fn item(n: u8) -> Id16 {
    let mut id = [0x10; 16];
    id[15] = n;
    id
}

/// A deterministic `DK_sig` from a fixed seed.
pub fn signing_key(n: u8) -> SigningKey {
    let mut seed = [0u8; 80];
    seed[..32].fill(0x40 + n);
    seed[32..].fill(0x20 + n);
    SigningKey::from_seed_bytes(&seed).unwrap()
}

/// `VK[epoch]` from a fixed value.
pub fn vault_key(epoch: u32) -> SymmetricKey {
    SymmetricKey::from_bytes(&[0x5a ^ epoch as u8; 32])
}

pub fn keyring(epochs: &[u32]) -> Keyring {
    let mut k = Keyring::new();
    for e in epochs {
        k.insert(*e, vault_key(*e));
    }
    k
}

/// Devices 0–2 of `ACCOUNT` (keys 0–2) added at seq 0, 1, 2; device 3 of
/// `OTHER_ACCOUNT` (key 3) at seq 0. Chains verified up to seq 10; only
/// `ACCOUNT` may write `VAULT` and `OTHER_VAULT`.
pub struct Fixture {
    pub keys: Vec<SigningKey>,
    pub table: AuthorTable,
}

pub fn fixture() -> Fixture {
    let keys: Vec<SigningKey> = (0..4).map(signing_key).collect();
    let mut table = AuthorTable::new();
    for n in 0..3u8 {
        table.add_device(
            ACCOUNT,
            device(n),
            keys[n as usize].verifying_key().clone(),
            u64::from(n),
        );
    }
    table.add_device(OTHER_ACCOUNT, device(3), keys[3].verifying_key().clone(), 0);
    table.set_verified_seq(ACCOUNT, 10);
    table.set_verified_seq(OTHER_ACCOUNT, 10);
    table.allow_writer(VAULT, ACCOUNT);
    table.allow_writer(OTHER_VAULT, ACCOUNT);
    Fixture { keys, table }
}

impl Fixture {
    pub fn author(&self, n: u8, seq: u64) -> Author<'_> {
        let account = if n == 3 { OTHER_ACCOUNT } else { ACCOUNT };
        Author {
            account_id: account,
            device_id: device(n),
            chain_seq: seq,
            key: &self.keys[n as usize],
        }
    }
}

pub fn text(s: &str) -> SecretString {
    SecretString::from(s)
}

/// A field with an 8-byte id derived from `n`.
pub fn field(n: u8, kind: KnownKind, label: &str, value: &str) -> Field {
    Field {
        field_id: [n; 8],
        kind: FieldKind::Known(kind),
        label: text(label),
        value: FieldValue::Text(text(value)),
        sensitive: kind == KnownKind::Password,
        section: None,
        unknown: BTreeMap::new(),
    }
}

/// A login body with a username (field 1) and a password (field 2).
pub fn login(name: &str, password: &str, time: u64) -> ItemBody {
    let mut b = ItemBody::new("login".into(), text(name), time, time);
    b.fields = Some(vec![
        field(1, KnownKind::Username, "Username", "alice"),
        field(2, KnownKind::Password, "Password", password),
    ]);
    b
}

pub fn content(body: ItemBody) -> RecordContent {
    RecordContent::Item(Box::new(body))
}

/// Seal one record of `VAULT` at epoch 0.
pub fn record(item_id: Id16, revision: u64, base: Option<u64>, c: &RecordContent) -> Record {
    record_in(VAULT, item_id, revision, base, 0, c)
}

pub fn record_in(
    vault: Id16,
    item_id: Id16,
    revision: u64,
    base: Option<u64>,
    epoch: u32,
    c: &RecordContent,
) -> Record {
    let meta = RecordMeta {
        vault_id: vault,
        item_id,
        revision,
        base_revision: base,
        epoch,
    };
    seal_record(&vault_key(epoch), &meta, c).unwrap()
}

/// Commit `records` (and `purged`) on `state`, signed by `author`.
pub fn commit(
    state: &VaultState,
    records: Vec<Record>,
    purged: Vec<Id16>,
    time: u64,
    author: &Author<'_>,
) -> BuiltCommit {
    build_commit(
        state,
        Changes {
            records,
            purged,
            epoch: 0,
            time,
            author,
        },
    )
    .unwrap()
}

/// The genesis of `VAULT` with items 1 and 2, by device 0.
pub fn genesis(fx: &Fixture) -> BuiltCommit {
    let r1 = record(item(1), 1, None, &content(login("Mail", "pw-1", T0)));
    let r2 = record(item(2), 1, None, &content(login("Bank", "pw-2", T0)));
    commit(
        &VaultState::empty(VAULT),
        vec![r1, r2],
        vec![],
        T0,
        &fx.author(0, 0),
    )
}

/// A page of `commits` with the latest record of every item, ending at the
/// last commit.
pub fn page(commits: &[&BuiltCommit]) -> CommitsResponse {
    let mut latest: BTreeMap<Id16, Record> = BTreeMap::new();
    for c in commits {
        for p in &c.commit.content.value().purged {
            latest.remove(p);
        }
        for r in &c.records {
            latest.insert(r.item_id, r.clone());
        }
    }
    let head = commits.last().map_or(
        VaultHead {
            counter: 0,
            commit_hash: [0; 32],
        },
        |c| c.head(),
    );
    CommitsResponse {
        commits: commits.iter().map(|c| c.commit.clone()).collect(),
        records: latest.into_values().collect(),
        head,
    }
}

/// Re-sign a commit after `edit` changed its content (forgeries that a
/// valid author key signs: the server cannot make them, but they test the
/// checks that do not depend on the signature).
pub fn resign(c: &SignedCommit, key: &SigningKey, edit: impl FnOnce(&mut Commit)) -> SignedCommit {
    let mut value = c.content.value().clone();
    edit(&mut value);
    let content = Embedded::new(value).unwrap();
    let sig = pr_crypto::sign(key, labels::COMMIT, content.raw()).unwrap();
    Signed {
        content,
        signature: Signature(sig),
    }
}

/// The head of a signed commit.
pub fn head_of(c: &SignedCommit) -> VaultHead {
    VaultHead {
        counter: c.content.value().counter,
        commit_hash: commit_hash(c),
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The repository root (tests run in the crate directory).
pub fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn read_json(rel: &str) -> serde_json::Value {
    let path = repo_root().join(rel);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

/// The CBOR bytes of spec vector `<Structure>/<id>`.
pub fn spec_vector(full_id: &str) -> Vec<u8> {
    let (structure, id) = full_id.split_once('/').unwrap();
    let manifest = read_json("spec/vectors/manifest.json");
    let file = manifest["structures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["structure"] == structure)
        .unwrap_or_else(|| panic!("{structure} not in the manifest"))["file"]
        .as_str()
        .unwrap()
        .to_owned();
    let doc = read_json(&format!("spec/vectors/{file}"));
    let v = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("{full_id} not found"));
    unhex(v["cbor"].as_str().unwrap())
}
