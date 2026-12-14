// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Vectors for every commit manipulation (`tests/vectors/commits.json`,
//! layout `pr-vectors/1`, suite `pr-vault/commits`): a local verified
//! state, the author devices of the verified chains, a `CommitsResponse`
//! as bytes, and the expected outcome — the new head and state root, or
//! the typed error.
//!
//! `check_commit_vectors` decodes each page with `pr-format` (it must be
//! accepted: these are the cases only `pr-vault` can reject) and verifies
//! it. The file is written once by
//! `PR_VAULT_WRITE_VECTORS=1 cargo test -p pr-vault --test vectors -- --ignored`;
//! signatures are randomised, so a rewrite changes the bytes, not the cases.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use std::collections::BTreeMap;

use common::*;
use pr_crypto::VerifyingKey;
use pr_format::{CommitsResponse, Id16, VaultHead, Wire};
use pr_vault::{AuthorTable, BuiltCommit, ItemState, VaultState, record_hash, verify_page};
use serde_json::{Value, json};

const FILE: &str = "crates/pr-vault/tests/vectors/commits.json";
const MIN_CASES: usize = 30;

fn h16(id: &Id16) -> String {
    hex(id)
}

fn head_json(h: Option<&VaultHead>) -> Value {
    h.map_or(
        Value::Null,
        |h| json!({"counter": h.counter, "hash_hex": hex(&h.commit_hash)}),
    )
}

fn state_json(s: &VaultState) -> Value {
    json!({
        "vault_hex": h16(s.vault_id()),
        "head": head_json(s.head()),
        "items": s.items().iter().map(|(id, i)| json!([h16(id), i.revision, hex(&i.record_hash)])).collect::<Vec<_>>(),
        "pins": s.pins().iter().map(|(c, h)| json!([c, hex(h)])).collect::<Vec<_>>(),
    })
}

/// One revocation: device index, chain seq, cut-off heads.
fn ended(n: u8, seq: u64, heads: &[(Id16, VaultHead)]) -> Value {
    json!({"device": n, "seq": seq, "heads": heads.iter().map(|(v, h)| json!([h16(v), h.counter, hex(&h.commit_hash)])).collect::<Vec<_>>()})
}

struct Case {
    id: &'static str,
    description: &'static str,
    local: VaultState,
    page: CommitsResponse,
    ended: Vec<Value>,
    verified_seq: Option<u64>,
}

fn generate() -> Value {
    let fx = fixture();
    let g = genesis(&fx);
    let rec = |n, rev, base: Option<u64>, name: &str, t| {
        record(item(n), rev, base, &content(login(name, "pw", T0 + t)))
    };
    let c1 = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "Mail", 10)],
        vec![],
        T0 + 10,
        &fx.author(0, 1),
    );
    let c2 = commit(
        &c1.state,
        vec![rec(3, 1, None, "Shop", 20)],
        vec![],
        T0 + 20,
        &fx.author(1, 2),
    );
    let c3 = commit(
        &c2.state,
        vec![rec(2, 2, Some(1), "Bank", 30)],
        vec![],
        T0 + 30,
        &fx.author(0, 3),
    );
    let p = |cs: &[&BuiltCommit]| page(cs);
    let mut cases: Vec<Case> = Vec::new();
    let mut add = |id, description, local: &VaultState, page, ended: Vec<Value>, verified_seq| {
        cases.push(Case {
            id,
            description,
            local: local.clone(),
            page,
            ended,
            verified_seq,
        });
    };

    add(
        "ok/one-commit",
        "commit 1 on the genesis",
        &g.state,
        p(&[&c1]),
        vec![],
        None,
    );
    add(
        "ok/three-commits",
        "commits 1-3 in one page",
        &g.state,
        p(&[&c1, &c2, &c3]),
        vec![],
        None,
    );
    add(
        "ok/from-genesis",
        "a page from an empty state starting at counter 0",
        &VaultState::empty(VAULT),
        p(&[&g, &c1]),
        vec![],
        None,
    );
    let mut early = p(&[&c1]);
    early.head = c3.head();
    add(
        "ok/page-before-head",
        "a page that ends before the head",
        &g.state,
        early,
        vec![],
        None,
    );
    let empty = |head| CommitsResponse {
        commits: vec![],
        records: vec![],
        head,
    };
    add(
        "ok/empty-at-head",
        "no new commits, head equals the local head",
        &c1.state,
        empty(c1.head()),
        vec![],
        None,
    );
    add(
        "ok/revoked-device-before-cutoff",
        "device 1 is revoked with the vault head at commit 2; its commit 2 is within the cut-off",
        &c1.state,
        p(&[&c2]),
        vec![ended(1, 5, &[(VAULT, c2.head())])],
        None,
    );

    // Wrong parent.
    let other_g = commit(
        &VaultState::empty(VAULT),
        vec![rec(1, 1, None, "Other", 0)],
        vec![],
        T0,
        &fx.author(0, 0),
    );
    let fork = commit(
        &other_g.state,
        vec![rec(1, 2, Some(1), "Other", 1)],
        vec![],
        T0 + 1,
        &fx.author(0, 0),
    );
    add(
        "wrong-parent",
        "commit 1 names another genesis as parent",
        &g.state,
        p(&[&fork]),
        vec![],
        None,
    );
    let mut inner = p(&[&c1, &c2]);
    inner.commits[1] = resign(&c2.commit, &fx.keys[1], |c| {
        c.parent_hash = pr_crypto::h(&c1.commit.encode().unwrap());
    });
    inner.head = head_of(&inner.commits[1]);
    add(
        "wrong-parent/over-signed",
        "parent_hash of commit 2 covers the signed wrapper of commit 1",
        &g.state,
        inner,
        vec![],
        None,
    );
    // Gaps.
    add(
        "gap",
        "commit 2 follows the local head 0 (commit 1 left out)",
        &g.state,
        p(&[&c2]),
        vec![],
        None,
    );
    add(
        "gap/rollback",
        "commit 1 again after the local head 1",
        &c1.state,
        p(&[&c1]),
        vec![],
        None,
    );
    add(
        "gap/empty-page",
        "no commits although the head is above the local head",
        &c1.state,
        empty(c3.head()),
        vec![],
        None,
    );
    let mut forked = c1.head();
    forked.commit_hash[0] ^= 1;
    add(
        "fork/empty-page",
        "head at the local counter with another hash",
        &c1.state,
        empty(forked),
        vec![],
        None,
    );
    add(
        "head-below",
        "head below the local head: ancestor check",
        &c2.state,
        empty(c1.head()),
        vec![],
        None,
    );
    // Wrong state_root.
    let mut bad_root = p(&[&c1]);
    bad_root.commits[0] = resign(&c1.commit, &fx.keys[0], |c| c.state_root[0] ^= 1);
    bad_root.head = head_of(&bad_root.commits[0]);
    add(
        "wrong-state-root",
        "commit 1 signs a state_root that does not match its ops",
        &g.state,
        bad_root,
        vec![],
        None,
    );
    let mut purge = p(&[&c1]);
    purge.commits[0] = resign(&c1.commit, &fx.keys[0], |c| c.purged = vec![item(2)]);
    purge.head = head_of(&purge.commits[0]);
    add(
        "wrong-state-root/purge",
        "commit 1 purges item 2 but its state_root still holds it",
        &g.state,
        purge,
        vec![],
        None,
    );
    // Records.
    let mut swapped = p(&[&c1]);
    swapped.records[0] = rec(1, 2, Some(1), "Evil", 10);
    add(
        "swapped-record",
        "another valid record of the same item and revision",
        &g.state,
        swapped,
        vec![],
        None,
    );
    let mut c3_page = p(&[&c1, &c2, &c3]);
    let r2 = c3_page
        .records
        .iter()
        .position(|r| r.item_id == item(2))
        .unwrap();
    let r1 = c3_page
        .records
        .iter()
        .position(|r| r.item_id == item(1))
        .unwrap();
    let (a, b) = (c3_page.records[r1].clone(), c3_page.records[r2].clone());
    c3_page.records[r1].sealed_body = b.sealed_body.clone();
    c3_page.records[r2].sealed_body = a.sealed_body;
    add(
        "swapped-record/bodies",
        "the bodies of two records are swapped",
        &g.state,
        c3_page,
        vec![],
        None,
    );
    let mut foreign = p(&[&c1]);
    foreign.records[0] = record_in(
        OTHER_VAULT,
        item(1),
        2,
        Some(1),
        0,
        &content(login("Mail", "pw", T0)),
    );
    add(
        "swapped-record/other-vault",
        "the record of another vault with the op's item and revision",
        &g.state,
        foreign,
        vec![],
        None,
    );
    // Signatures.
    let mut other_key = p(&[&c1]);
    other_key.commits[0] = resign(&c1.commit, &fx.keys[1], |_| {});
    add(
        "bad-signature/other-key",
        "commit 1 names device 0 but is signed by device 1",
        &g.state,
        other_key,
        vec![],
        None,
    );
    let mut moved = p(&[&c1]);
    moved.commits[0].signature = g.commit.signature.clone();
    add(
        "bad-signature/moved",
        "commit 1 carries the signature of the genesis commit",
        &g.state,
        moved,
        vec![],
        None,
    );
    // Unauthorised authors.
    let foreign_author = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "X", 1)],
        vec![],
        T0 + 1,
        &fx.author(3, 0),
    );
    add(
        "unauthorised/other-account",
        "a device of another account writes this personal vault",
        &g.state,
        p(&[&foreign_author]),
        vec![],
        None,
    );
    let mut unknown = p(&[&c1]);
    unknown.commits[0] = resign(&c1.commit, &fx.keys[0], |c| c.author_device_id = device(9));
    unknown.head = head_of(&unknown.commits[0]);
    add(
        "unauthorised/unknown-device",
        "the author device is not in the chain",
        &g.state,
        unknown,
        vec![],
        None,
    );
    let too_early = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "X", 1)],
        vec![],
        T0 + 1,
        &fx.author(2, 1),
    );
    add(
        "unauthorised/not-yet-added",
        "device 2 (added at seq 2) claims seq 1",
        &g.state,
        p(&[&too_early]),
        vec![],
        None,
    );
    let late = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "X", 1)],
        vec![],
        T0 + 1,
        &fx.author(0, 11),
    );
    add(
        "chain-behind",
        "author_chain_seq 11 lies beyond the verified chain (seq 10)",
        &g.state,
        p(&[&late]),
        vec![],
        None,
    );
    // Revoked devices.
    let by1 = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "X", 1)],
        vec![],
        T0 + 1,
        &fx.author(1, 3),
    );
    add(
        "revoked/after-cutoff",
        "device 1 revoked at seq 5 with the head at the genesis writes commit 1 (seq 3)",
        &g.state,
        p(&[&by1]),
        vec![ended(1, 5, &[(VAULT, g.head())])],
        None,
    );
    let by1_late = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "X", 1)],
        vec![],
        T0 + 1,
        &fx.author(1, 6),
    );
    add(
        "revoked/inactive-at-seq",
        "device 1 revoked at seq 5 claims seq 6",
        &g.state,
        p(&[&by1_late]),
        vec![ended(1, 5, &[(VAULT, g.head())])],
        None,
    );
    add(
        "revoked/no-head",
        "the revocation of device 1 names no head for this vault",
        &g.state,
        p(&[&by1]),
        vec![ended(1, 5, &[(OTHER_VAULT, g.head())])],
        None,
    );
    add(
        "revoked/rotation-excluded",
        "device 1 left out of rotation_begin at seq 4 (cut-off: genesis)",
        &g.state,
        p(&[&by1]),
        vec![ended(1, 4, &[(VAULT, g.head())])],
        None,
    );
    let d1_first = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "Y", 1)],
        vec![],
        T0 + 1,
        &fx.author(1, 2),
    );
    let after_pin = commit(
        &d1_first.state,
        vec![rec(4, 1, None, "Z", 2)],
        vec![],
        T0 + 2,
        &fx.author(0, 3),
    );
    add(
        "revoked/pin-broken",
        "device 1 (cut-off: c2 of the real chain) writes commit 1, then a commit 2 that is not the cut-off follows",
        &g.state,
        p(&[&d1_first, &after_pin]),
        vec![ended(1, 5, &[(VAULT, c2.head())])],
        None,
    );
    // Revisions and vaults.
    let r = rec(1, 1, None, "Again", 1);
    let hash = record_hash(&r).unwrap();
    let mut items = g.state.items().clone();
    items.insert(
        item(1),
        ItemState {
            revision: 1,
            record_hash: hash,
        },
    );
    let root = VaultState::from_stored(VAULT, None, items, BTreeMap::new())
        .state_root()
        .unwrap();
    let mut same_rev = p(&[&c1]);
    same_rev.commits[0] = resign(&c1.commit, &fx.keys[0], |c| {
        c.ops[0].revision = 1;
        c.ops[0].record_hash = hash;
        c.state_root = root;
    });
    same_rev.records = vec![r];
    same_rev.head = head_of(&same_rev.commits[0]);
    add(
        "revision-not-raised",
        "commit 1 writes item 1 at its current revision 1",
        &g.state,
        same_rev,
        vec![],
        None,
    );
    let other_vault_state = VaultState::from_stored(
        OTHER_VAULT,
        g.state.head().cloned(),
        g.state.items().clone(),
        BTreeMap::new(),
    );
    add(
        "other-vault",
        "a commit of vault B delivered for vault A",
        &other_vault_state,
        p(&[&c1]),
        vec![],
        None,
    );
    let mut bad_head = p(&[&c1]);
    bad_head.head.commit_hash[0] ^= 1;
    add(
        "head-hash",
        "the head hash does not match the last commit",
        &g.state,
        bad_head,
        vec![],
        None,
    );
    let mut over_signed = p(&[&c1]);
    over_signed.head.commit_hash = pr_crypto::h(&c1.commit.encode().unwrap());
    add(
        "head-hash/over-signed",
        "the head hash covers the signed wrapper",
        &g.state,
        over_signed,
        vec![],
        None,
    );

    // Fix round 1 (ADR 0627): records beyond the latest unpurged op, a vault
    // change inside a page, a signed op naming a foreign record, the end seq
    // of a revoked device, and a server head below a cut-off.
    let tomb = record(item(2), 2, Some(1), &pr_vault::RecordContent::Tombstone);
    let e1 = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "Mail", 10), tomb],
        vec![],
        T0 + 10,
        &fx.author(0, 1),
    );
    let e2 = commit(
        &e1.state,
        vec![rec(1, 3, Some(2), "Mail", 20)],
        vec![],
        T0 + 20,
        &fx.author(0, 1),
    );
    let e3 = commit(
        &e2.state,
        vec![],
        vec![item(2)],
        T0 + 10 + pr_vault::PURGE_AFTER_SECS,
        &fx.author(0, 1),
    );
    add(
        "ok/edit-twice-and-purge",
        "item 1 at revisions 2 and 3, item 2 deleted and purged in one page: one record",
        &g.state,
        p(&[&e1, &e2, &e3]),
        vec![],
        None,
    );
    let mut superseded = p(&[&e1, &e2]);
    superseded.records.push(e1.records[0].clone());
    add(
        "swapped-record/superseded",
        "the record of item 1 at revision 2 next to its latest revision 3",
        &g.state,
        superseded,
        vec![],
        None,
    );
    let mut purged_rec = p(&[&e1, &e2, &e3]);
    purged_rec.records.push(e1.records[1].clone());
    purged_rec.records.sort_by_key(|r| r.item_id);
    add(
        "swapped-record/purged",
        "the tombstone of item 2, which a later commit of the page purges",
        &g.state,
        purged_rec,
        vec![],
        None,
    );
    let mut twice = p(&[&c1]);
    twice.records.push(twice.records[0].clone());
    add(
        "swapped-record/twice",
        "the record of commit 1 delivered twice",
        &g.state,
        twice,
        vec![],
        None,
    );
    let mut vault_in_page = p(&[&c1, &c2]);
    vault_in_page.commits[1] = resign(&c2.commit, &fx.keys[1], |c| c.vault_id = OTHER_VAULT);
    vault_in_page.head = head_of(&vault_in_page.commits[1]);
    add(
        "other-vault/in-page",
        "commit 2 of the page is re-signed for vault B, still linked to commit 1",
        &g.state,
        vault_in_page,
        vec![],
        None,
    );
    let foreign = record_in(
        OTHER_VAULT,
        item(3),
        1,
        None,
        0,
        &content(login("Shop", "pw", T0 + 20)),
    );
    let fhash = record_hash(&foreign).unwrap();
    let mut fitems = c1.state.items().clone();
    fitems.insert(
        item(3),
        ItemState {
            revision: 1,
            record_hash: fhash,
        },
    );
    let froot = VaultState::from_stored(VAULT, None, fitems, BTreeMap::new())
        .state_root()
        .unwrap();
    let mut foreign_page = p(&[&c2]);
    foreign_page.commits[0] = resign(&c2.commit, &fx.keys[1], |c| {
        c.ops[0].record_hash = fhash;
        c.state_root = froot;
    });
    foreign_page.records = vec![foreign];
    foreign_page.head = head_of(&foreign_page.commits[0]);
    add(
        "swapped-record/signed-other-vault",
        "commit 2 signs an op whose record belongs to vault B (hash and state_root fit)",
        &c1.state,
        foreign_page,
        vec![],
        None,
    );
    let d1_at_end = commit(
        &g.state,
        vec![rec(1, 2, Some(1), "Y", 1)],
        vec![],
        T0 + 1,
        &fx.author(1, 5),
    );
    let mut at_end = p(&[&d1_at_end]);
    at_end.head = c2.head();
    add(
        "revoked/inactive-at-end-seq",
        "device 1 revoked at seq 5 (cut-off: c2) claims seq 5 for commit 1",
        &g.state,
        at_end,
        vec![ended(1, 5, &[(VAULT, c2.head())])],
        None,
    );
    add(
        "cutoff-ahead",
        "device 1 (cut-off: c2) writes commit 1 and the server says commit 1 is its head",
        &g.state,
        p(&[&d1_first]),
        vec![ended(1, 5, &[(VAULT, c2.head())])],
        None,
    );
    let mut pending = p(&[&d1_first]);
    pending.head = c2.head();
    add(
        "ok/cutoff-pending",
        "as cutoff-ahead, but the server head is c2: the page ends before the head and pins counter 2",
        &g.state,
        pending,
        vec![ended(1, 5, &[(VAULT, c2.head())])],
        None,
    );

    // Expected outcomes from the implementation, checked by hand in review
    // against the ids above (and by tests/commits.rs).
    let fixture_json = json!({
        "vault_hex": h16(&VAULT),
        "devices": (0..4u8).map(|n| json!({
            "account_hex": h16(if n == 3 { &OTHER_ACCOUNT } else { &ACCOUNT }),
            "device_hex": h16(&device(n)),
            "added_seq": if n == 3 { 0 } else { u64::from(n) },
            "sig_pub_hex": hex(fx.keys[n as usize].verifying_key().as_bytes()),
        })).collect::<Vec<_>>(),
        "verified_seq": 10,
        "writers": [[h16(&VAULT), h16(&ACCOUNT)], [h16(&OTHER_VAULT), h16(&ACCOUNT)]],
    });
    let mut out = Vec::new();
    for c in cases {
        let mut v = json!({
            "id": c.id,
            "description": c.description,
            "local": state_json(&c.local),
            "ended": c.ended,
            "page_hex": hex(&c.page.encode().unwrap()),
        });
        if let Some(s) = c.verified_seq {
            v["verified_seq"] = json!(s);
        }
        let table = table_from(&fixture_json, &v);
        match verify_page(&c.local, &c.page, &table) {
            Ok(o) => {
                v["head"] = head_json(o.state.head());
                v["state_root_hex"] = json!(hex(&o.state.state_root().unwrap()));
            }
            Err(e) => v["error"] = json!(e.code()),
        }
        out.push(v);
    }
    json!({
        "format": "pr-vectors/1",
        "suite": "pr-vault/commits",
        "description": "Commit pages against a verified local state (spec/protocol.md §6.4): every manipulation of a commit chain the client must detect, with the expected ServerUntrusted sub-code (spec/errors.md §2) or the non-fault outcome (ChainBehind, HeadBelow, CutoffAhead), and valid pages with their new head and state root. 'fixture' holds the author devices of the verified account chains; 'ended' revokes devices per case.",
        "fixture": fixture_json,
        "cases": out,
    })
}

fn id16(v: &Value) -> Id16 {
    unhex(v.as_str().unwrap()).try_into().unwrap()
}

fn hash32(v: &Value) -> [u8; 32] {
    unhex(v.as_str().unwrap()).try_into().unwrap()
}

fn table_from(fixture: &Value, case: &Value) -> AuthorTable {
    let mut t = AuthorTable::new();
    let devices = fixture["devices"].as_array().unwrap();
    let seq = case["verified_seq"]
        .as_u64()
        .unwrap_or(fixture["verified_seq"].as_u64().unwrap());
    for d in devices {
        let key = VerifyingKey::from_bytes(&unhex(d["sig_pub_hex"].as_str().unwrap())).unwrap();
        let account = id16(&d["account_hex"]);
        t.add_device(
            account,
            id16(&d["device_hex"]),
            key,
            d["added_seq"].as_u64().unwrap(),
        );
        t.set_verified_seq(account, seq);
    }
    for w in fixture["writers"].as_array().unwrap() {
        t.allow_writer(id16(&w[0]), id16(&w[1]));
    }
    for e in case["ended"].as_array().unwrap() {
        let d = &devices[e["device"].as_u64().unwrap() as usize];
        let heads = e["heads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                (
                    id16(&h[0]),
                    VaultHead {
                        counter: h[1].as_u64().unwrap(),
                        commit_hash: hash32(&h[2]),
                    },
                )
            })
            .collect();
        assert!(t.end_device(
            &id16(&d["account_hex"]),
            &id16(&d["device_hex"]),
            e["seq"].as_u64().unwrap(),
            heads
        ));
    }
    t
}

fn state_from(v: &Value) -> VaultState {
    let vault = id16(&v["vault_hex"]);
    let head = (!v["head"].is_null()).then(|| VaultHead {
        counter: v["head"]["counter"].as_u64().unwrap(),
        commit_hash: hash32(&v["head"]["hash_hex"]),
    });
    let items = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                id16(&i[0]),
                ItemState {
                    revision: i[1].as_u64().unwrap(),
                    record_hash: hash32(&i[2]),
                },
            )
        })
        .collect();
    let pins = v["pins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_u64().unwrap(), hash32(&p[1])))
        .collect();
    VaultState::from_stored(vault, head, items, pins)
}

#[test]
#[ignore = "writes the vector file; run with PR_VAULT_WRITE_VECTORS=1"]
fn write_commit_vectors() {
    if std::env::var("PR_VAULT_WRITE_VECTORS").as_deref() != Ok("1") {
        return;
    }
    let doc = generate();
    let path = repo_root().join(FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
}

/// What each case must produce: the file may not drift from the intent.
fn intended(id: &str) -> &'static str {
    match id {
        i if i.starts_with("ok/") => "ok",
        "wrong-parent" | "wrong-parent/over-signed" | "fork/empty-page" | "other-vault" => {
            "CommitFork"
        }
        "other-vault/in-page" => "CommitFork",
        "gap" | "gap/rollback" | "gap/empty-page" => "CommitGap",
        "cutoff-ahead" => "CutoffAhead",
        "head-below" => "HeadBelow",
        "wrong-state-root" | "wrong-state-root/purge" => "StateRootMismatch",
        "swapped-record"
        | "swapped-record/bodies"
        | "swapped-record/other-vault"
        | "swapped-record/superseded"
        | "swapped-record/purged"
        | "swapped-record/twice"
        | "swapped-record/signed-other-vault" => "RecordHashMismatch",
        "bad-signature/other-key" | "bad-signature/moved" => "CommitSignature",
        "unauthorised/other-account"
        | "unauthorised/unknown-device"
        | "unauthorised/not-yet-added" => "CommitAuthor",
        "chain-behind" => "ChainBehind",
        "revoked/after-cutoff"
        | "revoked/inactive-at-seq"
        | "revoked/no-head"
        | "revoked/rotation-excluded"
        | "revoked/pin-broken"
        | "revoked/inactive-at-end-seq" => "CommitAfterRevoke",
        "revision-not-raised" => "CommitRevision",
        "head-hash" | "head-hash/over-signed" => "HeadHash",
        other => panic!("case {other} has no intended outcome"),
    }
}

#[test]
fn check_commit_vectors() {
    let doc = read_json(FILE);
    assert_eq!(doc["format"], "pr-vectors/1");
    assert_eq!(doc["suite"], "pr-vault/commits");
    let fixture = &doc["fixture"];
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= MIN_CASES, "{} cases", cases.len());
    let mut ids = std::collections::BTreeSet::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        assert!(ids.insert(id), "duplicate id {id}");
        let page = CommitsResponse::decode(&unhex(c["page_hex"].as_str().unwrap()))
            .unwrap_or_else(|e| panic!("{id}: pr-format must accept the page: {e:?}"));
        let local = state_from(&c["local"]);
        let table = table_from(fixture, c);
        let got = verify_page(&local, &page, &table);
        let want = intended(id);
        match (&got, c.get("error").and_then(Value::as_str)) {
            (Ok(o), None) => {
                assert_eq!(want, "ok", "{id}");
                assert_eq!(head_json(o.state.head()), c["head"], "{id}");
                assert_eq!(
                    hex(&o.state.state_root().unwrap()),
                    c["state_root_hex"].as_str().unwrap(),
                    "{id}"
                );
            }
            (Err(e), Some(code)) => {
                assert_eq!(e.code(), code, "{id}");
                assert_eq!(code, want, "{id}: the file says {code}");
            }
            (got, file) => panic!("{id}: got {got:?}, file says {file:?}"),
        }
    }
}
