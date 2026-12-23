// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The rule parts `pr-format` hands off to C-04 (ADR 0521,
//! `tools/vectors/handed-off-rules.json`): every listed spec vector is
//! accepted by `pr-format` and rejected here with the expected sub-code;
//! every valid spec vector of the same structures passes; the parts without
//! a vector (`commits-records-match`, `push-records-match-ops` in
//! `VaultGenesis`, `CreateVaultRequest`, `CreateAccountRequest`) have their
//! own tests below.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_format::{
    CommitPushRequest, CommitsResponse, CreateAccountRequest, CreateVaultRequest, Record,
    VaultGenesis, Wire,
};
use pr_vault::{
    Untrusted, VerifyError, check_create_account, check_create_vault, check_page_hashes,
    check_push, check_vault_genesis,
};

/// The pr-vault check for one encoded structure.
fn vault_check(structure: &str, bytes: &[u8]) -> Result<(), VerifyError> {
    match structure {
        "CommitsResponse" => check_page_hashes(&CommitsResponse::decode(bytes).unwrap()),
        "CommitPushRequest" => {
            let p = CommitPushRequest::decode(bytes).unwrap();
            check_push(&p.commit, &p.records)
        }
        "VaultGenesis" => check_vault_genesis(&VaultGenesis::decode(bytes).unwrap()),
        "CreateVaultRequest" => check_create_vault(&CreateVaultRequest::decode(bytes).unwrap()),
        "CreateAccountRequest" => {
            check_create_account(&CreateAccountRequest::decode(bytes).unwrap())
        }
        other => panic!("no pr-vault check for {other}"),
    }
}

/// The sub-code each handed-off rule produces.
fn expected(rule: &str) -> Untrusted {
    match rule {
        "commits-consecutive" => Untrusted::CommitFork,
        "commits-head-hash" => Untrusted::HeadHash,
        "commits-records-match" | "push-records-match-ops" => Untrusted::RecordHashMismatch,
        other => panic!("rule {other} is handed to C-04 but has no expected sub-code here"),
    }
}

fn decodes(structure: &str, bytes: &[u8]) -> bool {
    match structure {
        "CommitsResponse" => CommitsResponse::decode(bytes).is_ok(),
        "CommitPushRequest" => CommitPushRequest::decode(bytes).is_ok(),
        "VaultGenesis" => VaultGenesis::decode(bytes).is_ok(),
        "CreateVaultRequest" => CreateVaultRequest::decode(bytes).is_ok(),
        "CreateAccountRequest" => CreateAccountRequest::decode(bytes).is_ok(),
        other => panic!("unexpected structure {other}"),
    }
}

#[test]
fn every_handed_off_vector_is_rejected() {
    let doc = read_json("tools/vectors/handed-off-rules.json");
    assert_eq!(doc["format"], "pr-handed-off-rules/1");
    let mut rules = Vec::new();
    let mut checked = 0;
    for e in doc["handed_off"].as_array().unwrap() {
        if e["owner"] != "C-04" {
            continue;
        }
        let rule = e["rule_id"].as_str().unwrap();
        rules.push(rule.to_owned());
        let want = expected(rule);
        for v in e["vectors"].as_array().unwrap() {
            let id = v.as_str().unwrap();
            let structure = id.split_once('/').unwrap().0;
            let bytes = spec_vector(id);
            assert!(decodes(structure, &bytes), "{id}: pr-format must accept it");
            assert_eq!(
                vault_check(structure, &bytes),
                Err(VerifyError::Untrusted(want)),
                "{id} ({rule})"
            );
            checked += 1;
        }
    }
    rules.sort();
    assert_eq!(
        rules,
        [
            "commits-consecutive",
            "commits-head-hash",
            "commits-records-match",
            "push-records-match-ops"
        ]
    );
    assert_eq!(
        checked, 3,
        "CommitsResponse/parent-hash-over-signed, \
        CommitsResponse/head-hash-over-signed, CommitPushRequest/record-hash-mismatch"
    );
}

#[test]
fn every_valid_vector_of_those_structures_passes() {
    let manifest = read_json("spec/vectors/manifest.json");
    let mut passed = 0;
    for structure in [
        "CommitsResponse",
        "CommitPushRequest",
        "VaultGenesis",
        "CreateVaultRequest",
        "CreateAccountRequest",
    ] {
        let file = manifest["structures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["structure"] == structure)
            .unwrap()["file"]
            .as_str()
            .unwrap()
            .to_owned();
        let doc = read_json(&format!("spec/vectors/{file}"));
        for v in doc["vectors"].as_array().unwrap() {
            if v["valid"] != true {
                continue;
            }
            let bytes = unhex(v["cbor"].as_str().unwrap());
            assert_eq!(
                vault_check(structure, &bytes),
                Ok(()),
                "{structure}/{}",
                v["id"]
            );
            passed += 1;
        }
    }
    assert!(passed >= 7, "only {passed} valid vectors");
}

/// Change one byte of a record's body nonce: same item and revision, valid
/// encoding, other hash.
fn swap(r: &mut Record) {
    r.sealed_body.nonce[0] ^= 1;
}

#[test]
fn commits_records_match_without_vector() {
    let mut page = CommitsResponse::decode(&spec_vector("CommitsResponse/two-commits")).unwrap();
    assert_eq!(check_page_hashes(&page), Ok(()));
    swap(&mut page.records[0]);
    let bytes = page.encode().unwrap();
    let page = CommitsResponse::decode(&bytes).expect("pr-format accepts the swapped record");
    assert_eq!(
        check_page_hashes(&page),
        Err(Untrusted::RecordHashMismatch.into())
    );
}

#[test]
fn push_records_match_ops_in_vault_genesis() {
    let mut g = VaultGenesis::decode(&spec_vector("VaultGenesis/with-record")).unwrap();
    assert_eq!(check_vault_genesis(&g), Ok(()));
    swap(&mut g.records[0]);
    let g = VaultGenesis::decode(&g.encode().unwrap()).unwrap();
    assert_eq!(
        check_vault_genesis(&g),
        Err(Untrusted::RecordHashMismatch.into())
    );
}

#[test]
fn push_records_match_ops_in_create_vault_and_create_account() {
    let doc = read_json("spec/vectors/api/CreateVaultRequest.json");
    let valid = doc["vectors"].as_array().unwrap().iter().find(|v| {
        v["valid"] == true && {
            let r = CreateVaultRequest::decode(&unhex(v["cbor"].as_str().unwrap())).unwrap();
            !r.records.is_empty()
        }
    });
    // Build one from the genesis vector if no valid request carries records.
    let mut req = match valid {
        Some(v) => CreateVaultRequest::decode(&unhex(v["cbor"].as_str().unwrap())).unwrap(),
        None => {
            let g = VaultGenesis::decode(&spec_vector("VaultGenesis/with-record")).unwrap();
            CreateVaultRequest {
                kind: pr_format::NewVaultKind::Personal,
                commit: g.commit,
                records: g.records,
            }
        }
    };
    assert_eq!(check_create_vault(&req), Ok(()));
    swap(&mut req.records[0]);
    let req = CreateVaultRequest::decode(&req.encode().unwrap()).unwrap();
    assert_eq!(
        check_create_vault(&req),
        Err(Untrusted::RecordHashMismatch.into())
    );

    let doc = read_json("spec/vectors/api/CreateAccountRequest.json");
    let v = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["valid"] == true)
        .unwrap();
    let mut base = CreateAccountRequest::decode(&unhex(v["cbor"].as_str().unwrap())).unwrap();
    assert_eq!(check_create_account(&base), Ok(()));
    // Both vaults start empty (SCR-22): put a record into each.
    for vault in [&mut base.account_vault, &mut base.personal_vault] {
        assert!(vault.records.is_empty());
        let id = vault.commit.content.value().vault_id;
        let r = record_in(id, item(1), 1, None, 0, &content(login("One", "pw", T0)));
        let op = pr_format::CommitOp {
            item_id: r.item_id,
            revision: r.revision,
            record_hash: pr_vault::record_hash(&r).unwrap(),
        };
        vault.commit = resign(&vault.commit, &signing_key(0), |c| c.ops = vec![op]);
        vault.records = vec![r];
    }
    assert_eq!(check_create_account(&base), Ok(()));
    for which in [0, 1] {
        let mut req = base.clone();
        let vault = if which == 0 {
            &mut req.account_vault
        } else {
            &mut req.personal_vault
        };
        swap(&mut vault.records[0]);
        let req = CreateAccountRequest::decode(&req.encode().unwrap()).unwrap();
        assert_eq!(
            check_create_account(&req),
            Err(Untrusted::RecordHashMismatch.into()),
            "vault {which}"
        );
    }
}

#[test]
fn push_checks_every_op_has_exactly_one_record() {
    let fx = fixture();
    let g = genesis(&fx);
    assert_eq!(check_push(&g.commit, &g.records), Ok(()));
    assert_eq!(
        check_push(&g.commit, &g.records[..1]),
        Err(Untrusted::RecordMissing.into())
    );
    let twice = [g.records[0].clone(), g.records[0].clone()];
    assert_eq!(
        check_push(&g.commit, &twice),
        Err(Untrusted::RecordHashMismatch.into())
    );
    let mut foreign = g.records[0].clone();
    foreign.vault_id = OTHER_VAULT;
    assert_eq!(
        check_push(&g.commit, &[foreign, g.records[1].clone()]),
        Err(Untrusted::RecordHashMismatch.into())
    );
}
