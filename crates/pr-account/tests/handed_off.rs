// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The rule parts `pr-format` hands off to C-03 (ADR 0521,
//! `tools/vectors/handed-off-rules.json`): every listed spec vector is
//! accepted by `pr-format` and rejected here with its `rule_id` or a rule of
//! its `also_breaks` (`tools/vectors/README.md`); every valid spec vector of
//! the same structures passes. The spec vectors carry the placeholder
//! signatures of ADR 0117, so they are checked with
//! [`PlaceholderSignatures`]; the parts without a vector
//! (`create-account-genesis`, `rekey-entry`, `rekey-atomic` and the
//! `chain-rotation-order`/`chain-signer-valid` history parts on real keys)
//! have their own tests in `tests/requests.rs` and `tests/chain.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_account::{AccountError, PlaceholderSignatures, checks};
use pr_format::{
    BootstrapResponse, ChainListResponse, CreateAccountRequest, EnvelopeUpdateRequest,
    RecoveryUpdateRequest, RekeyRequest, RestoreUploadRequest, SignedChainEntry, Wire,
};

const SIG: PlaceholderSignatures = PlaceholderSignatures;

/// The structures whose rule parts C-03 owns.
const STRUCTURES: &[&str] = &[
    "BootstrapResponse",
    "ChainListResponse",
    "SignedChainEntry",
    "EnvelopeUpdateRequest",
    "RecoveryUpdateRequest",
    "RestoreUploadRequest",
    "RekeyRequest",
    "CreateAccountRequest",
];

/// Decode with pr-format (which must accept the bytes) and run the
/// pr-account check of the structure.
fn account_check(structure: &str, bytes: &[u8]) -> Result<(), AccountError> {
    match structure {
        "BootstrapResponse" => {
            checks::check_bootstrap(&BootstrapResponse::decode(bytes).unwrap(), &SIG)
        }
        "ChainListResponse" => {
            let r = ChainListResponse::decode(bytes).unwrap();
            checks::check_chain_page(&r.entries, Some(&r.head), &SIG)
        }
        "SignedChainEntry" => {
            checks::check_signed_entry(&SignedChainEntry::decode(bytes).unwrap(), &SIG)
        }
        "EnvelopeUpdateRequest" => {
            checks::check_envelope_update(&EnvelopeUpdateRequest::decode(bytes).unwrap(), &SIG)
        }
        "RecoveryUpdateRequest" => {
            checks::check_recovery_update(&RecoveryUpdateRequest::decode(bytes).unwrap(), &SIG)
        }
        "RestoreUploadRequest" => {
            checks::check_restore_upload(&RestoreUploadRequest::decode(bytes).unwrap(), &SIG)
        }
        "RekeyRequest" => checks::check_rekey_request(&RekeyRequest::decode(bytes).unwrap(), &SIG),
        "CreateAccountRequest" => {
            checks::check_create_account(&CreateAccountRequest::decode(bytes).unwrap(), &SIG)
        }
        other => panic!("no pr-account check for {other}"),
    }
}

fn decodes(structure: &str, bytes: &[u8]) -> bool {
    match structure {
        "BootstrapResponse" => BootstrapResponse::decode(bytes).is_ok(),
        "ChainListResponse" => ChainListResponse::decode(bytes).is_ok(),
        "SignedChainEntry" => SignedChainEntry::decode(bytes).is_ok(),
        "EnvelopeUpdateRequest" => EnvelopeUpdateRequest::decode(bytes).is_ok(),
        "RecoveryUpdateRequest" => RecoveryUpdateRequest::decode(bytes).is_ok(),
        "RestoreUploadRequest" => RestoreUploadRequest::decode(bytes).is_ok(),
        "RekeyRequest" => RekeyRequest::decode(bytes).is_ok(),
        "CreateAccountRequest" => CreateAccountRequest::decode(bytes).is_ok(),
        other => panic!("unexpected structure {other}"),
    }
}

/// The rule ids a rejection of `case` may report: `rule_id` and every rule
/// of `also_breaks` (ADR 0128 item 4).
fn allowed_rules(case: &serde_json::Value) -> Vec<String> {
    let mut v = vec![case["rule_id"].as_str().unwrap().to_owned()];
    if let Some(more) = case["also_breaks"].as_array() {
        v.extend(more.iter().map(|r| r.as_str().unwrap().to_owned()));
    }
    v
}

#[test]
fn every_handed_off_vector_is_rejected_with_its_rule() {
    let doc = read_json("tools/vectors/handed-off-rules.json");
    assert_eq!(doc["format"], "pr-handed-off-rules/1");
    let mut rules = Vec::new();
    let mut checked = Vec::new();
    for e in doc["handed_off"].as_array().unwrap() {
        if e["owner"] != "C-03" {
            continue;
        }
        let rule = e["rule_id"].as_str().unwrap();
        rules.push(rule.to_owned());
        for v in e["vectors"].as_array().unwrap() {
            let id = v.as_str().unwrap();
            let structure = id.split_once('/').unwrap().0;
            assert!(
                STRUCTURES.contains(&structure),
                "{id}: structure not covered here"
            );
            let case = spec_case(id);
            assert_eq!(case["valid"], false, "{id}");
            assert_eq!(case["fails"], "rule", "{id}");
            let allowed = allowed_rules(&case);
            assert!(
                allowed.iter().any(|r| r == rule),
                "{id}: listed under {rule}"
            );
            let bytes = spec_vector(id);
            assert!(decodes(structure, &bytes), "{id}: pr-format must accept it");
            let err = account_check(structure, &bytes).expect_err(id);
            let got = err
                .rule_id()
                .unwrap_or_else(|| panic!("{id}: {err:?} names no rule"));
            assert!(
                allowed.iter().any(|r| r == got),
                "{id}: rejected as {got} ({err:?}), allowed {allowed:?}"
            );
            eprintln!("{id}: {err:?}");
            checked.push(id.to_owned());
        }
    }
    rules.sort();
    assert_eq!(
        rules,
        [
            "chain-current-ik",
            "chain-device-unique",
            "chain-head-hash",
            "chain-page-linked",
            "chain-revoke-target",
            "chain-rotation-order",
            "chain-signature",
            "chain-signer-valid",
            "create-account-genesis",
            "envelope-update-entry",
            "recovery-update-entry",
            "rekey-atomic",
            "rekey-entry",
            "restore-envelope",
        ]
    );
    // The vectors named in the C-03 card and the SCR-08 history vectors.
    for id in [
        "BootstrapResponse/old-ik-after-rotation",
        "ChainListResponse/old-ik-after-rotation",
        "ChainListResponse/second-rotation-old-genesis-ik",
        "ChainListResponse/excluded-device-adds",
        "ChainListResponse/excluded-device-revokes",
        "ChainListResponse/revoked-device-signs",
        "ChainListResponse/revoked-device-renames",
        "ChainListResponse/excluded-device-renames",
        "ChainListResponse/rename-forged-signer",
        "ChainListResponse/revoked-id-readded",
        "ChainListResponse/revoke-unknown-device",
        "ChainListResponse/wrong-device-key",
        "ChainListResponse/signature-in-hash-link",
        "ChainListResponse/head-hash-over-signed",
        "ChainListResponse/begin-skips-epoch",
        "ChainListResponse/end-of-replaced-rotation",
        "ChainListResponse/end-before-rotate",
        "ChainListResponse/end-wrong-epoch",
        "ChainListResponse/remaining-unknown-device",
        "ChainListResponse/signer-not-remaining",
        "SignedChainEntry/genesis-wrong-ik-signature",
        "SignedChainEntry/rotate-new-ik-not-signing",
        "EnvelopeUpdateRequest/hash-mismatch",
        "RecoveryUpdateRequest/hash-mismatch",
        "RestoreUploadRequest/key-envelope-mismatch",
    ] {
        assert!(checked.iter().any(|c| c == id), "{id} was not checked");
    }
    assert_eq!(checked.len(), 25);
}

#[test]
fn every_valid_vector_of_those_structures_passes() {
    let mut passed = 0;
    for structure in STRUCTURES {
        let doc = vector_file(structure);
        for v in doc["vectors"].as_array().unwrap() {
            if v["valid"] != true {
                continue;
            }
            let bytes = unhex(v["cbor"].as_str().unwrap());
            assert_eq!(
                account_check(structure, &bytes),
                Ok(()),
                "{structure}/{}",
                v["id"]
            );
            passed += 1;
        }
    }
    assert!(passed >= 20, "only {passed} valid vectors");
}

/// Rule vectors of these structures that pr-format already rejects are not
/// accepted by pr-account either when they decode at all (they do not), and
/// the pr-format part stays pr-format's: decoding fails at the rule stage.
#[test]
fn pr_format_keeps_its_parts() {
    for structure in STRUCTURES {
        let doc = vector_file(structure);
        for v in doc["vectors"].as_array().unwrap() {
            if v["valid"] == true || v["fails"] != "rule" {
                continue;
            }
            let id = format!("{structure}/{}", v["id"].as_str().unwrap());
            let handed = read_json("tools/vectors/handed-off-rules.json")["handed_off"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| {
                    e["vectors"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|x| x == id.as_str())
                });
            let bytes = unhex(v["cbor"].as_str().unwrap());
            assert_eq!(decodes(structure, &bytes), handed, "{id}");
        }
    }
}
