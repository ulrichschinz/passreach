// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The parts of split rules that `pr-format` enforces and that no spec
//! vector exercises on its own (ADR 0521, `tools/vectors/handed-off-rules.json`
//! names these tests). Each test takes a valid spec vector, changes one
//! value, and requires the encoder's self-check (ADR 0520) to refuse it with
//! the rule; the decoder gives the same verdict on the bytes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

use pr_format::*;
use serde_json::Value;
use std::path::PathBuf;

/// The valid vector `id` of `structure`, decoded.
fn valid<T: Wire>(id: &str) -> T {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap()).unwrap();
    let entry = manifest["structures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["structure"] == T::NAME)
        .unwrap();
    let file: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join(entry["file"].as_str().unwrap())).unwrap(),
    )
    .unwrap();
    let v = file["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == id && v["valid"] == true)
        .unwrap_or_else(|| panic!("{}/{id}: no such valid vector", T::NAME));
    let s = v["cbor"].as_str().unwrap();
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    T::decode(&bytes).unwrap()
}

/// `value` is refused by rule `rule`.
fn refused<T: Wire>(value: &T, rule: Rule) {
    assert_eq!(
        value.encode().err(),
        Some(EncodeError::Invalid(DecodeError::Rule(rule))),
        "{}",
        T::NAME
    );
}

/// `se` with its entry changed by `f` (re-embedded; signatures kept, which
/// `pr-format` does not verify).
fn edit(se: &SignedChainEntry, f: impl FnOnce(&mut ChainEntry)) -> SignedChainEntry {
    let mut e = se.entry().clone();
    f(&mut e);
    SignedChainEntry {
        content: Embedded::new(e).unwrap(),
        signatures: se.signatures.clone(),
    }
}

fn set_rotate_epoch(e: &mut ChainEntry, epoch: u32) {
    match &mut e.payload {
        ChainPayload::IdentityRotate(p) => p.epoch = epoch,
        other => panic!("not identity_rotate: {}", other.type_name()),
    }
}

#[test]
fn chain_list_head_below_page() {
    let mut c: ChainListResponse = valid("two-entries");
    assert!(c.encode().is_ok());
    c.head.seq = c.entries.last().unwrap().entry().seq - 1;
    refused(&c, Rule::ChainHeadHash);
}

#[test]
fn rotation_pair_epoch() {
    let mut c: ChainListResponse = valid("two-rotations");
    let i = c
        .entries
        .iter()
        .position(|e| matches!(e.entry().payload, ChainPayload::IdentityRotate(_)))
        .unwrap();
    c.entries[i] = edit(&c.entries[i], |e| set_rotate_epoch(e, 7));
    refused(&c, Rule::ChainRotationOrder);
}

#[test]
fn rotation_pair_in_upload() {
    let up: RestoreUploadRequest = valid("rotation-pair");
    assert!(up.encode().is_ok());
    // The same pair with another signer on identity_rotate.
    let mut other = up.clone();
    other.entries[1] = edit(&other.entries[1], |e| e.signer = Some([0xee; 16]));
    refused(&other, Rule::ChainRotationOrder);
    // identity_rotate first in an upload has no rotation_begin.
    let mut split = up;
    split.entries.remove(0);
    refused(&split, Rule::RestoreUpload);
}

#[test]
fn create_account_ids() {
    let base: CreateAccountRequest = valid("basic");
    let mut b = base.clone();
    b.pw_envelope.account_id[0] ^= 1;
    refused(&b, Rule::CreateAccountGenesis);
    let mut b = base.clone();
    b.key_envelope.account_id[0] ^= 1;
    refused(&b, Rule::CreateAccountGenesis);
    let mut b = base;
    b.genesis_entry = edit(&b.genesis_entry, |e| match &mut e.payload {
        ChainPayload::Genesis(g) => g.account_vault_id[0] ^= 1,
        _ => unreachable!(),
    });
    refused(&b, Rule::CreateAccountGenesis);
}

#[test]
fn recovery_update_account() {
    let mut b: RecoveryUpdateRequest = valid("basic");
    assert!(b.encode().is_ok());
    b.recovery_envelope.account_id[0] ^= 1;
    refused(&b, Rule::RecoveryUpdateEntry);
}

#[test]
fn rekey_epoch_and_signer() {
    let base: RekeyRequest = valid("basic");
    assert!(base.encode().is_ok());
    let mut b = base.clone();
    b.identity_rotate = edit(&b.identity_rotate, |e| e.signer = Some([0xee; 16]));
    refused(&b, Rule::RekeyAtomic);
    let mut b = base.clone();
    let epoch = b.key_envelope.epoch + 1;
    b.identity_rotate = edit(&b.identity_rotate, |e| set_rotate_epoch(e, epoch));
    b.key_envelope.epoch = epoch;
    refused(&b, Rule::RekeyAtomic);
    // A grant for the signer itself.
    let mut b = base.clone();
    let mut g = b.grants[0].clone();
    g.device_id = b.rotation_begin.entry().signer.unwrap();
    b.grants.push(g);
    b.grants.sort_by_key(|g| g.device_id);
    refused(&b, Rule::RekeyGrants);
    // Grants out of order.
    let mut b = base;
    let mut g = b.grants[0].clone();
    g.device_id = [0; 16];
    b.grants.push(g);
    refused(&b, Rule::RekeyGrants);
}

#[test]
fn commits_head_below_page() {
    let mut c: CommitsResponse = valid("two-commits");
    assert!(c.encode().is_ok());
    c.head.counter = c.commits.last().unwrap().content.value().counter - 1;
    refused(&c, Rule::CommitsHeadHash);
}

#[test]
fn push_record_of_other_vault() {
    let mut p: CommitPushRequest = valid("basic");
    assert!(p.encode().is_ok());
    p.records[0].vault_id[0] ^= 1;
    refused(&p, Rule::PushRecordsMatchOps);
}

#[test]
fn bootstrap_head_is_unpaired_begin() {
    let mut b: BootstrapResponse = valid("with-recovery");
    let i = b
        .chain
        .iter()
        .position(|e| matches!(e.entry().payload, ChainPayload::RotationBegin(_)))
        .unwrap();
    b.chain.truncate(i + 1);
    b.head_seq = b.chain[i].entry().seq;
    refused(&b, Rule::ChainRotationOrder);
    // A page that ends in rotation_begin below the head is fine: its
    // identity_rotate is on the next page.
    b.head_seq += 1;
    assert!(b.encode().is_ok());
}

/// `vg` with its genesis commit changed by `f` (re-embedded; the signature
/// is kept, which `pr-format` does not verify).
fn edit_commit(vg: &mut VaultGenesis, f: impl FnOnce(&mut Commit)) {
    let mut c = vg.commit.content.value().clone();
    f(&mut c);
    vg.commit = Signed {
        content: Embedded::new(c).unwrap(),
        signature: vg.commit.signature.clone(),
    };
}

/// SCR-03: both vault genesis commits of an account creation are authored by
/// the genesis account and signer at `author_chain_seq` 0. The vectors
/// `vault-genesis-chain-seq-1` and `vault-genesis-other-device` cover the
/// seq and the device; this covers the account and each vault on its own.
#[test]
fn create_account_vault_authors() {
    let base: CreateAccountRequest = valid("basic");
    assert!(base.encode().is_ok());
    let mut b = base.clone();
    edit_commit(&mut b.account_vault, |c| c.author_account_id[0] ^= 1);
    refused(&b, Rule::CreateAccountGenesis);
    let mut b = base.clone();
    edit_commit(&mut b.personal_vault, |c| c.author_account_id[0] ^= 1);
    refused(&b, Rule::CreateAccountGenesis);
    let mut b = base.clone();
    edit_commit(&mut b.personal_vault, |c| c.author_device_id[0] ^= 1);
    refused(&b, Rule::CreateAccountGenesis);
    let mut b = base;
    edit_commit(&mut b.personal_vault, |c| c.author_chain_seq = 1);
    refused(&b, Rule::CreateAccountGenesis);
}

/// SCR-03: all entries of a chain page belong to one account
/// (`chain-page-linked`); the vector `RestoreUploadRequest/two-accounts`
/// covers uploads, this covers delivered pages.
#[test]
fn chain_page_one_account() {
    let mut c: ChainListResponse = valid("two-entries");
    assert!(c.encode().is_ok());
    c.entries[1] = edit(&c.entries[1], |e| e.account_id[0] ^= 1);
    refused(&c, Rule::ChainPageLinked);
    let mut b: BootstrapResponse = valid("with-recovery");
    assert!(b.encode().is_ok());
    let last = b.chain.len() - 1;
    b.chain[last] = edit(&b.chain[last], |e| e.account_id[0] ^= 1);
    refused(&b, Rule::ChainPageLinked);
}
