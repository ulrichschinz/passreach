// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The handed-off rule parts without a spec vector of their own
//! (`create-account-genesis`, `rekey-entry`, `rekey-atomic`, and further
//! cases of `restore-envelope`, `envelope-update-entry`,
//! `recovery-update-entry`, `chain-page-linked`): valid spec vectors with
//! one planted defect each, re-signed with the placeholder keys where the
//! defect touches signed bytes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_account::{AccountError, PlaceholderKey, checks, sign_entry};
use pr_format::{
    ChainPayload, CreateAccountRequest, EnvelopeUpdateRequest, RecoveryUpdateRequest, RekeyRequest,
    RestoreUploadRequest, Rule, SignedChainEntry, Wire,
};

fn rule_of(r: Result<(), AccountError>) -> &'static str {
    r.unwrap_err().rule_id().unwrap()
}

/// Re-sign `se` after `edit` with placeholder signatures by `keys` (public
/// bytes).
fn resign(
    se: &SignedChainEntry,
    keys: &[&[u8]],
    edit: impl FnOnce(&mut pr_format::ChainEntry),
) -> SignedChainEntry {
    let mut e = se.entry().clone();
    edit(&mut e);
    let ks: Vec<PlaceholderKey> = keys.iter().map(|k| PlaceholderKey::new(k)).collect();
    let refs: Vec<&dyn pr_account::EntrySigner> = ks
        .iter()
        .map(|k| k as &dyn pr_account::EntrySigner)
        .collect();
    sign_entry(e, &refs).unwrap()
}

#[test]
fn create_account_envelope_hashes() {
    let base = CreateAccountRequest::decode(&spec_vector("CreateAccountRequest/basic")).unwrap();
    assert!(checks::check_create_account(&base, &MOCK).is_ok());
    let mut r = base.clone();
    r.pw_envelope.created_at += 1;
    assert_eq!(
        rule_of(checks::check_create_account(&r, &MOCK)),
        "create-account-genesis"
    );
    let mut r = base.clone();
    r.key_envelope.sealed_identity.nonce[0] ^= 1;
    assert_eq!(
        rule_of(checks::check_create_account(&r, &MOCK)),
        "create-account-genesis"
    );
    let mut r = base.clone();
    r.key_envelope.epoch = 1;
    assert_eq!(
        rule_of(checks::check_create_account(&r, &MOCK)),
        "create-account-genesis"
    );
    // A genesis entry signed by another IK.
    let ChainPayload::Genesis(g) = &base.genesis_entry.entry().payload else {
        panic!()
    };
    let mut r = base.clone();
    r.genesis_entry = resign(
        &base.genesis_entry,
        &[&[0x77; 2689], &g.device.sig_pub],
        |_| {},
    );
    assert_eq!(
        rule_of(checks::check_create_account(&r, &MOCK)),
        "chain-signature"
    );
    // Not a genesis entry (built in memory; pr-format refuses the bytes).
    let mut r = base.clone();
    r.genesis_entry =
        SignedChainEntry::decode(&spec_vector("SignedChainEntry/device-add")).unwrap();
    assert_eq!(
        rule_of(checks::check_create_account(&r, &MOCK)),
        "create-account-genesis"
    );
}

#[test]
fn rekey_hashes_and_link() {
    let base = RekeyRequest::decode(&spec_vector("RekeyRequest/basic")).unwrap();
    assert!(checks::check_rekey_request(&base, &MOCK).is_ok());
    let mut r = base.clone();
    r.pw_envelope.envelope_version += 1;
    assert_eq!(
        rule_of(checks::check_rekey_request(&r, &MOCK)),
        "rekey-entry"
    );
    let mut r = base.clone();
    r.key_envelope.sealed_identity.ct[0] ^= 1;
    assert_eq!(
        rule_of(checks::check_rekey_request(&r, &MOCK)),
        "rekey-entry"
    );
    let mut r = base.clone();
    r.pw_envelope.account_id = [0xee; 16];
    assert_eq!(
        rule_of(checks::check_rekey_request(&r, &MOCK)),
        "rekey-entry"
    );
    // identity_rotate linked over the signed bytes of rotation_begin.
    let ChainPayload::IdentityRotate(p) = &base.identity_rotate.entry().payload else {
        panic!()
    };
    let signed = base.rotation_begin.encode().unwrap();
    let mut r = base.clone();
    r.identity_rotate = resign(
        &base.identity_rotate,
        &[&[1; 2689], &[2; 2689], &p.ik_sig_pub],
        |e| {
            e.prev_hash = pr_crypto::h(&signed);
        },
    );
    assert_eq!(
        rule_of(checks::check_rekey_request(&r, &MOCK)),
        "rekey-atomic"
    );
    // The new IK does not sign its own entry.
    let mut r = base.clone();
    r.identity_rotate.signatures[2] = r.identity_rotate.signatures[0].clone();
    assert_eq!(
        rule_of(checks::check_rekey_request(&r, &MOCK)),
        "chain-signature"
    );
    // Entries of the wrong types (in memory).
    let mut r = base.clone();
    r.rotation_begin = base.identity_rotate.clone();
    assert_eq!(
        rule_of(checks::check_rekey_request(&r, &MOCK)),
        "rekey-atomic"
    );
}

#[test]
fn envelope_and_recovery_updates() {
    let e = EnvelopeUpdateRequest::decode(&spec_vector("EnvelopeUpdateRequest/basic")).unwrap();
    assert!(checks::check_envelope_update(&e, &MOCK).is_ok());
    let mut r = e.clone();
    r.pw_envelope.account_id = [0xee; 16];
    assert_eq!(
        rule_of(checks::check_envelope_update(&r, &MOCK)),
        "envelope-update-entry"
    );
    let rec = RecoveryUpdateRequest::decode(&spec_vector("RecoveryUpdateRequest/basic")).unwrap();
    assert!(checks::check_recovery_update(&rec, &MOCK).is_ok());
    let mut r = e.clone();
    r.entry = rec.entry.clone();
    assert_eq!(
        rule_of(checks::check_envelope_update(&r, &MOCK)),
        "envelope-update-entry"
    );
    let mut r = rec.clone();
    r.entry = e.entry.clone();
    assert_eq!(
        rule_of(checks::check_recovery_update(&r, &MOCK)),
        "recovery-update-entry"
    );
    let mut r = rec.clone();
    r.recovery_envelope.account_id = [0xee; 16];
    assert_eq!(
        rule_of(checks::check_recovery_update(&r, &MOCK)),
        "recovery-update-entry"
    );
}

#[test]
fn restore_upload_envelopes_and_links() {
    for id in [
        "rotation-pair",
        "password-change",
        "recovery-set",
        "no-envelopes",
    ] {
        let r = RestoreUploadRequest::decode(&spec_vector(&format!("RestoreUploadRequest/{id}")))
            .unwrap();
        assert!(checks::check_restore_upload(&r, &MOCK).is_ok(), "{id}");
    }
    let base =
        RestoreUploadRequest::decode(&spec_vector("RestoreUploadRequest/rotation-pair")).unwrap();
    let mut r = base.clone();
    r.pw_envelope.as_mut().unwrap().created_at += 1;
    assert_eq!(
        rule_of(checks::check_restore_upload(&r, &MOCK)),
        "restore-envelope"
    );
    let mut r = base.clone();
    r.key_envelope = None;
    assert_eq!(
        rule_of(checks::check_restore_upload(&r, &MOCK)),
        "restore-envelope"
    );
    let rec =
        RestoreUploadRequest::decode(&spec_vector("RestoreUploadRequest/recovery-set")).unwrap();
    let mut r = rec.clone();
    r.recovery_envelope.as_mut().unwrap().created_at += 1;
    assert_eq!(
        rule_of(checks::check_restore_upload(&r, &MOCK)),
        "restore-envelope"
    );
    // A broken prev_hash link inside the upload.
    let ChainPayload::IdentityRotate(p) = &base.entries[1].entry().payload else {
        panic!()
    };
    let mut r = base.clone();
    r.entries[1] = resign(
        &base.entries[1],
        &[&[1; 2689], &[2; 2689], &p.ik_sig_pub],
        |e| e.prev_hash = [5; 32],
    );
    assert_eq!(
        rule_of(checks::check_restore_upload(&r, &MOCK)),
        "chain-page-linked"
    );
    let mut r = base.clone();
    r.entries[1] = resign(
        &base.entries[1],
        &[&[1; 2689], &[2; 2689], &p.ik_sig_pub],
        |e| e.account_id = [0xee; 16],
    );
    assert_eq!(
        rule_of(checks::check_restore_upload(&r, &MOCK)),
        "chain-page-linked"
    );
    let mut r = base.clone();
    r.entries[1] = resign(
        &base.entries[1],
        &[&[1; 2689], &[2; 2689], &p.ik_sig_pub],
        |e| e.seq += 1,
    );
    assert_eq!(
        rule_of(checks::check_restore_upload(&r, &MOCK)),
        "chain-page-linked"
    );
    assert_eq!(Rule::RestoreEnvelope.id(), "restore-envelope");
}
