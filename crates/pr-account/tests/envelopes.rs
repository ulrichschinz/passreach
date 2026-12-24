// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Password, key and recovery envelopes; account creation, password change,
//! kit login and recovery (`spec/protocol.md` §4, §9.2, ADR 0125).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_account::{
    AccountError, AccountSecretKey, ChainRule, ChainState, DeviceOrigin, Password, RecoveryCode,
    RecoveryPath, apply_envelope_update, apply_recovery_update, change_password, check_pw_envelope,
    device_add, device_add_recovery, device_revoke, emergency_kit, envelope_kdf, kit_login,
    open_key_envelope, open_pw_envelope, open_recovery_envelope, password_unlock, pw_envelope_hash,
    recovery_path, recovery_unlock, revoke_recovery, set_recovery, unlock_identity,
};
use pr_crypto::{KdfParams, SymmetricKey};
use pr_format::{VaultHeads, Wire};

#[test]
fn new_account_opens_with_password_and_ask() {
    let a = account();
    assert_eq!(a.state.head_seq(), 0);
    assert_eq!(a.state.account_id(), &a.account_id);
    assert_eq!(a.state.account_vault_id(), &a.account_vault_id);
    assert_eq!(
        *a.state.genesis_hash(),
        pr_crypto::h(a.genesis.hash_input())
    );
    assert_eq!(
        a.state.pw_envelope_hash(),
        &pw_envelope_hash(&a.pw_envelope).unwrap()
    );
    let u = open_pw_envelope(
        &a.state,
        &a.pw_envelope,
        &a.key_envelope,
        &password(),
        &a.ask,
    )
    .unwrap();
    assert!(u.urk.ct_eq(&a.urk));
    assert!(u.k_auth.ct_eq(&a.k_auth));
    assert_eq!(format!("{u:?}"), "Unlocked(..)");
    let keys = unlock_identity(&a.state, &a.key_envelope, u.urk).unwrap();
    assert!(keys.ask.ct_eq(&a.ask));
    assert_eq!(
        keys.identity_sig.verifying_key().as_bytes(),
        a.state.ik_sig_pub()
    );
    assert_eq!(
        keys.identity_kem.public_key().as_bytes(),
        a.state.ik_kem_pub()
    );
    assert_eq!(format!("{keys:?}"), "AccountKeys(..)");
    assert!(format!("{a:?}").starts_with("NewAccount"));
    let d = a.state.device(&device_id(0)).unwrap();
    assert_eq!(d.origin, DeviceOrigin::Genesis);
    assert!(d.is_active() && d.cutoff().is_none() && d.inactive_from().is_none());
}

#[test]
fn wrong_password_or_ask_is_one_error() {
    let a = account();
    let wrong = Password::new("correct horse battery stapl");
    assert_eq!(
        open_pw_envelope(&a.state, &a.pw_envelope, &a.key_envelope, &wrong, &a.ask).unwrap_err(),
        AccountError::Decrypt
    );
    let other_ask = AccountSecretKey::from_bytes(&[9; 32]);
    assert_eq!(
        open_pw_envelope(
            &a.state,
            &a.pw_envelope,
            &a.key_envelope,
            &password(),
            &other_ask
        )
        .unwrap_err(),
        AccountError::Decrypt
    );
    assert_eq!(format!("{wrong:?}"), "Password(..)");
}

/// A device of the account anchors an envelope that the user's password opens
/// but that holds another key than the URK (ADR 0816): the same error, in
/// every way of opening it. So does a recovery envelope.
#[test]
fn an_envelope_with_a_false_urk_is_the_same_error() {
    let a = account();
    let urk = SymmetricKey::generate().unwrap();
    let (req, st) = change_password(
        &a.state,
        a.device.signer(),
        &urk,
        &a.ask,
        &password(),
        fast_kdf(),
        2,
        T0 + 1,
        &REAL,
    )
    .unwrap();
    let (env, key_env) = (&req.pw_envelope, &a.key_envelope);
    let r = open_pw_envelope(&st, env, key_env, &password(), &a.ask);
    assert_eq!(r.unwrap_err(), AccountError::Decrypt);
    let r = password_unlock(&st, env, key_env, &password(), &a.ask);
    assert_eq!(r.unwrap_err(), AccountError::Decrypt);
    let kit = emergency_kit(&st, vec!["https://example.test".into()], [1; 32], &a.ask).unwrap();
    let r = kit_login(&kit, &st, env, key_env, &password());
    assert_eq!(r.unwrap_err(), AccountError::Decrypt);
    // A key envelope the chain does not name is the server's doing.
    let mut other = a.key_envelope.clone();
    other.sealed_identity.nonce[0] ^= 1;
    let r = open_pw_envelope(&a.state, &a.pw_envelope, &other, &password(), &a.ask);
    assert_eq!(r.unwrap_err(), AccountError::EnvelopeNotAnchored);
    let code = RecoveryCode::generate().unwrap();
    let (req, st) = set_recovery(&a.state, a.device.signer(), &urk, &code, T0, &REAL).unwrap();
    let r = recovery_unlock(&st, &req.recovery_envelope, &a.key_envelope, &code);
    assert_eq!(r.unwrap_err(), AccountError::Decrypt);
}

/// The server serves an envelope the chain does not anchor: weaker KDF
/// parameters, an older envelope, another account. All are refused before
/// Argon2id runs.
#[test]
fn unanchored_envelopes_are_refused_before_the_kdf() {
    let a = account();
    let strong = KdfParams::new(KdfParams::MIN_M_KIB, 5, 1).unwrap();
    let (req, st) = change_password(
        &a.state,
        a.device.signer(),
        &a.urk,
        &a.ask,
        &password(),
        strong,
        2,
        T0 + 1,
        &REAL,
    )
    .unwrap();
    // Downgrade: the old, weaker envelope (t = 3) after the change to t = 5.
    assert_eq!(
        check_pw_envelope(&st, &a.pw_envelope).unwrap_err(),
        AccountError::EnvelopeNotAnchored
    );
    assert!(open_pw_envelope(&st, &req.pw_envelope, &a.key_envelope, &password(), &a.ask).is_ok());
    assert_eq!(envelope_kdf(&req.pw_envelope).unwrap(), strong);
    // Below the floor in memory (the decoder already refuses such bytes).
    let mut weak = req.pw_envelope.clone();
    weak.kdf.t = 2;
    assert_eq!(envelope_kdf(&weak).unwrap_err(), AccountError::WeakKdf);
    weak.kdf.t = 3;
    weak.kdf.m_kib = u64::from(u32::MAX) + 1;
    assert_eq!(envelope_kdf(&weak).unwrap_err(), AccountError::WeakKdf);
    // Another account.
    let mut other = req.pw_envelope.clone();
    other.account_id = [0xee; 16];
    assert_eq!(
        check_pw_envelope(&st, &other).unwrap_err(),
        AccountError::AccountMismatch
    );
    // Applied on another replica, the same request moves its anchor.
    let replica = apply_envelope_update(&a.state, &req, &REAL).unwrap();
    assert_eq!(replica, st);
    let mut bad = req.clone();
    bad.pw_envelope = a.pw_envelope.clone();
    assert_eq!(
        apply_envelope_update(&a.state, &bad, &REAL)
            .unwrap_err()
            .rule_id(),
        Some("envelope-update-entry")
    );
}

#[test]
fn key_envelope_is_anchored_and_bound_to_the_urk() {
    let a = account();
    assert!(open_key_envelope(&a.state, &a.key_envelope, &a.urk).is_ok());
    let other = SymmetricKey::from_bytes(&[1; 32]);
    assert_eq!(
        open_key_envelope(&a.state, &a.key_envelope, &other).unwrap_err(),
        AccountError::Decrypt
    );
    let mut moved = a.key_envelope.clone();
    moved.epoch = 1;
    assert_eq!(
        open_key_envelope(&a.state, &moved, &a.urk).unwrap_err(),
        AccountError::EnvelopeNotAnchored
    );
    moved.account_id = [0xee; 16];
    assert_eq!(
        open_key_envelope(&a.state, &moved, &a.urk).unwrap_err(),
        AccountError::AccountMismatch
    );
}

#[test]
fn recovery_envelope_validity_follows_the_chain() {
    let a = account();
    let code = RecoveryCode::from_bytes(&[3; 32]);
    let (req, st) =
        set_recovery(&a.state, a.device.signer(), &a.urk, &code, T0 + 1, &REAL).unwrap();
    assert!(st.recovery_envelope_hash().is_some());
    let urk = open_recovery_envelope(&st, &req.recovery_envelope, &code).unwrap();
    assert!(urk.ct_eq(&a.urk));
    assert_eq!(
        req.recovery_auth.expose(),
        code.recovery_auth().unwrap().as_bytes()
    );
    assert_eq!(
        open_recovery_envelope(
            &st,
            &req.recovery_envelope,
            &RecoveryCode::from_bytes(&[4; 32])
        )
        .unwrap_err(),
        AccountError::Decrypt
    );
    // Not valid before the recovery_set entry, nor after recovery_revoke.
    assert_eq!(
        open_recovery_envelope(&a.state, &req.recovery_envelope, &code).unwrap_err(),
        AccountError::RecoveryNotValid
    );
    let (_, revoked) = revoke_recovery(&st, a.device.signer(), T0 + 2, &REAL).unwrap();
    assert!(revoked.recovery_envelope_hash().is_none());
    assert_eq!(
        open_recovery_envelope(&revoked, &req.recovery_envelope, &code).unwrap_err(),
        AccountError::RecoveryNotValid
    );
    let mut other = req.recovery_envelope.clone();
    other.account_id = [0xee; 16];
    assert_eq!(
        open_recovery_envelope(&st, &other, &code).unwrap_err(),
        AccountError::AccountMismatch
    );
    assert_eq!(apply_recovery_update(&a.state, &req, &REAL).unwrap(), st);
    let mut bad = req.clone();
    bad.recovery_envelope.created_at += 1;
    assert_eq!(
        apply_recovery_update(&a.state, &bad, &REAL)
            .unwrap_err()
            .rule_id(),
        Some("recovery-update-entry")
    );
    // The recovery login's key part.
    let keys = recovery_unlock(&st, &req.recovery_envelope, &a.key_envelope, &code).unwrap();
    assert!(keys.ask.ct_eq(&a.ask));
    assert!(RecoveryCode::generate().is_ok());
    assert_eq!(format!("{code:?}"), "RecoveryCode(..)");
}

/// Kit login on a fresh device (`spec/protocol.md` §9.2): the kit pins the
/// genesis hash, the chain verifies, the envelopes open, and the new device
/// enrols with `device_add_recovery` signed by the current `IK_sig`.
#[test]
fn kit_login_enrols_a_new_device() {
    let a = account();
    let (_, st) = device_add(&a.state, a.device.signer(), cert(1), T0 + 1, &REAL).unwrap();
    let kit = emergency_kit(
        &st,
        vec!["https://passreach.example:8443".into()],
        [0x11; 32],
        &a.ask,
    )
    .unwrap();
    let link = kit.link().unwrap();
    let parsed = pr_account::EmergencyKit::from_link(&link).unwrap();
    assert_eq!(parsed.genesis_hash, *st.genesis_hash());
    // The new device verifies from the pinned genesis hash.
    let chain = vec![a.genesis.clone()];
    let fresh = ChainState::verify_full(&chain, &parsed.genesis_hash, &REAL).unwrap();
    let (keys, k_auth) = kit_login(
        &parsed,
        &fresh,
        &a.pw_envelope,
        &a.key_envelope,
        &password(),
    )
    .unwrap();
    assert!(k_auth.ct_eq(&a.k_auth));
    let (_, enrolled) =
        device_add_recovery(&fresh, &keys.identity_sig, cert(5), T0 + 2, &REAL).unwrap();
    assert_eq!(
        enrolled.device(&device_id(5)).unwrap().origin,
        DeviceOrigin::Recovery
    );
    // A kit of another account or another genesis.
    let mut other = pr_account::EmergencyKit::from_link(&link).unwrap();
    other.account_id = [0xee; 16];
    assert_eq!(
        kit_login(&other, &fresh, &a.pw_envelope, &a.key_envelope, &password()).unwrap_err(),
        AccountError::AccountMismatch
    );
    let wrong_pin = ChainState::verify_full(&chain, &[0; 32], &REAL).unwrap_err();
    assert_eq!(wrong_pin.rule, ChainRule::GenesisMismatch);
    // A device key cannot sign device_add_recovery.
    let err = device_add_recovery(&fresh, &a.device.sig, cert(6), T0 + 3, &REAL).unwrap_err();
    assert_eq!(err.rule_id(), Some("chain-current-ik"));
}

/// ADR 0125: a device keeps its id only if it is active at the head and its
/// keys open; otherwise it enrols and revokes its old id only if active.
#[test]
fn recovery_path_on_an_enrolled_device() {
    let a = account();
    let (_, st) = device_add(&a.state, a.device.signer(), cert(1), T0 + 1, &REAL).unwrap();
    let me = device_id(1);
    assert_eq!(
        recovery_path(&st, Some(&me), true),
        RecoveryPath::KeepDevice
    );
    assert_eq!(
        recovery_path(&st, Some(&me), false),
        RecoveryPath::Enrol {
            revoke_old: Some(me)
        }
    );
    assert_eq!(
        recovery_path(&st, None, true),
        RecoveryPath::Enrol { revoke_old: None }
    );
    let (_, revoked) = device_revoke(
        &st,
        a.device.signer(),
        me,
        VaultHeads::default(),
        T0 + 2,
        &REAL,
    )
    .unwrap();
    assert_eq!(
        recovery_path(&revoked, Some(&me), true),
        RecoveryPath::Enrol { revoke_old: None }
    );
    // The kept id changes the password with its own DK_sig.
    let d1 = device_keys(1);
    let newpw = Password::new("a new password");
    let (req, st2) = change_password(
        &st,
        d1.signer(),
        &a.urk,
        &a.ask,
        &newpw,
        fast_kdf(),
        2,
        T0 + 3,
        &REAL,
    )
    .unwrap();
    assert_eq!(req.entry.entry().signer, Some(me));
    assert!(open_pw_envelope(&st2, &req.pw_envelope, &a.key_envelope, &newpw, &a.ask).is_ok());
    assert!(req.encode().is_ok());
    // A revoked device cannot.
    let err = change_password(
        &revoked,
        d1.signer(),
        &a.urk,
        &a.ask,
        &newpw,
        fast_kdf(),
        2,
        T0 + 3,
        &REAL,
    )
    .unwrap_err();
    assert_eq!(err, AccountError::DeviceNotActive);
}

#[test]
fn recovery_code_text_round_trip() {
    let code = pr_account::RecoveryCode::generate().unwrap();
    let text = code.to_text();
    assert!(text.starts_with("RC-"));
    assert_eq!(text.len(), 3 + 52 + 12);
    let back = pr_account::RecoveryCode::from_typed(&text).unwrap();
    assert_eq!(back.expose(), code.expose());
    let typed = text.to_lowercase().replace('-', " ");
    let back = pr_account::RecoveryCode::from_typed(&typed).unwrap();
    assert_eq!(back.expose(), code.expose());
    let compact: String = text.chars().skip(3).filter(|c| *c != '-').collect();
    assert!(pr_account::RecoveryCode::from_typed(&compact).is_ok());
    assert!(pr_account::RecoveryCode::from_typed(&text[..text.len() - 1]).is_err());
    assert!(pr_account::RecoveryCode::from_typed("RC-0000").is_err());
}

/// `spec/vectors/text/RecoveryCodeText.json` (SCR-11): the canonical text,
/// and the typed forms a reader accepts.
#[test]
fn recovery_code_text_spec_vectors() {
    let file = vector_file("RecoveryCodeText");
    let cases = file["vectors"].as_array().unwrap();
    assert!(cases.len() >= 9);
    for c in cases {
        let text = c["text"].as_str().unwrap();
        let read = pr_account::RecoveryCode::from_typed(text);
        assert_eq!(read.is_ok(), c["valid"] == true, "{}", c["id"]);
        let Ok(code) = read else { continue };
        let hex: String = code.expose().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(c["code"], hex.as_str());
        assert_eq!(code.to_text().as_str(), text);
        for t in c["typed"].as_array().unwrap() {
            let typed = pr_account::RecoveryCode::from_typed(t.as_str().unwrap()).unwrap();
            assert_eq!(typed.expose(), code.expose(), "{t}");
        }
    }
}

/// SCR-11 vectors of the printed form.
#[test]
fn recovery_code_text_vectors() {
    let mut b = [0u8; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = u8::try_from(i).unwrap();
    }
    let code = pr_account::RecoveryCode::from_bytes(&b);
    assert_eq!(
        code.to_text().as_str(),
        "RC-AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPQ"
    );
    let ff = pr_account::RecoveryCode::from_bytes(&[0xff; 32]);
    assert_eq!(
        ff.to_text().as_str(),
        "RC-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-777Q"
    );
    // Non-canonical trailing bits are refused.
    assert!(
        pr_account::RecoveryCode::from_typed(
            "RC-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777"
        )
        .is_err()
    );
}
