// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A password KDF output derived outside the process (the browser's
//! discarded KDF instance, ADR 0304/0544/0696): it fixes the salt of a new
//! envelope and refuses any other salt or parameters (fail closed).

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

use pr_account::{
    AccountError, AccountSecretKey, DerivedPassword, Password, PasswordKey, seal_pw_envelope,
};
use pr_crypto::{KdfParams, SymmetricKey};

fn kdf() -> KdfParams {
    KdfParams::new(65_536, 3, KdfParams::P).expect("floor parameters")
}

#[test]
fn derived_output_fixes_the_envelope_salt() {
    let salt = [7u8; 32];
    let pw = DerivedPassword::new(salt, &kdf(), SymmetricKey::from_bytes(&[9; 32]));
    let urk = SymmetricKey::from_bytes(&[1; 32]);
    let ask = AccountSecretKey::from_bytes(&[2; 32]);
    let (env, _k_auth) = seal_pw_envelope(&[3; 16], &urk, &ask, &pw, kdf(), 1, 1).expect("seal");
    assert_eq!(env.salt, salt);
    assert_eq!(env.kdf.m_kib, 65_536);
    assert_eq!(env.kdf.t, 3);
}

#[test]
fn derived_output_refuses_other_salt_or_parameters() {
    let pw = DerivedPassword::new([7; 32], &kdf(), SymmetricKey::from_bytes(&[9; 32]));
    assert_eq!(
        pw.argon2id(&[7; 32], &kdf()).expect("same").as_bytes(),
        &[9; 32]
    );
    assert!(matches!(
        pw.argon2id(&[8; 32], &kdf()),
        Err(AccountError::KdfMismatch)
    ));
    let stronger = KdfParams::new(65_536, 4, KdfParams::P).expect("params");
    assert!(matches!(
        pw.argon2id(&[7; 32], &stronger),
        Err(AccountError::KdfMismatch)
    ));
    let bigger = KdfParams::new(131_072, 3, KdfParams::P).expect("params");
    assert!(matches!(
        pw.argon2id(&[7; 32], &bigger),
        Err(AccountError::KdfMismatch)
    ));
}

#[test]
fn derived_output_equals_the_in_process_kdf() {
    let salt = [5u8; 32];
    let p = Password::from_nfkc("correct horse battery staple".to_owned());
    assert!(p.fixed_salt().is_none());
    let here = p.argon2id(&salt, &kdf()).expect("argon2id");
    let elsewhere = pr_crypto::argon2id(p.as_bytes(), &salt, &kdf()).expect("argon2id");
    let d = DerivedPassword::new(salt, &kdf(), elsewhere);
    assert_eq!(d.fixed_salt(), Some(salt));
    assert_eq!(
        d.argon2id(&salt, &kdf()).expect("same").as_bytes(),
        here.as_bytes()
    );
}
