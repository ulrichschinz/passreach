// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Negative tests of C-01: every changed byte gives exactly `Decrypt`
//! (opening paths) or `BadSignature` (verification).
//!
//! In an optimised build (`just crypto-diff`) every byte position is
//! changed; a debug build (`just test`) changes every 13th position, because
//! one composite verification there takes about 20 ms. `aead_open` is
//! covered exhaustively by its unit tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test: a failed check aborts the test (clippy.toml exempts only #[test] fns)"
)]

use pr_crypto::{
    Error, KemPrivateKey, SealInfo, SealLabel, SigningKey, hazmat, kem_decap, labels, open_from,
    seal_to, verify,
};

fn step() -> usize {
    if cfg!(debug_assertions) { 13 } else { 1 }
}

fn positions(len: usize) -> impl Iterator<Item = usize> {
    (0..len).step_by(step()).chain([len - 1])
}

#[test]
fn every_changed_byte_of_a_seal_to_output_is_decrypt() {
    let sk = KemPrivateKey::from_seed(&[1; 32]).unwrap();
    let info = SealInfo::new(SealLabel::Rekey, sk.public_key(), [2; 16], 3);
    let s = seal_to(sk.public_key(), &info, &[0x42; 64]).unwrap();
    assert_eq!(
        open_from(&sk, &info, &s.kem_ct, &s.sealed)
            .unwrap()
            .expose(),
        &[0x42; 64]
    );
    for i in positions(s.kem_ct.len()) {
        for bit in [0x01, 0x80] {
            let mut bad = s.kem_ct;
            bad[i] ^= bit;
            assert_eq!(
                open_from(&sk, &info, &bad, &s.sealed).unwrap_err(),
                Error::Decrypt,
                "kem_ct byte {i}"
            );
        }
    }
    for i in 0..s.sealed.len() {
        let mut bad = s.sealed.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            open_from(&sk, &info, &s.kem_ct, &bad).unwrap_err(),
            Error::Decrypt,
            "sealed byte {i}"
        );
    }
    // Every byte of info (the encoded SealInfo the recipient recomputes).
    let enc = info.encode();
    for i in 0..enc.len() {
        let mut bad = enc.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            hazmat::open_from_info_bytes(&sk, &bad, &s.kem_ct, &s.sealed).unwrap_err(),
            Error::Decrypt,
            "info byte {i}"
        );
    }
    // Truncation and extension.
    assert_eq!(
        open_from(&sk, &info, &s.kem_ct[..1664], &s.sealed).unwrap_err(),
        Error::Decrypt
    );
    assert_eq!(
        open_from(&sk, &info, &s.kem_ct, &s.sealed[..79]).unwrap_err(),
        Error::Decrypt
    );
    let longer = [&s.sealed[..], &[0]].concat();
    assert_eq!(
        open_from(&sk, &info, &s.kem_ct, &longer).unwrap_err(),
        Error::Decrypt
    );
    // Another recipient key.
    let other = KemPrivateKey::from_seed(&[9; 32]).unwrap();
    assert_eq!(
        open_from(&other, &info, &s.kem_ct, &s.sealed).unwrap_err(),
        Error::Decrypt
    );
}

#[test]
fn every_changed_byte_of_a_kem_ciphertext_changes_or_rejects_the_secret() {
    let sk = KemPrivateKey::from_seed(&[4; 32]).unwrap();
    let (ss, ct) = pr_crypto::kem_encap(sk.public_key()).unwrap();
    for i in positions(ct.len()) {
        let mut bad = ct;
        bad[i] ^= 0x01;
        match kem_decap(&sk, &bad) {
            // Implicit rejection (ML-KEM part) or another point: a different secret.
            Ok(other) => assert_ne!(other.as_bytes(), ss.as_bytes(), "kem_ct byte {i}"),
            Err(e) => assert_eq!(e, Error::Decrypt, "kem_ct byte {i}"),
        }
    }
    // The point encoding byte and wrong lengths are explicit rejections.
    let mut compressed = ct;
    compressed[1568] = 0x02;
    assert_eq!(kem_decap(&sk, &compressed).unwrap_err(), Error::Decrypt);
    assert_eq!(kem_decap(&sk, &ct[..1664]).unwrap_err(), Error::Decrypt);
    assert_eq!(
        kem_decap(&sk, &[&ct[..], &[0]].concat()).unwrap_err(),
        Error::Decrypt
    );
}

#[test]
fn every_changed_byte_of_a_signature_message_or_label_is_bad_signature() {
    let sk = SigningKey::from_seed_bytes(&[7; 80]).unwrap();
    let vk = sk.verifying_key();
    let msg = b"commit bytes".to_vec();
    let sig = sk.sign(labels::COMMIT, &msg).unwrap();
    assert!(verify(vk, labels::COMMIT, &msg, &sig).is_ok());
    for i in positions(sig.len()) {
        let mut bad = sig.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            verify(vk, labels::COMMIT, &msg, &bad),
            Err(Error::BadSignature),
            "sig byte {i}"
        );
    }
    for i in 0..msg.len() {
        let mut bad = msg.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            verify(vk, labels::COMMIT, &bad, &sig),
            Err(Error::BadSignature),
            "msg byte {i}"
        );
    }
    let label = labels::COMMIT.as_str().as_bytes();
    for i in 0..label.len() {
        let mut bad = label.to_vec();
        bad[i] ^= 0x01;
        assert_eq!(
            hazmat::verify_label_bytes(vk, &bad, &msg, &sig),
            Err(Error::BadSignature),
            "label byte {i}"
        );
    }
    // Every byte of the public key: rejected on import or the signature fails.
    let pk = vk.as_bytes();
    for i in positions(pk.len()) {
        let mut bad = *pk;
        bad[i] ^= 0x01;
        if let Ok(k) = pr_crypto::VerifyingKey::from_bytes(&bad) {
            assert_eq!(
                verify(&k, labels::COMMIT, &msg, &sig),
                Err(Error::BadSignature),
                "pk byte {i}"
            );
        }
    }
}
