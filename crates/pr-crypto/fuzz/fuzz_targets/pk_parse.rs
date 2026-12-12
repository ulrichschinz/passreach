// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Public key parsers on arbitrary bytes: never panic; an accepted key
//! re-serialises to exactly the input; the own hpke::Kem parser agrees with
//! KemPublicKey. Also the seed importers.

#![no_main]

use hpke::Deserializable;
use libfuzzer_sys::fuzz_target;
use pr_crypto::hazmat::HpkePublicKey;
use pr_crypto::{KemPrivateKey, KemPublicKey, SigningKey, VerifyingKey};

fuzz_target!(|data: &[u8]| {
    let kem = KemPublicKey::from_bytes(data);
    if let Ok(k) = &kem {
        assert_eq!(&k.as_bytes()[..], data);
    }
    assert_eq!(HpkePublicKey::from_bytes(data).is_ok(), kem.is_ok());
    if let Ok(k) = VerifyingKey::from_bytes(data) {
        assert_eq!(&k.as_bytes()[..], data);
    }
    if let Ok(seed) = <&[u8; 32]>::try_from(data) {
        if let Ok(sk) = KemPrivateKey::from_seed(seed) {
            assert!(KemPublicKey::from_bytes(sk.public_key().as_bytes()).is_ok());
        }
    }
    if let Ok(seeds) = <&[u8; 80]>::try_from(data) {
        if let Ok(sk) = SigningKey::from_seed_bytes(seeds) {
            assert!(VerifyingKey::from_bytes(sk.verifying_key().as_bytes()).is_ok());
        }
    }
});
