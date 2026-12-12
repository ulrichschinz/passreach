// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The bare hybrid KEM (pairing): kem_decap on arbitrary ciphertexts never
//! panics and fails only with Decrypt; KemPublicKey-validated encapsulation
//! with arbitrary randomness never panics and round-trips.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_crypto::{Error, KemPrivateKey, hazmat, kem_decap};
use std::sync::OnceLock;

static SK: OnceLock<KemPrivateKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let sk = SK.get_or_init(|| KemPrivateKey::from_seed(&[4; 32]).unwrap());
    if let Err(e) = kem_decap(sk, data) {
        assert_eq!(e, Error::Decrypt);
    }
    if let Ok(r) = <&[u8; 80]>::try_from(data) {
        if let Ok((ss, ct)) = hazmat::kem_encap_with_randomness(sk.public_key(), r) {
            assert_eq!(kem_decap(sk, &ct).unwrap().as_bytes(), ss.as_bytes());
        }
    }
});
