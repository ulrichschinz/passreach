// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! verify: arbitrary (label, msg, sig) never panic and fail only with
//! BadSignature; a valid signature patched by the fuzzer verifies only
//! when unchanged.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_crypto::{Error, SigningKey, hazmat};
use std::sync::OnceLock;

static FX: OnceLock<(SigningKey, Vec<u8>)> = OnceLock::new();
const MSG: &[u8] = b"fuzz message";
const LABEL: &[u8] = b"passreach/v1/commit";

fuzz_target!(|data: &[u8]| {
    let (key, sig) = FX.get_or_init(|| {
        let key = SigningKey::from_seed_bytes(&[0x21; 80]).unwrap();
        let sig = hazmat::sign_with_rnd(&key, LABEL, MSG, &[7; 80]).unwrap();
        (key, sig)
    });
    let vk = key.verifying_key();
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        // Raw: label_len (1) ‖ label ‖ msg_len (1) ‖ msg ‖ sig
        let Some((&l, rest)) = data.split_first() else {
            return;
        };
        let (label, rest) = rest.split_at(usize::from(l).min(rest.len()));
        let Some((&m, rest)) = rest.split_first() else {
            return;
        };
        let (msg, s) = rest.split_at(usize::from(m).min(rest.len()));
        if let Err(e) = hazmat::verify_label_bytes(vk, label, msg, s) {
            assert_eq!(e, Error::BadSignature);
        }
        return;
    }
    // Patches over the signature, with a length change selector.
    let mut bad = sig.clone();
    let mut chunks = data.chunks_exact(3);
    for c in &mut chunks {
        let pos = usize::from(u16::from_le_bytes([c[0], c[1]])) % bad.len();
        bad[pos] ^= c[2];
    }
    match chunks.remainder() {
        [cut] => bad.truncate(bad.len() - usize::from(*cut) % 8),
        [_, extra] => bad.push(*extra),
        _ => {}
    }
    let r = hazmat::verify_label_bytes(vk, LABEL, MSG, &bad);
    if bad == *sig {
        assert!(r.is_ok());
    } else {
        assert_eq!(r, Err(Error::BadSignature));
    }
});
