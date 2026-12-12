// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! aead_open: arbitrary inputs never panic and fail only with Decrypt; a
//! valid sealed value patched by the fuzzer opens only when unchanged.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_crypto::{AeadSealed, Error, SymmetricKey, aead_open, hazmat};
use std::sync::OnceLock;

static FX: OnceLock<(SymmetricKey, Vec<u8>)> = OnceLock::new();
const AAD_LEN: usize = 20;

fuzz_target!(|data: &[u8]| {
    let (key, orig) = FX.get_or_init(|| {
        let key = SymmetricKey::from_bytes(&[3; 32]);
        let aad = [0x84u8; AAD_LEN];
        let AeadSealed { commit, nonce, ct } =
            hazmat::aead_seal_with_nonce(&key, &[1; 24], &aad, b"fuzz plaintext").unwrap();
        (key, [&aad[..], &commit, &nonce, &ct].concat())
    });
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    if mode & 1 == 0 {
        // Raw: aad_len (1) ‖ commit_len (1) ‖ nonce_len (1) ‖ aad ‖ commit ‖ nonce ‖ ct
        let [a, c, n, rest @ ..] = data else { return };
        let mut rest = rest;
        let mut take = |k: u8| {
            let (x, r) = rest.split_at(usize::from(k).min(rest.len()));
            rest = r;
            x
        };
        let (aad, commit, nonce) = (take(*a), take(*c), take(*n));
        if let Err(e) = aead_open(key, aad, commit, nonce, rest) {
            assert_eq!(e, Error::Decrypt);
        }
        return;
    }
    let mut buf = orig.clone();
    for c in data.chunks_exact(2) {
        let pos = usize::from(c[0]) % buf.len();
        buf[pos] ^= c[1];
    }
    let (aad, rest) = buf.split_at(AAD_LEN);
    let (commit, rest) = rest.split_at(32);
    let (nonce, ct) = rest.split_at(24);
    let r = aead_open(key, aad, commit, nonce, ct);
    if buf == *orig {
        assert_eq!(r.unwrap().expose(), b"fuzz plaintext");
    } else {
        assert_eq!(r.unwrap_err(), Error::Decrypt);
    }
});
