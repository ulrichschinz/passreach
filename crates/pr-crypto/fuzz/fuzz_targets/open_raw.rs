// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! open_from on arbitrary (info, kem_ct, sealed) for a fixed recipient:
//! never panics, and fails only with Decrypt.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_crypto::{Error, KemPrivateKey, hazmat};
use std::sync::OnceLock;

static SK: OnceLock<KemPrivateKey> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let sk = SK.get_or_init(|| KemPrivateKey::from_seed(&[9; 32]).unwrap());
    // data = info_len (1) ‖ info ‖ kem_ct (1665, if present) ‖ sealed
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let n = usize::from(n).min(rest.len());
    let (info, rest) = rest.split_at(n);
    let (kem_ct, sealed) = rest.split_at(rest.len().min(1665));
    if let Err(e) = hazmat::open_from_info_bytes(sk, info, kem_ct, sealed) {
        assert_eq!(e, Error::Decrypt);
    }
});
