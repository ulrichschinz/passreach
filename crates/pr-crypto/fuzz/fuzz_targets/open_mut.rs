// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A valid seal_to output, patched by the fuzzer: every change of info,
//! kem_ct or sealed gives exactly Decrypt; no change opens.
//! (Taken over from the F-03c security critique, ADR 0303.)

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_crypto::{Error, KemPrivateKey, hazmat};
use std::sync::OnceLock;

struct Fx {
    sk: KemPrivateKey,
    orig: Vec<u8>,
    info_len: usize,
}
static FX: OnceLock<Fx> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let fx = FX.get_or_init(|| {
        let sk = KemPrivateKey::from_seed(&[9; 32]).unwrap();
        let info = b"passreach/v1/seal/rekey fuzz info".to_vec();
        let mut r = [0x5a; 80];
        r[32] = 0x11;
        let s = hazmat::seal_to_with_randomness(sk.public_key(), &info, &[0x42; 64], &r).unwrap();
        let orig = [info.clone(), s.kem_ct.to_vec(), s.sealed].concat();
        Fx {
            sk,
            orig,
            info_len: info.len(),
        }
    });
    // data: (u16 position, u8 xor) patches, then a truncation selector.
    let mut buf = fx.orig.clone();
    let mut chunks = data.chunks_exact(3);
    for c in &mut chunks {
        let pos = usize::from(u16::from_le_bytes([c[0], c[1]])) % buf.len();
        buf[pos] ^= c[2];
    }
    if let [cut, ..] = chunks.remainder() {
        let keep = buf.len() - usize::from(*cut) % 32;
        buf.truncate(keep);
    }
    let changed = buf != fx.orig;
    let (info, rest) = buf.split_at(fx.info_len);
    let (kem_ct, sealed) = rest.split_at(1665);
    let r = hazmat::open_from_info_bytes(&fx.sk, info, kem_ct, sealed);
    if changed {
        assert_eq!(r.unwrap_err(), Error::Decrypt);
    } else {
        assert_eq!(r.unwrap().expose(), &[0x42; 64][..]);
    }
});
