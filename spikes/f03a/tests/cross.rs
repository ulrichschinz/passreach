//! Differential test and seed-format check.

use f03a::lc::{Libcrux, LibcruxPortable};
use f03a::rc::RustCrypto;
use f03a::{Error, MlKem1024, cross_check};

const SEED: u64 = 0xF03A_2026_1211_0001;

/// 10 000 pseudo-random cases, `ml-kem` vs `libcrux-ml-kem` (default dispatch).
#[test]
fn cross_check_10000() {
    let bad = cross_check::<RustCrypto, Libcrux>(10_000, SEED);
    println!("cross-check ml-kem vs libcrux-ml-kem: 10000 cases, {bad} mismatches");
    assert_eq!(bad, 0);
}

/// Same against libcrux's portable code (the code a wasm32 build runs).
#[test]
fn cross_check_10000_portable() {
    let bad = cross_check::<RustCrypto, LibcruxPortable>(10_000, SEED ^ 1);
    println!("cross-check ml-kem vs libcrux-ml-kem (portable): 10000 cases, {bad} mismatches");
    assert_eq!(bad, 0);
}

/// 08 §2: the private key is stored as the 64-byte seed `d ‖ z`. Both crates must
/// accept exactly that, order included, and reject other lengths.
fn seed_format<I: MlKem1024>() {
    let mut seed = [0u8; 64];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    let (ek, dk) = I::keygen(&seed).unwrap();
    // z is the last 32 bytes of the expanded key (FIPS 203 alg. 16): proves the
    // order d ‖ z rather than z ‖ d.
    assert_eq!(&dk[dk.len() - 32..], &seed[32..]);
    // The embedded ek sits before H(ek) ‖ z.
    assert_eq!(&dk[dk.len() - 64 - ek.len()..dk.len() - 64], &ek[..]);
    let h = I::dk_from_seed(&seed).unwrap();
    let (ct, ss) = I::encaps(&ek, &[7u8; 32]).unwrap();
    assert_eq!(I::decaps(&h, &ct).unwrap(), ss);
    for len in [0, 32, 63, 65, 96] {
        assert_eq!(I::keygen(&vec![0u8; len]).err(), Some(Error::Length));
        assert_eq!(I::dk_from_seed(&vec![0u8; len]).err(), Some(Error::Length));
    }
}

#[test]
fn seed_format_rustcrypto() {
    seed_format::<RustCrypto>();
    // ml-kem keeps the seed in the key object and can hand it back.
    let seed = [0x5Au8; 64];
    let dk = RustCrypto::dk_from_seed(&seed).unwrap();
    assert_eq!(dk.to_seed().map(|s| <[u8; 64]>::from(s)), Some(seed));
}

#[test]
fn seed_format_libcrux() {
    seed_format::<Libcrux>();
    seed_format::<LibcruxPortable>();
}
