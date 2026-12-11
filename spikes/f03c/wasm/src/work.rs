//! Benchmark workloads. Each runs a fixed setup and then `n` iterations and
//! returns a checksum (so nothing is optimised away). Callers time two
//! different `n` and take the slope, which removes the setup cost.

use f03c::{
    RecipientPrivateKey, RecipientPublicKey, kem_decap, kem_encap_with_rng, open_from,
    seal_to_with_rng,
};
use hpke::rand_core::CryptoRng;

const INFO: &[u8] = b"passreach/v1/seal/bench";
/// 64 bytes: two 32-byte keys, the typical `seal_to` payload.
const PLAINTEXT: [u8; 64] = [0xa5; 64];

fn fold(acc: u32, bytes: &[u8]) -> u32 {
    acc.wrapping_mul(31)
        .wrapping_add(u32::from(bytes[0]))
        .wrapping_add(bytes.len() as u32)
}

/// Seed -> key pair -> serialised public key.
pub fn keygen(n: u32, rng: &mut impl CryptoRng) -> u32 {
    let mut acc = 0;
    for _ in 0..n {
        let Ok(sk) = RecipientPrivateKey::generate_with_rng(rng) else {
            return u32::MAX;
        };
        acc = fold(acc, &sk.public_key().to_bytes());
    }
    acc
}

/// Parse and validate a 1665-byte public key.
pub fn pk_parse(n: u32, rng: &mut impl CryptoRng) -> u32 {
    let Ok(sk) = RecipientPrivateKey::generate_with_rng(rng) else {
        return u32::MAX;
    };
    let bytes = sk.public_key().to_bytes();
    let mut acc = 0;
    for _ in 0..n {
        let Ok(pk) = RecipientPublicKey::from_bytes(&bytes) else {
            return u32::MAX;
        };
        acc = fold(acc, &pk.to_bytes()[1600..]);
    }
    acc
}

/// `seal_to` of 64 bytes to an already parsed public key.
pub fn seal(n: u32, rng: &mut impl CryptoRng) -> u32 {
    let Ok(sk) = RecipientPrivateKey::generate_with_rng(rng) else {
        return u32::MAX;
    };
    let pk = sk.public_key();
    let mut acc = 0;
    for _ in 0..n {
        let Ok(s) = seal_to_with_rng(&pk, INFO, &PLAINTEXT, rng) else {
            return u32::MAX;
        };
        acc = fold(acc, &s.sealed);
    }
    acc
}

/// `open_from` with an already expanded private key.
pub fn open(n: u32, rng: &mut impl CryptoRng) -> u32 {
    let Ok(sk) = RecipientPrivateKey::generate_with_rng(rng) else {
        return u32::MAX;
    };
    let Ok(s) = seal_to_with_rng(&sk.public_key(), INFO, &PLAINTEXT, rng) else {
        return u32::MAX;
    };
    let mut acc = 0;
    for _ in 0..n {
        let Ok(pt) = open_from(&sk, INFO, &s.kem_ct, &s.sealed) else {
            return u32::MAX;
        };
        acc = fold(acc, &pt);
    }
    acc
}

/// Hybrid KEM encapsulation alone.
pub fn encap(n: u32, rng: &mut impl CryptoRng) -> u32 {
    let Ok(sk) = RecipientPrivateKey::generate_with_rng(rng) else {
        return u32::MAX;
    };
    let pk = sk.public_key();
    let mut acc = 0;
    for _ in 0..n {
        let Ok((ss, _ct)) = kem_encap_with_rng(&pk, rng) else {
            return u32::MAX;
        };
        acc = fold(acc, &ss[..]);
    }
    acc
}

/// Hybrid KEM decapsulation alone.
pub fn decap(n: u32, rng: &mut impl CryptoRng) -> u32 {
    let Ok(sk) = RecipientPrivateKey::generate_with_rng(rng) else {
        return u32::MAX;
    };
    let Ok((_, ct)) = kem_encap_with_rng(&sk.public_key(), rng) else {
        return u32::MAX;
    };
    let mut acc = 0;
    for _ in 0..n {
        let Ok(ss) = kem_decap(&sk, &ct) else {
            return u32::MAX;
        };
        acc = fold(acc, &ss[..]);
    }
    acc
}
