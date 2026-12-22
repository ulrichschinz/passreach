// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! No branch and no memory address depends on a secret (ADR 0702). The
//! tests mark the secret as undefined memory and run under Valgrind's
//! memcheck, which reports every conditional jump and every address that
//! depends on it, in the optimised code. Unlike `timing.rs` this has no
//! noise and no threshold, but it sees only the code, not the CPU.
//!
//! Run with `just crypto-secret-flow`; without Valgrind the tests fail.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test: a failed check aborts the test"
)]

mod common;

use std::hint::black_box;

use common::Prng;
use pr_crypto::{SymmetricKey, aead_open, hazmat};
use pr_test_dit::memcheck::{active, errors, public, secret};

/// How many reports `op` causes.
fn reports(op: impl FnOnce()) -> usize {
    assert!(active(), "run with `just crypto-secret-flow`");
    let before = errors();
    op();
    errors() - before
}

/// `out` depends on the marked secret: without this, "no reports" could also
/// mean that nothing was marked.
fn assert_marked(what: &str, out: &[u8]) {
    for i in [0, out.len() / 2, out.len() - 1] {
        let n = reports(|| {
            if black_box(out)[i] > 100 {
                black_box(1);
            } else {
                black_box(2);
            }
        });
        assert!(n > 0, "{what}: byte {i} does not depend on the secret");
    }
}

/// Positive control: a branch and a table look-up on a secret are reported.
#[test]
#[ignore = "needs Valgrind: run with `just crypto-secret-flow`"]
fn control_a_branch_and_an_index_are_reported() {
    let table = black_box([7_u8; 256]);
    let key = black_box([5_u8; 32]);
    let branch = |k: &[u8; 32]| if k[3] > 9 { black_box(1) } else { black_box(2) };
    let index = |k: &[u8; 32]| black_box(table[usize::from(k[4])]);
    assert_eq!(
        reports(|| {
            branch(&key);
            index(&key);
        }),
        0
    );
    secret(&key);
    assert!(
        reports(|| {
            black_box(branch(black_box(&key)));
        }) > 0,
        "branch"
    );
    assert!(
        reports(|| {
            black_box(index(black_box(&key)));
        }) > 0,
        "index"
    );
}

/// Key derivation of the box (HKDF-SHA-512) and HKDF itself.
#[test]
#[ignore = "needs Valgrind: run with `just crypto-secret-flow`"]
fn key_derivation() {
    let key: [u8; 32] = Prng::new(1).arr();
    secret(&key);
    let mut derived = None;
    let n = reports(|| derived = Some(hazmat::aead_intermediates(&key, &[1; 24], b"aad")));
    assert_eq!(n, 0, "aead_intermediates");
    let (_, prk, k_enc, commit) = derived.unwrap();
    assert_marked("prk", &prk);
    assert_marked("k_enc", &k_enc);
    assert_marked("commit", &commit);
    let mut out = [0; 200];
    let n = reports(|| hazmat::hkdf_raw(&key, &[2; 32], &[b"info"], &mut out).unwrap());
    assert_eq!(n, 0, "hkdf");
    assert_marked("hkdf", &out);
}

/// Opening a box: the only decisions are the two public outcomes, "is the
/// commitment right" and "is the tag right".
#[test]
#[ignore = "needs Valgrind: run with `just crypto-secret-flow`"]
fn aead_open_decides_only_on_the_outcome() {
    let right = [7; 32];
    let s = hazmat::aead_seal_with_nonce(
        &SymmetricKey::from_bytes(&right),
        &[1; 24],
        b"aad",
        &[0; 64],
    )
    .unwrap();
    let mut forged = s.ct.clone();
    forged[79] ^= 1;
    for (name, raw, ct, want) in [
        ("wrong key", Prng::new(2).arr(), &s.ct, 1),
        ("wrong tag", right, &forged, 2),
        ("right", right, &s.ct, 2),
    ] {
        secret(&raw);
        let key = SymmetricKey::from_bytes(&raw);
        let n = reports(|| {
            black_box(aead_open(&key, b"aad", &s.commit, &s.nonce, ct)).ok();
        });
        assert_eq!(n, want, "{name}");
    }
}

/// ML-KEM-1024 decapsulation, valid and rejected: the secret vector and the
/// rejection secret `z` steer nothing.
#[test]
#[ignore = "needs Valgrind: run with `just crypto-secret-flow`"]
fn mlkem_decapsulation() {
    let (ek, dk) = hazmat::mlkem_keygen(&[9; 64]);
    let (ct, _) = hazmat::mlkem_encaps(&ek, &[4; 32]).unwrap();
    let mut bad = ct;
    bad[0] ^= 1;
    // dk = s (1536) || ek (1568) || H(ek) (32) || z (32)
    assert_eq!(dk.len(), 3168);
    secret(&dk[..1536]);
    secret(&dk[3136..]);
    for (name, ct) in [("valid", &ct), ("rejected", &bad)] {
        let mut out = [0; 32];
        let n = reports(|| out = hazmat::mlkem_decaps_expanded(&dk, ct).unwrap());
        assert_eq!(n, 0, "{name}");
        assert_marked(name, &out);
    }
    public(&dk);
}

/// The production path, which starts from the seed `d || z`: `z` steers
/// nothing. `d` is not marked: the public matrix comes from it, and its
/// sampling branches on public values.
#[test]
#[ignore = "needs Valgrind: run with `just crypto-secret-flow`"]
fn mlkem_decapsulation_from_the_seed() {
    let dz = [9; 64];
    let (ek, _) = hazmat::mlkem_keygen(&dz);
    let (ct, _) = hazmat::mlkem_encaps(&ek, &[4; 32]).unwrap();
    let mut bad = ct;
    bad[0] ^= 1;
    secret(&dz[32..]);
    let mut out = [0; 32];
    let n = reports(|| out = hazmat::mlkem_decaps_seed(&dz, &ct).unwrap());
    assert_eq!(n, 0, "valid");
    let n = reports(|| out = hazmat::mlkem_decaps_seed(&dz, &bad).unwrap());
    assert_eq!(n, 0, "rejected");
    // Only the rejected ciphertext's secret comes from `z`.
    assert_marked("rejected", &out);
}
