// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! RFC 9106 vectors natively, and agreement of the two implementations at
//! the benchmark parameters (m = 64 MiB here; 128 and 256 MiB are compared
//! by `examples/bench_native.rs` and written to `expected-tags.json`).

use f03d_argon2::{
    Input, RFC9106_ALL_PASSED, Variant, alternative, bench_input, rfc9106, rustcrypto,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn rfc9106_rustcrypto() {
    for v in &rfc9106::VECTORS {
        for wipe in [false, true] {
            let mut out = [0u8; 32];
            rustcrypto::hash(&v.input(), &mut out, wipe).expect(v.name);
            assert_eq!(hex(&out), hex(&v.tag), "{} wipe={wipe}", v.name);
        }
    }
}

#[test]
fn rfc9106_alternative() {
    for v in &rfc9106::VECTORS {
        let mut out = [0u8; 32];
        alternative::hash(&v.input(), &mut out).expect(v.name);
        assert_eq!(hex(&out), hex(&v.tag), "{}", v.name);
    }
}

#[test]
fn selftest_reports_all_passed() {
    assert_eq!(f03d_argon2::rfc9106_selftest(), RFC9106_ALL_PASSED);
}

#[test]
fn wrong_tag_is_detected() {
    // The comparison is not vacuous: a changed input gives another tag.
    let v = &rfc9106::VECTORS[2];
    let mut inp = v.input();
    inp.t = 4;
    let mut out = [0u8; 32];
    rustcrypto::hash(&inp, &mut out, false).unwrap();
    assert_ne!(out, v.tag);
}

#[test]
fn implementations_agree_at_64_mib() {
    let inp = Input {
        variant: Variant::Id,
        password: bench_input::PASSWORD,
        salt: &bench_input::SALT,
        secret: &[],
        ad: &[],
        m_kib: 64 * 1024,
        t: bench_input::T,
        p: bench_input::P,
    };
    let (mut a, mut b, mut c) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    rustcrypto::hash(&inp, &mut a, false).unwrap();
    rustcrypto::hash(&inp, &mut b, true).unwrap();
    alternative::hash(&inp, &mut c).unwrap();
    assert_eq!(a, b);
    assert_eq!(a, c);
}
