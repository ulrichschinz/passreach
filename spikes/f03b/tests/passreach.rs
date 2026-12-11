//! PassReach profile (`label ‖ 0x00 ‖ msg`, ctx "passreach/v1", low-S) and
//! negative tests for the glue code.

use f03b_composite_sig::{
    ECDSA_DER_MAX_LEN, Error, KEY_ID_LEN, LABEL, MLDSA_PK_LEN, MLDSA_SIG_LEN, PASSREACH_CTX,
    PUBLIC_KEY_LEN, SIGNATURE_MAX_LEN, SPolicy, SigningKey, VerifyingKey, message_representative,
    prehash,
};
use getrandom::SysRng;
use sha2::{Digest, Sha512};

const SEED_M: [u8; 32] = [0x11; 32];
const SEED_E: [u8; 48] = [0x22; 48];
const LBL: &[u8] = b"vault-commit";
const MSG: &[u8] = b"PassReach F-03b";

fn key() -> SigningKey {
    SigningKey::from_seeds(&SEED_M, &SEED_E).unwrap()
}

fn other_key() -> SigningKey {
    SigningKey::from_seeds(&[0x33; 32], &[0x44; 48]).unwrap()
}

fn bad(vk: &VerifyingKey, label: &[u8], msg: &[u8], sig: &[u8]) {
    assert_eq!(vk.verify(label, msg, sig), Err(Error::InvalidSignature));
}

/// P-384 group order n, big-endian.
const N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// Parse a canonical DER Ecdsa-Sig-Value into fixed-width (r, s).
fn der_to_rs(der: &[u8]) -> ([u8; 48], [u8; 48]) {
    assert_eq!(der[0], 0x30);
    assert_eq!(der[1] as usize, der.len() - 2);
    let mut out = [[0u8; 48]; 2];
    let mut p = 2;
    for o in &mut out {
        assert_eq!(der[p], 0x02);
        let l = der[p + 1] as usize;
        let mut v = &der[p + 2..p + 2 + l];
        if v.len() == 49 {
            v = &v[1..];
        }
        o[48 - v.len()..].copy_from_slice(v);
        p += 2 + l;
    }
    assert_eq!(p, der.len());
    (out[0], out[1])
}

fn der_int(v: &[u8; 48]) -> Vec<u8> {
    let mut t: &[u8] = v;
    while t.len() > 1 && t[0] == 0 {
        t = &t[1..];
    }
    let mut out = vec![0x02];
    if t[0] & 0x80 != 0 {
        out.push(t.len() as u8 + 1);
        out.push(0);
    } else {
        out.push(t.len() as u8);
    }
    out.extend_from_slice(t);
    out
}

fn rs_to_der(r: &[u8; 48], s: &[u8; 48]) -> Vec<u8> {
    let (a, b) = (der_int(r), der_int(s));
    let mut out = vec![0x30, (a.len() + b.len()) as u8];
    out.extend(a);
    out.extend(b);
    out
}

/// n - s
fn negate(s: &[u8; 48]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let d = N[i] as i16 - s[i] as i16 - borrow;
        out[i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    out
}

#[test]
fn roundtrip_and_sizes() {
    let sk = key();
    let vk = VerifyingKey::from_bytes(sk.verifying_key().as_bytes()).unwrap();
    assert_eq!(vk.as_bytes().len(), PUBLIC_KEY_LEN);
    assert_eq!(PUBLIC_KEY_LEN, 2689);
    assert_eq!(SIGNATURE_MAX_LEN, 4731);
    for msg in [&b""[..], MSG, &[0u8; 100_000][..]] {
        let sig = sk.sign(LBL, msg, &mut SysRng).unwrap();
        assert!(sig.len() <= SIGNATURE_MAX_LEN && sig.len() >= MLDSA_SIG_LEN + 8);
        vk.verify(LBL, msg, &sig).unwrap();
    }
}

#[test]
fn passreach_layer_is_rfc_over_label_nul_msg_with_ctx() {
    let sk = key();
    let vk = sk.verifying_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();

    // Same signature through the RFC layer with the message built by hand.
    let mut m = LBL.to_vec();
    m.push(0);
    m.extend_from_slice(MSG);
    vk.verify_rfc(&[&m], b"passreach/v1", &sig, SPolicy::Any)
        .unwrap();
    assert_eq!(PASSREACH_CTX, b"passreach/v1");

    // And M' spelled out byte for byte.
    let mut expect = b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512".to_vec();
    expect.push(12);
    expect.extend_from_slice(b"passreach/v1");
    expect.extend_from_slice(&Sha512::digest(&m));
    assert_eq!(
        message_representative(PASSREACH_CTX, &prehash(&[&m])).unwrap(),
        expect
    );

    // Not valid with empty ctx or another ctx: PassReach signatures are bound to "passreach/v1".
    assert!(vk.verify_rfc(&[&m], b"", &sig, SPolicy::Any).is_err());
    assert!(
        vk.verify_rfc(&[&m], b"passreach/v2", &sig, SPolicy::Any)
            .is_err()
    );
    // An RFC signature with empty ctx over the same M is not a PassReach signature.
    let plain = sk.sign_rfc(&[&m], b"", &mut SysRng).unwrap();
    bad(vk, LBL, MSG, &plain);
}

#[test]
fn key_generation_is_deterministic_and_pinned() {
    let a = key();
    let b = key();
    assert_eq!(a.verifying_key(), b.verifying_key());
    let pk = a.verifying_key().as_bytes();
    assert_eq!(pk[MLDSA_PK_LEN], 0x04);

    // key_id = SHA-512(pub)[0..16]
    let id = a.verifying_key().key_id();
    assert_eq!(id.len(), KEY_ID_LEN);
    assert_eq!(id[..], Sha512::digest(pk)[..16]);

    // Known answer for seeds 0x11*32 / 0x22*48; the WASM harness checks the same value.
    assert_eq!(hex::encode(id), include_str!("kat_key_id.txt").trim());

    // ML-DSA half agrees with libcrux key generation from the same seed.
    let kp = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(SEED_M);
    assert_eq!(kp.verification_key.as_ref().as_slice(), &pk[..MLDSA_PK_LEN]);
    // EC half is d*G for d = seed.
    let d = p384::SecretKey::from_slice(&SEED_E).unwrap();
    use p384::elliptic_curve::sec1::ToSec1Point;
    assert_eq!(
        d.public_key().to_sec1_point(false).as_bytes(),
        &pk[MLDSA_PK_LEN..]
    );

    assert_ne!(other_key().verifying_key(), a.verifying_key());
}

#[test]
fn p384_seed_range() {
    assert_eq!(
        SigningKey::from_seeds(&SEED_M, &[0u8; 48]).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        SigningKey::from_seeds(&SEED_M, &N).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        SigningKey::from_seeds(&SEED_M, &[0xff; 48]).unwrap_err(),
        Error::InvalidKey
    );
    let mut n_minus_1 = N;
    n_minus_1[47] -= 1;
    SigningKey::from_seeds(&SEED_M, &n_minus_1).unwrap();
    let mut one = [0u8; 48];
    one[47] = 1;
    SigningKey::from_seeds(&SEED_M, &one).unwrap();
}

#[test]
fn signing_is_hedged() {
    let sk = key();
    let a = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    let b = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    assert_ne!(
        a[..MLDSA_SIG_LEN],
        b[..MLDSA_SIG_LEN],
        "ML-DSA part must be randomised"
    );
    assert_ne!(
        a[MLDSA_SIG_LEN..],
        b[MLDSA_SIG_LEN..],
        "ECDSA part must be randomised"
    );
}

#[test]
fn rng_failure_is_reported() {
    struct Broken;
    #[derive(Debug)]
    struct E;
    impl core::fmt::Display for E {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("broken")
        }
    }
    impl core::error::Error for E {}
    impl rand_core::TryRng for Broken {
        type Error = E;
        fn try_next_u32(&mut self) -> Result<u32, E> {
            Err(E)
        }
        fn try_next_u64(&mut self) -> Result<u64, E> {
            Err(E)
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), E> {
            Err(E)
        }
    }
    impl rand_core::TryCryptoRng for Broken {}
    assert_eq!(key().sign(LBL, MSG, &mut Broken).unwrap_err(), Error::Rng);
}

/// Even an RNG that returns only zeros gives distinct ECDSA nonces for distinct
/// messages (RFC 6979 derivation with the random bytes as extra input).
#[test]
fn constant_rng_does_not_repeat_ecdsa_nonce() {
    struct Zero;
    impl rand_core::TryRng for Zero {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0)
        }
        fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
            d.fill(0);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Zero {}
    let sk = key();
    let a = sk.sign(LBL, b"one", &mut Zero).unwrap();
    let b = sk.sign(LBL, b"two", &mut Zero).unwrap();
    let (ra, _) = der_to_rs(&a[MLDSA_SIG_LEN..]);
    let (rb, _) = der_to_rs(&b[MLDSA_SIG_LEN..]);
    assert_ne!(ra, rb);
    sk.verifying_key().verify(LBL, b"one", &a).unwrap();
    // and the same message twice is then simply the same signature
    assert_eq!(a, sk.sign(LBL, b"one", &mut Zero).unwrap());
}

#[test]
fn flip_bits_in_ml_dsa_component() {
    let sk = key();
    let vk = sk.verifying_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    // every byte of c~ (64), then a spread over z and the hint, and the last byte
    let positions = (0..64)
        .chain((64..MLDSA_SIG_LEN).step_by(37))
        .chain([MLDSA_SIG_LEN - 1]);
    for i in positions {
        for bit in [0x01u8, 0x80] {
            let mut s = sig.clone();
            s[i] ^= bit;
            bad(vk, LBL, MSG, &s);
        }
    }
}

#[test]
fn flip_bits_in_ecdsa_component() {
    let sk = key();
    let vk = sk.verifying_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    for i in MLDSA_SIG_LEN..sig.len() {
        for bit in 0..8 {
            let mut s = sig.clone();
            s[i] ^= 1 << bit;
            bad(vk, LBL, MSG, &s);
        }
    }
}

#[test]
fn swapped_and_mixed_components() {
    let sk = key();
    let vk = sk.verifying_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    let (m, e) = sig.split_at(MLDSA_SIG_LEN);

    // order swapped
    bad(vk, LBL, MSG, &[e, m].concat());
    // one component twice
    bad(vk, LBL, MSG, &[m, m].concat());
    bad(vk, LBL, MSG, &[e, e].concat());
    // one component only
    bad(vk, LBL, MSG, m);
    bad(vk, LBL, MSG, e);

    // components taken from signatures over different messages / labels
    let sig2 = sk.sign(LBL, b"another message", &mut SysRng).unwrap();
    let (m2, e2) = sig2.split_at(MLDSA_SIG_LEN);
    bad(vk, LBL, MSG, &[m, e2].concat());
    bad(vk, LBL, MSG, &[m2, e].concat());
    let sig3 = sk.sign(b"other-label", MSG, &mut SysRng).unwrap();
    let (m3, e3) = sig3.split_at(MLDSA_SIG_LEN);
    bad(vk, LBL, MSG, &[m, e3].concat());
    bad(vk, LBL, MSG, &[m3, e].concat());

    // components from another key
    let o = other_key().sign(LBL, MSG, &mut SysRng).unwrap();
    let (mo, eo) = o.split_at(MLDSA_SIG_LEN);
    bad(vk, LBL, MSG, &[m, eo].concat());
    bad(vk, LBL, MSG, &[mo, e].concat());
}

/// Documented limitation (RFC 10073 Section 9.2.2): two signatures by the same
/// key over the same message can be recombined. Signature bytes are therefore
/// not unique and must never serve as an identifier.
#[test]
fn not_strongly_unforgeable_by_design() {
    let sk = key();
    let vk = sk.verifying_key();
    let a = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    let b = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    let mixed = [&a[..MLDSA_SIG_LEN], &b[MLDSA_SIG_LEN..]].concat();
    assert_ne!(mixed, a);
    assert_ne!(mixed, b);
    vk.verify(LBL, MSG, &mixed).unwrap();
}

#[test]
fn wrong_label_and_message() {
    let sk = key();
    let vk = sk.verifying_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    bad(vk, b"vault-commiu", MSG, &sig);
    bad(vk, b"vault", MSG, &sig);
    bad(vk, LBL, b"PassReach F-03c", &sig);
    bad(vk, LBL, b"", &sig);

    // The 0x00 separator makes (label, msg) unambiguous: moving bytes across
    // the boundary changes M.
    let s1 = sk.sign(b"ab", b"c", &mut SysRng).unwrap();
    bad(vk, b"a", b"bc", &s1);
    bad(vk, b"abc", b"", &s1);
    // msg may contain 0x00, the label may not
    let s2 = sk.sign(b"a", b"\0b", &mut SysRng).unwrap();
    vk.verify(b"a", b"\0b", &s2).unwrap();
    assert_eq!(vk.verify(b"a\0", b"b", &s2), Err(Error::InvalidLabel));
}

#[test]
fn label_rules() {
    let sk = key();
    let vk = sk.verifying_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    for l in [
        &b""[..],
        b"a b",
        b"a\0",
        b"a\n",
        b"\x7f",
        "ä".as_bytes(),
        &[b'a'; 256],
    ] {
        assert_eq!(
            sk.sign(l, MSG, &mut SysRng).unwrap_err(),
            Error::InvalidLabel
        );
        assert_eq!(vk.verify(l, MSG, &sig), Err(Error::InvalidLabel));
    }
    let long = [b'a'; 255];
    let s = sk.sign(&long, MSG, &mut SysRng).unwrap();
    vk.verify(&long, MSG, &s).unwrap();
}

#[test]
fn truncated_and_extended_signature() {
    let sk = key();
    let vk = sk.verifying_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    for cut in [
        1,
        2,
        8,
        sig.len() - MLDSA_SIG_LEN,
        sig.len() - MLDSA_SIG_LEN + 1,
        sig.len(),
    ] {
        bad(vk, LBL, MSG, &sig[..sig.len() - cut]);
    }
    bad(vk, LBL, MSG, &sig[1..]);
    for extra in [&[0u8][..], &[0xff], &[0x30, 0x00], &[0u8; 200]] {
        bad(vk, LBL, MSG, &[&sig[..], extra].concat());
    }
    // longest syntactically possible value plus one
    bad(vk, LBL, MSG, &vec![0u8; SIGNATURE_MAX_LEN + 1]);
    bad(vk, LBL, MSG, &[]);
}

#[test]
fn mismatched_key() {
    let sk = key();
    let o = other_key();
    let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
    bad(o.verifying_key(), LBL, MSG, &sig);

    // hybrid public keys built from halves of two keys
    let a = sk.verifying_key().as_bytes();
    let b = o.verifying_key().as_bytes();
    let ml_a_ec_b = [&a[..MLDSA_PK_LEN], &b[MLDSA_PK_LEN..]].concat();
    let ml_b_ec_a = [&b[..MLDSA_PK_LEN], &a[MLDSA_PK_LEN..]].concat();
    bad(
        &VerifyingKey::from_bytes(&ml_a_ec_b).unwrap(),
        LBL,
        MSG,
        &sig,
    );
    bad(
        &VerifyingKey::from_bytes(&ml_b_ec_a).unwrap(),
        LBL,
        MSG,
        &sig,
    );

    // one flipped bit in the ML-DSA public key (rho, then t1)
    for i in [0usize, 31, 32, 1000, MLDSA_PK_LEN - 1] {
        let mut k = a.to_vec();
        k[i] ^= 1;
        bad(&VerifyingKey::from_bytes(&k).unwrap(), LBL, MSG, &sig);
    }
}

#[test]
fn public_key_encoding_is_strict() {
    let sk = key();
    let pk = sk.verifying_key().as_bytes().to_vec();
    assert!(VerifyingKey::from_bytes(&pk[..pk.len() - 1]).is_err());
    assert!(VerifyingKey::from_bytes(&[&pk[..], &[0]].concat()).is_err());
    assert!(VerifyingKey::from_bytes(&[]).is_err());

    // compressed point, padded to the right total length
    let mut c = pk.clone();
    c[MLDSA_PK_LEN] = 0x02 | (pk[pk.len() - 1] & 1);
    assert!(VerifyingKey::from_bytes(&c).is_err());
    // compressed point with the right compressed length
    assert!(VerifyingKey::from_bytes(&c[..MLDSA_PK_LEN + 49]).is_err());
    // hybrid/other tags
    for tag in [0x00u8, 0x03, 0x05, 0x06, 0x07] {
        let mut k = pk.clone();
        k[MLDSA_PK_LEN] = tag;
        assert!(VerifyingKey::from_bytes(&k).is_err());
    }
    // point not on the curve
    let mut k = pk.clone();
    let last = k.len() - 1;
    k[last] ^= 1;
    assert!(VerifyingKey::from_bytes(&k).is_err());
    // identity encoded as zeros
    let mut k = pk.clone();
    k[MLDSA_PK_LEN + 1..].fill(0);
    assert!(VerifyingKey::from_bytes(&k).is_err());
}

#[test]
fn high_s_and_non_canonical_der_are_rejected() {
    let sk = key();
    let vk = sk.verifying_key();
    let mut m = LBL.to_vec();
    m.push(0);
    m.extend_from_slice(MSG);

    for _ in 0..8 {
        let sig = sk.sign(LBL, MSG, &mut SysRng).unwrap();
        let (ml, der) = sig.split_at(MLDSA_SIG_LEN);
        let (r, s) = der_to_rs(der);
        assert_eq!(rs_to_der(&r, &s), der, "signer must emit canonical DER");

        // The signer emits low s: s <= (n-1)/2, i.e. s < n - s.
        let neg = negate(&s);
        assert!(s < neg, "signer must emit low s");

        // (r, n-s) is the classic ECDSA malleation: valid per FIPS 186-5/RFC 10073 ...
        let high = [ml, &rs_to_der(&r, &neg)].concat();
        vk.verify_rfc(&[&m], PASSREACH_CTX, &high, SPolicy::Any)
            .unwrap();
        // ... and rejected by the PassReach profile.
        bad(vk, LBL, MSG, &high);

        // INTEGER with a superfluous leading zero
        let mut padded = vec![0x02, 49, 0];
        padded.extend_from_slice(&r);
        if r[0] & 0x80 == 0 {
            let mut d = vec![0x30, 0];
            d.extend_from_slice(&padded);
            d.extend(der_int(&s));
            d[1] = (d.len() - 2) as u8;
            assert!(d.len() <= ECDSA_DER_MAX_LEN);
            let t = [ml, &d].concat();
            bad(vk, LBL, MSG, &t);
            assert!(
                vk.verify_rfc(&[&m], PASSREACH_CTX, &t, SPolicy::Any)
                    .is_err()
            );
        }

        // long-form length (0x81 nn) for the SEQUENCE
        let mut lf = vec![0x30, 0x81, der[1]];
        lf.extend_from_slice(&der[2..]);
        let t = [ml, &lf].concat();
        bad(vk, LBL, MSG, &t);
        assert!(
            vk.verify_rfc(&[&m], PASSREACH_CTX, &t, SPolicy::Any)
                .is_err()
        );

        // raw r ‖ s instead of DER
        let t = [ml, &r[..], &s[..]].concat();
        bad(vk, LBL, MSG, &t);

        // r = 0, s = 0, r = n
        for (rr, ss) in [([0u8; 48], s), (r, [0u8; 48]), (N, s), (r, N)] {
            let t = [ml, &rs_to_der(&rr, &ss)].concat();
            assert!(
                vk.verify_rfc(&[&m], PASSREACH_CTX, &t, SPolicy::Any)
                    .is_err()
            );
        }
    }
}

#[test]
fn context_length_limit() {
    let sk = key();
    let vk = sk.verifying_key();
    let ok = [7u8; 255];
    let sig = sk.sign_rfc(&[MSG], &ok, &mut SysRng).unwrap();
    vk.verify_rfc(&[MSG], &ok, &sig, SPolicy::LowOnly).unwrap();
    let too_long = [7u8; 256];
    assert_eq!(
        sk.sign_rfc(&[MSG], &too_long, &mut SysRng).unwrap_err(),
        Error::InvalidContext
    );
    assert_eq!(
        vk.verify_rfc(&[MSG], &too_long, &sig, SPolicy::LowOnly),
        Err(Error::InvalidContext)
    );
}

/// Differential test against libcrux-ml-dsa as an independent ML-DSA-87.
#[test]
fn differential_ml_dsa_against_libcrux() {
    use libcrux_ml_dsa::ml_dsa_87 as lc;
    let sk = key();
    let vk = sk.verifying_key();
    let kp = lc::generate_key_pair(SEED_M);

    for i in 0..10u8 {
        let msg = [i; 33];
        let m = [LBL, &[0], &msg].concat();
        let m_prime = message_representative(PASSREACH_CTX, &prehash(&[&m])).unwrap();

        // ours -> libcrux
        let sig = sk.sign(LBL, &msg, &mut SysRng).unwrap();
        let ml: [u8; MLDSA_SIG_LEN] = sig[..MLDSA_SIG_LEN].try_into().unwrap();
        lc::verify(
            &kp.verification_key,
            &m_prime,
            LABEL,
            &lc::MLDSA87Signature::new(ml),
        )
        .unwrap();
        assert!(
            lc::verify(
                &kp.verification_key,
                &m_prime,
                b"",
                &lc::MLDSA87Signature::new(ml)
            )
            .is_err()
        );

        // libcrux -> ours (ML-DSA half from libcrux, ECDSA half from our signer)
        let lsig = lc::sign(&kp.signing_key, &m_prime, LABEL, [i ^ 0x5a; 32]).unwrap();
        let combined = [lsig.as_ref().as_slice(), &sig[MLDSA_SIG_LEN..]].concat();
        vk.verify(LBL, &msg, &combined).unwrap();
    }
}
