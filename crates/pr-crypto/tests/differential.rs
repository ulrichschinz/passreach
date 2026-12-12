// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Differential tests against independent implementations (C-01: "10 000
//! random cases"; ADR 0301, 0302, 0303 gate 2, 0305). `PR_CRYPTO_DIFF_N`
//! sets the number of cases per test (default 10 000).
//!
//! | Building block | pr-crypto | Oracle |
//! |---|---|---|
//! | AEAD | `aead_seal`/`aead_open` | `hkdf` + `hmac` + `chacha20poly1305` |
//! | HKDF/HMAC-SHA-512 | own zeroizing implementation | `hkdf`, `hmac` |
//! | ML-KEM-1024 | `libcrux-ml-kem` (portable) | `ml-kem` (RustCrypto) |
//! | MLKEM1024-P384 / own `hpke::Kem` | `PrKem` over libcrux | `hpke`'s built-in `MlKem1024P384` on `ml-kem` |
//! | `seal_to` / `open_from` | HPKE over `PrKem` | `hpke` single-shot over the built-in KEM |
//! | Signature | composite glue over `ml-dsa`, `ecdsa` | `libcrux-ml-dsa` + independent RFC 6979 |
//! | Argon2 | `argon2` with own block memory | `rust-argon2` |

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test: a failed check aborts the test (clippy.toml exempts only #[test] fns)"
)]

mod common;

use common::{FixedRng, Prng, aead_oracle, check_signature_with_oracles, diff_n, seal_to_oracle};
use hpke::{Deserializable, Kem as _, Serializable};
use pr_crypto::hazmat::{self, HpkeEncappedKey, HpkePrivateKey, HpkePublicKey, PrKem};
use pr_crypto::{
    Error, KemPrivateKey, KemPublicKey, SigningKey, SymmetricKey, aead_open, hmac_sha512,
};
use sha2::Sha512;

type Builtin = hpke::kem::MlKem1024P384;

/// A seed whose P-384 part is valid (rejection probability 2^-190; the
/// loop only documents the rule).
fn kem_seed(p: &mut Prng) -> [u8; 32] {
    loop {
        let s = p.arr::<32>();
        if KemPrivateKey::from_seed(&s).is_ok() {
            return s;
        }
    }
}

fn randomness(p: &mut Prng) -> [u8; 80] {
    let mut r = p.arr::<80>();
    r[32] &= 0x7f; // seed_E below n
    r
}

#[test]
fn aead_matches_oracle() {
    let mut p = Prng::new(0xae4d);
    for i in 0..diff_n() {
        let key = p.arr::<32>();
        let nonce = p.arr::<24>();
        let aad = p.vec_upto(300);
        let pt = p.vec_upto(if i % 100 == 0 { 70_000 } else { 600 });
        let (commit, ct) = aead_oracle(&key, &nonce, &aad, &pt);
        let k = SymmetricKey::from_bytes(&key);
        let s = hazmat::aead_seal_with_nonce(&k, &nonce, &aad, &pt).unwrap();
        assert_eq!((s.commit, &s.ct), (commit, &ct), "case {i}");
        assert_eq!(
            aead_open(&k, &aad, &commit, &nonce, &ct).unwrap().expose(),
            &pt[..],
            "case {i}"
        );
        // A random single-byte change anywhere fails with Decrypt.
        let mut bad = ct.clone();
        p.flip(&mut bad, 0);
        assert_eq!(
            aead_open(&k, &aad, &commit, &nonce, &bad).unwrap_err(),
            Error::Decrypt,
            "case {i}"
        );
    }
}

#[test]
fn hkdf_and_hmac_match_oracle() {
    use hmac::{KeyInit, Mac};
    let mut p = Prng::new(0x4bdf);
    for i in 0..diff_n() {
        let ikm = p.vec_upto(200);
        let salt = if i % 3 == 0 {
            Vec::new()
        } else {
            p.vec_upto(200)
        };
        let info_a = p.vec_upto(60);
        let info_b = p.vec_upto(60);
        let len = 1 + p.below(if i % 50 == 0 { 255 * 64 } else { 200 });
        let mut got = vec![0u8; len];
        hazmat::hkdf_raw(&ikm, &salt, &[&info_a, &info_b], &mut got).unwrap();
        let mut want = vec![0u8; len];
        let salt_opt = if salt.is_empty() {
            None
        } else {
            Some(&salt[..])
        };
        hkdf::Hkdf::<Sha512>::new(salt_opt, &ikm)
            .expand_multi_info(&[&info_a, &info_b], &mut want)
            .unwrap();
        assert_eq!(got, want, "hkdf case {i}");

        let key = p.vec_upto(300);
        let msg = p.vec_upto(300);
        let mut m = <hmac::Hmac<Sha512> as KeyInit>::new_from_slice(&key).unwrap();
        m.update(&msg);
        assert_eq!(
            &hmac_sha512(&key, &msg)[..],
            &m.finalize().into_bytes()[..],
            "hmac case {i}"
        );
    }
}

#[test]
fn mlkem_matches_ml_kem_crate() {
    use ml_kem::kem::{Decapsulate, KeyExport};
    use ml_kem::{DecapsulationKey1024, EncapsulationKey1024};
    let mut p = Prng::new(0x3ce3);
    for i in 0..diff_n() {
        let d_z = p.arr::<64>();
        let m = p.arr::<32>();
        let (ek, _dk) = hazmat::mlkem_keygen(&d_z);
        let odk = DecapsulationKey1024::from_seed(d_z.into());
        let oek = odk.encapsulation_key();
        assert_eq!(&ek[..], &oek.to_bytes()[..], "keygen case {i}");

        let (ct, ss) = hazmat::mlkem_encaps(&ek, &m).unwrap();
        let oek2 = <EncapsulationKey1024 as ml_kem::kem::TryKeyInit>::new_from_slice(&ek).unwrap();
        let (oct, oss) = oek2.encapsulate_deterministic(&m.into());
        assert_eq!((&ct[..], &ss[..]), (&oct[..], &oss[..]), "encaps case {i}");

        // Valid and tampered ciphertexts (implicit rejection) decapsulate alike.
        let mut bad = ct;
        p.flip(&mut bad, 0);
        for c in [&ct, &bad] {
            let got = hazmat::mlkem_decaps_seed(&d_z, c).unwrap();
            let want: [u8; 32] = odk.decapsulate(c.into()).into();
            assert_eq!(got, want, "decaps case {i}");
        }
    }
}

/// ADR 0303 gate 2: the own `hpke::Kem` against hpke's built-in KEM, byte
/// for byte: key generation, encapsulation, decapsulation including
/// implicit rejection, in both directions.
#[test]
fn own_hpke_kem_matches_builtin() {
    let mut p = Prng::new(0x0051);
    for i in 0..diff_n() {
        let seed = kem_seed(&mut p);
        let sk = HpkePrivateKey::from_bytes(&seed).unwrap();
        let osk = <Builtin as hpke::Kem>::PrivateKey::from_bytes(&seed).unwrap();
        let pk = PrKem::sk_to_pk(&sk);
        let opk = Builtin::sk_to_pk(&osk);
        assert_eq!(pk.to_bytes()[..], opk.to_bytes()[..], "keygen case {i}");

        let r = randomness(&mut p);
        let (ss, enc) = PrKem::encap_with_rng(&pk, None, &mut FixedRng::new(&r)).unwrap();
        let (oss, oenc) = Builtin::encap_with_rng(&opk, None, &mut FixedRng::new(&r)).unwrap();
        assert_eq!(enc.to_bytes()[..], oenc.to_bytes()[..], "encap ct case {i}");
        assert_eq!(ss.0[..], oss.0[..], "encap ss case {i}");

        // Decapsulate the ciphertext and a copy with a changed byte in the
        // ML-KEM part (implicit rejection: both give a secret, equal on both sides).
        let mut bad = enc.to_bytes().to_vec();
        let ml_kem_part = &mut bad[..1568];
        p.flip(ml_kem_part, 0);
        for c in [enc.to_bytes().to_vec(), bad] {
            let e = HpkeEncappedKey::from_bytes(&c).unwrap();
            let oe = <Builtin as hpke::Kem>::EncappedKey::from_bytes(&c).unwrap();
            let got = PrKem::decap(&sk, None, &e).unwrap();
            let want = Builtin::decap(&osk, None, &oe).unwrap();
            assert_eq!(got.0[..], want.0[..], "decap case {i}");
        }
        // A changed byte in the P-384 point: both reject, or both give the same secret.
        let mut bad_t = enc.to_bytes().to_vec();
        p.flip(&mut bad_t, 1569);
        let ours = HpkeEncappedKey::from_bytes(&bad_t)
            .ok()
            .and_then(|e| PrKem::decap(&sk, None, &e).ok());
        let theirs = <Builtin as hpke::Kem>::EncappedKey::from_bytes(&bad_t)
            .ok()
            .and_then(|e| Builtin::decap(&osk, None, &e).ok());
        assert_eq!(
            ours.map(|s| s.0.to_vec()),
            theirs.map(|s| s.0.to_vec()),
            "bad point case {i}"
        );
    }
}

/// `seal_to` against hpke single-shot over the built-in KEM, both directions.
#[test]
fn seal_to_matches_builtin_hpke() {
    use hpke::{OpModeR, aead::ChaCha20Poly1305, kdf::HkdfSha512};
    let mut p = Prng::new(0x5ea1);
    for i in 0..diff_n() {
        let seed = kem_seed(&mut p);
        let sk = KemPrivateKey::from_seed(&seed).unwrap();
        let info = p.vec_upto(200);
        let pt = p.vec_upto(300);
        let r = randomness(&mut p);
        let (enc, ct) = seal_to_oracle(sk.public_key().as_bytes(), &info, &pt, &r);
        let s = hazmat::seal_to_with_randomness(sk.public_key(), &info, &pt, &r).unwrap();
        assert_eq!((&s.kem_ct[..], &s.sealed), (&enc[..], &ct), "case {i}");
        assert_eq!(
            hazmat::open_from_info_bytes(&sk, &info, &enc, &ct)
                .unwrap()
                .expose(),
            &pt[..],
            "case {i}"
        );

        // The oracle opens what pr-crypto sealed with fresh randomness.
        if i % 10 == 0 {
            let fresh =
                hazmat::seal_to_with_randomness(sk.public_key(), &info, &pt, &randomness(&mut p))
                    .unwrap();
            let osk = <Builtin as hpke::Kem>::PrivateKey::from_bytes(&seed).unwrap();
            let oenc = <Builtin as hpke::Kem>::EncappedKey::from_bytes(&fresh.kem_ct).unwrap();
            let opened = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha512, Builtin>(
                &OpModeR::Base,
                &osk,
                &oenc,
                &info,
                &fresh.sealed,
                b"",
            )
            .unwrap();
            assert_eq!(opened, pt, "reverse case {i}");
        }
        // Wrong info and a changed kem_ct byte are Decrypt.
        let mut other = info.clone();
        other.push(0);
        assert_eq!(
            hazmat::open_from_info_bytes(&sk, &other, &enc, &ct).unwrap_err(),
            Error::Decrypt
        );
        let mut bad = enc.clone();
        p.flip(&mut bad, 0);
        assert_eq!(
            hazmat::open_from_info_bytes(&sk, &info, &bad, &ct).unwrap_err(),
            Error::Decrypt
        );
    }
}

/// Public key validation agrees with the built-in KEM's parser plus the
/// FIPS 203 modulus check (the built-in parser alone does not check it).
#[test]
fn kem_public_key_validation_matches_oracle() {
    use ml_kem::kem::TryKeyInit;
    let mut p = Prng::new(0x9c4e);
    for i in 0..diff_n() {
        let seed = kem_seed(&mut p);
        let mut pk = KemPrivateKey::from_seed(&seed)
            .unwrap()
            .public_key()
            .as_bytes()
            .to_vec();
        match i % 4 {
            0 => {}
            1 => p.flip(&mut pk[..1568], 0),
            2 => p.flip(&mut pk, 1568),
            _ => {
                // A coefficient ≥ q: set the 12-bit value to 0xFFF.
                let j = p.below(512) * 3;
                pk[j] = 0xff;
                pk[j + 1] |= 0x0f;
            }
        }
        let ours = KemPublicKey::from_bytes(&pk).is_ok();
        let own_hpke = HpkePublicKey::from_bytes(&pk).is_ok();
        let point_ok = <Builtin as hpke::Kem>::PublicKey::from_bytes(&pk).is_ok();
        let mlkem_ok = ml_kem::EncapsulationKey1024::new_from_slice(&pk[..1568]).is_ok();
        assert_eq!(ours, point_ok && mlkem_ok, "case {i} (variant {})", i % 4);
        assert_eq!(ours, own_hpke, "case {i}");
    }
}

#[test]
fn signatures_match_oracles() {
    let mut p = Prng::new(0x51c0);
    let labels = [
        "passreach/v1/commit",
        "passreach/v1/chain",
        "passreach/v1/auth",
        "x",
    ];
    let mut key = None;
    for i in 0..diff_n() {
        // A new key every 20 signatures keeps the test fast and still covers many keys.
        if i % 20 == 0 {
            let mut seeds = p.arr::<80>();
            seeds[32] &= 0x7f;
            key = Some((seeds, SigningKey::from_seed_bytes(&seeds).unwrap()));
        }
        let (seeds, k) = key.as_ref().unwrap();
        let label = labels[p.below(labels.len())];
        let msg = p.vec_upto(400);
        let rnd = p.arr::<80>();
        let sig = hazmat::sign_with_rnd(k, label.as_bytes(), &msg, &rnd).unwrap();
        check_signature_with_oracles(seeds, label.as_bytes(), &msg, &rnd, &sig)
            .unwrap_or_else(|e| panic!("case {i}: {e}"));
        let vk = k.verifying_key();
        assert!(hazmat::verify_label_bytes(vk, label.as_bytes(), &msg, &sig).is_ok());
        let mut bad = sig.clone();
        p.flip(&mut bad, 0);
        assert_eq!(
            hazmat::verify_label_bytes(vk, label.as_bytes(), &msg, &bad),
            Err(Error::BadSignature)
        );
    }
}

#[test]
fn argon2_matches_rust_argon2() {
    let mut p = Prng::new(0xa2);
    // Small memory sizes keep 10 000 cases fast; the production parameters
    // are covered by the known-answer vectors.
    for i in 0..diff_n() {
        let lanes = 1 + u32::try_from(p.below(4)).unwrap();
        let m = 8 * lanes + u32::try_from(p.below(64)).unwrap();
        let t = 1 + u32::try_from(p.below(3)).unwrap();
        let pw = p.vec_upto(64);
        let salt_len = 8 + p.below(40);
        let salt = p.vec(salt_len);
        let secret = if i % 4 == 0 {
            p.vec_upto(32)
        } else {
            Vec::new()
        };
        let ad = if i % 5 == 0 {
            p.vec_upto(32)
        } else {
            Vec::new()
        };
        let out_len = 4 + p.below(100);
        let (variant, ovariant) = match i % 3 {
            0 => (hazmat::Argon2Variant::Id, argon2_oracle::Variant::Argon2id),
            1 => (hazmat::Argon2Variant::I, argon2_oracle::Variant::Argon2i),
            _ => (hazmat::Argon2Variant::D, argon2_oracle::Variant::Argon2d),
        };
        let mut got = vec![0u8; out_len];
        hazmat::argon2(variant, &pw, &salt, &secret, &ad, m, t, lanes, &mut got).unwrap();
        let cfg = argon2_oracle::Config {
            variant: ovariant,
            version: argon2_oracle::Version::Version13,
            mem_cost: m,
            time_cost: t,
            lanes,
            secret: &secret,
            ad: &ad,
            hash_length: u32::try_from(out_len).unwrap(),
            thread_mode: argon2_oracle::ThreadMode::Sequential,
        };
        assert_eq!(
            got,
            argon2_oracle::hash_raw(&pw, &salt, &cfg).unwrap(),
            "case {i}"
        );
    }
}
