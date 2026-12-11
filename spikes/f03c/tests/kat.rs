//! Known-answer tests against the published draft vectors.
//!
//! * draft-irtf-cfrg-concrete-hybrid-kems-04 Appendix B.3 (MLKEM1024-P384),
//!   against the `hpke` crate and against the independent implementation.
//! * draft-ietf-hpke-pq-05 Appendix A.6 (HPKE Base, MLKEM1024-P384,
//!   HKDF-SHA384, AES-256-GCM) against the `hpke` crate.
//! * RFC 9180 vector DHKEM(P-521, HKDF-SHA512), HKDF-SHA512,
//!   ChaCha20Poly1305, receiver side, for the KDF/AEAD pair of `seal_to`.

mod common;
use common::{arr, h, load};

use f03c::hybrid_kem::{self, RustCryptoMlKem};
use f03c::testing::FixedRng;
use f03c::{RecipientPrivateKey, RecipientPublicKey, kem_decap, kem_encap_with_rng};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};

#[test]
fn concrete_hybrid_kems_04_b3_via_hpke_crate() {
    let all = load("concrete-hybrid-kems-test-vectors.json");
    let vectors = all["mlkem1024_p384"].as_array().unwrap();
    assert_eq!(vectors.len(), 10);
    for v in vectors {
        let seed: [u8; 32] = arr(&v["seed"]);
        assert_eq!(h(&v["decapsulation_key"]), seed);
        let sk = RecipientPrivateKey::from_seed(&seed).unwrap();
        let pk = sk.public_key();
        assert_eq!(pk.to_bytes().to_vec(), h(&v["encapsulation_key"]));
        assert_eq!(*sk.to_seed(), seed);

        // the public key round-trips through validation
        let pk2 = RecipientPublicKey::from_bytes(&h(&v["encapsulation_key"])).unwrap();
        assert_eq!(pk, pk2);

        let randomness = h(&v["randomness"]);
        let mut rng = FixedRng::new(&randomness);
        let (ss, ct) = kem_encap_with_rng(&pk, &mut rng).unwrap();
        assert_eq!(rng.remaining(), 0, "all of `randomness` is consumed");
        assert_eq!(ct.to_vec(), h(&v["ciphertext"]));
        assert_eq!(ss.to_vec(), h(&v["shared_secret"]));

        assert_eq!(
            kem_decap(&sk, &ct).unwrap().to_vec(),
            h(&v["shared_secret"])
        );
    }
}

#[test]
fn concrete_hybrid_kems_04_b3_via_independent_impl() {
    let all = load("concrete-hybrid-kems-test-vectors.json");
    for v in all["mlkem1024_p384"].as_array().unwrap() {
        let seed: [u8; 32] = arr(&v["seed"]);
        // component seeds (ML-KEM 64 B, P-384 48 B) as printed in the draft
        let (seed_pq, seed_t) = hybrid_kem::expand_seed(&seed);
        assert_eq!(seed_pq.to_vec(), h(&v["decapsulation_key_pq"]));
        assert_eq!(seed_t.to_vec(), h(&v["decapsulation_key_t"]));

        let ek = hybrid_kem::derive_key_pair::<RustCryptoMlKem>(&seed).unwrap();
        assert_eq!(ek.to_vec(), h(&v["encapsulation_key"]));

        let randomness: [u8; 80] = arr(&v["randomness"]);
        let (ct, enc) = hybrid_kem::encaps_derand::<RustCryptoMlKem>(&ek, &randomness).unwrap();
        assert_eq!(ct.to_vec(), h(&v["ciphertext"]));
        assert_eq!(enc.ss.to_vec(), h(&v["shared_secret"]));

        let dec = hybrid_kem::decaps::<RustCryptoMlKem>(&seed, &ct).unwrap();
        assert_eq!(dec.ss.to_vec(), h(&v["shared_secret"]));
        assert!(dec == enc);
    }
}

#[test]
fn hpke_pq_05_a6_mlkem1024p384_hkdfsha384_aes256gcm() {
    type Kem = hpke::kem::MlKem1024P384;
    type Kdf = hpke::kdf::HkdfSha384;
    type Aead = hpke::aead::AesGcm256;

    let all = load("hpke-pq-test-vectors.json");
    let vectors: Vec<_> = all
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["kem_id"] == 0x0051)
        .collect();
    assert_eq!(
        vectors.len(),
        1,
        "the draft has exactly one vector for KEM 0x0051"
    );
    let v = vectors[0];
    assert_eq!(
        (
            v["mode"].as_u64(),
            v["kdf_id"].as_u64(),
            v["aead_id"].as_u64()
        ),
        (Some(0), Some(2), Some(2))
    );
    assert_eq!(Kem::KEM_ID, 0x0051);

    // DeriveKeyPair(ikmR) of hpke-pq §4
    let (sk, pk) = Kem::derive_keypair(&h(&v["ikmR"]));
    assert_eq!(sk.to_bytes().to_vec(), h(&v["skRm"]));
    assert_eq!(pk.to_bytes().to_vec(), h(&v["pkRm"]));
    let sk_from_bytes = <Kem as hpke::Kem>::PrivateKey::from_bytes(&h(&v["skRm"])).unwrap();
    let pk_from_bytes = <Kem as hpke::Kem>::PublicKey::from_bytes(&h(&v["pkRm"])).unwrap();
    assert_eq!(pk, pk_from_bytes);

    let info = h(&v["info"]);
    let ikm_e = h(&v["ikmE"]);
    let mut rng = FixedRng::new(&ikm_e);
    let (enc, mut sender) =
        hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, &info, &mut rng)
            .unwrap();
    assert_eq!(rng.remaining(), 0);
    assert_eq!(enc.to_bytes().to_vec(), h(&v["enc"]));

    // shared secret through the standalone KEM API
    let (ss, enc2) = Kem::encap_with_rng(&pk, None, &mut FixedRng::new(&ikm_e)).unwrap();
    assert_eq!(enc2.to_bytes(), enc.to_bytes());
    assert_eq!(ss.0.to_vec(), h(&v["shared_secret"]));

    let mut receiver =
        hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk_from_bytes, &enc, &info)
            .unwrap();

    let encryptions = v["encryptions"].as_array().unwrap();
    assert!(encryptions.len() >= 10);
    for e in encryptions {
        let ct = sender.seal(&h(&e["pt"]), &h(&e["aad"])).unwrap();
        assert_eq!(ct, h(&e["ct"]));
        assert_eq!(
            receiver.open(&h(&e["ct"]), &h(&e["aad"])).unwrap(),
            h(&e["pt"])
        );
    }
    for x in v["exports"].as_array().unwrap() {
        let mut out = vec![0u8; x["L"].as_u64().unwrap() as usize];
        sender.export(&h(&x["exporter_context"]), &mut out).unwrap();
        assert_eq!(out, h(&x["exported_value"]));
        receiver
            .export(&h(&x["exporter_context"]), &mut out)
            .unwrap();
        assert_eq!(out, h(&x["exported_value"]));
    }
}

#[test]
fn rfc9180_p521_hkdfsha512_chacha20poly1305_receiver() {
    type Kem = hpke::kem::DhP521HkdfSha512;
    type Kdf = hpke::kdf::HkdfSha512;
    type Aead = hpke::aead::ChaCha20Poly1305;

    let all = load("rfc9180-p521-hkdfsha512-chacha20poly1305.json");
    let v = &all[0];
    assert_eq!(
        (
            v["mode"].as_u64(),
            v["kem_id"].as_u64(),
            v["kdf_id"].as_u64(),
            v["aead_id"].as_u64()
        ),
        (Some(0), Some(0x12), Some(3), Some(3))
    );

    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&h(&v["skRm"])).unwrap();
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&h(&v["enc"])).unwrap();
    let info = h(&v["info"]);
    let mut receiver =
        hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, &info).unwrap();
    for e in v["encryptions"].as_array().unwrap() {
        assert_eq!(
            receiver.open(&h(&e["ct"]), &h(&e["aad"])).unwrap(),
            h(&e["pt"])
        );
    }
    for x in v["exports"].as_array().unwrap() {
        let mut out = vec![0u8; x["L"].as_u64().unwrap() as usize];
        receiver
            .export(&h(&x["exporter_context"]), &mut out)
            .unwrap();
        assert_eq!(out, h(&x["exported_value"]));
    }

    // The independent key schedule used by the other tests reproduces the
    // RFC values for this KDF/AEAD pair.
    let (key, base_nonce, exporter_secret) =
        common::key_schedule_base(0x12, 3, 3, &h(&v["shared_secret"]), &info);
    assert_eq!(key.to_vec(), h(&v["key"]));
    assert_eq!(base_nonce.to_vec(), h(&v["base_nonce"]));
    assert_eq!(exporter_secret.to_vec(), h(&v["exporter_secret"]));
}
