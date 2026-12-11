//! Round trip and negative tests for `seal_to` / `open_from`.

mod common;

use f03c::hybrid_kem::{self, RustCryptoMlKem};
use f03c::testing::FixedRng;
use f03c::{
    Error, KEM_CT_LEN, PUBLIC_KEY_LEN, RecipientPrivateKey, RecipientPublicKey, SEAL_OVERHEAD,
    kem_decap, kem_encap, open_from, seal_to, seal_to_with_rng,
};

const INFO: &[u8] = b"passreach/v1/seal/test";

fn key(n: u8) -> RecipientPrivateKey {
    RecipientPrivateKey::from_seed(&[n; 32]).unwrap()
}

#[test]
fn round_trip_various_lengths() {
    let sk = RecipientPrivateKey::generate().unwrap();
    let pk = RecipientPublicKey::from_bytes(&sk.public_key().to_bytes()).unwrap();
    for len in [0usize, 1, 32, 64, 96, 1000, 65536] {
        let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let s = seal_to(&pk, INFO, &pt).unwrap();
        assert_eq!(s.kem_ct.len(), KEM_CT_LEN);
        assert_eq!(s.sealed.len(), len + SEAL_OVERHEAD);
        assert_eq!(open_from(&sk, INFO, &s.kem_ct, &s.sealed).unwrap(), pt);
    }
    assert_eq!(pk.to_bytes().len(), PUBLIC_KEY_LEN);
}

#[test]
fn sealing_is_randomised() {
    let sk = key(1);
    let a = seal_to(&sk.public_key(), INFO, b"x").unwrap();
    let b = seal_to(&sk.public_key(), INFO, b"x").unwrap();
    assert_ne!(a.kem_ct, b.kem_ct);
    assert_ne!(a.sealed, b.sealed);
}

/// Every single byte of `kem_ct` (both regions: ML-KEM ciphertext 0..1568 and
/// P-384 point 1568..1665) and of `sealed` (ciphertext and tag), flipped in
/// turn, yields the one error value.
#[test]
fn every_flipped_byte_is_rejected_with_the_single_error() {
    let sk = key(2);
    let pt = [0x5au8; 64];
    let s = seal_to(&sk.public_key(), INFO, &pt).unwrap();
    assert_eq!(open_from(&sk, INFO, &s.kem_ct, &s.sealed).unwrap(), pt);

    for i in 0..KEM_CT_LEN {
        for mask in [0x01u8, 0x80] {
            let mut ct = s.kem_ct;
            ct[i] ^= mask;
            assert_eq!(
                open_from(&sk, INFO, &ct, &s.sealed),
                Err(Error::Decrypt),
                "kem_ct[{i}]"
            );
        }
    }
    for i in 0..s.sealed.len() {
        for mask in [0x01u8, 0x80] {
            let mut sealed = s.sealed.clone();
            sealed[i] ^= mask;
            assert_eq!(
                open_from(&sk, INFO, &s.kem_ct, &sealed),
                Err(Error::Decrypt),
                "sealed[{i}]"
            );
        }
    }
}

#[test]
fn wrong_info_is_rejected() {
    let sk = key(3);
    let s = seal_to(&sk.public_key(), INFO, b"secret").unwrap();
    for info in [
        &b""[..],
        b"passreach/v1/seal/tesu",
        b"passreach/v1/seal/test\0",
        b"passreach/v1/seal/tes",
    ] {
        assert_eq!(
            open_from(&sk, info, &s.kem_ct, &s.sealed),
            Err(Error::Decrypt)
        );
    }
    let long = vec![0u8; 70_000];
    assert_eq!(
        open_from(&sk, &long, &s.kem_ct, &s.sealed),
        Err(Error::Decrypt)
    );
    assert_eq!(
        seal_to(&sk.public_key(), &long, b"x"),
        Err(Error::InvalidInput)
    );
}

#[test]
fn wrong_recipient_key_is_rejected() {
    let sk = key(4);
    let s = seal_to(&sk.public_key(), INFO, b"secret").unwrap();
    assert_eq!(
        open_from(&key(5), INFO, &s.kem_ct, &s.sealed),
        Err(Error::Decrypt)
    );
}

#[test]
fn truncated_and_extended_inputs_are_rejected() {
    let sk = key(6);
    let s = seal_to(&sk.public_key(), INFO, &[7u8; 40]).unwrap();
    for len in (0..KEM_CT_LEN)
        .step_by(97)
        .chain([1, 1567, 1568, 1569, KEM_CT_LEN - 1])
    {
        assert_eq!(
            open_from(&sk, INFO, &s.kem_ct[..len], &s.sealed),
            Err(Error::Decrypt)
        );
    }
    let mut longer = s.kem_ct.to_vec();
    longer.push(0);
    assert_eq!(
        open_from(&sk, INFO, &longer, &s.sealed),
        Err(Error::Decrypt)
    );

    for len in 0..s.sealed.len() {
        assert_eq!(
            open_from(&sk, INFO, &s.kem_ct, &s.sealed[..len]),
            Err(Error::Decrypt)
        );
    }
    let mut longer = s.sealed.clone();
    longer.push(0);
    assert_eq!(
        open_from(&sk, INFO, &s.kem_ct, &longer),
        Err(Error::Decrypt)
    );
    // swapping the parts of two messages
    let t = seal_to(&sk.public_key(), INFO, &[7u8; 40]).unwrap();
    assert_eq!(
        open_from(&sk, INFO, &s.kem_ct, &t.sealed),
        Err(Error::Decrypt)
    );
}

/// Invalid P-384 elements in `kem_ct` (public data) are rejected explicitly.
#[test]
fn invalid_ephemeral_point_is_rejected() {
    let sk = key(7);
    let s = seal_to(&sk.public_key(), INFO, b"secret").unwrap();
    let mut bad = Vec::new();
    // all-zero coordinates, identity padded, compressed tag, hybrid tag, x = y = 0xff..
    for (tag, fill) in [
        (0x04u8, 0x00u8),
        (0x00, 0x00),
        (0x02, 0x00),
        (0x03, 0x11),
        (0x06, 0x22),
        (0x04, 0xff),
    ] {
        let mut ct = s.kem_ct;
        ct[1568] = tag;
        ct[1569..].fill(fill);
        bad.push(ct);
    }
    // on-curve x with a wrong y
    let mut ct = s.kem_ct;
    ct[KEM_CT_LEN - 1] ^= 1;
    bad.push(ct);
    for ct in bad {
        assert_eq!(open_from(&sk, INFO, &ct, &s.sealed), Err(Error::Decrypt));
        assert_eq!(kem_decap(&sk, &ct), Err(Error::Decrypt));
    }
}

/// The KEM on its own (pairing, 08 §7.1): matches the independent
/// implementation, and a modified ML-KEM part gives a *different secret*
/// rather than an error (implicit rejection) — callers must authenticate.
#[test]
fn standalone_kem_agrees_and_rejects_implicitly() {
    let seed = [9u8; 32];
    let sk = RecipientPrivateKey::from_seed(&seed).unwrap();
    let (ss, ct) = kem_encap(&sk.public_key()).unwrap();
    assert_eq!(kem_decap(&sk, &ct).unwrap(), ss);
    let oracle = hybrid_kem::decaps::<RustCryptoMlKem>(&seed, &ct).unwrap();
    assert_eq!(oracle.ss, *ss);

    let mut tampered = ct;
    tampered[100] ^= 1;
    let ss2 = kem_decap(&sk, &tampered).unwrap();
    assert_ne!(ss2, ss);
    assert_eq!(
        hybrid_kem::decaps::<RustCryptoMlKem>(&seed, &tampered)
            .unwrap()
            .ss,
        *ss2
    );
}

/// The exact suite has no official HPKE vector. Recompute everything outside
/// the `hpke` crate: KEM by the independent implementation, RFC 9180 key
/// schedule with `hkdf`, AEAD with `chacha20poly1305`.
#[test]
fn seal_to_matches_independent_composition() {
    use chacha20poly1305::{
        ChaCha20Poly1305, KeyInit,
        aead::{Aead, Payload},
    };

    let seed = [0x42u8; 32];
    let sk = RecipientPrivateKey::from_seed(&seed).unwrap();
    let randomness = [0x17u8; 80];
    let pt = b"sixty-four bytes of key material would go here in production...";
    let s = seal_to_with_rng(&sk.public_key(), INFO, pt, &mut FixedRng::new(&randomness)).unwrap();

    let ek = hybrid_kem::derive_key_pair::<RustCryptoMlKem>(&seed).unwrap();
    assert_eq!(ek, sk.public_key().to_bytes());
    let (ct, d) = hybrid_kem::encaps_derand::<RustCryptoMlKem>(&ek, &randomness).unwrap();
    assert_eq!(ct, s.kem_ct);

    let (k, base_nonce, _) =
        common::key_schedule_base(common::KEM_ID, common::KDF_ID, common::AEAD_ID, &d.ss, INFO);
    let aead = ChaCha20Poly1305::new(&k.into());
    let sealed = aead
        .encrypt(&base_nonce.into(), Payload { msg: pt, aad: b"" })
        .unwrap();
    assert_eq!(sealed, s.sealed);
    assert_eq!(open_from(&sk, INFO, &ct, &sealed).unwrap(), pt);
}
