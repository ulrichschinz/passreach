//! Key formats: private key as seed(s), public-key validation.

mod common;

use f03c::hybrid_kem::{self, RustCryptoMlKem};
use f03c::{Error, PUBLIC_KEY_LEN, RecipientPrivateKey, RecipientPublicKey, open_from, seal_to};
use p384::elliptic_curve::sec1::ToSec1Point;

/// 08 §2: "private keys as seeds (ML-KEM 64 B, P-384 48 B)". The pinned
/// draft derives both from one 32-byte seed with SHAKE256. Both views give
/// the same key pair and decapsulate the same messages.
#[test]
fn private_key_as_seeds() {
    for n in 0..8u8 {
        let seed = [n.wrapping_mul(37).wrapping_add(1); 32];
        let (seed_pq, seed_t) = hybrid_kem::expand_seed(&seed);
        assert_eq!((seed_pq.len(), seed_t.len()), (64, 48));

        let sk = RecipientPrivateKey::from_seed(&seed).unwrap();
        assert_eq!(*sk.to_seed(), seed);
        let ek = hybrid_kem::ek_from_component_seeds::<RustCryptoMlKem>(&seed_pq, &seed_t).unwrap();
        assert_eq!(ek, sk.public_key().to_bytes());

        // ML-KEM part: FIPS 203 KeyGen_internal(d, z) straight from the 64-byte seed
        use ml_kem::KeyExport;
        let dk = ml_kem::DecapsulationKey1024::from_seed(seed_pq.into());
        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), &ek[..1568]);
        // P-384 part: the 48-byte seed is the big-endian scalar
        let d = p384::SecretKey::from_slice(&seed_t).unwrap();
        assert_eq!(d.public_key().to_sec1_point(false).as_bytes(), &ek[1568..]);

        // sealed with the hpke crate, decapsulated from the component seeds
        let s = seal_to(&sk.public_key(), b"i", b"m").unwrap();
        let a = hybrid_kem::decaps_from_component_seeds::<RustCryptoMlKem>(
            &seed_pq, &seed_t, &s.kem_ct,
        )
        .unwrap();
        assert_eq!(a.ss, *f03c::kem_decap(&sk, &s.kem_ct).unwrap());
        assert_eq!(open_from(&sk, b"i", &s.kem_ct, &s.sealed).unwrap(), b"m");
    }
}

#[test]
fn p384_scalar_seed_out_of_range_is_rejected_by_the_oracle() {
    let seed_pq = [1u8; 64];
    for bad in [[0u8; 48], [0xffu8; 48]] {
        assert_eq!(
            hybrid_kem::ek_from_component_seeds::<RustCryptoMlKem>(&seed_pq, &bad),
            Err(hybrid_kem::KemError::RejectionSampling)
        );
    }
    // n itself (the group order) is rejected, n - 1 is accepted
    let mut n = common::h(&serde_json::Value::String(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973".into(),
    ));
    let arr: [u8; 48] = n.clone().try_into().unwrap();
    assert!(hybrid_kem::ek_from_component_seeds::<RustCryptoMlKem>(&seed_pq, &arr).is_err());
    assert!(hybrid_kem::check_seed_t(&arr).is_err());
    n[47] -= 1;
    let arr: [u8; 48] = n.try_into().unwrap();
    assert!(hybrid_kem::ek_from_component_seeds::<RustCryptoMlKem>(&seed_pq, &arr).is_ok());
    assert!(hybrid_kem::check_seed_t(&arr).is_ok());
    for bad in [[0u8; 48], [0xffu8; 48]] {
        assert_eq!(
            hybrid_kem::check_seed_t(&bad),
            Err(hybrid_kem::KemError::RejectionSampling)
        );
    }
}

/// `RecipientPrivateKey::from_seed` runs `hybrid_kem::check_seed` before
/// handing the seed to `hpke`, whose `random_scalar` would panic on a bad
/// `seed_T`. No 32-byte seed with a bad `seed_T` is known (probability about
/// 2^-190), so the error path is tested at the `seed_T` level above; here we
/// check that the pre-check accepts exactly what `hpke` accepts on ordinary
/// seeds and that it is wired into `from_seed`.
#[test]
fn from_seed_prechecks_the_p384_scalar() {
    for n in 0..64u8 {
        let seed = [n; 32];
        assert!(hybrid_kem::check_seed(&seed).is_ok());
        let sk = RecipientPrivateKey::from_seed(&seed).unwrap();
        let (_, seed_t) = hybrid_kem::expand_seed(&seed);
        assert_eq!(
            &sk.public_key().to_bytes()[1568..],
            p384::SecretKey::from_slice(&seed_t)
                .unwrap()
                .public_key()
                .to_sec1_point(false)
                .as_bytes()
        );
    }
}

fn valid_pk() -> [u8; PUBLIC_KEY_LEN] {
    RecipientPrivateKey::from_seed(&[3u8; 32])
        .unwrap()
        .public_key()
        .to_bytes()
}

/// Both implementations must agree on accept/reject.
fn rejected(pk: &[u8]) {
    assert_eq!(RecipientPublicKey::from_bytes(pk), Err(Error::InvalidKey));
    assert!(hybrid_kem::encaps_derand::<RustCryptoMlKem>(pk, &[5u8; 80]).is_err());
}

#[test]
fn public_key_length_is_checked() {
    let pk = valid_pk();
    assert!(RecipientPublicKey::from_bytes(&pk).is_ok());
    for len in [0, 1, 97, 1568, PUBLIC_KEY_LEN - 1] {
        rejected(&pk[..len]);
    }
    let mut longer = pk.to_vec();
    longer.push(0);
    rejected(&longer);
}

#[test]
fn p384_public_point_is_validated() {
    let pk = valid_pk();
    let t = 1568;

    // not on the curve: valid x, modified y; modified x
    for i in [t + 1, t + 48, t + 49, PUBLIC_KEY_LEN - 1] {
        let mut bad = pk;
        bad[i] ^= 1;
        rejected(&bad);
    }
    // (0, 0) is not on the curve
    let mut bad = pk;
    bad[t + 1..].fill(0);
    rejected(&bad);
    // identity: SEC1 encodes it as the single byte 0x00; padded forms are rejected
    let mut bad = pk;
    bad[t..].fill(0);
    rejected(&bad);
    // compressed (0x02/0x03) and hybrid (0x06/0x07) tags with the valid coordinates
    for tag in [0x00u8, 0x02, 0x03, 0x05, 0x06, 0x07, 0xff] {
        let mut bad = pk;
        bad[t] = tag;
        rejected(&bad);
    }
    // coordinates >= p (non-canonical field elements)
    let mut bad = pk;
    bad[t + 1..].fill(0xff);
    rejected(&bad);
    // a point on the curve y^2 = x^3 - 3x + b' with a different b (invalid-curve
    // style input) is covered by "not on the curve"; check the negated point is
    // accepted (still on the curve) to show the test discriminates
    let good = p384::PublicKey::from_sec1_bytes(&pk[t..]).unwrap();
    let neg = p384::PublicKey::from_affine(-*good.as_affine()).unwrap();
    let mut other = pk;
    other[t..].copy_from_slice(neg.to_sec1_point(false).as_bytes());
    assert!(RecipientPublicKey::from_bytes(&other).is_ok());
}

#[test]
fn mlkem_encapsulation_key_modulus_check() {
    // FIPS 203 §7.2: every 12-bit coefficient must be < q = 3329.
    let mut bad = valid_pk();
    bad[0] = 0xff;
    bad[1] = 0xff;
    rejected(&bad);
    let mut bad = valid_pk();
    bad[..1536].fill(0xff);
    rejected(&bad);
}
