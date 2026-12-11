//! Own `hpke::Kem` (KEM id 0x0051) outside the `hpke` crate, over the
//! spike's `hybrid_kem` with a `libcrux-ml-kem` backend (`Lc`). F-03a
//! (ADR 0301) made `libcrux-ml-kem` primary; this is the route ADR 0303
//! takes for that case. Checks: interoperability with `hpke`'s built-in
//! `MlKem1024P384` in both directions, the concrete-hybrid-kems-04 B.3
//! vectors through `Lc`, rejection of an invalid `ek`, and a byte-identical
//! differential against the built-in KEM including implicit rejection
//! (`DIFF_N` cases, default 200).
//!
//! Round 1 (interop) and round 2 (libcrux backend, B.3, invalid key,
//! differential) were written by the independent security critique of
//! F-03c and taken over into the spike.
//!
//! It relies on `#[doc(hidden)]` items of `hpke` 0.15.2 (`Kem::decap`,
//! `Kem::NSecret`, `kem::SharedSecret`) and on its re-exported
//! `hybrid_array`, which is why `hpke` is pinned with `=0.15.2`.

use f03c::hybrid_kem::{self as hk, KemError, MlKem1024, PQ_CT_LEN, PQ_EK_LEN, PQ_SEED_LEN};
struct Lc;
impl MlKem1024 for Lc {
    fn ek_from_seed(seed: &[u8; PQ_SEED_LEN]) -> [u8; PQ_EK_LEN] {
        *libcrux_ml_kem::mlkem1024::generate_key_pair(*seed).pk()
    }
    fn encaps_derand(
        ek: &[u8; PQ_EK_LEN],
        m: &[u8; 32],
    ) -> Result<([u8; PQ_CT_LEN], [u8; 32]), KemError> {
        let ek = libcrux_ml_kem::mlkem1024::MlKem1024PublicKey::from(ek);
        if !libcrux_ml_kem::mlkem1024::validate_public_key(&ek) {
            return Err(KemError::InvalidKey);
        }
        let (ct, ss) = libcrux_ml_kem::mlkem1024::encapsulate(&ek, *m);
        let mut o = [0u8; 32];
        o.copy_from_slice(ss.as_ref());
        Ok((*ct.as_slice(), o))
    }
    fn decaps(seed: &[u8; PQ_SEED_LEN], ct: &[u8; PQ_CT_LEN]) -> [u8; 32] {
        let kp = libcrux_ml_kem::mlkem1024::generate_key_pair(*seed);
        let ct = libcrux_ml_kem::mlkem1024::MlKem1024Ciphertext::from(ct);
        let ss = libcrux_ml_kem::mlkem1024::decapsulate(kp.private_key(), &ct);
        let mut o = [0u8; 32];
        o.copy_from_slice(ss.as_ref());
        o
    }
}
type M = Lc;

use hpke::{
    Deserializable, HpkeError, Kem, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    hybrid_array::{
        Array,
        sizes::{U32, U1665},
    },
    kdf::HkdfSha512,
    kem::{MlKem1024P384, SharedSecret},
    rand_core::CryptoRng,
};
use subtle::{Choice, ConstantTimeEq};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Pk([u8; 1665]);
#[derive(Clone)]
struct Sk([u8; 32]);
#[derive(Clone)]
struct Enc([u8; 1665]);

impl ConstantTimeEq for Sk {
    fn ct_eq(&self, o: &Self) -> Choice {
        self.0.ct_eq(&o.0)
    }
}

macro_rules! ser {
    ($t:ty, $n:ty, $len:expr) => {
        impl Serializable for $t {
            type OutputSize = $n;
            fn write_exact(&self, b: &mut [u8]) {
                b.copy_from_slice(&self.0)
            }
        }
        impl Deserializable for $t {
            fn from_bytes(e: &[u8]) -> Result<Self, HpkeError> {
                Ok(Self(e.try_into().map_err(|_| {
                    HpkeError::IncorrectInputLength($len, e.len())
                })?))
            }
        }
    };
}
ser!(Pk, U1665, 1665);
ser!(Sk, U32, 32);
ser!(Enc, U1665, 1665);

struct MyKem;

impl Kem for MyKem {
    type PublicKey = Pk;
    type PrivateKey = Sk;
    type EncappedKey = Enc;
    type NSecret = U32;
    const KEM_ID: u16 = 0x0051;

    fn sk_to_pk(sk: &Sk) -> Pk {
        Pk(hk::derive_key_pair::<M>(&sk.0).expect("valid seed in this test"))
    }

    fn derive_keypair(_ikm: &[u8]) -> (Sk, Pk) {
        unimplemented!("keys are seed = random(32), not DeriveKeyPair (ADR 0303)")
    }

    fn decap(sk: &Sk, s: Option<&Pk>, e: &Enc) -> Result<SharedSecret<Self>, HpkeError> {
        if s.is_some() {
            return Err(HpkeError::DecapError);
        }
        let d = hk::decaps::<M>(&sk.0, &e.0).map_err(|_| HpkeError::DecapError)?;
        Ok(SharedSecret(Array::from(d.ss)))
    }

    fn encap_with_rng(
        pk: &Pk,
        s: Option<(&Sk, &Pk)>,
        rng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, Enc), HpkeError> {
        if s.is_some() {
            return Err(HpkeError::EncapError);
        }
        let mut r = [0u8; hk::RANDOMNESS_LEN];
        rng.fill_bytes(&mut r);
        let (ct, d) = hk::encaps_derand::<M>(&pk.0, &r).map_err(|_| HpkeError::EncapError)?;
        Ok((SharedSecret(Array::from(d.ss)), Enc(ct)))
    }
}

#[test]
fn external_kem_interoperates_with_hpke_builtin() {
    let seed = [5u8; 32];
    let sk_b = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&seed).unwrap();
    let pk_b = MlKem1024P384::sk_to_pk(&sk_b);
    let sk_m = Sk(seed);
    let pk_m = Pk::from_bytes(&pk_b.to_bytes()).unwrap();
    assert_eq!(MyKem::sk_to_pk(&sk_m), pk_m);

    // seal with the external KEM, open with the built-in one
    let mut rng = f03c::testing::FixedRng::new(&[0x33u8; 200]);
    let (enc, ct) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha512, MyKem>(
        &OpModeS::Base,
        &pk_m,
        b"info",
        b"hello",
        b"",
        &mut rng,
    )
    .unwrap();
    let enc_b = <MlKem1024P384 as Kem>::EncappedKey::from_bytes(&enc.0).unwrap();
    let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha512, MlKem1024P384>(
        &OpModeR::Base,
        &sk_b,
        &enc_b,
        b"info",
        &ct,
        b"",
    )
    .unwrap();
    assert_eq!(pt, b"hello");

    // seal with the built-in KEM, open with the external one
    let (enc_b, ct) =
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha512, MlKem1024P384>(
            &OpModeS::Base,
            &pk_b,
            b"info",
            b"world",
            b"",
            &mut rng,
        )
        .unwrap();
    let enc_m = Enc::from_bytes(&enc_b.to_bytes()).unwrap();
    let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha512, MyKem>(
        &OpModeR::Base,
        &sk_m,
        &enc_m,
        b"info",
        &ct,
        b"",
    )
    .unwrap();
    assert_eq!(pt, b"world");
}

#[test]
fn critique_libcrux_backend_passes_b3_and_rejects_bad_ek() {
    let all: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/vectors/concrete-hybrid-kems-test-vectors.json"
        ))
        .unwrap(),
    )
    .unwrap();
    for v in all["mlkem1024_p384"].as_array().unwrap() {
        let hx = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let seed: [u8; 32] = hx("seed").try_into().unwrap();
        let ek = hk::derive_key_pair::<Lc>(&seed).unwrap();
        assert_eq!(ek.to_vec(), hx("encapsulation_key"));
        let r: [u8; 80] = hx("randomness").try_into().unwrap();
        let (ct, e) = hk::encaps_derand::<Lc>(&ek, &r).unwrap();
        assert_eq!(ct.to_vec(), hx("ciphertext"));
        assert_eq!(e.ss.to_vec(), hx("shared_secret"));
        assert_eq!(
            hk::decaps::<Lc>(&seed, &ct).unwrap().ss.to_vec(),
            hx("shared_secret")
        );
    }
    // ek with coefficient >= q must be rejected through the external route
    let sk = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&[5u8; 32]).unwrap();
    let mut bad = MlKem1024P384::sk_to_pk(&sk).to_bytes().to_vec();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    let pk = Pk::from_bytes(&bad).unwrap(); // MyKem's deserializer does not validate
    let mut rng = f03c::testing::FixedRng::new(&[0x33u8; 200]);
    let r = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha512, MyKem>(
        &OpModeS::Base,
        &pk,
        b"info",
        b"x",
        b"",
        &mut rng,
    );
    assert!(r.is_err(), "external KEM sealed to an invalid ek");
}

#[test]
fn critique_libcrux_vs_hpke_builtin_differential() {
    let n: u32 = std::env::var("DIFF_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let mut st = 0x9e3779b97f4a7c15u64;
    fn next(st: &mut u64) -> u64 {
        *st ^= *st << 13;
        *st ^= *st >> 7;
        *st ^= *st << 17;
        *st
    }
    fn fill(st: &mut u64, b: &mut [u8]) {
        for x in b.iter_mut() {
            *x = next(st) as u8;
        }
    }
    let mut skipped = 0;
    for i in 0..n {
        let mut seed = [0u8; 32];
        fill(&mut st, &mut seed);
        if hk::check_seed(&seed).is_err() {
            skipped += 1;
            continue;
        }
        let sk_b = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&seed).unwrap();
        let pk_b = MlKem1024P384::sk_to_pk(&sk_b).to_bytes();
        let ek = hk::derive_key_pair::<Lc>(&seed).unwrap();
        assert_eq!(&ek[..], &pk_b[..], "ek mismatch at {i}");
        let mut r = [0u8; 80];
        fill(&mut st, &mut r);
        // builtin encap consumes m (32) then the P-384 scalar seed (48)
        if hk::encaps_derand::<Lc>(&ek, &r).is_err() {
            skipped += 1;
            continue;
        }
        let (ct, e) = hk::encaps_derand::<Lc>(&ek, &r).unwrap();
        let mut rng = f03c::testing::FixedRng::new(&r);
        let pkb = <MlKem1024P384 as Kem>::PublicKey::from_bytes(&pk_b).unwrap();
        let (ss_b, enc_b) = MlKem1024P384::encap_with_rng(&pkb, None, &mut rng).unwrap();
        assert_eq!(&enc_b.to_bytes()[..], &ct[..], "ct mismatch at {i}");
        assert_eq!(&ss_b.0[..], &e.ss[..], "ss mismatch at {i}");
        // implicit rejection: tamper the ML-KEM part
        let mut bad = ct;
        let p = (next(&mut st) as usize) % 1568;
        bad[p] ^= 1 | next(&mut st) as u8;
        let d_lc = hk::decaps::<Lc>(&seed, &bad).unwrap().ss;
        let enc_bad = <MlKem1024P384 as Kem>::EncappedKey::from_bytes(&bad).unwrap();
        let d_b = MlKem1024P384::decap(&sk_b, None, &enc_bad).unwrap();
        assert_eq!(&d_b.0[..], &d_lc[..], "implicit rejection mismatch at {i}");
        assert_ne!(d_lc, e.ss);
    }
    eprintln!("differential: {n} cases, {skipped} skipped");
}
