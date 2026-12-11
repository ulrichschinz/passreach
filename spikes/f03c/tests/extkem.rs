//! Can `hpke::Kem` be implemented outside the `hpke` crate, so that the
//! ML-KEM backend becomes pluggable (F-03a may make `libcrux-ml-kem`
//! primary)? Yes: this test implements it over the spike's own
//! `hybrid_kem` and interoperates with `hpke`'s built-in `MlKem1024P384`.
//!
//! Written by the independent security critique of F-03c; taken over into
//! the spike unchanged in substance, reformatted, and extended by the
//! reverse direction.
//!
//! It relies on `#[doc(hidden)]` items of `hpke` 0.15.2 (`Kem::decap`,
//! `Kem::NSecret`, `kem::SharedSecret`) and on its re-exported
//! `hybrid_array`, which is why `hpke` is pinned with `=0.15.2`.

use f03c::hybrid_kem::{self as hk, RustCryptoMlKem as M};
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
