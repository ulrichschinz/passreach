//! Spike F-03a (K-01): thin, byte-oriented adapters around the two ML-KEM-1024
//! candidates so that known-answer tests, the cross-check, the timing test and the
//! WASM runner all exercise exactly the same code paths.
//!
//! This is spike code, not `pr-crypto`.

pub mod prng;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// ML-KEM-1024 sizes (FIPS 203, table 3).
pub const SEED_LEN: usize = 64;
pub const EK_LEN: usize = 1568;
pub const DK_LEN: usize = 3168;
pub const CT_LEN: usize = 1568;
pub const SS_LEN: usize = 32;
pub const M_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input has the wrong length.
    Length,
    /// Key failed the FIPS 203 input checks (modulus check / hash check).
    InvalidKey,
}

/// Common byte-level interface. All inputs are slices so that wrong lengths can be
/// tested; all outputs are fixed-size arrays.
pub trait MlKem1024 {
    const NAME: &'static str;
    /// Expanded-key handle used for repeated decapsulation.
    type Dk;

    /// FIPS 203 `ML-KEM.KeyGen_internal(d, z)` from the 64-byte seed `d ‖ z`.
    /// Returns `(ek, dk)` in the FIPS 203 expanded encodings.
    fn keygen(seed: &[u8]) -> Result<([u8; EK_LEN], [u8; DK_LEN]), Error>;
    /// Build the decapsulation handle from the 64-byte seed `d ‖ z`.
    fn dk_from_seed(seed: &[u8]) -> Result<Self::Dk, Error>;
    /// Build the decapsulation handle from the 3168-byte expanded key, with the
    /// FIPS 203 §7.3 decapsulation key checks.
    fn dk_from_expanded(dk: &[u8]) -> Result<Self::Dk, Error>;
    /// FIPS 203 §7.2 encapsulation key check (type check + modulus check).
    fn check_ek(ek: &[u8]) -> Result<(), Error>;
    /// `ML-KEM.Encaps_internal(ek, m)`, including the key check.
    fn encaps(ek: &[u8], m: &[u8]) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error>;
    /// `ML-KEM.Decaps_internal(dk, c)`; only the ciphertext length can fail.
    fn decaps(dk: &Self::Dk, ct: &[u8]) -> Result<[u8; SS_LEN], Error>;
    /// Hot path used by the timing test: no length checks, fixed-size ciphertext.
    fn decaps_fixed(dk: &Self::Dk, ct: &[u8; CT_LEN]) -> [u8; SS_LEN];
}

#[cfg(feature = "rustcrypto")]
pub mod rc {
    //! RustCrypto `ml-kem`.
    use super::*;
    #[allow(deprecated)]
    use ml_kem::ExpandedKeyEncoding;
    use ml_kem::kem::{Decapsulate, KeyExport, TryKeyInit};
    use ml_kem::{DecapsulationKey1024, EncapsulationKey1024};

    pub struct RustCrypto;

    impl MlKem1024 for RustCrypto {
        const NAME: &'static str = "ml-kem";
        type Dk = DecapsulationKey1024;

        #[allow(deprecated)]
        fn keygen(seed: &[u8]) -> Result<([u8; EK_LEN], [u8; DK_LEN]), Error> {
            let dk = Self::dk_from_seed(seed)?;
            let ek = dk.encapsulation_key().to_bytes();
            Ok((ek.into(), dk.to_expanded_bytes().into()))
        }

        fn dk_from_seed(seed: &[u8]) -> Result<Self::Dk, Error> {
            let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| Error::Length)?;
            Ok(DecapsulationKey1024::from_seed(seed.into()))
        }

        #[allow(deprecated)]
        fn dk_from_expanded(dk: &[u8]) -> Result<Self::Dk, Error> {
            let dk: [u8; DK_LEN] = dk.try_into().map_err(|_| Error::Length)?;
            DecapsulationKey1024::from_expanded_bytes(&dk.into()).map_err(|_| Error::InvalidKey)
        }

        fn check_ek(ek: &[u8]) -> Result<(), Error> {
            if ek.len() != EK_LEN {
                return Err(Error::Length);
            }
            EncapsulationKey1024::new_from_slice(ek)
                .map(|_| ())
                .map_err(|_| Error::InvalidKey)
        }

        fn encaps(ek: &[u8], m: &[u8]) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error> {
            if ek.len() != EK_LEN {
                return Err(Error::Length);
            }
            let m: [u8; M_LEN] = m.try_into().map_err(|_| Error::Length)?;
            let ek = EncapsulationKey1024::new_from_slice(ek).map_err(|_| Error::InvalidKey)?;
            let (ct, ss) = ek.encapsulate_deterministic(&m.into());
            Ok((ct.into(), ss.into()))
        }

        fn decaps(dk: &Self::Dk, ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
            let ct: [u8; CT_LEN] = ct.try_into().map_err(|_| Error::Length)?;
            Ok(Self::decaps_fixed(dk, &ct))
        }

        #[inline]
        fn decaps_fixed(dk: &Self::Dk, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
            dk.decapsulate(ct.into()).into()
        }
    }
}

#[cfg(feature = "libcrux")]
pub mod lc {
    //! `libcrux-ml-kem`.
    //!
    //! Two adapters: [`Libcrux`] uses the crate's default entry points (runtime
    //! dispatch: NEON on aarch64, AVX2 on x86_64, portable elsewhere, e.g. wasm32);
    //! [`LibcruxPortable`] pins the portable code, which is what a WASM build runs.
    use super::*;
    use libcrux_ml_kem::mlkem1024::{
        self, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
    };

    macro_rules! adapter {
        ($ty:ident, $name:expr, $($path:tt)*) => {
            pub struct $ty;

            impl MlKem1024 for $ty {
                const NAME: &'static str = $name;
                type Dk = MlKem1024PrivateKey;

                fn keygen(seed: &[u8]) -> Result<([u8; EK_LEN], [u8; DK_LEN]), Error> {
                    let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| Error::Length)?;
                    let kp = $($path)*::generate_key_pair(seed);
                    Ok((*kp.pk(), *kp.sk()))
                }

                fn dk_from_seed(seed: &[u8]) -> Result<Self::Dk, Error> {
                    let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| Error::Length)?;
                    let kp = $($path)*::generate_key_pair(seed);
                    Ok(kp.private_key().clone())
                }

                fn dk_from_expanded(dk: &[u8]) -> Result<Self::Dk, Error> {
                    let dk = MlKem1024PrivateKey::try_from(dk).map_err(|_| Error::Length)?;
                    // Hash check H(ek) == h (FIPS 203 §7.3).
                    if mlkem1024::portable::validate_private_key_only(&dk) {
                        Ok(dk)
                    } else {
                        Err(Error::InvalidKey)
                    }
                }

                fn check_ek(ek: &[u8]) -> Result<(), Error> {
                    let ek = MlKem1024PublicKey::try_from(ek).map_err(|_| Error::Length)?;
                    if $($path)*::validate_public_key(&ek) {
                        Ok(())
                    } else {
                        Err(Error::InvalidKey)
                    }
                }

                fn encaps(ek: &[u8], m: &[u8]) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error> {
                    let ek = MlKem1024PublicKey::try_from(ek).map_err(|_| Error::Length)?;
                    let m: [u8; M_LEN] = m.try_into().map_err(|_| Error::Length)?;
                    // libcrux does NOT validate inside `encapsulate`; the caller must.
                    if !$($path)*::validate_public_key(&ek) {
                        return Err(Error::InvalidKey);
                    }
                    let (ct, ss) = $($path)*::encapsulate(&ek, m);
                    let mut out = [0u8; SS_LEN];
                    out.copy_from_slice(ss.as_ref());
                    Ok((*ct.as_slice(), out))
                }

                fn decaps(dk: &Self::Dk, ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
                    let ct: [u8; CT_LEN] = ct.try_into().map_err(|_| Error::Length)?;
                    Ok(Self::decaps_fixed(dk, &ct))
                }

                #[inline]
                fn decaps_fixed(dk: &Self::Dk, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
                    let ct = MlKem1024Ciphertext::from(ct);
                    let ss = $($path)*::decapsulate(dk, &ct);
                    let mut out = [0u8; SS_LEN];
                    out.copy_from_slice(ss.as_ref());
                    out
                }
            }
        };
    }

    adapter!(Libcrux, "libcrux-ml-kem", mlkem1024);
    adapter!(
        LibcruxPortable,
        "libcrux-ml-kem (portable)",
        mlkem1024::portable
    );

    /// Portable code with the "unpacked" key pair, which keeps the expanded public
    /// matrix instead of re-sampling it from rho on every decapsulation. Only used to
    /// explain the fixed-vs-random-key timing result; see RESULTS.md.
    pub struct LibcruxPortableUnpacked;

    impl MlKem1024 for LibcruxPortableUnpacked {
        const NAME: &'static str = "libcrux-ml-kem (port., unpacked)";
        type Dk = mlkem1024::portable::unpacked::MlKem1024KeyPairUnpacked;

        fn keygen(seed: &[u8]) -> Result<([u8; EK_LEN], [u8; DK_LEN]), Error> {
            LibcruxPortable::keygen(seed)
        }

        fn dk_from_seed(seed: &[u8]) -> Result<Self::Dk, Error> {
            let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| Error::Length)?;
            Ok(mlkem1024::portable::unpacked::generate_key_pair(seed))
        }

        fn dk_from_expanded(dk: &[u8]) -> Result<Self::Dk, Error> {
            let dk = LibcruxPortable::dk_from_expanded(dk)?;
            let mut kp = mlkem1024::portable::unpacked::init_key_pair();
            mlkem1024::portable::unpacked::key_pair_from_private_mut(&dk, &mut kp);
            Ok(kp)
        }

        fn check_ek(ek: &[u8]) -> Result<(), Error> {
            LibcruxPortable::check_ek(ek)
        }

        fn encaps(ek: &[u8], m: &[u8]) -> Result<([u8; CT_LEN], [u8; SS_LEN]), Error> {
            LibcruxPortable::encaps(ek, m)
        }

        fn decaps(dk: &Self::Dk, ct: &[u8]) -> Result<[u8; SS_LEN], Error> {
            let ct: [u8; CT_LEN] = ct.try_into().map_err(|_| Error::Length)?;
            Ok(Self::decaps_fixed(dk, &ct))
        }

        #[inline]
        fn decaps_fixed(dk: &Self::Dk, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
            let ct = MlKem1024Ciphertext::from(ct);
            let ss = mlkem1024::portable::unpacked::decapsulate(dk, &ct);
            let mut out = [0u8; SS_LEN];
            out.copy_from_slice(ss.as_ref());
            out
        }
    }
}

/// Differential cross-check of two implementations on `n` pseudo-random cases.
/// Returns the number of mismatching cases (0 = all agree).
///
/// Per case: both derive the key pair from the same seed (ek and expanded dk must be
/// byte-identical), both encapsulate with the same `m` (ciphertext and secret must be
/// identical), each decapsulates the other's ciphertext with a seed-derived and with
/// an expanded-key handle, and both decapsulate a tampered ciphertext (the implicit
/// rejection values must be identical and must differ from the real secret).
pub fn cross_check<A: MlKem1024, B: MlKem1024>(n: u32, seed: u64) -> u32 {
    let mut rng = prng::SplitMix64::new(seed);
    let mut bad = 0;
    for _ in 0..n {
        let mut s = [0u8; SEED_LEN];
        let mut m = [0u8; M_LEN];
        rng.fill(&mut s);
        rng.fill(&mut m);
        if !cross_check_one::<A, B>(&s, &m, &mut rng) {
            bad += 1;
        }
    }
    bad
}

fn cross_check_one<A: MlKem1024, B: MlKem1024>(
    s: &[u8; SEED_LEN],
    m: &[u8; M_LEN],
    rng: &mut prng::SplitMix64,
) -> bool {
    let (Ok((ek_a, dk_a)), Ok((ek_b, dk_b))) = (A::keygen(s), B::keygen(s)) else {
        return false;
    };
    if ek_a != ek_b || dk_a != dk_b {
        return false;
    }
    let (Ok((ct_a, ss_a)), Ok((ct_b, ss_b))) = (A::encaps(&ek_b, m), B::encaps(&ek_a, m)) else {
        return false;
    };
    if ct_a != ct_b || ss_a != ss_b {
        return false;
    }
    let (Ok(a_seed), Ok(b_exp)) = (A::dk_from_seed(s), B::dk_from_expanded(&dk_a)) else {
        return false;
    };
    let (Ok(a_exp), Ok(b_seed)) = (A::dk_from_expanded(&dk_b), B::dk_from_seed(s)) else {
        return false;
    };
    for (ha, hb) in [(&a_seed, &b_exp), (&a_exp, &b_seed)] {
        if A::decaps_fixed(ha, &ct_b) != ss_b || B::decaps_fixed(hb, &ct_a) != ss_a {
            return false;
        }
    }
    let mut bad_ct = ct_a;
    let pos = (rng.next_u64() % (CT_LEN as u64 * 8)) as usize;
    bad_ct[pos / 8] ^= 1 << (pos % 8);
    let ra = A::decaps_fixed(&a_seed, &bad_ct);
    let rb = B::decaps_fixed(&b_seed, &bad_ct);
    ra == rb && ra != ss_a
}
