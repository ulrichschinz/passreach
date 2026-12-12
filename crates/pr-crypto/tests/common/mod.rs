// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared helpers of the integration tests: deterministic inputs and the
//! independent oracle computations.

#![allow(dead_code, reason = "each test binary uses a different subset")]

use hmac::{Hmac, KeyInit, Mac};
use p384::elliptic_curve::PrimeField;
use p384::elliptic_curve::point::AffineCoordinates;
use sha2::{Digest, Sha384, Sha512};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};

/// Deterministic test input: SHAKE256("pr-crypto test/" ‖ label ‖ "/" ‖ i).
pub fn det(label: &str, i: u64, out: &mut [u8]) {
    let mut x = Shake256::default();
    x.update(format!("pr-crypto test/{label}/{i}").as_bytes());
    x.finalize_xof().read(out);
}

pub fn det_vec(label: &str, i: u64, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    det(label, i, &mut v);
    v
}

pub fn det_arr<const N: usize>(label: &str, i: u64) -> [u8; N] {
    let mut v = [0u8; N];
    det(label, i, &mut v);
    v
}

/// Small fast PRNG for the differential tests (xorshift64*).
pub struct Prng(u64);

impl Prng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn fill(&mut self, b: &mut [u8]) {
        for c in b.chunks_mut(8) {
            let r = self.next().to_le_bytes();
            c.copy_from_slice(&r[..c.len()]);
        }
    }
    pub fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill(&mut a);
        a
    }
    pub fn vec(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.fill(&mut v);
        v
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    /// A vector of random length below `max`.
    pub fn vec_upto(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max);
        self.vec(n)
    }
    /// Flips one random bit in `buf[from..]`.
    pub fn flip(&mut self, buf: &mut [u8], from: usize) {
        let i = from + self.below(buf.len() - from);
        let bit = self.below(8);
        buf[i] ^= 1 << bit;
    }
}

/// Number of differential cases: `PR_CRYPTO_DIFF_N`; default 10 000 in an
/// optimised build (`just crypto-diff`, C-01's figure) and 300 in a debug
/// build, where the generic curve and lattice code is monomorphised into the
/// unoptimised test crate and one hybrid-KEM case takes about 0.2 s.
pub fn diff_n() -> u64 {
    std::env::var("PR_CRYPTO_DIFF_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(if cfg!(debug_assertions) { 300 } else { 10_000 })
}

/// Infallible fixed-byte RNG for the oracles (panics when exhausted).
pub struct FixedRng {
    buf: Vec<u8>,
    pos: usize,
}

impl FixedRng {
    pub fn new(b: &[u8]) -> Self {
        Self {
            buf: b.to_vec(),
            pos: 0,
        }
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

impl rand_core::TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Self::Error> {
        d.copy_from_slice(&self.buf[self.pos..self.pos + d.len()]);
        self.pos += d.len();
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedRng {}

// --- AEAD oracle: the ADR 0305 construction from the `hkdf`, `sha2` and
// `chacha20poly1305` crates, sharing no code with pr-crypto's own HKDF. ----

pub fn aead_oracle(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], pt: &[u8]) -> ([u8; 32], Vec<u8>) {
    use chacha20poly1305::aead::{AeadInOut, KeyInit as _};
    let h_aad: [u8; 32] = Sha512::digest(aad)[..32].try_into().unwrap();
    let hk = hkdf::Hkdf::<Sha512>::new(None, key);
    let mut k_enc = [0u8; 32];
    let mut commit = [0u8; 32];
    hk.expand_multi_info(
        &[b"passreach/v1/aead/enc", &[0u8], nonce, &h_aad],
        &mut k_enc,
    )
    .unwrap();
    hk.expand_multi_info(
        &[b"passreach/v1/aead/commit", &[0u8], nonce, &h_aad],
        &mut commit,
    )
    .unwrap();
    let mut aad_prime = h_aad.to_vec();
    aad_prime.extend_from_slice(&commit);
    let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&k_enc).unwrap();
    let mut buf = pt.to_vec();
    let tag = c
        .encrypt_inout_detached(nonce.into(), &aad_prime, buf.as_mut_slice().into())
        .unwrap();
    buf.extend_from_slice(&tag);
    (commit, buf)
}

// --- seal_to oracle: hpke's built-in MLKEM1024-P384 (on `ml-kem`). ---------

pub fn seal_to_oracle(
    pk: &[u8],
    info: &[u8],
    pt: &[u8],
    randomness: &[u8; 80],
) -> (Vec<u8>, Vec<u8>) {
    use hpke::{Deserializable, OpModeS, Serializable};
    type K = hpke::kem::MlKem1024P384;
    let pk = <K as hpke::Kem>::PublicKey::from_bytes(pk).unwrap();
    let mut rng = FixedRng::new(randomness);
    let (enc, ct) = hpke::single_shot_seal_with_rng::<
        hpke::aead::ChaCha20Poly1305,
        hpke::kdf::HkdfSha512,
        K,
    >(&OpModeS::Base, &pk, info, pt, b"", &mut rng)
    .unwrap();
    assert_eq!(rng.remaining(), 0);
    (enc.to_bytes().to_vec(), ct)
}

// --- signature oracles: libcrux-ml-dsa for the ML-DSA half, an independent
// RFC 6979 (§3.2 with §3.6 additional data) for the ECDSA half. -------------

const N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

fn sub(a: &[u8; 48], b: &[u8; 48]) -> ([u8; 48], bool) {
    let mut out = [0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let d = a[i] as i16 - b[i] as i16 - borrow;
        out[i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    (out, borrow != 0)
}

fn mod_n(v: &[u8; 48]) -> [u8; 48] {
    let (d, borrow) = sub(v, &N);
    if borrow { *v } else { d }
}

fn hmac384(key: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let mut m = <Hmac<Sha384> as KeyInit>::new_from_slice(key).unwrap();
    for p in parts {
        Mac::update(&mut m, p);
    }
    m.finalize().into_bytes().into()
}

fn rfc6979_k(x: &[u8; 48], h1: &[u8; 48], extra: &[u8]) -> [u8; 48] {
    let h = mod_n(h1);
    let mut v = [0x01u8; 48];
    let mut k = [0x00u8; 48];
    k = hmac384(&k, &[&v, &[0x00], x, &h, extra]);
    v = hmac384(&k, &[&v]);
    k = hmac384(&k, &[&v, &[0x01], x, &h, extra]);
    v = hmac384(&k, &[&v]);
    loop {
        v = hmac384(&k, &[&v]);
        let (_, below_n) = sub(&v, &N);
        if below_n && v != [0u8; 48] {
            return v;
        }
        k = hmac384(&k, &[&v, &[0x00]]);
        v = hmac384(&k, &[&v]);
    }
}

fn der_rs(der: &[u8]) -> ([u8; 48], [u8; 48]) {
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
    (out[0], out[1])
}

/// `M'` of the PassReach profile, computed here independently.
pub fn m_prime(label: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = label.to_vec();
    m.push(0);
    m.extend_from_slice(msg);
    let mut mp = b"CompositeAlgorithmSignatures2025".to_vec();
    mp.extend_from_slice(b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
    mp.push(12);
    mp.extend_from_slice(b"passreach/v1");
    mp.extend_from_slice(&Sha512::digest(&m));
    mp
}

/// Checks both halves of a PassReach signature against the oracles; returns
/// a description of the first mismatch.
pub fn check_signature_with_oracles(
    seeds: &[u8; 80],
    label: &[u8],
    msg: &[u8],
    rnd: &[u8; 80],
    sig: &[u8],
) -> Result<(), String> {
    let mp = m_prime(label, msg);
    let kp = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(seeds[..32].try_into().unwrap());
    let lsig = libcrux_ml_dsa::ml_dsa_87::sign(
        &kp.signing_key,
        &mp,
        b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        rnd[..32].try_into().unwrap(),
    )
    .map_err(|e| format!("libcrux: {e:?}"))?;
    if lsig.as_ref().as_slice() != &sig[..4627] {
        return Err("ML-DSA half differs from libcrux-ml-dsa".into());
    }
    let d: [u8; 48] = seeds[32..].try_into().unwrap();
    let h1: [u8; 48] = Sha384::digest(&mp).into();
    let k = rfc6979_k(&d, &h1, &rnd[32..]);
    let k_scalar = p384::Scalar::from_repr(k.into()).unwrap();
    let x: [u8; 48] = (p384::ProjectivePoint::GENERATOR * k_scalar)
        .to_affine()
        .x()
        .into();
    let (r, s) = der_rs(&sig[4627..]);
    if r != mod_n(&x) {
        return Err("ECDSA r differs from the independent RFC 6979 nonce".into());
    }
    let sc = |b: &[u8; 48]| p384::Scalar::from_repr((*b).into()).unwrap();
    let s_full: [u8; 48] = (k_scalar.invert().unwrap() * (sc(&mod_n(&h1)) + sc(&r) * sc(&d)))
        .to_repr()
        .into();
    let (neg, _) = sub(&N, &s_full);
    let s_low = if s_full < neg { s_full } else { neg };
    if s != s_low {
        return Err("ECDSA s differs from k^-1 (e + r d), low-S".into());
    }
    Ok(())
}

/// The high-S twin `(r, n − s)` of a PassReach signature.
pub fn high_s_twin(sig: &[u8]) -> Vec<u8> {
    let (r, s) = der_rs(&sig[4627..]);
    let (ns, _) = sub(&N, &s);
    let der_int = |v: &[u8; 48]| {
        let mut t: &[u8] = v;
        while t.len() > 1 && t[0] == 0 {
            t = &t[1..];
        }
        let mut out = vec![0x02, t.len() as u8 + (t[0] >> 7)];
        if t[0] & 0x80 != 0 {
            out.push(0);
        }
        out.extend_from_slice(t);
        out
    };
    let (ri, si) = (der_int(&r), der_int(&ns));
    let mut out = sig[..4627].to_vec();
    out.extend_from_slice(&[0x30, (ri.len() + si.len()) as u8]);
    out.extend(ri);
    out.extend(si);
    out
}
