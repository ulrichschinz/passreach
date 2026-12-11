//! Known-answer vector for the PassReach profile with fixed signing randomness
//! (`vectors/passreach-f03b-kat.json`), including a high-S variant that every
//! PassReach verifier must reject. Both halves of the signature are recomputed
//! independently: ML-DSA with `libcrux-ml-dsa`, the ECDSA nonce with a
//! from-scratch RFC 6979 (§3.2 + §3.6 additional data) in this file.
//!
//! Regenerate with `F03B_WRITE_VECTORS=1 cargo test --release --test kat`.

use f03b_composite_sig::{
    Error, LABEL, MLDSA_SIG_LEN, PASSREACH_CTX, PREFIX, SPolicy, SigningKey, VerifyingKey,
};
use hmac::{Hmac, KeyInit, Mac};
use p384::elliptic_curve::PrimeField;
use p384::elliptic_curve::point::AffineCoordinates;
use sha2::{Digest, Sha384, Sha512};

// Inputs used only when (re)generating the vector file; the test itself reads
// every input from the JSON file.
const GEN_SEED_M: [u8; 32] = [0x11; 32];
const GEN_SEED_E: [u8; 48] = [0x22; 48];
const GEN_LABEL: &[u8] = b"passreach/v1/commit";
const GEN_MSG: &[u8] = b"PassReach F-03b known-answer test";

const N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// Returns the given bytes once, in order; fails when they run out.
struct Fixed(Vec<u8>);
#[derive(Debug)]
struct Out;
impl core::fmt::Display for Out {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("out of fixed randomness")
    }
}
impl core::error::Error for Out {}
impl rand_core::TryRng for Fixed {
    type Error = Out;
    fn try_next_u32(&mut self) -> Result<u32, Out> {
        Err(Out)
    }
    fn try_next_u64(&mut self) -> Result<u64, Out> {
        Err(Out)
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Out> {
        if d.len() > self.0.len() {
            return Err(Out);
        }
        let rest = self.0.split_off(d.len());
        d.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Fixed {}

/// a - b for 48-byte big-endian values, with borrow-out.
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

/// v mod n for v < 2^384 (one conditional subtraction, n > 2^383).
fn mod_n(v: &[u8; 48]) -> [u8; 48] {
    let (d, borrow) = sub(v, &N);
    if borrow { *v } else { d }
}

fn hmac384(key: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let mut m = Hmac::<Sha384>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// RFC 6979 §3.2 with §3.6 additional data k', HMAC-SHA-384, qlen = 384.
/// x: private scalar (int2octets), h1: SHA-384 digest, extra: k'.
fn rfc6979_k(x: &[u8; 48], h1: &[u8; 48], extra: &[u8]) -> [u8; 48] {
    let h = mod_n(h1); // bits2octets(h1)
    let mut v = [0x01u8; 48]; // step b
    let mut k = [0x00u8; 48]; // step c
    k = hmac384(&k, &[&v, &[0x00], x, &h, extra]); // step d
    v = hmac384(&k, &[&v]); // step e
    k = hmac384(&k, &[&v, &[0x01], x, &h, extra]); // step f
    v = hmac384(&k, &[&v]); // step g
    loop {
        v = hmac384(&k, &[&v]); // step h: tlen = qlen after one block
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

fn der_int(v: &[u8; 48]) -> Vec<u8> {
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
}

struct Inputs {
    seed_m: [u8; 32],
    seed_e: [u8; 48],
    label: Vec<u8>,
    msg: Vec<u8>,
    rnd: Vec<u8>,
}

impl Inputs {
    fn generation_defaults() -> Self {
        Self {
            seed_m: GEN_SEED_M,
            seed_e: GEN_SEED_E,
            label: GEN_LABEL.to_vec(),
            msg: GEN_MSG.to_vec(),
            rnd: (0u8..80).collect(),
        }
    }

    fn from_json(v: &serde_json::Value) -> Self {
        let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let rnd = h("rnd");
        assert_eq!(rnd.len(), 80, "rnd must be 80 bytes");
        Self {
            seed_m: h("mldsa_seed").try_into().unwrap(),
            seed_e: h("p384_seed").try_into().unwrap(),
            label: v["label"].as_str().unwrap().as_bytes().to_vec(),
            msg: h("msg"),
            rnd,
        }
    }
}

struct Kat {
    pk: Vec<u8>,
    m_prime: Vec<u8>,
    ecdsa_k: [u8; 48],
    sig: Vec<u8>,
    sig_high_s: Vec<u8>,
}

fn compute(inp: &Inputs) -> Kat {
    let sk = SigningKey::from_seeds(&inp.seed_m, &inp.seed_e).unwrap();
    let vk = sk.verifying_key();
    let sig = sk
        .sign(&inp.label, &inp.msg, &mut Fixed(inp.rnd.clone()))
        .unwrap();
    // fixed randomness => fixed signature
    assert_eq!(
        sig,
        sk.sign(&inp.label, &inp.msg, &mut Fixed(inp.rnd.clone()))
            .unwrap()
    );

    // M' by hand
    let m = [&inp.label[..], &[0u8], &inp.msg].concat();
    let mut m_prime = [
        &PREFIX[..],
        &LABEL[..],
        &[PASSREACH_CTX.len() as u8],
        PASSREACH_CTX,
    ]
    .concat();
    m_prime.extend_from_slice(&Sha512::digest(&m));
    assert_eq!(m_prime.len(), 142);

    // ML-DSA half: libcrux with the same seed and rnd[0..32] gives the same bytes.
    let kp = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(inp.seed_m);
    let lsig = libcrux_ml_dsa::ml_dsa_87::sign(
        &kp.signing_key,
        &m_prime,
        LABEL,
        inp.rnd[..32].try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(
        lsig.as_ref().as_slice(),
        &sig[..MLDSA_SIG_LEN],
        "ML-DSA half differs from libcrux"
    );

    // ECDSA half: r = (k·G).x mod n with k from our own RFC 6979 using rnd[32..80] as k'.
    let h1: [u8; 48] = Sha384::digest(&m_prime).into();
    let k = rfc6979_k(&inp.seed_e, &h1, &inp.rnd[32..]);
    let k_scalar = p384::Scalar::from_repr(k.into()).unwrap();
    let x: [u8; 48] = (p384::ProjectivePoint::GENERATOR * k_scalar)
        .to_affine()
        .x()
        .into();
    let (r, s) = der_rs(&sig[MLDSA_SIG_LEN..]);
    assert_eq!(
        r,
        mod_n(&x),
        "ECDSA r does not match independent RFC 6979 nonce"
    );

    // s = k^-1 (e + r d) mod n, then low-S: the emitted s must be min(s, n - s).
    let sc = |b: &[u8; 48]| p384::Scalar::from_repr((*b).into()).unwrap();
    let k_inv = k_scalar.invert().unwrap();
    let s_full = k_inv * (sc(&mod_n(&h1)) + sc(&r) * sc(&inp.seed_e));
    let s_full: [u8; 48] = s_full.to_repr().into();
    let (s_full_neg, _) = sub(&N, &s_full);
    let s_low = if s_full < s_full_neg {
        s_full
    } else {
        s_full_neg
    };
    assert_eq!(s, s_low, "ECDSA s does not match k^-1 (e + r d), low-S");

    // low-S as emitted; high-S twin (r, n - s)
    let (n_minus_s, _) = sub(&N, &s);
    assert!(s < n_minus_s);
    let (ri, si) = (der_int(&r), der_int(&n_minus_s));
    let mut high = sig[..MLDSA_SIG_LEN].to_vec();
    high.extend_from_slice(&[0x30, (ri.len() + si.len()) as u8]);
    high.extend(ri);
    high.extend(si);

    Kat {
        pk: vk.as_bytes().to_vec(),
        m_prime,
        ecdsa_k: k,
        sig,
        sig_high_s: high,
    }
}

#[test]
fn passreach_kat_and_high_s_rejection_vector() {
    let default_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/passreach-f03b-kat.json"
    );
    // F03B_KAT_FILE lets a corrupted copy be checked (it must fail).
    let path = std::env::var("F03B_KAT_FILE").unwrap_or_else(|_| default_path.to_string());
    if std::env::var_os("F03B_WRITE_VECTORS").is_some() {
        let inp = Inputs::generation_defaults();
        let k = compute(&inp);
        let v = serde_json::json!({
            "description": "PassReach profile of RFC 10073 id-MLDSA87-ECDSA-P384-SHA512 (ADR 0302). Generated by spikes/f03b/tests/kat.rs; hex encoding.",
            "mldsa_seed": hex::encode(inp.seed_m),
            "p384_seed": hex::encode(inp.seed_e),
            "public_key": hex::encode(&k.pk),
            "label": String::from_utf8(inp.label.clone()).unwrap(),
            "msg": hex::encode(&inp.msg),
            "ctx": String::from_utf8(PASSREACH_CTX.to_vec()).unwrap(),
            "m_prime": hex::encode(&k.m_prime),
            "rnd": hex::encode(&inp.rnd),
            "ecdsa_k": hex::encode(k.ecdsa_k),
            "tests": [
                { "name": "valid", "sig": hex::encode(&k.sig), "passreach_verify": true, "rfc10073_verify": true,
                  "comment": "sign with rnd[0..32] as ML-DSA rnd and rnd[32..80] as RFC 6979 additional data; low-S" },
                { "name": "high-s", "sig": hex::encode(&k.sig_high_s), "passreach_verify": false, "rfc10073_verify": true,
                  "comment": "same signature with s replaced by n-s: valid per RFC 10073, MUST be rejected by PassReach" },
            ],
        });
        std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }

    // Every input comes from the file; the outputs are recomputed and compared.
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(v["ctx"].as_str().unwrap().as_bytes(), PASSREACH_CTX);
    let inp = Inputs::from_json(&v);
    let k = compute(&inp);
    let h = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    assert_eq!(h(&v["public_key"]), k.pk, "public key");
    assert_eq!(h(&v["m_prime"]), k.m_prime, "M'");
    assert_eq!(h(&v["ecdsa_k"]), k.ecdsa_k, "ECDSA nonce k");
    assert_eq!(
        h(&v["tests"][0]["sig"]),
        k.sig,
        "signing with the vector's rnd must reproduce the vector"
    );
    assert_eq!(h(&v["tests"][1]["sig"]), k.sig_high_s, "high-S twin");

    let vk = VerifyingKey::from_bytes(&h(&v["public_key"])).unwrap();
    let m = [&inp.label[..], &[0u8], &inp.msg].concat();
    let mut n = 0;
    for t in v["tests"].as_array().unwrap() {
        let sig = h(&t["sig"]);
        let pr = vk.verify(&inp.label, &inp.msg, &sig);
        assert_eq!(
            pr.is_ok(),
            t["passreach_verify"].as_bool().unwrap(),
            "{}",
            t["name"]
        );
        if pr.is_err() {
            assert_eq!(pr, Err(Error::InvalidSignature));
        }
        let rfc = vk.verify_rfc(&[&m], PASSREACH_CTX, &sig, SPolicy::Any);
        assert_eq!(
            rfc.is_ok(),
            t["rfc10073_verify"].as_bool().unwrap(),
            "{}",
            t["name"]
        );
        n += 1;
    }
    assert_eq!(n, 2);
    println!(
        "PassReach KAT: valid vector reproduced and accepted; high-S vector rejected (accepted only by the RFC-level check)"
    );
}
