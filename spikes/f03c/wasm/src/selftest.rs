//! Known-answer tests that run inside the WASM module (and natively via
//! `cargo test -p f03c-wasm --features selftest`). Same vectors as the
//! native integration tests of `f03c`.

use f03c::hybrid_kem::{self, RustCryptoMlKem};
use f03c::testing::FixedRng;
use f03c::{
    Error, RecipientPrivateKey, RecipientPublicKey, kem_decap, kem_encap_with_rng, open_from,
    seal_to_with_rng,
};
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use serde_json::Value;

const CONCRETE: &str = include_str!("../../vectors/concrete-hybrid-kems-test-vectors.json");
const HPKE_PQ: &str = include_str!("../../vectors/hpke-pq-test-vectors.json");
const SELF: &str = include_str!("../../vectors/f03c-selfcheck.json");

fn h(v: &Value) -> Option<Vec<u8>> {
    hex::decode(v.as_str()?).ok()
}

/// Returns 0 if every check passes, else the number of the first failing
/// check: 1 = concrete-hybrid-kems B.3, 2 = hpke-pq A.6, 3 = self-check
/// vectors, 4 = randomised round trip and negative cases.
pub fn run(rng: &mut impl CryptoRng) -> u32 {
    let steps: [fn() -> Option<()>; 3] = [concrete_b3, hpke_pq_a6, selfcheck];
    for (i, step) in steps.iter().enumerate() {
        if step().is_none() {
            return i as u32 + 1;
        }
    }
    if checks(rng).is_none() { 4 } else { 0 }
}

fn ensure(cond: bool) -> Option<()> {
    cond.then_some(())
}

/// 1: draft-irtf-cfrg-concrete-hybrid-kems-04 B.3, both implementations.
fn concrete_b3() -> Option<()> {
    let all: Value = serde_json::from_str(CONCRETE).ok()?;
    let vectors = all["mlkem1024_p384"].as_array()?;
    ensure(vectors.len() == 10)?;
    for v in vectors {
        let seed: [u8; 32] = h(&v["seed"])?.try_into().ok()?;
        let (ek, ct, ss) = (
            h(&v["encapsulation_key"])?,
            h(&v["ciphertext"])?,
            h(&v["shared_secret"])?,
        );
        let randomness = h(&v["randomness"])?;

        let sk = RecipientPrivateKey::from_seed(&seed).ok()?;
        ensure(sk.public_key().to_bytes()[..] == ek[..])?;
        let pk = RecipientPublicKey::from_bytes(&ek).ok()?;
        let (ss1, ct1) = kem_encap_with_rng(&pk, &mut FixedRng::new(&randomness)).ok()?;
        ensure(ct1[..] == ct[..] && ss1[..] == ss[..])?;
        ensure(kem_decap(&sk, &ct).ok()?[..] == ss[..])?;

        let (seed_pq, seed_t) = hybrid_kem::expand_seed(&seed);
        ensure(seed_pq[..] == h(&v["decapsulation_key_pq"])?[..])?;
        ensure(seed_t[..] == h(&v["decapsulation_key_t"])?[..])?;
        let ek2 = hybrid_kem::derive_key_pair::<RustCryptoMlKem>(&seed).ok()?;
        ensure(ek2[..] == ek[..])?;
        let r: [u8; 80] = randomness.try_into().ok()?;
        let (ct2, d) = hybrid_kem::encaps_derand::<RustCryptoMlKem>(&ek2, &r).ok()?;
        ensure(ct2[..] == ct[..] && d.ss[..] == ss[..])?;
        ensure(hybrid_kem::decaps::<RustCryptoMlKem>(&seed, &ct).ok()?.ss[..] == ss[..])?;
    }
    Some(())
}

/// 2: draft-ietf-hpke-pq-05 A.6 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM).
fn hpke_pq_a6() -> Option<()> {
    type Kem = hpke::kem::MlKem1024P384;
    type Kdf = hpke::kdf::HkdfSha384;
    type Aead = hpke::aead::AesGcm256;

    let all: Value = serde_json::from_str(HPKE_PQ).ok()?;
    let v = all.as_array()?.iter().find(|v| v["kem_id"] == 0x51)?;
    let (sk, pk) = Kem::derive_keypair(&h(&v["ikmR"])?);
    ensure(sk.to_bytes()[..] == h(&v["skRm"])?[..] && pk.to_bytes()[..] == h(&v["pkRm"])?[..])?;
    let info = h(&v["info"])?;
    let ikm_e = h(&v["ikmE"])?;
    let (enc, mut sender) = hpke::setup_sender_with_rng::<Aead, Kdf, Kem>(
        &OpModeS::Base,
        &pk,
        &info,
        &mut FixedRng::new(&ikm_e),
    )
    .ok()?;
    ensure(enc.to_bytes()[..] == h(&v["enc"])?[..])?;
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&h(&v["skRm"])?).ok()?;
    let mut receiver =
        hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, &info).ok()?;
    for e in v["encryptions"].as_array()? {
        let (pt, aad, ct) = (h(&e["pt"])?, h(&e["aad"])?, h(&e["ct"])?);
        ensure(sender.seal(&pt, &aad).ok()? == ct)?;
        ensure(receiver.open(&ct, &aad).ok()? == pt)?;
    }
    for x in v["exports"].as_array()? {
        let mut out = vec![0u8; x["L"].as_u64()? as usize];
        receiver
            .export(&h(&x["exporter_context"])?, &mut out)
            .ok()?;
        ensure(out == h(&x["exported_value"])?)?;
    }
    Some(())
}

/// 3: the spike's own vectors for the exact suite (0x0051, 0x0003, 0x0003).
fn selfcheck() -> Option<()> {
    let all: Value = serde_json::from_str(SELF).ok()?;
    let cases = all["seal_to"].as_array()?;
    ensure(cases.len() == 5)?;
    for v in cases {
        let seed: [u8; 32] = h(&v["seed"])?.try_into().ok()?;
        let sk = RecipientPrivateKey::from_seed(&seed).ok()?;
        let (info, pt) = (h(&v["info"])?, h(&v["plaintext"])?);
        let s = seal_to_with_rng(
            &sk.public_key(),
            &info,
            &pt,
            &mut FixedRng::new(&h(&v["randomness"])?),
        )
        .ok()?;
        ensure(s.kem_ct[..] == h(&v["kem_ct"])?[..] && s.sealed == h(&v["sealed"])?)?;
        ensure(open_from(&sk, &info, &s.kem_ct, &s.sealed).ok()? == pt)?;
    }
    Some(())
}

/// 4: round trip with host entropy, plus a sample of negative cases.
fn checks(rng: &mut impl CryptoRng) -> Option<()> {
    let sk = RecipientPrivateKey::generate_with_rng(rng).ok()?;
    let other = RecipientPrivateKey::generate_with_rng(rng).ok()?;
    let s = seal_to_with_rng(&sk.public_key(), b"info", b"plaintext", rng).ok()?;
    ensure(open_from(&sk, b"info", &s.kem_ct, &s.sealed).ok()? == b"plaintext")?;
    ensure(open_from(&sk, b"infp", &s.kem_ct, &s.sealed) == Err(Error::Decrypt))?;
    ensure(open_from(&other, b"info", &s.kem_ct, &s.sealed) == Err(Error::Decrypt))?;
    for i in [0usize, 700, 1567, 1568, 1569, 1664] {
        let mut ct = s.kem_ct;
        ct[i] ^= 1;
        ensure(open_from(&sk, b"info", &ct, &s.sealed) == Err(Error::Decrypt))?;
    }
    for i in 0..s.sealed.len() {
        let mut sealed = s.sealed.clone();
        sealed[i] ^= 1;
        ensure(open_from(&sk, b"info", &s.kem_ct, &sealed) == Err(Error::Decrypt))?;
    }
    ensure(open_from(&sk, b"info", &s.kem_ct[..1664], &s.sealed) == Err(Error::Decrypt))?;
    ensure(
        open_from(&sk, b"info", &s.kem_ct, &s.sealed[..s.sealed.len() - 1]) == Err(Error::Decrypt),
    )?;
    let mut bad_pk = sk.public_key().to_bytes();
    bad_pk[1664] ^= 1;
    ensure(RecipientPublicKey::from_bytes(&bad_pk) == Err(Error::InvalidKey))?;
    Some(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn selftest_passes_natively() {
        let mut rng = hpke::rand_core::UnwrapErr(getrandom::SysRng);
        assert_eq!(super::run(&mut rng), 0);
    }
}
