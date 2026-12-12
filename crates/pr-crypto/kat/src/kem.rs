// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! ML-KEM-1024, the hybrid KEM MLKEM1024-P384, HPKE and P-384 ECDH.

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use pr_crypto::hazmat::{self, HpkePrivateKey, MlKemReject, PrKem};
use pr_crypto::{KemPrivateKey, kem_decap};
use serde_json::Value;
use sha2::Digest;

use crate::files::load;
use crate::{Case, Ctx, arr, ensure, hx, list, num, same, wp_result};

/// Hands out fixed bytes; counts what is left (all must be consumed).
pub(crate) struct Fixed {
    buf: Vec<u8>,
    pos: usize,
}

impl Fixed {
    pub(crate) fn new(b: &[u8]) -> Self {
        Self {
            buf: b.to_vec(),
            pos: 0,
        }
    }
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

impl TryRng for Fixed {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for d in dst.iter_mut() {
            *d = self.buf.get(self.pos).copied().unwrap_or(0);
            self.pos = (self.pos + 1).min(self.buf.len() + 1);
        }
        self.pos = self.pos.min(self.buf.len());
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

fn groups_1024(file: &Value) -> Vec<&Value> {
    file["testGroups"]
        .as_array()
        .map(|g| {
            g.iter()
                .filter(|g| g["parameterSet"] == "ML-KEM-1024")
                .collect()
        })
        .unwrap_or_default()
}

fn seed64(v: &[u8]) -> Result<[u8; 64], MlKemReject> {
    v.try_into().map_err(|_| MlKemReject::Length)
}

/// ACVP keyGen: (d, z) → (ek, dk).
pub(crate) fn acvp_keygen(c: &mut Ctx) {
    let file = match load("acvp/ML-KEM-keyGen-FIPS203.internalProjection.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let dz: [u8; 64] = [hx(tc, "d")?, hx(tc, "z")?]
                    .concat()
                    .try_into()
                    .map_err(|_| "d ‖ z is not 64 bytes")?;
                let (ek, dk) = hazmat::mlkem_keygen(&dz);
                t.update(&ek);
                t.update(&dk[..]);
                same(&ek, &hx(tc, "ek")?, "ek")?;
                same(&dk, &hx(tc, "dk")?, "dk")
            });
        }
    }
}

/// ACVP encapDecap: encapsulation AFT, decapsulation VAL, both key checks.
pub(crate) fn acvp_encap_decap(c: &mut Ctx) {
    let file = match load("acvp/ML-KEM-encapDecap-FIPS203.internalProjection.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in groups_1024(&file) {
        let function = g["function"].as_str().unwrap_or("");
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(
                format!("{function} tcId {}", tc["tcId"]),
                |t| match function {
                    "encapsulation" => {
                        let m = arr::<32>(tc, "m")?;
                        let (ct, k) = hazmat::mlkem_encaps(&hx(tc, "ek")?, &m)
                            .map_err(|e| format!("encaps rejected: {e:?}"))?;
                        t.update(ct);
                        t.update(k);
                        same(&ct, &hx(tc, "c")?, "c")?;
                        same(&k, &hx(tc, "k")?, "k")?;
                        let k2 = hazmat::mlkem_decaps_expanded(&hx(tc, "dk")?, &ct)
                            .map_err(|e| format!("decaps rejected: {e:?}"))?;
                        same(&k2, &k, "decapsulated k")
                    }
                    "decapsulation" => {
                        let k = hazmat::mlkem_decaps_expanded(&hx(tc, "dk")?, &hx(tc, "c")?)
                            .map_err(|e| format!("decaps rejected: {e:?}"))?;
                        t.update(k);
                        same(&k, &hx(tc, "k")?, "k")
                    }
                    "decapsulationKeyCheck" => {
                        let ok =
                            hazmat::mlkem_decaps_expanded(&hx(tc, "dk")?, &[0u8; 1568]).is_ok();
                        t.update([u8::from(ok)]);
                        ensure(Some(ok) == tc["testPassed"].as_bool(), "key check result")
                    }
                    "encapsulationKeyCheck" => {
                        let ok = hazmat::mlkem_validate_ek(&hx(tc, "ek")?);
                        t.update([u8::from(ok)]);
                        ensure(Some(ok) == tc["testPassed"].as_bool(), "key check result")
                    }
                    other => Err(format!("unknown function {other}")),
                },
            );
        }
    }
}

/// Expected rejection kind of a Wycheproof ML-KEM case (ADR 0301: assert
/// the kind, not just "some error").
fn expected_kind(tc: &Value, lens: &[(&str, usize)]) -> MlKemReject {
    let wrong_len = lens
        .iter()
        .any(|(k, n)| tc[*k].as_str().is_some_and(|s| s.len() != 2 * n));
    if wrong_len {
        MlKemReject::Length
    } else {
        MlKemReject::KeyCheck
    }
}

/// Wycheproof `mlkem_1024_test`: seed → ek; decaps(c) → K. Invalid cases
/// have wrong seed or ciphertext lengths (kind: Length).
pub(crate) fn wp_decaps(c: &mut Ctx) {
    let file = match load("wycheproof/mlkem_1024_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let res = (|| {
                    let seed = seed64(&hx(tc, "seed").map_err(|_| MlKemReject::Length)?)?;
                    let (ek, _) = hazmat::mlkem_keygen(&seed);
                    let k = hazmat::mlkem_decaps_seed(
                        &seed,
                        &hx(tc, "c").map_err(|_| MlKemReject::Length)?,
                    )?;
                    Ok::<_, MlKemReject>((ek, k))
                })();
                match (wp_result(tc)?, res) {
                    (Some(true), Ok((ek, k))) => {
                        t.update(&ek);
                        t.update(k);
                        same(&ek, &hx(tc, "ek")?, "ek")?;
                        same(&k, &hx(tc, "K")?, "K")
                    }
                    (Some(false), Err(kind)) => {
                        t.update(format!("{kind:?}"));
                        ensure(
                            kind == expected_kind(tc, &[("seed", 64), ("c", 1568)]),
                            "rejection kind",
                        )
                    }
                    (want, got) => Err(format!("expected {want:?}, got ok={}", got.is_ok())),
                }
            });
        }
    }
}

/// Wycheproof `mlkem_1024_encaps_test`: (ek, m) → (c, K); invalid: unreduced
/// coefficients (KeyCheck) or wrong lengths (Length).
pub(crate) fn wp_encaps(c: &mut Ctx) {
    let file = match load("wycheproof/mlkem_1024_encaps_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let m = arr::<32>(tc, "m")?;
                match (wp_result(tc)?, hazmat::mlkem_encaps(&hx(tc, "ek")?, &m)) {
                    (Some(true), Ok((ct, k))) => {
                        t.update(ct);
                        t.update(k);
                        same(&ct, &hx(tc, "c")?, "c")?;
                        same(&k, &hx(tc, "K")?, "K")
                    }
                    (Some(false), Err(kind)) => {
                        t.update(format!("{kind:?}"));
                        ensure(kind == expected_kind(tc, &[("ek", 1568)]), "rejection kind")
                    }
                    (want, got) => Err(format!("expected {want:?}, got ok={}", got.is_ok())),
                }
            });
        }
    }
}

/// Wycheproof `mlkem_1024_keygen_seed_test`: seed → (ek, dk).
pub(crate) fn wp_keygen(c: &mut Ctx) {
    let file = match load("wycheproof/mlkem_1024_keygen_seed_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                ensure(wp_result(tc)? == Some(true), "only valid cases expected")?;
                let (ek, dk) = hazmat::mlkem_keygen(&arr::<64>(tc, "seed")?);
                t.update(&ek);
                t.update(&dk[..]);
                same(&ek, &hx(tc, "ek")?, "ek")?;
                same(&dk, &hx(tc, "dk")?, "dk")
            });
        }
    }
}

/// Wycheproof `mlkem_1024_semi_expanded_decaps_test`: expanded dk with the
/// FIPS 203 check, then decapsulation.
pub(crate) fn wp_expanded(c: &mut Ctx) {
    let file = match load("wycheproof/mlkem_1024_semi_expanded_decaps_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                match (
                    wp_result(tc)?,
                    hazmat::mlkem_decaps_expanded(&hx(tc, "dk")?, &hx(tc, "c")?),
                ) {
                    (Some(true), Ok(k)) => {
                        t.update(k);
                        same(&k, &hx(tc, "K")?, "K")
                    }
                    (Some(false), Err(kind)) => {
                        t.update(format!("{kind:?}"));
                        ensure(
                            kind == expected_kind(tc, &[("dk", 3168), ("c", 1568)]),
                            "rejection kind",
                        )
                    }
                    (want, got) => Err(format!("expected {want:?}, got ok={}", got.is_ok())),
                }
            });
        }
    }
}

/// concrete-hybrid-kems-04 B.3: through the production key type, the
/// deterministic encapsulation, `kem_decap` and the own `hpke::Kem`.
pub(crate) fn hybrid_b3(c: &mut Ctx) {
    let file = match load("ietf/concrete-hybrid-kems-test-vectors.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    let vectors = match list(&file, "mlkem1024_p384") {
        Ok(v) => v,
        Err(e) => return c.broken(e),
    };
    for (i, v) in vectors.iter().enumerate() {
        c.case(format!("vector {i}"), |t| {
            let seed = arr::<32>(v, "seed")?;
            let (pq, tt) = hazmat::hybrid_expand_seed(&seed);
            same(&pq, &hx(v, "decapsulation_key_pq")?, "seed_PQ")?;
            same(&tt, &hx(v, "decapsulation_key_t")?, "seed_T")?;
            let sk = KemPrivateKey::from_seed(&seed).map_err(|e| e.to_string())?;
            let ek = hx(v, "encapsulation_key")?;
            t.update(sk.public_key().as_bytes());
            same(sk.public_key().as_bytes(), &ek, "encapsulation key")?;
            let r = arr::<80>(v, "randomness")?;
            let (ss, ct) = hazmat::kem_encap_with_randomness(sk.public_key(), &r)
                .map_err(|e| e.to_string())?;
            t.update(ct);
            t.update(ss.as_bytes());
            same(&ct, &hx(v, "ciphertext")?, "ciphertext")?;
            same(ss.as_bytes(), &hx(v, "shared_secret")?, "shared secret")?;
            let ss2 = kem_decap(&sk, &ct).map_err(|e| e.to_string())?;
            same(ss2.as_bytes(), ss.as_bytes(), "decapsulated secret")?;

            // The same through the hpke::Kem trait.
            let hsk = HpkePrivateKey::from_bytes(&seed).map_err(|e| e.to_string())?;
            let hpk = PrKem::sk_to_pk(&hsk);
            same(&hpk.to_bytes(), &ek, "hpke pk")?;
            let mut rng = Fixed::new(&r);
            let (hss, enc) =
                PrKem::encap_with_rng(&hpk, None, &mut rng).map_err(|e| e.to_string())?;
            ensure(rng.remaining() == 0, "randomness not fully consumed")?;
            same(&enc.to_bytes(), &ct, "hpke enc")?;
            same(&hss.0, ss.as_bytes(), "hpke shared secret")?;
            let dss = PrKem::decap(&hsk, None, &enc).map_err(|e| e.to_string())?;
            same(&dss.0, ss.as_bytes(), "hpke decap")
        });
    }
}

/// draft-ietf-hpke-pq-05 A.6 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM),
/// fully from `ikm` through the own `hpke::Kem` (ADR 0303 gate 1).
pub(crate) fn hpke_pq_a6(c: &mut Ctx) {
    type Kdf = hpke::kdf::HkdfSha384;
    type Aead = hpke::aead::AesGcm256;
    let file = match load("ietf/hpke-pq-test-vectors.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    let Some(v) = file
        .as_array()
        .and_then(|a| a.iter().find(|v| v["kem_id"] == 0x0051))
    else {
        return c.broken("no vector for KEM 0x0051");
    };
    let info = hx(v, "info").unwrap_or_default();
    c.case("setup", |t| {
        ensure(
            num(v, "mode")? == 0 && num(v, "kdf_id")? == 2 && num(v, "aead_id")? == 2,
            "suite of the vector",
        )?;
        let (sk, pk) = PrKem::derive_keypair(&hx(v, "ikmR")?);
        t.update(sk.to_bytes());
        t.update(pk.to_bytes());
        same(&sk.to_bytes(), &hx(v, "skRm")?, "skRm")?;
        same(&pk.to_bytes(), &hx(v, "pkRm")?, "pkRm")?;
        let ikm_e = hx(v, "ikmE")?;
        let mut rng = Fixed::new(&ikm_e);
        let (enc, mut sender) =
            hpke::setup_sender_with_rng::<Aead, Kdf, PrKem>(&OpModeS::Base, &pk, &info, &mut rng)
                .map_err(|e| e.to_string())?;
        ensure(rng.remaining() == 0, "ikmE not fully consumed")?;
        t.update(enc.to_bytes());
        same(&enc.to_bytes(), &hx(v, "enc")?, "enc")?;
        let (ss, _) =
            PrKem::encap_with_rng(&pk, None, &mut Fixed::new(&ikm_e)).map_err(|e| e.to_string())?;
        same(&ss.0, &hx(v, "shared_secret")?, "shared_secret")?;
        let sk2 = HpkePrivateKey::from_bytes(&hx(v, "skRm")?).map_err(|e| e.to_string())?;
        let mut receiver =
            hpke::setup_receiver::<Aead, Kdf, PrKem>(&OpModeR::Base, &sk2, &enc, &info)
                .map_err(|e| e.to_string())?;
        for (i, e) in list(v, "encryptions")?.iter().enumerate() {
            let ct = sender
                .seal(&hx(e, "pt")?, &hx(e, "aad")?)
                .map_err(|x| x.to_string())?;
            t.update(&ct);
            same(&ct, &hx(e, "ct")?, &format!("encryption {i}"))?;
            let pt = receiver
                .open(&ct, &hx(e, "aad")?)
                .map_err(|x| x.to_string())?;
            same(&pt, &hx(e, "pt")?, &format!("decryption {i}"))?;
        }
        for x in list(v, "exports")? {
            let mut out = vec![0u8; usize::try_from(num(x, "L")?).map_err(|_| "L")?];
            sender
                .export(&hx(x, "exporter_context")?, &mut out)
                .map_err(|e| e.to_string())?;
            t.update(&out);
            same(&out, &hx(x, "exported_value")?, "export (sender)")?;
            receiver
                .export(&hx(x, "exporter_context")?, &mut out)
                .map_err(|e| e.to_string())?;
            same(&out, &hx(x, "exported_value")?, "export (receiver)")?;
        }
        Ok(())
    });
}

/// RFC 9180 DHKEM(P-521), HKDF-SHA512, ChaCha20Poly1305, receiver side: the
/// KDF/AEAD half of `seal_to` in `hpke`.
pub(crate) fn rfc9180_p521(c: &mut Ctx) {
    type Kem = hpke::kem::DhP521HkdfSha512;
    type Kdf = hpke::kdf::HkdfSha512;
    type Aead = hpke::aead::ChaCha20Poly1305;
    let file = match load("ietf/rfc9180-p521-hkdfsha512-chacha20poly1305.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    let Some(v) = file.as_array().and_then(|a| a.first()) else {
        return c.broken("empty file");
    };
    c.case("receiver", |t| {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&hx(v, "skRm")?)
            .map_err(|e| e.to_string())?;
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&hx(v, "enc")?)
            .map_err(|e| e.to_string())?;
        let mut r =
            hpke::setup_receiver::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, &hx(v, "info")?)
                .map_err(|e| e.to_string())?;
        for e in list(v, "encryptions")? {
            let pt = r
                .open(&hx(e, "ct")?, &hx(e, "aad")?)
                .map_err(|x| x.to_string())?;
            t.update(&pt);
            same(&pt, &hx(e, "pt")?, "pt")?;
        }
        for x in list(v, "exports")? {
            let mut out = vec![0u8; usize::try_from(num(x, "L")?).map_err(|_| "L")?];
            r.export(&hx(x, "exporter_context")?, &mut out)
                .map_err(|e| e.to_string())?;
            t.update(&out);
            same(&out, &hx(x, "exported_value")?, "export")?;
        }
        Ok(())
    });
}

/// Wycheproof ECDH P-384 (`ecpoint` encoding) through the strict point
/// parser of the hybrid KEM. PassReach accepts only uncompressed points:
/// compressed public points are expected to be rejected even where
/// Wycheproof calls them valid or acceptable.
pub(crate) fn wp_ecdh(c: &mut Ctx) {
    let file = match load("wycheproof/ecdh_secp384r1_ecpoint_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in file["testGroups"].as_array().into_iter().flatten() {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let mut sk = hx(tc, "private")?;
                while sk.len() > 48 && sk.first() == Some(&0) {
                    sk.remove(0);
                }
                while sk.len() < 48 {
                    sk.insert(0, 0);
                }
                let public = hx(tc, "public")?;
                let got = hazmat::p384_ecdh(&sk, &public);
                t.update(got.map(|s| s.to_vec()).unwrap_or_default());
                let uncompressed = public.first() == Some(&0x04);
                let want = if uncompressed {
                    wp_result(tc)?.unwrap_or(false)
                } else {
                    false
                };
                match (want, got) {
                    (true, Some(s)) => same(&s, &hx(tc, "shared")?, "shared"),
                    (false, None) => Ok(()),
                    (w, g) => Err(format!("expected accept={w}, got accept={}", g.is_some())),
                }
            });
        }
    }
}

/// Spike F-03c self-consistency vectors for the exact `seal_to` suite.
pub(crate) fn f03c_selfcheck(c: &mut Ctx) {
    let file = match load("passreach/f03c-seal-to-selfcheck.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for (i, v) in file["seal_to"].as_array().into_iter().flatten().enumerate() {
        c.case(format!("seal_to {i}"), |t| seal_vector_case(v, t));
    }
}

pub(crate) fn seal_vector_case(v: &Value, t: &mut sha2::Sha256) -> Case {
    let seed = arr::<32>(v, "seed")?;
    let (pq, tt) = hazmat::hybrid_expand_seed(&seed);
    same(&pq, &hx(v, "seed_pq")?, "seed_pq")?;
    same(&tt, &hx(v, "seed_t")?, "seed_t")?;
    let sk = KemPrivateKey::from_seed(&seed).map_err(|e| e.to_string())?;
    same(
        sk.public_key().as_bytes(),
        &hx(v, "encapsulation_key")?,
        "encapsulation key",
    )?;
    let r = arr::<80>(v, "randomness")?;
    let info = hx(v, "info")?;
    let pt = hx(v, "plaintext")?;
    let s = hazmat::seal_to_with_randomness(sk.public_key(), &info, &pt, &r)
        .map_err(|e| e.to_string())?;
    t.update(s.kem_ct);
    t.update(&s.sealed);
    same(&s.kem_ct, &hx(v, "kem_ct")?, "kem_ct")?;
    same(&s.sealed, &hx(v, "sealed")?, "sealed")?;
    let (_, ss) =
        hazmat::hybrid_encaps_raw(sk.public_key().as_bytes(), &r).map_err(|e| e.to_string())?;
    same(&ss, &hx(v, "shared_secret")?, "shared secret")?;
    let opened = hazmat::open_from_info_bytes(&sk, &info, &s.kem_ct, &s.sealed)
        .map_err(|e| e.to_string())?;
    same(opened.expose(), &pt, "opened plaintext")?;
    // A changed byte in kem_ct (ML-KEM part, point part) or sealed fails.
    for pos in [0usize, 1567, 1569, 1664] {
        let mut bad = s.kem_ct;
        bad[pos] ^= 0x01;
        ensure(
            hazmat::open_from_info_bytes(&sk, &info, &bad, &s.sealed).is_err(),
            "tampered kem_ct opened",
        )?;
    }
    let mut bad = s.sealed.clone();
    if let Some(b) = bad.last_mut() {
        *b ^= 0x80;
    }
    ensure(
        hazmat::open_from_info_bytes(&sk, &info, &s.kem_ct, &bad).is_err(),
        "tampered sealed opened",
    )
}
