//! Self-consistency vectors for the exact `seal_to` suite
//! (KEM 0x0051, KDF 0x0003, AEAD 0x0003), for which no official HPKE vector
//! exists. `kem_ct` and `sealed` come from the `hpke` path; the intermediate
//! values come from the independent implementation. `tools/crosscheck.py`
//! recomputes everything except ML-KEM with the Python standard library.
//!
//! Regenerate: `F03C_WRITE_VECTORS=1 cargo test --test selfcheck`.

mod common;
use common::{arr, h, load};

use f03c::hybrid_kem::{self, RustCryptoMlKem};
use f03c::testing::FixedRng;
use f03c::{RecipientPrivateKey, open_from, seal_to_with_rng};
use serde_json::{Value, json};
use sha3::digest::{ExtendableOutput, Update, XofReader};

const FILE: &str = "f03c-selfcheck.json";

fn shake(label: &str, i: usize, out: &mut [u8]) {
    let mut x = shake::Shake256::default();
    x.update(format!("passreach f03c selfcheck/{label}/{i}").as_bytes());
    x.finalize_xof().read(out);
}

fn generate() -> Value {
    let cases: [(&[u8], usize); 5] = [
        (b"passreach/v1/seal/device", 64),
        (b"passreach/v1/seal/vault-key", 32),
        (b"", 0),
        (b"passreach/v1/seal/invite", 1),
        (b"passreach/v1/seal/device", 1000),
    ];
    let mut seal = Vec::new();
    for (i, (info, len)) in cases.iter().enumerate() {
        let mut seed = [0u8; 32];
        let mut randomness = [0u8; 80];
        let mut pt = vec![0u8; *len];
        shake("seed", i, &mut seed);
        shake("randomness", i, &mut randomness);
        shake("plaintext", i, &mut pt);

        let sk = RecipientPrivateKey::from_seed(&seed).unwrap();
        let mut rng = FixedRng::new(&randomness);
        let s = seal_to_with_rng(&sk.public_key(), info, &pt, &mut rng).unwrap();
        assert_eq!(rng.remaining(), 0);
        assert_eq!(open_from(&sk, info, &s.kem_ct, &s.sealed).unwrap(), pt);

        let (seed_pq, seed_t) = hybrid_kem::expand_seed(&seed);
        let ek = hybrid_kem::derive_key_pair::<RustCryptoMlKem>(&seed).unwrap();
        let (ct, d) = hybrid_kem::encaps_derand::<RustCryptoMlKem>(&ek, &randomness).unwrap();
        assert_eq!(ct, s.kem_ct);
        let (key, base_nonce, _) =
            common::key_schedule_base(common::KEM_ID, common::KDF_ID, common::AEAD_ID, &d.ss, info);

        seal.push(json!({
            "seed": hex::encode(seed),
            "seed_pq": hex::encode(seed_pq),
            "seed_t": hex::encode(seed_t),
            "encapsulation_key": hex::encode(sk.public_key().to_bytes()),
            "randomness": hex::encode(randomness),
            "info": hex::encode(info),
            "plaintext": hex::encode(&pt),
            "kem_ct": hex::encode(s.kem_ct),
            "ss_pq": hex::encode(d.ss_pq),
            "ss_t": hex::encode(d.ss_t),
            "shared_secret": hex::encode(d.ss),
            "key": hex::encode(key),
            "base_nonce": hex::encode(base_nonce),
            "sealed": hex::encode(&s.sealed),
        }));
    }

    // ML-KEM shared secrets of the upstream KEM vectors, so that the Python
    // script can recompute the combiner over official data.
    let upstream = load("concrete-hybrid-kems-test-vectors.json");
    let mut inter = Vec::new();
    for v in upstream["mlkem1024_p384"].as_array().unwrap() {
        let d =
            hybrid_kem::decaps::<RustCryptoMlKem>(&arr(&v["seed"]), &h(&v["ciphertext"])).unwrap();
        assert_eq!(d.ss.to_vec(), h(&v["shared_secret"]));
        inter.push(json!({ "ss_pq": hex::encode(d.ss_pq), "ss_t": hex::encode(d.ss_t) }));
    }

    json!({
        "description": "PassReach spike F-03c self-consistency vectors; NOT official. HPKE Base, KEM 0x0051 MLKEM1024-P384, KDF 0x0003 HKDF-SHA512, AEAD 0x0003 ChaCha20Poly1305, aad empty, seq 0.",
        "kem_id": 0x0051, "kdf_id": 3, "aead_id": 3,
        "seal_to": seal,
        "upstream_kem_intermediates": inter,
    })
}

#[test]
fn selfcheck_vectors_are_reproducible() {
    let fresh = generate();
    let path = common::vectors_dir().join(FILE);
    if std::env::var_os("F03C_WRITE_VECTORS").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&fresh).unwrap() + "\n").unwrap();
    }
    assert_eq!(
        load(FILE),
        fresh,
        "committed self-check vectors differ; see module docs"
    );
}
