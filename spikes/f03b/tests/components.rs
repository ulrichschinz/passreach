//! Component checks that go beyond the two official composite signatures:
//! NIST ACVP ML-DSA-87 sigVer (FIPS 204) and Wycheproof ECDSA P-384/SHA-384.

use f03b_composite_sig::{SPolicy, hazmat_ecdsa_p384_sha384_verify};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// ACVP sigVer, ML-DSA-87, external interface, pure: the exact ML-DSA call the
/// composite makes (`verify_with_context`), on `ml-dsa` and on `libcrux-ml-dsa`.
#[test]
fn acvp_ml_dsa_87_sigver() {
    let root = load("acvp-ml-dsa-87-sigver-external-pure.json");
    let mut n = 0;
    let (mut pass, mut fail) = (0, 0);
    for g in root["testGroups"].as_array().unwrap() {
        assert_eq!(g["parameterSet"], "ML-DSA-87");
        assert_eq!(g["signatureInterface"], "external");
        assert_eq!(g["preHash"], "pure");
        for t in g["tests"].as_array().unwrap() {
            let expected = t["testPassed"].as_bool().unwrap();
            let (pk, msg, ctx, sig) = (
                h(&t["pk"]),
                h(&t["message"]),
                h(&t["context"]),
                h(&t["signature"]),
            );

            let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&pk[..].try_into().unwrap());
            let got = match ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(&sig[..]) {
                Ok(s) => vk.verify_with_context(&msg, &ctx, &s),
                Err(_) => false,
            };
            assert_eq!(got, expected, "ml-dsa tcId {} ({})", t["tcId"], t["reason"]);

            let lgot = match (
                <[u8; 2592]>::try_from(&pk[..]),
                <[u8; 4627]>::try_from(&sig[..]),
            ) {
                (Ok(pk), Ok(sig)) => libcrux_ml_dsa::ml_dsa_87::verify(
                    &libcrux_ml_dsa::ml_dsa_87::MLDSA87VerificationKey::new(pk),
                    &msg,
                    &ctx,
                    &libcrux_ml_dsa::ml_dsa_87::MLDSA87Signature::new(sig),
                )
                .is_ok(),
                _ => false,
            };
            assert_eq!(
                lgot, expected,
                "libcrux tcId {} ({})",
                t["tcId"], t["reason"]
            );
            n += 1;
            if expected { pass += 1 } else { fail += 1 }
        }
    }
    println!(
        "ACVP ML-DSA-87 sigVer: {n} cases ({pass} valid, {fail} invalid), all as expected on ml-dsa and libcrux-ml-dsa"
    );
    assert_eq!(n, 15);
}

/// Wycheproof through this crate's own ECDSA component check (strict DER,
/// canonical re-encoding, SHA-384, optional low-S).
#[test]
fn wycheproof_ecdsa_p384_sha384() {
    let root = load("wycheproof-ecdsa_secp384r1_sha384_test.json");
    let (mut valid, mut invalid, mut valid_high_s) = (0, 0, 0);
    for g in root["testGroups"].as_array().unwrap() {
        assert_eq!(g["sha"], "SHA-384");
        assert_eq!(g["publicKey"]["curve"], "secp384r1");
        let pk = h(&g["publicKey"]["uncompressed"]);
        for t in g["tests"].as_array().unwrap() {
            let (msg, sig) = (h(&t["msg"]), h(&t["sig"]));
            let any = hazmat_ecdsa_p384_sha384_verify(&pk, &msg, &sig, SPolicy::Any);
            let low = hazmat_ecdsa_p384_sha384_verify(&pk, &msg, &sig, SPolicy::LowOnly);
            match t["result"].as_str().unwrap() {
                "valid" => {
                    assert!(any, "tcId {} must verify: {}", t["tcId"], t["comment"]);
                    valid += 1;
                    if !low {
                        valid_high_s += 1;
                    }
                }
                "invalid" => {
                    assert!(
                        !any,
                        "tcId {} must be rejected: {}",
                        t["tcId"], t["comment"]
                    );
                    assert!(!low);
                    invalid += 1;
                }
                other => panic!("unexpected result class {other}"),
            }
        }
    }
    println!(
        "Wycheproof ECDSA P-384/SHA-384: {valid} valid accepted, {invalid} invalid rejected; \
         {valid_high_s} of the valid ones have high s and are rejected under the PassReach low-S rule"
    );
    assert_eq!(valid + invalid, root["numberOfTests"].as_u64().unwrap());
}
