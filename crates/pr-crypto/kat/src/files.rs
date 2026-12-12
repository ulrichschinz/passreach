// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The vector files, embedded at compile time.

use serde_json::Value;

macro_rules! vectors {
    ($($name:literal),* $(,)?) => {
        const FILES: &[(&str, &str)] = &[
            $(($name, include_str!(concat!("../../vectors/", $name)))),*
        ];
    };
}

vectors!(
    "acvp/ML-KEM-keyGen-FIPS203.internalProjection.json",
    "acvp/ML-KEM-encapDecap-FIPS203.internalProjection.json",
    "acvp/ML-DSA-keyGen-FIPS204.ml-dsa-87.json",
    "acvp/ML-DSA-sigGen-FIPS204.ml-dsa-87-external-pure.json",
    "acvp/ML-DSA-sigVer-FIPS204.ml-dsa-87-external-pure.json",
    "wycheproof/mlkem_1024_test.json",
    "wycheproof/mlkem_1024_encaps_test.json",
    "wycheproof/mlkem_1024_keygen_seed_test.json",
    "wycheproof/mlkem_1024_semi_expanded_decaps_test.json",
    "wycheproof/ecdh_secp384r1_ecpoint_test.json",
    "wycheproof/ecdsa_secp384r1_sha384_test.json",
    "wycheproof/mldsa_87_verify_test.json",
    "wycheproof/mldsa_87_sign_seed_test.json",
    "wycheproof/xchacha20_poly1305_test.json",
    "wycheproof/chacha20_poly1305_test.json",
    "wycheproof/hmac_sha512_test.json",
    "wycheproof/hkdf_sha512_test.json",
    "ietf/concrete-hybrid-kems-test-vectors.json",
    "ietf/hpke-pq-test-vectors.json",
    "ietf/rfc9180-p521-hkdfsha512-chacha20poly1305.json",
    "ietf/rfc10073-testvectors.json",
    "ietf/rfc9106-argon2.json",
    "passreach/f03b-sign-kat.json",
    "passreach/f03c-seal-to-selfcheck.json",
    "passreach/f03e-aead.json",
    "passreach/aead-kat.json",
    "passreach/seal-to-kat.json",
    "passreach/sign-kat.json",
    "passreach/argon2id-kat.json",
);

/// Vectors of `spec/` that concern this crate (read-only input).
const SPEC: &[(&str, &str)] = &[
    (
        "spec/text/PaddedPlaintext.json",
        include_str!("../../../../spec/vectors/text/PaddedPlaintext.json"),
    ),
    (
        "spec/common/SealInfo.json",
        include_str!("../../../../spec/vectors/common/SealInfo.json"),
    ),
];

/// Parses an embedded vector file.
pub(crate) fn load(name: &str) -> Result<Value, String> {
    let text = FILES
        .iter()
        .chain(SPEC)
        .find(|(n, _)| *n == name)
        .map(|(_, t)| *t)
        .ok_or_else(|| format!("{name} is not embedded"))?;
    serde_json::from_str(text).map_err(|e| format!("{name}: {e}"))
}
