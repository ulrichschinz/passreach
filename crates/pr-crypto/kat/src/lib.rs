// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Known-answer vector harness of `pr-crypto`.
//!
//! [`run_all`] runs every vector set against `pr-crypto` (and, for
//! component primitives that `pr-crypto` uses but does not wrap, against
//! the crates it ships), counts passes and failures per suite, and hashes
//! every computed output into a per-suite SHA-256 transcript. The same code
//! runs natively (`tests/native.rs`), in Node and in browsers (the
//! wasm-bindgen export `run_vectors` in `wasm.rs`); `just vectors` compares
//! the reports byte for byte, which is the acceptance criterion of C-01
//! ("vectors identical on native, Node-WASM, browser-WASM").
//!
//! The vector files are embedded at compile time, so the WASM module needs
//! no file access. Sources and licences: `crates/pr-crypto/vectors/README.md`.

#![forbid(unsafe_code)]

mod files;
mod kdf;
mod kem;
mod own;
mod sig;
mod sym;
#[cfg(target_arch = "wasm32")]
mod wasm;

use core::fmt::Display;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Result of one vector suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suite {
    /// Suite name, e.g. `wycheproof/mlkem_1024_test`.
    pub name: &'static str,
    /// Cases that passed.
    pub passed: u64,
    /// Cases that failed.
    pub failed: u64,
    /// SHA-256 over every value the implementation computed, in case order.
    pub digest: String,
    /// The first failures, with their case ids.
    pub failures: Vec<String>,
}

/// Collects the results of one suite.
pub(crate) struct Ctx {
    name: &'static str,
    passed: u64,
    failed: u64,
    failures: Vec<String>,
    transcript: Sha256,
}

/// Outcome of one case: `Err` carries the reason.
pub(crate) type Case = Result<(), String>;

impl Ctx {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            passed: 0,
            failed: 0,
            failures: Vec::new(),
            transcript: Sha256::new(),
        }
    }

    /// Runs one case; `f` may feed computed values into the transcript.
    pub(crate) fn case(&mut self, id: impl Display, f: impl FnOnce(&mut Sha256) -> Case) {
        match f(&mut self.transcript) {
            Ok(()) => self.passed += 1,
            Err(e) => {
                self.failed += 1;
                if self.failures.len() < 20 {
                    self.failures.push(format!("{id}: {e}"));
                }
            }
        }
    }

    /// Records a failure that prevented the suite from running (bad file).
    pub(crate) fn broken(&mut self, e: impl Display) {
        self.failed += 1;
        self.failures.push(format!("suite: {e}"));
    }

    fn finish(self) -> Suite {
        Suite {
            name: self.name,
            passed: self.passed,
            failed: self.failed,
            digest: hex::encode(self.transcript.finalize()),
            failures: self.failures,
        }
    }
}

// --- small helpers for the suites -------------------------------------------------

/// Field `key` of `v` as a string.
pub(crate) fn st<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key]
        .as_str()
        .ok_or_else(|| format!("field {key} missing"))
}

/// Field `key` of `v`, hex-decoded (upper or lower case).
pub(crate) fn hx(v: &Value, key: &str) -> Result<Vec<u8>, String> {
    hex::decode(st(v, key)?).map_err(|e| format!("field {key}: {e}"))
}

/// Field `key` of `v` as a fixed-size array.
pub(crate) fn arr<const N: usize>(v: &Value, key: &str) -> Result<[u8; N], String> {
    hx(v, key)?
        .try_into()
        .map_err(|_| format!("field {key}: not {N} bytes"))
}

/// Field `key` of `v` as an unsigned number.
pub(crate) fn num(v: &Value, key: &str) -> Result<u64, String> {
    v[key]
        .as_u64()
        .ok_or_else(|| format!("field {key} missing"))
}

/// The array at `key`.
pub(crate) fn list<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    v[key]
        .as_array()
        .ok_or_else(|| format!("array {key} missing"))
}

/// `Ok` if equal, else an error naming `what`.
pub(crate) fn same(got: &[u8], want: &[u8], what: &str) -> Case {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what} differs"))
    }
}

/// `Ok` if `cond`, else an error with `msg`.
pub(crate) fn ensure(cond: bool, msg: &str) -> Case {
    if cond { Ok(()) } else { Err(msg.to_owned()) }
}

/// Wycheproof `result`: `valid` → true, `invalid` → false, else `acceptable`.
pub(crate) fn wp_result(tc: &Value) -> Result<Option<bool>, String> {
    match st(tc, "result")? {
        "valid" => Ok(Some(true)),
        "invalid" => Ok(Some(false)),
        "acceptable" => Ok(None),
        other => Err(format!("unknown result {other}")),
    }
}

type SuiteFn = fn(&mut Ctx);

/// Every suite, in report order.
const SUITES: &[(&str, SuiteFn)] = &[
    ("acvp/ML-KEM-keyGen (ML-KEM-1024)", kem::acvp_keygen),
    (
        "acvp/ML-KEM-encapDecap (ML-KEM-1024)",
        kem::acvp_encap_decap,
    ),
    ("wycheproof/mlkem_1024_test", kem::wp_decaps),
    ("wycheproof/mlkem_1024_encaps_test", kem::wp_encaps),
    ("wycheproof/mlkem_1024_keygen_seed_test", kem::wp_keygen),
    (
        "wycheproof/mlkem_1024_semi_expanded_decaps_test",
        kem::wp_expanded,
    ),
    (
        "ietf/concrete-hybrid-kems-04 B.3 (MLKEM1024-P384)",
        kem::hybrid_b3,
    ),
    (
        "ietf/hpke-pq-05 A.6 through the own hpke::Kem",
        kem::hpke_pq_a6,
    ),
    (
        "ietf/rfc9180 DHKEM(P-521) HKDF-SHA512 ChaCha20Poly1305",
        kem::rfc9180_p521,
    ),
    ("wycheproof/ecdh_secp384r1_ecpoint_test", kem::wp_ecdh),
    ("passreach/f03c-seal-to-selfcheck", kem::f03c_selfcheck),
    ("passreach/seal-to-kat", own::seal_to_kat),
    ("ietf/rfc10073 id-MLDSA87-ECDSA-P384-SHA512", sig::rfc10073),
    ("acvp/ML-DSA-keyGen (ML-DSA-87)", sig::acvp_mldsa_keygen),
    (
        "acvp/ML-DSA-sigGen (ML-DSA-87, external, pure)",
        sig::acvp_mldsa_siggen,
    ),
    (
        "acvp/ML-DSA-sigVer (ML-DSA-87, external, pure)",
        sig::acvp_mldsa_sigver,
    ),
    ("wycheproof/mldsa_87_verify_test", sig::wp_mldsa_verify),
    (
        "wycheproof/mldsa_87_sign_seed_test",
        sig::wp_mldsa_sign_seed,
    ),
    ("wycheproof/ecdsa_secp384r1_sha384_test", sig::wp_ecdsa),
    ("passreach/f03b-sign-kat", sig::f03b_kat),
    ("passreach/sign-kat", own::sign_kat),
    ("passreach/f03e-aead", sym::f03e_aead),
    ("passreach/aead-kat", own::aead_kat),
    ("wycheproof/xchacha20_poly1305_test", sym::wp_xchacha),
    ("wycheproof/chacha20_poly1305_test", sym::wp_chacha),
    ("wycheproof/hmac_sha512_test", sym::wp_hmac),
    ("wycheproof/hkdf_sha512_test", sym::wp_hkdf),
    ("ietf/rfc9106 Argon2 v1.3", kdf::rfc9106),
    ("passreach/argon2id-kat", own::argon2id_kat),
    ("spec/text/PaddedPlaintext", own::spec_padding),
    ("spec/common/SealInfo", own::spec_seal_info),
];

/// Runs the suites whose name contains `filter` (all for an empty filter).
#[must_use]
pub fn run(filter: &str) -> Vec<Suite> {
    SUITES
        .iter()
        .filter(|(name, _)| name.contains(filter))
        .map(|(name, f)| {
            let mut c = Ctx::new(name);
            f(&mut c);
            c.finish()
        })
        .collect()
}

/// Runs every suite.
#[must_use]
pub fn run_all() -> Vec<Suite> {
    run("")
}

/// The report as JSON: per suite name, counts, transcript digest and the
/// first failures; then the totals. Platform-independent by construction,
/// so reports of different platforms compare byte for byte.
#[must_use]
pub fn report_json(suites: &[Suite]) -> String {
    let passed: u64 = suites.iter().map(|s| s.passed).sum();
    let failed: u64 = suites.iter().map(|s| s.failed).sum();
    let v = json!({
        "suites": suites.iter().map(|s| json!({
            "name": s.name,
            "passed": s.passed,
            "failed": s.failed,
            "digest": s.digest,
            "failures": s.failures,
        })).collect::<Vec<_>>(),
        "total": { "passed": passed, "failed": failed },
    });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}
