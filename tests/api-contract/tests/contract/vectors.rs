// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every request structure, every invalid vector whose failure is in the
//! encoding or the schema: the server answers `BadRequest` (or `TooLarge`
//! for a limit) on the endpoint that takes the structure.

use http::Method;
use pr_api_contract::vectors;

use crate::fixtures::{Account, hexs};
use crate::harness::{Cap, Env};
use crate::require;

/// Request structures and the endpoint that takes them.
fn endpoint(structure: &str, acc: &Account) -> (Method, String) {
    let vid = hexs(&acc.personal.id);
    let x = "00112233445566778899aabbccddeeff";
    match structure {
        "CreateAccountRequest" => (Method::POST, "/v1/accounts".into()),
        "PairingCreateRequest" => (Method::POST, "/v1/pairing".into()),
        "PairingHello" => (Method::PUT, format!("/v1/pairing/{x}/hello")),
        "PairingHandover" => (Method::PUT, format!("/v1/pairing/{x}/payload")),
        "AuthChallengeRequest" => (Method::POST, "/v1/auth/challenge".into()),
        "AuthDeviceRequest" => (Method::POST, "/v1/auth/device".into()),
        "AuthEmergencyKitRequest" => (Method::POST, "/v1/auth/emergency-kit".into()),
        "AuthIdentityChallengeRequest" => (Method::POST, "/v1/auth/identity-challenge".into()),
        "AuthIdentityRequest" => (Method::POST, "/v1/auth/identity".into()),
        "ChainAppendRequest" => (Method::POST, "/v1/account/chain".into()),
        "RestoreUploadRequest" => (Method::POST, "/v1/account/restore".into()),
        "VerifierUpdateRequest" => (Method::PUT, "/v1/account/verifiers".into()),
        "EnvelopeUpdateRequest" => (Method::PUT, "/v1/account/envelope".into()),
        "RekeyRequest" => (Method::PUT, "/v1/account/rekey".into()),
        "RecoveryUpdateRequest" => (Method::PUT, "/v1/account/recovery".into()),
        "CreateVaultRequest" => (Method::POST, "/v1/vaults".into()),
        "CommitPushRequest" => (Method::POST, format!("/v1/vaults/{vid}/commits")),
        "BlobCreateRequest" => (Method::POST, "/v1/blobs".into()),
        "BlobCompleteRequest" => (Method::POST, format!("/v1/blobs/{x}/complete")),
        other => panic!("no endpoint for {other}"),
    }
}

const REQUESTS: &[&str] = &[
    "CreateAccountRequest",
    "PairingCreateRequest",
    "PairingHello",
    "PairingHandover",
    "AuthChallengeRequest",
    "AuthDeviceRequest",
    "AuthEmergencyKitRequest",
    "AuthIdentityChallengeRequest",
    "AuthIdentityRequest",
    "ChainAppendRequest",
    "RestoreUploadRequest",
    "VerifierUpdateRequest",
    "EnvelopeUpdateRequest",
    "RekeyRequest",
    "RecoveryUpdateRequest",
    "CreateVaultRequest",
    "CommitPushRequest",
    "BlobCreateRequest",
    "BlobCompleteRequest",
];

/// Invalid vectors that exceed an advertised limit rather than the shape:
/// errors.md maps them to `TooLarge` (ADR 0503).
const LIMIT_VECTORS: &[(&str, &str)] = &[
    ("BlobCreateRequest", "too-large"),
    ("BlobCreateRequest", "over-largest"),
];

#[tokio::test]
async fn invalid_encoding_and_schema_vectors_are_rejected() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let (acc, client) = Account::create(&env).await;
    let mut checked = 0;
    let mut failures = Vec::new();
    for structure in REQUESTS {
        let (method, path) = endpoint(structure, &acc);
        for v in vectors::all(structure).unwrap() {
            let Some(fails) = v.fails.as_deref() else {
                continue;
            };
            if fails != "encoding" && fails != "cddl" {
                continue;
            }
            let r = client
                .send(method.clone(), &path, Some(&v.cbor), &[])
                .await
                .unwrap();
            let want = if LIMIT_VECTORS.contains(&(*structure, v.id.as_str())) {
                413
            } else {
                400
            };
            checked += 1;
            if r.status != want {
                failures.push(format!("{structure}/{} ({fails}): {}", v.id, r.describe()));
            }
        }
    }
    assert!(checked > 100, "only {checked} vectors checked");
    assert!(
        failures.is_empty(),
        "{} of {checked} not rejected:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
