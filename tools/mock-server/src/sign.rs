// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Fake response signer of the mock (ADR 0502). **Not cryptography.**
//!
//! The mock signs every response like a real server (`spec/api.md` §1.3) so
//! that clients can test the plumbing: the `PassReach-Server-Sig` header, the
//! `ServerResponseSigInput`, pinning of `server_id = H(srv_sig_pub)` and the
//! unsigned-503 rule. The "signature" is an HMAC-SHA-512 keyed with the
//! server id, so anyone who knows the public bytes can produce it. Real
//! composite signatures (ML-DSA-87 + ECDSA P-384) come with S-01.
//!
//! Layout of a mock public key (2689 bytes, the size of a real `sig-pub`):
//! the ASCII label [`MOCK_PUB_LABEL`] followed by SHA-512 expansion of the
//! seed. Layout of a mock signature (4635 bytes, the smallest valid
//! `signature` length): the ASCII label [`MOCK_SIG_LABEL`], the 64-byte HMAC,
//! zero filler.

use crate::cbor::{Value, encode};
use crate::util::{h, hmac_sha512, sha512};

/// Leading bytes of every mock public key.
pub const MOCK_PUB_LABEL: &[u8; 32] = b"PASSREACH-MOCK-SIGNER-NOT-A-KEY\0";
/// Leading bytes of every mock signature.
pub const MOCK_SIG_LABEL: &[u8; 32] = b"passreach/mock-signature/v1\0\0\0\0\0";
/// Length of a mock public key (`sig-pub`).
pub const PUB_LEN: usize = 2689;
/// Length of a mock signature (lower bound of `signature`).
pub const SIG_LEN: usize = 4635;

/// The mock's server identity.
#[derive(Clone, Debug)]
pub struct MockSigner {
    public: Vec<u8>,
    server_id: [u8; 32],
}

impl MockSigner {
    /// Derives a mock identity from a seed. Different seeds model different
    /// servers (for `ServerIdentityMismatch` tests).
    pub fn from_seed(seed: &[u8]) -> MockSigner {
        let mut public = MOCK_PUB_LABEL.to_vec();
        let mut counter = 0u32;
        while public.len() < PUB_LEN {
            let mut input = b"passreach-mock-pub\0".to_vec();
            input.extend_from_slice(seed);
            input.extend_from_slice(&counter.to_be_bytes());
            counter += 1;
            let block = sha512(&input);
            let need = (PUB_LEN - public.len()).min(block.len());
            public.extend_from_slice(&block[..need]);
        }
        let server_id = h(&public);
        MockSigner { public, server_id }
    }

    /// `srv_sig_pub`.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// `server_id = H(srv_sig_pub)`.
    pub fn server_id(&self) -> [u8; 32] {
        self.server_id
    }

    /// Signs the encoding of a `ServerResponseSigInput`.
    pub fn sign(&self, input: &[u8]) -> Vec<u8> {
        mock_signature(&self.public, input)
    }
}

/// The mock signature over `input` for the mock public key `public`.
pub fn mock_signature(public: &[u8], input: &[u8]) -> Vec<u8> {
    let mut sig = MOCK_SIG_LABEL.to_vec();
    sig.extend_from_slice(&hmac_sha512(&h(public), input));
    sig.resize(SIG_LEN, 0);
    sig
}

/// Checks a mock signature (for clients testing against the mock).
pub fn verify_mock(public: &[u8], input: &[u8], sig: &[u8]) -> bool {
    public.starts_with(MOCK_PUB_LABEL) && crate::util::ct_eq(&mock_signature(public, input), sig)
}

/// Encodes `ServerResponseSigInput = [0, "server-response", method, target,
/// H(request body), status, H(response body), nonce]` (api.md §1.3).
pub fn response_sig_input(
    method: &str,
    target: &str,
    request_body: &[u8],
    status: u16,
    response_body: &[u8],
    nonce: &[u8],
) -> Vec<u8> {
    response_sig_input_hashed(
        method,
        target,
        &h(request_body),
        status,
        response_body,
        nonce,
    )
}

/// Like [`response_sig_input`] with `H(request body)` already computed (the
/// server hashes bodies it refuses for size while discarding them).
pub fn response_sig_input_hashed(
    method: &str,
    target: &str,
    request_hash: &[u8; 32],
    status: u16,
    response_body: &[u8],
    nonce: &[u8],
) -> Vec<u8> {
    encode(&Value::Array(vec![
        Value::Uint(0),
        Value::text("server-response"),
        Value::text(method),
        Value::text(target),
        Value::bytes(request_hash),
        Value::Uint(u64::from(status)),
        Value::bytes(&h(response_body)),
        Value::bytes(nonce),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let s = MockSigner::from_seed(b"a");
        assert_eq!(s.public().len(), PUB_LEN);
        let input = response_sig_input("GET", "/v1/server", b"", 200, b"\xa0", &[7; 16]);
        let sig = s.sign(&input);
        assert_eq!(sig.len(), SIG_LEN);
        assert!(verify_mock(s.public(), &input, &sig));
        let other = MockSigner::from_seed(b"b");
        assert!(!verify_mock(other.public(), &input, &sig));
        assert_ne!(s.server_id(), other.server_id());
    }
}
