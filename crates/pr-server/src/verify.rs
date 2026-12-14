// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Real client-signature checks for passreachd: account chains through
//! `pr-account` (composite signatures, all chain rules) and the device
//! login signature over `AuthSigInput` (`spec/protocol.md` §10.1).

use pr_account::{ChainState, Composite, SignatureCheck};
use pr_crypto::labels::{AUTH, COMMIT, RECOVERY_LOGIN};
use pr_format::{SignedChainEntry, Wire};
use pr_mock_server::cbor::{Value, encode};
use pr_mock_server::domain::ClientVerifier;
use pr_mock_server::parse::Id;

/// Verifier bound to this server's id.
#[derive(Debug)]
pub struct RealVerifier {
    /// `H(srv_sig_pub)`.
    pub server_id: [u8; 32],
}

fn verified_chain(entries: &[Vec<u8>]) -> Result<ChainState, String> {
    let parsed = entries
        .iter()
        .map(|b| SignedChainEntry::decode(b).map_err(|e| format!("chain entry: {e:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    let genesis = parsed.first().ok_or_else(|| "empty chain".to_owned())?;
    let pin = pr_crypto::h(genesis.hash_input());
    ChainState::verify_full(&parsed, &pin, &Composite).map_err(|e| format!("chain: {e:?}"))
}

impl ClientVerifier for RealVerifier {
    fn verify_chain(&self, entries: &[Vec<u8>]) -> Result<(), String> {
        verified_chain(entries).map(|_| ())
    }

    fn verify_auth(&self, entries: &[Vec<u8>], device: &Id, nonce: &[u8; 32], sig: &[u8]) -> bool {
        let Ok(chain) = verified_chain(entries) else {
            return false;
        };
        let Some(rec) = chain.device(device) else {
            return false;
        };
        if !rec.is_active() {
            return false;
        }
        // AuthSigInput = [suite, "auth", server_id, device_id, nonce]
        let input = encode(&Value::Array(vec![
            Value::Uint(0),
            Value::text("auth"),
            Value::bytes(&self.server_id),
            Value::bytes(device),
            Value::bytes(nonce),
        ]));
        Composite.verify(&rec.cert.sig_pub, AUTH, &input, sig)
    }

    fn verify_commit(&self, entries: &[Vec<u8>], device: &Id, commit: &[u8], sig: &[u8]) -> bool {
        let Ok(chain) = verified_chain(entries) else {
            return false;
        };
        chain
            .device(device)
            .is_some_and(|rec| Composite.verify(&rec.cert.sig_pub, COMMIT, commit, sig))
    }

    fn verify_identity_auth(
        &self,
        entries: &[Vec<u8>],
        account: &Id,
        nonce: &[u8; 32],
        sig: &[u8],
    ) -> bool {
        let Ok(chain) = verified_chain(entries) else {
            return false;
        };
        // IdentityAuthSigInput = [suite, "auth-identity", server_id, account_id, nonce]
        let input = encode(&Value::Array(vec![
            Value::Uint(0),
            Value::text("auth-identity"),
            Value::bytes(&self.server_id),
            Value::bytes(account),
            Value::bytes(nonce),
        ]));
        Composite.verify(chain.ik_sig_pub(), RECOVERY_LOGIN, &input, sig)
    }
}
