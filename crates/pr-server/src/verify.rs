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

#[cfg(test)]
mod tests {
    use super::*;
    use pr_account::{DeviceKeys, NewAccount, NewAccountInput, Password, new_account};
    use pr_crypto::KdfParams;

    const SERVER: [u8; 32] = [3; 32];

    fn account() -> NewAccount {
        let password = Password::from_nfkc("correct horse battery staple".to_owned());
        new_account(NewAccountInput {
            device: DeviceKeys::generate().unwrap(),
            device_name: "test".to_owned(),
            platform: "test".to_owned(),
            password: &password,
            kdf: KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, KdfParams::P).unwrap(),
            time: 1_700_000_000,
        })
        .unwrap()
    }

    #[test]
    fn a_chain_with_a_wrong_signature_is_refused() {
        let v = RealVerifier { server_id: SERVER };
        let a = account();
        assert!(v.verify_chain(&[a.genesis.encode().unwrap()]).is_ok());
        let mut bad = a.genesis.clone();
        bad.signatures[0].0[20] ^= 1;
        let bad = bad.encode().unwrap();
        assert!(v.verify_chain(std::slice::from_ref(&bad)).is_err());
        assert!(!v.verify_commit(&[bad], &a.device.device_id, b"x", b"y"));
    }

    #[test]
    fn an_identity_login_needs_the_signature_of_the_identity_key() {
        let v = RealVerifier { server_id: SERVER };
        let a = account();
        let chain = [a.genesis.encode().unwrap()];
        let input = |server: &[u8; 32], nonce: &[u8; 32]| {
            encode(&Value::Array(vec![
                Value::Uint(0),
                Value::text("auth-identity"),
                Value::bytes(server),
                Value::bytes(&a.account_id),
                Value::bytes(nonce),
            ]))
        };
        let nonce = [9; 32];
        let check = |sig: &[u8]| v.verify_identity_auth(&chain, &a.account_id, &nonce, sig);
        let sign = |k: &pr_crypto::SigningKey, m: &[u8]| k.sign(RECOVERY_LOGIN, m).unwrap();
        assert!(check(&sign(&a.identity_sig, &input(&SERVER, &nonce))));
        assert!(!check(&[]));
        assert!(!check(&sign(&a.device.sig, &input(&SERVER, &nonce))));
        assert!(!check(&sign(&a.identity_sig, &input(&SERVER, &[8; 32]))));
        assert!(!check(&sign(&a.identity_sig, &input(&[4; 32], &nonce))));
    }
}
