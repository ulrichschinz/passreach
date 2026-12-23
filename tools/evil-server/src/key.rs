// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The server's signing key, taken from the server's own database.

use std::path::Path;

use pr_crypto::labels::SERVER_RESPONSE;
use pr_crypto::{SIGNING_SEED_LEN, SigningKey};
use pr_format::{HttpMethod, ServerResponseSigInput, Wire};
use rusqlite::{Connection, OpenFlags};

use crate::Request;

/// `SRV_sig`, as the malicious operator of the server holds it.
pub struct ServerKey {
    key: SigningKey,
    public: Vec<u8>,
}

impl core::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ServerKey(..)")
    }
}

impl ServerKey {
    /// A fresh key: another server identity.
    ///
    /// # Errors
    /// The random source fails.
    pub fn generate() -> Result<Self, String> {
        SigningKey::generate()
            .map(Self::new)
            .map_err(|e| format!("server key: {e:?}"))
    }

    fn new(key: SigningKey) -> Self {
        let public = key.verifying_key().as_bytes().to_vec();
        Self { key, public }
    }

    /// Reads the key of the `passreachd` whose `--data` directory is `dir`
    /// (read-only, also while that server runs). A server started with
    /// `--seed-key` stores it wrapped; that is refused here.
    ///
    /// # Errors
    /// No database, no plain seed in it, or an invalid seed.
    pub fn from_data_dir(dir: &Path) -> Result<Self, String> {
        let db = Connection::open_with_flags(
            dir.join("passreachd.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| format!("passreachd database: {e}"))?;
        let seed: Vec<u8> = db
            .query_row(
                "SELECT value FROM meta WHERE key = 'server_sig_seed'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("server seed: {e}"))?;
        let seed: [u8; SIGNING_SEED_LEN] = seed
            .try_into()
            .map_err(|_| "the server seed is not stored in the clear (--seed-key?)".to_owned())?;
        SigningKey::from_seed_bytes(&seed)
            .map(Self::new)
            .map_err(|e| format!("server seed: {e:?}"))
    }

    /// `srv_sig_pub`.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// `server_id = H(srv_sig_pub)`.
    #[must_use]
    pub fn server_id(&self) -> [u8; 32] {
        pr_crypto::h(&self.public)
    }

    /// The `PassReach-Server-Sig` of an answer (`spec/api.md` §1.3).
    /// `None` if the request has no usable nonce or method.
    #[must_use]
    pub fn sign(&self, req: &Request, nonce: [u8; 16], status: u16, body: &[u8]) -> Option<String> {
        let method = match req.method {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PUT" => HttpMethod::Put,
            "DELETE" => HttpMethod::Delete,
            _ => return None,
        };
        let input = ServerResponseSigInput {
            method,
            target: req.target.clone(),
            request_body_hash: pr_crypto::h(&req.body),
            status: u64::from(status),
            response_body_hash: pr_crypto::h(body),
            nonce,
        }
        .encode()
        .ok()?;
        let sig = self.key.sign(SERVER_RESPONSE, &input).ok()?;
        Some(pr_sync::b64url(&sig))
    }
}
