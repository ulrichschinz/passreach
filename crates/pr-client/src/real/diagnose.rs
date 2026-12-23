// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The connection check of the real client (card A-03, `04` §3.1,
//! `09` §6.6): `Diagnostics::check_server`.
//!
//! The transport is abstract (hyper natively, `fetch` in the browser), so
//! DNS, TCP and TLS are not separately observable: a signed answer proves
//! all three, a transport error fails "TCP" and skips the rest. The server
//! identity is checked against the pin of the account that uses the URL;
//! for any other URL the response signature is checked against the key
//! the server itself announces (a self-check: proves it speaks PassReach,
//! not who it is), reported as `NotObservable`. Nothing of an unverified
//! answer is used beyond "an answer came".

use std::sync::Arc;

use pr_format::{ServerInfoResponse, Wire};
use pr_sync::{Api, HttpReq};

use super::{RealClient, sync_err};
use crate::*;

fn step(step: DiagStep, outcome: DiagOutcome) -> DiagResult {
    DiagResult { step, outcome }
}

fn failed(error: ClientError) -> DiagOutcome {
    DiagOutcome::Failed { error }
}

/// `https://` (or `http://` on loopback, as the transports allow) without
/// a trailing slash.
fn normalise(url: &str) -> ClientResult<String> {
    let u = url.trim().trim_end_matches('/');
    let ok = u.starts_with("https://")
        || u.starts_with("http://127.0.0.1")
        || u.starts_with("http://localhost")
        || u.starts_with("http://[::1]");
    if ok && u.len() > "https://".len() {
        Ok(u.to_owned())
    } else {
        Err(ClientError::invalid("url", InvalidReason::Malformed))
    }
}

impl RealClient {
    pub(super) async fn diagnose(&self, url: &str) -> ClientResult<Vec<DiagResult>> {
        let base = normalise(url)?;
        // The account that uses this URL, if any: its pin and its session.
        let account = {
            let g = self.lock_inner();
            g.account.as_ref().and_then(|a| {
                a.urls
                    .iter()
                    .any(|u| u.trim_end_matches('/') == base)
                    .then(|| (a.server_id, a.api.clone()))
            })
        };
        let mut out = Vec::with_capacity(7);

        // 1-4: reachability. Any HTTP answer to the health probe counts.
        let probe = self
            .http
            .send(HttpReq {
                method: "GET",
                url: format!("{base}/v1/health"),
                headers: Vec::new(),
                body: Vec::new(),
                max_answer: pr_sync::MIN_MAX_ANSWER,
            })
            .await;
        if let Err(e) = probe {
            out.push(step(DiagStep::Dns, DiagOutcome::NotObservable));
            out.push(step(DiagStep::Tcp, failed(sync_err(e))));
            for s in [
                DiagStep::Tls,
                DiagStep::PqKex,
                DiagStep::ServerIdentity,
                DiagStep::Auth,
                DiagStep::Vault,
            ] {
                out.push(step(s, DiagOutcome::Skipped));
            }
            return Ok(out);
        }
        out.push(step(DiagStep::Dns, DiagOutcome::Ok));
        out.push(step(DiagStep::Tcp, DiagOutcome::Ok));
        out.push(step(
            DiagStep::Tls,
            if base.starts_with("https://") {
                DiagOutcome::Ok
            } else {
                DiagOutcome::NotObservable
            },
        ));
        out.push(step(DiagStep::PqKex, DiagOutcome::NotObservable));

        // 5: identity. With a pin: a fresh API pinned to it must verify
        // `GET /v1/server` (hash of the key and the response signature).
        let identity = match account.as_ref() {
            Some((pin, _)) => {
                let api = Api::new(&base, self.http.clone(), *pin);
                match api.server_info().await {
                    Ok(_) => DiagOutcome::Ok,
                    Err(e) => failed(sync_err(e)),
                }
            }
            None => self.self_check(&base).await,
        };
        let identity_ok = identity == DiagOutcome::Ok;
        let identity_failed = matches!(identity, DiagOutcome::Failed { .. });
        out.push(step(DiagStep::ServerIdentity, identity));

        // 6: sign-in. Only for the account's own server with a session.
        let auth = match account.as_ref() {
            _ if identity_failed => DiagOutcome::Skipped,
            Some((_, api)) if identity_ok && api.has_token() => match api.devices().await {
                Ok(_) => DiagOutcome::Ok,
                Err(e) => failed(sync_err(e)),
            },
            _ => DiagOutcome::NotObservable,
        };
        out.push(step(DiagStep::Auth, auth));

        // 7: the local vault state (unlocked only): both replicas hold a
        // state that encodes to a state root.
        let vault = if account.is_none() {
            DiagOutcome::NotObservable
        } else {
            match self.with_vaults(|v, _| {
                v.personal.state().state_root().map_err(super::internal)?;
                v.account.state().state_root().map_err(super::internal)?;
                Ok(())
            }) {
                // Local changes that cannot be read any more: kept, but the
                // user has to know (ADR 0720).
                Ok(()) if self.set_aside() > 0 => failed(ClientError::InvalidState {
                    reason: format!("{} unsent local changes are not readable", self.set_aside()),
                }),
                Ok(()) => DiagOutcome::Ok,
                Err(ClientError::Locked) => DiagOutcome::NotObservable,
                Err(e) => failed(e),
            }
        };
        out.push(step(DiagStep::Vault, vault));
        Ok(out)
    }

    /// Without a pin: does the server sign its answers with the key it
    /// announces? `NotObservable` if yes (identity unknown), else failed.
    async fn self_check(&self, base: &str) -> DiagOutcome {
        // The nonce header is required on every request; the answer is only
        // read for the announced id, then verified by a pinned API below.
        let mut nonce = [0u8; 16];
        if pr_crypto::random_bytes(&mut nonce).is_err() {
            return failed(ClientError::Internal {
                detail: "rng".to_owned(),
            });
        }
        nonce[0] |= 1; // never all zero
        let nonce = pr_sync::b64url(&nonce);
        let raw = self
            .http
            .send(HttpReq {
                method: "GET",
                url: format!("{base}/v1/server"),
                headers: vec![("passreach-nonce".to_owned(), nonce)],
                body: Vec::new(),
                max_answer: pr_sync::MIN_MAX_ANSWER,
            })
            .await;
        let claimed = match raw {
            Ok(r) if (200..300).contains(&r.status) => ServerInfoResponse::decode(&r.body).ok(),
            _ => None,
        };
        let Some(info) = claimed else {
            return failed(ClientError::Server {
                code: "NotPassReach".to_owned(),
            });
        };
        let api = Arc::new(Api::new(base, self.http.clone(), info.server_id));
        match api.server_info().await {
            Ok(_) => DiagOutcome::NotObservable,
            Err(e) => failed(sync_err(e)),
        }
    }
}
