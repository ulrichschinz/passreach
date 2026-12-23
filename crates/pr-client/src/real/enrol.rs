// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Chain entries whose answer is lost or denied (`spec/api.md` §1.9). The
//! server may have stored the entry all the same: this device looks for it
//! in the chain before it reports a failure or sends anything again. Without
//! that a new device would be left behind in the chain, and the next attempt
//! would add another one.

use pr_account::{ChainState, Composite};
use pr_crypto::{SigningKey, SymmetricKey};
use pr_format::{DeviceCert, SignedChainEntry};
use pr_sync::{Api, SyncError};

use super::chainstate::{Boot, anchored, boot_of, untrusted, with_own_page};
use super::{RealClient, internal, now_secs, sync_err};
use crate::*;

/// Appends in one enrolment; more than one only if the chain grew
/// meanwhile or the server did not take the entry.
const TRIES: usize = 3;

/// How a new device gets its enrolment token.
#[derive(Clone, Copy)]
pub(super) enum Token<'a> {
    /// `POST /v1/auth/emergency-kit`.
    Kit(&'a SymmetricKey),
    /// `POST /v1/auth/identity` with this `recovery_auth`.
    Recovery(&'a SymmetricKey),
}

impl Token<'_> {
    pub(super) async fn login(
        self,
        api: &Api,
        chain: &ChainState,
        identity: &SigningKey,
    ) -> ClientResult<()> {
        let (server, account) = (api.server_id(), chain.account_id());
        match self {
            Token::Kit(k) => api.login_emergency_kit(account, k.as_bytes()).await,
            Token::Recovery(k) => {
                api.login_identity(&server, account, identity, k.as_bytes())
                    .await
            }
        }
        .map_err(sync_err)
    }
}

/// Whether the server may have stored an entry although the append failed.
/// The `401` is the spent enrolment token of an append that worked.
pub(super) fn unsure(e: &SyncError) -> bool {
    match e {
        SyncError::Api { status, .. } => matches!(status, 401 | 408 | 409 | 429 | 500..),
        SyncError::Cancelled | SyncError::Encode(_) | SyncError::NoSession => false,
        _ => true,
    }
}

/// `H(embedded content)`: signatures are malleable (ADR 0101).
fn hash(e: &SignedChainEntry) -> [u8; 32] {
    pr_crypto::h(e.hash_input())
}

fn holds(chain: &ChainState, e: &SignedChainEntry) -> bool {
    chain.entry_hash(e.entry().seq) == Some(&hash(e))
}

/// The server's chain after `base`, which it must continue.
async fn chain_after(api: &Api, base: &ChainState) -> Result<pr_sync::Bootstrap, SyncError> {
    pr_sync::fetch_bootstrap(api, base.account_id(), base.genesis_hash(), Some(base)).await
}

/// Whether the server's chain holds `entry`, built on `base`; `None` if it
/// does not tell.
pub(super) async fn look_for(
    api: &Api,
    base: &ChainState,
    entry: &SignedChainEntry,
) -> Option<bool> {
    let found = chain_after(api, base).await.ok()?;
    Some(holds(&found.chain, entry))
}

/// `POST /v1/account/chain` with `entry`, built on `base`. Success also if
/// only the answer was lost.
pub(super) async fn append(
    api: &Api,
    base: &ChainState,
    entry: SignedChainEntry,
) -> Result<(), SyncError> {
    let r = api.chain_append(entry.clone()).await.map(drop);
    arrived(api, base, &entry, r).await
}

/// The outcome `r` of a request that carried `entry`, corrected by what the
/// chain says.
pub(super) async fn arrived(
    api: &Api,
    base: &ChainState,
    entry: &SignedChainEntry,
    r: Result<(), SyncError>,
) -> Result<(), SyncError> {
    match r {
        Err(e) if unsure(&e) => match look_for(api, base, entry).await {
            Some(true) => Ok(()),
            _ => Err(e),
        },
        r => r,
    }
}

impl RealClient {
    /// Adds this new device to the account with a `device_add_recovery`
    /// entry (kit or recovery login), exactly once: every try carries the
    /// same device keys, and before each one the client looks for the entries
    /// it has already sent. `api` holds an enrolment token. Returns the chain
    /// with the device in it.
    pub(super) async fn enrol(
        api: &Api,
        start: Boot,
        identity: &SigningKey,
        cert: &DeviceCert,
        token: Token<'_>,
    ) -> ClientResult<Boot> {
        let (base, base_pages) = (start.0.clone(), start.3.clone());
        let mut on = start;
        let mut sent: Vec<SignedChainEntry> = Vec::new();
        let mut tries = 0;
        loop {
            tries += 1;
            let (entry, next) = pr_account::device_add_recovery(
                &on.0,
                identity,
                cert.clone(),
                now_secs(),
                &Composite,
            )
            .map_err(internal)?;
            let own = with_own_page(on.3.clone(), &next, vec![entry.clone()], |_| {})?;
            sent.push(entry.clone());
            let e = match api.chain_append(entry).await {
                Ok(_) => return Ok((next, on.1, on.2, own)),
                Err(e) if unsure(&e) => e,
                Err(e) => return Err(sync_err(e)),
            };
            let spent = matches!(e, SyncError::Api { status: 401, .. });
            let denied = sync_err(e);
            // The connection may be back a moment later.
            let mut look = chain_after(api, &base).await;
            for _ in 0..2 {
                if !matches!(look, Err(SyncError::Offline | SyncError::Transport(_))) {
                    break;
                }
                super::pairing::pause_ms(500).await;
                look = chain_after(api, &base).await;
            }
            let Ok(found) = look else {
                return Err(denied);
            };
            let (chain, pw, key, later) = boot_of(found)?;
            if !anchored(&chain, &pw, &key) {
                return Err(untrusted(UntrustedReason::EnvelopeNotAnchored));
            }
            // The keys in hand are those of the epoch the login began with.
            if chain.epoch() != base.epoch() {
                return Err(denied);
            }
            let mut pages = base_pages.clone();
            pages.extend(later);
            let there = sent.iter().any(|s| holds(&chain, s));
            on = (chain, pw, key, pages);
            if there {
                return Ok(on);
            }
            if tries == TRIES {
                return Err(denied);
            }
            if spent {
                token.login(api, &on.0, identity).await?;
            }
        }
    }
}
