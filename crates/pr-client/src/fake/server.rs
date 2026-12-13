// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The fake's stand-in for the server: the few server answers the client
//! API can show (SCR-03's F-04 list, ADR 0577).
//!
//! The fake talks to no server, but some rules of `spec/api.md` decide what
//! a client call returns: a `SnapshotRequired` the client must refuse, an
//! empty page that withholds entries, a head inside a snapshot gap, a
//! session token the server dropped early, a lost response to a creating
//! request. [`FakeServer`] holds that state; fakes built with the same
//! [`FakeServer`] (see [`crate::fake::FakeClient::with_server`]) share it,
//! like devices of one server. [`ServerCondition`] switches what it does.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::{AccountId, ClientError, DeviceId};

/// What the server does from now on (see [`FakeServer::set`]). One
/// condition holds at a time; [`ServerCondition::Honest`] ends the others.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ServerCondition {
    /// Honest and up to date.
    #[default]
    Honest,
    /// The server dropped every session token early (for example after a
    /// restart): the next request with such a token fails authentication
    /// with `401`.
    DroppedTokens,
    /// Like [`ServerCondition::DroppedTokens`], and someone at the same
    /// source keeps the failure bucket full, so the dropped token gets
    /// `429`, never `401` (`spec/api.md` §1.6).
    DroppedTokensBusySource,
    /// Someone at the same source keeps the failure bucket full; this
    /// device's token is valid and is never affected (`spec/api.md` §1.6).
    BusySource,
    /// A commits page is empty although the head it carries is above the
    /// client's `after` (`spec/api.md` §1.8).
    WithholdsCommits,
    /// A chain or bootstrap page is empty although its head is above the
    /// client's `after` (`spec/api.md` §1.8, §2.4).
    WithholdsChainEntries,
    /// Commits pulls get `SnapshotRequired`; the snapshot's head is above
    /// the head the client knows. Ends when the client loads the snapshot.
    SnapshotRequired,
    /// Like [`ServerCondition::SnapshotRequired`], but the snapshot's head
    /// equals the head the client knows.
    SnapshotRequiredSameHead,
    /// Restored from a backup: the server head is an ancestor of the
    /// client's (`spec/protocol.md` §6.9). Ends when a client re-uploads.
    RestoredBehind,
    /// Restored from a backup to a head inside the gap the client's last
    /// snapshot load left (`k < c < H`, `spec/protocol.md` §6.9); only
    /// another device can fill it. A client without such a gap sees
    /// [`ServerCondition::RestoredBehind`].
    RestoredIntoSnapshotGap,
    /// The response to the next creating request (`POST /v1/accounts`, an
    /// Enroll append) is lost after the server applied it; the client
    /// repeats the request.
    LoseNextResponse,
    /// The repeat of the next creating request races the first: both pass
    /// authentication before the first is applied (`spec/api.md` §1.9).
    RacingRepeat,
}

/// A value unique in this process: what makes two requests of different
/// clients differ (the real ones carry fresh random keys), also for fakes
/// of the same seed.
pub(crate) fn unique() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What the server answered to an Enroll append.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollAnswer {
    Appended,
    /// `401`: the enroll token is spent (it is spent with the append).
    Unauthorized,
    /// `409 ChainConflict`: the entry does not extend the head.
    ChainConflict,
}

#[derive(Debug, Default)]
struct Inner {
    condition: ServerCondition,
    /// Bumped when the server drops every session token.
    token_epoch: u64,
    /// Consumed invitations: token → (request id, account id). The real
    /// server keeps `H(request body)`; the fake's request id stands for it.
    invites: BTreeMap<String, (u64, AccountId)>,
    /// Devices added by Enroll appends.
    enrolled: BTreeSet<DeviceId>,
    /// Enroll tokens spent by an append.
    spent: BTreeSet<u64>,
    /// The valid recovery code per account (keyed by the account's
    /// normalised kit key), once a device of this server changed it: the
    /// code of the latest `recovery_set` after the latest
    /// `identity_rotate`, `None` after a `recovery_revoke` or a rotation
    /// (`spec/protocol.md` §4.4). An account without entry still has the
    /// code it was created with.
    recovery: BTreeMap<String, Option<String>>,
}

/// The server one or more fakes talk to (cheap to clone; clones share it).
#[derive(Clone, Debug, Default)]
pub struct FakeServer {
    inner: Arc<Mutex<Inner>>,
}

impl FakeServer {
    /// A new honest server.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Switches what the server does from now on.
    pub fn set(&self, condition: ServerCondition) {
        let mut s = self.lock();
        if matches!(
            condition,
            ServerCondition::DroppedTokens | ServerCondition::DroppedTokensBusySource
        ) {
            s.token_epoch += 1;
        }
        s.condition = condition;
    }

    /// The current condition.
    pub fn condition(&self) -> ServerCondition {
        self.lock().condition
    }

    pub(crate) fn token_epoch(&self) -> u64 {
        self.lock().token_epoch
    }

    /// Ends a condition that the client's request resolved.
    pub(crate) fn resolve(&self, condition: ServerCondition) {
        let mut s = self.lock();
        if s.condition == condition {
            s.condition = ServerCondition::Honest;
        }
    }

    /// Takes a pending lost-response condition for the next creating
    /// request.
    pub(crate) fn take_lost(&self) -> Option<ServerCondition> {
        let mut s = self.lock();
        match s.condition {
            c @ (ServerCondition::LoseNextResponse | ServerCondition::RacingRepeat) => {
                s.condition = ServerCondition::Honest;
                Some(c)
            }
            _ => None,
        }
    }

    /// `POST /v1/accounts` (`spec/api.md` §2.2, §1.9): consumes the
    /// invitation for `request`; a repeat of the same request gets the
    /// same account again, any other request `InviteUsed`.
    pub(crate) fn create_account(
        &self,
        token: &str,
        request: u64,
        account: &AccountId,
    ) -> Result<AccountId, ClientError> {
        let mut s = self.lock();
        if let Some((first, id)) = s.invites.get(token) {
            return if *first == request {
                Ok(id.clone())
            } else {
                Err(ClientError::InviteUsed)
            };
        }
        match token {
            t if t.starts_with("FAKEINVITEVALID") => {
                s.invites.insert(t.to_owned(), (request, account.clone()));
                Ok(account.clone())
            }
            t if t.starts_with("FAKEINVITEUSED") => Err(ClientError::InviteUsed),
            _ => Err(ClientError::InviteInvalid),
        }
    }

    /// An Enroll append (`device_add_recovery`) with `token`. `raced`: the
    /// request passed authentication before an earlier one was applied.
    pub(crate) fn enroll_append(&self, token: u64, device: &DeviceId, raced: bool) -> EnrollAnswer {
        let mut s = self.lock();
        if !raced && s.spent.contains(&token) {
            return EnrollAnswer::Unauthorized;
        }
        if s.enrolled.contains(device) {
            return EnrollAnswer::ChainConflict;
        }
        s.enrolled.insert(device.clone());
        s.spent.insert(token);
        EnrollAnswer::Appended
    }

    /// Whether the chain holds the Enroll entry of `device` (the bootstrap
    /// check of `spec/api.md` §1.9).
    pub(crate) fn has_enrolled(&self, device: &DeviceId) -> bool {
        self.lock().enrolled.contains(device)
    }

    /// The recovery code valid for `account` if a device changed it on
    /// this server; `None` if none did (the account keeps its first code).
    pub(crate) fn recovery_code(&self, account: &str) -> Option<Option<String>> {
        self.lock().recovery.get(account).cloned()
    }

    /// Records the recovery code now valid for `account`: a new
    /// `recovery_set` (`Some`), or `None` after `recovery_revoke` or
    /// `identity_rotate`.
    pub(crate) fn set_recovery_code(&self, account: &str, code: Option<String>) {
        self.lock().recovery.insert(account.to_owned(), code);
    }
}
