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

use crate::{AccountId, ClientError, DeviceId, DevicePlatform};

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

/// A device an Enroll append added (`device_add_recovery`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Enrolled {
    /// The account (its first kit key, normalised).
    pub account: String,
    pub id: DeviceId,
    pub name: String,
    pub platform: DevicePlatform,
}

/// The Account Secret Key generations of one account (`spec/protocol.md`
/// §8.1: every rotation makes a new ASK).
#[derive(Clone, Debug, Default)]
struct Kits {
    /// The kit text of the current ASK.
    current: String,
    /// When the current ASK was made.
    created_at: u64,
    /// Normalised keys of earlier generations: such a kit no longer opens
    /// the account (§9.2 "Rollback limit").
    retired: Vec<String>,
    /// A rotation whose new kit the user has not confirmed yet (§8.1:
    /// the old ASK is kept until then).
    open: bool,
    /// How many devices had been revoked when the latest rotation began.
    revoked: usize,
}

/// Identity logins (`auth/identity-challenge`, `auth/identity`) are
/// limited to this many per account and source within a minute
/// (`spec/api.md` §1.6).
const IDENTITY_PER_MINUTE: u32 = 10;

#[derive(Debug, Default)]
struct Inner {
    condition: ServerCondition,
    /// Bumped when the server drops every session token.
    token_epoch: u64,
    /// Consumed invitations: token → (request id, account id). The real
    /// server keeps `H(request body)`; the fake's request id stands for it.
    invites: BTreeMap<String, (u64, AccountId)>,
    /// The Enroll entries in the chain, in order. A server that appended
    /// one device twice would show it twice here.
    enrolled: Vec<Enrolled>,
    /// Enroll tokens spent by an append.
    spent: BTreeSet<u64>,
    /// Devices revoked by a `device_revoke` or left out by a
    /// `rotation_begin` in the chain.
    revoked: BTreeSet<DeviceId>,
    /// The valid recovery code per account (keyed by the account's
    /// normalised first kit key), once a device of this server changed it:
    /// the code of the latest `recovery_set` after the latest
    /// `identity_rotate`, `None` after a `recovery_revoke` or a rotation
    /// (`spec/protocol.md` §4.4). An account without entry still has the
    /// code it was created with.
    recovery: BTreeMap<String, Option<String>>,
    /// ASK generations per account (same key), once a device rotated.
    kits: BTreeMap<String, Kits>,
    /// The master password behind the account's password envelope (same
    /// key), once a device wrote a new envelope (`PUT /v1/account/envelope`
    /// after a password change or a recovery login, `spec/protocol.md`
    /// §4.4). An account without entry keeps the password it was created
    /// with.
    passwords: BTreeMap<String, String>,
    /// Identity-login attempts per account in the current minute: window
    /// start and count.
    identity: BTreeMap<String, (u64, u32)>,
}

/// The server one or more fakes talk to (cheap to clone; clones share it).
#[derive(Clone, Debug, Default)]
pub struct FakeServer {
    inner: Arc<Mutex<Inner>>,
}

/// A kit key without dashes, upper case.
pub(crate) fn normalise(key: &str) -> String {
    key.replace('-', "").to_ascii_uppercase()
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

    /// A device authenticates (`auth/challenge`, `auth/device`) and gets a
    /// session token, valid until the server drops its tokens. These
    /// endpoints are limited per (device, source) pair only, so a busy
    /// source does not reach them (`spec/api.md` §1.6).
    pub(crate) fn authenticate(&self) -> u64 {
        self.lock().token_epoch
    }

    /// A request with the session token got at `epoch`: refused with `401`
    /// once the server dropped it, or with `429` while someone at the same
    /// source keeps the failure bucket full. A valid token is never
    /// refused by a per-source limit.
    pub(crate) fn check_token(&self, epoch: u64) -> Result<(), ClientError> {
        let s = self.lock();
        if epoch == s.token_epoch {
            Ok(())
        } else if s.condition == ServerCondition::DroppedTokensBusySource {
            Err(ClientError::RateLimited {
                retry_after_secs: 60,
            })
        } else {
            Err(ClientError::SessionExpired)
        }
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
    /// same account again, any other request `InviteUsed`. `Ok(None)`: the
    /// server applied the request but its response was lost (or the
    /// client's repeat raced it); the client repeats the identical
    /// request.
    pub(crate) fn create_account(
        &self,
        token: &str,
        request: u64,
        account: &AccountId,
    ) -> Result<Option<AccountId>, ClientError> {
        let mut s = self.lock();
        if let Some((first, id)) = s.invites.get(token) {
            return if *first == request {
                Ok(Some(id.clone()))
            } else {
                Err(ClientError::InviteUsed)
            };
        }
        match token {
            t if t.starts_with("FAKEINVITEVALID") => {
                s.invites.insert(t.to_owned(), (request, account.clone()));
                if matches!(
                    s.condition,
                    ServerCondition::LoseNextResponse | ServerCondition::RacingRepeat
                ) {
                    s.condition = ServerCondition::Honest;
                    return Ok(None);
                }
                Ok(Some(account.clone()))
            }
            t if t.starts_with("FAKEINVITEUSED") => Err(ClientError::InviteUsed),
            _ => Err(ClientError::InviteInvalid),
        }
    }

    /// An Enroll append (`device_add_recovery`) with `token`. `raced`: the
    /// request passed authentication before an earlier one was applied.
    /// A device id already in the chain is refused (a reused device id
    /// breaks the chain rules, `UntrustedReason::ChainDeviceReused`).
    pub(crate) fn enroll_append(&self, token: u64, device: &Enrolled, raced: bool) -> EnrollAnswer {
        let mut s = self.lock();
        if !raced && s.spent.contains(&token) {
            return EnrollAnswer::Unauthorized;
        }
        if s.enrolled.iter().any(|e| e.id == device.id) {
            return EnrollAnswer::ChainConflict;
        }
        s.enrolled.push(device.clone());
        s.spent.insert(token);
        EnrollAnswer::Appended
    }

    /// Whether the chain holds the Enroll entry of `device` (the bootstrap
    /// check of `spec/api.md` §1.9).
    pub(crate) fn has_enrolled(&self, device: &DeviceId) -> bool {
        self.lock().enrolled.iter().any(|e| &e.id == device)
    }

    /// The Enroll entries of `account` in the chain, in order.
    pub(crate) fn enrolled(&self, account: &str) -> Vec<Enrolled> {
        self.lock()
            .enrolled
            .iter()
            .filter(|e| e.account == account)
            .cloned()
            .collect()
    }

    /// Records a revocation in the chain.
    pub(crate) fn revoke(&self, device: &DeviceId) {
        self.lock().revoked.insert(device.clone());
    }

    /// Whether the chain revokes `device`.
    pub(crate) fn is_revoked(&self, device: &DeviceId) -> bool {
        self.lock().revoked.contains(device)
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

    /// The master password the account's current password envelope opens
    /// with, if a device of this server wrote a new envelope.
    pub(crate) fn password(&self, account: &str) -> Option<String> {
        self.lock().passwords.get(account).cloned()
    }

    /// `PUT /v1/account/envelope`: a new password envelope for `account`.
    pub(crate) fn set_password(&self, account: &str, password: &str) {
        self.lock()
            .passwords
            .insert(account.to_owned(), password.to_owned());
    }

    /// The current kit text and its creation time of `account`, if a
    /// device rotated its keys on this server.
    pub(crate) fn current_kit(&self, account: &str) -> Option<(String, u64)> {
        self.lock()
            .kits
            .get(account)
            .map(|k| (k.current.clone(), k.created_at))
    }

    /// The account a kit belongs to and whether it is the current
    /// generation, among accounts that rotated on this server.
    pub(crate) fn find_kit(&self, kit: &str) -> Option<(String, bool)> {
        let kit = normalise(kit);
        self.lock().kits.iter().find_map(|(account, k)| {
            if normalise(&k.current) == kit {
                Some((account.clone(), true))
            } else {
                k.retired.contains(&kit).then(|| (account.clone(), false))
            }
        })
    }

    /// `PUT /v1/account/rekey`: the account's ASK changes from `old` to
    /// `new` (kit texts); the old kit is retired and the rotation stays
    /// open until its new kit is confirmed. The recovery code is dropped
    /// with it (`spec/protocol.md` §4.4).
    pub(crate) fn rotate(&self, account: &str, old: &str, new: String, now: u64) {
        let mut s = self.lock();
        s.recovery.insert(account.to_owned(), None);
        let revoked = s.revoked.len();
        let k = s.kits.entry(account.to_owned()).or_default();
        k.retired.push(normalise(old));
        k.current = new;
        k.created_at = now;
        k.open = true;
        k.revoked = revoked;
    }

    /// Whether a device was revoked after the latest rotation of `account`
    /// began: it has the keys of that rotation.
    pub(crate) fn revoked_since_rotation(&self, account: &str) -> bool {
        let s = self.lock();
        let before = s.kits.get(account).map_or(0, |k| k.revoked);
        s.revoked.len() > before
    }

    /// How many key rotations `account` has had on this server.
    pub(crate) fn rotations(&self, account: &str) -> usize {
        self.lock().kits.get(account).map_or(0, |k| k.retired.len())
    }

    /// Whether a rotation of `account` waits for its new kit.
    pub(crate) fn rotation_open(&self, account: &str) -> bool {
        self.lock().kits.get(account).is_some_and(|k| k.open)
    }

    /// `rotation_end` after the new kit was confirmed.
    pub(crate) fn close_rotation(&self, account: &str) {
        if let Some(k) = self.lock().kits.get_mut(account) {
            k.open = false;
        }
    }

    /// One identity-login attempt for `account` at `now`. Every attempt
    /// counts, whatever its outcome; more than ten within a minute get
    /// `429` until the minute is over (`spec/api.md` §1.6; the real
    /// server's exponential lock-out up to 15 minutes is not modelled).
    pub(crate) fn identity_attempt(&self, account: &str, now: u64) -> Result<(), ClientError> {
        let mut s = self.lock();
        let entry = s.identity.entry(account.to_owned()).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 60 {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > IDENTITY_PER_MINUTE {
            let left = 60u64.saturating_sub(now.saturating_sub(entry.0)).max(1);
            return Err(ClientError::RateLimited {
                retry_after_secs: u32::try_from(left).unwrap_or(60),
            });
        }
        Ok(())
    }
}
