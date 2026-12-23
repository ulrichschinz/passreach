// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `FakeClient`: a deterministic, in-memory implementation of the whole
//! client API (`05` §2.1, ADR 0576).
//!
//! The UI packages build against it until the real client (C-07) exists,
//! and the contract suite (`tests/contract/`) runs against it. It keeps no
//! data on disk, does no cryptography and talks to no server; everything
//! else behaves as the API documentation says, including the errors.
//!
//! What the fake offers beyond the API, for UI work and tests:
//! - fixed credentials and links ([`FakeClient::PASSWORD`],
//!   [`FakeClient::PIN`], [`FakeClient::INVITE_LINK`], …);
//! - a sample vault of 200 items of every template and field kind, with
//!   tags, favourites, archive, trash, TOTP, passkeys, attachments, password
//!   history, a conflict, pending changes and a damaged item;
//! - switches for every status: [`FakeClient::set_trust`],
//!   [`FakeClient::set_connection`], [`FakeClient::lock_for`],
//!   [`FakeClient::advance`] (clock and idle lock), and
//!   [`FakeClient::fail_next`] to make the next call fail with any error;
//! - a stand-in server ([`FakeServer`], [`FakeClient::set_server`]) for
//!   the server answers the API can show: `SnapshotRequired`, withheld
//!   entries, a restore from backup, dropped session tokens, lost
//!   responses (SCR-03).
//!
//! The same seed always gives the same vault and the same "random" values.
//! Never use the fake for real data: its exports and passkeys are not
//! protected, and its generator is not random.

mod account;
mod autofill;
pub(crate) mod data;
mod events;
pub(crate) use crate::matching;
mod prx;
mod relay;
mod sample;
mod search;
mod server;
mod templates;
mod tools;
mod vault;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use crate::fake::data::ItemRecord;
use crate::fake::events::Hub;
use crate::fake::sample::Rng;
pub use crate::fake::server::{FakeServer, ServerCondition};
use crate::platform::Platform;
use crate::{
    AccessProof, AccountId, AccountInfo, ApiFuture, Autofill, ClientError, ClientEvent,
    ClientResult, Connection, Device, DeviceId, DeviceInfo, DevicePlatform, EventStream,
    GeneratedValue, InvalidReason, ItemId, LockReason, LockState, MaybeSend, NotFoundKind,
    PairingId, PendingSave, SecretString, SecurityEvent, SecurityEventKind, Settings, SigilKind,
    Status, TimeoutAction, TrustState,
};

/// How long "confirm again" opens reprompt items (`07` §1.1).
const REPROMPT_WINDOW: u64 = 300;
/// Items stay this long in the trash, then they are deleted for good.
const TRASH_SECS: u64 = 30 * 86_400;
/// Failed unlocks before a pause.
const MAX_ATTEMPTS: u32 = 5;
/// The pause after too many failed unlocks.
const PAUSE_SECS: u32 = 30;

/// A pending save with the captured password (kept only in memory).
#[derive(Clone, Debug)]
pub(crate) struct Captured {
    pub save: PendingSave,
    pub password: SecretString,
}

/// Which side of a pairing this fake is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairingRole {
    /// Started here with `start_pairing`.
    Existing,
    /// Joined with a link from another fake.
    New,
    /// Joined with [`FakeClient::PAIRING_LINK`]: a simulated existing
    /// device that confirms at once.
    Simulated,
}

/// A pairing started on either side.
#[derive(Clone, Debug)]
pub(crate) struct Pairing {
    pub id: PairingId,
    pub expires_at: u64,
    pub role: PairingRole,
    /// The mailbox key (pairing secret); empty for `Simulated`.
    pub secret: String,
    /// How this device introduced itself (new-device roles).
    pub device: Option<DeviceInfo>,
}

/// A planned import (the file values stay in memory until applied).
#[derive(Clone)]
pub(crate) struct PlannedImport {
    pub id: crate::ImportPlanId,
    pub entries: Vec<(crate::fake::data::ItemData, crate::ImportEntryStatus)>,
}

/// The whole state of the fake. No `Debug`: it holds the master password
/// and every item value.
pub(crate) struct State {
    pub now: u64,
    pub rng: Rng,
    pub seed: u64,
    pub lock: LockState,
    pub account: Option<AccountInfo>,
    pub trust: TrustState,
    pub connection: Connection,
    pub items: BTreeMap<ItemId, ItemRecord>,
    pub password: String,
    pub pin: Option<String>,
    pub pin_failures: u32,
    pub platform_key: Option<(String, Vec<u8>)>,
    pub failed_attempts: u32,
    pub retry_at: u64,
    pub reprompt_until: u64,
    pub last_activity: u64,
    pub pending_saves: Vec<Captured>,
    pub settings: Settings,
    pub devices: Vec<Device>,
    pub generated: Vec<GeneratedValue>,
    pub security_log: Vec<SecurityEvent>,
    pub last_sync: Option<u64>,
    /// Deletions of synced items waiting in the outbox.
    pub outbox_deletes: u32,
    pub pairing: Option<Pairing>,
    pub kit_confirmed: bool,
    pub home_seed: [u8; 32],
    pub fail_next: Option<ClientError>,
    pub events: Vec<ClientEvent>,
    pub confirmations: Vec<autofill::Issued>,
    pub import_plans: Vec<PlannedImport>,
    /// The account's first Account Secret Key (kit text): the fake
    /// server's handle for the account. The current kit can differ after a
    /// rotation (the server keeps it).
    pub account_key: String,
    /// When the first ASK was made.
    pub kit_created_at: u64,
    /// The normalised kit key last shown on this device
    /// ([`crate::Account::emergency_kit`]); a rotation's new kit must be
    /// shown before it can be confirmed.
    pub kit_shown: Option<String>,
    /// PIN and passkey unlock are off until the next password unlock
    /// (`TimeoutAction::LockRequirePassword`).
    pub quick_unlock_suspended: bool,
    /// The server this fake talks to (its own unless shared,
    /// [`FakeClient::with_server`]).
    pub server: FakeServer,
    /// The server's token epoch when this device last authenticated: an
    /// older one means the server dropped the session token.
    pub token_epoch: u64,
    /// A snapshot load left commits between the old and the new head
    /// that this device does not hold (`spec/protocol.md` §6.9).
    pub snapshot_gap: bool,
    /// The account's key rotations this device took part in or caught up
    /// with at its last unlock: fewer than the server's means its device
    /// keys do not open under the current URK (ADR 0125).
    pub urk_epoch: usize,
}

impl State {
    fn fresh(seed: u64) -> Self {
        let mut rng = Rng(seed ^ 0xF4CE_C11E);
        let home_seed = rng.bytes();
        Self {
            now: sample::START,
            rng,
            seed,
            lock: LockState::NoAccount,
            account: None,
            trust: TrustState::Ok,
            connection: Connection::Online,
            items: BTreeMap::new(),
            password: String::new(),
            pin: None,
            pin_failures: 0,
            platform_key: None,
            failed_attempts: 0,
            retry_at: 0,
            reprompt_until: 0,
            last_activity: sample::START,
            pending_saves: Vec::new(),
            settings: Settings {
                lock_timeout_secs: 900,
                timeout_action: TimeoutAction::Lock,
                clipboard_clear_secs: 30,
                equivalent_domains: Vec::new(),
                never_save_hosts: Vec::new(),
                default_match_mode: crate::MatchMode::Host,
                server_urls: Vec::new(),
            },
            devices: Vec::new(),
            generated: Vec::new(),
            security_log: Vec::new(),
            last_sync: None,
            outbox_deletes: 0,
            pairing: None,
            kit_confirmed: false,
            home_seed,
            fail_next: None,
            events: Vec::new(),
            confirmations: Vec::new(),
            import_plans: Vec::new(),
            account_key: String::new(),
            kit_created_at: sample::START,
            kit_shown: None,
            quick_unlock_suspended: false,
            server: FakeServer::new(),
            token_epoch: 0,
            snapshot_gap: false,
            urk_epoch: 0,
        }
    }

    /// Sets up an account with this device as `device`. `sample` fills the
    /// vault with the sample items and the account's other devices.
    pub fn install_account(&mut self, password: &str, sample_vault: bool, device: &DeviceInfo) {
        let ids = sample::device_ids(self.seed);
        let this = ids[0].clone();
        let account_id = AccountId::from_bytes(self.rng.bytes());
        self.account = Some(AccountInfo {
            account_id,
            device_id: this.clone(),
            server_urls: FakeClient::SERVER_URLS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            server_fingerprint: FakeClient::FINGERPRINT
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        });
        self.settings.server_urls = FakeClient::SERVER_URLS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        self.password = password.to_owned();
        self.account_key = FakeClient::EMERGENCY_KIT.to_owned();
        self.kit_created_at = sample::START;
        self.kit_shown = None;
        self.devices = vec![Device {
            id: this,
            name: device.name.trim().to_owned(),
            platform: device.platform,
            last_seen: Some(self.now),
            this_device: true,
            revoked: false,
        }];
        if sample_vault {
            let [_, laptop, phone] = ids;
            self.devices.push(Device {
                id: laptop,
                name: "Laptop (CLI)".to_owned(),
                platform: DevicePlatform::Cli,
                last_seen: Some(self.now - 3 * 3600),
                this_device: false,
                revoked: false,
            });
            self.devices.push(Device {
                id: phone,
                name: "Phone".to_owned(),
                platform: DevicePlatform::Android,
                last_seen: Some(self.now - 9 * 86_400),
                this_device: false,
                revoked: false,
            });
            self.items = sample::vault(self.seed).0;
            self.last_sync = Some(self.now - 600);
            self.settings.equivalent_domains = vec![vec![
                "versand.test".to_owned(),
                "versand-partner.test".to_owned(),
            ]];
            self.settings.never_save_hosts = vec!["intranet.test".to_owned()];
            self.kit_confirmed = true;
        }
        self.lock = LockState::Locked;
    }

    pub fn this_device(&self) -> DeviceId {
        self.account
            .as_ref()
            .map(|a| a.device_id.clone())
            .unwrap_or_else(|| sample::device_ids(self.seed)[0].clone())
    }

    pub fn status(&self) -> Status {
        let unlocked = self.lock == LockState::Unlocked;
        let pending = self.items.values().filter(|r| r.pending).count();
        let conflicts = self
            .items
            .values()
            .filter(|r| !r.data.conflicts.is_empty() && r.data.trashed_at.is_none())
            .count();
        Status {
            lock: self.lock,
            account: if self.lock == LockState::NoAccount {
                None
            } else {
                self.account.clone()
            },
            trust: self.trust,
            connection: self.connection,
            pending_writes: if unlocked {
                count(pending).saturating_add(self.outbox_deletes)
            } else {
                0
            },
            conflicts: if unlocked { count(conflicts) } else { 0 },
        }
    }

    /// Needs an account (any lock state).
    pub fn need_account(&self) -> ClientResult<()> {
        match self.lock {
            LockState::NoAccount => Err(ClientError::NoAccount),
            _ => Ok(()),
        }
    }

    /// Needs no account.
    pub fn need_no_account(&self) -> ClientResult<()> {
        match self.lock {
            LockState::NoAccount => Ok(()),
            _ => Err(ClientError::AccountExists),
        }
    }

    /// Needs an unlocked vault; locks first if the idle time ran out.
    pub fn need_unlocked(&mut self) -> ClientResult<()> {
        self.check_idle();
        match self.lock {
            LockState::NoAccount => Err(ClientError::NoAccount),
            LockState::Locked => Err(ClientError::Locked),
            LockState::Unlocked => {
                self.last_activity = self.now;
                Ok(())
            }
        }
    }

    pub fn check_idle(&mut self) {
        if self.lock == LockState::Unlocked
            && self.now.saturating_sub(self.last_activity)
                >= u64::from(self.settings.lock_timeout_secs)
        {
            self.do_lock(LockReason::Idle);
            if self.settings.timeout_action == TimeoutAction::LockRequirePassword {
                self.quick_unlock_suspended = true;
            }
        }
    }

    /// Deletes items that have been in the trash for 30 days.
    pub fn purge_trash(&mut self) {
        let now = self.now;
        let old: Vec<ItemId> = self
            .items
            .values()
            .filter(|r| {
                r.data
                    .trashed_at
                    .is_some_and(|t| now.saturating_sub(t) >= TRASH_SECS)
            })
            .map(|r| r.id.clone())
            .collect();
        if !old.is_empty() {
            for id in &old {
                self.items.remove(id);
            }
            self.outbox_deletes = self.outbox_deletes.saturating_add(count(old.len()));
            self.items_changed(old);
        }
    }

    pub fn do_lock(&mut self, reason: LockReason) {
        if self.lock != LockState::Unlocked {
            return;
        }
        // An open pairing does not survive the lock of the existing device.
        if let Some(p) = self.pairing.take_if(|p| p.role == PairingRole::Existing) {
            relay::drop_mailbox(&p.secret);
        }
        self.lock = LockState::Locked;
        self.reprompt_until = 0;
        self.pending_saves.clear();
        self.confirmations.clear();
        self.import_plans.clear();
        self.events.push(ClientEvent::Locked { reason });
    }

    pub fn do_unlock(&mut self) {
        self.urk_epoch = self.server.rotations(&server::normalise(&self.account_key));
        self.lock = LockState::Unlocked;
        self.failed_attempts = 0;
        self.pin_failures = 0;
        self.last_activity = self.now;
    }

    /// Records a failed unlock and returns the error to report.
    pub fn failed_unlock(&mut self) -> ClientError {
        self.failed_attempts += 1;
        if self.failed_attempts >= MAX_ATTEMPTS {
            self.retry_at = self.now + u64::from(PAUSE_SECS);
            ClientError::TooManyAttempts {
                retry_after_secs: PAUSE_SECS,
            }
        } else {
            ClientError::WrongPassword {
                attempts: self.failed_attempts,
            }
        }
    }

    /// Refuses while the pause after too many attempts runs.
    pub fn check_pause(&self) -> ClientResult<()> {
        if self.now < self.retry_at {
            let left = u32::try_from(self.retry_at - self.now).unwrap_or(PAUSE_SECS);
            return Err(ClientError::TooManyAttempts {
                retry_after_secs: left,
            });
        }
        Ok(())
    }

    pub fn item(&self, id: &ItemId) -> ClientResult<&ItemRecord> {
        self.items
            .get(id)
            .ok_or(ClientError::not_found(NotFoundKind::Item))
    }

    pub fn item_mut(&mut self, id: &ItemId) -> ClientResult<&mut ItemRecord> {
        self.items
            .get_mut(id)
            .ok_or(ClientError::not_found(NotFoundKind::Item))
    }

    /// `RepromptRequired` unless the item has no reprompt or the window is
    /// open.
    pub fn check_reprompt(&self, id: &ItemId) -> ClientResult<()> {
        if self.item(id)?.data.reprompt && self.now >= self.reprompt_until {
            return Err(ClientError::RepromptRequired);
        }
        Ok(())
    }

    /// The same for a change that would take the protection away: "ask
    /// again" switched off, or a hidden field shown in the clear (ADR 0714).
    pub fn check_loosened(&self, id: &ItemId, new: &data::ItemData) -> ClientResult<()> {
        let cur = &self.item(id)?.data;
        let shows = new
            .fields
            .iter()
            .any(|f| !f.sensitive && cur.fields.iter().any(|c| c.id == f.id && c.sensitive));
        if shows || !new.reprompt {
            self.check_reprompt(id)?;
        }
        Ok(())
    }

    /// Checks a PIN against the PIN slot (`08` §10.1): a wrong PIN counts
    /// toward the slot, never toward the password pause; the fifth deletes
    /// the slot.
    pub fn check_pin(&mut self, pin: &str) -> ClientResult<()> {
        let Some(stored) = &self.pin else {
            return Err(ClientError::PinUnavailable);
        };
        if pin == stored {
            self.pin_failures = 0;
            return Ok(());
        }
        self.pin_failures += 1;
        if self.pin_failures >= MAX_ATTEMPTS {
            self.pin = None;
            self.pin_failures = 0;
            return Err(ClientError::PinUnavailable);
        }
        Err(ClientError::WrongPin {
            remaining: MAX_ATTEMPTS - self.pin_failures,
        })
    }

    /// Checks a proof of presence.
    pub fn verify(&mut self, proof: &AccessProof) -> ClientResult<()> {
        match proof {
            AccessProof::Password(pw) => {
                self.check_pause()?;
                if pw.expose() != self.password {
                    return Err(self.failed_unlock());
                }
                self.failed_attempts = 0;
                Ok(())
            }
            AccessProof::Pin(pin) => self.check_pin(pin.expose()),
            AccessProof::PlatformKey(a) => {
                let Some((id, prf)) = &self.platform_key else {
                    return Err(ClientError::PlatformKeyUnavailable);
                };
                if a.credential_id == *id && a.prf_output.expose() == prf.as_slice() {
                    Ok(())
                } else {
                    Err(ClientError::PlatformKeyUnavailable)
                }
            }
        }
    }

    /// Checks a proof that must be the master password: calls that hand
    /// out or replace a G3 secret (`docs/02`: master password, ASK,
    /// recovery code) or change the account's keys. A PIN or passkey only
    /// guards access at the running browser (`08` §10.1), so it is refused
    /// before it is checked, and the refusal counts toward no limit
    /// (ADR 0572).
    pub fn verify_password(&mut self, proof: &AccessProof) -> ClientResult<()> {
        match proof {
            AccessProof::Password(_) => self.verify(proof),
            AccessProof::Pin(_) | AccessProof::PlatformKey(_) => Err(ClientError::invalid(
                "proof",
                crate::InvalidReason::NotAllowed,
            )),
        }
    }

    pub fn log(&mut self, kind: SecurityEventKind) {
        self.log_item(kind, None);
    }

    pub fn log_item(&mut self, kind: SecurityEventKind, item_id: Option<ItemId>) {
        let device_id = self.this_device();
        self.security_log.push(SecurityEvent {
            kind,
            time: self.now,
            device_id,
            item_id,
        });
    }

    pub fn items_changed(&mut self, ids: Vec<ItemId>) {
        self.events
            .push(ClientEvent::ItemsChanged { item_ids: ids });
    }
}

/// Saturating `usize` to `u32`.
pub(crate) fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A deterministic in-memory client with a sample vault (ADR 0576).
pub struct FakeClient {
    state: Mutex<State>,
    hub: Hub,
    clock: Option<Arc<dyn Platform>>,
}

impl core::fmt::Debug for FakeClient {
    /// Only the status: the state holds the master password and item values.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = self.lock_state();
        f.debug_struct("FakeClient")
            .field("lock", &s.lock)
            .field("items", &s.items.len())
            .finish_non_exhaustive()
    }
}

impl FakeClient {
    /// The seed of the standard sample vault.
    pub const DEFAULT_SEED: u64 = 0x5EED_2026;
    /// The master password of the sample account.
    pub const PASSWORD: &'static str = "correct horse battery staple";
    /// The PIN [`FakeClient::with_pin`] sets up.
    pub const PIN: &'static str = "24681357";
    /// The minimum length of a master password (ADR 0576).
    pub const MIN_PASSWORD_LEN: u32 = 12;
    /// The sample server's endpoints, in order (failover).
    pub const SERVER_URLS: [&'static str; 2] = [
        "https://vault.home.test",
        "https://vault-standby.home.test:8443",
    ];
    /// The sample server's first endpoint.
    pub const SERVER_URL: &'static str = Self::SERVER_URLS[0];
    /// The Genesis hash of the sample account chain (hex).
    pub const GENESIS_HASH: &'static str =
        "fa4efa4efa4efa4efa4efa4efa4efa4efa4efa4efa4efa4efa4efa4efa4efa4e";
    /// The sample account's recovery code.
    pub const RECOVERY_CODE: &'static str = "FAKE1-RECOV-ERYCO-DEAAA-BBBBB-CCCCC";
    /// The sample server's fingerprint as four word groups.
    pub const FINGERPRINT: [&'static str; 4] = [
        "amber-falcon-river",
        "copper-meadow-stone",
        "violet-harbor-ember",
        "quiet-lantern-fjord",
    ];
    /// The sample server's id (`server_id`, the fingerprint in links,
    /// ADR 0104), Base32.
    pub const SERVER_ID: &'static str = "FA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4A";
    /// A valid invitation link (`spec/protocol.md` §9.3).
    pub const INVITE_LINK: &'static str = "passreach:invite?u=https%3A%2F%2Fvault.home.test,https%3A%2F%2Fvault-standby.home.test%3A8443&f=FA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4A&t=FAKEINVITEVALIDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    /// A well-formed invitation link the server reports as expired
    /// (`InviteInvalid` from `create_account`).
    pub const EXPIRED_INVITE_LINK: &'static str = "passreach:invite?u=https%3A%2F%2Fvault.home.test,https%3A%2F%2Fvault-standby.home.test%3A8443&f=FA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4A&t=FAKEINVITEEXPIREDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    /// A well-formed invitation link that was already used (`InviteUsed`
    /// from `create_account`).
    pub const USED_INVITE_LINK: &'static str = "passreach:invite?u=https%3A%2F%2Fvault.home.test,https%3A%2F%2Fvault-standby.home.test%3A8443&f=FA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4A&t=FAKEINVITEUSEDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    /// A pairing link of a simulated existing device of the sample account
    /// that confirms at once (accepted by
    /// [`crate::Onboarding::pair_as_new_device`]). Links from
    /// [`crate::Devices::start_pairing`] of another fake pair the two
    /// fakes instead.
    pub const PAIRING_LINK: &'static str = "passreach:pair?u=https%3A%2F%2Fvault.home.test&f=FA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4EFA4A&a=fa4e&g=fa4e&s=FAKEPAIRINGSECRETSIMULATEDDEVICE";
    /// The safety number of a pairing with [`FakeClient::PAIRING_LINK`].
    pub const SAFETY_NUMBER: &'static str = "amber birch cloud dune ember fern";
    /// The Account Secret Key of the sample account (emergency kit).
    pub const EMERGENCY_KIT: &'static str =
        "FAKE-KIT2-ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567-ABCD-EFGH-IJKQ";

    /// How the fake's own device introduces itself in the sample account.
    pub fn this_device_info() -> DeviceInfo {
        DeviceInfo {
            name: "Firefox on this computer".to_owned(),
            platform: DevicePlatform::Firefox,
        }
    }

    fn from_state(state: State) -> Self {
        Self {
            state: Mutex::new(state),
            hub: Hub::default(),
            clock: None,
        }
    }

    /// The fake's clock at start: 2026-12-12T00:00:00Z.
    pub const START: u64 = sample::START;

    /// Takes the time from `platform` (builder style), as the real client
    /// takes it from its injected [`Platform::now`]: several fakes on one
    /// clock age together (the contract fixture's `advance`). The clock
    /// only moves forward; [`FakeClient::advance`] still moves this fake
    /// alone.
    pub fn with_clock(mut self, platform: Arc<dyn Platform>) -> Self {
        self.clock = Some(platform);
        self
    }

    /// Talks to `server` (builder style), so several fakes share one
    /// server: invitations they consume, devices they enrol and the
    /// [`ServerCondition`] it is in (the contract fixture's `server`).
    pub fn with_server(self, server: FakeServer) -> Self {
        {
            let mut s = self.lock_state();
            s.token_epoch = server.authenticate();
            s.server = server;
        }
        self
    }

    /// Switches what this fake's server does from now on (shared with the
    /// fakes built on the same [`FakeServer`]).
    pub fn set_server(&self, condition: ServerCondition) {
        let server = self.lock_state().server.clone();
        server.set(condition);
    }

    /// A device with the sample account, locked. Unlock with
    /// [`FakeClient::PASSWORD`].
    pub fn new(seed: u64) -> Self {
        let mut s = State::fresh(seed);
        s.install_account(Self::PASSWORD, true, &Self::this_device_info());
        Self::from_state(s)
    }

    /// A device without account (onboarding).
    pub fn without_account(seed: u64) -> Self {
        Self::from_state(State::fresh(seed))
    }

    /// Like [`FakeClient::new`], already unlocked.
    pub fn unlocked(seed: u64) -> Self {
        let mut s = State::fresh(seed);
        s.install_account(Self::PASSWORD, true, &Self::this_device_info());
        s.do_unlock();
        Self::from_state(s)
    }

    /// Sets up PIN unlock with [`FakeClient::PIN`] (builder style).
    pub fn with_pin(self) -> Self {
        self.lock_state().pin = Some(Self::PIN.to_owned());
        self
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `f` on the state, then publishes the events it queued and a
    /// `StatusChanged` if the status differs afterwards.
    pub(crate) fn run<T>(
        &self,
        fail: bool,
        f: impl FnOnce(&mut State) -> ClientResult<T>,
    ) -> ClientResult<T> {
        let (result, events) = {
            let mut s = self.lock_state();
            if let Some(clock) = &self.clock {
                let now = clock.now();
                if now > s.now {
                    s.now = now;
                }
            }
            let before = s.status();
            let result = match s.fail_next.take().filter(|_| fail) {
                Some(err) => Err(err),
                None => f(&mut s),
            };
            s.check_idle();
            s.purge_trash();
            let after = s.status();
            let mut events = std::mem::take(&mut s.events);
            if after != before {
                events.push(ClientEvent::StatusChanged { status: after });
            }
            (result, events)
        };
        self.hub.publish(events);
        result
    }

    /// An API call: honours [`FakeClient::fail_next`] and returns a ready
    /// future.
    pub(crate) fn op<T: MaybeSend + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> ClientResult<T>,
    ) -> ApiFuture<'_, T> {
        let result = self.run(true, f);
        Box::pin(core::future::ready(result))
    }

    fn hub_handle(&self) -> events::HubHandle {
        self.hub.handle()
    }

    fn lock_state_status(&self) -> Status {
        self.lock_state().status()
    }

    /// The items that hold `password`, like the real client's method of the
    /// same name (the reuse warning, `spec/protocol.md` §13).
    pub fn items_with_password(&self, password: &str) -> ClientResult<Vec<crate::ItemSummary>> {
        self.run(false, |s| {
            s.need_unlocked()?;
            Ok(s.items
                .values()
                .filter(|r| !password.is_empty() && r.data.trashed_at.is_none())
                .filter(|r| {
                    r.data
                        .fields
                        .iter()
                        .any(|f| f.kind == crate::FieldKind::Password && f.value == password)
                })
                .map(|r| r.summary())
                .collect())
        })
    }

    /// The fake's clock, seconds since 1970.
    pub fn now(&self) -> u64 {
        self.lock_state().now
    }

    /// Moves the clock forward; an unlocked vault locks once the idle time
    /// (settings) runs out, pending saves and pairings expire.
    pub fn advance(&self, secs: u64) {
        let _ = self.run(false, |s| {
            s.now = s.now.saturating_add(secs);
            Ok(())
        });
    }

    /// Sets the trust state (`ServerUntrusted`, `ServerBehind`, …).
    pub fn set_trust(&self, trust: TrustState) {
        let _ = self.run(false, |s| {
            s.trust = trust;
            Ok(())
        });
    }

    /// Sets the connection state.
    pub fn set_connection(&self, connection: Connection) {
        let _ = self.run(false, |s| {
            s.connection = connection;
            Ok(())
        });
    }

    /// Locks as the system or the idle timer would.
    pub fn lock_for(&self, reason: LockReason) {
        let _ = self.run(false, |s| {
            s.do_lock(reason);
            Ok(())
        });
    }

    /// Makes the next asynchronous API call fail with `error`.
    pub fn fail_next(&self, error: ClientError) {
        self.lock_state().fail_next = Some(error);
    }

    /// Plays the new device of a pairing started on this fake, so the
    /// existing-device screens can be shown with one fake: the new device
    /// "Phone (new)" answers at once.
    pub fn simulate_new_device(&self, id: &PairingId) {
        let _ = self.run(false, |s| account::simulate_hello(s, id));
    }

    /// Plays someone else who holds the pairing `link`: stores a decision
    /// on the safety number in its mailbox, as a raw
    /// `PUT /v1/pairing/{id}/confirm` with a valid MAC would (ADR 0124).
    /// The contract suite uses it for `AlreadySet` on the new device's
    /// own decision. Errors as the server's: `InvalidInput` for a link
    /// that is not a pairing link, `PairingExpired` for an unknown
    /// mailbox, `InvalidState` before a hello, `PairingAlreadyAnswered`
    /// for a different stored decision. The mailbox's expiry is not
    /// checked here (the hook has no clock).
    pub fn foreign_pairing_decision(link: &str, accept: bool) -> ClientResult<()> {
        let secret = relay::secret_of(link).ok_or(ClientError::invalid(
            "link",
            crate::InvalidReason::Malformed,
        ))?;
        relay::decide(&secret, accept, 0)
    }

    /// The sample vault of `seed` as neutral JSON, the content of
    /// `tests/contract/sample-vault.json` for [`FakeClient::DEFAULT_SEED`]
    /// (ADR 0579): a real client's test fixture imports it.
    pub fn sample_vault_json(seed: u64) -> String {
        sample::neutral_json(seed)
    }

    /// Prepares the state a contract test needs (`tests/contract`
    /// fixture hooks).
    pub fn seed(&self, scenario: Scenario) {
        let _ = self.run(false, |s| {
            sample::seed(s, scenario);
            Ok(())
        });
    }
}

/// States the contract suite asks a fixture to prepare (see
/// [`FakeClient::seed`]). Each names one item of the sample vault by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// The item `Mail` gets a conflict entry on its password.
    Conflict,
    /// The item `Mail` gets a local change not yet pushed.
    PendingWrite,
    /// The item `Notizen` is damaged (its latest record does not open).
    Damaged,
    /// The item `Shop` gets a weak password reused by `Bank`.
    HealthFindings,
    /// The item `Alt` lies in the trash since 29 days and 23 hours.
    TrashNearlyExpired,
    /// A new item without any readable version.
    Unreadable,
}

impl crate::Client for FakeClient {
    fn status(&self) -> Status {
        let _ = self.run(false, |_| Ok(()));
        self.lock_state().status()
    }

    fn events(&self) -> Box<dyn EventStream> {
        Box::new(self.hub.subscribe())
    }

    fn unlock_with_password(&self, password: SecretString) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_account()?;
            s.check_pause()?;
            if s.lock == LockState::Unlocked {
                return Ok(s.status());
            }
            if password.expose() != s.password {
                return Err(s.failed_unlock());
            }
            s.do_unlock();
            s.quick_unlock_suspended = false;
            Ok(s.status())
        })
    }

    fn unlock_with_pin(&self, pin: SecretString) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_account()?;
            if s.lock == LockState::Unlocked {
                return Ok(s.status());
            }
            if s.quick_unlock_suspended {
                return Err(ClientError::PinUnavailable);
            }
            // `08` §10.1: five wrong PINs delete the slot.
            s.check_pin(pin.expose())?;
            s.do_unlock();
            Ok(s.status())
        })
    }

    fn unlock_with_platform_key(
        &self,
        assertion: crate::PlatformKeyAssertion,
    ) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_account()?;
            if s.lock == LockState::Unlocked {
                return Ok(s.status());
            }
            let Some((id, prf)) = s
                .platform_key
                .as_ref()
                .filter(|_| !s.quick_unlock_suspended)
            else {
                return Err(ClientError::PlatformKeyUnavailable);
            };
            if assertion.credential_id != *id || assertion.prf_output.expose() != prf.as_slice() {
                return Err(ClientError::PlatformKeyUnavailable);
            }
            s.do_unlock();
            Ok(s.status())
        })
    }

    fn lock(&self) -> ApiFuture<'_, Status> {
        self.op(|s| {
            s.need_account()?;
            s.do_lock(LockReason::User);
            Ok(s.status())
        })
    }

    fn sigil(&self, kind: SigilKind, key: &str, size: u32) -> ClientResult<String> {
        render_sigil(kind, key, size)
    }

    fn home_seal(&self, size: u32, dark: bool) -> ClientResult<String> {
        let s = self.lock_state();
        s.need_account()?;
        check_size(size)?;
        let theme = if dark {
            pr_sigil::Theme::Night
        } else {
            pr_sigil::Theme::Paper
        };
        Ok(pr_sigil::HomeSeal::from_seed(&s.home_seed).to_svg(size, theme))
    }

    fn onboarding(&self) -> &dyn crate::Onboarding {
        self
    }
    fn account(&self) -> &dyn crate::Account {
        self
    }
    fn vault(&self) -> &dyn crate::Vault {
        self
    }
    fn autofill(&self) -> &dyn Autofill {
        self
    }
    fn pending_save(&self) -> &dyn crate::PendingSaves {
        self
    }
    fn passkeys(&self) -> &dyn crate::Passkeys {
        self
    }
    fn totp(&self) -> &dyn crate::Totp {
        self
    }
    fn sync(&self) -> &dyn crate::SyncApi {
        self
    }
    fn devices(&self) -> &dyn crate::Devices {
        self
    }
    fn sharing(&self) -> &dyn crate::Sharing {
        self
    }
    fn transfer(&self) -> &dyn crate::Transfer {
        self
    }
    fn generator(&self) -> &dyn crate::Generator {
        self
    }
    fn diagnostics(&self) -> &dyn crate::Diagnostics {
        self
    }
    fn health(&self) -> &dyn crate::Health {
        self
    }
    fn conflicts(&self) -> &dyn crate::Conflicts {
        self
    }
    fn templates(&self) -> &dyn crate::Templates {
        self
    }
    fn settings(&self) -> &dyn crate::SettingsApi {
        self
    }
}

fn check_size(size: u32) -> ClientResult<()> {
    if (8..=2048).contains(&size) {
        Ok(())
    } else {
        Err(ClientError::invalid("size", InvalidReason::OutOfRange))
    }
}

/// The sigil SVG; the same rules hold for the real client.
fn render_sigil(kind: SigilKind, key: &str, size: u32) -> ClientResult<String> {
    check_size(size)?;
    let bad = |_| ClientError::invalid("key", InvalidReason::Malformed);
    let sigil = match kind {
        SigilKind::Web => {
            let host = key.trim().trim_end_matches('.').to_ascii_lowercase();
            let domain = matching::registrable_domain(&host).unwrap_or(host);
            pr_sigil::Sigil::for_website(&domain).map_err(bad)?
        }
        SigilKind::App => pr_sigil::Sigil::for_app(key).map_err(bad)?,
        SigilKind::Item => pr_sigil::Sigil::for_item(&ItemId::parse(key)?.to_bytes()),
        SigilKind::Brand => pr_sigil::Sigil::brand(),
    };
    Ok(sigil.to_svg(size))
}
