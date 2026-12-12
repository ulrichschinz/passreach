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
//!   [`FakeClient::fail_next`] to make the next call fail with any error.
//!
//! The same seed always gives the same vault and the same "random" values.
//! Never use the fake for real data: its exports and passkeys are not
//! protected, and its generator is not random.

mod account;
mod autofill;
mod data;
mod events;
mod matching;
mod sample;
mod search;
mod templates;
mod tools;
mod vault;

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::fake::data::ItemRecord;
use crate::fake::events::Hub;
use crate::fake::sample::Rng;
use crate::{
    AccessProof, AccountId, AccountInfo, ApiFuture, Autofill, ClientError, ClientEvent,
    ClientResult, Connection, Device, DeviceId, DevicePlatform, EventStream, GeneratedValue,
    InvalidReason, ItemId, LockReason, LockState, MaybeSend, NotFoundKind, PairingId, PendingSave,
    SecretString, SecurityEvent, SecurityEventKind, Settings, SigilKind, Status, TrustState,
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

/// A pairing started on either side.
#[derive(Clone, Debug)]
pub(crate) struct Pairing {
    pub id: PairingId,
    pub expires_at: u64,
}

/// The whole state of the fake.
#[derive(Debug)]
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
                clipboard_clear_secs: 30,
                equivalent_domains: Vec::new(),
                never_save_hosts: Vec::new(),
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
        }
    }

    /// Sets up an account. `sample` fills the vault with the sample items
    /// and the account's other devices.
    pub fn install_account(&mut self, password: &str, sample_vault: bool) {
        let ids = sample::device_ids(self.seed);
        let this = ids[0].clone();
        let account_id = AccountId::from_bytes(self.rng.bytes());
        self.account = Some(AccountInfo {
            account_id,
            device_id: this.clone(),
            server_url: FakeClient::SERVER_URL.to_owned(),
            server_fingerprint: FakeClient::FINGERPRINT
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        });
        self.password = password.to_owned();
        self.devices = vec![Device {
            id: this,
            name: "Firefox on this computer".to_owned(),
            platform: DevicePlatform::Firefox,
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
            .filter(|r| !r.data.conflicts.is_empty())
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
        self.lock = LockState::Locked;
        self.reprompt_until = 0;
        self.pending_saves.clear();
        self.events.push(ClientEvent::Locked { reason });
    }

    pub fn do_unlock(&mut self) {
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

    /// Checks a proof of presence.
    pub fn verify(&mut self, proof: &AccessProof) -> ClientResult<()> {
        self.check_pause()?;
        let ok = match proof {
            AccessProof::Password(pw) => pw.expose() == self.password,
            AccessProof::Pin(pin) => {
                let Some(stored) = &self.pin else {
                    return Err(ClientError::PinUnavailable);
                };
                pin.expose() == stored
            }
            AccessProof::PlatformKey(a) => {
                let Some((id, prf)) = &self.platform_key else {
                    return Err(ClientError::PlatformKeyUnavailable);
                };
                a.credential_id == *id && a.prf_output.expose() == prf.as_slice()
            }
        };
        if ok {
            self.failed_attempts = 0;
            Ok(())
        } else {
            Err(self.failed_unlock())
        }
    }

    pub fn log(&mut self, kind: SecurityEventKind) {
        let device_id = self.this_device();
        self.security_log.push(SecurityEvent {
            kind,
            time: self.now,
            device_id,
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
#[derive(Debug)]
pub struct FakeClient {
    state: Mutex<State>,
    hub: Hub,
}

impl FakeClient {
    /// The seed of the standard sample vault.
    pub const DEFAULT_SEED: u64 = 0x5EED_2026;
    /// The master password of the sample account.
    pub const PASSWORD: &'static str = "correct horse battery staple";
    /// The PIN [`FakeClient::with_pin`] sets up.
    pub const PIN: &'static str = "246810";
    /// The minimum length of a master password (ADR 0576).
    pub const MIN_PASSWORD_LEN: u32 = 12;
    /// The sample server.
    pub const SERVER_URL: &'static str = "https://vault.home.test";
    /// The sample server's fingerprint as four word groups.
    pub const FINGERPRINT: [&'static str; 4] = [
        "amber-falcon-river",
        "copper-meadow-stone",
        "violet-harbor-ember",
        "quiet-lantern-fjord",
    ];
    /// A valid invitation link.
    pub const INVITE_LINK: &'static str = "https://vault.home.test/invite#fake-valid";
    /// An expired invitation link.
    pub const EXPIRED_INVITE_LINK: &'static str = "https://vault.home.test/invite#fake-expired";
    /// An invitation link that was already used.
    pub const USED_INVITE_LINK: &'static str = "https://vault.home.test/invite#fake-used";
    /// The pairing code an existing device shows (accepted by
    /// [`crate::Onboarding::pair_as_new_device`]).
    pub const PAIRING_CODE: &'static str = "PAIR-4711-0815";
    /// The safety number of every fake pairing.
    pub const SAFETY_NUMBER: &'static str = "31415 92653 58979";
    /// The Account Secret Key of the sample account (emergency kit).
    pub const EMERGENCY_KIT: &'static str = "A1-FAKEKT-7QX2M-4PLR9-WN3DH-K8V6C";

    fn from_state(state: State) -> Self {
        Self {
            state: Mutex::new(state),
            hub: Hub::default(),
        }
    }

    /// A device with the sample account, locked. Unlock with
    /// [`FakeClient::PASSWORD`].
    pub fn new(seed: u64) -> Self {
        let mut s = State::fresh(seed);
        s.install_account(Self::PASSWORD, true);
        Self::from_state(s)
    }

    /// A device without account (onboarding).
    pub fn without_account(seed: u64) -> Self {
        Self::from_state(State::fresh(seed))
    }

    /// Like [`FakeClient::new`], already unlocked.
    pub fn unlocked(seed: u64) -> Self {
        let mut s = State::fresh(seed);
        s.install_account(Self::PASSWORD, true);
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
    fn run<T>(&self, fail: bool, f: impl FnOnce(&mut State) -> ClientResult<T>) -> ClientResult<T> {
        let (result, events) = {
            let mut s = self.lock_state();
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
            Ok(s.status())
        })
    }

    fn unlock_with_pin(&self, pin: SecretString) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_account()?;
            if s.lock == LockState::Unlocked {
                return Ok(s.status());
            }
            let Some(stored) = s.pin.clone() else {
                return Err(ClientError::PinUnavailable);
            };
            if pin.expose() != stored {
                s.pin_failures += 1;
                if s.pin_failures >= MAX_ATTEMPTS {
                    // `08` §10.1: five wrong PINs delete the slot.
                    s.pin = None;
                    s.pin_failures = 0;
                    return Err(ClientError::PinUnavailable);
                }
                return Err(ClientError::WrongPassword {
                    attempts: s.pin_failures,
                });
            }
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
            let Some((id, prf)) = &s.platform_key else {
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
