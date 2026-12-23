// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Onboarding`, `Account`, `SyncApi`, `Devices` and `Sharing` of the fake.

use crate::fake::data::ItemData;
use crate::fake::sample::Rng;
use crate::fake::server::{EnrollAnswer, Enrolled, normalise, unique};
use crate::fake::{
    FakeClient, Pairing, PairingRole, REPROMPT_WINDOW, ServerCondition, State, count, prx, relay,
};
use crate::{
    AccessProof, Account, AccountId, AddedBy, ApiFuture, ClientError, ClientEvent, ClientResult,
    Contact, Device, DeviceId, DeviceInfo, DevicePlatform, Devices, EmergencyKit, ExportFile,
    InvalidReason, InviteInfo, ItemSummary, LockState, NewDevice, NotFoundKind, Onboarding, Origin,
    PairingId, PairingOffer, PairingPeer, PairingSession, PairingStatus, PlatformKeyAssertion,
    ReanchorOutcome, ReanchorPreview, RevokeOutcome, RotationProgress, SecretBytes, SecretString,
    SecurityEvent, SecurityEventKind, Sharing, Status, StayChoice, StayDevice, StayDoubt,
    StayPreview, SyncApi, SyncPhase, SyncReport, SyncState, TrustState, UnlockMethods,
    UntrustedReason, VaultId, VaultInfo, VaultKind, WasUnlocked,
};

/// Pairing sessions expire after 10 minutes (`spec/protocol.md` §9.1).
const PAIRING_TTL: u64 = 600;
/// `SnapshotRequired` within this time after the last pull that reached
/// the server head is a violation (`spec/protocol.md` §6.7).
const SNAPSHOT_MIN_AGE: u64 = 89 * 86_400;

fn server_urls() -> Vec<String> {
    FakeClient::SERVER_URLS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn fingerprint() -> Vec<String> {
    FakeClient::FINGERPRINT
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// The server URLs as link parameter: comma-separated, percent-encoded.
fn urls_param(urls: &[String]) -> String {
    urls.join(",").replace(':', "%3A").replace('/', "%2F")
}

/// The kit link (`spec/protocol.md` §9.3) of an account.
fn kit_link(account: &AccountId, key: &str) -> String {
    format!(
        "passreach:kit?u={}&f={}&a={}&g={}&k={}",
        urls_param(&server_urls()),
        FakeClient::SERVER_ID,
        account.as_str(),
        FakeClient::GENESIS_HASH,
        key.replace('-', "")
    )
}

/// The key of a kit given as key text (with or without dashes, any case)
/// or as kit link, normalised.
fn kit_key(kit: &str) -> String {
    let key = kit
        .trim()
        .strip_prefix("passreach:kit?")
        .and_then(|q| q.split('&').find_map(|p| p.strip_prefix("k=")))
        .unwrap_or(kit.trim());
    normalise(key)
}

/// The server's handle for the sample account: its first kit key.
fn sample_account() -> String {
    normalise(FakeClient::EMERGENCY_KIT)
}

/// The server's handle for this device's account: the account's first kit
/// key, normalised (a stand-in for the `account_id` the kit carries).
fn account_of(s: &State) -> String {
    normalise(&s.account_key)
}

/// The current kit of this device's account (text form) and when its ASK
/// was made: the account's first kit until a rotation replaced it.
fn current_kit(s: &State) -> (String, u64) {
    s.server
        .current_kit(&account_of(s))
        .unwrap_or_else(|| (s.account_key.clone(), s.kit_created_at))
}

/// The account a kit belongs to and whether it is the current generation
/// (`spec/protocol.md` §8.1: every rotation makes a new ASK, and a kit of
/// an older one no longer opens the account). `None`: no account known
/// here.
fn resolve_kit(s: &State, kit: &str) -> Option<(String, bool)> {
    let key = kit_key(kit);
    if let Some(found) = s.server.find_kit(&key) {
        return Some(found);
    }
    let own = (s.lock != LockState::NoAccount).then(|| account_of(s));
    (key == sample_account() || Some(&key) == own.as_ref()).then_some((key, true))
}

/// The recovery code the server holds as valid for `account`
/// (`spec/protocol.md` §4.4): shared by every device of that server, so a
/// code removed, replaced or rotated out on one device no longer opens the
/// account on any other. The sample account starts with
/// [`FakeClient::RECOVERY_CODE`]; a new account starts without one.
fn valid_recovery_code(s: &State, account: &str) -> Option<String> {
    s.server.recovery_code(account).unwrap_or_else(|| {
        (account == sample_account()).then(|| FakeClient::RECOVERY_CODE.to_owned())
    })
}

/// The master password the account's password envelope on the server
/// opens with (`spec/protocol.md` §4.4): what a kit login on a new device
/// must give. The sample account starts with [`FakeClient::PASSWORD`].
fn envelope_password(s: &State, account: &str) -> String {
    s.server
        .password(account)
        .unwrap_or_else(|| FakeClient::PASSWORD.to_owned())
}

/// A new password envelope for this device's account, here and on the
/// server (`PUT /v1/account/envelope`).
fn set_password(s: &mut State, password: &str) {
    s.password = password.to_owned();
    s.server.set_password(&account_of(s), password);
}

/// Records on the server the recovery code now valid for this device's
/// account (`None`: `recovery_revoke`).
fn set_recovery_code(s: &State, code: Option<String>) {
    s.server.set_recovery_code(&account_of(s), code);
}

/// Whether `text` is 52 Base32 characters (32 bytes, ADR 0104).
fn is_base32_32(text: &str) -> bool {
    text.len() == 52
        && text
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}

/// What a well-formed invitation link holds.
struct Invite {
    info: InviteInfo,
    token: String,
}

/// Parses `passreach:invite?u=<urls>&f=<server_id>&t=<invite_token>`
/// (`spec/protocol.md` §9.3, parameters in this order). Sends nothing.
fn parse_invite(link: &str) -> ClientResult<Invite> {
    let bad = || ClientError::InviteInvalid;
    let query = link
        .trim()
        .strip_prefix("passreach:invite?")
        .ok_or_else(bad)?;
    let params: Vec<(&str, &str)> = query
        .split('&')
        .map(|p| p.split_once('=').ok_or_else(bad))
        .collect::<ClientResult<_>>()?;
    let [("u", urls), ("f", server_id), ("t", token)] = params.as_slice() else {
        return Err(bad());
    };
    let urls: Vec<String> = urls
        .split(',')
        .map(|u| u.replace("%3A", ":").replace("%2F", "/"))
        .collect();
    let url_ok = |u: &String| Origin::parse(u).is_ok_and(|o| o.is_https() && o.to_url() == *u);
    if urls.is_empty() || urls.len() > 8 || !urls.iter().all(url_ok) {
        return Err(bad());
    }
    if !is_base32_32(server_id) || !is_base32_32(token) {
        return Err(bad());
    }
    Ok(Invite {
        info: InviteInfo {
            server_urls: urls,
            fingerprint: fingerprint_of(server_id),
        },
        token: (*token).to_owned(),
    })
}

/// The fingerprint words of a server id: the sample server's, or four
/// deterministic groups for any other.
fn fingerprint_of(server_id: &str) -> Vec<String> {
    if server_id == FakeClient::SERVER_ID {
        return fingerprint();
    }
    let words = relay::safety_number(server_id);
    let words: Vec<&str> = words.split(' ').collect();
    (0..4)
        .map(|i| {
            format!(
                "{}-{}-{}",
                words[i % words.len()],
                words[(i + 2) % words.len()],
                words[(i + 4) % words.len()]
            )
        })
        .collect()
}

/// A random Account Secret Key in kit text form (13 groups of 4).
fn new_kit_key(s: &mut State) -> String {
    // Mixed with a process-wide counter: fakes of one seed share the rng
    // sequence, but two ASKs are never the same.
    let mut rng = Rng(s.rng.next() ^ unique().wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let text = rng.text(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 52);
    text.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

fn check_password(pw: &SecretString) -> ClientResult<()> {
    if pw.expose().chars().count() < FakeClient::MIN_PASSWORD_LEN as usize {
        return Err(ClientError::PasswordTooShort {
            min: FakeClient::MIN_PASSWORD_LEN,
        });
    }
    Ok(())
}

/// PIN rule of `08` §10.1: at least 6 digits, or one word (here, a rule
/// the spec leaves open and the fake invents: at least four letters, no
/// spaces; ADR 0576).
/// `spec/protocol.md` §11.2 (SCR-08): at least 8 digits, or a passphrase
/// of at least 4 words of letters, separated by single spaces or hyphens.
fn check_pin(pin: &str) -> ClientResult<()> {
    let digits = pin.len() >= 8 && pin.bytes().all(|b| b.is_ascii_digit());
    let words: Vec<&str> = pin.split([' ', '-']).collect();
    let passphrase = words.len() >= 4
        && words
            .iter()
            .all(|w| !w.is_empty() && w.chars().all(char::is_alphabetic));
    if digits || passphrase {
        Ok(())
    } else {
        Err(ClientError::invalid("pin", InvalidReason::OutOfRange))
    }
}

fn methods(s: &State) -> UnlockMethods {
    UnlockMethods {
        pin: s.pin.is_some() && !s.quick_unlock_suspended,
        platform_key: s.platform_key.is_some() && !s.quick_unlock_suspended,
    }
}

fn pending_count(s: &State) -> u32 {
    count(s.items.values().filter(|r| r.pending).count()).saturating_add(s.outbox_deletes)
}

/// Fails if the server cannot be used; authenticates again if the server
/// dropped the session token.
pub(crate) fn check_server(s: &mut State) -> ClientResult<()> {
    if s.connection == crate::Connection::Offline {
        return Err(ClientError::Offline);
    }
    match s.trust {
        TrustState::ServerUntrusted { reason } => {
            return Err(ClientError::ServerUntrusted { reason });
        }
        TrustState::ServerIdentityMismatch => {
            return Err(ClientError::ServerIdentityMismatch {
                expected: FakeClient::FINGERPRINT.join(" "),
                received:
                    "stone-river-falcon amber-meadow-copper ember-harbor-violet fjord-lantern-quiet"
                        .into(),
            });
        }
        _ => {}
    }
    authenticated(s)
}

/// A request with the session token. A token the server dropped early
/// gets `401`, or `429` while someone at the same source keeps the failure
/// bucket full. Either way the client, below its own per-device limit,
/// discards the token and authenticates again with its device key, once,
/// before it retries (`spec/api.md` §1.6); neither answer is reported.
/// `auth/challenge` and `auth/device` are limited only per (device,
/// source) pair, so the failure bucket does not reach them.
fn authenticated(s: &mut State) -> ClientResult<()> {
    if let Err(first) = s.server.check_token(s.token_epoch) {
        s.token_epoch = s.server.authenticate();
        s.server.check_token(s.token_epoch).map_err(|_| first)?;
    }
    Ok(())
}

/// Makes the server untrusted for `reason` and returns the error.
fn untrusted(s: &mut State, reason: UntrustedReason) -> ClientError {
    s.trust = TrustState::ServerUntrusted { reason };
    ClientError::ServerUntrusted { reason }
}

/// What a pull meets on the server before the outbox is merged and pushed
/// (`spec/api.md` §1.8, `spec/protocol.md` §6.7, §6.9). `Ok(true)`: wait
/// in Restoring, push nothing.
fn pull(s: &mut State) -> ClientResult<bool> {
    let condition = s.server.condition();
    match condition {
        ServerCondition::WithholdsChainEntries => Err(untrusted(s, UntrustedReason::ChainGap)),
        ServerCondition::WithholdsCommits => Err(untrusted(s, UntrustedReason::CommitGap)),
        ServerCondition::SnapshotRequired | ServerCondition::SnapshotRequiredSameHead => {
            // A client without a recorded last pull counts it as old.
            let recent = s
                .last_sync
                .is_some_and(|t| s.now.saturating_sub(t) < SNAPSHOT_MIN_AGE);
            if recent || condition == ServerCondition::SnapshotRequiredSameHead {
                return Err(untrusted(s, UntrustedReason::SnapshotUnexpected));
            }
            // The snapshot head is above the known head: accepted on
            // trust; the commits in between stay unknown here.
            s.snapshot_gap = true;
            s.server.resolve(condition);
            Ok(false)
        }
        ServerCondition::RestoredIntoSnapshotGap if s.snapshot_gap => {
            s.trust = TrustState::Restoring;
            Ok(true)
        }
        ServerCondition::RestoredBehind | ServerCondition::RestoredIntoSnapshotGap => {
            // The lower head is an ancestor: ServerBehind, shown while
            // the missing commits and entries are uploaded again.
            s.trust = TrustState::ServerBehind;
            let status = s.status();
            s.events.push(ClientEvent::StatusChanged { status });
            s.server.resolve(condition);
            Ok(false)
        }
        _ => Ok(false),
    }
}

/// The bootstrap read of a login (`spec/api.md` §2.4): an empty chain
/// page whose head is above the client's position is a gap; without a
/// position (a new device reads from the Genesis) it is `GenesisMismatch`.
fn bootstrap(s: &mut State, from_genesis: bool) -> ClientResult<()> {
    if s.server.condition() == ServerCondition::WithholdsChainEntries {
        if from_genesis {
            // No account here yet whose trust state could change.
            return Err(ClientError::ServerUntrusted {
                reason: UntrustedReason::GenesisMismatch,
            });
        }
        return Err(untrusted(s, UntrustedReason::ChainGap));
    }
    Ok(())
}

/// The Enroll append of a kit or recovery login (`device_add_recovery`,
/// `spec/api.md` §1.9). After a lost response the repeat gets `401` (the
/// token is spent with the append) or, racing the first, `ChainConflict`;
/// neither is a failure yet: the client reads bootstrap and looks for its
/// own entry. Found: it is enrolled and authenticates with the new device
/// key. Not found: it appends again with the same device keys. Never a
/// second device.
fn enroll(s: &mut State) {
    // A new device has fresh device keys: a fresh `device_id`, also among
    // fakes of one seed.
    let mut id: [u8; 16] = s.rng.bytes();
    for (b, u) in id.iter_mut().zip(unique().to_le_bytes()) {
        *b ^= u;
    }
    let me = DeviceId::from_bytes(id);
    let (name, platform) = s
        .devices
        .iter()
        .find(|d| d.this_device)
        .map(|d| (d.name.clone(), d.platform))
        .unwrap_or_else(|| {
            let d = FakeClient::this_device_info();
            (d.name, d.platform)
        });
    if let Some(a) = s.account.as_mut() {
        a.device_id = me.clone();
    }
    let device = Enrolled {
        account: account_of(s),
        id: me.clone(),
        name,
        platform,
    };
    let token = unique();
    let lost = s.server.take_lost();
    let mut answer = s.server.enroll_append(token, &device, false);
    match lost {
        Some(ServerCondition::LoseNextResponse) => {
            answer = s.server.enroll_append(token, &device, false);
        }
        Some(ServerCondition::RacingRepeat) => {
            answer = s.server.enroll_append(token, &device, true);
        }
        _ => {}
    }
    if answer != EnrollAnswer::Appended && !s.server.has_enrolled(&me) {
        // Not applied: build again on the new head, same device keys.
        s.server.enroll_append(unique(), &device, false);
    }
    // The device list is what the chain holds: the sample account's
    // devices and every Enroll entry, this one marked.
    let now = s.now;
    let mut devices: Vec<Device> = s
        .devices
        .iter()
        .filter(|d| !d.this_device)
        .cloned()
        .collect();
    let first = FakeClient::this_device_info();
    devices.insert(
        0,
        Device {
            id: crate::fake::sample::device_ids(s.seed)[0].clone(),
            name: first.name,
            platform: first.platform,
            last_seen: Some(now - 600),
            this_device: false,
            revoked: false,
        },
    );
    devices.extend(
        s.server
            .enrolled(&account_of(s))
            .into_iter()
            .map(|e| Device {
                this_device: e.id == me,
                id: e.id,
                name: e.name,
                platform: e.platform,
                last_seen: Some(now),
                revoked: false,
            }),
    );
    // A device that enrols again (recovery after a revocation or a missed
    // rotation, ADR 0125) already lists the others: each id once.
    let mut seen = std::collections::BTreeSet::new();
    devices.retain(|d| seen.insert(d.id.clone()));
    s.devices = devices;
}

/// Brings this device's list up to the chain the server holds: Enroll
/// entries another device of the account appended (a kit or recovery
/// login elsewhere) are added, and devices the chain revokes are marked.
/// A real client learns both from the account chain at its next pull.
fn sync_devices(s: &mut State) {
    let entries = s.server.enrolled(&account_of(s));
    for e in entries {
        if !s.devices.iter().any(|d| d.id == e.id) {
            s.devices.push(Device {
                id: e.id,
                name: e.name,
                platform: e.platform,
                last_seen: Some(s.now),
                this_device: false,
                revoked: false,
            });
        }
    }
    for d in &mut s.devices {
        if s.server.is_revoked(&d.id) {
            d.revoked = true;
        }
    }
}

/// The state of the fake's chain a [`StayPreview`] is from: grows with
/// every device added or revoked.
fn devices_seq(s: &State) -> u64 {
    let revoked = s.devices.iter().filter(|d| d.revoked).count();
    u64::from(count(s.devices.len() + revoked))
}

/// The index of a device that may be revoked: another, active one.
fn revocable(s: &State, id: &DeviceId) -> Result<usize, ClientError> {
    let i = s
        .devices
        .iter()
        .position(|d| d.id == *id)
        .ok_or(ClientError::not_found(NotFoundKind::Device))?;
    let d = &s.devices[i];
    if d.this_device {
        return Err(ClientError::invalid("id", InvalidReason::NotAllowed));
    }
    if d.revoked {
        return Err(ClientError::InvalidState {
            reason: "already revoked".into(),
        });
    }
    Ok(i)
}

/// Revokes `removing` and every device that is not in `stay` (SCR-15),
/// after the checks of [`crate::Devices::revoke`].
fn keep_only(
    s: &mut State,
    removing: Option<&DeviceId>,
    stay: &StayChoice,
) -> Result<(), ClientError> {
    if stay.head_seq != devices_seq(s) {
        return Err(ClientError::DevicesChanged);
    }
    let active = |id: &DeviceId| s.devices.iter().any(|d| d.id == *id && !d.revoked);
    let own = s.devices.iter().find(|d| d.this_device).map(|d| &d.id);
    if own.is_none_or(|d| !stay.remaining.contains(d))
        || removing.is_some_and(|r| stay.remaining.contains(r))
        || !stay.remaining.iter().all(active)
    {
        return Err(ClientError::invalid("stay", InvalidReason::NotAllowed));
    }
    let leaving: Vec<DeviceId> = s
        .devices
        .iter()
        .filter(|d| !d.revoked && !stay.remaining.contains(&d.id))
        .map(|d| d.id.clone())
        .collect();
    for id in leaving {
        s.server.revoke(&id);
        s.log(SecurityEventKind::DeviceRevoked);
    }
    sync_devices(s);
    Ok(())
}

/// `PUT /v1/account/rekey` (`spec/protocol.md` §8.1): new URK and a new
/// ASK, so the old emergency kit stops opening the account; the server
/// drops the recovery envelope (§4.4). The rotation stays open until the
/// new kit is confirmed ([`Account::confirm_rotation_kit`]).
fn rotate(s: &mut State) {
    let account = account_of(s);
    let (old, _) = current_kit(s);
    let new = new_kit_key(s);
    s.server.rotate(&account, &old, new, s.now);
    s.urk_epoch = s.server.rotations(&account);
    s.kit_shown = None;
    s.log(SecurityEventKind::KeysRotated);
}

impl Onboarding for FakeClient {
    fn inspect_invite(&self, link: &str) -> ApiFuture<'_, InviteInfo> {
        let link = link.to_owned();
        self.op(move |_| parse_invite(&link).map(|i| i.info))
    }

    fn create_account(
        &self,
        link: &str,
        password: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, EmergencyKit> {
        let link = link.to_owned();
        self.op(move |s| {
            s.need_no_account()?;
            let invite = parse_invite(&link)?;
            device.check()?;
            check_password(&password)?;
            check_server(s)?;
            // The request carries the account id the client generated; the
            // server keeps the request's hash with the invitation, so an
            // identical repeat after a lost response gets the same account
            // (`spec/api.md` §1.9, §2.2).
            let request = unique();
            let account_id = AccountId::from_bytes(s.rng.bytes());
            let mut created = s
                .server
                .create_account(&invite.token, request, &account_id)?;
            if created.is_none() {
                // No answer: repeat the identical request.
                created = s
                    .server
                    .create_account(&invite.token, request, &account_id)?;
            }
            let account_id = created.ok_or_else(|| ClientError::Internal {
                detail: "no answer to the repeated account creation".into(),
            })?;
            s.install_account(password.expose(), false, &device);
            if let Some(a) = s.account.as_mut() {
                a.account_id = account_id;
            }
            s.account_key = new_kit_key(s);
            s.kit_created_at = s.now;
            s.do_unlock();
            s.kit_confirmed = false;
            // Setup shows this kit (`spec/protocol.md` §9.4).
            s.log(SecurityEventKind::EmergencyKitShown);
            let account_id = s
                .account
                .as_ref()
                .map(|a| a.account_id.clone())
                .ok_or(ClientError::NoAccount)?;
            Ok(EmergencyKit {
                link: SecretString::from(kit_link(&account_id, &s.account_key)),
                account_id,
                server_urls: server_urls(),
                server_fingerprint: fingerprint(),
                genesis_hash: FakeClient::GENESIS_HASH.to_owned(),
                secret_key: SecretString::from(s.account_key.clone()),
                created_at: s.now,
            })
        })
    }

    fn confirm_kit_stored(&self) -> ApiFuture<'_, ()> {
        self.op(|s| {
            s.need_account()?;
            s.kit_confirmed = true;
            Ok(())
        })
    }

    fn pair_as_new_device(
        &self,
        link: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, PairingSession> {
        self.op(move |s| {
            s.need_no_account()?;
            device.check()?;
            if link.expose().trim() == FakeClient::PAIRING_LINK {
                let id = PairingId::from_bytes(s.rng.bytes());
                s.pairing = Some(Pairing {
                    id: id.clone(),
                    expires_at: s.now + PAIRING_TTL,
                    role: PairingRole::Simulated,
                    secret: String::new(),
                    device: Some(device),
                });
                return Ok(PairingSession {
                    id,
                    safety_number: FakeClient::SAFETY_NUMBER.to_owned(),
                });
            }
            let secret = relay::secret_of(link.expose())
                .ok_or(ClientError::invalid("link", InvalidReason::Malformed))?;
            let device_id = DeviceId::from_bytes(s.rng.bytes());
            let mut boxes = relay::mailboxes();
            // An unknown mailbox is one that expired or was dropped
            // (`NotFound`/`Expired` from the server).
            let mailbox = boxes.get_mut(&secret).ok_or(ClientError::PairingExpired)?;
            if s.now >= mailbox.expires_at || !matches!(mailbox.answer, relay::Answer::Pending) {
                return Err(ClientError::PairingExpired);
            }
            if mailbox.hello.is_some() {
                // `AlreadySet`: the mailbox takes one answer only.
                return Err(ClientError::PairingAlreadyAnswered);
            }
            mailbox.hello = Some(relay::Hello {
                device_id,
                name: device.name.trim().to_owned(),
                platform: device.platform,
            });
            mailbox.existing.publish(vec![ClientEvent::PairingReady {
                id: mailbox.pairing_id.clone(),
            }]);
            let session = PairingSession {
                id: mailbox.pairing_id.clone(),
                safety_number: mailbox.safety_number.clone(),
            };
            s.pairing = Some(Pairing {
                id: session.id.clone(),
                expires_at: mailbox.expires_at,
                role: PairingRole::New,
                secret,
                device: Some(device),
            });
            Ok(session)
        })
    }

    fn confirm_pairing(&self, id: PairingId, matches: bool) -> ApiFuture<'_, Status> {
        let step = self.run(true, |s| {
            s.need_no_account()?;
            let pairing = match &s.pairing {
                Some(p) if p.id == id && p.role != PairingRole::Existing => p.clone(),
                _ => return Err(ClientError::not_found(NotFoundKind::Pairing)),
            };
            if s.now >= pairing.expires_at {
                s.pairing = None;
                return Err(ClientError::PairingExpired);
            }
            if pairing.role == PairingRole::Simulated {
                s.pairing = None;
                if !matches {
                    return Err(ClientError::PairingMismatch);
                }
                let device = pairing.device.unwrap_or_else(FakeClient::this_device_info);
                s.install_account(FakeClient::PASSWORD, true, &device);
                s.do_unlock();
                s.log(SecurityEventKind::DeviceAdded);
                s.events
                    .push(ClientEvent::PairingCompleted { id: id.clone() });
                return Ok(None);
            }
            // `PUT /v1/pairing/{id}/confirm` (ADR 0124): the decision goes
            // into the mailbox before anything else. `AlreadySet` means
            // someone else holding the link decided first: abort, wait
            // for nothing.
            if let Err(e) = relay::decide(&pairing.secret, matches, s.now) {
                s.pairing = None;
                return Err(e);
            }
            if !matches {
                s.pairing = None;
                return Err(ClientError::PairingMismatch);
            }
            Ok(Some(pairing))
        });
        match step {
            Ok(Some(pairing)) => Box::pin(PairingWait {
                client: self,
                pairing,
            }),
            Ok(None) => Box::pin(core::future::ready(Ok(self.lock_state_status()))),
            Err(e) => Box::pin(core::future::ready(Err(e))),
        }
    }

    fn login_with_emergency_kit(
        &self,
        kit: SecretString,
        password: SecretString,
        device: DeviceInfo,
    ) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_no_account()?;
            device.check()?;
            s.check_pause()?;
            // The fake knows only the sample account's kits.
            let Some((_, current)) =
                resolve_kit(s, kit.expose()).filter(|(a, _)| *a == sample_account())
            else {
                return Err(ClientError::invalid("kit", InvalidReason::Malformed));
            };
            check_server(s)?;
            bootstrap(s, true)?;
            // A kit from before the latest rotation holds an old ASK: the
            // envelopes do not open, exactly as with a wrong password, and
            // the client cannot tell the two apart (`spec/protocol.md`
            // §9.2 "Rollback limit").
            // The envelope the server holds now: after a password change
            // or a recovery login on another device, the new password.
            if !current || password.expose() != envelope_password(s, &sample_account()) {
                return Err(s.failed_unlock());
            }
            s.install_account(password.expose(), true, &device);
            enroll(s);
            s.do_unlock();
            s.log(SecurityEventKind::EmergencyKitUsed);
            Ok(s.status())
        })
    }

    fn login_with_recovery_code(
        &self,
        new_device: Option<NewDevice>,
        code: SecretString,
        new_password: SecretString,
    ) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            let account = match (&new_device, s.lock) {
                (Some(n), LockState::NoAccount) => {
                    n.device.check()?;
                    // The fake knows only the sample account. Any of its
                    // kits names it; the code, not the kit, opens it.
                    resolve_kit(s, n.kit.expose())
                        .map(|(a, _)| a)
                        .filter(|a| *a == sample_account())
                        .ok_or(ClientError::invalid("kit", InvalidReason::Malformed))?
                }
                (None, LockState::NoAccount) => {
                    return Err(ClientError::invalid("kit", InvalidReason::Empty));
                }
                (Some(n), LockState::Locked) => match resolve_kit(s, n.kit.expose()) {
                    Some((a, _)) if a == account_of(s) => a,
                    // A kit of another account on a device of this one.
                    _ => return Err(ClientError::invalid("kit", InvalidReason::NotAllowed)),
                },
                (None, LockState::Locked) => account_of(s),
                (_, LockState::Unlocked) => {
                    return Err(ClientError::InvalidState {
                        reason: "the vault is unlocked; change the password instead".into(),
                    });
                }
            };
            // Local checks come before anything is sent: a short new
            // password is refused whatever the code.
            check_password(&new_password)?;
            check_server(s)?;
            let from_genesis = s.lock == LockState::NoAccount;
            bootstrap(s, from_genesis)?;
            // The code opens the recovery envelope from bootstrap here, or
            // not: a wrong code never reaches the server (`spec/protocol.md`
            // §4.4). The envelope is the one the server holds now.
            if valid_recovery_code(s, &account).as_deref() != Some(code.expose().trim()) {
                return Err(ClientError::BadCredentials);
            }
            match (&new_device, s.lock) {
                (Some(n), LockState::NoAccount) => {
                    // `auth/identity-challenge` and `auth/identity`: they
                    // count toward the account's limit.
                    s.server.identity_attempt(&account, s.now)?;
                    s.install_account(new_password.expose(), true, &n.device);
                    enroll(s);
                }
                _ => {
                    // ADR 0125: an active device whose keys open under the
                    // recovered URK keeps its id and signs in with its own
                    // device key; otherwise it enrols anew and revokes its
                    // old id if that is still active.
                    let old = s.account.as_ref().map(|a| a.device_id.clone());
                    let keeps_id = old.as_ref().is_some_and(|id| !s.server.is_revoked(id))
                        && s.urk_epoch == s.server.rotations(&account);
                    if !keeps_id {
                        s.server.identity_attempt(&account, s.now)?;
                        enroll(s);
                        if let Some(old) = old.filter(|id| !s.server.is_revoked(id)) {
                            s.server.revoke(&old);
                            s.log(SecurityEventKind::DeviceRevoked);
                        }
                        sync_devices(s);
                    }
                }
            }
            // `PUT /v1/account/envelope`: the new password opens the
            // account from now on, also in a kit login elsewhere.
            set_password(s, new_password.expose());
            s.do_unlock();
            s.quick_unlock_suspended = false;
            s.log(SecurityEventKind::RecoveryCodeUsed);
            s.log(SecurityEventKind::PasswordChanged);
            Ok(s.status())
        })
    }
}

/// The new device waiting for the existing device's confirmation and
/// hand-over (`08` §7.1 steps 3–4).
struct PairingWait<'a> {
    client: &'a FakeClient,
    pairing: Pairing,
}

impl core::future::Future for PairingWait<'_> {
    type Output = ClientResult<Status>;

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        use core::task::Poll;
        let now = self.client.run(false, |s| Ok(s.now)).unwrap_or(u64::MAX);
        let answer = {
            let mut boxes = relay::mailboxes();
            let Some(m) = boxes.get_mut(&self.pairing.secret) else {
                return Poll::Ready(Err(ClientError::PairingExpired));
            };
            if now >= m.expires_at {
                boxes.remove(&self.pairing.secret);
                return Poll::Ready(self.client.run(false, |s| {
                    s.pairing = None;
                    Err(ClientError::PairingExpired)
                }));
            }
            match std::mem::replace(&mut m.answer, relay::Answer::Pending) {
                relay::Answer::Pending => {
                    m.waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                other => {
                    boxes.remove(&self.pairing.secret);
                    other
                }
            }
        };
        let id = self.pairing.id.clone();
        let device = self
            .pairing
            .device
            .clone()
            .unwrap_or_else(FakeClient::this_device_info);
        let result = self.client.run(false, move |s| {
            s.pairing = None;
            match answer {
                relay::Answer::Accepted(h) => {
                    join(s, *h, &device);
                    s.events.push(ClientEvent::PairingCompleted { id });
                    Ok(s.status())
                }
                // A rejection on the existing device sends nothing; the
                // real wait ends with the mailbox (ADR 0577).
                _ => Err(ClientError::PairingExpired),
            }
        });
        Poll::Ready(result)
    }
}

/// Installs the account an existing device handed over.
fn join(s: &mut State, h: relay::Handover, device: &DeviceInfo) {
    let this = h
        .devices
        .iter()
        .find(|d| d.this_device)
        .map(|d| d.id.clone());
    s.install_account(&h.password, false, device);
    let mut account = h.account;
    account.device_id = this.unwrap_or_else(|| DeviceId::from_bytes(s.rng.bytes()));
    s.account = Some(account);
    s.items = h.items;
    s.settings = h.settings;
    s.devices = h.devices;
    s.account_key = h.account_key;
    s.kit_created_at = h.kit_created_at;
    s.kit_confirmed = true;
    s.do_unlock();
}

/// The new device's hello for a pairing started on this fake.
pub(crate) fn simulate_hello(s: &mut State, id: &PairingId) -> ClientResult<()> {
    let Some(p) = s
        .pairing
        .clone()
        .filter(|p| &p.id == id && p.role == PairingRole::Existing)
    else {
        return Err(ClientError::not_found(NotFoundKind::Pairing));
    };
    let device_id = DeviceId::from_bytes(s.rng.bytes());
    if let Some(m) = relay::mailboxes().get_mut(&p.secret) {
        m.hello = Some(relay::Hello {
            device_id,
            name: "Phone (new)".to_owned(),
            platform: DevicePlatform::Android,
        });
        // It accepts the safety number at once (ADR 0124).
        m.decision = Some(true);
    }
    s.events.push(ClientEvent::PairingReady { id: id.clone() });
    Ok(())
}

/// The mailbox of a pairing started on this fake, checked for expiry.
fn own_pairing(s: &mut State, id: &PairingId) -> ClientResult<Pairing> {
    let p = match &s.pairing {
        Some(p) if &p.id == id && p.role == PairingRole::Existing => p.clone(),
        _ => return Err(ClientError::not_found(NotFoundKind::Pairing)),
    };
    if s.now >= p.expires_at {
        s.pairing = None;
        relay::mailboxes().remove(&p.secret);
        return Err(ClientError::PairingExpired);
    }
    Ok(p)
}

/// Ends a pairing started here without a hand-over: the new device's
/// wait ends, this device forgets the pairing.
fn abort_pairing(s: &mut State, p: &Pairing) -> ClientError {
    if let Some(m) = relay::mailboxes().get_mut(&p.secret) {
        m.answer = relay::Answer::Rejected;
        if let Some(w) = m.waker.take() {
            w.wake();
        }
    }
    s.pairing = None;
    ClientError::PairingMismatch
}

/// The hand-over after both approvals (`spec/protocol.md` §9.1 step 4):
/// the new device's state goes into the mailbox and the device is added.
fn hand_over(s: &mut State, m: &mut relay::Mailbox, hello: &relay::Hello) -> ClientResult<Device> {
    let device = Device {
        id: hello.device_id.clone(),
        name: hello.name.clone(),
        platform: hello.platform,
        last_seen: Some(s.now),
        this_device: false,
        revoked: false,
    };
    let account = s.account.clone().ok_or(ClientError::NoAccount)?;
    s.devices.push(device.clone());
    let mut devices = s.devices.clone();
    for d in &mut devices {
        d.this_device = d.id == hello.device_id;
    }
    m.answer = relay::Answer::Accepted(Box::new(relay::Handover {
        password: s.password.clone(),
        account,
        items: s.items.clone(),
        settings: s.settings.clone(),
        devices,
        account_key: s.account_key.clone(),
        kit_created_at: s.kit_created_at,
    }));
    if let Some(w) = m.waker.take() {
        w.wake();
    }
    s.pairing = None;
    s.log(SecurityEventKind::DeviceAdded);
    s.events.push(ClientEvent::PairingCompleted {
        id: m.pairing_id.clone(),
    });
    Ok(device)
}

/// The existing device after its approval, waiting for the new device's
/// decision (ADR 0124, `spec/protocol.md` §9.1 step 3).
struct DecisionWait<'a> {
    client: &'a FakeClient,
    pairing: Pairing,
}

impl core::future::Future for DecisionWait<'_> {
    type Output = ClientResult<Device>;

    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        use core::task::Poll;
        let p = self.pairing.clone();
        let waker = cx.waker().clone();
        let result = self.client.run(false, move |s| {
            // Locked meanwhile, or another pairing started: this one is
            // gone.
            if s.pairing.as_ref().map(|q| &q.secret) != Some(&p.secret) {
                return Ok(Some(Err(ClientError::PairingExpired)));
            }
            if s.now >= p.expires_at {
                s.pairing = None;
                relay::drop_mailbox(&p.secret);
                return Ok(Some(Err(ClientError::PairingExpired)));
            }
            let mut boxes = relay::mailboxes();
            let Some(m) = boxes.get_mut(&p.secret) else {
                s.pairing = None;
                return Ok(Some(Err(ClientError::PairingExpired)));
            };
            match (m.decision, m.hello.clone()) {
                (Some(true), Some(hello)) => Ok(Some(hand_over(s, m, &hello))),
                (Some(_), _) => {
                    drop(boxes);
                    Ok(Some(Err(abort_pairing(s, &p))))
                }
                (None, _) => {
                    m.existing_waker = Some(waker);
                    Ok(None)
                }
            }
        });
        match result {
            Ok(Some(done)) => Poll::Ready(done),
            Ok(None) => Poll::Pending,
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl Account for FakeClient {
    fn unlock_methods(&self) -> ApiFuture<'_, UnlockMethods> {
        self.op(|s| {
            s.need_account()?;
            Ok(methods(s))
        })
    }

    fn set_pin(&self, pin: SecretString, proof: AccessProof) -> ApiFuture<'_, UnlockMethods> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify_password(&proof)?;
            check_pin(pin.expose())?;
            s.pin = Some(pin.expose().to_owned());
            s.pin_failures = 0;
            Ok(methods(s))
        })
    }

    fn remove_pin(&self) -> ApiFuture<'_, UnlockMethods> {
        self.op(|s| {
            s.need_unlocked()?;
            s.pin = None;
            Ok(methods(s))
        })
    }

    fn register_platform_key(
        &self,
        assertion: PlatformKeyAssertion,
        proof: AccessProof,
    ) -> ApiFuture<'_, UnlockMethods> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify_password(&proof)?;
            if assertion.credential_id.is_empty() || assertion.prf_output.len() != 32 {
                return Err(ClientError::invalid("assertion", InvalidReason::Malformed));
            }
            s.platform_key = Some((
                assertion.credential_id.clone(),
                assertion.prf_output.expose().to_vec(),
            ));
            Ok(methods(s))
        })
    }

    fn remove_platform_key(&self) -> ApiFuture<'_, UnlockMethods> {
        self.op(|s| {
            s.need_unlocked()?;
            s.platform_key = None;
            Ok(methods(s))
        })
    }

    fn confirm_access(&self, proof: AccessProof) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify(&proof)?;
            s.reprompt_until = s.now + REPROMPT_WINDOW;
            Ok(())
        })
    }

    fn change_password(&self, old: SecretString, new: SecretString) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify(&AccessProof::Password(old))?;
            check_password(&new)?;
            set_password(s, new.expose());
            s.log(SecurityEventKind::PasswordChanged);
            Ok(())
        })
    }

    fn create_recovery_code(&self, proof: AccessProof) -> ApiFuture<'_, SecretString> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify_password(&proof)?;
            check_server(s)?;
            let code: Vec<String> = (0..6)
                .map(|_| s.rng.text(b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789", 5))
                .collect();
            let code = code.join("-");
            set_recovery_code(s, Some(code.clone()));
            s.log(SecurityEventKind::RecoveryCodeCreated);
            Ok(SecretString::from(code))
        })
    }

    fn remove_recovery_code(&self, proof: AccessProof) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify_password(&proof)?;
            check_server(s)?;
            if valid_recovery_code(s, &account_of(s)).is_none() {
                return Err(ClientError::InvalidState {
                    reason: "no recovery code is set up".into(),
                });
            }
            set_recovery_code(s, None);
            s.log(SecurityEventKind::RecoveryCodeRemoved);
            Ok(())
        })
    }

    fn recovery_code_lost(&self) -> ApiFuture<'_, bool> {
        self.op(|s| {
            s.need_account()?;
            Ok(false)
        })
    }

    fn has_recovery_code(&self) -> ApiFuture<'_, bool> {
        self.op(|s| {
            s.need_unlocked()?;
            Ok(valid_recovery_code(s, &account_of(s)).is_some())
        })
    }

    fn rotate_keys(&self, stay: StayChoice, proof: AccessProof) -> ApiFuture<'_, RotationProgress> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify_password(&proof)?;
            check_server(s)?;
            let total = count(s.items.len());
            if s.server.rotation_open(&account_of(s)) {
                // Resumes the open rotation if it keeps exactly the
                // confirmed devices: its new kit still waits for the
                // user's confirmation; no new keys.
                sync_devices(s);
                if stay.head_seq != devices_seq(s) {
                    return Err(ClientError::DevicesChanged);
                }
                if s.devices
                    .iter()
                    .any(|d| d.revoked == stay.remaining.contains(&d.id))
                {
                    return Err(ClientError::InvalidState {
                        reason: "the open key rotation keeps other devices".into(),
                    });
                }
                return Ok(RotationProgress {
                    done: total,
                    total,
                    kit_confirmed: false,
                });
            }
            sync_devices(s);
            keep_only(s, None, &stay)?;
            for done in [0, total / 2, total] {
                s.events.push(ClientEvent::RotationProgress {
                    progress: RotationProgress {
                        done,
                        total,
                        kit_confirmed: false,
                    },
                });
            }
            rotate(s);
            Ok(RotationProgress {
                done: total,
                total,
                kit_confirmed: false,
            })
        })
    }

    fn rotation_state(&self) -> ApiFuture<'_, Option<RotationProgress>> {
        self.op(|s| {
            s.need_unlocked()?;
            let total = count(s.items.len());
            Ok(s.server
                .rotation_open(&account_of(s))
                .then_some(RotationProgress {
                    done: total,
                    total,
                    kit_confirmed: false,
                }))
        })
    }

    fn emergency_kit(&self, proof: AccessProof) -> ApiFuture<'_, EmergencyKit> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify_password(&proof)?;
            let (key, created_at) = current_kit(s);
            s.kit_shown = Some(normalise(&key));
            s.log(SecurityEventKind::EmergencyKitShown);
            let account_id = s
                .account
                .as_ref()
                .map(|a| a.account_id.clone())
                .ok_or(ClientError::NoAccount)?;
            Ok(EmergencyKit {
                link: SecretString::from(kit_link(&account_id, &key)),
                account_id,
                server_urls: server_urls(),
                server_fingerprint: fingerprint(),
                genesis_hash: FakeClient::GENESIS_HASH.to_owned(),
                secret_key: SecretString::from(key),
                created_at,
            })
        })
    }

    fn confirm_rotation_kit(&self) -> ApiFuture<'_, RotationProgress> {
        self.op(|s| {
            s.need_unlocked()?;
            let account = account_of(s);
            if !s.server.rotation_open(&account) {
                return Err(ClientError::InvalidState {
                    reason: "no key rotation waits for its new emergency kit".into(),
                });
            }
            let (key, _) = current_kit(s);
            if s.kit_shown.as_deref() != Some(normalise(&key).as_str()) {
                return Err(ClientError::InvalidState {
                    reason: "the new emergency kit has not been shown on this device".into(),
                });
            }
            check_server(s)?;
            // `rotation_end`; the old ASK may go now (`spec/protocol.md`
            // §8.1).
            s.server.close_rotation(&account);
            let total = count(s.items.len());
            let progress = RotationProgress {
                done: total,
                total,
                kit_confirmed: true,
            };
            s.events.push(ClientEvent::RotationProgress {
                progress: progress.clone(),
            });
            Ok(progress)
        })
    }

    fn security_log(&self) -> ApiFuture<'_, Vec<SecurityEvent>> {
        self.op(|s| {
            s.need_unlocked()?;
            let mut log = s.security_log.clone();
            log.reverse();
            Ok(log)
        })
    }
}

fn restore_phase(s: &mut State) -> Option<crate::RestorePhase> {
    if s.trust != TrustState::Restoring {
        return None;
    }
    sync_devices(s);
    let known = s.devices.iter().filter(|d| !d.revoked);
    Some(crate::RestorePhase {
        head_seq: s.devices.len() as u64,
        backup_at: Some(s.now.saturating_sub(86_400)),
        devices: known
            .map(|d| crate::RestoreDevice {
                device: d.clone(),
                missing: !d.this_device,
            })
            .collect(),
    })
}

impl SyncApi for FakeClient {
    fn now(&self) -> ApiFuture<'_, SyncReport> {
        self.op(|s| {
            s.need_unlocked()?;
            let before = s.trust;
            if before
                == (TrustState::ServerUntrusted {
                    reason: UntrustedReason::SnapshotUnexpected,
                })
            {
                // Checked again at every sync (`spec/protocol.md` §6.7).
                s.trust = TrustState::Ok;
            }
            if let Err(e) = check_server(s) {
                // Nothing was checked again: the warning stays.
                s.trust = before;
                return Err(e);
            }
            if pull(s)? {
                // Restoring: wait for the device that holds the missing
                // commits; local changes stay in the outbox.
                return Ok(SyncReport {
                    pulled: 0,
                    pushed: 0,
                    new_conflicts: 0,
                });
            }
            let pushed = pending_count(s);
            let total = pushed.max(1);
            s.events.push(ClientEvent::SyncProgress {
                phase: SyncPhase::Pull,
                done: 0,
                total,
            });
            s.events.push(ClientEvent::SyncProgress {
                phase: SyncPhase::Merge,
                done: 0,
                total,
            });
            s.events.push(ClientEvent::SyncProgress {
                phase: SyncPhase::Push,
                done: pushed,
                total,
            });
            for r in s.items.values_mut() {
                r.pending = false;
            }
            s.outbox_deletes = 0;
            s.last_sync = Some(s.now);
            if matches!(s.trust, TrustState::ServerBehind | TrustState::Restoring) {
                // Re-upload done, or another device filled the gap.
                s.trust = TrustState::Ok;
            }
            s.events.push(ClientEvent::SyncProgress {
                phase: SyncPhase::Done,
                done: total,
                total,
            });
            Ok(SyncReport {
                pulled: 0,
                pushed,
                new_conflicts: 0,
            })
        })
    }

    fn state(&self) -> ApiFuture<'_, SyncState> {
        self.op(|s| {
            s.need_account()?;
            let status = s.status();
            Ok(SyncState {
                last_ok: s.last_sync,
                pending_writes: status.pending_writes,
                conflicts: status.conflicts,
                server_identity_ok: s.trust != TrustState::ServerIdentityMismatch,
                status,
            })
        })
    }

    fn reanchor_preview(&self) -> ApiFuture<'_, ReanchorPreview> {
        self.op(|s| {
            s.need_unlocked()?;
            Ok(ReanchorPreview {
                local_changes_lost: pending_count(s),
                needed: s.trust != TrustState::Ok,
                block: None,
            })
        })
    }

    fn reanchor(&self, password: SecretString) -> ApiFuture<'_, ReanchorOutcome> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify(&AccessProof::Password(password.clone()))?;
            if s.connection == crate::Connection::Offline {
                return Err(ClientError::Offline);
            }
            let changed: Vec<ItemData> = s
                .items
                .values()
                .filter(|r| r.pending)
                .map(|r| r.data.clone())
                .collect();
            let safety_export = (!changed.is_empty()).then(|| ExportFile {
                file_name: "passreach-local-changes.prx".to_owned(),
                content: SecretBytes::from(prx::seal(&changed, password.expose())),
            });
            // The fake keeps the items; the real client replaces them with
            // the server state after an encrypted export of local changes.
            for r in s.items.values_mut() {
                r.pending = false;
            }
            s.outbox_deletes = 0;
            s.trust = TrustState::Ok;
            s.last_sync = Some(s.now);
            s.log(SecurityEventKind::Reanchored);
            Ok(ReanchorOutcome {
                status: s.status(),
                safety_export,
                carried_over: 0,
            })
        })
    }

    /// The fake's server is in the phase while the trust state is
    /// `Restoring`; no other device has connected then.
    fn restore_phase(&self) -> ApiFuture<'_, Option<crate::RestorePhase>> {
        self.op(|s| {
            s.need_unlocked()?;
            check_server(s)?;
            Ok(restore_phase(s))
        })
    }

    fn finish_restore(&self, head_seq: u64, lost: Vec<DeviceId>) -> ApiFuture<'_, SyncReport> {
        let done = self.op(move |s| {
            s.need_unlocked()?;
            check_server(s)?;
            if let Some(p) = restore_phase(s) {
                let named = |d: &crate::RestoreDevice| !d.missing || lost.contains(&d.device.id);
                if p.head_seq != head_seq || !p.devices.iter().all(named) {
                    return Err(ClientError::DevicesChanged);
                }
                s.trust = TrustState::Ok;
            }
            Ok(())
        });
        Box::pin(async move {
            done.await?;
            SyncApi::now(self).await
        })
    }
}

impl Devices for FakeClient {
    fn list(&self) -> ApiFuture<'_, Vec<Device>> {
        self.op(|s| {
            s.need_unlocked()?;
            sync_devices(s);
            Ok(s.devices.clone())
        })
    }

    fn start_pairing(&self) -> ApiFuture<'_, PairingOffer> {
        let hub = self.hub_handle();
        self.op(move |s| {
            s.need_unlocked()?;
            check_server(s)?;
            let secret = relay::new_secret(s.rng.bytes());
            let id = relay::pairing_id(&secret);
            let expires_at = s.now + PAIRING_TTL;
            if let Some(old) = s.pairing.take() {
                relay::mailboxes().remove(&old.secret);
            }
            s.pairing = Some(Pairing {
                id: id.clone(),
                expires_at,
                role: PairingRole::Existing,
                secret: secret.clone(),
                device: None,
            });
            let account = s.account.clone().ok_or(ClientError::NoAccount)?;
            let link = format!(
                "passreach:pair?u={}&f={}&a={}&g={}&s={secret}",
                urls_param(&account.server_urls),
                FakeClient::SERVER_ID,
                account.account_id.as_str(),
                FakeClient::GENESIS_HASH,
            );
            relay::mailboxes().insert(
                secret.clone(),
                relay::Mailbox {
                    pairing_id: id.clone(),
                    expires_at,
                    safety_number: relay::safety_number(&secret),
                    hello: None,
                    decision: None,
                    answer: relay::Answer::Pending,
                    existing: hub,
                    waker: None,
                    existing_waker: None,
                },
            );
            Ok(PairingOffer {
                id,
                link: SecretString::from(link),
                expires_at,
            })
        })
    }

    fn pairing_status(&self, id: PairingId) -> ApiFuture<'_, PairingStatus> {
        self.op(move |s| {
            s.need_unlocked()?;
            let p = own_pairing(s, &id)?;
            let boxes = relay::mailboxes();
            let m = boxes
                .get(&p.secret)
                .ok_or(ClientError::not_found(NotFoundKind::Pairing))?;
            Ok(PairingStatus {
                id,
                expires_at: p.expires_at,
                peer: m.hello.as_ref().map(|h| PairingPeer {
                    name: h.name.clone(),
                    platform: h.platform,
                    safety_number: m.safety_number.clone(),
                }),
            })
        })
    }

    fn confirm_pairing(
        &self,
        id: PairingId,
        matches: bool,
        proof: AccessProof,
    ) -> ApiFuture<'_, Device> {
        let step = self.run(true, move |s| {
            s.need_unlocked()?;
            let p = own_pairing(s, &id)?;
            let decision = {
                let boxes = relay::mailboxes();
                let m = boxes
                    .get(&p.secret)
                    .ok_or(ClientError::not_found(NotFoundKind::Pairing))?;
                if m.hello.is_none() {
                    return Err(ClientError::InvalidState {
                        reason: "the new device has not answered yet".into(),
                    });
                }
                m.decision
            };
            if !matches || decision == Some(false) {
                return Err(abort_pairing(s, &p));
            }
            // The hand-over gives URK and ASK: only the master password
            // approves it (ADR 0572). A refusal leaves the pairing open.
            s.verify_password(&proof)?;
            Ok(p)
        });
        match step {
            Ok(pairing) => Box::pin(DecisionWait {
                client: self,
                pairing,
            }),
            Err(e) => Box::pin(core::future::ready(Err(e))),
        }
    }

    fn stay_preview(&self, removing: Option<DeviceId>) -> ApiFuture<'_, StayPreview> {
        self.op(move |s| {
            s.need_unlocked()?;
            check_server(s)?;
            sync_devices(s);
            let removed_at = removing.as_ref().map(|r| revocable(s, r)).transpose()?;
            let enrolled = s.server.enrolled(&account_of(s));
            let first = s.devices.first().cloned();
            let devices = s
                .devices
                .iter()
                .enumerate()
                .filter(|(i, d)| !d.revoked && Some(*i) != removed_at)
                .map(|(i, d)| {
                    let by_kit = enrolled.iter().any(|e| e.id == d.id);
                    // The kit login of a device that joined after the one
                    // being removed shows nobody (`spec/protocol.md` §5.6).
                    let doubt = (by_kit && !d.this_device && removed_at.is_some_and(|r| r < i))
                        .then_some(StayDoubt::Unattributed);
                    StayDevice {
                        device: Device {
                            last_seen: None,
                            ..d.clone()
                        },
                        added_at: s.kit_created_at + 86_400 * i as u64,
                        added_by: match &first {
                            _ if by_kit => AddedBy::KitOrRecoveryCode,
                            Some(f) if i > 0 => AddedBy::Device {
                                id: f.id.clone(),
                                name: f.name.clone(),
                            },
                            _ => AddedBy::FirstDevice,
                        },
                        stays: doubt.is_none(),
                        doubt,
                    }
                })
                .collect();
            Ok(StayPreview {
                head_seq: devices_seq(s),
                devices,
            })
        })
    }

    fn revoke(
        &self,
        id: DeviceId,
        was_unlocked: WasUnlocked,
        stay: StayChoice,
        proof: AccessProof,
    ) -> ApiFuture<'_, RevokeOutcome> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify_password(&proof)?;
            check_server(s)?;
            sync_devices(s);
            revocable(s, &id)?;
            keep_only(s, Some(&id), &stay)?;
            let rotation_started = was_unlocked != WasUnlocked::No;
            let mut change_passwords: Vec<ItemSummary> = Vec::new();
            if rotation_started {
                rotate(s);
                let mut logins: Vec<_> = s
                    .items
                    .values()
                    .filter(|r| r.data.trashed_at.is_none() && r.data.password().is_some())
                    .map(|r| r.summary())
                    .collect();
                // Most important first: favourites, then most recently used.
                logins.sort_by(|a, b| {
                    b.favorite
                        .cmp(&a.favorite)
                        .then_with(|| b.last_used_at.cmp(&a.last_used_at))
                });
                logins.truncate(10);
                change_passwords = logins;
            }
            // "Revoke only" leaves the recovery code valid (`docs/02`
            // residual risk 9); a rotation has just dropped it.
            let offer_new_recovery_code =
                !rotation_started && valid_recovery_code(s, &account_of(s)).is_some();
            Ok(RevokeOutcome {
                rotation_started,
                change_passwords,
                offer_new_recovery_code,
            })
        })
    }

    fn rename_this_device(&self, name: &str) -> ApiFuture<'_, ()> {
        let name = name.trim().to_owned();
        self.op(move |s| {
            s.need_unlocked()?;
            DeviceInfo::parse_name(&name).map_err(|r| ClientError::invalid("name", r))?;
            if let Some(d) = s.devices.iter_mut().find(|d| d.this_device) {
                d.name = name;
            }
            Ok(())
        })
    }
}

impl Sharing for FakeClient {
    fn vaults(&self) -> ApiFuture<'_, Vec<VaultInfo>> {
        self.op(|s| {
            s.need_unlocked()?;
            let mut rng = crate::fake::sample::Rng(s.seed ^ 0x7A07);
            Ok(vec![VaultInfo {
                id: VaultId::from_bytes(rng.bytes()),
                name: "Personal".into(),
                kind: VaultKind::Personal,
                writable: true,
            }])
        })
    }

    fn contacts(&self) -> ApiFuture<'_, Vec<Contact>> {
        self.op(|s| {
            s.need_unlocked()?;
            Ok(Vec::new())
        })
    }
}
