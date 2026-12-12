// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Onboarding`, `Account`, `SyncApi`, `Devices` and `Sharing` of the fake.

use crate::fake::{FakeClient, Pairing, REPROMPT_WINDOW, State, count};
use crate::{
    AccessProof, Account, ApiFuture, ClientError, ClientEvent, ClientResult, Contact, Device,
    DeviceId, Devices, EmergencyKit, InvalidReason, InviteInfo, ItemSummary, NotFoundKind,
    Onboarding, PairingId, PairingOffer, PairingSession, PlatformKeyAssertion, ReanchorPreview,
    RevokeOutcome, RotationProgress, SecretString, SecurityEvent, SecurityEventKind, Sharing,
    Status, SyncApi, SyncPhase, SyncReport, SyncState, TrustState, UnlockMethods, VaultId,
    VaultInfo, VaultKind, WasUnlocked,
};

/// Pairing sessions expire after 10 minutes (`spec/protocol.md` §9.1).
const PAIRING_TTL: u64 = 600;

fn check_invite(link: &str) -> ClientResult<InviteInfo> {
    match link.trim() {
        FakeClient::INVITE_LINK => Ok(InviteInfo {
            server_url: FakeClient::SERVER_URL.to_owned(),
            fingerprint: FakeClient::FINGERPRINT
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }),
        FakeClient::EXPIRED_INVITE_LINK => Err(ClientError::InviteExpired),
        FakeClient::USED_INVITE_LINK => Err(ClientError::InviteUsed),
        _ => Err(ClientError::InviteInvalid),
    }
}

fn check_password(pw: &SecretString) -> ClientResult<()> {
    if pw.expose().chars().count() < FakeClient::MIN_PASSWORD_LEN as usize {
        return Err(ClientError::PasswordTooShort {
            min: FakeClient::MIN_PASSWORD_LEN,
        });
    }
    Ok(())
}

/// PIN rule of `08` §10.1: at least 6 digits, or one word (here: at least
/// four letters, no spaces).
fn check_pin(pin: &str) -> ClientResult<()> {
    let digits = pin.len() >= 6 && pin.bytes().all(|b| b.is_ascii_digit());
    let word = pin.chars().count() >= 4 && pin.chars().all(char::is_alphabetic);
    if digits || word {
        Ok(())
    } else {
        Err(ClientError::invalid("pin", InvalidReason::OutOfRange))
    }
}

fn methods(s: &State) -> UnlockMethods {
    UnlockMethods {
        pin: s.pin.is_some(),
        platform_key: s.platform_key.is_some(),
    }
}

fn pending_count(s: &State) -> u32 {
    count(s.items.values().filter(|r| r.pending).count()).saturating_add(s.outbox_deletes)
}

/// Fails if the server cannot be used.
fn check_server(s: &State) -> ClientResult<()> {
    if s.connection == crate::Connection::Offline {
        return Err(ClientError::Offline);
    }
    match s.trust {
        TrustState::ServerUntrusted { reason } => Err(ClientError::ServerUntrusted { reason }),
        TrustState::ServerIdentityMismatch => Err(ClientError::ServerIdentityMismatch {
            expected: FakeClient::FINGERPRINT.join(" "),
            received:
                "stone-river-falcon amber-meadow-copper ember-harbor-violet fjord-lantern-quiet"
                    .into(),
        }),
        _ => Ok(()),
    }
}

impl Onboarding for FakeClient {
    fn inspect_invite(&self, link: &str) -> ApiFuture<'_, InviteInfo> {
        let link = link.to_owned();
        self.op(move |_| check_invite(&link))
    }

    fn create_account(&self, link: &str, password: SecretString) -> ApiFuture<'_, EmergencyKit> {
        let link = link.to_owned();
        self.op(move |s| {
            s.need_no_account()?;
            check_invite(&link)?;
            check_password(&password)?;
            s.install_account(password.expose(), false);
            s.do_unlock();
            s.kit_confirmed = false;
            let account_id = s
                .account
                .as_ref()
                .map(|a| a.account_id.clone())
                .ok_or(ClientError::NoAccount)?;
            Ok(EmergencyKit {
                account_id,
                server_url: FakeClient::SERVER_URL.to_owned(),
                secret_key: SecretString::from(FakeClient::EMERGENCY_KIT),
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

    fn pair_as_new_device(&self, code: SecretString) -> ApiFuture<'_, PairingSession> {
        self.op(move |s| {
            s.need_no_account()?;
            if code.expose().trim() != FakeClient::PAIRING_CODE {
                return Err(ClientError::invalid("code", InvalidReason::Malformed));
            }
            let id = PairingId::from_bytes(s.rng.bytes());
            s.pairing = Some(Pairing {
                id: id.clone(),
                expires_at: s.now + PAIRING_TTL,
            });
            Ok(PairingSession {
                id,
                safety_number: FakeClient::SAFETY_NUMBER.to_owned(),
            })
        })
    }

    fn confirm_pairing(&self, id: PairingId, matches: bool) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_no_account()?;
            let pairing = match &s.pairing {
                Some(p) if p.id == id => p.clone(),
                _ => return Err(ClientError::not_found(NotFoundKind::Pairing)),
            };
            s.pairing = None;
            if s.now >= pairing.expires_at {
                return Err(ClientError::PairingExpired);
            }
            if !matches {
                return Err(ClientError::PairingMismatch);
            }
            s.install_account(FakeClient::PASSWORD, true);
            s.do_unlock();
            s.log(SecurityEventKind::DeviceAdded);
            Ok(s.status())
        })
    }

    fn login_with_emergency_kit(
        &self,
        kit: SecretString,
        password: SecretString,
    ) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_no_account()?;
            s.check_pause()?;
            let kit_ok = kit
                .expose()
                .trim()
                .eq_ignore_ascii_case(FakeClient::EMERGENCY_KIT);
            if !kit_ok {
                return Err(ClientError::invalid("kit", InvalidReason::Malformed));
            }
            if password.expose() != FakeClient::PASSWORD {
                return Err(s.failed_unlock());
            }
            s.install_account(FakeClient::PASSWORD, true);
            s.do_unlock();
            s.log(SecurityEventKind::EmergencyKitUsed);
            Ok(s.status())
        })
    }
}

impl Account for FakeClient {
    fn unlock_methods(&self) -> ApiFuture<'_, UnlockMethods> {
        self.op(|s| {
            s.need_account()?;
            Ok(methods(s))
        })
    }

    fn set_pin(&self, pin: SecretString) -> ApiFuture<'_, UnlockMethods> {
        self.op(move |s| {
            s.need_unlocked()?;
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
    ) -> ApiFuture<'_, UnlockMethods> {
        self.op(move |s| {
            s.need_unlocked()?;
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
            s.password = new.expose().to_owned();
            s.log(SecurityEventKind::PasswordChanged);
            Ok(())
        })
    }

    fn create_recovery_code(&self, proof: AccessProof) -> ApiFuture<'_, SecretString> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify(&proof)?;
            let code: Vec<String> = (0..6)
                .map(|_| s.rng.text(b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789", 5))
                .collect();
            s.log(SecurityEventKind::RecoveryCodeCreated);
            Ok(SecretString::from(code.join("-")))
        })
    }

    fn rotate_keys(&self, proof: AccessProof) -> ApiFuture<'_, RotationProgress> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify(&proof)?;
            check_server(s)?;
            let total = count(s.items.len());
            for done in [0, total / 2, total] {
                s.events.push(ClientEvent::RotationProgress {
                    progress: RotationProgress {
                        done,
                        total,
                        kit_confirmed: false,
                    },
                });
            }
            s.log(SecurityEventKind::KeysRotated);
            Ok(RotationProgress {
                done: total,
                total,
                kit_confirmed: false,
            })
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

impl SyncApi for FakeClient {
    fn now(&self) -> ApiFuture<'_, SyncReport> {
        self.op(|s| {
            s.need_unlocked()?;
            check_server(s)?;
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
            if s.trust == TrustState::ServerBehind {
                // Re-upload done; the server caught up.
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
            })
        })
    }

    fn reanchor(&self, password: SecretString) -> ApiFuture<'_, Status> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.verify(&AccessProof::Password(password))?;
            if s.connection == crate::Connection::Offline {
                return Err(ClientError::Offline);
            }
            // The fake keeps the items; the real client replaces them with
            // the server state after an encrypted export of local changes.
            for r in s.items.values_mut() {
                r.pending = false;
            }
            s.outbox_deletes = 0;
            s.trust = TrustState::Ok;
            s.last_sync = Some(s.now);
            s.log(SecurityEventKind::Reanchored);
            Ok(s.status())
        })
    }
}

impl Devices for FakeClient {
    fn list(&self) -> ApiFuture<'_, Vec<Device>> {
        self.op(|s| {
            s.need_unlocked()?;
            Ok(s.devices.clone())
        })
    }

    fn start_pairing(&self) -> ApiFuture<'_, PairingOffer> {
        self.op(|s| {
            s.need_unlocked()?;
            check_server(s)?;
            let id = PairingId::from_bytes(s.rng.bytes());
            let expires_at = s.now + PAIRING_TTL;
            s.pairing = Some(Pairing {
                id: id.clone(),
                expires_at,
            });
            Ok(PairingOffer {
                id,
                link: SecretString::from(FakeClient::PAIRING_CODE),
                expires_at,
            })
        })
    }

    fn revoke(&self, id: DeviceId, was_unlocked: WasUnlocked) -> ApiFuture<'_, RevokeOutcome> {
        self.op(move |s| {
            s.need_unlocked()?;
            check_server(s)?;
            let device = s
                .devices
                .iter_mut()
                .find(|d| d.id == id)
                .ok_or(ClientError::not_found(NotFoundKind::Device))?;
            if device.this_device {
                return Err(ClientError::invalid("id", InvalidReason::NotAllowed));
            }
            if device.revoked {
                return Err(ClientError::InvalidState {
                    reason: "already revoked".into(),
                });
            }
            device.revoked = true;
            s.log(SecurityEventKind::DeviceRevoked);
            let rotation_started = was_unlocked != WasUnlocked::No;
            let mut change_passwords: Vec<ItemSummary> = Vec::new();
            if rotation_started {
                s.log(SecurityEventKind::KeysRotated);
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
            Ok(RevokeOutcome {
                rotation_started,
                change_passwords,
            })
        })
    }

    fn rename_this_device(&self, name: &str) -> ApiFuture<'_, ()> {
        let name = name.trim().to_owned();
        self.op(move |s| {
            s.need_unlocked()?;
            if name.is_empty() {
                return Err(ClientError::invalid("name", InvalidReason::Empty));
            }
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
