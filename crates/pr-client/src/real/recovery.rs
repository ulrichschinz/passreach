// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Recovery code (R-01, `spec/protocol.md` §4.4, ADR 0126): create,
//! replace and remove it with a master-password proof.
//!
//! Creating seals the URK under a fresh code (`seal/recovery`), appends a
//! signed `recovery_set` and sends `PUT /v1/account/recovery`; the code is
//! shown once and never stored. Removing appends `recovery_revoke`.

use std::sync::Arc;

use pr_account::{AccountSecretKey, ChainState, Composite, DeviceKeys, RecoveryCode, Unlocked};
use pr_format::{EnvelopeUpdateRequest, PwEnvelope, Wire as _};
use pr_sync::{Api, Bootstrap, SyncError, fetch_bootstrap};

use super::chainstate::{Boot, OpensWith, anchored, boot_of, untrusted, with_own_page};
use super::enrol::{Token, append, arrived, look_for};
use super::{
    AccountState, RealClient, account_err, derive_password, internal, now_secs, parse_kit,
    password_err, persist, platform_name, sync_err,
};
use crate::*;

/// How long "confirm again" holds (`Account::confirm_access`: 5 minutes).
const CONFIRM_WINDOW_SECS: u64 = 300;

/// What the reason begins with if a password that this device still knows was
/// typed where only the one of the anchored envelope will do
/// ([`super::message_of`] knows it by it).
pub(super) const NEWER_PASSWORD: &str = "the master password was changed on another device";

/// What the reason begins with if the server does not take the present master
/// password with the kit yet ([`super::message_of`] knows it by it).
pub(super) const KIT_NOT_YET: &str = "the emergency kit would not open the account yet";

/// The request for a new password envelope was sent and nothing says whether
/// the server took it.
fn outcome_unknown() -> ClientError {
    ClientError::InvalidState {
        reason: "no answer to the password change; it may have taken effect".to_owned(),
    }
}

/// `PUT /v1/account/envelope`, built on `base`. If it fails, the chain says
/// whether the server took the entry all the same (`spec/api.md` §1.9),
/// whatever the error is: a wrong word here leaves the user with a password
/// that opens nothing. Only an answer of the server itself then counts as a
/// refusal: behind the error of a proxy the request may still be under way.
async fn put_envelope(
    api: &Api,
    base: &ChainState,
    req: &EnvelopeUpdateRequest,
) -> ClientResult<()> {
    let e = match api.put_envelope(req).await {
        Ok(_) => return Ok(()),
        // Locked: nothing more can be asked.
        Err(SyncError::Cancelled) => return Err(outcome_unknown()),
        // Never sent.
        Err(e @ (SyncError::Encode(_) | SyncError::NoSession)) => return Err(sync_err(e)),
        Err(e) => e,
    };
    match look_for(api, base, &req.entry).await {
        Some(true) => Ok(()),
        Some(false) if matches!(e, SyncError::Api { .. }) => Err(sync_err(e)),
        _ => Err(outcome_unknown()),
    }
}

/// Opens the recovery envelope of the server's answer with `code`. Only if
/// the chain names that very envelope can the code be at fault
/// (`BadCredentials`); an envelope the chain does not name, or none although
/// it names one, is the server's doing. An account without a recovery code
/// takes none (`spec/protocol.md` §4.4).
fn recover_keys(b: &Bootstrap, code: &RecoveryCode) -> ClientResult<pr_account::AccountKeys> {
    let not_anchored = || untrusted(UntrustedReason::EnvelopeNotAnchored);
    let env = match (&b.recovery_envelope, b.chain.recovery_envelope_hash()) {
        (Some(env), Some(_)) => env,
        (None, None) => return Err(ClientError::BadCredentials),
        _ => return Err(not_anchored()),
    };
    if !anchored(&b.chain, &b.pw_envelope, &b.key_envelope) {
        return Err(not_anchored());
    }
    pr_account::recovery_unlock(&b.chain, env, &b.key_envelope, code).map_err(|e| match e {
        pr_account::AccountError::Decrypt => ClientError::BadCredentials,
        other => account_err(other),
    })
}

/// The entry that put the current password envelope in place, if one of the
/// account's devices has changed the password or renewed the keys.
pub(super) fn password_change(chain: &ChainState) -> Option<pr_account::ChainEvent> {
    let mut events = chain.events().iter().rev();
    events
        .find(|e| matches!(e.kind, "pw_envelope_hash" | "identity_rotate"))
        .cloned()
}

impl RealClient {
    /// ADR 0126: the master password opens the anchored password envelope;
    /// any other proof is refused before anything changes. That envelope
    /// counts on this device from now on (ADR 0808), and the kit login takes
    /// its password (ADR 0818).
    pub(super) async fn open_with_password(&self, proof: AccessProof) -> ClientResult<Unlocked> {
        let AccessProof::Password(pw) = proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        let (salt, kdf) = self.with_account(|a| {
            pr_account::check_pw_envelope(&a.chain, &a.pw_envelope).map_err(account_err)?;
            let kdf = pr_account::envelope_kdf(&a.pw_envelope).map_err(account_err)?;
            Ok((a.pw_envelope.salt, kdf))
        })?;
        let pw = super::derive_password(self.platform(), &pw, salt, &kdf).await?;
        let (unlocked, opened, hash) = self.with_account(|a| {
            let u = pr_account::open_pw_envelope(
                &a.chain,
                &a.pw_envelope,
                &a.key_envelope,
                &pw,
                &a.ask,
            )
            .map_err(password_err)?;
            Ok((u, a.pw_envelope.clone(), *a.chain.pw_envelope_hash()))
        })?;
        if self.replaced().await?.is_some() {
            self.save_known(&opened).await;
        }
        self.renew_k_auth(&unlocked.k_auth, &hash).await;
        Ok(unlocked)
    }

    /// [`Self::open_with_password`] for a password that another device may
    /// have changed since the last sync: if it does not fit, this device
    /// syncs, and tries again if there is a new envelope. `in_gate`: the
    /// caller holds the sync gate.
    pub(super) async fn prove(&self, proof: AccessProof, in_gate: bool) -> ClientResult<Unlocked> {
        let first = self.open_with_password(proof.clone()).await;
        if !matches!(first, Err(ClientError::WrongPassword { .. })) {
            return first;
        }
        let current = || self.with_account(|a| Ok(a.pw_envelope.salt));
        let before = current()?;
        let synced = {
            let _pass = match in_gate {
                true => None,
                false => Some(self.sync_gate.enter().await),
            };
            self.sync_in_gate().await
        };
        if synced.is_err() || current()? == before {
            return first;
        }
        self.open_with_password(proof).await
    }

    /// [`Self::prove`] for what this device does without the server, such as
    /// an export. A device that cannot take a key rotation over still opens
    /// with the password it knew (ADR 0726), and so does one whose password
    /// another device has replaced (ADR 0808). The same password must be
    /// enough to get the unsent changes out of it (ADR 0771).
    pub(super) async fn prove_here(&self, proof: AccessProof) -> ClientResult<()> {
        let AccessProof::Password(password) = &proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        let password = password.clone();
        match self.prove(proof, false).await {
            Err(ClientError::WrongPassword { .. })
                if self.open_kept(&password).await?.is_some() =>
            {
                Ok(())
            }
            r => r.map(drop),
        }
    }

    /// [`Self::prove`] for handing the keys to a new device, which opens only
    /// with the anchored envelope. If the password is the one this device
    /// still knows, the answer says that the newer one is needed (ADR 0808).
    pub(super) async fn prove_to_pair(&self, proof: AccessProof) -> ClientResult<()> {
        let r = self.prove(proof.clone(), false).await;
        if matches!(r, Err(ClientError::WrongPassword { .. }))
            && let AccessProof::Password(password) = &proof
            && self.open_kept(password).await?.is_some()
        {
            return Err(ClientError::InvalidState {
                reason: format!("{NEWER_PASSWORD}; adding a device needs the newer one"),
            });
        }
        r.map(drop)
    }

    /// "Confirm again" (`07` §1.1): the master password opens the window in
    /// which items with `reprompt` give their values. Neither a PIN nor a
    /// passkey does (owner decision: only the master password unlocks).
    pub(super) async fn confirm_access_impl(&self, proof: AccessProof) -> ClientResult<()> {
        let generation = self.cut.generation();
        self.with_vaults(|_, _| Ok(()))?;
        self.prove_here(proof).await?;
        let mut g = self.lock_inner();
        // A lock during the key derivation wins.
        if self.cut.generation() != generation {
            return Err(ClientError::Locked);
        }
        g.confirmed_at = Some(now_secs());
        Ok(())
    }

    /// Whether the "confirm again" window is open. A clock set back closes
    /// it.
    pub(super) fn access_confirmed(&self) -> bool {
        let now = now_secs();
        self.lock_inner()
            .confirmed_at
            .is_some_and(|at| now >= at && now - at < CONFIRM_WINDOW_SECS)
    }

    pub(super) async fn create_recovery_code_impl(
        &self,
        proof: AccessProof,
    ) -> ClientResult<SecretString> {
        // No sync in between: the keys opened here are those of the chain
        // the entry continues.
        let _pass = self.sync_gate.enter().await;
        let unlocked = self.prove(proof, true).await?;
        let api = self.own_ready().await?;
        let (chain, device) = self.with_account(|a| {
            Ok((
                a.chain.clone(),
                a.device.clone().ok_or(ClientError::Locked)?,
            ))
        })?;
        let code = RecoveryCode::generate().map_err(internal)?;
        let (req, next) = pr_account::set_recovery(
            &chain,
            device.signer(),
            &unlocked.urk,
            &code,
            now_secs(),
            &Composite,
        )
        .map_err(internal)?;
        let pages = self
            .own_pages(&next, vec![req.entry.clone()], |p| {
                p.recovery_envelope = Some(req.recovery_envelope.clone());
            })
            .await?;
        // The user must learn a code that the server took, also if only the
        // answer was lost: it has replaced the old one.
        let r = api.put_recovery(&req).await;
        arrived(&api, &chain, &req.entry, r)
            .await
            .map_err(sync_err)?;
        self.lock_inner().recovery_auth_set = Some(true);
        self.take_own(next, None, &pages).await?;
        let text = code.to_text();
        Ok(SecretString::new(text.as_str()))
    }

    pub(super) async fn remove_recovery_code_impl(&self, proof: AccessProof) -> ClientResult<()> {
        drop(self.prove(proof, false).await?);
        let (_pass, api) = self.begin_own().await?;
        let (chain, device) = self.with_account(|a| {
            if a.chain.recovery_envelope_hash().is_none() {
                return Err(ClientError::InvalidState {
                    reason: "no recovery code is set up".to_owned(),
                });
            }
            Ok((
                a.chain.clone(),
                a.device.clone().ok_or(ClientError::Locked)?,
            ))
        })?;
        let (entry, next) =
            pr_account::revoke_recovery(&chain, device.signer(), now_secs(), &Composite)
                .map_err(internal)?;
        let pages = self
            .own_pages(&next, vec![entry.clone()], |p| p.recovery_envelope = None)
            .await?;
        append(&api, &chain, entry).await.map_err(sync_err)?;
        self.take_own(next, None, &pages).await
    }

    /// The keys that count on this device, if another envelope is in place on
    /// the chain than theirs.
    async fn replaced(&self) -> ClientResult<Option<persist::KeySet>> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let Some(known) = storage.known_set().await? else {
            return Ok(None);
        };
        let envelope = known.envelope.encode().map_err(internal)?;
        let current = self.with_account(|a| a.pw_envelope.encode().map_err(internal))?;
        Ok((envelope != current).then_some(known))
    }

    /// The change of the master password by another device, alone or with new
    /// keys (`KeysRotated`), that nobody has confirmed here yet by typing the
    /// password that counts now: it may be one the user does not know (ADR
    /// 0805, 0808). Only the user can tell. Not part of
    /// the client API (frozen); the interfaces show it as a question.
    ///
    /// # Errors
    /// `NoAccount`, or the local store cannot be read.
    pub async fn password_changed_by(&self) -> ClientResult<Option<SecurityEvent>> {
        if self.replaced().await?.is_none() {
            return Ok(None);
        }
        let (by, own) = self.with_account(|a| Ok((password_change(&a.chain), a.device_id)))?;
        Ok(by.filter(|e| e.signer != Some(own)).and_then(|mut e| {
            if e.kind == "identity_rotate" {
                // The log shows a rotation by its end only.
                e.kind = "rotation_end";
            }
            super::seclog::of_chain(&e)
        }))
    }

    /// The account's keys for a password whose envelope another device has
    /// replaced ([`Self::replaced`]). `None`: there is none, `password` does
    /// not open it, or this device lacks the keys the chain names.
    async fn open_replaced(&self, password: &SecretString) -> ClientResult<Option<Unlocked>> {
        let (Some(storage), Some(known)) = (&self.storage, self.replaced().await?) else {
            return Ok(None);
        };
        let (account_id, ask) = self.with_account(|a| {
            Ok((
                *a.chain.account_id(),
                zeroize::Zeroizing::new(*a.ask.expose()),
            ))
        })?;
        let ask = storage.known_ask(&account_id).await?.unwrap_or(*ask);
        let ask = pr_account::AccountSecretKey::from_bytes(&ask);
        let kdf = pr_account::envelope_kdf(&known.envelope).map_err(account_err)?;
        let pw = derive_password(self.platform(), password, known.envelope.salt, &kdf).await?;
        let mut unlocked =
            match pr_account::open_local_pw_envelope(&known.envelope, &pw, &ask, &account_id) {
                Ok(u) => u,
                Err(pr_account::AccountError::Decrypt) => return Ok(None),
                Err(e) => return Err(account_err(e)),
            };
        self.with_vaults(|v, a| {
            // The password is the proof. The keys are those of the chain,
            // which are newer if the other device has renewed them; with
            // others nobody would get in again.
            unlocked.urk = pr_account::Urk::from_bytes(v.urk.as_bytes());
            let fits =
                pr_account::open_key_envelope(&a.chain, &a.key_envelope, &unlocked.urk).is_ok();
            Ok(fits.then_some(unlocked))
        })
    }

    /// [`Self::open_with_password`] for a removal of devices. If one that is
    /// `leaving` has put the current envelope in place, that one does not
    /// count: a device could otherwise keep itself from being removed (ADR
    /// 0805). Also says whether the password is the one of the current
    /// envelope: only then does the `k_auth` fit the kit login.
    pub(super) async fn open_to_remove(
        &self,
        proof: AccessProof,
        leaving: impl Fn(&pr_format::Id16) -> bool,
    ) -> ClientResult<(Unlocked, bool)> {
        let r = self.open_with_password(proof.clone()).await;
        let r = r.map(|u| (u, true));
        let (Err(ClientError::WrongPassword { .. }), AccessProof::Password(password)) = (&r, proof)
        else {
            return r;
        };
        let own_work = self.with_account(|a| {
            let by = password_change(&a.chain).and_then(|e| e.signer);
            Ok(by.is_some_and(|d| a.chain.is_active(&d) && leaving(&d)))
        })?;
        if !own_work {
            return r;
        }
        let known = self.open_replaced(&password).await?;
        known.map_or(r, |u| Ok((u, false)))
    }

    /// Changes the master password: opens the anchored envelope with `old`
    /// (or the one another device has replaced, ADR 0805),
    /// seals a new one under `new` and appends its `pw_envelope_hash`
    /// entry (`08` §5). The vault stays unlocked. `InvalidState`: the outcome
    /// is unknown (ADR 0710); at the next unlock the new password works if
    /// the server took it, else the old one.
    pub(super) async fn change_password_impl(
        &self,
        old: SecretString,
        new: SecretString,
    ) -> ClientResult<()> {
        if new.len() < 8 {
            return Err(ClientError::PasswordTooShort { min: 8 });
        }
        // No sync in between: an envelope with the keys of an older epoch
        // than the chain's would lock everyone out.
        let _pass = self.sync_gate.enter().await;
        let unlocked = match self.prove(AccessProof::Password(old.clone()), true).await {
            Err(e @ ClientError::WrongPassword { .. }) => {
                self.open_replaced(&old).await?.ok_or(e)?
            }
            r => r?,
        };
        let api = self.own_ready().await?;
        let (chain, device, ask, pw_env) = self.with_account(|a| {
            Ok((
                a.chain.clone(),
                a.device.clone().ok_or(ClientError::Locked)?,
                pr_account::AccountSecretKey::from_bytes(a.ask.expose()),
                a.pw_envelope.clone(),
            ))
        })?;
        let (req, next) = self
            .new_password(&chain, &device, (&unlocked.urk, &ask), &pw_env, &new)
            .await?;
        let pages = self
            .own_pages(&next, vec![req.entry.clone()], |p| {
                p.pw_envelope = req.pw_envelope.clone();
            })
            .await?;
        let generation = self.cut.generation();
        match put_envelope(&api, &chain, &req).await {
            Ok(()) => {
                self.take_own(next, Some(req.pw_envelope), &pages).await?;
            }
            // Look whether it took effect, unless a lock cut it.
            Err(e) if e == outcome_unknown() && self.cut.generation() == generation => {
                self.fetch_chain(&chain).await.map_err(|_| e.clone())?;
                self.open_with_password(AccessProof::Password(new))
                    .await
                    .map_err(|_| e)?;
            }
            Err(e) => return Err(e),
        }
        let set = self.with_account(|a| Ok(a.pw_envelope.clone()))?;
        self.save_known(&set).await;
        Ok(())
    }

    /// `change_password` for a user whose old password somebody else may know:
    /// the keys are to be renewed next (`rotate_keys`). That is noted before
    /// the change, so that [`Self::new_keys_due`] says so however the change
    /// or the program ends (ADR 0830). Not part of the client API (frozen).
    ///
    /// # Errors
    /// Those of `change_password`.
    pub async fn change_known_password(
        &self,
        old: SecretString,
        new: SecretString,
    ) -> ClientResult<()> {
        // Another device may have renewed the keys before: what is due then
        // are newer ones than those. If this sync fails, so does the change.
        let _ = crate::SyncApi::now(self).await;
        let before = self.new_keys_due().await?;
        let epoch = self.with_account(|a| Ok(a.chain.epoch()))?;
        if let Some(storage) = &self.storage {
            storage.set_new_keys_due(Some(epoch)).await?;
        }
        let changed = self.change_password_impl(old, new).await;
        // Only these say for sure that nothing has changed.
        if let Err(ClientError::WrongPassword { .. } | ClientError::PasswordTooShort { .. }) =
            &changed
            && !before
            && let Some(storage) = &self.storage
        {
            storage.set_new_keys_due(None).await?;
        }
        changed
    }

    /// Whether the user wanted new keys with a password change
    /// ([`Self::change_known_password`]) and the account does not have them
    /// yet, whichever device makes them. Not part of the client API (frozen).
    ///
    /// # Errors
    /// `NoAccount`, or the local store cannot be read.
    pub async fn new_keys_due(&self) -> ClientResult<bool> {
        let epoch = self.with_account(|a| Ok(a.chain.epoch()))?;
        let due = match &self.storage {
            Some(storage) => storage.new_keys_due().await?,
            None => None,
        };
        Ok(due.is_some_and(|due| epoch <= due))
    }

    /// The emergency kit again (`08` §11), for printing: needs the master
    /// password, like the recovery code.
    ///
    /// Not before the server takes that password with it: after a restore the
    /// kit login may be closed, or still belong to an older password (ADR
    /// 0818), and any device of the account may have put a value of its own
    /// there (ADR 0836). So it is set anew each time, whatever was noted. If
    /// the server cannot be asked, a device that has set it before shows the
    /// kit all the same, and so does one that does not fit the server: it may
    /// be the only one left. [`Self::kit_checked`] then says `false`. If the
    /// typed password does not open the server's envelope there, the kit opens
    /// the account only with another one, and [`Self::kit_password_set`]
    /// says which one it is; if it names other keys, the kit opens nothing
    /// and is not shown (ADR 0838).
    pub(super) async fn emergency_kit_impl(
        &self,
        proof: AccessProof,
    ) -> ClientResult<EmergencyKit> {
        {
            let _pass = self.sync_gate.enter().await;
            // The server may have been restored since the last sync.
            let _ = self.sync_in_gate().await;
            let unlocked = self.prove(proof.clone(), true).await?;
            let AccessProof::Password(typed) = &proof else {
                return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
            };
            let envelope = self.with_account(|a| Ok(*a.chain.pw_envelope_hash()))?;
            let set = self.set_k_auth(&unlocked.k_auth, &envelope).await;
            let mut other = None;
            let refused = if self.fits_server() {
                set.is_err() && !self.k_auth_noted(&envelope).await
            } else {
                match self.server_opens_with(typed, &envelope).await {
                    OpensWith::Nothing => true,
                    OpensWith::Other(at) => {
                        other = Some(at);
                        false
                    }
                    OpensWith::This | OpensWith::Unknown => false,
                }
            };
            {
                let mut g = self.lock_inner();
                g.kit_checked = set.is_ok();
                g.kit_password_set = other;
            }
            if refused {
                return Err(ClientError::InvalidState {
                    reason: KIT_NOT_YET.to_owned(),
                });
            }
        }
        let kit = self.with_account(|a| {
            let kit = super::Kit {
                urls: a.urls.clone(),
                server_id: a.server_id,
                account_id: *a.chain.account_id(),
                genesis_hash: *a.chain.genesis_hash(),
                ask: pr_account::AccountSecretKey::from_bytes(a.ask.expose()),
            };
            Ok(EmergencyKit {
                account_id: AccountId::from_bytes(kit.account_id),
                server_urls: kit.urls.clone(),
                server_fingerprint: vec![super::base32_encode(&kit.server_id)],
                genesis_hash: super::base32_encode(&kit.genesis_hash),
                secret_key: SecretString::from(kit.ask.to_text().as_str()),
                link: SecretString::from(super::kit_link(&kit)),
                created_at: now_secs(),
            })
        })?;
        // §9.4: showing the kit is logged; the kit is handed out only once
        // the entry is stored (fail closed).
        self.log_local(crate::SecurityEventKind::EmergencyKitShown, None);
        self.flush_security_log().await?;
        Ok(kit)
    }

    /// Whether the server took the master password for the kit that was shown
    /// last ([`Account::emergency_kit`]) while it was shown. If not, nobody
    /// knows whether that kit opens the account now, and the interfaces say
    /// so next to it (ADR 0836). Not part of the client API (frozen).
    pub fn kit_checked(&self) -> bool {
        self.lock_inner().kit_checked
    }

    /// If the kit that was shown last opens the account only with another
    /// master password than the one this device knows: when that one was set
    /// (Unix seconds). The server has it from a backup, or from a device that
    /// went on without this one (ADR 0838). Not part of the client API (frozen).
    pub fn kit_password_set(&self) -> Option<u64> {
        self.lock_inner().kit_password_set
    }

    pub(super) fn has_recovery_code_now(&self) -> ClientResult<bool> {
        Ok(
            self.with_account(|a| Ok(a.chain.recovery_envelope_hash().is_some()))?
                && !self.recovery_code_lost_now()?,
        )
    }

    /// The chain names a recovery code, but the server has said that it
    /// holds no verifier for its login: a restore upload dropped it (ADR
    /// 0122).
    pub(super) fn recovery_code_lost_now(&self) -> ClientResult<bool> {
        let named = self.with_account(|a| Ok(a.chain.recovery_envelope_hash().is_some()))?;
        Ok(named && self.lock_inner().recovery_auth_set == Some(false))
    }

    /// The recovery login (`spec/protocol.md` §4.4): new device with a kit,
    /// or a locked device that keeps its id (ADR 0125).
    pub(super) async fn recovery_login_impl(
        &self,
        new_device: Option<NewDevice>,
        code: SecretString,
        new_password: SecretString,
    ) -> ClientResult<Status> {
        // Input first, before anything is sent.
        let code = RecoveryCode::from_typed(code.expose())
            .map_err(|_| ClientError::invalid("code", InvalidReason::Malformed))?;
        if new_password.len() < 8 {
            return Err(ClientError::PasswordTooShort { min: 8 });
        }
        let existing = {
            let g = self.lock_inner();
            g.account.as_ref().map(|a| a.vaults.is_some())
        };
        match (existing, new_device) {
            (Some(true), _) => Err(ClientError::InvalidState {
                reason: "the vault is unlocked; change the password instead".to_owned(),
            }),
            (Some(false), Some(_)) => Err(ClientError::invalid(
                "new_device",
                InvalidReason::NotAllowed,
            )),
            (None, None) => Err(ClientError::invalid("new_device", InvalidReason::Empty)),
            (None, Some(nd)) => self.recovery_new_device(nd, code, new_password).await,
            (Some(false), None) => self.recovery_locked_device(code, new_password).await,
        }
    }

    /// Seals the new password envelope, with its `pw_envelope_hash` entry
    /// signed by `device`, for `PUT /v1/account/envelope`.
    async fn new_password(
        &self,
        chain: &ChainState,
        device: &DeviceKeys,
        (urk, ask): (&pr_account::Urk, &pr_account::AccountSecretKey),
        old: &PwEnvelope,
        new_password: &SecretString,
    ) -> ClientResult<(EnvelopeUpdateRequest, ChainState)> {
        let mut salt = [0u8; 32];
        pr_crypto::random_bytes(&mut salt).map_err(internal)?;
        let kdf = pr_crypto::KdfParams::DEFAULT;
        let pw = derive_password(self.platform(), new_password, salt, &kdf).await?;
        pr_account::change_password(
            chain,
            device.signer(),
            urk,
            ask,
            &pw,
            kdf,
            old.envelope_version.saturating_add(1),
            now_secs(),
            &Composite,
        )
        .map_err(internal)
    }

    async fn recovery_new_device(
        &self,
        nd: NewDevice,
        code: RecoveryCode,
        new_password: SecretString,
    ) -> ClientResult<Status> {
        self.require_unused().await?;
        nd.device.check()?;
        let kit = parse_kit(nd.kit.expose())?;
        let api = Arc::new(Api::new(&kit.urls[0], self.http.clone(), kit.server_id));
        Self::check_server(&api, &kit.server_id).await?;
        let f = fetch_bootstrap(&api, &kit.account_id, &kit.genesis_hash, None)
            .await
            .map_err(sync_err)?;
        let keys = recover_keys(&f, &code)?;
        let recovery_auth = code.recovery_auth().map_err(internal)?;
        let token = Token::Recovery(&recovery_auth);
        token.login(&api, &f.chain, &keys.identity_sig).await?;
        let dk = DeviceKeys::generate().map_err(internal)?;
        let cert = dk
            .cert(nd.device.name.trim(), platform_name(nd.device.platform))
            .map_err(|_| ClientError::invalid("device", InvalidReason::OutOfRange))?;
        let (chain, pw_envelope, key_envelope, boot) =
            Self::enrol(&api, boot_of(f)?, &keys.identity_sig, &cert, token).await?;
        let device = Arc::new(dk);
        // Kept before the new password is set: the chain lists this device
        // now. If the rest fails, the recovery login goes on with it as a
        // locked device instead of adding another one.
        let sealed_device = self
            .persist_new(
                &chain,
                &device,
                kit.server_id,
                &kit.urls,
                &keys.urk,
                &keys.ask,
                &boot,
            )
            .await?;
        {
            let mut g = self.lock_inner();
            if g.account.is_some() {
                return Err(ClientError::AccountExists);
            }
            g.account = Some(AccountState {
                api: Arc::clone(&api),
                urls: kit.urls,
                server_id: kit.server_id,
                device_id: device.device_id,
                device: sealed_device.is_none().then(|| Arc::clone(&device)),
                sealed_device,
                chain: chain.clone(),
                ask: AccountSecretKey::from_bytes(keys.ask.expose()),
                pw_envelope: pw_envelope.clone(),
                key_envelope: key_envelope.clone(),
                vaults: None,
                last_sync: None,
                branch: None,
            });
        }
        let at = (chain, pw_envelope, key_envelope, Vec::new());
        self.finish_recovery(&api, at, device, keys, new_password)
            .await
    }

    /// A locked device whose id is still active and whose device keys open
    /// under the recovered URK keeps its id and writes only the new
    /// password envelope (ADR 0125). The other case (re-enrol and revoke
    /// the old id) fails closed with `Unsupported` for now.
    async fn recovery_locked_device(
        &self,
        code: RecoveryCode,
        new_password: SecretString,
    ) -> ClientResult<Status> {
        let (api, chain, device_id, sealed, held) = self.with_account(|a| {
            Ok((
                a.api.clone(),
                a.chain.clone(),
                a.device_id,
                a.sealed_device.clone(),
                a.device.clone(),
            ))
        })?;
        let f = fetch_bootstrap(&api, chain.account_id(), chain.genesis_hash(), Some(&chain))
            .await
            .map_err(sync_err)?;
        let keys = recover_keys(&f, &code)?;
        // The device keys: still held (a client without storage), or the
        // sealed copy, which must open under the recovered URK.
        let device = if f.chain.is_active(&device_id) {
            match (held, &sealed) {
                (Some(d), _) => Some(d),
                (None, Some(s)) => persist::open_device(f.chain.account_id(), &keys.urk, s)
                    .ok()
                    .map(Arc::new),
                (None, None) => None,
            }
        } else {
            None
        };
        let Some(device) = device else {
            return Err(ClientError::Unsupported {
                feature: "recovery on a revoked or rotated-out device; sign in as a new device"
                    .to_owned(),
            });
        };
        self.finish_recovery(&api, boot_of(f)?, device, keys, new_password)
            .await
    }

    /// The end of every recovery login, for a device that the chain lists
    /// and that this client keeps: signs in with the device keys, sets the
    /// new password and opens the vaults. `at` is the server's chain with the
    /// pages that are not stored yet.
    async fn finish_recovery(
        &self,
        api: &Api,
        (chain, pw_envelope, key_envelope, more): Boot,
        device: Arc<DeviceKeys>,
        keys: pr_account::AccountKeys,
        new_password: SecretString,
    ) -> ClientResult<Status> {
        api.clear_token();
        api.login_device(&api.server_id(), &device)
            .await
            .map_err(sync_err)?;
        let (req, next) = self
            .new_password(
                &chain,
                &device,
                (&keys.urk, &keys.ask),
                &pw_envelope,
                &new_password,
            )
            .await?;
        let pages = match &self.storage {
            Some(s) => {
                let mut pages = s.load_boot().await?;
                pages.extend(more);
                with_own_page(pages, &next, vec![req.entry.clone()], |p| {
                    p.pw_envelope = req.pw_envelope.clone();
                })?
            }
            None => Vec::new(),
        };
        put_envelope(api, &chain, &req).await?;
        self.with_account(|a| {
            a.key_envelope = key_envelope;
            a.device = Some(device);
            Ok(())
        })?;
        let envelope = req.pw_envelope.clone();
        self.take_own(next, Some(req.pw_envelope), &pages).await?;
        self.save_known(&envelope).await;
        self.open_vaults(keys.urk).await?;
        Ok(self.status_now())
    }
}

#[cfg(test)]
mod tests {
    use super::super::invite_link;
    use super::*;
    use crate::{Client, DeviceInfo, DevicePlatform};
    use pr_mock_server::server::{Config, MockServer, ResponseSigner};

    #[derive(Debug)]
    struct RealSigner {
        key: pr_crypto::SigningKey,
        public: Vec<u8>,
    }

    impl ResponseSigner for RealSigner {
        fn public(&self) -> &[u8] {
            &self.public
        }
        fn server_id(&self) -> [u8; 32] {
            pr_crypto::h(&self.public)
        }
        fn sign(&self, input: &[u8]) -> Vec<u8> {
            self.key
                .sign(pr_crypto::labels::SERVER_RESPONSE, input)
                .unwrap()
        }
    }

    async fn mock() -> MockServer {
        let key = pr_crypto::SigningKey::generate().unwrap();
        let public = key.verifying_key().as_bytes().to_vec();
        MockServer::start(Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            signer: Some(Arc::new(RealSigner { key, public })),
            ..Config::default()
        })
        .await
        .unwrap()
    }

    /// "Confirm again" holds for five minutes, not for good, and not before
    /// its start (a clock set back).
    #[test]
    fn the_confirm_window_ends() {
        let c = RealClient::new(Arc::new(pr_sync::native::HyperHttp::new()));
        assert!(!c.access_confirmed());
        let confirmed = |at: u64| {
            c.lock_inner().confirmed_at = Some(at);
            c.access_confirmed()
        };
        let now = now_secs();
        assert!(confirmed(now));
        assert!(confirmed(now - CONFIRM_WINDOW_SECS + 30));
        assert!(!confirmed(now - CONFIRM_WINDOW_SECS));
        assert!(!confirmed(now + 60));
    }

    /// The kit login belongs to all devices of the account (ADR 0818): it is
    /// set only for the envelope the server has, also by a device that does
    /// not fit the server, and a wrong value is replaced when the password is
    /// typed next. No kit is shown before that.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_kit_login_is_repaired_and_never_broken() {
        const PW: &str = "a master password";
        let mock = mock().await;
        let c = RealClient::new(Arc::new(pr_sync::native::HyperHttp::new()));
        let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
        let device = || DeviceInfo {
            name: "laptop".to_owned(),
            platform: DevicePlatform::Cli,
        };
        let kit = c
            .onboarding()
            .create_account(&link, PW.into(), device())
            .await
            .unwrap();
        let sign_in = async || {
            let new = RealClient::new(Arc::new(pr_sync::native::HyperHttp::new()));
            let login = new.onboarding();
            let r = login.login_with_emergency_kit(kit.link.clone(), PW.into(), device());
            r.await.map(drop)
        };
        let proof = || AccessProof::Password(PW.into());
        let old = c.with_account(|a| Ok(*a.chain.pw_envelope_hash())).unwrap();
        // What a late device did before the server asked for the envelope.
        let api = c.with_account(|a| Ok(a.api.clone())).unwrap();
        api.put_k_auth(&[9; 32], &old).await.unwrap();
        assert_eq!(sign_in().await, Err(ClientError::BadCredentials));
        // Also by a device that does not fit the server: nobody else may be
        // left, and there is one right value for this envelope.
        let forked = TrustState::ServerUntrusted {
            reason: UntrustedReason::ChainFork,
        };
        c.lock_inner().trust = forked;
        c.prove(proof(), false).await.unwrap();
        assert_eq!(sign_in().await, Ok(()));
        // It may not hear that the value is gone, so it sets it every time.
        api.put_k_auth(&[9; 32], &old).await.unwrap();
        c.prove(proof(), false).await.unwrap();
        assert_eq!(sign_in().await, Ok(()));
        c.lock_inner().trust = TrustState::Ok;
        c.sync().now().await.unwrap();
        c.account()
            .change_password(PW.into(), "another password".into())
            .await
            .unwrap();
        c.account()
            .change_password("another password".into(), PW.into())
            .await
            .unwrap();
        // The server itself refuses the value of an earlier envelope, and
        // the client does not ask it to.
        let late = api.put_k_auth(&[9; 32], &old).await;
        assert!(
            matches!(&late, Err(SyncError::Api { status: 409, code }) if code == "ChainConflict"),
            "{late:?}"
        );
        let k_auth = pr_crypto::SymmetricKey::from_bytes(&[9; 32]);
        for trust in [TrustState::Ok, forked] {
            c.lock_inner().trust = trust;
            c.renew_k_auth(&k_auth, &old).await;
            assert!(!c.k_auth_noted(&old).await);
            assert_eq!(sign_in().await, Ok(()));
        }
        c.lock_inner().trust = TrustState::Ok;
        // The value is there, and then the server cannot be reached: nobody
        // knows whether another device has changed it since.
        c.account().emergency_kit(proof()).await.unwrap();
        assert!(c.kit_checked());
        mock.stop().await;
        assert!(c.account().emergency_kit(proof()).await.is_ok());
        assert!(!c.kit_checked());
        // The server had said that it has none.
        c.note_k_auth(None).await;
        let e = c.account().emergency_kit(proof()).await.unwrap_err();
        let id = super::super::message_of(&e).map(|m| m.id);
        assert_eq!(id.as_deref(), Some("kit-not-yet"), "{e:?}");
        // One that fits no server any more is perhaps the only one left.
        c.lock_inner().trust = forked;
        assert!(c.account().emergency_kit(proof()).await.is_ok());
        assert!(!c.kit_checked());
    }

    /// A chain without the envelope it names: the unlock fetches that one.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unlock_fetches_the_envelope_of_the_chain() {
        let mock = mock().await;
        let c = RealClient::new(Arc::new(pr_sync::native::HyperHttp::new()));
        let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
        let device = DeviceInfo {
            name: "laptop".to_owned(),
            platform: DevicePlatform::Cli,
        };
        c.onboarding()
            .create_account(&link, "old password 1".into(), device)
            .await
            .unwrap();
        let old = c.with_account(|a| Ok(a.pw_envelope.clone())).unwrap();
        c.account()
            .change_password("old password 1".into(), "new password 1".into())
            .await
            .unwrap();
        c.lock().await.unwrap();
        c.with_account(|a| {
            a.pw_envelope = old;
            Ok(())
        })
        .unwrap();
        c.unlock_with_password("new password 1".into())
            .await
            .unwrap();
        mock.stop().await;
    }
}
