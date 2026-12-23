// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Recovery code (R-01, `spec/protocol.md` §4.4, ADR 0126): create,
//! replace and remove it with a master-password proof.
//!
//! Creating seals the URK under a fresh code (`seal/recovery`), appends a
//! signed `recovery_set` and sends `PUT /v1/account/recovery`; the code is
//! shown once and never stored. Removing appends `recovery_revoke`.

use std::sync::Arc;

use pr_account::{ChainState, Composite, DeviceKeys, RecoveryCode, Unlocked};
use pr_format::{EnvelopeUpdateRequest, KeyEnvelope, PwEnvelope, RecoveryEnvelope, Wire};
use pr_sync::{Api, SyncError};

use super::chainstate::with_own_page;
use super::{
    AccountState, RealClient, derive_password, internal, now_secs, parse_kit, persist,
    platform_name, sync_err,
};
use crate::*;

/// How long "confirm again" holds (`Account::confirm_access`: 5 minutes).
const CONFIRM_WINDOW_SECS: u64 = 300;

/// The request for a new password envelope was sent and no answer came: the
/// server may have taken it or not.
fn outcome_unknown() -> ClientError {
    ClientError::InvalidState {
        reason: "no answer to the password change; it may have taken effect".to_owned(),
    }
}

/// The verified chain and the envelopes current at its head.
struct Fetched {
    chain: ChainState,
    pw_env: PwEnvelope,
    key_env: KeyEnvelope,
    recovery_env: Option<RecoveryEnvelope>,
    /// The pages with entries, as received.
    pages: Vec<Vec<u8>>,
}

/// `PUT /v1/account/envelope`. Without an answer the outcome is unknown.
async fn put_envelope(api: &Api, req: &EnvelopeUpdateRequest) -> ClientResult<()> {
    api.put_envelope(req).await.map(drop).map_err(|e| match e {
        SyncError::Cancelled | SyncError::Offline | SyncError::Transport(_) => outcome_unknown(),
        e => sync_err(e),
    })
}

/// Bootstrap pages from `chain` (or from Genesis with `genesis_hash`) up to
/// the server's head, each page verified against the chain so far.
async fn fetch_verified(
    api: &Api,
    account_id: &pr_format::Id16,
    genesis_hash: &[u8; 32],
    known: Option<&ChainState>,
) -> ClientResult<Fetched> {
    let untrusted = |_| ClientError::ServerUntrusted {
        reason: UntrustedReason::GenesisMismatch,
    };
    let (mut chain, boot) = match known {
        Some(c) => {
            let b = api
                .bootstrap(account_id, Some(c.head_seq()))
                .await
                .map_err(sync_err)?;
            let next = if b.chain.is_empty() {
                c.clone()
            } else {
                c.extend(&b.chain, &Composite).map_err(untrusted)?
            };
            (next, b)
        }
        None => {
            let b = api.bootstrap(account_id, None).await.map_err(sync_err)?;
            let (c, _) =
                ChainState::verify_bootstrap(&b, genesis_hash, &Composite).map_err(untrusted)?;
            (c, b)
        }
    };
    let head = boot.head_seq;
    let mut pages = Vec::new();
    if !boot.chain.is_empty() {
        pages.push(boot.encode().map_err(internal)?);
    }
    let mut out = Fetched {
        chain: chain.clone(),
        pages,
        pw_env: boot.pw_envelope,
        key_env: boot.key_envelope,
        recovery_env: boot.recovery_envelope,
    };
    while chain.head_seq() < head {
        let next = api
            .bootstrap(account_id, Some(chain.head_seq()))
            .await
            .map_err(sync_err)?;
        if next.chain.is_empty() {
            return Err(ClientError::ServerUntrusted {
                reason: UntrustedReason::ChainGap,
            });
        }
        out.pages.push(next.encode().map_err(internal)?);
        chain = chain.extend(&next.chain, &Composite).map_err(untrusted)?;
        out.pw_env = next.pw_envelope;
        out.key_env = next.key_envelope;
        out.recovery_env = next.recovery_envelope;
    }
    out.chain = chain;
    Ok(out)
}

/// Opens the recovery envelope valid at the head with `code`: a missing,
/// replaced, removed or rotated-out envelope and a wrong code are all
/// `BadCredentials` (the server sees no attempt).
fn recover_keys(f: &Fetched, code: &RecoveryCode) -> ClientResult<pr_account::AccountKeys> {
    let env = f.recovery_env.as_ref().ok_or(ClientError::BadCredentials)?;
    pr_account::recovery_unlock(&f.chain, env, &f.key_env, code).map_err(|e| match e {
        pr_account::AccountError::Decrypt | pr_account::AccountError::RecoveryNotValid => {
            ClientError::BadCredentials
        }
        other => internal(other),
    })
}

impl RealClient {
    /// ADR 0126: the master password opens the anchored password envelope;
    /// any other proof is refused before anything changes.
    pub(super) async fn open_with_password(&self, proof: AccessProof) -> ClientResult<Unlocked> {
        let AccessProof::Password(pw) = proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        let (salt, kdf) = self.with_account(|a| {
            pr_account::check_pw_envelope(&a.chain, &a.pw_envelope).map_err(internal)?;
            let kdf = pr_account::envelope_kdf(&a.pw_envelope).map_err(internal)?;
            Ok((a.pw_envelope.salt, kdf))
        })?;
        let pw = super::derive_password(self.platform(), &pw, salt, &kdf).await?;
        self.with_account(|a| {
            pr_account::open_pw_envelope(&a.chain, &a.pw_envelope, &pw, &a.ask).map_err(|e| match e
            {
                pr_account::AccountError::Decrypt => ClientError::WrongPassword { attempts: 1 },
                other => internal(other),
            })
        })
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
    /// with the password it knew (ADR 0726). The same password must be
    /// enough to get the unsent changes out of it (ADR 0771).
    pub(super) async fn prove_here(&self, proof: AccessProof) -> ClientResult<()> {
        let AccessProof::Password(password) = &proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        let password = password.clone();
        match self.prove(proof, false).await {
            Err(ClientError::WrongPassword { .. }) if self.opens_kept_keys(&password).await? => {
                Ok(())
            }
            r => r.map(drop),
        }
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
        api.put_recovery(&req).await.map_err(sync_err)?;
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
        api.chain_append(entry).await.map_err(sync_err)?;
        self.take_own(next, None, &pages).await
    }

    /// Changes the master password: opens the anchored envelope with `old`,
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
        let unlocked = self.prove(AccessProof::Password(old), true).await?;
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
        match put_envelope(&api, &req).await {
            Ok(()) => self.take_own(next, Some(req.pw_envelope), &pages).await,
            // Look whether it took effect, unless a lock cut it.
            Err(e) if e == outcome_unknown() && self.cut.generation() == generation => {
                self.fetch_chain(&chain).await.map_err(|_| e.clone())?;
                self.open_with_password(AccessProof::Password(new))
                    .await
                    .map(drop)
                    .map_err(|_| e)
            }
            Err(e) => Err(e),
        }
    }

    /// The emergency kit again (`08` §11), for printing: needs the master
    /// password, like the recovery code.
    pub(super) async fn emergency_kit_impl(
        &self,
        proof: AccessProof,
    ) -> ClientResult<EmergencyKit> {
        drop(self.prove(proof, false).await?);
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

    pub(super) fn has_recovery_code_now(&self) -> ClientResult<bool> {
        self.with_account(|a| Ok(a.chain.recovery_envelope_hash().is_some()))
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
        let f = fetch_verified(&api, &kit.account_id, &kit.genesis_hash, None).await?;
        let keys = recover_keys(&f, &code)?;
        let recovery_auth = code.recovery_auth().map_err(internal)?;
        api.login_identity(
            &kit.server_id,
            &kit.account_id,
            &keys.identity_sig,
            recovery_auth.as_bytes(),
        )
        .await
        .map_err(sync_err)?;
        let dk = DeviceKeys::generate().map_err(internal)?;
        let cert = dk
            .cert(nd.device.name.trim(), platform_name(nd.device.platform))
            .map_err(|_| ClientError::invalid("device", InvalidReason::OutOfRange))?;
        let (added, chain) = pr_account::device_add_recovery(
            &f.chain,
            &keys.identity_sig,
            cert,
            now_secs(),
            &Composite,
        )
        .map_err(internal)?;
        api.chain_append(added.clone()).await.map_err(sync_err)?;
        api.clear_token();
        let device = Arc::new(dk);
        api.login_device(&kit.server_id, &device)
            .await
            .map_err(sync_err)?;
        let (req, chain) = self
            .new_password(
                &chain,
                &device,
                (&keys.urk, &keys.ask),
                &f.pw_env,
                &new_password,
            )
            .await?;
        let boot = with_own_page(f.pages, &chain, vec![added, req.entry.clone()], |p| {
            p.pw_envelope = req.pw_envelope.clone();
        })?;
        put_envelope(&api, &req).await?;
        let sealed_device = self
            .persist_new(
                &chain,
                &device,
                [0; 16],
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
                api,
                urls: kit.urls,
                server_id: kit.server_id,
                device_id: device.device_id,
                device: Some(device),
                sealed_device,
                chain,
                ask: keys.ask,
                pw_envelope: req.pw_envelope,
                key_envelope: f.key_env,
                personal_vault_id: [0; 16],
                vaults: None,
                last_sync: None,
            });
        }
        self.open_vaults(keys.urk).await?;
        Ok(self.status_now())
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
        let (api, chain, server_id, device_id, sealed, held) = self.with_account(|a| {
            Ok((
                a.api.clone(),
                a.chain.clone(),
                a.server_id,
                a.device_id,
                a.sealed_device.clone(),
                a.device.clone(),
            ))
        })?;
        let f =
            fetch_verified(&api, chain.account_id(), chain.genesis_hash(), Some(&chain)).await?;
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
        api.clear_token();
        api.login_device(&server_id, &device)
            .await
            .map_err(sync_err)?;
        let (req, next) = self
            .new_password(
                &f.chain,
                &device,
                (&keys.urk, &keys.ask),
                &f.pw_env,
                &new_password,
            )
            .await?;
        let pages = match &self.storage {
            Some(s) => {
                let mut pages = s.load_boot().await?;
                pages.extend(f.pages);
                with_own_page(pages, &next, vec![req.entry.clone()], |p| {
                    p.pw_envelope = req.pw_envelope.clone();
                })?
            }
            None => Vec::new(),
        };
        put_envelope(&api, &req).await?;
        self.with_account(|a| {
            a.key_envelope = f.key_env.clone();
            a.device = Some(device.clone());
            Ok(())
        })?;
        self.take_own(next, Some(req.pw_envelope), &pages).await?;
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
