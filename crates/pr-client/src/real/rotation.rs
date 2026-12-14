// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Key rotation (R-02, `08` §4.8, `spec/protocol.md` §8).
//!
//! The rotating device:
//! 1. checks the master password (ADR 0126) and syncs, so the chain and the
//!    vault heads are current;
//! 2. sends the atomic `PUT /v1/account/rekey` (`pr_account::prepare_rekey`:
//!    `rotation_begin` + `identity_rotate`, new URK, new ASK, new identity
//!    keys, new password and key envelopes, one grant per remaining
//!    device);
//! 3. takes the new keys over locally (new `VK_account[epoch]` from the new
//!    URK, a new random `VK_personal[epoch]` in the account vault's
//!    `vault-keys` item), re-seals its device keys under the new URK and
//!    stores the new ASK;
//! 4. re-encrypts every item of both vaults under the new epoch and pushes
//!    the commits (`spec/protocol.md` §8.1 step 2);
//! 5. keeps the rotation open until the user confirms the new emergency kit
//!    ([`RealClient::confirm_rotation_kit_impl`]), which appends
//!    `rotation_end` (step 3).
//!
//! Another device of the account that is unlocked takes the new keys over
//! at its next sync ([`RealClient::adopt_rotation`]): it fetches its grant
//! and the new envelopes and accepts them only under the three conditions
//! of §8.2 (`pr_account::accept_rekey_grant`); anything else fails closed.
//!
//! Not yet in this version (see the R-02 card): the durable write-ahead
//! record `RekeyPending` (ADR 0121; a crash between the server applying the
//! rekey and the local take-over loses the new keys on this device, the
//! other remaining devices still receive them by grant), and the take-over
//! by a device that was locked during the rotation (it enrols anew with
//! the new emergency kit, `Onboarding::recover`).

use pr_account::{AccountSecretKey, Composite, RekeyInput};
use pr_crypto::{SigningKey, SymmetricKey};
use pr_format::{ItemBody, Secret, VaultHead, VaultHeads, VaultKeysBody, Wire};
use pr_vault::VaultKeys as _;

use super::{RealClient, derive_password, internal, now_secs, sync_err, vk_account};
use crate::*;

/// Items of both vaults, for the progress display.
fn count_items(v: &super::Vaults) -> u32 {
    let n = v.personal.visible().count() + v.account.visible().count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Items of both vaults still sealed below `epoch`.
fn count_below(v: &super::Vaults, epoch: u32) -> u32 {
    let n = [&v.personal, &v.account]
        .iter()
        .map(|r| {
            r.visible()
                .filter(|(id, _)| r.item(id).is_some_and(|i| i.record().epoch < epoch))
                .count()
        })
        .sum::<usize>();
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl RealClient {
    /// The open rotation as progress, if the verified chain has one.
    pub(super) fn rotation_state_now(&self) -> ClientResult<Option<RotationProgress>> {
        self.with_vaults(|v, a| {
            let Some(r) = a.chain.rotation() else {
                return Ok(None);
            };
            let total = count_items(v);
            let left = count_below(v, r.epoch);
            Ok(Some(RotationProgress {
                done: total.saturating_sub(left),
                total,
                kit_confirmed: false,
            }))
        })
    }

    /// Starts a key rotation, or resumes the open one (re-encrypting what is
    /// left). `removing`: devices that do not stay (a revoked device).
    pub(super) async fn rotate_impl(
        &self,
        proof: AccessProof,
        removing: Vec<pr_format::Id16>,
    ) -> ClientResult<RotationProgress> {
        let AccessProof::Password(password) = proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        // ADR 0126: the master password first, before anything changes.
        let (salt, kdf) = self.with_account(|a| {
            pr_account::check_pw_envelope(&a.chain, &a.pw_envelope).map_err(internal)?;
            let kdf = pr_account::envelope_kdf(&a.pw_envelope).map_err(internal)?;
            Ok((a.pw_envelope.salt, kdf))
        })?;
        let old_pw = derive_password(self.platform(), &password, salt, &kdf).await?;
        let old = self.with_account(|a| {
            pr_account::open_pw_envelope(&a.chain, &a.pw_envelope, &old_pw, &a.ask).map_err(|e| {
                match e {
                    pr_account::AccountError::Decrypt => ClientError::WrongPassword { attempts: 1 },
                    other => internal(other),
                }
            })
        })?;
        drop(old_pw);

        // Current chain and vault heads (`HeadsStale` otherwise).
        self.sync_impl().await?;

        if self.with_account(|a| Ok(a.chain.rotation().is_some()))? {
            // Resume: the keys are new already; re-encrypt what is left.
            return self.reseal_all().await;
        }

        // A fresh salt for the new password envelope.
        let mut new_salt = [0u8; 32];
        pr_crypto::random_bytes(&mut new_salt).map_err(internal)?;
        let new_kdf = pr_crypto::KdfParams::DEFAULT;
        let new_pw = derive_password(self.platform(), &password, new_salt, &new_kdf).await?;

        let prepared = self.with_vaults(|v, a| {
            let device = a.device.clone().ok_or(ClientError::Locked)?;
            let identity = pr_account::open_key_envelope(&a.chain, &a.key_envelope, &old.urk)
                .map_err(internal)?;
            let ik =
                SigningKey::from_seed_bytes(identity.ik_sig_priv.expose()).map_err(internal)?;
            let mut heads = std::collections::BTreeMap::new();
            for (vid, r) in [
                (*a.chain.account_vault_id(), &v.account),
                (a.personal_vault_id, &v.personal),
            ] {
                if let Some(h) = r.state().head() {
                    heads.insert(
                        vid,
                        VaultHead {
                            counter: h.counter,
                            commit_hash: h.commit_hash,
                        },
                    );
                }
            }
            let remaining = pr_account::suggested_remaining(&a.chain, &removing, None);
            pr_account::prepare_rekey(
                RekeyInput {
                    state: &a.chain,
                    signer: device.signer(),
                    current_ik: &ik,
                    old_ask: &a.ask,
                    remaining,
                    vault_heads: VaultHeads(heads),
                    password: &new_pw,
                    kdf: new_kdf,
                    envelope_version: a.pw_envelope.envelope_version.saturating_add(1),
                    time: now_secs(),
                },
                &Composite,
            )
            .map_err(|e| match e {
                pr_account::AccountError::Rotation(_) => ClientError::InvalidState {
                    reason: format!("key rotation refused: {e}"),
                },
                other => internal(other),
            })
        })?;
        drop(new_pw);

        let api = self.ensure_session().await?;
        api.rekey(&prepared.request).await.map_err(sync_err)?;

        let pr_account::PreparedRekey {
            request,
            epoch,
            urk,
            ask,
            state,
            ..
        } = prepared;
        self.take_over_keys(
            state,
            epoch,
            urk,
            ask,
            request.pw_envelope,
            request.key_envelope,
            true,
        )
        .await?;
        self.reseal_all().await
    }

    /// Takes the keys of a new epoch over: account state, vault keyrings,
    /// the personal vault key of the new epoch (made here if the account
    /// vault does not have it yet), device keys re-sealed and the new ASK
    /// stored.
    #[allow(clippy::too_many_arguments, reason = "the parts of one key take-over")]
    async fn take_over_keys(
        &self,
        chain: pr_account::ChainState,
        epoch: u32,
        urk: SymmetricKey,
        ask: AccountSecretKey,
        pw_envelope: pr_format::PwEnvelope,
        key_envelope: pr_format::KeyEnvelope,
        make_personal_key: bool,
    ) -> ClientResult<()> {
        let vk_acct = vk_account(&urk)?;
        let (device, personal_id, urls, server_id) = self.with_vaults(|v, a| {
            v.account_keys
                .insert(epoch, SymmetricKey::from_bytes(vk_acct.as_bytes()));
            v.urk = SymmetricKey::from_bytes(urk.as_bytes());
            Ok((
                a.device.clone().ok_or(ClientError::Locked)?,
                a.personal_vault_id,
                a.urls.clone(),
                a.server_id,
            ))
        })?;
        self.with_account(|a| {
            a.chain = chain.clone();
            a.ask = AccountSecretKey::from_bytes(ask.expose());
            a.pw_envelope = pw_envelope;
            a.key_envelope = key_envelope;
            Ok(())
        })?;
        // The personal vault key of the new epoch: from the account vault
        // (another device made it) or new.
        self.with_vaults(|v, _| {
            // Records of the new epoch that were locked so far open now.
            v.account.reopen(&v.account_keys).map_err(internal)?;
            let _ = super::RealClient::load_personal_keys(v, &personal_id);
            v.personal.reopen(&v.personal_keys).map_err(internal)?;
            if !make_personal_key || v.personal_keys.key(epoch).is_some() {
                return Ok(());
            }
            let found = v.account.visible().find_map(|(id, body)| {
                if body.item_type != "vault-keys" {
                    return None;
                }
                let vk = VaultKeysBody::decode(&body.encode().ok()?).ok()?;
                (vk.vault_id == personal_id).then_some((*id, vk))
            });
            let (id, mut vkb) = found.ok_or_else(|| internal("no vault-keys item"))?;
            let fresh = SymmetricKey::generate().map_err(internal)?;
            vkb.keys
                .insert(u64::from(epoch), Secret::new(*fresh.as_bytes()));
            vkb.modified_at = now_secs();
            let body = ItemBody::decode(&vkb.encode().map_err(internal)?).map_err(internal)?;
            v.account.edit(&id, body).map_err(internal)?;
            v.personal_keys.insert(epoch, fresh);
            Ok(())
        })?;
        // Device keys under the new URK; the new ASK in the secure slot.
        if let Some(sealed) = self
            .persist_new(&chain, &device, personal_id, server_id, &urls, &urk, &ask)
            .await?
        {
            self.with_account(|a| {
                a.sealed_device = Some(sealed);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Queues every item below the current epoch for re-encryption and
    /// pushes both vaults (`spec/protocol.md` §8.1 step 2).
    async fn reseal_all(&self) -> ClientResult<RotationProgress> {
        let epoch = self.with_account(|a| Ok(a.chain.epoch()))?;
        let total = self.with_vaults(|v, _| {
            v.account.queue_reseal(epoch);
            v.personal.queue_reseal(epoch);
            Ok(count_items(v))
        })?;
        self.persist_outbox(false).await?;
        self.persist_outbox(true).await?;
        self.push_vault(false).await?;
        self.push_vault(true).await?;
        let left = self.with_vaults(|v, _| Ok(count_below(v, epoch)))?;
        Ok(RotationProgress {
            done: total.saturating_sub(left),
            total,
            kit_confirmed: false,
        })
    }

    /// The user confirmed the new kit: `rotation_end` (`spec/protocol.md`
    /// §8.1 step 3). Refused while items are still sealed under an old
    /// epoch, or without an open rotation.
    pub(super) async fn confirm_rotation_kit_impl(&self) -> ClientResult<RotationProgress> {
        let Some(progress) = self.rotation_state_now()? else {
            return Err(ClientError::InvalidState {
                reason: "no key rotation waits for its new emergency kit".to_owned(),
            });
        };
        if progress.done < progress.total {
            // Re-encryption left over (an interrupted rotation): finish it.
            let p = self.reseal_all().await?;
            if p.done < p.total {
                return Err(ClientError::InvalidState {
                    reason: "items are still sealed under the old keys".to_owned(),
                });
            }
        }
        let api = self.ensure_session().await?;
        let (chain, device) = self.with_account(|a| {
            Ok((
                a.chain.clone(),
                a.device.clone().ok_or(ClientError::Locked)?,
            ))
        })?;
        let (entry, next) =
            pr_account::rotation_end(&chain, device.signer(), now_secs(), &Composite)
                .map_err(internal)?;
        api.chain_append(entry).await.map_err(sync_err)?;
        self.with_account(|a| {
            a.chain = next;
            Ok(())
        })?;
        Ok(RotationProgress {
            done: progress.total,
            total: progress.total,
            kit_confirmed: true,
        })
    }

    /// After a chain refresh in an unlocked sync: if the chain carries a
    /// newer epoch than this device holds, fetch the grant and the new
    /// envelopes and take the keys over (`spec/protocol.md` §8.2). A grant
    /// that fails a check is discarded and the sync fails closed.
    pub(super) async fn adopt_rotation(&self) -> ClientResult<bool> {
        let (api, chain, own_epoch, device) = self.with_vaults(|v, a| {
            Ok((
                a.api.clone(),
                a.chain.clone(),
                v.account_keys.current_epoch().unwrap_or(0),
                a.device.clone().ok_or(ClientError::Locked)?,
            ))
        })?;
        if chain.epoch() <= own_epoch || chain.last_identity_rotate().is_none() {
            return Ok(false);
        }
        let grant = api.grants().await.map_err(sync_err)?.grant.ok_or_else(|| {
            ClientError::InvalidState {
                reason: "the account's keys were rotated without a grant for this device"
                    .to_owned(),
            }
        })?;
        let (fresh, pw_env, key_env, _) =
            Self::bootstrap_chain(&api, chain.account_id(), chain.genesis_hash()).await?;
        // The bootstrap chain must not be behind the one this sync verified.
        fresh
            .require_at_least(&chain.head())
            .map_err(|_| ClientError::ServerUntrusted {
                reason: UntrustedReason::Rollback,
            })?;
        let accepted = pr_account::accept_rekey_grant(
            &fresh,
            &device.device_id,
            &device.kem,
            own_epoch,
            &grant,
            &key_env,
        )
        .map_err(|e| ClientError::InvalidState {
            reason: format!("rotation grant refused: {e}"),
        })?;
        pr_account::check_pw_envelope(&fresh, &pw_env).map_err(internal)?;
        let epoch = accepted.epoch;
        self.take_over_keys(
            fresh,
            epoch,
            accepted.urk,
            accepted.ask,
            pw_env,
            key_env,
            false,
        )
        .await?;
        // The account vault of the new epoch (with the personal vault key of
        // the new epoch) and then the personal vault.
        self.pull_vault(false).await?;
        let pid = self.with_account(|a| Ok(a.personal_vault_id))?;
        self.with_vaults(|v, _| {
            super::RealClient::load_personal_keys(v, &pid)?;
            v.personal.reopen(&v.personal_keys).map_err(internal)?;
            Ok(())
        })?;
        Ok(true)
    }
}
