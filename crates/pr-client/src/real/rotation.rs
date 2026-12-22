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
//! A device that was locked during the rotation takes the keys over at its
//! next unlock ([`RealClient::unlock_after_rotation`]): its locally kept
//! password envelope of the old epoch opens its device keys, and the grant
//! is accepted under the same checks.
//!
//! Before the rekey request leaves, a persistent client stores the
//! write-ahead record `RekeyPending` (ADR 0121), sealed under the old URK;
//! after a crash it takes its own new keys from there once the chain shows
//! the request applied, and it deletes the record after the kit
//! confirmation. Not yet: re-sending a request the server never applied
//! (the old keys stay valid then, and a new rotation starts afresh).

use pr_account::{AccountSecretKey, Composite, RekeyInput};
use pr_crypto::{SigningKey, SymmetricKey};
use pr_format::{Id16, ItemBody, Secret, VaultHead, VaultHeads, Wire};
use pr_store::{StoreOp, Table};
use pr_vault::VaultKeys as _;

use super::{
    RealClient, derive_password, internal, local_seal, now_secs, persist, sync_err, vault_keys_of,
    vk_account,
};
use crate::*;

/// Items of both vaults, for the progress display.
fn count_items(v: &super::Vaults) -> u32 {
    let n = v.personal.visible().count() + v.account.visible().count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Items of both vaults still sealed below `epoch`, those this device
/// cannot open included.
fn count_below(v: &super::Vaults, epoch: u32) -> u32 {
    let n = [&v.personal, &v.account]
        .iter()
        .map(|r| {
            r.items()
                .values()
                .filter(|i| {
                    i.record().epoch < epoch
                        && !matches!(
                            i.status(),
                            pr_vault::ItemStatus::Open(pr_vault::RecordContent::Tombstone)
                        )
                })
                .count()
        })
        .sum::<usize>();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The device keys of the first set that opens under `urk`, and their
/// sealed form.
fn open_any(
    account_id: &Id16,
    urk: &SymmetricKey,
    sets: &[persist::KeySet],
) -> Option<(pr_account::DeviceKeys, Vec<u8>)> {
    sets.iter().find_map(|s| {
        let keys = persist::open_device(account_id, urk, &s.device).ok()?;
        Some((keys, s.device.clone()))
    })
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
        // The gate stays held: no other sync sees a half-done rotation.
        let _pass = self.sync_gate.enter().await;
        self.sync_in_gate().await?;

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

        // Write-ahead (ADR 0121): the new keys and the exact request, sealed
        // under the old URK, before the request leaves this device.
        if let Some(storage) = &self.storage {
            let account_id = self.with_account(|a| Ok(*a.chain.account_id()))?;
            let rp = pr_format::RekeyPending {
                account_id,
                epoch: prepared.epoch,
                urk_new: Secret::new(*prepared.urk.as_bytes()),
                ask_new: Secret::new(*prepared.ask.expose()),
                ik_sig_priv_new: Secret::new(*prepared.identity_sig.to_seed_bytes()),
                ik_kem_priv_new: Secret::new(*prepared.identity_kem.to_seed()),
                request: pr_format::SecretBytes::new(prepared.request.encode().map_err(internal)?),
                created_at: now_secs(),
            };
            let sealed = persist::seal_rekey_pending(&account_id, &old.urk, &rp)?;
            storage.put_rekey_pending(Some(sealed)).await?;
        }
        // The chain with the two new entries goes to disk together with the
        // new key set.
        let boot = self
            .own_pages(
                &prepared.state,
                vec![
                    prepared.request.rotation_begin.clone(),
                    prepared.request.identity_rotate.clone(),
                ],
                |p| {
                    p.pw_envelope = prepared.request.pw_envelope.clone();
                    p.key_envelope = prepared.request.key_envelope.clone();
                    p.recovery_envelope = None;
                },
            )
            .await?;
        let api = self.ensure_session().await?;
        // The server answers an identical replay with success (ADR 0121):
        // one retry covers a lost answer.
        if api.rekey(&prepared.request).await.is_err() {
            api.rekey(&prepared.request).await.map_err(sync_err)?;
        }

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
            &boot,
        )
        .await?;
        self.reseal_all().await
    }

    /// Takes the keys of a new epoch over: account state, vault keyrings,
    /// device keys re-sealed and the new ASK stored, with the bootstrap
    /// pages `boot` of the chain.
    #[expect(clippy::too_many_arguments, reason = "the parts of one key take-over")]
    async fn take_over_keys(
        &self,
        chain: pr_account::ChainState,
        epoch: u32,
        urk: SymmetricKey,
        ask: AccountSecretKey,
        pw_envelope: pr_format::PwEnvelope,
        key_envelope: pr_format::KeyEnvelope,
        boot: &[Vec<u8>],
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
        self.with_vaults(|v, _| {
            // Records of the new epoch that were locked so far open now.
            v.account.reopen(&v.account_keys).map_err(internal)?;
            let _ = super::RealClient::load_personal_keys(v, &personal_id);
            v.personal.reopen(&v.personal_keys).map_err(internal)?;
            Ok(())
        })?;
        // What the old URK gave access to, before it is gone from the disk.
        self.save_epoch_keys().await?;
        self.persist_rotated(
            &chain,
            &device,
            personal_id,
            server_id,
            &urls,
            &urk,
            &ask,
            boot,
        )
        .await
    }

    /// The new epoch needs a new personal vault key in the account vault;
    /// the device that rotated makes it, once. Without the item (this
    /// device cannot open it) the rotation must not go on: the item would
    /// be replaced and the personal vault's old key lost.
    fn make_personal_key(&self) -> ClientResult<()> {
        self.with_vaults(|v, a| {
            let epoch = a.chain.epoch();
            let _ = super::RealClient::load_personal_keys(v, &a.personal_vault_id);
            if v.personal_keys.key(epoch).is_some()
                || a.chain.rotation().is_none_or(|r| r.signer != a.device_id)
            {
                return Ok(());
            }
            let (id, mut vkb) = v
                .account
                .visible()
                .find_map(|(id, b)| Some((*id, vault_keys_of(b, &a.personal_vault_id)?)))
                .ok_or_else(|| ClientError::InvalidState {
                    reason: "the personal vault key is not readable on this device".to_owned(),
                })?;
            let fresh = SymmetricKey::generate().map_err(internal)?;
            vkb.keys
                .insert(u64::from(epoch), Secret::new(*fresh.as_bytes()));
            vkb.modified_at = now_secs();
            let body = ItemBody::decode(&vkb.encode().map_err(internal)?).map_err(internal)?;
            v.account.edit(&id, body).map_err(internal)?;
            v.personal_keys.insert(epoch, fresh);
            Ok(())
        })
    }

    /// Stores the keys of a rotated account ([`persist::Storage::switch_keys`]).
    #[expect(clippy::too_many_arguments, reason = "the parts of one key take-over")]
    async fn persist_rotated(
        &self,
        chain: &pr_account::ChainState,
        device: &pr_account::DeviceKeys,
        personal_vault_id: Id16,
        server_id: [u8; 32],
        urls: &[String],
        urk: &SymmetricKey,
        ask: &AccountSecretKey,
        boot: &[Vec<u8>],
    ) -> ClientResult<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let account_id = *chain.account_id();
        let sealed = persist::seal_device(&account_id, urk, device)?;
        let set = persist::KeySet {
            epoch: chain.epoch(),
            envelope: self.with_account(|a| Ok(a.pw_envelope.clone()))?,
            device: sealed.clone(),
        };
        let head = chain.head();
        let saved = persist::Saved {
            account_id,
            device_id: device.device_id,
            personal_vault_id,
            server_id,
            genesis_hash: *chain.genesis_hash(),
            head_seq: head.seq,
            head_hash: head.entry_hash,
            urls: urls.to_vec(),
        };
        storage
            .switch_keys(&saved, &set, ask.expose(), boot)
            .await?;
        if !boot.is_empty() {
            self.set_stored_head(Some(head));
        }
        self.with_account(|a| {
            a.sealed_device = Some(sealed);
            Ok(())
        })
    }

    /// Opens the device keys at unlock. If the last key take-over was cut
    /// off after the new ASK was stored, the new ones lie next to the old
    /// ([`persist::KeySet`]).
    pub(super) async fn open_device_keys(
        &self,
        account_id: &Id16,
        urk: &SymmetricKey,
        sealed: &[u8],
    ) -> ClientResult<()> {
        let mut next = None;
        let keys = match (persist::open_device(account_id, urk, sealed), &self.storage) {
            (Ok(k), _) => k,
            (Err(e), None) => return Err(e),
            (Err(e), Some(storage)) => {
                let sets = storage.key_sets().await?;
                let (k, bytes) = open_any(account_id, urk, &sets).ok_or(e)?;
                next = Some(bytes);
                k
            }
        };
        let device = std::sync::Arc::new(keys);
        let (chain, personal_id, server_id, urls, ask) = self.with_account(|a| {
            a.device = Some(device.clone());
            if let Some(bytes) = &next {
                a.sealed_device = Some(bytes.clone());
            }
            Ok((
                a.chain.clone(),
                a.personal_vault_id,
                a.server_id,
                a.urls.clone(),
                AccountSecretKey::from_bytes(a.ask.expose()),
            ))
        })?;
        if next.is_some() {
            // Finish it. If that fails, the set stays and the next unlock
            // does the same.
            let _ = self
                .persist_rotated(
                    &chain,
                    &device,
                    personal_id,
                    server_id,
                    &urls,
                    urk,
                    &ask,
                    &[],
                )
                .await;
        }
        Ok(())
    }

    /// Stores the account vault keys this device holds, sealed under its
    /// device keys, while records may still need an old one (ADR 0722).
    async fn save_epoch_keys(&self) -> ClientResult<()> {
        let keys = self.with_vaults(|v, _| {
            let ring = &v.account_keys;
            Ok(ring
                .epochs()
                .filter_map(|e| Some((e, SymmetricKey::from_bytes(ring.key(e)?.as_bytes()))))
                .collect::<Vec<_>>())
        })?;
        let (device, account_id) = self.with_account(|a| {
            Ok((
                a.device.clone().ok_or(ClientError::Locked)?,
                *a.chain.account_id(),
            ))
        })?;
        self.put_epoch_keys(&device, &account_id, &keys).await
    }

    async fn put_epoch_keys(
        &self,
        device: &pr_account::DeviceKeys,
        account_id: &Id16,
        keys: &[(u32, SymmetricKey)],
    ) -> ClientResult<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let key = persist::META_EPOCH_KEYS.to_vec();
        let len = keys.len() * 36;
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(len + 4));
        plain.extend_from_slice(&u32::try_from(len).map_err(internal)?.to_be_bytes());
        for (e, k) in keys {
            plain.extend_from_slice(&e.to_be_bytes());
            plain.extend_from_slice(k.as_bytes());
        }
        let value = local_seal::seal(device, account_id, &key, &plain)?;
        storage
            .store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key,
                value,
            }])
            .await
            .map_err(internal)
    }

    /// The kept account vault keys on the disk; none if they do not open.
    async fn stored_epoch_keys(
        &self,
        device: &pr_account::DeviceKeys,
        account_id: &Id16,
    ) -> ClientResult<Vec<(u32, SymmetricKey)>> {
        let Some(storage) = &self.storage else {
            return Ok(Vec::new());
        };
        let key = persist::META_EPOCH_KEYS;
        let stored = storage.store.get(Table::Meta, key).await;
        let Some(bytes) = stored.map_err(internal)? else {
            return Ok(Vec::new());
        };
        let plain = local_seal::open(device, account_id, key, &bytes);
        let keys = plain.as_ref().and_then(|p| {
            let (n, rest) = p.expose().split_first_chunk::<4>()?;
            rest.get(..usize::try_from(u32::from_be_bytes(*n)).ok()?)
        });
        let parts = keys.unwrap_or_default().as_chunks::<36>().0.iter();
        Ok(parts
            .filter_map(|part| {
                let (e, k) = part.split_first_chunk::<4>()?;
                let k = SymmetricKey::from_bytes(k.try_into().ok()?);
                Some((u32::from_be_bytes(*e), k))
            })
            .collect())
    }

    /// Takes the kept account vault keys back at unlock.
    pub(super) async fn load_epoch_keys(&self) -> ClientResult<()> {
        let (device, account_id) = self.with_account(|a| {
            Ok((
                a.device.clone().ok_or(ClientError::Locked)?,
                *a.chain.account_id(),
            ))
        })?;
        let keys = self.stored_epoch_keys(&device, &account_id).await?;
        self.with_vaults(|v, _| {
            let own = v.account_keys.current_epoch().unwrap_or(0);
            for (e, k) in keys {
                if e < own && v.account_keys.key(e).is_none() {
                    v.account_keys.insert(e, k);
                }
            }
            Ok(())
        })
    }

    /// Deletes the kept account vault keys once the rotation is over and no
    /// record of the account vault needs them.
    pub(super) async fn drop_epoch_keys(&self) -> ClientResult<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let key = persist::META_EPOCH_KEYS;
        let stored = storage.store.get(Table::Meta, key).await;
        if stored.map_err(internal)?.is_none() {
            return Ok(());
        }
        let needed = self.with_vaults(|v, a| {
            Ok(a.chain.rotation().is_some()
                || v.account
                    .items()
                    .values()
                    .any(|i| i.record().epoch < a.chain.epoch()))
        })?;
        if needed {
            return Ok(());
        }
        storage
            .store
            .commit(vec![StoreOp::Delete {
                table: Table::Meta,
                key: key.to_vec(),
            }])
            .await
            .map_err(internal)
    }

    /// Queues every item below the current epoch for re-encryption and
    /// pushes both vaults (`spec/protocol.md` §8.1 step 2).
    async fn reseal_all(&self) -> ClientResult<RotationProgress> {
        let epoch = self.with_account(|a| Ok(a.chain.epoch()))?;
        self.make_personal_key()?;
        let total = self.with_vaults(|v, _| {
            v.account.queue_reseal(epoch);
            v.personal.queue_reseal(epoch);
            Ok(count_items(v))
        })?;
        self.flush(false).await?;
        self.flush(true).await?;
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
        let _pass = self.sync_gate.enter().await;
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
        let api = self.own_ready().await?;
        let (chain, device) = self.with_account(|a| {
            Ok((
                a.chain.clone(),
                a.device.clone().ok_or(ClientError::Locked)?,
            ))
        })?;
        let (entry, next) =
            pr_account::rotation_end(&chain, device.signer(), now_secs(), &Composite)
                .map_err(internal)?;
        let own = self.own_pages(&next, vec![entry.clone()], |_| {}).await?;
        api.chain_append(entry).await.map_err(sync_err)?;
        self.take_own(next, None, &own).await?;
        // The new kit is confirmed: the write-ahead record may go.
        if let Some(storage) = &self.storage {
            storage.put_rekey_pending(None).await?;
        }
        // Old epoch keys are deleted after `rotation_end` (§8.1 step 3):
        // from the account vault's `vault-keys` item and from the keyrings.
        self.drop_old_epoch_keys()?;
        self.flush(false).await?;
        self.push_vault(false).await?;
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
        let (api, chain, own_epoch, device, old_urk) = self.with_vaults(|v, a| {
            Ok((
                a.api.clone(),
                a.chain.clone(),
                v.account_keys.current_epoch().unwrap_or(0),
                a.device.clone().ok_or(ClientError::Locked)?,
                SymmetricKey::from_bytes(v.urk.as_bytes()),
            ))
        })?;
        if chain.epoch() <= own_epoch || chain.last_identity_rotate().is_none() {
            return Ok(false);
        }
        let (fresh, pw_env, key_env, boot) =
            Self::bootstrap_chain(&api, chain.account_id(), chain.genesis_hash()).await?;
        // The bootstrap chain must not be behind the one this sync verified.
        fresh
            .require_at_least(&chain.head())
            .map_err(|_| ClientError::ServerUntrusted {
                reason: UntrustedReason::Rollback,
            })?;
        let (epoch, urk, ask, own) = self
            .new_keys(&api, &fresh, &key_env, &device, own_epoch, &old_urk)
            .await?;
        pr_account::check_pw_envelope(&fresh, &pw_env).map_err(internal)?;
        self.take_over_keys(fresh, epoch, urk, ask, pw_env, key_env, &boot)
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
        if own {
            // This device's own rotation, resumed: re-encrypt what is left.
            self.pull_vault(true).await?;
            self.reseal_all().await?;
        }
        Ok(true)
    }

    /// Keeps the password envelope this device opened (with its epoch), so
    /// it can take a later rotation over while locked. Best effort: it is
    /// there already unless an older version wrote the store.
    pub(super) async fn save_local_envelope(&self) {
        let Some(storage) = &self.storage else {
            return;
        };
        let Ok((account_id, ask, epoch, env)) = self.with_account(|a| {
            Ok((
                *a.chain.account_id(),
                AccountSecretKey::from_bytes(a.ask.expose()),
                a.chain.epoch(),
                a.pw_envelope.clone(),
            ))
        }) else {
            return;
        };
        let _ = storage
            .save_local_envelope(&account_id, ask.expose(), epoch, env)
            .await;
    }

    /// Unlock of a device that was locked while another device rotated the
    /// keys: the current envelope does not open with this device's old ASK.
    /// The locally kept envelope of the old epoch opens the old URK, which
    /// unseals the device keys; with them the device fetches and accepts
    /// its grant (`spec/protocol.md` §8.2), checks that the master password
    /// opens the new envelope with the new ASK, and stores the new keys.
    /// If an earlier take-over was cut off, the envelope that fits the ASK
    /// in the secure slot is the one kept for that take-over.
    /// `Ok(None)`: no rotation to take over (the password is wrong).
    ///
    /// If the device cannot finish this (server not reachable or behind, no
    /// valid grant, or the password was changed as well and `password` is
    /// the last one this device knew), the keys it has open the local vault
    /// as before, and the next sync takes the new ones over (ADR 0726).
    /// The epoch returned is the one the URK belongs to.
    pub(super) async fn unlock_after_rotation(
        &self,
        password: &SecretString,
    ) -> ClientResult<Option<(SymmetricKey, u32)>> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let (chain, api, server_id, held) = self.with_account(|a| {
            Ok((
                a.chain.clone(),
                a.api.clone(),
                a.server_id,
                AccountSecretKey::from_bytes(a.ask.expose()),
            ))
        })?;
        let account_id = *chain.account_id();
        // Another process on this device may have switched the keys since
        // this one read the slot (ADR 0721).
        let ask = match storage.load().await? {
            Some((saved, _, ask)) if saved.account_id == account_id => {
                AccountSecretKey::from_bytes(&ask)
            }
            _ => AccountSecretKey::from_bytes(held.expose()),
        };
        let switched = !ask.ct_eq(&held);
        let sets = storage.key_sets().await?;
        let mut opened = None;
        for set in &sets {
            // With the ASK this process holds, the envelope of the chain's
            // epoch did not open already.
            if set.epoch == chain.epoch() && !switched {
                continue;
            }
            let local = &set.envelope;
            let kdf = pr_account::envelope_kdf(local).map_err(internal)?;
            let pwk = derive_password(self.platform(), password, local.salt, &kdf).await?;
            match pr_account::open_local_pw_envelope(local, &pwk, &ask, &account_id) {
                Ok(u) => {
                    opened = Some((set.epoch, u));
                    break;
                }
                Err(pr_account::AccountError::Decrypt) => {}
                Err(e) => return Err(internal(e)),
            }
        }
        let Some((own_epoch, old)) = opened else {
            return Ok(None);
        };
        let (device, sealed) = open_any(&account_id, &old.urk, &sets)
            .ok_or_else(|| internal("no device keys fit the opened envelope"))?;
        let device = std::sync::Arc::new(device);
        let fetched = async {
            if !api.has_token() {
                api.login_device(&server_id, &device)
                    .await
                    .map_err(sync_err)?;
            }
            let chain = pr_sync::refresh_chain(&api, &chain)
                .await
                .map_err(sync_err)?;
            let (fresh, pw_env, key_env, boot) =
                Self::bootstrap_chain(&api, &account_id, chain.genesis_hash()).await?;
            fresh
                .require_at_least(&chain.head())
                .map_err(|_| ClientError::ServerUntrusted {
                    reason: UntrustedReason::Rollback,
                })?;
            let (new_urk, new_ask) = if fresh.epoch() == own_epoch {
                // Nothing newer: only the switch to this epoch was cut off.
                let ask = AccountSecretKey::from_bytes(ask.expose());
                (SymmetricKey::from_bytes(old.urk.as_bytes()), ask)
            } else {
                let (_, urk, ask, _) = self
                    .new_keys(&api, &fresh, &key_env, &device, own_epoch, &old.urk)
                    .await?;
                (urk, ask)
            };
            // The master password must open the new envelope with the new
            // ASK to the same URK.
            pr_account::check_pw_envelope(&fresh, &pw_env).map_err(internal)?;
            let kdf = pr_account::envelope_kdf(&pw_env).map_err(internal)?;
            let pwk = derive_password(self.platform(), password, pw_env.salt, &kdf).await?;
            let now = pr_account::open_pw_envelope(&fresh, &pw_env, &pwk, &new_ask)
                .map_err(|_| ClientError::WrongPassword { attempts: 1 })?;
            if pr_crypto::h(now.urk.as_bytes()) != pr_crypto::h(new_urk.as_bytes()) {
                return Err(ClientError::InvalidState {
                    reason: "rotation grant refused: the new envelope opens another key".to_owned(),
                });
            }
            Ok::<_, ClientError>((fresh, pw_env, key_env, boot, (new_urk, new_ask)))
        }
        .await;
        let (fresh, pw_env, key_env, boot, accepted) = match fetched {
            Ok(x) => x,
            Err(ClientError::DeviceRevoked) => return Err(ClientError::DeviceRevoked),
            Err(e) => {
                self.note_outcome(&Err::<(), _>(e));
                self.with_account(|a| {
                    a.ask = ask;
                    a.device = Some(device);
                    a.sealed_device = Some(sealed);
                    Ok(())
                })?;
                return Ok(Some((old.urk, own_epoch)));
            }
        };
        // The old account vault keys open what is not re-encrypted yet.
        let mut keys = self.stored_epoch_keys(&device, &account_id).await?;
        for (e, urk) in [(own_epoch, &old.urk), (fresh.epoch(), &accepted.0)] {
            keys.retain(|(k, _)| *k != e);
            keys.push((e, vk_account(urk)?));
        }
        self.put_epoch_keys(&device, &account_id, &keys).await?;
        let (personal_id, urls) = self.with_account(|a| {
            a.chain = fresh.clone();
            a.ask = AccountSecretKey::from_bytes(accepted.1.expose());
            a.pw_envelope = pw_env;
            a.key_envelope = key_env;
            Ok((a.personal_vault_id, a.urls.clone()))
        })?;
        self.persist_rotated(
            &fresh,
            &device,
            personal_id,
            server_id,
            &urls,
            &accepted.0,
            &accepted.1,
            &boot,
        )
        .await?;
        self.with_account(|a| {
            a.device = Some(device);
            Ok(())
        })?;
        Ok(Some((accepted.0, fresh.epoch())))
    }

    /// The keys of the chain's newest epoch for this device: from its
    /// rotation grant (checked as `spec/protocol.md` §8.2 demands), or, for
    /// the device that rotated, from its own write-ahead record (ADR 0121),
    /// accepted only if the chain anchors exactly the key envelope of that
    /// request and the record's keys open it. The last value says whether
    /// the keys came from this device's own rotation.
    async fn new_keys(
        &self,
        api: &pr_sync::Api,
        fresh: &pr_account::ChainState,
        key_env: &pr_format::KeyEnvelope,
        device: &pr_account::DeviceKeys,
        own_epoch: u32,
        old_urk: &SymmetricKey,
    ) -> ClientResult<(u32, SymmetricKey, AccountSecretKey, bool)> {
        if let Some(grant) = api.grants().await.map_err(sync_err)?.grant {
            let g = pr_account::accept_rekey_grant(
                fresh,
                &device.device_id,
                &device.kem,
                own_epoch,
                &grant,
                key_env,
            )
            .map_err(|e| ClientError::InvalidState {
                reason: format!("rotation grant refused: {e}"),
            })?;
            return Ok((g.epoch, g.urk, g.ask, false));
        }
        let no_grant = || ClientError::InvalidState {
            reason: "the account's keys were rotated without a grant for this device; \
                     sign in again with the new emergency kit"
                .to_owned(),
        };
        let Some(storage) = &self.storage else {
            return Err(no_grant());
        };
        let Some(bytes) = storage.load_rekey_pending().await? else {
            return Err(no_grant());
        };
        let rp = persist::open_rekey_pending(fresh.account_id(), old_urk, &bytes)
            .map_err(|_| no_grant())?;
        let req = pr_format::RekeyRequest::decode(rp.request.expose()).map_err(internal)?;
        let anchored = rp.epoch == fresh.epoch()
            && pr_crypto::h(&req.key_envelope.encode().map_err(internal)?)
                == *fresh.key_envelope_hash()
            && req.key_envelope.encode().map_err(internal)?
                == key_env.encode().map_err(internal)?;
        if !anchored {
            return Err(no_grant());
        }
        let urk = SymmetricKey::from_bytes(rp.urk_new.expose());
        let ask = AccountSecretKey::from_bytes(rp.ask_new.expose());
        let identity =
            pr_account::open_key_envelope(fresh, key_env, &urk).map_err(|_| no_grant())?;
        if !ask.ct_eq(&AccountSecretKey::from_bytes(identity.ask.expose())) {
            return Err(no_grant());
        }
        Ok((rp.epoch, urk, ask, true))
    }

    /// Removes every vault key below the chain's epoch: the personal vault
    /// keys from the `vault-keys` item (a new revision under the new epoch)
    /// and both keyrings. Called only after `rotation_end`, when no item is
    /// sealed under an old epoch any more.
    fn drop_old_epoch_keys(&self) -> ClientResult<()> {
        self.with_vaults(|v, a| {
            let epoch = a.chain.epoch();
            let personal_id = a.personal_vault_id;
            let found = v
                .account
                .visible()
                .find_map(|(id, b)| Some((*id, vault_keys_of(b, &personal_id)?)));
            if let Some((id, mut vkb)) = found {
                // Only if the new epoch's key is there: never leave the
                // vault without a key.
                if vkb.keys.contains_key(&u64::from(epoch))
                    && vkb.keys.keys().any(|e| *e < u64::from(epoch))
                {
                    vkb.keys.retain(|e, _| *e >= u64::from(epoch));
                    vkb.modified_at = now_secs();
                    let body =
                        ItemBody::decode(&vkb.encode().map_err(internal)?).map_err(internal)?;
                    v.account.edit(&id, body).map_err(internal)?;
                }
            }
            for ring in [&mut v.account_keys, &mut v.personal_keys] {
                if ring.key(epoch).is_some() {
                    let old: Vec<u32> = ring.epochs().filter(|e| *e < epoch).collect();
                    for e in old {
                        ring.remove(e);
                    }
                }
            }
            Ok(())
        })
    }
}
