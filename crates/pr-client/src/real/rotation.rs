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
//!    URK, a new random `VK_personal[epoch]` next to the older ones in the
//!    account vault's `vault-keys` item, which only ever gains keys, ADR
//!    0770), re-seals its device keys under the new URK and
//!    stores the new ASK;
//! 4. re-encrypts every item of both vaults under the new epoch and pushes
//!    the commits (`spec/protocol.md` §8.1 step 2);
//! 5. keeps the rotation open until the user confirms the new emergency kit
//!    ([`RealClient::confirm_rotation_kit_impl`]), which appends
//!    `rotation_end` (step 3).
//!
//! If the rotating device is lost after step 2, any other one finishes steps
//! 3 to 5 (ADR 0770).
//!
//! Another device of the account that is unlocked takes the new keys over
//! at its next sync ([`RealClient::adopt_rotation`]): it fetches its grant
//! and the new envelopes and accepts them only under the three conditions
//! of §8.2 (`pr_account::accept_rekey_grant`); anything else fails closed.
//!
//! A device that was locked during the rotation takes the keys over at its
//! next unlock ([`RealClient::unlock_after_rotation`]): its locally kept
//! password envelope of the old epoch opens its device keys and the vaults,
//! and the grant is then accepted under the same checks.
//!
//! Before the rekey request leaves, a persistent client stores the
//! write-ahead record `RekeyPending` (ADR 0121), sealed under the old URK;
//! after a crash it takes its own new keys from there once the chain shows
//! the request applied, and it deletes the record after the kit
//! confirmation. Not yet: re-sending a request the server never applied
//! (the old keys stay valid then, and a new rotation starts afresh).

use std::collections::btree_map::Entry;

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

/// Items still sealed below `epoch` that have to be re-encrypted before the
/// rotation may end. In the account vault that includes those this device
/// has no key for: its old key is deleted afterwards. The old personal keys
/// stay (ADR 0770), so an item of the personal vault that cannot be read
/// here loses nothing. A damaged record cannot be re-encrypted by anyone.
pub(super) fn count_below(v: &super::Vaults, epoch: u32) -> u32 {
    use pr_vault::{ItemStatus as S, RecordContent};
    let left = |r: &pr_vault::Replica, locked_counts: bool| {
        r.items()
            .values()
            .filter(|i| {
                i.record().epoch < epoch
                    && match i.status() {
                        S::Open(c) => matches!(c, RecordContent::Item(_)),
                        S::Locked { .. } => locked_counts,
                        S::Damaged { .. } => false,
                    }
            })
            .count()
    };
    let n = left(&v.personal, false) + left(&v.account, true);
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// This device cannot read the vault keys (ADR 0770, limit) and has a
/// vault of its own to save.
pub(super) fn cannot_follow() -> ClientError {
    ClientError::InvalidState {
        reason: "this device missed a key rotation, and the next one is not finished: new items \
                 do not arrive here, and changes made here are only on this device. Unlock the \
                 device that started the rotation and let it sync, or finish the rotation on \
                 another device. If none of them is left, export your vault here, create a new \
                 account and import the file. A lost device can still be revoked from here \
                 without new keys"
            .to_owned(),
    }
}

/// A device joined while the account vault was still under the old key, so
/// it cannot read anything yet.
pub(super) fn unfinished() -> ClientError {
    ClientError::InvalidState {
        reason: "a key rotation of this account is not finished, so this device cannot open the \
                 vault yet; finish it on a device that was there before (confirm the new \
                 emergency kit), then unlock here with the master password"
            .to_owned(),
    }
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
    /// left) if it keeps exactly the confirmed devices. `stay`: the devices
    /// the user confirmed (SCR-15).
    pub(super) async fn rotate_impl(
        &self,
        proof: AccessProof,
        stay: StayChoice,
    ) -> ClientResult<RotationProgress> {
        let AccessProof::Password(password) = &proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        let password = password.clone();
        // Current chain and vault heads (`HeadsStale` otherwise). The gate
        // stays held: no other sync sees a half-done rotation.
        let _pass = self.sync_gate.enter().await;
        self.sync_in_gate().await?;
        // ADR 0126: the master password, before anything changes. After the
        // sync, because the new envelope is sealed under it: if it was
        // changed on another device, the old one must not come back.
        let old = self.open_with_password(proof).await?;
        self.rotate_in_gate(&password, &old, None, &stay).await
    }

    /// The rotation itself, for a caller that holds the gate, has synced and
    /// has opened the current envelope with `password` (`old`). `removing`:
    /// the device being revoked, if any.
    pub(super) async fn rotate_in_gate(
        &self,
        password: &SecretString,
        old: &pr_account::Unlocked,
        removing: Option<pr_format::Id16>,
        stay: &StayChoice,
    ) -> ClientResult<RotationProgress> {
        if self.with_account(|a| Ok(a.chain.rotation().is_some()))? {
            // Its list is fixed. Resume only if that list is the confirmed
            // one; otherwise a device the user removed would keep access.
            self.with_account(|a| {
                let ids: Vec<_> = stay.remaining.iter().map(DeviceId::to_bytes).collect();
                if pr_account::open_rotation_matches(&a.chain, stay.head_seq, &ids) {
                    return Ok(());
                }
                super::devices::confirmed(&a.chain, &a.device_id, removing, stay)?;
                Err(super::devices::rotation_open())
            })?;
            // The keys are new already; re-encrypt what is left.
            return self.reseal_all().await;
        }

        // A fresh salt for the new password envelope.
        let mut new_salt = [0u8; 32];
        pr_crypto::random_bytes(&mut new_salt).map_err(internal)?;
        let new_kdf = pr_crypto::KdfParams::DEFAULT;
        let new_pw = derive_password(self.platform(), password, new_salt, &new_kdf).await?;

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
            let remaining = super::devices::confirmed(&a.chain, &a.device_id, removing, stay)?;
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
        match api.rekey(&prepared.request).await {
            Ok(()) => {}
            // Locked meanwhile: if the server applied it, the next unlock
            // takes the keys from the write-ahead record.
            Err(pr_sync::SyncError::Cancelled) => return Err(ClientError::Locked),
            Err(_) => api.rekey(&prepared.request).await.map_err(sync_err)?,
        }

        let pr_account::PreparedRekey {
            request,
            urk,
            ask,
            state,
            ..
        } = prepared;
        self.take_over_keys(
            state,
            urk,
            ask,
            request.pw_envelope,
            request.key_envelope,
            &boot,
            true,
        )
        .await?;
        self.reseal_all().await
    }

    /// Takes the keys of a new epoch over: first on the disk (what the old
    /// URK gave access to, then the new key set with the bootstrap pages
    /// `boot` of the chain, ADR 0722), then in memory in one step. The disk
    /// part needs no open vault and a lock does not cut it, so a lock comes
    /// before the step in memory (this process then still has the old keys,
    /// and the next unlock takes the new ones over again) or after it (ADR
    /// 0710). `own`: this device has just rotated, with both vaults at the
    /// server's heads.
    #[expect(clippy::too_many_arguments, reason = "the parts of one key take-over")]
    async fn take_over_keys(
        &self,
        chain: pr_account::ChainState,
        urk: SymmetricKey,
        ask: AccountSecretKey,
        pw_envelope: pr_format::PwEnvelope,
        key_envelope: pr_format::KeyEnvelope,
        boot: &[Vec<u8>],
        own: bool,
    ) -> ClientResult<()> {
        let epoch = chain.epoch();
        let account_id = *chain.account_id();
        let vk_acct = vk_account(&urk)?;
        let (device, mut keys, mut saved) = self.with_vaults(|v, a| {
            let ring = &v.account_keys;
            let keys: Vec<_> = ring
                .epochs()
                .filter_map(|e| Some((e, SymmetricKey::from_bytes(ring.key(e)?.as_bytes()))))
                .collect();
            let device = a.device.clone().ok_or(ClientError::Locked)?;
            Ok((device, keys, super::chainstate::saved_of(a)))
        })?;
        let sealed = persist::seal_device(&account_id, &urk, &device)?;
        keys.push((epoch, SymmetricKey::from_bytes(vk_acct.as_bytes())));
        self.put_epoch_keys(&device, &account_id, &keys).await?;
        let head = chain.head();
        saved.head_seq = head.seq;
        saved.head_hash = head.entry_hash;
        let set = persist::KeySet {
            epoch,
            envelope: pw_envelope.clone(),
            device: sealed.clone(),
        };
        if let Some(storage) = &self.storage {
            storage
                .switch_keys(&saved, &set, ask.expose(), boot)
                .await?;
            self.set_stored_head(Some(head));
        }
        let stored = self.storage.is_some();
        {
            let mut g = self.lock_inner();
            let a = g.account.as_mut().ok_or(ClientError::NoAccount)?;
            let v = a.vaults.as_mut().ok_or(ClientError::Locked)?;
            a.chain = chain;
            a.ask = ask;
            a.pw_envelope = pw_envelope;
            a.key_envelope = key_envelope;
            if stored {
                a.sealed_device = Some(sealed);
            }
            v.urk = urk;
            v.account_keys.insert(epoch, vk_acct);
            // Records of the new epoch that were locked so far open now.
            v.account.reopen(&v.account_keys).map_err(internal)?;
            let _ = Self::load_personal_keys(v, &a.personal_vault_id);
            v.personal.reopen(&v.personal_keys).map_err(internal)?;
            if own {
                // In the same step for a client without storage: a lock
                // leaves it only the key of the new epoch. If this fails,
                // `reseal_all` reports it.
                let _ = Self::add_personal_key(v, &a.chain, &a.personal_vault_id);
            }
        }
        Ok(())
    }

    /// Makes sure that the account vault has a personal vault key of the
    /// chain's epoch, and every older one this device knows: a key is never
    /// taken out of the item (ADR 0770). Any device may do this at any time.
    /// The new key counts once the server has it; if two devices make one,
    /// the first upload wins, and nobody has used the other.
    ///
    /// Without the item (this device cannot open it) nothing is written: it
    /// would be replaced and the personal vault's old keys lost.
    fn add_personal_key(
        v: &mut super::Vaults,
        chain: &pr_account::ChainState,
        personal_vault_id: &Id16,
    ) -> ClientResult<()> {
        let _ = Self::load_personal_keys(v, personal_vault_id);
        let (id, mut vkb) = v
            .account
            .visible()
            .find_map(|(id, b)| Some((*id, vault_keys_of(b, personal_vault_id)?)))
            .ok_or_else(cannot_follow)?;
        let before = vkb.keys.len();
        for e in v.personal_keys.epochs() {
            if let Some(k) = v.personal_keys.key(e) {
                vkb.keys
                    .entry(u64::from(e))
                    .or_insert_with(|| Secret::new(*k.as_bytes()));
            }
        }
        if let Entry::Vacant(new) = vkb.keys.entry(u64::from(chain.epoch())) {
            let fresh = SymmetricKey::generate().map_err(internal)?;
            new.insert(Secret::new(*fresh.as_bytes()));
        }
        if vkb.keys.len() == before {
            return Ok(());
        }
        vkb.modified_at = now_secs();
        let body = ItemBody::decode(&vkb.encode().map_err(internal)?).map_err(internal)?;
        v.account.edit(&id, body).map_err(internal)
    }

    /// Part of every sync, before the uploads (ADR 0770): puts back a
    /// personal vault key that is missing in the account vault, makes the
    /// one of a rotation if this device or no active one has started it, and
    /// re-encrypts what came in under an old key after the rotation ended.
    /// While another active device is rotating, the user decides
    /// ([`Self::rotate_impl`], [`Self::confirm_rotation_kit_impl`]).
    pub(super) fn tend_vault_keys(&self) -> ClientResult<()> {
        self.with_vaults(|v, a| {
            let theirs = a
                .chain
                .rotation()
                .is_some_and(|r| r.signer != a.device_id && a.chain.is_active(&r.signer));
            if !theirs {
                // A device that joined during the rotation cannot; the
                // others can.
                let _ = Self::add_personal_key(v, &a.chain, &a.personal_vault_id);
            }
            if a.chain.rotation().is_none() {
                v.account.queue_reseal(a.chain.epoch());
                v.personal.queue_reseal(a.chain.epoch());
            }
            Ok(())
        })
    }

    /// Whether a device that joins now could open the vaults. It gets only
    /// the newest account key, so the item with the vault keys must be under
    /// that one on the server (`spec/protocol.md` §8.1 step 3). For a caller
    /// in the gate; syncs if it looks as if not.
    pub(super) async fn ready_for_devices(&self) -> ClientResult<()> {
        let ready = || {
            self.with_vaults(|v, a| {
                Ok(v.account.items().values().any(|i| {
                    i.record().epoch >= a.chain.epoch()
                        && matches!(i.status(), pr_vault::ItemStatus::Open(c)
                        if c.body().is_some_and(|b| {
                            vault_keys_of(b, &a.personal_vault_id).is_some()
                        }))
                }))
            })
        };
        if ready()? {
            return Ok(());
        }
        self.sync_in_gate().await?;
        if ready()? {
            return Ok(());
        }
        self.with_vaults(|v, a| {
            Err(if Self::keys_out_of_reach(v, &a.personal_vault_id) {
                cannot_follow()
            } else {
                super::devices::rotation_open()
            })
        })
    }

    /// Finishes a key switch that was cut off after the Account Secret Key
    /// `ask` went to the secure slot ([`persist::Storage::switch_keys`]):
    /// `set` is the one it opens. Best effort: the set stays, and the next
    /// unlock does the same.
    async fn finish_switch(&self, set: &persist::KeySet, ask: &AccountSecretKey) {
        if let Some(storage) = &self.storage
            && let Ok(saved) = self.saved_now()
        {
            let _ = storage.switch_keys(&saved, set, ask.expose(), &[]).await;
        }
    }

    /// Opens the device keys at unlock. If the last key take-over was cut
    /// off after the new ASK was stored, the new ones lie next to the old
    /// ([`persist::KeySet`]). A lock since `generation` wins.
    pub(super) async fn open_device_keys(
        &self,
        account_id: &Id16,
        urk: &SymmetricKey,
        sealed: &[u8],
        generation: u64,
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
        let (set, ask) = self.with_account(|a| {
            if self.cut.generation() != generation {
                return Err(ClientError::Locked);
            }
            a.device = Some(std::sync::Arc::new(keys));
            let set = next.map(|device| {
                a.sealed_device = Some(device.clone());
                persist::KeySet {
                    epoch: a.chain.epoch(),
                    envelope: a.pw_envelope.clone(),
                    device,
                }
            });
            Ok((set, AccountSecretKey::from_bytes(a.ask.expose())))
        })?;
        if let Some(set) = set {
            self.finish_switch(&set, &ask).await;
        }
        Ok(())
    }

    /// Stores account vault keys, sealed under the device keys, while
    /// records may still need an old one (ADR 0722).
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

    /// Forgets the old account vault keys, in memory and on the disk, once
    /// the rotation is over and no record of the account vault needs them.
    /// None can come any more: it would have to follow a record of the new
    /// epoch, and whoever has read that seals under the new key (ADR 0770).
    pub(super) async fn drop_epoch_keys(&self) -> ClientResult<()> {
        let needed = self.with_vaults(|v, a| {
            let epoch = a.chain.epoch();
            let needed = a.chain.rotation().is_some()
                || v.account_keys.key(epoch).is_none()
                || v.account.items().values().any(|i| i.record().epoch < epoch);
            if !needed {
                let old: Vec<u32> = v.account_keys.epochs().filter(|e| *e < epoch).collect();
                for e in old {
                    v.account_keys.remove(e);
                }
            }
            Ok(needed)
        })?;
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let key = persist::META_EPOCH_KEYS;
        let stored = storage.store.get(Table::Meta, key).await;
        if needed || stored.map_err(internal)?.is_none() {
            return Ok(());
        }
        // The write-ahead record too: a lock may have cut the confirmation
        // that deletes it, and the old URK would open the new keys with it.
        let delete = |key: &[u8]| StoreOp::Delete {
            table: Table::Meta,
            key: key.to_vec(),
        };
        let ops = vec![delete(key), delete(persist::META_REKEY_PENDING)];
        storage.store.commit(ops).await.map_err(internal)
    }

    /// Makes the new personal vault key if nobody has, queues every item
    /// below the current epoch for re-encryption and pushes both vaults
    /// (`spec/protocol.md` §8.1 step 2).
    async fn reseal_all(&self) -> ClientResult<RotationProgress> {
        let epoch = self.with_account(|a| Ok(a.chain.epoch()))?;
        self.with_vaults(|v, a| Self::add_personal_key(v, &a.chain, &a.personal_vault_id))?;
        let total = self.with_vaults(|v, _| {
            v.account.queue_reseal(epoch);
            v.personal.queue_reseal(epoch);
            Ok(count_items(v))
        })?;
        self.flush(false).await?;
        self.flush(true).await?;
        self.push_vault(false).await?;
        self.push_vault(true).await?;
        let left = self.with_vaults(|v, _| {
            // Without the new key nothing can be written any more.
            let keyless = v.personal_keys.key(epoch).is_none();
            Ok(count_below(v, epoch).max(u32::from(keyless)))
        })?;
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
        let none = || ClientError::InvalidState {
            reason: "no key rotation waits for its new emergency kit".to_owned(),
        };
        self.rotation_state_now()?.ok_or_else(none)?;
        // What other devices have sent meanwhile is re-encrypted as well.
        self.sync_in_gate().await?;
        self.rotation_state_now()?.ok_or_else(none)?;
        let progress = self.reseal_all().await?;
        if progress.done < progress.total {
            return Err(ClientError::InvalidState {
                reason: "items are still sealed under the old keys".to_owned(),
            });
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
        // The old personal vault keys stay in the account vault: an upload
        // may still be on its way (ADR 0770).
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
        let (urk, ask, own) = self
            .new_keys(&api, &fresh, &key_env, &device, own_epoch, &old_urk)
            .await?;
        pr_account::check_pw_envelope(&fresh, &pw_env).map_err(internal)?;
        self.take_over_keys(fresh, urk, ask, pw_env, key_env, &boot, false)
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

    /// Unlock of a device whose keys are older than the chain it knows (the
    /// keys were rotated while it was locked, or a lock or the end of the
    /// process cut its own take-over): the current envelope does not open
    /// with this device's old ASK. The locally kept envelope of the old
    /// epoch opens the old URK, which unseals the device keys. If an earlier
    /// take-over was cut off after the ASK went to the secure slot, the
    /// envelope that fits is the one kept for that take-over.
    ///
    /// The result is that URK with its epoch: the vaults open with it as
    /// before, also without the server, and then take the newer keys over
    /// like an unlocked device ([`Self::adopt_rotation`], ADR 0726), while
    /// the old ones still open what is not re-encrypted. If the password was
    /// changed as well, `password` is the last one this device knew.
    /// `Ok(None)`: no kept envelope opens (the password is wrong).
    pub(super) async fn unlock_after_rotation(
        &self,
        password: &SecretString,
        generation: u64,
    ) -> ClientResult<Option<(SymmetricKey, u32)>> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let (account_id, epoch, held) = self.with_account(|a| {
            Ok((
                *a.chain.account_id(),
                a.chain.epoch(),
                AccountSecretKey::from_bytes(a.ask.expose()),
            ))
        })?;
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
            if set.epoch == epoch && !switched {
                continue;
            }
            let local = &set.envelope;
            let kdf = pr_account::envelope_kdf(local).map_err(internal)?;
            let pwk = derive_password(self.platform(), password, local.salt, &kdf).await?;
            match pr_account::open_local_pw_envelope(local, &pwk, &ask, &account_id) {
                Ok(u) => {
                    opened = Some((set, u.urk));
                    break;
                }
                Err(pr_account::AccountError::Decrypt) => {}
                Err(e) => return Err(internal(e)),
            }
        }
        let Some((set, urk)) = opened else {
            return Ok(None);
        };
        let (device, sealed) = open_any(&account_id, &urk, &sets)
            .ok_or_else(|| internal("no device keys fit the opened envelope"))?;
        self.with_account(|a| {
            // A lock during the key derivation wins.
            if self.cut.generation() != generation {
                return Err(ClientError::Locked);
            }
            a.ask = AccountSecretKey::from_bytes(ask.expose());
            a.device = Some(std::sync::Arc::new(device));
            a.sealed_device = Some(sealed.clone());
            Ok(())
        })?;
        if sets.first().is_none_or(|s| s.device != sealed) {
            let set = persist::KeySet {
                epoch: set.epoch,
                envelope: set.envelope.clone(),
                device: sealed,
            };
            self.finish_switch(&set, &ask).await;
        }
        Ok(Some((urk, set.epoch)))
    }

    /// Whether `password` opens the envelope kept with this device's keys,
    /// while those are of an epoch before the chain's. Once a rotation is
    /// taken over only the current envelope counts. Changes nothing.
    pub(super) async fn opens_kept_keys(&self, password: &SecretString) -> ClientResult<bool> {
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        let (account_id, epoch, ask) = self.with_account(|a| {
            let ask = AccountSecretKey::from_bytes(a.ask.expose());
            Ok((*a.chain.account_id(), a.chain.epoch(), ask))
        })?;
        let sets = storage.key_sets().await?;
        if sets.iter().any(|s| s.epoch >= epoch) {
            return Ok(false);
        }
        for set in &sets {
            let kdf = pr_account::envelope_kdf(&set.envelope).map_err(internal)?;
            let salt = set.envelope.salt;
            let pw = derive_password(self.platform(), password, salt, &kdf).await?;
            match pr_account::open_local_pw_envelope(&set.envelope, &pw, &ask, &account_id) {
                Ok(_) => return Ok(true),
                Err(pr_account::AccountError::Decrypt) => {}
                Err(e) => return Err(internal(e)),
            }
        }
        Ok(false)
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
    ) -> ClientResult<(SymmetricKey, AccountSecretKey, bool)> {
        // One of an earlier rotation is as good as none: a server restored
        // from a backup has only that (ADR 0771).
        let grant = api.grants().await.map_err(sync_err)?.grant;
        if let Some(grant) = grant.filter(|g| g.epoch >= fresh.epoch()) {
            let g = pr_account::accept_rekey_grant(
                fresh,
                &device.device_id,
                &device.kem,
                own_epoch,
                &grant,
                key_env,
            )
            .map_err(|e| {
                self.set_trust(TrustState::GrantRejected);
                ClientError::InvalidState {
                    reason: format!("rotation grant refused: {e}"),
                }
            })?;
            return Ok((g.urk, g.ask, false));
        }
        // Another process on this device has rotated, and its record is gone
        // with the confirmation: the new keys are on this disk, and only the
        // master password opens them.
        let held = self.with_account(|a| Ok(AccountSecretKey::from_bytes(a.ask.expose())))?;
        if let Some(storage) = &self.storage
            && storage.load_rekey_pending().await?.is_none()
            && let Some((_, _, ask)) = storage.load().await?
            && !AccountSecretKey::from_bytes(&ask).ct_eq(&held)
            && storage
                .key_sets()
                .await?
                .iter()
                .any(|s| s.epoch >= fresh.epoch())
        {
            return Err(ClientError::InvalidState {
                reason: "the account's keys were rotated by another window or program on this \
                         device; lock and unlock here to go on, your changes are saved"
                    .to_owned(),
            });
        }
        let no_grant = || {
            // The status says so until a sync succeeds, also after a restart.
            self.set_trust(TrustState::GrantRejected);
            ClientError::InvalidState {
                reason: "the account's keys were rotated without a grant for this device; \
                         export your vault first, because changes that were not sent are only \
                         on this device, then sign in again with the new emergency kit and \
                         import the file"
                    .to_owned(),
            }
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
        Ok((urk, ask, true))
    }
}
