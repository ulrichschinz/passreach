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
//!    device). The key envelope carries the vault roots of all earlier
//!    epochs, so there is no key left to make afterwards (SCR-22);
//! 3. takes the new keys over locally, re-seals its device keys under the
//!    new URK and stores the new ASK;
//! 4. re-encrypts every item of both vaults under the new epoch and pushes
//!    the commits (`spec/protocol.md` §8.1 step 2);
//! 5. keeps the rotation open until the user confirms the new emergency kit
//!    ([`RealClient::confirm_rotation_kit_impl`]), which appends
//!    `rotation_end` (step 3).
//!
//! Any other device can finish steps 4 and 5. A rotation for other devices
//! than those of the open one replaces it (ADR 0803).
//!
//! Another device of the account that is unlocked takes the new keys over
//! at its next sync ([`RealClient::adopt_rotation`]): it takes its grant
//! and the new envelopes and accepts them only under the conditions
//! of §8.2 (`pr_account::accept_rekey_grant`); anything else fails closed.
//!
//! A device that was locked during the rotation takes the keys over at its
//! next unlock ([`RealClient::unlock_kept`]): its locally kept
//! password envelope of the old epoch opens its device keys and the vaults,
//! and the grant is then accepted under the same checks.
//!
//! The password envelope of a rotation by another device counts here only
//! once it was opened here: nobody but the user can tell whose password it
//! takes. Until then the keys that the known password opens stay next to the
//! new ones ([`persist::Storage::known_set`], ADR 0808).
//!
//! Before the rekey request leaves, a persistent client stores the
//! write-ahead record `RekeyPending` (ADR 0121), sealed under the old URK;
//! after a crash it takes its own new keys from there once the chain shows
//! the request applied. There is one record per request, and it goes only
//! when nothing can need it any more (ADR 0803). Not yet: re-sending a
//! request the server never applied (the old keys stay valid then, and a new
//! rotation starts afresh; if the first request still arrives, its record
//! has the keys).

use pr_account::{AccountSecretKey, Composite, RekeyInput};
use pr_crypto::{SigningKey, SymmetricKey};
use pr_format::{Id16, Secret, VaultHead, VaultHeads, Wire};
use pr_store::{StoreOp, Table};
use pr_vault::{ItemStatus, RecordContent, Replica};

use super::enrol::append;
use super::{RealClient, derive_password, internal, keys, local_seal, now_secs, persist, sync_err};
use crate::*;

/// Items of both vaults, for the progress display.
fn count_items(v: &super::Vaults) -> u32 {
    let n = v.personal.usable().count() + v.account.usable().count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

// What a reason below begins with; [`super::message_of`] knows them by it.
pub(super) const OTHER_WINDOW: &str = "the account's keys were rotated by another window";
pub(super) const STILL_BELOW: &str = "not all items are re-encrypted yet";

/// The items of `r` that a re-encryption under the key of `epoch` takes along,
/// with their revision. Not among them: records that wait for a root or
/// cannot be read by anyone, and items whose revision cannot grow any more
/// (ADR 0802, 0803). All of them stay as readable as they are, because no
/// root is ever deleted.
fn below(r: &Replica, epoch: u32) -> impl Iterator<Item = (Id16, u64)> {
    r.items()
        .iter()
        .filter(move |(_, i)| {
            i.record().epoch < epoch
                && i.record().revision < u64::MAX
                && matches!(i.status(), ItemStatus::Open(RecordContent::Item(_)))
        })
        .map(|(id, i)| (*id, i.record().revision))
}

fn count_below(v: &super::Vaults, epoch: u32) -> u32 {
    let n = below(&v.account, epoch).count() + below(&v.personal, epoch).count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Keys of a new epoch, checked against its key envelope.
struct NewKeys {
    urk: SymmetricKey,
    ask: AccountSecretKey,
    /// They come from this device's own write-ahead record.
    own: bool,
}

/// The row at `place` with `plain`, sealed under the device keys.
pub(super) fn sealed_row(
    device: &pr_account::DeviceKeys,
    account_id: &Id16,
    place: &[u8],
    plain: &[u8],
) -> ClientResult<StoreOp> {
    // The padding stays when the row is opened.
    let mut row = zeroize::Zeroizing::new(Vec::with_capacity(plain.len() + 4));
    row.extend_from_slice(&u32::try_from(plain.len()).map_err(internal)?.to_be_bytes());
    row.extend_from_slice(plain);
    Ok(StoreOp::Put {
        table: Table::Meta,
        key: place.to_vec(),
        value: local_seal::seal(device, account_id, place, &row)?,
    })
}

/// The row `held-urk`: the URK of `epoch` for the known password, which opens
/// only the device keys (ADR 0808).
fn held_row(
    device: &pr_account::DeviceKeys,
    account_id: &Id16,
    epoch: u32,
    urk: &SymmetricKey,
) -> ClientResult<StoreOp> {
    let mut plain = zeroize::Zeroizing::new(epoch.to_be_bytes().to_vec());
    plain.reserve_exact(32);
    plain.extend_from_slice(urk.as_bytes());
    sealed_row(device, account_id, persist::META_HELD_URK, &plain)
}

/// What a password opens on this device besides the envelope the chain names.
pub(super) struct Kept {
    set: persist::KeySet,
    /// The device keys, and their sealed form.
    device: (pr_account::DeviceKeys, Vec<u8>),
    urk: SymmetricKey,
    /// The ASK that opened it.
    ask: AccountSecretKey,
    /// The one in the slot of the current keys.
    main: AccountSecretKey,
    /// The sets on the disk; the first one is the current one.
    sets: Vec<persist::KeySet>,
    /// It is the set that counts here (ADR 0808).
    known: bool,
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

    /// Whether a device has left since the open rotation began. It has the
    /// keys of that one, so whoever wants new keys must begin another instead
    /// of only confirming the kit (ADR 0809). Not part of the client API
    /// (frozen).
    pub fn open_rotation_is_outdated(&self) -> bool {
        self.with_account(|a| Ok(pr_account::left_open_rotation(&a.chain)))
            .unwrap_or(false)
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
        let (old, _) = self
            .open_to_remove(proof, |d| stay.remaining.iter().all(|r| r.to_bytes() != *d))
            .await?;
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
        // The list of an open rotation is fixed. Go on with it only if that
        // list is the confirmed one: the keys are new already then.
        // Otherwise a device the user removed would keep access, so a new
        // rotation replaces it (ADR 0803).
        let resume = self.with_account(|a| {
            let ids: Vec<_> = stay.remaining.iter().map(DeviceId::to_bytes).collect();
            Ok(a.chain.rotation().is_some()
                && removing.is_none_or(|r| !a.chain.is_active(&r))
                && pr_account::open_rotation_matches(&a.chain, stay.head_seq, &ids))
        })?;
        if resume {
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
                (*a.chain.personal_vault_id(), &v.personal),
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
                    roots: &v.roots,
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
            let pending = persist::PendingRekey::new(&prepared.request, sealed)?;
            storage.put_rekey_pending(&pending).await?;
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
        let keys = NewKeys {
            urk,
            ask,
            own: true,
        };
        self.take_over_keys(
            state,
            keys,
            request.pw_envelope,
            request.key_envelope,
            &boot,
        )
        .await?;
        self.reseal_all().await
    }

    /// Takes the keys of a new epoch over: first on the disk (the new key set
    /// with the vault roots and the bootstrap pages `boot` of the chain, in
    /// one transaction, ADR 0722), then in memory in one step. The disk
    /// part needs no open vault and a lock does not cut it, so a lock comes
    /// before the step in memory (this process then still has the old keys,
    /// and the next unlock takes the new ones over again) or after it (ADR
    /// 0710).
    async fn take_over_keys(
        &self,
        chain: pr_account::ChainState,
        NewKeys { urk, ask, own }: NewKeys,
        pw_envelope: pr_format::PwEnvelope,
        key_envelope: pr_format::KeyEnvelope,
        boot: &[Vec<u8>],
    ) -> ClientResult<()> {
        let epoch = chain.epoch();
        let account_id = *chain.account_id();
        let (device, known, mut saved) = self.with_vaults(|v, a| {
            let device = a.device.clone().ok_or(ClientError::Locked)?;
            Ok((device, v.roots.clone(), super::chainstate::saved_of(a)))
        })?;
        let (roots, faulty) = keys::gather(&chain, &key_envelope, &urk, epoch, &known)?;
        let sealed = persist::seal_device(&account_id, &urk, &device)?;
        let mut rows = vec![keys::row(&device, &account_id, &roots)?];
        // Made here, with the password typed here, and nobody has replaced it
        // since.
        let by = super::recovery::password_change(&chain).and_then(|e| e.signer);
        let own = own && by == Some(device.signer().device_id);
        if !own {
            // The known password opens older keys from here on.
            rows.push(held_row(&device, &account_id, epoch, &urk)?);
        }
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
                .switch_keys(&saved, &set, ask.expose(), boot, rows, own)
                .await?;
            self.set_stored_head(Some(head));
        }
        let stored = self.storage.is_some();
        {
            let mut g = self.lock_inner();
            let a = g.account.as_mut().ok_or(ClientError::NoAccount)?;
            let v = a.vaults.as_mut().ok_or(ClientError::Locked)?;
            v.use_roots(roots, &chain)?;
            v.urk = urk;
            v.urk_epoch = epoch;
            a.chain = chain.clone();
            a.ask = ask;
            a.pw_envelope = pw_envelope;
            a.key_envelope = key_envelope;
            if stored {
                a.sealed_device = Some(sealed);
            }
        }
        if faulty {
            self.tell_false_roots(&chain).await;
        }
        Ok(())
    }

    /// Part of every sync, before the uploads: re-encrypts what is under an
    /// old key, whoever wrote it and however late it arrived (ADR 0803).
    /// While a rotation is open that is left to the device that began it.
    pub(super) async fn tend_vaults(&self) -> ClientResult<()> {
        self.with_vaults(|v, a| {
            if a.chain.rotation().is_none_or(|r| r.signer == a.device_id) {
                v.account.queue_reseal(a.chain.epoch());
                v.personal.queue_reseal(a.chain.epoch());
            }
            Ok(())
        })
    }

    /// Before this device hands its keys on: they are those of the chain's
    /// epoch. For a caller in the gate; syncs if they are not.
    pub(super) async fn require_current_keys(&self) -> ClientResult<()> {
        if self.with_vaults(|v, a| Ok(v.follows(&a.chain)))? {
            return Ok(());
        }
        self.sync_in_gate().await?;
        if self.with_vaults(|v, a| Ok(v.follows(&a.chain)))? {
            return Ok(());
        }
        Err(ClientError::GrantRejected)
    }

    /// Finishes a key switch that was cut off after the Account Secret Key
    /// `ask` went to the secure slot ([`persist::Storage::switch_keys`]):
    /// `set` is the one it opens. Best effort: the set stays, and the next
    /// unlock does the same.
    async fn finish_switch(&self, set: &persist::KeySet, ask: &AccountSecretKey) {
        if let Some(storage) = &self.storage
            && let Ok(saved) = self.saved_now()
        {
            let _ = storage
                .switch_keys(&saved, set, ask.expose(), &[], Vec::new(), false)
                .await;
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

    /// The content of the row at `place`; empty if it does not open.
    pub(super) async fn open_row(
        &self,
        device: &pr_account::DeviceKeys,
        account_id: &Id16,
        place: &[u8],
    ) -> ClientResult<zeroize::Zeroizing<Vec<u8>>> {
        let mut out = zeroize::Zeroizing::new(Vec::new());
        let Some(storage) = &self.storage else {
            return Ok(out);
        };
        let stored = storage.store.get(Table::Meta, place).await;
        if let Some(bytes) = stored.map_err(internal)?
            && let Some(p) = local_seal::open(device, account_id, place, &bytes)
            && let Some((n, rest)) = p.expose().split_first_chunk::<4>()
        {
            let len = usize::try_from(u32::from_be_bytes(*n)).map_err(internal)?;
            out.extend_from_slice(rest.get(..len).unwrap_or_default());
        }
        Ok(out)
    }

    /// Deletes the write-ahead records nothing can need any more, once this
    /// device holds the keys of the chain's epoch (ADR 0803).
    pub(super) async fn drop_settled_requests(&self) -> ClientResult<()> {
        let chain = self.with_vaults(|v, a| Ok(v.follows(&a.chain).then(|| a.chain.clone())))?;
        match (&self.storage, chain) {
            (Some(storage), Some(chain)) => storage.drop_settled(&chain).await,
            _ => Ok(()),
        }
    }

    /// Queues every item below the current epoch for re-encryption and
    /// pushes both vaults (`spec/protocol.md` §8.1 step 2). Done is the pass
    /// when the server has a newer revision of each item it began with: what
    /// arrives meanwhile holds nothing up (ADR 0803).
    pub(super) async fn reseal_all(&self) -> ClientResult<RotationProgress> {
        self.mend_account_vault().await?;
        let (total, start) = self.with_vaults(|v, a| {
            if !v.follows(&a.chain) {
                return Err(ClientError::GrantRejected);
            }
            let epoch = a.chain.epoch();
            let start: [Vec<_>; 2] = [&v.account, &v.personal].map(|r| below(r, epoch).collect());
            v.account.queue_reseal(epoch);
            v.personal.queue_reseal(epoch);
            Ok((count_items(v), start))
        })?;
        self.flush(false).await?;
        self.flush(true).await?;
        self.push_vault(false).await?;
        self.push_vault(true).await?;
        let left = self.with_vaults(|v, _| {
            let same = |r: &Replica, start: &[(Id16, u64)]| {
                let now = |id| r.item(id).map(|i| i.record().revision);
                start.iter().filter(|(id, n)| now(id) == Some(*n)).count()
            };
            let left = same(&v.account, &start[0]) + same(&v.personal, &start[1]);
            Ok(u32::try_from(left).unwrap_or(u32::MAX))
        })?;
        Ok(RotationProgress {
            done: total.saturating_sub(left),
            total,
            kit_confirmed: false,
        })
    }

    /// The user confirmed the new kit: `rotation_end` (`spec/protocol.md`
    /// §8.1 step 3), after one full pass of re-encryption. Refused without an
    /// open rotation.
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
                reason: format!("{STILL_BELOW}; sync and confirm again"),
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
        append(&api, &chain, entry).await.map_err(sync_err)?;
        self.take_own(next, None, &own).await?;
        self.drop_settled_requests().await?;
        Ok(RotationProgress {
            done: progress.total,
            total: progress.total,
            kit_confirmed: true,
        })
    }

    /// Whether another process on this device has put keys of `epoch` or a
    /// later one on the disk that this process does not hold.
    pub(super) async fn keys_are_on_disk(&self, epoch: u32) -> ClientResult<bool> {
        let held = self.with_account(|a| Ok(AccountSecretKey::from_bytes(a.ask.expose())))?;
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        let Some((_, _, ask)) = storage.load().await? else {
            return Ok(false);
        };
        Ok(!AccountSecretKey::from_bytes(&ask).ct_eq(&held)
            && storage.key_sets().await?.iter().any(|s| s.epoch >= epoch))
    }

    /// After a chain refresh in an unlocked sync: if the chain carries a
    /// newer epoch than this device holds, fetch the grant and the new
    /// envelopes and take the keys over (`spec/protocol.md` §8.2). A grant
    /// that fails a check is discarded and the sync fails closed.
    pub(super) async fn adopt_rotation(&self) -> ClientResult<bool> {
        let (api, chain, follows, own_epoch, device, old_urk) = self.with_vaults(|v, a| {
            Ok((
                a.api.clone(),
                a.chain.clone(),
                v.follows(&a.chain),
                v.urk_epoch,
                a.device.clone().ok_or(ClientError::Locked)?,
                SymmetricKey::from_bytes(v.urk.as_bytes()),
            ))
        })?;
        if follows {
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
        // Also a URK of this very epoch may be useless here: whoever began the
        // epoch committed to another root (ADR 0801).
        let own_epoch = own_epoch.min(fresh.epoch().saturating_sub(1));
        let keys = self
            .new_keys(&api, &fresh, &key_env, &device, own_epoch, &old_urk)
            .await?;
        let own = keys.own;
        pr_account::check_pw_envelope(&fresh, &pw_env).map_err(internal)?;
        self.take_over_keys(fresh, keys, pw_env, key_env, &boot)
            .await?;
        if own {
            // This device's own rotation, resumed: re-encrypt what is left.
            self.pull_vault(false).await?;
            self.pull_vault(true).await?;
            self.reseal_all().await?;
        }
        Ok(true)
    }

    /// `envelope` counts here from now on: it was opened with a password typed
    /// here, or made here (ADR 0808). Nothing happens if this process holds
    /// another one meanwhile. Best effort: the next unlock does the same.
    pub(super) async fn save_known(&self, envelope: &pr_format::PwEnvelope) {
        let Some(storage) = &self.storage else {
            return;
        };
        let Ok((account_id, ask, set)) = self.with_account(|a| {
            if a.pw_envelope.salt != envelope.salt {
                return Err(internal("another envelope is in place"));
            }
            Ok((
                *a.chain.account_id(),
                AccountSecretKey::from_bytes(a.ask.expose()),
                persist::KeySet {
                    epoch: a.chain.epoch(),
                    envelope: a.pw_envelope.clone(),
                    device: a.sealed_device.clone().ok_or(ClientError::Locked)?,
                },
            ))
        }) else {
            return;
        };
        let _ = storage.save_known(&account_id, ask.expose(), &set).await;
    }

    /// Opens what `password` opens on this device besides the envelope the
    /// chain names, which the caller has tried: the envelope of an older epoch
    /// while this device lacks the newer keys, that of a switch that was cut
    /// off, or the last one that counts here if another device has put another
    /// in its place (ADR 0808). Changes nothing.
    pub(super) async fn open_kept(&self, password: &SecretString) -> ClientResult<Option<Kept>> {
        let Some(storage) = &self.storage else {
            return Ok(None);
        };
        let (account_id, current, held) = self.with_account(|a| {
            Ok((
                *a.chain.account_id(),
                a.pw_envelope.encode().map_err(internal)?,
                AccountSecretKey::from_bytes(a.ask.expose()),
            ))
        })?;
        // Another process on this device may have switched the keys since
        // this one read the slot (ADR 0721).
        let main = match storage.load().await? {
            Some((saved, _, ask)) if saved.account_id == account_id => {
                AccountSecretKey::from_bytes(&ask)
            }
            _ => AccountSecretKey::from_bytes(held.expose()),
        };
        let mut asks = vec![AccountSecretKey::from_bytes(main.expose())];
        if let Some(ask) = storage.known_ask(&account_id).await? {
            let ask = AccountSecretKey::from_bytes(&ask);
            if !ask.ct_eq(&main) {
                asks.push(ask);
            }
        }
        let sets = storage.key_sets().await?;
        let known = storage.known_set().await?;
        let counts = known.as_ref().map(|k| k.envelope.encode()).transpose();
        let counts = counts.map_err(internal)?;
        let mut tried = Vec::new();
        for set in sets.iter().chain(&known) {
            let envelope = set.envelope.encode().map_err(internal)?;
            if tried.contains(&envelope) {
                continue;
            }
            // The caller has tried the current envelope with the ASK this
            // process holds; trying again only costs a key derivation.
            let asks = asks.iter();
            let asks: Vec<_> = asks
                .filter(|ask| envelope != current || !ask.ct_eq(&held))
                .collect();
            if asks.is_empty() {
                continue;
            }
            let kdf = pr_account::envelope_kdf(&set.envelope).map_err(internal)?;
            let salt = set.envelope.salt;
            let pw = derive_password(self.platform(), password, salt, &kdf).await?;
            for ask in asks {
                match pr_account::open_local_pw_envelope(&set.envelope, &pw, ask, &account_id) {
                    Ok(u) => {
                        // Another device may have put something else than the
                        // URK into it: then it opens nothing (ADR 0816).
                        let own = std::slice::from_ref(set);
                        let Some(device) = open_any(&account_id, &u.urk, &sets)
                            .or_else(|| open_any(&account_id, &u.urk, own))
                        else {
                            continue;
                        };
                        let ask = AccountSecretKey::from_bytes(ask.expose());
                        return Ok(Some(Kept {
                            set: set.clone(),
                            device,
                            urk: u.urk,
                            ask,
                            main,
                            known: Some(&envelope) == counts.as_ref(),
                            sets,
                        }));
                    }
                    Err(pr_account::AccountError::Decrypt) => {}
                    Err(e) => return Err(internal(e)),
                }
            }
            tried.push(envelope);
        }
        Ok(None)
    }

    /// Unlock with a password that does not open the envelope of the chain
    /// this device knows ([`Self::open_kept`]): the keys were rotated while it
    /// was locked, a lock or the end of the process cut its own take-over, or
    /// another device has put an envelope in place that this password does
    /// not open.
    ///
    /// The result is the newest URK this device has, with its epoch: the
    /// vaults open with it, also without the server, and then take newer keys
    /// over like an unlocked device ([`Self::adopt_rotation`], ADR 0726),
    /// while the old ones still open what is not re-encrypted.
    /// `Ok(None)`: no kept envelope opens (the password is wrong).
    pub(super) async fn unlock_kept(
        &self,
        password: &SecretString,
        generation: u64,
    ) -> ClientResult<Option<(SymmetricKey, u32)>> {
        let Some(mut kept) = self.open_kept(password).await? else {
            return Ok(None);
        };
        let account_id = self.with_account(|a| Ok(*a.chain.account_id()))?;
        let (device, sealed) = kept.device;
        let mut epoch = kept.set.epoch;
        // The slot holds what belongs to the current keys, which are newer
        // than the ones just opened if another device has rotated since.
        let newer = !kept.ask.ct_eq(&kept.main);
        if let Some((e, urk)) = self.held_urk(&device, &account_id).await?
            && e >= epoch
        {
            // Without its ASK the held URK is of use only if the slot has
            // moved on with it; otherwise the switch was cut off, and the
            // grant brings the keys again.
            let ask = self.ask_of(e, &urk)?;
            if newer || ask.is_some() {
                (epoch, kept.urk) = (e, urk);
                kept.ask = ask.unwrap_or_else(|| AccountSecretKey::from_bytes(kept.main.expose()));
            }
        }
        // `None`: only the server can bring the current keys.
        let sealed = match open_any(&account_id, &kept.urk, &kept.sets) {
            Some((_, sealed)) => Some(sealed),
            None if newer => None,
            None => Some(sealed),
        };
        self.with_account(|a| {
            // A lock during the key derivation wins.
            if self.cut.generation() != generation {
                return Err(ClientError::Locked);
            }
            let ask = if sealed.is_some() {
                &kept.ask
            } else {
                &kept.main
            };
            a.ask = AccountSecretKey::from_bytes(ask.expose());
            a.device = Some(std::sync::Arc::new(device));
            if let Some(sealed) = &sealed {
                a.sealed_device = Some(sealed.clone());
            }
            Ok(())
        })?;
        let Some(device) = sealed else {
            return Ok(Some((kept.urk, epoch)));
        };
        // The envelope that lies next to these device keys.
        let set = kept.sets.iter().find(|s| s.device == device);
        let envelope = set.map_or(&kept.set, |s| s).envelope.clone();
        let set = persist::KeySet {
            epoch,
            envelope,
            device,
        };
        if kept.sets.first().is_none_or(|s| s.device != set.device) {
            self.finish_switch(&set, &kept.ask).await;
        }
        if !kept.known
            && let Some(storage) = &self.storage
        {
            // Typed here, and newer than the one that counted.
            let _ = storage
                .save_known(&account_id, kept.ask.expose(), &set)
                .await;
        }
        Ok(Some((kept.urk, epoch)))
    }

    /// The row `held-urk` ([`held_row`]).
    async fn held_urk(
        &self,
        device: &pr_account::DeviceKeys,
        account_id: &Id16,
    ) -> ClientResult<Option<(u32, SymmetricKey)>> {
        let place = persist::META_HELD_URK;
        let row = self.open_row(device, account_id, place).await?;
        Ok(row.split_first_chunk::<4>().and_then(|(epoch, urk)| {
            let urk = SymmetricKey::from_bytes(urk.try_into().ok()?);
            Some((u32::from_be_bytes(*epoch), urk))
        }))
    }

    /// The ASK of `epoch`, from the key envelope of the chain if that is its
    /// epoch and `urk` opens it.
    fn ask_of(&self, epoch: u32, urk: &SymmetricKey) -> ClientResult<Option<AccountSecretKey>> {
        self.with_account(|a| {
            let keys = (epoch == a.chain.epoch())
                .then(|| pr_account::open_key_envelope(&a.chain, &a.key_envelope, urk).ok());
            let keys = keys.flatten();
            Ok(keys.map(|k| AccountSecretKey::from_bytes(k.ask.expose())))
        })
    }

    /// The keys of the chain's newest epoch for this device: from its
    /// rotation grant, the server's or the one kept with the chain (ADR 0803;
    /// checked as `spec/protocol.md` §8.2 demands), or, for the device that
    /// rotated, from its own write-ahead records (ADR 0121), accepted only if
    /// the chain has exactly that request and the record's keys open its key
    /// envelope.
    async fn new_keys(
        &self,
        api: &pr_sync::Api,
        fresh: &pr_account::ChainState,
        key_env: &pr_format::KeyEnvelope,
        device: &pr_account::DeviceKeys,
        own_epoch: u32,
        old_urk: &SymmetricKey,
    ) -> ClientResult<NewKeys> {
        // One of an earlier rotation is as good as none: a server restored
        // from a backup has only that (ADR 0771).
        let grant = api.grants().await.map_err(sync_err)?.grant;
        let kept = match &self.storage {
            Some(s) => s.load_grant(fresh).await?,
            None => None,
        };
        let mut refused = false;
        for grant in grant.into_iter().chain(kept) {
            if grant.epoch < fresh.epoch() {
                continue;
            }
            match pr_account::accept_rekey_grant(
                fresh,
                &device.device_id,
                &device.kem,
                own_epoch,
                &grant,
                key_env,
            ) {
                Ok(g) => {
                    return Ok(NewKeys {
                        urk: g.urk,
                        ask: g.ask,
                        own: false,
                    });
                }
                Err(_) => refused = true,
            }
        }
        if refused {
            self.set_trust(TrustState::GrantRejected);
            return Err(ClientError::GrantRejected);
        }
        // Its own rotation, whichever of its requests the server took.
        let pending = match &self.storage {
            Some(s) => s.load_rekey_pending().await?,
            None => Vec::new(),
        };
        for p in &pending {
            if p.epoch_in(fresh) == Some(fresh.epoch())
                && let Ok(rp) = persist::open_rekey_pending(fresh.account_id(), old_urk, &p.sealed)
            {
                let urk = SymmetricKey::from_bytes(rp.urk_new.expose());
                let ask = AccountSecretKey::from_bytes(rp.ask_new.expose());
                let fits = pr_account::open_key_envelope(fresh, key_env, &urk)
                    .is_ok_and(|k| ask.ct_eq(&AccountSecretKey::from_bytes(k.ask.expose())));
                if fits {
                    return Ok(NewKeys {
                        urk,
                        ask,
                        own: true,
                    });
                }
            }
        }
        Err(self.keys_missing(fresh.epoch()).await)
    }

    /// Why this device cannot follow the chain to `epoch`: it has neither the
    /// keys nor a grant for them. The status says so until a sync succeeds,
    /// also after a restart.
    pub(super) async fn keys_missing(&self, epoch: u32) -> ClientError {
        match self.keys_are_on_disk(epoch).await {
            // Another process on this device has rotated, and its record is
            // gone with the confirmation: the new keys are on this disk, and
            // only the master password opens them.
            Ok(true) => ClientError::InvalidState {
                reason: format!(
                    "{OTHER_WINDOW} or program on this \
                     device; lock and unlock here to go on, your changes are saved"
                ),
            },
            Ok(false) => {
                self.set_trust(TrustState::GrantRejected);
                ClientError::GrantRejected
            }
            Err(e) => e,
        }
    }
}
