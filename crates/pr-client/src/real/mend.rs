// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What a member device may have written into the account vault, and how
//! this one answers (ADR 0785, 0790): the one place for the rules.
//!
//! The user never sees the items of the account vault, so nobody but the
//! client can repair one. The one that matters most holds the personal
//! vault keys: without it no new device can join, and after a rotation
//! nothing could be written any more. Any device of the account can write
//! it, also one that is about to be thrown out.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use pr_account::ChainState;
use pr_crypto::SymmetricKey;
use pr_format::{Id16, ItemBody, Secret, VaultKeysBody, VaultKeysType, Wire};
use pr_store::StoreOp;
use pr_vault::{Author, ItemStatus, Keyring, Replica, VaultKeys as _};

use super::persist::META_KEPT_KEYS;
use super::{
    AccountState, RealClient, Vaults, change_err, internal, keyring, now_secs, rotation,
    vault_keys_of,
};
use crate::*;

fn not_now(why: &str) -> ClientError {
    ClientError::InvalidState {
        reason: format!("the keys cannot be rotated now, nothing was changed: {why}"),
    }
}

/// Records already named in the security log, by item and revision.
pub(super) type Told = BTreeSet<(Id16, u64)>;

/// The epochs of the account vault whose key can still reach this device
/// (ADR 0790): the current one, and during a rotation the one before, as long
/// as another active device is left that was there when it began.
fn account_waits(chain: &ChainState, own: &Id16) -> RangeInclusive<u32> {
    let epoch = chain.epoch();
    let holder = chain.rotation().is_some_and(|r| {
        chain
            .devices()
            .any(|d| d.is_active() && d.cert.device_id != *own && d.added_seq < r.begin_seq)
    });
    epoch.saturating_sub(u32::from(holder))..=epoch
}

/// The same for the personal vault. Its keys are never dropped (ADR 0770),
/// so any other active device may know one that is missing here. While the
/// item with the keys waits itself, all of them do.
fn personal_waits(v: &Vaults, chain: &ChainState, own: &Id16) -> Option<RangeInclusive<u32>> {
    let epoch = chain.epoch();
    if chain.active_devices().iter().any(|d| d != own) || any_waits(&v.account) {
        Some(0..=epoch)
    } else if v.personal_keys.key(epoch).is_none() {
        Some(epoch..=epoch)
    } else {
        None
    }
}

fn any_waits(r: &Replica) -> bool {
    let mut items = r.items().values();
    items.any(|i| matches!(i.status(), ItemStatus::Locked { .. }))
}

/// The item with the keys of the vault `vault_id`: one that opens, else a
/// damaged one with its last readable revision.
pub(super) fn vault_keys_item(r: &Replica, vault_id: &Id16) -> Option<(Id16, VaultKeysBody)> {
    r.visible()
        .chain(r.usable())
        .find_map(|(id, b)| Some((*id, vault_keys_of(b, vault_id)?)))
}

/// The `vault-keys` items of `vault_id` as the server has them, with the
/// revision and its writer.
fn shared_items<'a>(
    account: &'a Replica,
    vault_id: &'a Id16,
) -> impl Iterator<Item = (Id16, u64, Id16, VaultKeysBody)> + 'a {
    account.items().iter().filter_map(|(id, i)| {
        let ItemStatus::Open(c) = i.status() else {
            return None;
        };
        let keys = vault_keys_of(c.body()?, vault_id)?;
        Some((*id, i.record().revision, *i.author_device(), keys))
    })
}

/// Whether the account vault as the server has it holds `key` for `epoch`.
/// Nothing may be sealed under a key that only this device knows.
pub(super) fn is_shared(
    account: &Replica,
    vault_id: &Id16,
    epoch: u32,
    key: &SymmetricKey,
) -> bool {
    let key = Secret::new(*key.as_bytes());
    shared_items(account, vault_id).any(|(.., k)| k.keys.get(&u64::from(epoch)) == Some(&key))
}

/// The keys of the vault `vault_id`, from every revision of the account
/// vault the server ever had (ADR 0790): one per epoch, the others next to
/// it. `replica` is the vault itself; it tells which keys were in use.
/// `None` if no revision held any.
pub(super) fn known_keys(account: &Replica, replica: &Replica, vault_id: &Id16) -> Option<Keyring> {
    let mut ring = Keyring::new();
    for (epoch, seen) in account.seen_vault_keys(vault_id) {
        // The right key was in use first. A key without any use is not worth
        // a dispute with another device, unless this one saw it appear.
        let rank = |k: &pr_vault::SeenKey| {
            let now = || {
                shared_items(account, vault_id)
                    .any(|(.., i)| i.keys.get(&u64::from(epoch)) == Some(&k.key))
            };
            let uses = [replica.first_use(epoch, k.key.expose()), k.used];
            let used = uses.into_iter().flatten().min();
            (used.unwrap_or(u64::MAX), !k.born, !now())
        };
        // Of equal ones the first.
        let right = (0..seen.len()).min_by_key(|i| rank(&seen[*i]));
        for (i, k) in seen.iter().enumerate() {
            let key = SymmetricKey::from_bytes(k.key.expose());
            if Some(i) == right {
                ring.insert(epoch, key);
            } else {
                ring.insert_other(epoch, key);
            }
        }
    }
    ring.current_epoch().map(|_| ring)
}

/// A personal vault key this device has read on a branch of the account it
/// has left since (ADR 0795).
pub(super) struct Kept {
    epoch: u32,
    /// The lowest counter of a commit both branches have with a record the
    /// key has opened: what tells the right key from an exchanged one.
    used: Option<u64>,
    key: Secret<32>,
}

/// Every key of the vault `old` that the account vault `account` has seen.
/// The branch that comes has the same commits of `old` up to `fork`.
pub(super) fn kept(account: &mut Replica, old: &Replica, fork: Option<u64>) -> Vec<Kept> {
    account.learn_from_bases();
    let mut out = Vec::new();
    for (epoch, seen) in account.seen_vault_keys(old.state().vault_id()) {
        for k in seen {
            let uses = [old.first_use(epoch, k.key.expose()), k.used];
            out.push(Kept {
                epoch,
                used: uses
                    .into_iter()
                    .flatten()
                    .min()
                    .filter(|n| Some(*n) <= fork),
                key: k.key.clone(),
            });
        }
    }
    out
}

/// `account` was built from another branch of the account: it counts `keys`
/// as seen as well.
pub(super) fn keep(account: &mut Replica, vault_id: &Id16, keys: &[Kept]) {
    for k in keys.iter().rev() {
        account.keep_vault_key(vault_id, k.epoch, &k.key, k.used);
    }
}

/// Epoch, first use (all ones: none), key.
const KEPT_LEN: usize = 4 + 8 + 32;

/// The row with `keys`. The branch they were read on goes from the disk, and
/// the one that comes may not have them.
pub(super) fn kept_row(
    device: &pr_account::DeviceKeys,
    account_id: &Id16,
    keys: &[Kept],
) -> ClientResult<StoreOp> {
    let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(keys.len() * KEPT_LEN));
    for k in keys {
        plain.extend_from_slice(&k.epoch.to_be_bytes());
        plain.extend_from_slice(&k.used.unwrap_or(u64::MAX).to_be_bytes());
        plain.extend_from_slice(k.key.expose());
    }
    rotation::sealed_row(device, account_id, META_KEPT_KEYS, &plain)
}

fn kept_of(row: &[u8]) -> Vec<Kept> {
    let parts = row.as_chunks::<KEPT_LEN>().0.iter();
    let one = |part: &[u8; KEPT_LEN]| {
        let (epoch, rest) = part.split_first_chunk::<4>()?;
        let (used, key) = rest.split_first_chunk::<8>()?;
        Some(Kept {
            epoch: u32::from_be_bytes(*epoch),
            used: Some(u64::from_be_bytes(*used)).filter(|n| *n != u64::MAX),
            key: Secret::new(key.try_into().ok()?),
        })
    };
    parts.filter_map(one).collect()
}

/// The device that took the item with the keys of `vault_id` away on another
/// branch, `new` with its commits `pages`: with a deletion, another kind of
/// item, or a purge. This device knows the item from `old`. A record that does
/// not open is named by [`RealClient::mend_account_vault`].
pub(super) fn taken_away(
    old: &Replica,
    new: &Replica,
    pages: &[pr_format::CommitsResponse],
    vault_id: &Id16,
) -> Option<Id16> {
    if shared_items(new, vault_id).next().is_some() {
        return None;
    }
    let held = |i: &pr_vault::LocalItem| {
        let mut bodies = i.history();
        bodies.any(|(_, b)| vault_keys_of(b, vault_id).is_some())
    };
    let known = old.items().iter().filter(|(_, i)| held(i));
    let gone = known.map(|(id, _)| id).filter(|id| {
        let now = new.item(id).map(pr_vault::LocalItem::status);
        matches!(now, None | Some(ItemStatus::Open(_)))
    });
    let gone: BTreeSet<&Id16> = gone.collect();
    let commits = pages.iter().rev().flat_map(|p| p.commits.iter().rev());
    commits
        .map(|c| c.content.value())
        .find(|c| {
            let written = c.ops.iter().map(|op| &op.item_id);
            written.chain(&c.purged).any(|id| gone.contains(id))
        })
        .map(|c| c.author_device_id)
        // Only the other vault has two branches, and this device has pulled
        // the purge already.
        .or_else(|| old.vault_keys_purged_by(vault_id).copied())
}

/// Brings the `vault-keys` item to what this device knows (`ring`), and with
/// `make` adds a new key for `epoch` if there is none. Returns the item's id
/// and the devices that wrote something else, each record once (`told`).
///
/// Without `make`, while another device rotates the keys, only a wrong item
/// is written.
fn put_keys(
    account: &mut Replica,
    ring: &Keyring,
    vault_id: &Id16,
    epoch: u32,
    make: bool,
    told: &mut Told,
) -> ClientResult<Vec<Id16>> {
    let mut want: std::collections::BTreeMap<u64, Secret<32>> = ring
        .epochs()
        .filter_map(|e| Some((u64::from(e), Secret::new(*ring.key(e)?.as_bytes()))))
        .collect();
    if want.is_empty() {
        return Err(ClientError::InvalidState {
            reason: "the personal vault key is not readable on this device".to_owned(),
        });
    }
    let mut writers = Vec::new();
    let (mut there, mut wrong) = (false, false);
    for (id, revision, by, keys) in shared_items(account, vault_id) {
        there = true;
        if keys.keys != want {
            wrong = true;
            if told.insert((id, revision)) {
                writers.push(by);
            }
        }
    }
    if !there {
        if any_waits(account) {
            // It may be the very record that waits for its account key. A
            // second item would stand against it.
            return Ok(writers);
        }
        wrong = true;
        writers.extend(remover(account, vault_id, told));
    }
    if !make && !wrong {
        return Ok(writers);
    }
    let new_key = make && !want.contains_key(&u64::from(epoch));
    if new_key {
        let fresh = SymmetricKey::generate().map_err(internal)?;
        want.insert(u64::from(epoch), Secret::new(*fresh.as_bytes()));
    }
    let now = now_secs();
    let encode = |mut b: VaultKeysBody| {
        b.keys = want.clone();
        b.modified_at = now;
        let mut body = ItemBody::decode(&b.encode().map_err(internal)?).map_err(internal)?;
        body.conflicts = None;
        Ok::<_, ClientError>(body)
    };
    match vault_keys_item(account, vault_id) {
        // Here already, or on its way.
        Some((id, b)) if b.keys == want && account.current(&id).is_some() => {}
        // The new key is random: a pending item that has one keeps it.
        Some((id, b)) if new_key && account.current(&id).is_some() && holds(&b, &want, epoch) => {}
        Some((id, b)) => account.edit(&id, encode(b)?).map_err(change_err)?,
        None => {
            let b = VaultKeysBody {
                schema_version: 1,
                item_type: VaultKeysType::VaultKeys,
                name: pr_format::SecretString::from("Personal"),
                created_at: now,
                modified_at: now,
                vault_id: *vault_id,
                vault_kind: "personal".to_owned(),
                keys: want.clone(),
                unknown: Default::default(),
            };
            account.create(encode(b)?).map_err(change_err)?;
        }
    }
    Ok(writers)
}

/// Whether `b` differs from `want` only in the key of `epoch`.
fn holds(
    b: &VaultKeysBody,
    want: &std::collections::BTreeMap<u64, Secret<32>>,
    epoch: u32,
) -> bool {
    let e = u64::from(epoch);
    b.keys.len() == want.len()
        && b.keys.contains_key(&e)
        && want
            .iter()
            .all(|(k, v)| *k == e || b.keys.get(k) == Some(v))
}

/// The device that took the last `vault-keys` item of `vault_id` away: with
/// a deletion, another kind of item, or a purge.
fn remover(account: &Replica, vault_id: &Id16, told: &mut Told) -> Option<Id16> {
    let held = |i: &pr_vault::LocalItem| {
        let mut bodies = i.history();
        bodies.any(|(_, b)| vault_keys_of(b, vault_id).is_some())
    };
    let was = account.items().iter().find(|(_, i)| held(i));
    match was {
        Some((id, i)) => told
            .insert((*id, i.record().revision))
            .then(|| *i.author_device()),
        None => {
            let by = account.vault_keys_purged_by(vault_id)?;
            told.insert((*vault_id, 0)).then_some(*by)
        }
    }
}

/// What the security log need not name again after a start: records nobody
/// can repair, and those with a repair on its way.
pub(super) fn told_before(account: &Replica) -> Told {
    let items = account.items().iter();
    items
        .filter(|(id, i)| {
            let open = matches!(i.status(), ItemStatus::Open(_));
            account.outbox_entry(id).is_some() || !open && account.usable_body(id).is_none()
        })
        .map(|(id, i)| (*id, i.record().revision))
        .collect()
}

/// Everything the new epoch needs from the account vault, tried on a copy.
/// Once the server has the rekey request the old keys are history: a
/// rotation that cannot store the new personal vault key would leave an
/// account that no device can write to and no new device can open.
pub(super) fn check_can_rotate(v: &Vaults, a: &AccountState) -> ClientResult<()> {
    let personal_id = &a.personal_vault_id;
    if !RealClient::personal_key_is_shared(v, personal_id) {
        return Err(not_now("the server does not have the personal vault key"));
    }
    let epoch = a.chain.epoch().checked_add(1);
    let epoch = epoch.ok_or_else(|| internal("epoch"))?;
    let key = SymmetricKey::generate().map_err(internal)?;
    let mut copy = v.account.clone();
    let cannot = |_| not_now("the item with the personal vault key cannot be written");
    put_keys(
        &mut copy,
        &v.personal_keys,
        personal_id,
        epoch,
        true,
        &mut Told::new(),
    )
    .map_err(cannot)?;
    let id = vault_keys_item(&copy, personal_id).map(|(id, _)| id);
    copy.queue_reseal(epoch);
    let device = a.device.as_ref().ok_or(ClientError::Locked)?;
    let author = Author {
        account_id: *a.chain.account_id(),
        device_id: device.device_id,
        chain_seq: a.chain.head_seq(),
        key: &device.sig,
    };
    let commit = copy
        .prepare_commit(&author, &keyring(epoch, &key), epoch, now_secs())
        .map_err(internal)?;
    if !commit.is_some_and(|c| c.records.iter().any(|r| Some(r.item_id) == id)) {
        return Err(not_now("the personal vault key cannot be sent"));
    }
    Ok(())
}

impl RealClient {
    /// The keys of [`kept_row`] on the disk; none if they do not open.
    pub(super) async fn kept_keys(&self) -> ClientResult<Vec<Kept>> {
        let (device, account_id) = self.with_account(|a| {
            Ok((
                a.device.clone().ok_or(ClientError::Locked)?,
                *a.chain.account_id(),
            ))
        })?;
        let row = self.open_row(&device, &account_id, META_KEPT_KEYS).await?;
        Ok(kept_of(&row))
    }

    /// The account vault is at the server's head: which of its records still
    /// wait for a key ([`account_waits`]).
    pub(super) fn judge_account(v: &mut Vaults, chain: &ChainState, own: &Id16) {
        v.account.judge_waiting(Some(account_waits(chain, own)));
    }

    /// The same for the personal vault, after its own pull.
    pub(super) fn judge_personal(v: &mut Vaults, chain: &ChainState, own: &Id16) {
        let waits = personal_waits(v, chain, own);
        v.personal.judge_waiting(waits);
    }

    /// Writes the last readable revision of every damaged item of the
    /// account vault back; the push of the same sync sends it. The security
    /// log names the device that wrote what was repaired, and once also what
    /// nobody can repair.
    pub(super) async fn mend_account_vault(&self) -> ClientResult<()> {
        let writers = self.with_vaults(|v, a| {
            Self::judge_account(v, &a.chain, &a.device_id);
            let r = &mut v.account;
            let damaged: Vec<(Id16, u64, Id16, bool)> = r
                .unreadable()
                .filter_map(|(id, by)| {
                    let i = r.item(id)?;
                    let damaged = matches!(i.status(), ItemStatus::Damaged { .. });
                    let usable = r.usable_body(id).is_some();
                    damaged.then(|| (*id, i.record().revision, *by, usable))
                })
                .collect();
            let mut writers = Vec::new();
            for (id, revision, by, usable) in damaged {
                if usable {
                    r.restore_damaged(&id).map_err(change_err)?;
                }
                if v.told.insert((id, revision)) {
                    writers.push(by);
                }
            }
            Ok(writers)
        })?;
        self.tell(writers).await;
        Ok(())
    }

    /// An entry in the security log for each of `writers`.
    pub(super) async fn tell(&self, writers: Vec<Id16>) {
        if writers.is_empty() {
            return;
        }
        for by in writers {
            self.log_local_of(by, SecurityEventKind::AccountDataRepaired, None);
        }
        // The repair goes on whatever the disk says to the log; the next
        // entry is written together with this one.
        let _ = self.flush_security_log().await;
    }

    /// Part of every sync, before the uploads, and of a rotation: the
    /// `vault-keys` item holds again every key this device knows (ADR 0770,
    /// 0790), and the key of the current epoch if this device may make it.
    /// `asked`: the user resumes or ends the rotation here. Otherwise a
    /// rotation another active device has started is left to that one.
    ///
    /// The new key counts once the server has it; if two devices make one,
    /// the first upload wins, and nobody has used the other.
    pub(super) async fn settle_vault_keys(&self, asked: bool) -> ClientResult<()> {
        let writers = self.with_vaults(|v, a| {
            let theirs = a
                .chain
                .rotation()
                .is_some_and(|r| r.signer != a.device_id && a.chain.is_active(&r.signer));
            Self::settle_keys(v, &a.chain, &a.personal_vault_id, asked || !theirs)
        })?;
        self.tell(writers).await;
        Ok(())
    }

    /// [`Self::settle_vault_keys`] in one step; returns whom to name.
    pub(super) fn settle_keys(
        v: &mut Vaults,
        chain: &ChainState,
        personal_vault_id: &Id16,
        make: bool,
    ) -> ClientResult<Vec<Id16>> {
        let _ = Self::load_personal_keys(v, personal_vault_id);
        let writers = put_keys(
            &mut v.account,
            &v.personal_keys,
            personal_vault_id,
            chain.epoch(),
            make,
            &mut v.told,
        )?;
        // What was sealed with an exchanged key is sealed again, so that a
        // device that never saw that key can read it.
        let epoch = chain.epoch();
        if let Some(key) = v.personal_keys.key(epoch) {
            v.personal.queue_rekey(epoch, key.as_bytes());
        }
        Ok(writers)
    }

    /// After a sync that went through: an error if changes are left that the
    /// next one would not send either.
    pub(super) fn none_left_behind(&self) -> ClientResult<()> {
        let left = self.with_vaults(|v, a| {
            let personal = if Self::personal_key_is_shared(v, &a.personal_vault_id) {
                v.personal.held_back()
            } else {
                v.personal.pending_count()
            };
            Ok(personal + v.account.held_back())
        });
        match left {
            // Locked right after the sync: nothing to say about it.
            Ok(0) | Err(_) => Ok(()),
            Ok(n) => Err(ClientError::InvalidState {
                reason: format!(
                    "{n} change(s) are only on this device and cannot be sent: \
                     a key for them is missing in the account"
                ),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::key_order_tests::{Net, client, pw, rotate};
    use super::super::local_seal;
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::Ordering::SeqCst;

    fn refused(r: &ClientResult<impl core::fmt::Debug>, why: &str) {
        assert!(
            matches!(r, Err(ClientError::InvalidState { reason }) if reason.contains(why)),
            "{r:?}"
        );
    }

    /// Nothing leaves this device if the server does not have the personal
    /// vault key: the check comes before the request.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_rotation_without_the_shared_key() {
        let (_mock, _net, c) = client().await;
        let stay = c.devices().stay_preview(None).await.expect("list");
        let stay = stay.suggested();
        c.with_vaults(|v, a| {
            check_can_rotate(v, a)?;
            let key = SymmetricKey::generate().map_err(internal)?;
            v.personal_keys.insert(0, key);
            Ok(())
        })
        .expect("another key here");
        let old = c.open_with_password(pw()).await.expect("password");
        let AccessProof::Password(password) = pw() else {
            unreachable!()
        };
        let r = c.rotate_in_gate(&password, &old, None, &stay).await;
        refused(&r, "nothing was changed: the server does not have");
        c.refresh_account_chain().await.expect("chain");
        assert_eq!(c.with_account(|a| Ok(a.chain.epoch())), Ok(0));
    }

    /// The same if the item with the keys could not be sent, here because a
    /// change of it waits for commits this device has not seen.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_rotation_if_the_new_key_cannot_be_sent() {
        let (_mock, _net, c) = client().await;
        let r = c.with_vaults(|v, a| {
            let found = vault_keys_item(&v.account, &a.personal_vault_id);
            let (id, _) = found.expect("the item");
            let body = v.account.usable_body(&id).expect("a body").clone();
            v.account.edit(&id, body).map_err(change_err)?;
            let mut change = v.account.outbox_entry(&id).expect("pending");
            change.seen = Some(999);
            v.account.forget_pending(&id);
            v.account.absorb(vec![change], None);
            check_can_rotate(v, a)
        });
        refused(
            &r,
            "nothing was changed: the personal vault key cannot be sent",
        );
    }

    /// Another program of this account commits a record of `id` (a new item
    /// if `None`), marked with `epoch` and under a key it has told nobody.
    async fn write(c: &RealClient, account: bool, id: Option<Id16>, epoch: u32) {
        let built = c.with_vaults(|v, a| {
            let mut other = if account { &v.account } else { &v.personal }.clone();
            let body = other.usable().next().expect("an item").1.clone();
            let id = match id {
                Some(id) => {
                    let body = other.usable_body(&id).unwrap_or(&body).clone();
                    other.edit(&id, body).map_err(change_err)?;
                    id
                }
                None => other.create(body).map_err(change_err)?,
            };
            let pending: Vec<Id16> = other.pending().map(|(i, _)| *i).collect();
            for i in pending.iter().filter(|i| **i != id) {
                other.forget_pending(i);
            }
            let key = SymmetricKey::generate().map_err(internal)?;
            let device = a.device.clone().expect("device");
            let author = Author {
                account_id: *a.chain.account_id(),
                device_id: device.device_id,
                chain_seq: a.chain.head_seq(),
                key: &device.sig,
            };
            let built = other
                .prepare_commit(&author, &keyring(epoch, &key), epoch, now_secs())
                .map_err(internal)?
                .expect("a commit");
            let req = pr_format::CommitPushRequest {
                commit: built.commit,
                records: built.records,
            };
            Ok((a.api.clone(), *other.state().vault_id(), req))
        });
        let (api, vault, req) = built.expect("unlocked");
        api.push(&vault, &req).await.expect("push");
    }

    /// On another branch nothing may be left that the right key has opened
    /// there. Its first use before the fork comes along and decides against a
    /// key that was exchanged; one after the fork does not (ADR 0795).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_kept_key_brings_its_first_use_along() {
        let (_mock, _net, c) = client().await;
        let r = c.with_vaults(|v, a| {
            let id = a.personal_vault_id;
            let device = a.device.as_ref().expect("device");
            let right = *v.personal_keys.key(0).expect("a key").as_bytes();
            // The next branch: the account has seen no key, the vault holds
            // nothing any key opens.
            let (seen, vault) = (v.personal.clone(), v.account.clone());
            let chosen = |fork: Option<u64>, account: &mut Replica| {
                let row = kept_row(
                    device,
                    a.chain.account_id(),
                    &kept(account, &v.personal, fork),
                )?;
                let StoreOp::Put { value, .. } = row else {
                    unreachable!()
                };
                let place = META_KEPT_KEYS;
                let row = local_seal::open(device, a.chain.account_id(), place, &value);
                let row = row.expect("opens");
                // One key; behind it comes padding.
                assert_eq!(row.expose()[..4], [0, 0, 0, KEPT_LEN as u8]);
                let mut new = seen.clone();
                keep(&mut new, &id, &kept_of(&row.expose()[4..4 + KEPT_LEN]));
                new.keep_vault_key(&id, 0, &Secret::new([9; 32]), None);
                let ring = known_keys(&new, &vault, &id).expect("keys");
                Ok::<_, ClientError>(*ring.key(0).expect("epoch 0").as_bytes() == right)
            };
            let head = v.personal.state().head().map(|h| h.counter);
            Ok((chosen(head, &mut v.account)?, chosen(None, &mut v.account)?))
        });
        assert_eq!(r, Ok((true, false)));
    }

    /// A rotation that goes on after a cut repairs what was written since,
    /// the vault keys and any other item, and says who it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_re_encryption_repairs() {
        let (_mock, _net, c) = client().await;
        let ids = c.with_vaults(|v, a| {
            let body = v.personal.usable().next().expect("an item").1.clone();
            let other = v.account.create(body).map_err(change_err)?;
            let found = vault_keys_item(&v.account, &a.personal_vault_id);
            Ok([found.expect("the item").0, other])
        });
        let ids = ids.expect("unlocked");
        c.sync().now().await.expect("sync");
        rotate(&c).await.expect("rotated");
        for id in ids {
            write(&c, true, Some(id), 0).await;
            c.pull_vault(false).await.expect("pulled");
        }
        let open = |c: &RealClient| {
            c.with_vaults(|v, _| Ok(ids.map(|id| v.account.current(&id).is_some())))
        };
        assert_eq!(open(&c), Ok([false, false]));
        let p = c.reseal_all().await.expect("goes on");
        assert_eq!((open(&c), p.done), (Ok([true, true]), p.total));
        let log = c.account().security_log().await.expect("log");
        let told = log
            .iter()
            .filter(|e| e.kind == SecurityEventKind::AccountDataRepaired);
        assert_eq!(told.count(), 2);
    }

    /// The old key of the account vault goes with the end of the rotation,
    /// also if a record is left that nobody can read.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unread_record_keeps_no_old_key() {
        let (_mock, _net, c) = client().await;
        write(&c, true, None, 0).await;
        rotate(&c).await.expect("rotated");
        c.account().confirm_rotation_kit().await.expect("confirmed");
        c.sync().now().await.expect("sync");
        let kept = c.with_vaults(|v, _| Ok(v.account_keys.epochs().collect::<Vec<_>>()));
        assert_eq!(kept, Ok(vec![1]));
    }

    /// While the server lacks the key this device seals with, all changes
    /// of the personal vault stay here, and that is said.
    #[tokio::test(flavor = "multi_thread")]
    async fn changes_under_a_key_of_its_own_are_left_behind() {
        let (_mock, _net, c) = client().await;
        let id = c.vault().list(ListFilter::default()).await.expect("list");
        let id = id[0].id.clone();
        c.vault().set_favorite(id, true).await.expect("changed");
        assert_eq!(c.none_left_behind(), Ok(()), "the next sync sends it");
        c.with_vaults(|v, _| {
            let key = SymmetricKey::generate().map_err(internal)?;
            v.personal_keys.insert(0, key);
            Ok(())
        })
        .expect("unlocked");
        refused(&c.none_left_behind(), "1 change(s) are only on this device");
    }

    /// Two devices; the first one has rotated the keys, but its uploads were
    /// cut off: the personal vault key of the new epoch is on its way.
    /// Returns them with the item, and a copy of it in the trash.
    async fn half_rotated() -> (impl Sized, Arc<Net>, RealClient, RealClient, [ItemId; 2]) {
        let (mock, net, c) = client().await;
        let list = c.vault().list(ListFilter::default()).await.expect("list");
        let id = list[0].id.clone();
        let copy = c.vault().duplicate(id.clone()).await.expect("copy");
        let copy = copy.summary.id;
        c.vault().trash(copy.clone()).await.expect("trashed");
        c.sync().now().await.expect("sync");
        let kit = c.account().emergency_kit(pw()).await.expect("kit").link;
        let AccessProof::Password(password) = pw() else {
            unreachable!()
        };
        let d = RealClient::new(Arc::new(pr_sync::native::HyperHttp::default()));
        let info = DeviceInfo {
            name: "second".to_owned(),
            platform: DevicePlatform::Cli,
        };
        let login = d.onboarding();
        let login = login.login_with_emergency_kit(kit, password, info);
        login.await.expect("joined");
        c.sync().now().await.expect("sync");
        net.allowed.store(0, SeqCst);
        assert!(rotate(&c).await.is_err(), "cut off");
        net.allowed.store(usize::MAX, SeqCst);
        (mock, net, c, d, [id, copy])
    }

    /// A change over a record whose key is on its way stays here until it
    /// comes. The sync says so, the live sync too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sync_names_what_it_leaves_behind() {
        let (_mock, _net, c, d, [id, _]) = half_rotated().await;
        write(&c, false, Some(id.to_bytes()), 1).await;
        d.vault().set_favorite(id, true).await.expect("changed");
        for _ in 0..2 {
            refused(&d.sync().now().await, "only on this device");
            assert_eq!(d.status().pending_writes, 1);
        }
        // Commits until the stream is open and one of them is a hint.
        let busy = async {
            loop {
                tokio::time::sleep(core::time::Duration::from_millis(300)).await;
                c.pull_vault(false).await.expect("pulled");
                write(&c, true, None, 1).await;
            }
        };
        let live = tokio::select! {
            r = d.watch_once_impl() => r,
            () = busy => unreachable!(),
        };
        refused(&live, "only on this device");
    }

    /// Emptying the trash leaves an item alone whose newest record waits for
    /// its key.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_trash_keeps_what_waits_for_its_key() {
        let (_mock, _net, c, d, [id, copy]) = half_rotated().await;
        write(&c, false, Some(copy.to_bytes()), 1).await;
        d.vault().trash(id).await.expect("trashed");
        let _ = d.sync().now().await;
        assert_eq!(d.vault().empty_trash().await, Ok(1));
        let trash = ListFilter {
            view: ListView::Trash,
            ..ListFilter::default()
        };
        let left = d.vault().list(trash).await.expect("list");
        let left: Vec<_> = left.into_iter().map(|i| i.id).collect();
        assert_eq!(left, [copy]);
    }
}
