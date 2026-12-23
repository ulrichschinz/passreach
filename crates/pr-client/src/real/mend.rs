// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Damaged records of the account vault, and what must hold before the keys
//! are rotated (ADR 0785).
//!
//! The user never sees the items of the account vault, so nobody but the
//! client can repair one. The one that matters most holds the personal
//! vault key: without it no new device can join, and after a rotation
//! nothing could be written any more. Any device of the account can damage
//! it, also one that is about to be thrown out.

use pr_format::{Id16, ItemBody, VaultKeysBody, Wire};
use pr_vault::{Author, ItemStatus, Replica};

use super::{
    AccountState, RealClient, Vaults, change_err, internal, keyring, now_secs, vault_keys_of,
};
use crate::*;

fn not_now(why: &str) -> ClientError {
    ClientError::InvalidState {
        reason: format!("the keys cannot be rotated now, nothing was changed: {why}"),
    }
}

/// The item with the keys of the vault `vault_id`: one that opens, else a
/// damaged one with its last readable revision.
pub(super) fn vault_keys_item(r: &Replica, vault_id: &Id16) -> Option<(Id16, VaultKeysBody)> {
    r.visible()
        .chain(r.usable())
        .find_map(|(id, b)| Some((*id, vault_keys_of(b, vault_id)?)))
}

/// The last content of an item with the keys of `vault_id` that is gone, and
/// the device that removed it. Only a broken or hostile device does that.
fn lost_vault_keys<'a>(r: &'a Replica, vault_id: &Id16) -> Option<(Id16, &'a ItemBody)> {
    let deleted = r
        .items()
        .values()
        .filter_map(|i| Some((*i.author_device(), i.history().last()?.1)));
    let purged = r
        .rescued()
        .values()
        .filter_map(|i| Some((i.purged_by, i.latest()?)));
    deleted
        .chain(purged)
        .find(|(_, b)| vault_keys_of(b, vault_id).is_some())
}

/// The keys of the vault `vault_id`, whatever state their item is in.
pub(super) fn vault_keys(r: &Replica, vault_id: &Id16) -> Option<VaultKeysBody> {
    vault_keys_item(r, vault_id)
        .map(|(_, k)| k)
        .or_else(|| vault_keys_of(lost_vault_keys(r, vault_id)?.1, vault_id))
}

/// Writes the personal vault key of `epoch` into the `vault-keys` item,
/// over a damaged record of it too, and returns the item's id.
pub(super) fn put_personal_key(
    account: &mut Replica,
    personal_vault_id: &Id16,
    epoch: u32,
    key: &pr_crypto::SymmetricKey,
) -> ClientResult<Id16> {
    let (id, mut vkb) =
        vault_keys_item(account, personal_vault_id).ok_or_else(|| ClientError::InvalidState {
            reason: "the personal vault key is not readable on this device".to_owned(),
        })?;
    vkb.keys
        .insert(u64::from(epoch), pr_format::Secret::new(*key.as_bytes()));
    vkb.modified_at = now_secs();
    let body = ItemBody::decode(&vkb.encode().map_err(internal)?).map_err(internal)?;
    account.edit(&id, body).map_err(change_err)?;
    Ok(id)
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
    let key = pr_crypto::SymmetricKey::generate().map_err(internal)?;
    let mut copy = v.account.clone();
    let id = put_personal_key(&mut copy, personal_id, epoch, &key)
        .map_err(|_| not_now("the item with the personal vault key cannot be written"))?;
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
    if !commit.is_some_and(|c| c.records.iter().any(|r| r.item_id == id)) {
        return Err(not_now("the personal vault key cannot be sent"));
    }
    Ok(())
}

impl RealClient {
    /// Writes the last readable revision of every damaged item of the
    /// account vault back, and a removed item with the personal vault key.
    /// The security log names the device that wrote what was repaired. The
    /// push of the same sync sends it.
    pub(super) async fn mend_account_vault(&self) -> ClientResult<()> {
        let writers = self.with_vaults(|v, a| {
            let r = &mut v.account;
            r.damage_above(a.chain.epoch());
            let damaged: Vec<(Id16, Id16)> = r
                .unreadable()
                .filter(|(id, _)| {
                    let status = r.item(id).map(|i| i.status());
                    matches!(status, Some(ItemStatus::Damaged { .. }))
                        && r.usable_body(id).is_some()
                })
                .map(|(id, by)| (*id, *by))
                .collect();
            let mut writers = Vec::new();
            for (id, by) in damaged {
                r.restore_damaged(&id).map_err(change_err)?;
                writers.push(by);
            }
            let pid = &a.personal_vault_id;
            if vault_keys_item(r, pid).is_none()
                && let Some((by, body)) = lost_vault_keys(r, pid)
            {
                let body = body.clone();
                r.create(body).map_err(change_err)?;
                writers.push(by);
            }
            Ok(writers)
        })?;
        if writers.is_empty() {
            return Ok(());
        }
        for by in writers {
            self.log_local_of(by, SecurityEventKind::AccountDataRepaired, None);
        }
        // The repair goes on whatever the disk says to the log; the next
        // entry is written together with this one.
        let _ = self.flush_security_log().await;
        Ok(())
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
    use super::super::key_order_tests::{client, pw, rotate};
    use super::*;

    /// Nothing leaves this device if the new epoch could not store its
    /// personal vault key: the check comes before the request.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_rotation_without_the_vault_keys() {
        let (_mock, _net, c) = client().await;
        let stay = c.devices().stay_preview(None).await.expect("list");
        let stay = stay.suggested();
        c.with_vaults(|v, a| {
            check_can_rotate(v, a)?;
            let found = vault_keys_item(&v.account, &a.personal_vault_id);
            let (id, _) = found.expect("the item");
            v.account.delete(&id).map_err(change_err)
        })
        .expect("deleted here");
        let old = c.open_with_password(pw()).await.expect("password");
        let AccessProof::Password(password) = pw() else {
            unreachable!()
        };
        let r = c.rotate_in_gate(&password, &old, None, &stay).await;
        let said = "nothing was changed";
        assert!(
            matches!(&r, Err(ClientError::InvalidState { reason }) if reason.contains(said)),
            "{r:?}"
        );
        c.refresh_account_chain().await.expect("chain");
        assert_eq!(c.with_account(|a| Ok(a.chain.epoch())), Ok(0));
    }

    /// Another program writes the item once more, under a key of the epoch
    /// before the rotation that no device has.
    async fn write_under_a_lost_key(c: &RealClient, id: &ItemId) {
        let built = c.with_vaults(|v, a| {
            let mut other = v.personal.clone();
            let body = other.usable_body(&id.to_bytes()).expect("item").clone();
            other.edit(&id.to_bytes(), body).map_err(change_err)?;
            let key = pr_crypto::SymmetricKey::generate().map_err(internal)?;
            let device = a.device.clone().expect("device");
            let author = Author {
                account_id: *a.chain.account_id(),
                device_id: device.device_id,
                chain_seq: a.chain.head_seq(),
                key: &device.sig,
            };
            let built = other
                .prepare_commit(&author, &keyring(0, &key), 0, now_secs())
                .map_err(internal)?
                .expect("a commit");
            let req = pr_format::CommitPushRequest {
                commit: built.commit,
                records: built.records,
            };
            Ok((a.api.clone(), a.personal_vault_id, req))
        });
        let (api, vault, req) = built.expect("unlocked");
        api.push(&vault, &req).await.expect("push");
    }

    /// A client after a rotation, and its item.
    async fn rotated() -> (impl Sized, RealClient, ItemId) {
        let (mock, _net, c) = client().await;
        rotate(&c).await.expect("rotated");
        c.account().confirm_rotation_kit().await.expect("confirmed");
        let list = c.vault().list(ListFilter::default()).await.expect("list");
        (mock, c, list[0].id.clone())
    }

    /// A change over a record that waits for a key nobody will bring stays
    /// here for good. The sync says so.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sync_names_what_it_leaves_behind() {
        let (_mock, c, id) = rotated().await;
        write_under_a_lost_key(&c, &id).await;
        c.vault().set_favorite(id, true).await.expect("changed");
        for _ in 0..2 {
            let r = c.sync().now().await;
            assert!(
                matches!(&r, Err(ClientError::InvalidState { reason })
                    if reason.contains("only on this device")),
                "{r:?}"
            );
            assert_eq!(c.status().pending_writes, 1);
        }
    }

    /// Emptying the trash leaves an item alone whose newest record waits for
    /// its key, and deletes the others.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_trash_keeps_what_waits_for_its_key() {
        let (_mock, c, id) = rotated().await;
        let v = c.vault();
        let copy = v.duplicate(id.clone()).await.expect("copy").summary.id;
        for i in [&id, &copy] {
            v.trash(i.clone()).await.expect("trashed");
        }
        c.sync().now().await.expect("sync");
        write_under_a_lost_key(&c, &id).await;
        c.sync().now().await.expect("nothing is left behind");
        assert_eq!(v.empty_trash().await, Ok(1));
        let trash = ListFilter {
            view: ListView::Trash,
            ..ListFilter::default()
        };
        let left = v.list(trash).await.expect("list");
        let left: Vec<_> = left.into_iter().map(|i| i.id).collect();
        assert_eq!(left, [id]);
    }
}
