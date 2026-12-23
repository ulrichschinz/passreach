// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What a member device may have written into the account vault, and how
//! this one answers (ADR 0785, 0802).
//!
//! The user never sees the items of the account vault, so nobody but the
//! client can repair one. No record can touch a key (SCR-22); what is left
//! is the account's settings and contacts.

use std::collections::BTreeSet;

use pr_format::Id16;
use pr_vault::{ItemStatus, Replica};

use super::{RealClient, Vaults, change_err};
use crate::*;

/// What a reason contains; [`super::message_of`] knows it by it.
pub(super) const LEFT_BEHIND: &str = "only on this device and cannot be sent";

/// Records already named in the security log, by item and revision.
pub(super) type Told = BTreeSet<(Id16, u64)>;

/// Whom to name in the security log, and for which item the user knows.
pub(super) type Writers = Vec<(Id16, Option<ItemId>)>;

/// What the security log need not name again after a start: records nobody
/// can repair or write again, and those with a repair on its way.
pub(super) fn told_before(v: &Vaults) -> Told {
    let account = &v.account;
    let mended = account.items().iter().filter(|(id, i)| {
        let open = matches!(i.status(), ItemStatus::Open(_));
        account.outbox_entry(id).is_some() || !open && account.usable_body(id).is_none()
    });
    let mut told: Told = mended.map(|(id, i)| (*id, i.record().revision)).collect();
    for r in [account, &v.personal] {
        told.extend(r.exhausted().map(|id| (*id, u64::MAX)));
    }
    told
}

/// The devices that wrote the last possible revision of an item: nobody can
/// change it any more, and no rotation can re-encrypt it (ADR 0806).
fn exhausted(r: &Replica, visible: bool, told: &mut Told) -> Writers {
    r.exhausted()
        .filter(|id| told.insert((**id, u64::MAX)))
        .filter_map(|id| {
            let by = *r.item(id)?.author_device();
            Some((by, visible.then(|| ItemId::from_bytes(*id))))
        })
        .collect()
}

impl RealClient {
    /// Writes the last readable revision of every damaged item of the
    /// account vault back; the push of the same sync sends it. The security
    /// log names the device that wrote what was repaired, and once also what
    /// nobody can repair. A record that waits for a root is left alone.
    pub(super) async fn mend_account_vault(&self) -> ClientResult<()> {
        let writers = self.with_vaults(|v, _| {
            let r = &mut v.account;
            let damaged: Vec<(Id16, u64, Id16, bool)> = r
                .unreadable()
                .filter_map(|(id, by)| {
                    let i = r.item(id)?;
                    let damaged = matches!(i.status(), ItemStatus::Damaged { .. });
                    let revision = i.record().revision;
                    let usable = r.usable_body(id).is_some() && revision < u64::MAX;
                    damaged.then_some((*id, revision, *by, usable))
                })
                .collect();
            let mut writers = Writers::new();
            for (id, revision, by, usable) in damaged {
                if usable {
                    r.restore_damaged(&id).map_err(change_err)?;
                }
                if v.told.insert((id, revision)) {
                    writers.push((by, None));
                }
            }
            Ok(writers)
        })?;
        self.tell(writers).await;
        Ok(())
    }

    /// Names whoever wrote an item in one of the vaults that nobody can
    /// change any more ([`exhausted`]), each once.
    pub(super) async fn tell_exhausted(&self) -> ClientResult<()> {
        let writers = self.with_vaults(|v, _| {
            let mut writers = exhausted(&v.account, false, &mut v.told);
            writers.extend(exhausted(&v.personal, true, &mut v.told));
            Ok(writers)
        })?;
        self.tell(writers).await;
        Ok(())
    }

    /// An entry in the security log for each of `writers`.
    pub(super) async fn tell(&self, writers: Writers) {
        if writers.is_empty() {
            return;
        }
        for (by, item) in writers {
            self.log_local_of(by, SecurityEventKind::AccountDataRepaired, item);
        }
        // The repair goes on whatever the disk says to the log; the next
        // entry is written together with this one.
        let _ = self.flush_security_log().await;
    }

    /// After a sync that went through: an error if changes are left that the
    /// next one would not send either.
    pub(super) fn none_left_behind(&self) -> ClientResult<()> {
        let left = self.with_vaults(|v, _| Ok(v.personal.held_back() + v.account.held_back()));
        match left {
            // Locked right after the sync: nothing to say about it.
            Ok(0) | Err(_) => Ok(()),
            Ok(n) => Err(ClientError::InvalidState {
                reason: format!(
                    "{n} change(s) are {LEFT_BEHIND}: \
                     a key for them is missing in the account"
                ),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::internal;
    use super::super::key_order_tests::{Net, client, rotate, second};
    use super::super::now_secs;
    use super::*;
    use pr_account::VaultRoots;
    use pr_crypto::SymmetricKey;
    use pr_vault::{Author, Keyring};
    use std::sync::Arc;

    fn refused(r: &ClientResult<impl core::fmt::Debug>, why: &str) {
        assert!(
            matches!(r, Err(ClientError::InvalidState { reason }) if reason.contains(why)),
            "{r:?}"
        );
    }

    /// Another program of this account commits a record of `id` (a new item
    /// if `None`), marked with `epoch` and under a key it has told nobody.
    async fn write(c: &RealClient, account: bool, id: Option<Id16>, epoch: u32) {
        let built = c.with_vaults(|v, a| {
            let mut other = if account { &v.account } else { &v.personal }.clone();
            let body = v.personal.usable().next().expect("an item").1.clone();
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
            let mut keys = Keyring::new();
            keys.insert(epoch, SymmetricKey::generate().map_err(internal)?);
            let device = a.device.clone().expect("device");
            let author = Author {
                account_id: *a.chain.account_id(),
                device_id: device.device_id,
                chain_seq: a.chain.head_seq(),
                key: &device.sig,
            };
            let built = other
                .prepare_commit(&author, &keys, epoch, now_secs())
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

    /// A rotation that goes on after a cut repairs what was written since,
    /// and says who it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_re_encryption_repairs() {
        let (_mock, _net, c) = client().await;
        let ids = c.with_vaults(|v, _| {
            let body = v.personal.usable().next().expect("an item").1.clone();
            let one = v.account.create(body.clone()).map_err(change_err)?;
            Ok([one, v.account.create(body).map_err(change_err)?])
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

    /// Records nobody can read, in both vaults and written in the middle of
    /// it, do not keep a rotation from its end (ADR 0803).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rotation_ends_over_records_nobody_can_read() {
        let (_mock, _net, c) = client().await;
        for account in [true, false] {
            write(&c, account, None, 0).await;
        }
        rotate(&c).await.expect("rotated");
        for account in [true, false] {
            write(&c, account, None, 0).await;
        }
        let p = c.account().confirm_rotation_kit().await.expect("confirmed");
        assert!(p.kit_confirmed);
        c.sync().now().await.expect("sync");
    }

    /// The device lacks the root of `epoch`, as if a hostile rotation had left
    /// it out of the envelope.
    fn without_root(c: &RealClient, epoch: u32) {
        c.with_vaults(|v, a| {
            let mut roots = VaultRoots::default();
            for (e, r) in v.roots.iter().filter(|(e, _)| *e != epoch) {
                assert_eq!(roots.add(&a.chain, e, r), Ok(true));
            }
            v.use_roots(roots, &a.chain)
        })
        .expect("unlocked");
    }

    /// Two devices after a rotation; the second one has no root for the old
    /// epoch. Returns them with the item, and a copy of it in the trash.
    async fn a_root_short() -> (impl Sized, Arc<Net>, RealClient, RealClient, [ItemId; 2]) {
        let (mock, net, c) = client().await;
        let list = c.vault().list(ListFilter::default()).await.expect("list");
        let id = list[0].id.clone();
        let copy = c.vault().duplicate(id.clone()).await.expect("copy");
        let copy = copy.summary.id;
        c.vault().trash(copy.clone()).await.expect("trashed");
        c.sync().now().await.expect("sync");
        let d = second(&c).await;
        rotate(&c).await.expect("rotated");
        c.account().confirm_rotation_kit().await.expect("confirmed");
        d.sync().now().await.expect("follows");
        without_root(&d, 0);
        (mock, net, c, d, [id, copy])
    }

    /// A change over a record that waits for a root stays here, and nothing
    /// replaces the record (ADR 0802). The sync says so, the live sync too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_sync_names_what_it_leaves_behind() {
        let (_mock, _net, c, d, [id, _]) = a_root_short().await;
        write(&c, false, Some(id.to_bytes()), 0).await;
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
    /// its root.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_trash_keeps_what_waits_for_its_key() {
        let (_mock, _net, c, d, [id, copy]) = a_root_short().await;
        write(&c, false, Some(copy.to_bytes()), 0).await;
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

    /// The next rotation of a device that has the root fills the gap, and
    /// what waited opens unchanged (ADR 0801).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_missing_root_comes_back_with_the_next_envelope() {
        let (_mock, _net, c, d, _) = a_root_short().await;
        rotate(&d).await.expect("d writes zero bytes for its gap");
        c.sync().now().await.expect("follows");
        let held = |c: &RealClient| {
            c.with_vaults(|v, _| Ok(v.roots.iter().map(|(e, _)| e).collect::<Vec<_>>()))
        };
        assert_eq!(held(&d), Ok(vec![1, 2]));
        assert_eq!(held(&c), Ok(vec![0, 1, 2]), "c keeps what it has");
        // c sees the gap d has left, and names d; d itself has no reason to.
        let named = |log: Vec<SecurityEvent>| {
            let all = log.into_iter();
            all.filter(|e| e.kind == SecurityEventKind::AccountDataRepaired)
                .count()
        };
        assert_eq!(named(c.account().security_log().await.expect("log")), 1);
        assert_eq!(named(d.account().security_log().await.expect("log")), 0);
        c.account().confirm_rotation_kit().await.expect("confirmed");
        rotate(&c).await.expect("rotated");
        d.sync().now().await.expect("follows");
        assert_eq!(held(&d), Ok(vec![0, 1, 2, 3]));
    }
}
