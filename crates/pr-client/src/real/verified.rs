// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What an unlock need not check twice (ADR 0828). A replay of the stored
//! pages spends nearly all its time on the signature and the `state_root`
//! of every commit ever made. Both follow from the bytes of the commits
//! alone, so once this device has verified the stored commits from the
//! first one on, it keeps a [`Mark`]: how many they were and a hash over
//! them, sealed like the outbox rows ([`local_seal`]).
//!
//! A mark only ever saves work. The next replay reads and decodes every
//! page, follows the hash chain, looks every author up in the account chain
//! and opens every record as before. If the mark is missing, does not open,
//! belongs to another vault, account chain or epoch, or if one byte of a
//! commit or signature it stands for is not the same, nothing is skipped.

use std::collections::{BTreeMap, BTreeSet};

use pr_account::{ChainState, DeviceKeys};
use pr_format::{CommitsResponse, Hash32, Id16};
use pr_store::{StoreOp, Table};

use super::local_seal;

/// `meta`: the [`Mark`] of a vault.
const META_VERIFIED: &[u8] = b"vault-verified/";
const VERSION: u8 = 1;

pub(super) fn key(vault_id: &Id16) -> Vec<u8> {
    [META_VERIFIED, vault_id].concat()
}

/// The commits `0..count` of a vault passed verification on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Mark {
    count: u64,
    /// [`Commits::digest`] of them.
    digest: Hash32,
    /// The account chain they were verified with: the chain in use must
    /// contain this entry, so every author has the same key.
    chain_seq: u64,
    chain_entry: Hash32,
    epoch: u32,
}

impl Mark {
    /// Opens the stored mark, if it is one for `chain` as it is now.
    pub(super) fn open(
        row: &[u8],
        vault_id: &Id16,
        device: &DeviceKeys,
        chain: &ChainState,
    ) -> Option<Self> {
        let plain = local_seal::open(device, chain.account_id(), &key(vault_id), row)?;
        let b = plain.expose().strip_prefix(&[VERSION])?;
        let (count, b) = b.split_first_chunk::<8>()?;
        let (digest, b) = b.split_first_chunk::<32>()?;
        let (chain_seq, b) = b.split_first_chunk::<8>()?;
        let (chain_entry, b) = b.split_first_chunk::<32>()?;
        let (epoch, _) = b.split_first_chunk::<4>()?;
        let mark = Self {
            count: u64::from_be_bytes(*count),
            digest: *digest,
            chain_seq: u64::from_be_bytes(*chain_seq),
            chain_entry: *chain_entry,
            epoch: u32::from_be_bytes(*epoch),
        };
        (chain.entry_hash(mark.chain_seq) == Some(&mark.chain_entry) && chain.epoch() == mark.epoch)
            .then_some(mark)
    }

    /// The write that stores it. `None` if it cannot be sealed: then the
    /// next unlock checks everything.
    pub(super) fn row(
        &self,
        vault_id: &Id16,
        device: &DeviceKeys,
        account_id: &Id16,
    ) -> Option<StoreOp> {
        let plain = [
            &[VERSION][..],
            &self.count.to_be_bytes(),
            &self.digest,
            &self.chain_seq.to_be_bytes(),
            &self.chain_entry,
            &self.epoch.to_be_bytes(),
        ]
        .concat();
        let key = key(vault_id);
        Some(StoreOp::Put {
            table: Table::Meta,
            value: local_seal::seal(device, account_id, &key, &plain).ok()?,
            key,
        })
    }
}

/// The signed commits of the stored pages, from counter 0 without a gap:
/// the hash of each, and a hash that covers its signature as well.
pub(super) struct Commits(Vec<(Hash32, Hash32)>);

impl Commits {
    /// `None` if two pages hold a commit with different bytes: then a hash
    /// does not tell which of them a replay takes.
    pub(super) fn of(pages: &[CommitsResponse]) -> Option<Self> {
        let mut by_counter = BTreeMap::new();
        for c in pages.iter().flat_map(|p| &p.commits) {
            let hash = pr_vault::commit_hash(c);
            let signed = pr_crypto::h(&[&hash[..], &c.signature.0].concat());
            let entry = (hash, signed);
            if *by_counter.entry(c.content.value().counter).or_insert(entry) != entry {
                return None;
            }
        }
        let run = (0u64..).zip(by_counter);
        Some(Self(
            run.take_while(|(n, (counter, _))| n == counter)
                .map(|(_, (_, entry))| entry)
                .collect(),
        ))
    }

    /// The hash over the first `count` commits with their signatures.
    fn digest(&self, count: u64) -> Option<Hash32> {
        let first = self.0.get(..usize::try_from(count).ok()?)?;
        let all: Vec<u8> = first.iter().flat_map(|(_, signed)| *signed).collect();
        Some(pr_crypto::h(&all))
    }

    /// The commits `mark` stands for, if these are the same. The newest of
    /// them is left out: its own check covers, through its `state_root` and
    /// parent hashes, what the skipped ones add up to.
    pub(super) fn covered_by(&self, mark: &Mark) -> Option<BTreeSet<Hash32>> {
        if self.digest(mark.count)? != mark.digest {
            return None;
        }
        let last = usize::try_from(mark.count).ok()?.checked_sub(1)?;
        Some(self.0.get(..last)?.iter().map(|(hash, _)| *hash).collect())
    }

    /// The mark for a replay of these commits that has reached `counter`.
    pub(super) fn mark(&self, counter: u64, chain: &ChainState) -> Option<Mark> {
        let count = counter.checked_add(1)?;
        let head = chain.head();
        Some(Mark {
            count,
            digest: self.digest(count)?,
            chain_seq: head.seq,
            chain_entry: head.entry_hash,
            epoch: chain.epoch(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test")]

    use std::sync::Arc;

    use pr_format::Wire;
    use pr_store::MemoryStore;
    use pr_vault::{AuthorTable, Replica};

    use super::super::RealClient;
    use super::super::key_order_tests::{client_with, rotate};
    use super::super::outbox::{Snapshot, VaultDisk, take_over};
    use super::*;
    use crate::platform::FixedPlatform;
    use crate::{Client, ItemDraft, ListFilter};

    /// What an unlock of the personal vault works with.
    struct Disk {
        vault: Id16,
        chain: ChainState,
        device: Arc<DeviceKeys>,
        authors: AuthorTable,
        pages: Vec<CommitsResponse>,
    }

    impl Disk {
        async fn of(c: &RealClient) -> Self {
            let vault = c
                .with_vaults(|v, _| Ok(*v.personal.state().vault_id()))
                .unwrap();
            let pages = c.read_disk(&vault, None).await.unwrap().pages;
            c.with_vaults(|_, a| {
                Ok(Self {
                    vault,
                    chain: a.chain.clone(),
                    device: a.device.clone().unwrap(),
                    authors: pr_sync::authors(&a.chain, &[vault]),
                    pages: pages
                        .iter()
                        .map(|(_, b)| CommitsResponse::decode(b).unwrap())
                        .collect(),
                })
            })
            .unwrap()
        }

        /// Replays `pages` with the stored `mark`: the replica, and the mark
        /// it wants to store.
        async fn replay(
            &self,
            c: &RealClient,
            pages: &[CommitsResponse],
            mark: Option<&[u8]>,
        ) -> (Replica, Option<Vec<u8>>) {
            let mut s: Snapshot = c.read_disk(&self.vault, None).await.unwrap();
            s.pages = (0u64..)
                .zip(pages)
                .map(|(n, p)| {
                    let key = [&self.vault[..], &n.to_be_bytes()].concat();
                    (key, p.encode().unwrap())
                })
                .collect();
            s.mark = mark.map(<[u8]>::to_vec);
            let mut r = Replica::new(self.device.device_id, self.vault);
            let new = c.with_vaults(|v, _| {
                let (d, k) = (&mut VaultDisk::new(), &v.personal_keys);
                let (authors, device) = (&self.authors, &self.device);
                Ok(take_over(&mut r, d, k, authors, device, &self.chain, s))
            });
            (r, new.unwrap().map(value))
        }

        /// The mark this device makes for `pages`, whatever they are.
        fn vouch(&self, pages: &[CommitsResponse]) -> Mark {
            let commits = Commits::of(pages).unwrap();
            let last = u64::try_from(commits.0.len()).unwrap() - 1;
            commits.mark(last, &self.chain).unwrap()
        }

        fn seal(&self, mark: &Mark) -> Vec<u8> {
            value(
                mark.row(&self.vault, &self.device, self.chain.account_id())
                    .unwrap(),
            )
        }
    }

    fn value(op: StoreOp) -> Vec<u8> {
        match op {
            StoreOp::Put { value, .. } => value,
            StoreOp::Delete { .. } => panic!("a mark is never deleted"),
        }
    }

    fn head(r: &Replica) -> Option<u64> {
        pr_sync::pull_after(r)
    }

    /// An account with six commits in its personal vault: an item made and
    /// changed, others added and removed.
    async fn account() -> (pr_mock_server::server::MockServer, RealClient) {
        let platform = Arc::new(FixedPlatform::new(1_000, 1));
        let store = Arc::new(MemoryStore::new());
        let (mock, _, c) = client_with(|net| RealClient::with_storage(net, store, platform)).await;
        let id = c.vault().list(ListFilter::default()).await.unwrap()[0]
            .id
            .clone();
        for step in 0..4 {
            if step % 2 == 0 {
                let on = step == 0;
                c.vault().set_favorite(id.clone(), on).await.unwrap();
            } else {
                let name = format!("Item {step}");
                let draft = ItemDraft {
                    template: "login".to_owned(),
                    name,
                    ..ItemDraft::default()
                };
                c.vault().create(draft).await.unwrap();
            }
            c.sync().now().await.unwrap();
        }
        (mock, c)
    }

    /// With a mark the replica is the same as after a full replay, down to
    /// history and authors, and the mark is written only when it changes.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_mark_changes_nothing_but_the_work() {
        let (_mock, c) = account().await;
        let d = Disk::of(&c).await;
        let (full, mark) = d.replay(&c, &d.pages, None).await;
        assert!(head(&full) >= Some(5));
        let mark = mark.unwrap();
        let (again, none) = d.replay(&c, &d.pages, Some(&mark)).await;
        assert_eq!(none, None, "nothing new to store");
        assert_eq!(format!("{full:?}"), format!("{again:?}"));
        // Any older mark serves as well, and a page more is checked.
        for n in 1..d.pages.len() {
            let old = d.seal(&d.vouch(&d.pages[..n]));
            let (r, new) = d.replay(&c, &d.pages, Some(&old)).await;
            assert_eq!(format!("{full:?}"), format!("{r:?}"));
            assert!(new.is_some());
            // The disk went back, the mark did not.
            let (r, new) = d.replay(&c, &d.pages[..n], Some(&mark)).await;
            assert_eq!(head(&r).map(|h| h + 1), u64::try_from(n).ok());
            assert!(new.is_some());
        }
    }

    /// Pages with a signature that is not valid stand for work that is done
    /// or not: only a mark this device made for exactly these bytes spares
    /// it, and never that of the newest commit.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_this_devices_mark_for_these_bytes_spares_a_check() {
        let (_mock, c) = account().await;
        let d = Disk::of(&c).await;
        let (_, honest) = d.replay(&c, &d.pages, None).await;
        let honest = honest.unwrap();
        let last = d.pages.len() - 1;
        let signature = d.pages[0].commits[0].signature.clone();
        let forged = |n: usize| {
            let mut pages = d.pages.clone();
            pages[n].commits[0].signature = signature.clone();
            pages
        };
        let pages = forged(2);
        let end = head(&d.replay(&c, &d.pages, None).await.0);
        let mark = d.vouch(&pages);
        let row = d.seal(&mark);
        assert_eq!(head(&d.replay(&c, &pages, Some(&row)).await.0), end);

        // The newest commit is always checked.
        let newest = forged(last);
        let vouched = d.seal(&d.vouch(&newest));
        let (r, _) = d.replay(&c, &newest, Some(&vouched)).await;
        assert!(head(&r) < end);

        // Everything else: a full replay, which stops at the forged commit,
        // and no error.
        let (id, account) = (d.vault, *d.chain.account_id());
        let other = DeviceKeys::generate().unwrap();
        let sealed = |m: &Mark, vault: &Id16, device: &DeviceKeys, account: &Id16| {
            value(m.row(vault, device, account).unwrap())
        };
        let with = |f: &dyn Fn(&mut Mark)| {
            let mut m = mark.clone();
            f(&mut m);
            d.seal(&m)
        };
        let mut damaged = row.clone();
        *damaged.last_mut().unwrap() ^= 1;
        let short = &d.vouch(&d.pages[..2]);
        let bad: Vec<(&str, Vec<u8>)> = vec![
            ("missing", Vec::new()),
            ("honest, for the true bytes", honest.clone()),
            ("damaged", damaged),
            ("cut off", row[..row.len() / 2].to_vec()),
            ("older", d.seal(short)),
            ("another device", sealed(&mark, &id, &other, &account)),
            ("another account", sealed(&mark, &id, &d.device, &[7; 16])),
            (
                "another vault",
                sealed(&mark, &[7; 16], &d.device, &account),
            ),
            ("another epoch", with(&|m| m.epoch += 1)),
            ("another chain", with(&|m| m.chain_entry[0] ^= 1)),
            ("a longer chain", with(&|m| m.chain_seq += 1)),
            ("more commits", with(&|m| m.count += 1)),
            ("no commits", with(&|m| m.count = 0)),
            ("too many", with(&|m| m.count = u64::MAX)),
            ("another digest", with(&|m| m.digest[31] ^= 1)),
        ];
        for (what, row) in &bad {
            let (r, _) = d.replay(&c, &pages, Some(row)).await;
            assert_eq!(head(&r), Some(1), "{what}");
            // With honest pages the same row does no harm, and is replaced.
            let (r, new) = d.replay(&c, &d.pages, Some(row)).await;
            assert_eq!(head(&r), end, "{what}");
            assert_eq!(new.is_none(), *row == honest, "{what}");
        }

        // The same commit twice, with different signatures: no mark is used
        // and none is made.
        let both = [pages.clone(), d.pages.clone()].concat();
        assert!(Commits::of(&both).is_none());
        let (_, new) = d.replay(&c, &both, Some(&row)).await;
        assert_eq!(new, None);
    }

    /// After a rotation of the keys the first unlock checks everything.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_mark_ends_with_its_epoch() {
        let (_mock, c) = account().await;
        let d = Disk::of(&c).await;
        let row = d.seal(&d.vouch(&d.pages));
        let open = |d: &Disk| Mark::open(&row, &d.vault, &d.device, &d.chain);
        assert!(open(&d).is_some());
        rotate(&c).await.unwrap();
        assert_eq!(open(&Disk::of(&c).await), None);
    }

    /// Two thousand changes, each in a commit of its own: the unlock after
    /// the next one checks none of them again. The budget is generous; before
    /// ADR 0828 both replays took the same time.
    #[tokio::test(flavor = "multi_thread")]
    async fn some_thousand_changes_are_checked_once() {
        const CHANGES: u32 = 2_000;
        let (_mock, c) = account().await;
        for n in 0..CHANGES {
            let flight = c.with_vaults(|v, _| {
                let r = &mut v.personal;
                let (id, body) = r.visible().next().unwrap();
                let (id, mut body) = (*id, body.clone());
                body.name = format!("Name {n}").as_str().into();
                if n % 10 == 0 {
                    r.create(body).unwrap();
                } else {
                    r.edit(&id, body).unwrap();
                }
                Ok(())
            });
            flight.unwrap();
            // As a push that the server has taken.
            assert!(c.next_commit(true).unwrap());
            let flight = c.with_vaults(|v, _| Ok(v.personal.in_flight().cloned()));
            c.accepted(true, &flight.unwrap().unwrap()).unwrap();
            c.flush(true).await.unwrap();
        }
        let d = Disk::of(&c).await;
        assert!(d.pages.len() > CHANGES as usize);
        let timed = async |mark: Option<Vec<u8>>| {
            let from = std::time::Instant::now();
            let (r, new) = d.replay(&c, &d.pages, mark.as_deref()).await;
            assert!(head(&r) > Some(u64::from(CHANGES)));
            (from.elapsed(), new)
        };
        let (first, mark) = timed(None).await;
        assert!(mark.is_some());
        let (second, new) = timed(mark).await;
        println!("{CHANGES} changes: first {first:?}, then {second:?}");
        assert_eq!(new, None);
        assert!(second * 2 < first, "first {first:?}, then {second:?}");
        assert!(second.as_secs() < 20, "{second:?}");
    }
}
