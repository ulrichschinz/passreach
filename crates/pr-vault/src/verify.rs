// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Verifying what the server delivers (`spec/protocol.md` §6.4, §6.5,
//! §6.7, §6.9) and the hash parts of the rules `pr-format` hands off
//! (ADR 0521): `commits-consecutive`, `commits-head-hash`,
//! `commits-records-match`, `push-records-match-ops`.
//!
//! The account chain is `pr-account`'s (C-03). This module asks it through
//! the [`Authors`] trait: which `DK_sig` an author device had at its
//! `author_chain_seq`, and whether and where its signing power ended.
//! [`AuthorTable`] is a plain implementation of that trait.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use pr_crypto::{VerifyingKey, labels};
use pr_format::{
    CommitOp, CommitsResponse, CreateAccountRequest, CreateVaultRequest, Hash32, Id16, Record,
    SignedCommit, SnapshotResponse, VaultGenesis, VaultHead,
};

use crate::error::{Untrusted, VerifyError};
use crate::state::{ItemState, VaultState, commit_hash, record_hash, state_root_of};

/// Where an author device's signing power ends for one vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cutoff {
    /// The device is active in the verified chain.
    Active,
    /// The device was revoked or left out of a rotation after
    /// `author_chain_seq`; its commits in this vault are valid only up to
    /// this head (`device_revoke` / `rotation_begin` `vault_heads`).
    At(VaultHead),
    /// As `At`, but the ending entry names no head for this vault: no commit
    /// of the device is accepted in this vault (`spec/protocol.md` §6.4 step 3).
    NoHead,
}

/// The key and cut-off of an author device at a chain position.
#[derive(Clone, Debug)]
pub struct AuthorKey<'a> {
    /// The device's `DK_sig` public key.
    pub key: &'a VerifyingKey,
    /// Where its signing power ends for this vault.
    pub cutoff: Cutoff,
    /// The epoch of the account at that position, for a vault whose keys
    /// belong to the account's epochs (the account vault and the personal
    /// vault, `spec/protocol.md` §6.6); `None` for any other vault.
    pub epoch: Option<u32>,
}

/// Why an author lookup failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorError {
    /// The verified chain of the account does not reach `author_chain_seq`:
    /// load the chain first.
    ChainBehind,
    /// The account or device is not in the verified chain at that position.
    Unknown,
    /// The account may not write this vault (personal vaults: only the
    /// owner; shared vaults: the member log, Phase 4).
    NotAllowed,
    /// The device was already revoked or excluded at `author_chain_seq`.
    Inactive,
}

/// The view of the verified account chains that commit verification needs
/// (implemented by `pr-account`/`pr-sync`; [`AuthorTable`] is a plain one).
pub trait Authors {
    /// The author device's key at `chain_seq` and its cut-off for `vault_id`.
    ///
    /// # Errors
    /// [`AuthorError`] as documented on each variant.
    fn author(
        &self,
        vault_id: &Id16,
        account_id: &Id16,
        device_id: &Id16,
        chain_seq: u64,
    ) -> Result<AuthorKey<'_>, AuthorError>;

    /// Whether this device has verified the commit with this hash, with the
    /// signature it carries now, and every commit before it
    /// ([`AuthorTable::set_verified`]). Then its signature and its
    /// `state_root`, which follow from those bytes alone, are not checked
    /// again (ADR 0828); everything else is.
    fn verified_before(&self, _commit_hash: &Hash32) -> bool {
        false
    }
}

/// One device in an [`AuthorTable`].
#[derive(Clone, Debug)]
struct DeviceEntry {
    key: VerifyingKey,
    added_seq: u64,
    ended: Option<(u64, BTreeMap<Id16, VaultHead>)>,
}

#[derive(Clone, Debug, Default)]
struct AccountEntry {
    verified_seq: u64,
    devices: BTreeMap<Id16, DeviceEntry>,
    epochs: BTreeMap<u64, u32>,
}

/// A table of author devices built from verified account chains.
#[derive(Clone, Debug, Default)]
pub struct AuthorTable {
    accounts: BTreeMap<Id16, AccountEntry>,
    writers: BTreeMap<Id16, BTreeSet<Id16>>,
    verified: BTreeSet<Hash32>,
}

impl AuthorTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The chain of `account_id` is verified up to `seq`.
    pub fn set_verified_seq(&mut self, account_id: Id16, seq: u64) {
        self.accounts.entry(account_id).or_default().verified_seq = seq;
    }

    /// The account has `epoch` from chain entry `seq` on (`genesis`,
    /// `identity_rotate`). The keys of every vault of this table belong to
    /// these epochs.
    pub fn add_epoch(&mut self, account_id: Id16, seq: u64, epoch: u32) {
        self.accounts
            .entry(account_id)
            .or_default()
            .epochs
            .insert(seq, epoch);
    }

    /// A device enters the chain at `seq` (`genesis`, `device_add`,
    /// `device_add_recovery`). Returns `false` and changes nothing if the
    /// device is already in the table: a device id enters a chain once
    /// (`chain-device-unique`), and replacing it would clear a revocation.
    pub fn add_device(
        &mut self,
        account_id: Id16,
        device_id: Id16,
        key: VerifyingKey,
        seq: u64,
    ) -> bool {
        let account = self.accounts.entry(account_id).or_default();
        match account.devices.entry(device_id) {
            alloc::collections::btree_map::Entry::Occupied(_) => false,
            alloc::collections::btree_map::Entry::Vacant(v) => {
                v.insert(DeviceEntry {
                    key,
                    added_seq: seq,
                    ended: None,
                });
                true
            }
        }
    }

    /// A device stops being active at `seq` (`device_revoke` naming it, or a
    /// `rotation_begin` that does not list it), with that entry's
    /// `vault_heads`. Returns `false` if the device is unknown.
    pub fn end_device(
        &mut self,
        account_id: &Id16,
        device_id: &Id16,
        seq: u64,
        vault_heads: BTreeMap<Id16, VaultHead>,
    ) -> bool {
        match self
            .accounts
            .get_mut(account_id)
            .and_then(|a| a.devices.get_mut(device_id))
        {
            Some(d) if d.ended.is_none() => {
                d.ended = Some((seq, vault_heads));
                true
            }
            _ => false,
        }
    }

    /// `account_id` may write `vault_id` (personal vault: its owner).
    pub fn allow_writer(&mut self, vault_id: Id16, account_id: Id16) {
        self.writers.entry(vault_id).or_default().insert(account_id);
    }

    /// The hashes of commits for which [`Authors::verified_before`] holds.
    /// The hash does not cover the signature: the caller vouches that the
    /// pages it verifies with this table carry the signatures verified then.
    pub fn set_verified(&mut self, commits: BTreeSet<Hash32>) {
        self.verified = commits;
    }
}

impl Authors for AuthorTable {
    fn author(
        &self,
        vault_id: &Id16,
        account_id: &Id16,
        device_id: &Id16,
        chain_seq: u64,
    ) -> Result<AuthorKey<'_>, AuthorError> {
        if !self
            .writers
            .get(vault_id)
            .is_some_and(|w| w.contains(account_id))
        {
            return Err(AuthorError::NotAllowed);
        }
        let account = self.accounts.get(account_id).ok_or(AuthorError::Unknown)?;
        if chain_seq > account.verified_seq {
            return Err(AuthorError::ChainBehind);
        }
        let device = account
            .devices
            .get(device_id)
            .filter(|d| d.added_seq <= chain_seq)
            .ok_or(AuthorError::Unknown)?;
        let cutoff = match &device.ended {
            None => Cutoff::Active,
            Some((seq, _)) if *seq <= chain_seq => return Err(AuthorError::Inactive),
            Some((_, heads)) => heads
                .get(vault_id)
                .cloned()
                .map_or(Cutoff::NoHead, Cutoff::At),
        };
        Ok(AuthorKey {
            key: &device.key,
            cutoff,
            epoch: account
                .epochs
                .range(..=chain_seq)
                .next_back()
                .map(|(_, e)| *e),
        })
    }

    fn verified_before(&self, commit_hash: &Hash32) -> bool {
        self.verified.contains(commit_hash)
    }
}

/// One commit that verification accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitInfo {
    /// Counter.
    pub counter: u64,
    /// `H(embedded commit bytes)`.
    pub commit_hash: Hash32,
    /// Vault epoch.
    pub epoch: u32,
    /// The epoch of the author's account at `author_chain_seq`
    /// ([`AuthorKey::epoch`]): no honest record of this commit is above it.
    /// For the head commit of a snapshot, which may be older than the
    /// records' authors, the epoch at the verified chain head.
    pub account_epoch: Option<u32>,
    /// Author account.
    pub author_account_id: Id16,
    /// Author device ("damaged (by device X)" names it).
    pub author_device_id: Id16,
    /// Commit time (informational; the 180-day purge rule uses it).
    pub time: u64,
    /// The ops.
    pub ops: Vec<CommitOp>,
    /// The purged items.
    pub purged: Vec<Id16>,
}

/// The result of verifying a page of commits.
#[derive(Clone, Debug)]
pub struct PageOutcome {
    /// The state after the last commit of the page.
    pub state: VaultState,
    /// The commits, in order.
    pub commits: Vec<CommitInfo>,
    /// The delivered records, each matching its op (latest op per item).
    pub records: Vec<Record>,
    /// `true` if the page ended at the server head.
    pub at_head: bool,
}

/// The hash checks a page needs no other state for (ADR 0521, the parts
/// handed off to C-04): each `parent_hash` is the hash of the previous
/// commit's embedded bytes (`commits-consecutive`); if the head is the last
/// delivered commit, its hash is that commit's (`commits-head-hash`); each
/// record hashes to its op's `record_hash` (`commits-records-match`); the
/// records are exactly those of every item's latest op that no later commit
/// of the page purges, each once.
///
/// # Errors
/// [`Untrusted::CommitGap`], [`Untrusted::CommitFork`],
/// [`Untrusted::HeadHash`]; [`Untrusted::RecordHashMismatch`] for a record
/// of another hash, of another vault, of an earlier op, of a purged item or
/// delivered twice; [`Untrusted::RecordMissing`]; [`VerifyError::Encode`].
pub fn check_page_hashes(page: &CommitsResponse) -> Result<(), VerifyError> {
    for pair in page.commits.windows(2) {
        let [a, b] = pair else { continue };
        let (ca, cb) = (a.content.value(), b.content.value());
        if Some(cb.counter) != ca.counter.checked_add(1) {
            return Err(Untrusted::CommitGap.into());
        }
        if cb.parent_hash != commit_hash(a) || cb.vault_id != ca.vault_id {
            return Err(Untrusted::CommitFork.into());
        }
    }
    if let Some(last) = page.commits.last() {
        let counter = last.content.value().counter;
        if page.head.counter < counter
            || (page.head.counter == counter && page.head.commit_hash != commit_hash(last))
        {
            return Err(Untrusted::HeadHash.into());
        }
    }
    // The latest op of every item that no later commit of the page purges:
    // exactly these records may be delivered (`spec/api.md` GET commits:
    // "nothing else"). A record of an earlier op or of a purged item would
    // let the replica install content the state does not hold (ADR 0627).
    let mut latest: BTreeMap<Id16, (u64, Hash32)> = BTreeMap::new();
    for c in &page.commits {
        let c = c.content.value();
        for o in &c.ops {
            latest.insert(o.item_id, (o.revision, o.record_hash));
        }
        for p in &c.purged {
            latest.remove(p);
        }
    }
    let vault = page.commits.first().map(|c| c.content.value().vault_id);
    let mut got = BTreeSet::new();
    for r in &page.records {
        match latest.get(&r.item_id) {
            Some((rev, want))
                if *rev == r.revision
                    && Some(r.vault_id) == vault
                    && *want == record_hash(r)?
                    && got.insert(r.item_id) => {}
            _ => return Err(Untrusted::RecordHashMismatch.into()),
        }
    }
    if got.len() != latest.len() {
        return Err(Untrusted::RecordMissing.into());
    }
    Ok(())
}

/// `push-records-match-ops` (ADR 0521): the records of a commit upload are
/// exactly one per op, of the commit's vault, and each hashes to its op's
/// `record_hash`. Applies to `CommitPushRequest`, `VaultGenesis`,
/// `CreateVaultRequest` and both vaults of `CreateAccountRequest` (see the
/// `check_*` helpers).
///
/// # Errors
/// [`Untrusted::RecordHashMismatch`] for a record that matches no op or
/// another hash, [`Untrusted::RecordMissing`] for an op without a record;
/// [`VerifyError::Encode`].
pub fn check_push(commit: &SignedCommit, records: &[Record]) -> Result<(), VerifyError> {
    let c = commit.content.value();
    let ops: BTreeMap<(Id16, u64), Hash32> = c
        .ops
        .iter()
        .map(|o| ((o.item_id, o.revision), o.record_hash))
        .collect();
    let mut seen = BTreeSet::new();
    for r in records {
        let key = (r.item_id, r.revision);
        match ops.get(&key) {
            Some(want) if r.vault_id == c.vault_id && *want == record_hash(r)? => {}
            _ => return Err(Untrusted::RecordHashMismatch.into()),
        }
        if !seen.insert(key) {
            return Err(Untrusted::RecordHashMismatch.into());
        }
    }
    if seen.len() == ops.len() {
        Ok(())
    } else {
        Err(Untrusted::RecordMissing.into())
    }
}

/// [`check_push`] on a vault genesis bundle.
///
/// # Errors
/// As [`check_push`].
pub fn check_vault_genesis(g: &VaultGenesis) -> Result<(), VerifyError> {
    check_push(&g.commit, &g.records)
}

/// [`check_push`] on `POST /v1/vaults`.
///
/// # Errors
/// As [`check_push`].
pub fn check_create_vault(r: &CreateVaultRequest) -> Result<(), VerifyError> {
    check_push(&r.commit, &r.records)
}

/// [`check_push`] on both vault genesis bundles of `POST /v1/accounts`.
/// The envelope hashes of the genesis entry are `pr-account`'s.
///
/// # Errors
/// As [`check_push`].
pub fn check_create_account(r: &CreateAccountRequest) -> Result<(), VerifyError> {
    check_vault_genesis(&r.account_vault)?;
    check_vault_genesis(&r.personal_vault)
}

fn author_error(e: AuthorError, account_id: Id16, seq: u64) -> VerifyError {
    match e {
        AuthorError::ChainBehind => VerifyError::ChainBehind { account_id, seq },
        AuthorError::Unknown | AuthorError::NotAllowed => Untrusted::CommitAuthor.into(),
        AuthorError::Inactive => Untrusted::CommitAfterRevoke.into(),
    }
}

/// Author lookup and signature of one commit (`spec/protocol.md` §6.4
/// steps 2–3); returns the device's cut-off for this vault and the epoch of
/// its account. `verified`: [`Authors::verified_before`].
fn check_author(
    vault_id: &Id16,
    commit: &SignedCommit,
    authors: &impl Authors,
    verified: bool,
) -> Result<(Cutoff, Option<u32>), VerifyError> {
    let c = commit.content.value();
    let author = authors
        .author(
            vault_id,
            &c.author_account_id,
            &c.author_device_id,
            c.author_chain_seq,
        )
        .map_err(|e| author_error(e, c.author_account_id, c.author_chain_seq))?;
    if !verified {
        pr_crypto::verify(
            author.key,
            labels::COMMIT,
            commit.hash_input(),
            &commit.signature.0,
        )
        .map_err(|_| Untrusted::CommitSignature)?;
    }
    Ok((author.cutoff, author.epoch))
}

/// Apply a device's cut-off to the commit at `head`: beyond it is an error;
/// before it, the cut-off head becomes a pin the chain must pass.
fn apply_cutoff(
    pins: &mut BTreeMap<u64, Hash32>,
    cutoff: Cutoff,
    head: &VaultHead,
    err: Untrusted,
) -> Result<(), Untrusted> {
    match cutoff {
        Cutoff::Active => Ok(()),
        Cutoff::NoHead => Err(err),
        Cutoff::At(cut) => {
            if head.counter > cut.counter
                || (head.counter == cut.counter && head.commit_hash != cut.commit_hash)
            {
                return Err(err);
            }
            if head.counter < cut.counter {
                match pins.get(&cut.counter) {
                    Some(h) if *h != cut.commit_hash => return Err(Untrusted::CommitFork),
                    _ => {
                        pins.insert(cut.counter, cut.commit_hash);
                    }
                }
            }
            Ok(())
        }
    }
}

/// A pinned counter must carry the pinned hash.
fn pass_pin(pins: &mut BTreeMap<u64, Hash32>, head: &VaultHead) -> Result<(), Untrusted> {
    match pins.remove(&head.counter) {
        Some(h) if h != head.commit_hash => Err(Untrusted::CommitAfterRevoke),
        _ => Ok(()),
    }
}

/// At the server head no pin may lie above it: a pin records a vault head
/// that the account chain saw (a cut-off head, which the server checked to
/// be its head then, `spec/protocol.md` §5.3), so a server head below it
/// was rolled back or lost commits (ADR 0627).
fn cutoff_reached(pins: &BTreeMap<u64, Hash32>, head: &VaultHead) -> Result<(), VerifyError> {
    match pins.range(head.counter.saturating_add(1)..).next() {
        Some((c, h)) => Err(VerifyError::CutoffAhead(VaultHead {
            counter: *c,
            commit_hash: *h,
        })),
        None => Ok(()),
    }
}

/// Verify a page of commits against the verified local `state`
/// (`spec/protocol.md` §6.4 steps 1–6) and return the state after it.
///
/// On any error nothing of the page is taken over.
///
/// # Errors
/// [`VerifyError::Untrusted`] with the sub-code of the broken rule;
/// [`VerifyError::ChainBehind`] if an author's chain must be loaded first;
/// [`VerifyError::HeadBelow`] for an empty page whose head lies below the
/// local head (run [`check_ancestor`]); [`VerifyError::CutoffAhead`] if the
/// page ends at the server head while a revoked device's cut-off head lies
/// above it.
pub fn verify_page(
    state: &VaultState,
    page: &CommitsResponse,
    authors: &impl Authors,
) -> Result<PageOutcome, VerifyError> {
    let local = state.head.as_ref();
    let Some(first) = page.commits.first() else {
        let head = &page.head;
        return match local {
            Some(l) if head.counter == l.counter && head.commit_hash == l.commit_hash => {
                cutoff_reached(&state.pins, l)?;
                Ok(PageOutcome {
                    state: state.clone(),
                    commits: Vec::new(),
                    records: Vec::new(),
                    at_head: true,
                })
            }
            Some(l) if head.counter == l.counter => Err(Untrusted::CommitFork.into()),
            Some(l) if head.counter < l.counter => Err(VerifyError::HeadBelow(head.clone())),
            _ => Err(Untrusted::CommitGap.into()),
        };
    };
    let f = first.content.value();
    let expected = match local {
        None => 0,
        Some(l) => l.counter.checked_add(1).ok_or(Untrusted::CommitGap)?,
    };
    if f.counter != expected {
        return Err(Untrusted::CommitGap.into());
    }
    if local.is_some_and(|l| f.parent_hash != l.commit_hash) || f.vault_id != state.vault_id {
        return Err(Untrusted::CommitFork.into());
    }
    check_page_hashes(page)?;

    let mut next = state.clone();
    let mut commits = Vec::with_capacity(page.commits.len());
    for sc in &page.commits {
        let c = sc.content.value();
        let head = VaultHead {
            counter: c.counter,
            commit_hash: commit_hash(sc),
        };
        let verified = authors.verified_before(&head.commit_hash);
        let (cutoff, account_epoch) = check_author(&state.vault_id, sc, authors, verified)?;
        apply_cutoff(&mut next.pins, cutoff, &head, Untrusted::CommitAfterRevoke)?;
        pass_pin(&mut next.pins, &head)?;
        next.apply(&c.ops, &c.purged, head.clone())?;
        if !verified && next.state_root()? != c.state_root {
            return Err(Untrusted::StateRootMismatch.into());
        }
        commits.push(CommitInfo {
            counter: c.counter,
            commit_hash: head.commit_hash,
            epoch: c.epoch,
            account_epoch,
            author_account_id: c.author_account_id,
            author_device_id: c.author_device_id,
            time: c.time,
            ops: c.ops.clone(),
            purged: c.purged.clone(),
        });
    }
    let at_head = next.head.as_ref().map(|h| h.counter) == Some(page.head.counter);
    if at_head && let Some(h) = &next.head {
        cutoff_reached(&next.pins, h)?;
    }
    Ok(PageOutcome {
        state: next,
        commits,
        records: page.records.clone(),
        at_head,
    })
}

/// Verify a vault genesis bundle (`VaultGenesis`, `CreateVaultRequest`, the
/// vaults of `CreateAccountRequest`): counter 0, records match the ops, the
/// author may write, the signature and the `state_root`.
///
/// # Errors
/// As [`verify_page`] on an empty state.
pub fn verify_genesis(
    vault_id: Id16,
    commit: &SignedCommit,
    records: &[Record],
    authors: &impl Authors,
) -> Result<PageOutcome, VerifyError> {
    check_push(commit, records)?;
    let page = CommitsResponse {
        commits: alloc::vec![commit.clone()],
        records: records.to_vec(),
        head: VaultHead {
            counter: commit.content.value().counter,
            commit_hash: commit_hash(commit),
        },
    };
    verify_page(&VaultState::empty(vault_id), &page, authors)
}

/// Collects the pages of one snapshot (`spec/protocol.md` §6.5, cursor
/// rules in `spec/api.md` §1.8).
#[derive(Clone, Debug, Default)]
pub struct SnapshotPages {
    head: Option<SignedCommit>,
    records: Vec<Record>,
    done: bool,
}

impl SnapshotPages {
    /// No page yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the next page. Returns the cursor for the following page, or
    /// `None` when the snapshot is complete.
    ///
    /// # Errors
    /// [`VerifyError::SnapshotMoved`] if the head commit differs from the
    /// first page's (start again); [`Untrusted::StateRootMismatch`] if the
    /// records do not continue in ascending `item_id` order, a page follows
    /// the last one, or `next` is not the id of the page's last record.
    pub fn add(&mut self, page: &SnapshotResponse) -> Result<Option<Id16>, VerifyError> {
        if self.done {
            return Err(Untrusted::StateRootMismatch.into());
        }
        match &self.head {
            Some(h) if h.hash_input() != page.head_commit.hash_input() => {
                return Err(VerifyError::SnapshotMoved);
            }
            Some(_) => {}
            None => self.head = Some(page.head_commit.clone()),
        }
        if let (Some(last), Some(first)) = (self.records.last(), page.records.first())
            && first.item_id <= last.item_id
        {
            return Err(Untrusted::StateRootMismatch.into());
        }
        // `next` is the id of the last record delivered (`spec/api.md`
        // §1.8): a page with a cursor but no records, or a cursor that is
        // not its last id, would let the server loop the client.
        if page
            .next
            .is_some_and(|n| page.records.last().map(|r| r.item_id) != Some(n))
        {
            return Err(Untrusted::StateRootMismatch.into());
        }
        self.records.extend(page.records.iter().cloned());
        self.done = page.next.is_none();
        Ok(page.next)
    }

    /// The head commit and all records, once the last page was added.
    #[must_use]
    pub fn finish(self) -> Option<(SignedCommit, Vec<Record>)> {
        match (self.done, self.head) {
            (true, Some(h)) => Some((h, self.records)),
            _ => None,
        }
    }
}

/// Verify a complete snapshot against the local state (`spec/protocol.md`
/// §6.5 and §6.7 item 2): signature and author checks on the head commit,
/// `state_root` over the records, and the head's relation to the known
/// head. Call [`snapshot_allowed`] before loading a snapshot at all.
///
/// Returns the new state and the records. Whether a head above the known
/// head descends from it cannot be checked; it is accepted on trust
/// (`spec/threat-model.md` §7).
///
/// # Errors
/// [`Untrusted::SnapshotUnexpected`] for a head equal to the known head;
/// [`Untrusted::CommitFork`] for the known counter with another hash or a
/// commit of another vault; [`VerifyError::HeadBelow`] for a lower counter
/// (run [`check_ancestor`]); [`Untrusted::SnapshotAuthor`],
/// [`Untrusted::CommitSignature`], [`VerifyError::ChainBehind`];
/// [`Untrusted::RecordHashMismatch`] for a record of another vault;
/// [`Untrusted::StateRootMismatch`]; [`VerifyError::CutoffAhead`] if a
/// cut-off head lies above the snapshot head.
pub fn verify_snapshot(
    state: &VaultState,
    head_commit: &SignedCommit,
    records: &[Record],
    authors: &impl Authors,
) -> Result<(VaultState, Vec<Record>), VerifyError> {
    let c = head_commit.content.value();
    let head = VaultHead {
        counter: c.counter,
        commit_hash: commit_hash(head_commit),
    };
    if c.vault_id != state.vault_id {
        return Err(Untrusted::CommitFork.into());
    }
    if let Some(k) = &state.head {
        if head.counter == k.counter {
            return Err(if head.commit_hash == k.commit_hash {
                Untrusted::SnapshotUnexpected
            } else {
                Untrusted::CommitFork
            }
            .into());
        }
        if head.counter < k.counter {
            return Err(VerifyError::HeadBelow(head));
        }
    }
    let cutoff = match check_author(&state.vault_id, head_commit, authors, false) {
        Err(VerifyError::Untrusted(Untrusted::CommitAuthor | Untrusted::CommitAfterRevoke)) => {
            return Err(Untrusted::SnapshotAuthor.into());
        }
        other => other?.0,
    };
    // Pins below the new head can no longer be checked (the commits in
    // between are not delivered); the one at the head can.
    let mut pins: BTreeMap<u64, Hash32> = state
        .pins
        .iter()
        .filter(|(c, _)| **c >= head.counter)
        .map(|(c, h)| (*c, *h))
        .collect();
    apply_cutoff(&mut pins, cutoff, &head, Untrusted::SnapshotAuthor)?;
    pass_pin(&mut pins, &head)?;
    cutoff_reached(&pins, &head)?;
    let mut items = BTreeMap::new();
    let mut prev: Option<Id16> = None;
    for r in records {
        if r.vault_id != state.vault_id {
            return Err(Untrusted::RecordHashMismatch.into());
        }
        if prev.is_some_and(|p| r.item_id <= p) {
            return Err(Untrusted::StateRootMismatch.into());
        }
        prev = Some(r.item_id);
        items.insert(
            r.item_id,
            ItemState {
                revision: r.revision,
                record_hash: record_hash(r)?,
            },
        );
    }
    if state_root_of(&items)? != c.state_root {
        return Err(Untrusted::StateRootMismatch.into());
    }
    Ok((
        VaultState {
            vault_id: state.vault_id,
            head: Some(head),
            items,
            pins,
        },
        records.to_vec(),
    ))
}

/// 89 days in seconds (`spec/protocol.md` §6.7 item 1).
pub const SNAPSHOT_GRACE_SECS: u64 = 89 * 86_400;

/// Whether this client may load a snapshot after `SnapshotRequired`:
/// only if its last pull that reached the server head (`last_head_pull`, by
/// its own clock) is at least 89 days old or unknown (`spec/protocol.md`
/// §6.7 item 1). Re-check at every sync.
///
/// # Errors
/// [`Untrusted::SnapshotUnexpected`].
pub fn snapshot_allowed(last_head_pull: Option<u64>, now: u64) -> Result<(), Untrusted> {
    match last_head_pull {
        Some(t) if now.saturating_sub(t) < SNAPSHOT_GRACE_SECS => {
            Err(Untrusted::SnapshotUnexpected)
        }
        _ => Ok(()),
    }
}

/// Outcome of the ancestor check of a server head that is not above the
/// local head (`spec/protocol.md` §6.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ancestry {
    /// The server head is the local head.
    Same,
    /// The server head is an ancestor of the local head: re-upload the
    /// missing commits (`ServerBehind`).
    ServerBehind,
    /// The server head lies in the gap a snapshot load left; wait for a
    /// device that holds those commits (`Restoring`).
    Restoring,
}

/// The ancestor check of `spec/protocol.md` §6.9.
///
/// `local_commit_hash(c)` returns the hash of the verified commit this
/// client keeps at counter `c` (it keeps them 400 days). `snapshot_gap` is
/// `(k, H)` after a snapshot with head `H` was loaded over the known head
/// `k`: counters strictly between them cannot be checked.
///
/// # Errors
/// [`Untrusted::CommitFork`] for the local counter with another hash;
/// [`Untrusted::Rollback`] for a lower head that is not an ancestor or that
/// this client cannot check; [`Untrusted::CommitGap`] for a server head
/// above the local head (not a case for this check).
pub fn check_ancestor(
    local_head: &VaultHead,
    server_head: &VaultHead,
    local_commit_hash: impl Fn(u64) -> Option<Hash32>,
    snapshot_gap: Option<(u64, u64)>,
) -> Result<Ancestry, Untrusted> {
    let c = server_head.counter;
    if c > local_head.counter {
        return Err(Untrusted::CommitGap);
    }
    if c == local_head.counter {
        return if server_head.commit_hash == local_head.commit_hash {
            Ok(Ancestry::Same)
        } else {
            Err(Untrusted::CommitFork)
        };
    }
    if let Some((k, top)) = snapshot_gap
        && k < c
        && c < top
    {
        return Ok(Ancestry::Restoring);
    }
    match local_commit_hash(c) {
        Some(h) if h == server_head.commit_hash => Ok(Ancestry::ServerBehind),
        _ => Err(Untrusted::Rollback),
    }
}
