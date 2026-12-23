// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Records, commits and the attachment AAD (`spec/cddl/20-vault.cddl`,
//! `protocol.md` §6).

use crate::account::strictly_ascending;
use crate::cbor::{Reader, Writer};
use crate::codec::{List, Nullable, Schema, Signed, U32, UintIn};
use crate::common::{ChainSeqAny, Hash32, Id16, Revision, SealedBody, SealedKey};
use crate::error::{DecodeError, Rule};
use crate::limits::{MAX_OPS, MAX_VAULT_ITEMS, MIN_BODY_CT};
use alloc::vec::Vec;

/// `record-kind = 0 / 1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    /// 0: an item revision.
    Item,
    /// 1: a tombstone.
    Tombstone,
}

impl Schema for RecordKind {
    const MAX: usize = 1;
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.uint()? {
            0 => Ok(Self::Item),
            1 => Ok(Self::Tombstone),
            _ => Err(DecodeError::InvalidValue),
        }
    }
    fn write(&self, w: &mut Writer) {
        w.uint(match self {
            Self::Item => 0,
            Self::Tombstone => 1,
        });
    }
}

closed_array! {
    /// AAD of a record's wrapped item key.
    pub struct RecordKeyAad: "record-key" {
        /// Vault.
        pub vault_id: Id16,
        /// Item.
        pub item_id: Id16,
        /// Revision, ≥ 1.
        pub revision: u64 as Revision,
        /// Item or tombstone.
        pub kind: RecordKind,
        /// Vault epoch.
        pub epoch: u32 as U32,
    }
}

closed_array! {
    /// AAD of a record's sealed body.
    pub struct RecordBodyAad: "record-body" {
        /// Vault.
        pub vault_id: Id16,
        /// Item.
        pub item_id: Id16,
        /// Revision, ≥ 1.
        pub revision: u64 as Revision,
        /// Item or tombstone.
        pub kind: RecordKind,
        /// Vault epoch.
        pub epoch: u32 as U32,
    }
}

closed_array! {
    /// One revision of one item (`protocol.md` §6.1).
    ///
    /// `H(Record)` in a commit is computed over the received bytes, which
    /// decoding has proven canonical, so `encode()` reproduces them.
    pub struct Record: "record" {
        /// Vault.
        pub vault_id: Id16,
        /// Item.
        pub item_id: Id16,
        /// Revision, ≥ 1.
        pub revision: u64 as Revision,
        /// The revision this one is based on (`< revision`), or none.
        pub base_revision: Option<u64> as Nullable<Revision>,
        /// Item or tombstone.
        pub kind: RecordKind,
        /// Vault epoch of the item key.
        pub epoch: u32 as U32,
        /// `aead_seal(VK[epoch], aad = RecordKeyAad, item_key)`.
        pub wrapped_item_key: SealedKey,
        /// `aead_seal(item_key, aad = RecordBodyAad, pad(ItemBody))`.
        pub sealed_body: SealedBody,
    }
    check check_record;
}

/// `protocol.md` §3.7: 512, 1024, … 16 KiB, then multiples of 16 KiB.
const fn is_padding_step(n: usize) -> bool {
    (n >= 512 && n <= 16_384 && n.is_power_of_two()) || (n > 16_384 && n.is_multiple_of(16_384))
}

/// `record-base-below-revision`, `record-padding-step`, `record-tombstone-empty`.
fn check_record(r: &Record) -> Result<(), DecodeError> {
    if r.base_revision.is_some_and(|b| b >= r.revision) {
        return Err(DecodeError::Rule(Rule::RecordBaseBelowRevision));
    }
    let ct = r.sealed_body.ct.len();
    if !is_padding_step(ct.saturating_sub(16)) {
        return Err(DecodeError::Rule(Rule::RecordPaddingStep));
    }
    if r.kind == RecordKind::Tombstone && ct != MIN_BODY_CT {
        return Err(DecodeError::Rule(Rule::RecordTombstoneEmpty));
    }
    Ok(())
}

closed_array! {
    /// One entry of `Commit.ops` and of `StateList`.
    pub struct CommitOp {
        /// Item.
        pub item_id: Id16,
        /// Revision, ≥ 1.
        pub revision: u64 as Revision,
        /// `H(Record)`.
        pub record_hash: Hash32,
    }
}

closed_array! {
    /// A vault commit (`protocol.md` §6.2). Its signature lives beside the
    /// embedded bytes in [`SignedCommit`].
    pub struct Commit: "commit" {
        /// Vault.
        pub vault_id: Id16,
        /// Counter; 0 for the genesis commit.
        pub counter: u64,
        /// Hash of the parent commit's embedded bytes; zero iff `counter` is 0.
        pub parent_hash: Hash32,
        /// Vault epoch.
        pub epoch: u32 as U32,
        /// Author account.
        pub author_account_id: Id16,
        /// Author device.
        pub author_device_id: Id16,
        /// Chain sequence at which the author device is checked.
        pub author_chain_seq: u64 as ChainSeqAny,
        /// Changed items, sorted by `item_id`, unique, ≤ 500.
        pub ops: Vec<CommitOp> as List<CommitOp, 0, MAX_OPS>,
        /// Purged tombstones, sorted, unique, disjoint from `ops`, ≤ 500.
        pub purged: Vec<Id16> as List<Id16, 0, MAX_OPS>,
        /// `H(enc(StateList))` after the commit.
        pub state_root: Hash32,
        /// Time (informational; drives the 180-day purge).
        pub time: u64,
    }
    check check_commit;
}

/// `commit-ops-sorted-unique`, `commit-purged-sorted-unique`,
/// `commit-purged-disjoint`, `commit-parent-hash`.
fn check_commit(c: &Commit) -> Result<(), DecodeError> {
    if !strictly_ascending(c.ops.iter().map(|o| o.item_id)) {
        return Err(DecodeError::Rule(Rule::CommitOpsSortedUnique));
    }
    if !strictly_ascending(c.purged.iter()) {
        return Err(DecodeError::Rule(Rule::CommitPurgedSortedUnique));
    }
    if c.purged
        .iter()
        .any(|p| c.ops.binary_search_by(|o| o.item_id.cmp(p)).is_ok())
    {
        return Err(DecodeError::Rule(Rule::CommitPurgedDisjoint));
    }
    if (c.counter == 0) != (c.parent_hash == [0; 32]) {
        return Err(DecodeError::Rule(Rule::CommitParentHash));
    }
    Ok(())
}

/// `SignedCommit = [#6.24(bstr .cbor Commit), signature]`, signed by the
/// author's `DK_sig` with label `passreach/v1/commit`.
pub type SignedCommit = Signed<Commit>;

/// `StateList = [* CommitOp]`: every item of a vault after a commit, sorted
/// by `item_id`, unique; `state_root = H(enc(StateList))`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateList(pub Vec<CommitOp>);

impl Schema for StateList {
    /// At most 100 000 entries, the item limit per vault of `protocol.md`
    /// §2.4 (SCR-08, ADR 0522).
    const MAX: usize = crate::codec::repeated(MAX_VAULT_ITEMS, <CommitOp as Schema>::MAX);
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        // The item limit is a size limit of `protocol.md` §2.4, not a CDDL
        // count, so a longer list is `TooLarge` (the server's `413
        // TooLarge` for a commit beyond it), checked before any element.
        let n = r.array()?;
        if n > MAX_VAULT_ITEMS as u64 {
            return Err(DecodeError::TooLarge);
        }
        let mut ops = Vec::with_capacity(crate::codec::prealloc(n));
        for _ in 0..n {
            ops.push(CommitOp::read(r)?);
        }
        if strictly_ascending(ops.iter().map(|o| o.item_id)) {
            Ok(Self(ops))
        } else {
            Err(DecodeError::Rule(Rule::StateListSortedUnique))
        }
    }
    fn write(&self, w: &mut Writer) {
        self.0.write(w);
    }
}

closed_array! {
    /// AAD of one attachment chunk (reserved, not part of the G0 freeze).
    pub struct AttachmentChunkAad: "attachment-chunk" {
        /// Blob.
        pub blob_id: Id16,
        /// 0-based chunk number, ≤ 1600.
        pub index: u64 as UintIn<0, 1600>,
        /// `true` only for the last chunk.
        pub last: bool,
    }
}

/// The counter of a vault genesis bundle's commit must be 0
/// (`vault-genesis-counter-zero`).
pub(crate) fn check_genesis_commit(c: &SignedCommit) -> Result<(), DecodeError> {
    if c.content.value().counter == 0 {
        Ok(())
    } else {
        Err(DecodeError::Rule(Rule::VaultGenesisCounterZero))
    }
}

/// `snapshot-records-sorted`: records sorted by `item_id`, unique.
pub(crate) fn check_records_sorted(records: &[Record]) -> Result<(), DecodeError> {
    if strictly_ascending(records.iter().map(|r| r.item_id)) {
        Ok(())
    } else {
        Err(DecodeError::Rule(Rule::SnapshotRecordsSorted))
    }
}

/// The part of `push-records-match-ops` that needs no hash: the records name
/// exactly the items and revisions of the ops, and every record belongs to
/// the commit's vault. That each record hashes to its op's `record_hash` is
/// `pr-vault`'s (ADR 0521, `tools/vectors/handed-off-rules.json`).
pub(crate) fn check_records_match_ops(
    commit: &SignedCommit,
    records: &[Record],
) -> Result<(), DecodeError> {
    let c = commit.content.value();
    // `ops` is sorted by `item_id` and unique (`commit-ops-sorted-unique`).
    let mut got: Vec<(Id16, u64)> = records.iter().map(|r| (r.item_id, r.revision)).collect();
    got.sort_unstable();
    let same = got.len() == c.ops.len()
        && got
            .iter()
            .zip(&c.ops)
            .all(|(g, o)| *g == (o.item_id, o.revision));
    if same && records.iter().all(|r| r.vault_id == c.vault_id) {
        Ok(())
    } else {
        Err(DecodeError::Rule(Rule::PushRecordsMatchOps))
    }
}

/// The parts of `commits-consecutive`, `commits-head-hash` and
/// `commits-records-match`, and all of `commits-records-complete`, that a
/// page of commits decides without hashing (ADR 0521). The `parent_hash`
/// links, the head hash and the `record_hash` comparison are `pr-vault`'s.
pub(crate) fn check_commit_page(
    commits: &[SignedCommit],
    records: &[Record],
    head: &crate::common::VaultHead,
) -> Result<(), DecodeError> {
    let rule = |r| Err(DecodeError::Rule(r));
    for pair in commits.windows(2) {
        let [a, b] = pair else { continue };
        if Some(b.content.value().counter) != a.content.value().counter.checked_add(1) {
            return rule(Rule::CommitsConsecutive);
        }
    }
    if let Some(last) = commits.last()
        && head.counter < last.content.value().counter
    {
        return rule(Rule::CommitsHeadHash);
    }
    // Every (item, revision) of an op, and the latest op of each item that
    // is not purged later in the page. At most 500 × 500 ops.
    let mut ops: Vec<(Id16, u64)> = Vec::new();
    let mut latest: alloc::collections::BTreeMap<Id16, u64> = alloc::collections::BTreeMap::new();
    for sc in commits {
        let c = sc.content.value();
        for o in &c.ops {
            ops.push((o.item_id, o.revision));
            latest.insert(o.item_id, o.revision);
        }
        for p in &c.purged {
            latest.remove(p);
        }
    }
    ops.sort_unstable();
    let mut got: Vec<(Id16, u64)> = Vec::with_capacity(records.len());
    for r in records {
        let key = (r.item_id, r.revision);
        if ops.binary_search(&key).is_err() {
            return rule(Rule::CommitsRecordsMatch);
        }
        got.push(key);
    }
    got.sort_unstable();
    if latest
        .iter()
        .any(|(item, rev)| got.binary_search(&(*item, *rev)).is_err())
    {
        return rule(Rule::CommitsRecordsComplete);
    }
    Ok(())
}
