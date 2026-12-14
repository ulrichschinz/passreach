// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Hashes of records and commits, and the verified chain state of a vault
//! (`spec/protocol.md` §6.1–6.2).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use pr_crypto::h;
use pr_format::{CommitOp, Hash32, Id16, Record, SignedCommit, StateList, VaultHead, Wire};

use crate::error::VerifyError;

/// `H(enc(Record))`: the `record_hash` of the record's op.
///
/// A decoded [`Record`] re-encodes to exactly the bytes it was decoded from
/// (`pr-format` decodes only canonical input), so this is the hash of the
/// received bytes.
///
/// # Errors
/// [`VerifyError::Encode`] if the value cannot be encoded (never for a
/// decoded record).
pub fn record_hash(record: &Record) -> Result<Hash32, VerifyError> {
    record
        .encode()
        .map(|b| h(&b))
        .map_err(|_| VerifyError::Encode)
}

/// `commit_hash = H(embedded commit bytes)`, never over the signature
/// (`spec/protocol.md` §2.6).
#[must_use]
pub fn commit_hash(commit: &SignedCommit) -> Hash32 {
    h(commit.hash_input())
}

/// Revision and record hash of one item in the vault state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ItemState {
    /// Current revision.
    pub revision: u64,
    /// `H(Record)` of the current revision.
    pub record_hash: Hash32,
}

/// The verified state of one vault: head, `[item_id, revision, H(Record)]`
/// of every item, and pending cut-off checks.
///
/// Only verification ([`verify_page`](crate::verify_page),
/// [`verify_snapshot`](crate::verify_snapshot),
/// [`verify_genesis`](crate::verify_genesis)) and the commit builder produce
/// new states, so a `VaultState` always describes a verified chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultState {
    pub(crate) vault_id: Id16,
    pub(crate) head: Option<VaultHead>,
    pub(crate) items: BTreeMap<Id16, ItemState>,
    /// Counter → hash the commit at that counter must have: the cut-off
    /// head of a revoked device whose earlier commit was accepted while the
    /// chain had not reached the cut-off yet (ADR 0621).
    pub(crate) pins: BTreeMap<u64, Hash32>,
}

impl VaultState {
    /// The state of a vault before its genesis commit: no head, no items.
    #[must_use]
    pub const fn empty(vault_id: Id16) -> Self {
        Self {
            vault_id,
            head: None,
            items: BTreeMap::new(),
            pins: BTreeMap::new(),
        }
    }

    /// The vault.
    #[must_use]
    pub const fn vault_id(&self) -> &Id16 {
        &self.vault_id
    }

    /// The verified head, `None` before the genesis commit.
    #[must_use]
    pub const fn head(&self) -> Option<&VaultHead> {
        self.head.as_ref()
    }

    /// Every item of the vault.
    #[must_use]
    pub const fn items(&self) -> &BTreeMap<Id16, ItemState> {
        &self.items
    }

    /// One item.
    #[must_use]
    pub fn item(&self, item_id: &Id16) -> Option<&ItemState> {
        self.items.get(item_id)
    }

    /// Outstanding cut-off checks: counter → required commit hash.
    #[must_use]
    pub const fn pins(&self) -> &BTreeMap<u64, Hash32> {
        &self.pins
    }

    /// `state_root = H(enc(StateList))` over the current items.
    ///
    /// # Errors
    /// [`VerifyError::Encode`] (never for a state built by this crate).
    pub fn state_root(&self) -> Result<Hash32, VerifyError> {
        state_root_of(&self.items)
    }

    /// Restore a state from storage: the caller vouches that `head`, `items`
    /// and `pins` were produced by verification and stored unchanged
    /// (`pr-store`, C-05). Anything else breaks the verification guarantees.
    #[must_use]
    pub fn from_stored(
        vault_id: Id16,
        head: Option<VaultHead>,
        items: BTreeMap<Id16, ItemState>,
        pins: BTreeMap<u64, Hash32>,
    ) -> Self {
        Self {
            vault_id,
            head,
            items,
            pins,
        }
    }

    /// Apply the ops and purges of one commit (already checked) and set the
    /// head. Errors with [`crate::Untrusted::CommitRevision`] if an op does
    /// not raise an item's revision.
    pub(crate) fn apply(
        &mut self,
        ops: &[CommitOp],
        purged: &[Id16],
        head: VaultHead,
    ) -> Result<(), crate::Untrusted> {
        for op in ops {
            if self
                .items
                .get(&op.item_id)
                .is_some_and(|cur| op.revision <= cur.revision)
            {
                return Err(crate::Untrusted::CommitRevision);
            }
        }
        for op in ops {
            self.items.insert(
                op.item_id,
                ItemState {
                    revision: op.revision,
                    record_hash: op.record_hash,
                },
            );
        }
        for p in purged {
            self.items.remove(p);
        }
        self.head = Some(head);
        Ok(())
    }
}

/// `H(enc(StateList))` over `items` (sorted by `item_id` by construction).
pub(crate) fn state_root_of(items: &BTreeMap<Id16, ItemState>) -> Result<Hash32, VerifyError> {
    let list = StateList(
        items
            .iter()
            .map(|(id, s)| CommitOp {
                item_id: *id,
                revision: s.revision,
                record_hash: s.record_hash,
            })
            .collect::<Vec<_>>(),
    );
    list.encode()
        .map(|b| h(&b))
        .map_err(|_| VerifyError::Encode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_state_root_is_hash_of_empty_array() {
        let s = VaultState::empty([1; 16]);
        assert_eq!(s.state_root().unwrap(), h(&[0x80]));
        assert_eq!(s.vault_id(), &[1; 16]);
        assert!(s.head().is_none() && s.items().is_empty() && s.pins().is_empty());
    }

    #[test]
    fn apply_raises_revisions_and_purges() {
        let mut s = VaultState::empty([1; 16]);
        let head = VaultHead {
            counter: 0,
            commit_hash: [0; 32],
        };
        let op = |id: u8, rev| CommitOp {
            item_id: [id; 16],
            revision: rev,
            record_hash: [id; 32],
        };
        s.apply(&[op(1, 1), op(2, 5)], &[], head.clone()).unwrap();
        assert_eq!(s.item(&[2; 16]).unwrap().revision, 5);
        assert_eq!(
            s.apply(&[op(2, 5)], &[], head.clone()),
            Err(crate::Untrusted::CommitRevision)
        );
        s.apply(&[op(2, 6)], &[[1; 16]], head.clone()).unwrap();
        assert!(s.item(&[1; 16]).is_none());
        let restored = VaultState::from_stored(
            [1; 16],
            s.head().cloned(),
            s.items().clone(),
            BTreeMap::new(),
        );
        assert_eq!(restored, s);
    }
}
