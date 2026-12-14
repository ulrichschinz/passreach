// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Building and signing commits (`spec/protocol.md` §6.2–6.3).

use alloc::vec::Vec;
use pr_crypto::{SigningKey, labels};
use pr_format::limits::{MAX_COMMIT_BYTES, MAX_OPS};
use pr_format::{
    Commit, CommitOp, Embedded, Id16, Record, Signature, Signed, SignedCommit, VaultHead, Wire,
};

use crate::error::BuildError;
use crate::state::{VaultState, commit_hash, record_hash};

/// The signing device and its position in its account chain.
pub struct Author<'a> {
    /// Author account.
    pub account_id: Id16,
    /// Author device.
    pub device_id: Id16,
    /// The author's chain head seq when signing (`author_chain_seq`).
    pub chain_seq: u64,
    /// The device's `DK_sig`.
    pub key: &'a SigningKey,
}

/// A signed commit with its records and the state after it.
#[derive(Clone, Debug)]
pub struct BuiltCommit {
    /// The signed commit.
    pub commit: SignedCommit,
    /// Its records, sorted by `item_id` (the order of `ops`).
    pub records: Vec<Record>,
    /// The vault state after the commit, with the commit as head.
    pub state: VaultState,
}

impl BuiltCommit {
    /// The new head `[counter, commit_hash]`.
    #[must_use]
    pub fn head(&self) -> VaultHead {
        VaultHead {
            counter: self.commit.content.value().counter,
            commit_hash: commit_hash(&self.commit),
        }
    }
}

/// What one commit changes.
pub struct Changes<'a> {
    /// New records (one per item), sealed with [`seal_record`](crate::seal_record).
    pub records: Vec<Record>,
    /// Tombstones to purge (`spec/protocol.md` §6.1).
    pub purged: Vec<Id16>,
    /// Vault epoch the commit is made in.
    pub epoch: u32,
    /// Commit time, seconds since 1970 (informational; drives the 180-day purge).
    pub time: u64,
    /// The signer.
    pub author: &'a Author<'a>,
}

/// Build and sign the next commit on `state` (the genesis commit if the
/// state has no head).
///
/// # Errors
/// [`BuildError::InvalidChange`] for a record of another vault or two
/// records of one item; [`BuildError::Revision`] if a record does not raise
/// its item's revision; [`BuildError::InvalidPurge`] for a purge of an item
/// not in the state or also changed; [`BuildError::CommitTooLarge`] above 500
/// records or 8 MiB including records; [`BuildError::PinAhead`] if a cut-off
/// pin lies at or above the next counter; [`BuildError::Crypto`] if signing
/// fails; [`BuildError::Encode`].
pub fn build_commit(state: &VaultState, changes: Changes<'_>) -> Result<BuiltCommit, BuildError> {
    let Changes {
        mut records,
        mut purged,
        epoch,
        time,
        author,
    } = changes;
    if records.len() > MAX_OPS || purged.len() > MAX_OPS {
        return Err(BuildError::CommitTooLarge);
    }
    records.sort_by_key(|r| r.item_id);
    purged.sort_unstable();
    if records
        .windows(2)
        .any(|p| matches!(p, [a, b] if a.item_id == b.item_id))
        || records.iter().any(|r| r.vault_id != state.vault_id)
    {
        return Err(BuildError::InvalidChange);
    }
    if purged.windows(2).any(|p| matches!(p, [a, b] if a == b))
        || purged.iter().any(|p| {
            !state.items.contains_key(p) || records.binary_search_by(|r| r.item_id.cmp(p)).is_ok()
        })
    {
        return Err(BuildError::InvalidPurge);
    }
    let mut ops = Vec::with_capacity(records.len());
    let mut size = 0usize;
    for r in &records {
        if state
            .items
            .get(&r.item_id)
            .is_some_and(|cur| r.revision <= cur.revision)
        {
            return Err(BuildError::Revision);
        }
        let bytes = r.encode()?;
        size = size.saturating_add(bytes.len());
        ops.push(CommitOp {
            item_id: r.item_id,
            revision: r.revision,
            record_hash: record_hash(r).map_err(|_| BuildError::Encode)?,
        });
    }
    let (counter, parent_hash) = match &state.head {
        None => (0, [0; 32]),
        Some(h) => (
            h.counter.checked_add(1).ok_or(BuildError::Revision)?,
            h.commit_hash,
        ),
    };
    // A pin at or above `counter` fixes the commit there (and so its
    // ancestors): a new commit can never be it, so building would complete a
    // fork of the chain the account chain recorded (ADR 0627).
    if state.pins.range(counter + 1..).next().is_some() {
        return Err(BuildError::PinAhead);
    }
    let mut next = state.clone();
    // Revisions were checked above; the placeholder head is replaced below.
    next.apply(
        &ops,
        &purged,
        VaultHead {
            counter,
            commit_hash: [0; 32],
        },
    )
    .map_err(|_| BuildError::Revision)?;
    let commit = Commit {
        vault_id: state.vault_id,
        counter,
        parent_hash,
        epoch,
        author_account_id: author.account_id,
        author_device_id: author.device_id,
        author_chain_seq: author.chain_seq,
        ops,
        purged,
        state_root: next.state_root().map_err(|_| BuildError::Encode)?,
        time,
    };
    let content = Embedded::new(commit)?;
    let signature = pr_crypto::sign(author.key, labels::COMMIT, content.raw())?;
    let signed: SignedCommit = Signed {
        content,
        signature: Signature(signature),
    };
    size = size.saturating_add(signed.encode()?.len());
    if size > MAX_COMMIT_BYTES {
        return Err(BuildError::CommitTooLarge);
    }
    next.head = Some(VaultHead {
        counter,
        commit_hash: commit_hash(&signed),
    });
    Ok(BuiltCommit {
        commit: signed,
        records,
        state: next,
    })
}
