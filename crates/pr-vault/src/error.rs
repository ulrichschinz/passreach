// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Error types (ADR 0620).
//!
//! Three kinds are kept apart, as `spec/protocol.md` §6.4 requires:
//! - [`VerifyError`]: what the server delivered does not verify. Its
//!   [`Untrusted`] sub-codes put the vault into `ServerUntrusted`
//!   (`spec/errors.md` §2); the other variants ask the caller to load the
//!   account chain, run the ancestor check or restart a snapshot.
//! - [`OpenError`]: a record of a validly signed commit does not open or
//!   holds no valid body. That is an **author** error: only the item is
//!   marked damaged, the chain continues.
//! - [`BuildError`]: this device cannot build what it was asked to.
//!
//! No variant carries item content or key material.

use core::fmt;
use pr_format::{Id16, VaultHead};

/// Sub-codes of the client state `ServerUntrusted` that vault verification
/// raises (`spec/errors.md` §2). [`Untrusted::code`] is the stable text shown
/// to the user and in diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Untrusted {
    /// A commit does not continue the local head without a gap (counter),
    /// or an empty page claims a head above the local head.
    CommitGap,
    /// A commit's `parent_hash` is not the hash of its predecessor, a commit
    /// belongs to another vault, or the server head has the local head's
    /// counter with another hash.
    CommitFork,
    /// A commit signature does not verify under the author's `DK_sig`.
    CommitSignature,
    /// The author device is unknown at `author_chain_seq`, or its account
    /// may not write this vault.
    CommitAuthor,
    /// The author device was not active at `author_chain_seq`, or the commit
    /// lies beyond the cut-off recorded when the device was revoked or left
    /// out of a rotation.
    CommitAfterRevoke,
    /// A delivered record does not hash to its op's `record_hash`, or is a
    /// record of another vault.
    RecordHashMismatch,
    /// The record of an item's latest op in a page is missing.
    RecordMissing,
    /// The `state_root` computed after applying a commit (or over a
    /// snapshot) differs from the signed one.
    StateRootMismatch,
    /// The server head lies below the local head and is not its ancestor.
    Rollback,
    /// An op does not raise the revision of an item in the state.
    CommitRevision,
    /// The head hash does not match the last delivered commit.
    HeadHash,
    /// The head commit of a snapshot fails the author checks.
    SnapshotAuthor,
    /// `SnapshotRequired` within 89 days of the last pull that reached the
    /// head, or a snapshot whose head equals the known head.
    SnapshotUnexpected,
}

impl Untrusted {
    /// The sub-code as written in `spec/errors.md` §2.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CommitGap => "CommitGap",
            Self::CommitFork => "CommitFork",
            Self::CommitSignature => "CommitSignature",
            Self::CommitAuthor => "CommitAuthor",
            Self::CommitAfterRevoke => "CommitAfterRevoke",
            Self::RecordHashMismatch => "RecordHashMismatch",
            Self::RecordMissing => "RecordMissing",
            Self::StateRootMismatch => "StateRootMismatch",
            Self::Rollback => "Rollback",
            Self::CommitRevision => "CommitRevision",
            Self::HeadHash => "HeadHash",
            Self::SnapshotAuthor => "SnapshotAuthor",
            Self::SnapshotUnexpected => "SnapshotUnexpected",
        }
    }

    /// Every sub-code, for tests and diagnostics.
    pub const ALL: [Self; 13] = [
        Self::CommitGap,
        Self::CommitFork,
        Self::CommitSignature,
        Self::CommitAuthor,
        Self::CommitAfterRevoke,
        Self::RecordHashMismatch,
        Self::RecordMissing,
        Self::StateRootMismatch,
        Self::Rollback,
        Self::CommitRevision,
        Self::HeadHash,
        Self::SnapshotAuthor,
        Self::SnapshotUnexpected,
    ];
}

impl fmt::Display for Untrusted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Verifying commits, pages, snapshots or pushes failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// The server broke a rule: the vault goes to `ServerUntrusted` with
    /// this sub-code. Nothing of the input was taken over.
    Untrusted(Untrusted),
    /// The locally verified account chain of `account_id` does not reach
    /// `seq` yet. Load the chain and verify again; not a server fault.
    ChainBehind {
        /// Author account.
        account_id: Id16,
        /// The `author_chain_seq` that must be verified first.
        seq: u64,
    },
    /// The server head lies below the local head. Run the ancestor check
    /// ([`check_ancestor`](crate::check_ancestor), `spec/protocol.md` §6.9).
    HeadBelow(VaultHead),
    /// The page or snapshot ends at the server head, but the verified
    /// account chain recorded this vault at a higher head (the cut-off of a
    /// revoked device, ADR 0621): the server is behind or was rolled back.
    /// Nothing was taken over. The vault waits in `Restoring` until the
    /// server delivers this head (a device that holds the commits re-uploads
    /// them, `spec/protocol.md` §6.9); no commit can be built meanwhile
    /// (ADR 0627).
    CutoffAhead(VaultHead),
    /// The head commit changed between snapshot pages: start the snapshot
    /// again (at most 5 times in a row, `spec/protocol.md` §6.7).
    SnapshotMoved,
    /// A value could not be encoded. Never happens for decoded input; kept
    /// so that hashing has no panic path.
    Encode,
}

impl From<Untrusted> for VerifyError {
    fn from(u: Untrusted) -> Self {
        Self::Untrusted(u)
    }
}

impl VerifyError {
    /// The `ServerUntrusted` sub-code, if this error is one.
    #[must_use]
    pub const fn untrusted(&self) -> Option<Untrusted> {
        match self {
            Self::Untrusted(u) => Some(*u),
            _ => None,
        }
    }

    /// Stable text for diagnostics and vectors: the sub-code, or the
    /// variant name.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Untrusted(u) => u.code(),
            Self::ChainBehind { .. } => "ChainBehind",
            Self::HeadBelow(_) => "HeadBelow",
            Self::CutoffAhead(_) => "CutoffAhead",
            Self::SnapshotMoved => "SnapshotMoved",
            Self::Encode => "Encode",
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Untrusted(u) => write!(f, "server not trustworthy: {u}"),
            Self::ChainBehind { seq, .. } => {
                write!(f, "account chain must be verified up to seq {seq} first")
            }
            Self::HeadBelow(h) => write!(f, "server head {} is below the local head", h.counter),
            Self::CutoffAhead(h) => write!(
                f,
                "server head is below the vault head {} recorded in the account chain",
                h.counter
            ),
            Self::SnapshotMoved => f.write_str("the vault head moved during the snapshot"),
            Self::Encode => f.write_str("value cannot be encoded"),
        }
    }
}

impl core::error::Error for VerifyError {}

/// Why a record of a validly signed commit is damaged (an author error).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Damage {
    /// The wrapped item key does not open under `VK[epoch]`.
    ItemKey,
    /// The body does not open under the item key.
    Body,
    /// The opened body is not correctly padded.
    Padding,
    /// The plaintext is not a valid `ItemBody`.
    Content,
    /// The record is under an epoch its author's account did not have yet
    /// when it was written (ADR 0802).
    Epoch,
}

/// A record could not be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OpenError {
    /// `VK[epoch]` is not known to this device (yet): not an error of
    /// anyone; the item opens once the key arrives (`spec/protocol.md` §8).
    MissingKey {
        /// Vault epoch of the record.
        epoch: u32,
    },
    /// The author wrote something that does not open (`spec/protocol.md`
    /// §6.4: "damaged (by device X)").
    Damaged(Damage),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey { epoch } => write!(f, "vault key of epoch {epoch} is not available"),
            Self::Damaged(d) => write!(f, "record is damaged ({d:?})"),
        }
    }
}

impl core::error::Error for OpenError {}

/// Building a record or a commit failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BuildError {
    /// The encoded item body is larger than 256 KiB (`spec/protocol.md` §2.4).
    ItemTooLarge,
    /// More than 500 records, or more than 8 MiB with records, in one commit.
    CommitTooLarge,
    /// A record belongs to another vault, or two records name one item.
    InvalidChange,
    /// A record does not raise its item's revision, or names a base revision
    /// that is not below its revision.
    Revision,
    /// A purged item is not in the state, or is also changed.
    InvalidPurge,
    /// The vault key of the requested epoch is not available.
    MissingKey,
    /// The state holds a cut-off pin at or above the next counter: the
    /// commit at that counter is fixed by the account chain, so any commit
    /// built here would fork it (ADR 0627). Pull until the pin is passed.
    PinAhead,
    /// The replica's records do not match its verified state (they were
    /// not taken over from verification): nothing is built (ADR 0627).
    StateMismatch,
    /// The cryptographic library refused (random source, signing).
    Crypto(pr_crypto::Error),
    /// A value could not be encoded.
    Encode,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ItemTooLarge => f.write_str("item is larger than 256 KiB"),
            Self::CommitTooLarge => f.write_str("commit exceeds 500 records or 8 MiB"),
            Self::InvalidChange => f.write_str("invalid change set"),
            Self::Revision => f.write_str("revision does not increase"),
            Self::InvalidPurge => f.write_str("invalid purge"),
            Self::MissingKey => f.write_str("vault key not available"),
            Self::PinAhead => f.write_str("a revocation cut-off fixes the next commit"),
            Self::StateMismatch => f.write_str("local records do not match the verified state"),
            Self::Crypto(e) => write!(f, "cryptography failed: {e}"),
            Self::Encode => f.write_str("value cannot be encoded"),
        }
    }
}

impl core::error::Error for BuildError {}

impl From<pr_crypto::Error> for BuildError {
    fn from(e: pr_crypto::Error) -> Self {
        Self::Crypto(e)
    }
}

impl From<pr_format::EncodeError> for BuildError {
    fn from(_: pr_format::EncodeError) -> Self {
        Self::Encode
    }
}

/// The merge could not produce a valid body. Only reachable if an input
/// body does not re-encode (it was not produced by `pr-format`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeError;

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("items cannot be merged")
    }
}

impl core::error::Error for MergeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;

    #[test]
    fn codes_are_distinct_and_from_the_spec() {
        let spec = include_str!("../../../spec/errors.md");
        let codes: BTreeSet<_> = Untrusted::ALL.iter().map(|u| u.code()).collect();
        assert_eq!(codes.len(), Untrusted::ALL.len());
        for c in codes {
            assert!(
                spec.contains(&alloc::format!("`{c}`")),
                "{c} not in spec/errors.md"
            );
        }
    }

    #[test]
    fn displays_name_no_content() {
        let e = VerifyError::from(Untrusted::CommitFork);
        assert_eq!(e.untrusted(), Some(Untrusted::CommitFork));
        assert_eq!(e.code(), "CommitFork");
        assert!(e.to_string().contains("CommitFork"));
        let others = [
            VerifyError::ChainBehind {
                account_id: [0; 16],
                seq: 3,
            },
            VerifyError::HeadBelow(VaultHead {
                counter: 2,
                commit_hash: [0; 32],
            }),
            VerifyError::CutoffAhead(VaultHead {
                counter: 5,
                commit_hash: [0; 32],
            }),
            VerifyError::SnapshotMoved,
            VerifyError::Encode,
        ];
        for e in others {
            assert_eq!(e.untrusted(), None);
            assert!(!e.to_string().is_empty());
            assert!(!e.code().is_empty());
        }
        assert!(OpenError::MissingKey { epoch: 4 }.to_string().contains('4'));
        assert!(!OpenError::Damaged(Damage::Body).to_string().is_empty());
        for b in [
            BuildError::ItemTooLarge,
            BuildError::CommitTooLarge,
            BuildError::InvalidChange,
            BuildError::Revision,
            BuildError::InvalidPurge,
            BuildError::MissingKey,
            BuildError::PinAhead,
            BuildError::StateMismatch,
            BuildError::Crypto(pr_crypto::Error::Rng),
            BuildError::Encode,
        ] {
            assert!(!b.to_string().is_empty());
        }
        assert!(!MergeError.to_string().is_empty());
        assert_eq!(
            BuildError::from(pr_format::EncodeError::NotCanonical),
            BuildError::Encode
        );
    }
}
