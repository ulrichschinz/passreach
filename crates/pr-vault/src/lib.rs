// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach vault: item model, item encryption, commits and merge
//! (work package C-04; `spec/protocol.md` §6–7, `docs/08` §4–5).
//!
//! | Part | Items | Spec |
//! |---|---|---|
//! | Item templates | [`templates`], [`Template::instantiate`] | `docs/07` §5, `templates/*.toml` |
//! | Records | [`seal_record`], [`open_record`], [`Keyring`] | §6.1 |
//! | Commits | [`build_commit`], [`VaultState`], [`record_hash`], [`commit_hash`] | §6.2–6.3 |
//! | Verification | [`verify_page`], [`verify_genesis`], [`verify_snapshot`], [`check_ancestor`], [`snapshot_allowed`], [`Authors`] | §6.4–6.9 |
//! | Rules handed off by `pr-format` | [`check_page_hashes`], [`check_push`] and its helpers | ADR 0521 |
//! | Merge | [`merge_items`], [`merge_content`], [`remember_passwords`] | §7.2 |
//! | Conflicts | [`conflict_parts`], [`resolve_conflict`] | §7.2 |
//! | Local replica | [`Replica`]: outbox, merge on pull, tombstones and purge, damaged items, mixed epochs | §6.1, §6.3, §6.4, §8.1 |
//! | Unsent changes on disk | [`OutboxEntry`], [`InFlight`] | ADR 0720 |
//!
//! Errors are typed and kept apart: a [`VerifyError`] with an [`Untrusted`]
//! sub-code means the server broke a rule (the vault becomes
//! `ServerUntrusted`); an [`OpenError::Damaged`] is an author error that
//! marks one item damaged while the chain continues (ADR 0620).
//!
//! Decisions: ADRs 0620–0627, 0731, 0802.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod commit;
mod conflict;
mod error;
mod merge;
mod outbox;
pub mod passkey;
mod raw;
mod record;
mod replica;
mod state;
mod template;
mod verify;

pub use commit::{Author, BuiltCommit, Changes, build_commit};
pub use conflict::{ConflictPart, ConflictTarget, ResolveError, conflict_parts, resolve_conflict};
pub use error::{BuildError, Damage, MergeError, OpenError, Untrusted, VerifyError};
pub use merge::{
    ContentSide, Merged, MergedContent, Side, merge_content, merge_items, remember_passwords,
};
pub use outbox::{InFlight, OutboxEntry};
pub use record::{Keyring, RecordContent, RecordMeta, VaultKeys, open_record, seal_record};
pub use replica::{
    ItemStatus, LocalItem, PURGE_AFTER_SECS, PullReport, Replica, ReplicaError, RescuedItem, Undo,
};
pub use state::{ItemState, VaultState, commit_hash, record_hash};
pub use template::{Language, Template, TemplateField, Text, new_field_id, template, templates};
pub use verify::{
    Ancestry, AuthorError, AuthorKey, AuthorTable, Authors, CommitInfo, Cutoff, PageOutcome,
    SNAPSHOT_GRACE_SECS, SnapshotPages, check_ancestor, check_create_account, check_create_vault,
    check_page_hashes, check_push, check_vault_genesis, snapshot_allowed, verify_genesis,
    verify_page, verify_snapshot,
};
