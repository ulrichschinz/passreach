// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Sealing and opening records (`spec/protocol.md` §6.1).
//!
//! ```text
//! wrapped_item_key = aead_seal(VK[epoch], aad = enc(RecordKeyAad),  item_key)
//! sealed_body      = aead_seal(item_key,  aad = enc(RecordBodyAad), pad(enc(ItemBody)))
//! ```
//! The item key is fresh for every revision. Records of several vault
//! epochs may coexist during a key rotation (§8.1 step 2); [`Keyring`]
//! holds one key per epoch.

use alloc::collections::BTreeMap;
use pr_crypto::{SymmetricKey, aead_open_bounded, aead_seal_bounded, pad, unpad};
use pr_format::{
    Hash32, Id16, ItemBody, Record, RecordBodyAad, RecordKeyAad, RecordKind, SealedBody, SealedKey,
    Wire,
};

use crate::error::{BuildError, Damage, OpenError};

/// The content of one record: an item revision or a tombstone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordContent {
    /// An item revision (boxed: a body is large, a tombstone empty).
    Item(alloc::boxed::Box<ItemBody>),
    /// A deletion; its body is `pad("")`.
    Tombstone,
}

impl RecordContent {
    /// The record kind.
    #[must_use]
    pub const fn kind(&self) -> RecordKind {
        match self {
            Self::Item(_) => RecordKind::Item,
            Self::Tombstone => RecordKind::Tombstone,
        }
    }

    /// The body, if this is an item.
    #[must_use]
    pub fn body(&self) -> Option<&ItemBody> {
        match self {
            Self::Item(b) => Some(&**b),
            Self::Tombstone => None,
        }
    }
}

/// The vault keys this device holds, by vault epoch.
pub trait VaultKeys {
    /// `VK[epoch]`, if held.
    fn key(&self, epoch: u32) -> Option<&SymmetricKey>;

    /// Further keys that may be `VK[epoch]`, tried if [`VaultKeys::key`]
    /// does not open a record (ADR 0790). Nothing is sealed with them.
    fn others(&self, _epoch: u32) -> &[SymmetricKey] {
        &[]
    }
}

/// A set of vault keys, one per epoch. Keys are wiped on drop.
#[derive(Default)]
pub struct Keyring {
    keys: BTreeMap<u32, SymmetricKey>,
    others: BTreeMap<u32, alloc::vec::Vec<SymmetricKey>>,
}

impl Keyring {
    /// An empty keyring.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
            others: BTreeMap::new(),
        }
    }

    /// Add or replace the key of `epoch`.
    pub fn insert(&mut self, epoch: u32, key: SymmetricKey) {
        self.keys.insert(epoch, key);
    }

    /// Add a key that may be the one of `epoch` ([`VaultKeys::others`]).
    pub fn insert_other(&mut self, epoch: u32, key: SymmetricKey) {
        self.others.entry(epoch).or_default().push(key);
    }

    /// Remove the key of `epoch` (after `rotation_end`, §8.1 step 3).
    pub fn remove(&mut self, epoch: u32) -> Option<SymmetricKey> {
        self.keys.remove(&epoch)
    }

    /// The highest epoch held: the epoch new records are sealed under.
    #[must_use]
    pub fn current_epoch(&self) -> Option<u32> {
        self.keys.keys().next_back().copied()
    }

    /// The epochs held, ascending.
    pub fn epochs(&self) -> impl Iterator<Item = u32> + '_ {
        self.keys.keys().copied()
    }
}

impl core::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keyring")
            .field("epochs", &self.keys.keys().collect::<alloc::vec::Vec<_>>())
            .finish()
    }
}

impl VaultKeys for Keyring {
    fn key(&self, epoch: u32) -> Option<&SymmetricKey> {
        self.keys.get(&epoch)
    }

    fn others(&self, epoch: u32) -> &[SymmetricKey] {
        self.others.get(&epoch).map_or(&[], |k| k.as_slice())
    }
}

/// The identity of a record, without its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordMeta {
    /// Vault.
    pub vault_id: Id16,
    /// Item.
    pub item_id: Id16,
    /// Revision, ≥ 1.
    pub revision: u64,
    /// Base revision (`< revision`), or `None` for a new item.
    pub base_revision: Option<u64>,
    /// Vault epoch whose key wraps the item key.
    pub epoch: u32,
}

/// Seal `content` into a record under `vault_key` (`VK[meta.epoch]`).
///
/// # Errors
/// [`BuildError::ItemTooLarge`] if the encoded body exceeds 256 KiB;
/// [`BuildError::Revision`] if `revision` is 0 or the base revision is not
/// below it; [`BuildError::Crypto`] if sealing fails; [`BuildError::Encode`].
pub fn seal_record(
    vault_key: &SymmetricKey,
    meta: &RecordMeta,
    content: &RecordContent,
) -> Result<Record, BuildError> {
    if meta.revision == 0 || meta.base_revision.is_some_and(|b| b >= meta.revision) {
        return Err(BuildError::Revision);
    }
    let kind = content.kind();
    let plaintext = match content {
        RecordContent::Item(body) => encode_body(body)?,
        RecordContent::Tombstone => zeroize::Zeroizing::new(alloc::vec::Vec::new()),
    };
    let (key_aad, body_aad) = aads(meta, kind)?;
    let item_key = SymmetricKey::generate()?;
    let wrapped = aead_seal_bounded(
        vault_key,
        &key_aad,
        item_key.as_bytes(),
        pr_crypto::limits::SEALED_KEY,
    )?;
    let padded = pad(&plaintext)?;
    let body = aead_seal_bounded(
        &item_key,
        &body_aad,
        padded.expose(),
        pr_crypto::limits::SEALED_BODY,
    )?;
    let record = Record {
        vault_id: meta.vault_id,
        item_id: meta.item_id,
        revision: meta.revision,
        base_revision: meta.base_revision,
        kind,
        epoch: meta.epoch,
        wrapped_item_key: SealedKey {
            commit: wrapped.commit,
            nonce: wrapped.nonce,
            ct: wrapped.ct,
        },
        sealed_body: SealedBody {
            commit: body.commit,
            nonce: body.nonce,
            ct: body.ct,
        },
    };
    // The record must encode (it is hashed into the commit).
    record.encode()?;
    Ok(record)
}

/// The plaintext of an item record.
///
/// # Errors
/// [`BuildError::ItemTooLarge`] above 256 KiB (`ItemBody`'s `MAX_BYTES`);
/// [`BuildError::Encode`].
pub(crate) fn encode_body(
    body: &ItemBody,
) -> Result<zeroize::Zeroizing<alloc::vec::Vec<u8>>, BuildError> {
    body.encode()
        .map(zeroize::Zeroizing::new)
        .map_err(|e| match e {
            pr_format::EncodeError::Invalid(pr_format::DecodeError::TooLarge) => {
                BuildError::ItemTooLarge
            }
            other => BuildError::from(other),
        })
}

fn aads(
    meta: &RecordMeta,
    kind: RecordKind,
) -> Result<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>), pr_format::EncodeError> {
    let key_aad = RecordKeyAad {
        vault_id: meta.vault_id,
        item_id: meta.item_id,
        revision: meta.revision,
        kind,
        epoch: meta.epoch,
    }
    .encode()?;
    let body_aad = RecordBodyAad {
        vault_id: meta.vault_id,
        item_id: meta.item_id,
        revision: meta.revision,
        kind,
        epoch: meta.epoch,
    }
    .encode()?;
    Ok((key_aad, body_aad))
}

/// Open a record with the vault key of its epoch.
///
/// A tombstone is not opened: its content is fixed and nothing reads it.
///
/// # Errors
/// [`OpenError::MissingKey`] if `keys` lacks `VK[record.epoch]`;
/// [`OpenError::Damaged`] if the record does not open or holds no valid
/// `ItemBody` (an author error, `spec/protocol.md` §6.4).
pub fn open_record(keys: &impl VaultKeys, record: &Record) -> Result<RecordContent, OpenError> {
    open_by(keys, record).map(|(c, _)| c)
}

/// [`open_record`], and the hash of the vault key that opened the record
/// (none for a tombstone).
pub(crate) fn open_by(
    keys: &impl VaultKeys,
    record: &Record,
) -> Result<(RecordContent, Option<Hash32>), OpenError> {
    if record.kind == RecordKind::Tombstone {
        return Ok((RecordContent::Tombstone, None));
    }
    let first = keys.key(record.epoch).ok_or(OpenError::MissingKey {
        epoch: record.epoch,
    })?;
    let mut tried = open_with(first, record).map(|c| (c, first));
    for k in keys.others(record.epoch) {
        // Another key helps only if this one did not even open the item key.
        if !matches!(tried, Err(OpenError::Damaged(Damage::ItemKey))) {
            break;
        }
        tried = open_with(k, record).map(|c| (c, k));
    }
    tried.map(|(c, k)| (c, Some(pr_crypto::h(k.as_bytes()))))
}

fn open_with(vault_key: &SymmetricKey, record: &Record) -> Result<RecordContent, OpenError> {
    let meta = RecordMeta {
        vault_id: record.vault_id,
        item_id: record.item_id,
        revision: record.revision,
        base_revision: record.base_revision,
        epoch: record.epoch,
    };
    // A decoded record always has encodable AADs; treat the impossible case
    // as damage rather than panicking.
    let (key_aad, body_aad) =
        aads(&meta, record.kind).map_err(|_| OpenError::Damaged(Damage::ItemKey))?;
    let w = &record.wrapped_item_key;
    let item_key = aead_open_bounded(
        vault_key,
        &key_aad,
        &w.commit,
        &w.nonce,
        &w.ct,
        pr_crypto::limits::SEALED_KEY,
    )
    .and_then(|k| k.to_symmetric_key())
    .map_err(|_| OpenError::Damaged(Damage::ItemKey))?;
    let b = &record.sealed_body;
    let padded = aead_open_bounded(
        &item_key,
        &body_aad,
        &b.commit,
        &b.nonce,
        &b.ct,
        pr_crypto::limits::SEALED_BODY,
    )
    .map_err(|_| OpenError::Damaged(Damage::Body))?;
    let plaintext = unpad(padded.expose()).map_err(|_| OpenError::Damaged(Damage::Padding))?;
    ItemBody::decode(plaintext.expose())
        .map(|b| RecordContent::Item(alloc::boxed::Box::new(b)))
        .map_err(|_| OpenError::Damaged(Damage::Content))
}
