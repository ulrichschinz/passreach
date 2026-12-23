// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Item bodies and their elements (`spec/cddl/30-item.cddl`, `protocol.md`
//! §7.1). All of them are **open** schemas: unknown integer keys and unknown
//! `kind`/`match` values are kept byte for byte and written back, while known
//! keys must have their declared type.
//!
//! Everything a user typed is held as [`SecretString`] or [`SecretBytes`]
//! (values, notes, history, labels, names, URIs, tags, file names, passkey
//! account data): `Debug` prints lengths only and the memory is wiped on
//! drop, best effort (ADR 0523). Ids, hashes, times, flags, kinds and the
//! template id are not secret.

use crate::cbor::{Reader, Token, Writer};
use crate::codec::{
    List, RawCbor, Schema, SecretBytes, SecretBytesIn, SecretString, SecretTextLen, UintMap,
};
use crate::common::{ChainSeqAny, Hash32, Id16, KemPub, Key32, SigPub};
use crate::error::{DecodeError, Rule};
use crate::limits::MAX_PASSWORD_HISTORY;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

text_enum! {
    /// Known field kinds (`protocol.md` §7.1).
    pub enum KnownKind {
        /// `text`
        Text = "text",
        /// `secret`
        Secret = "secret",
        /// `username`
        Username = "username",
        /// `password`
        Password = "password",
        /// `totp`
        Totp = "totp",
        /// `url`
        Url = "url",
        /// `email`
        Email = "email",
        /// `phone`
        Phone = "phone",
        /// `date`
        Date = "date",
        /// `month_year`
        MonthYear = "month_year",
        /// `boolean`
        Boolean = "boolean",
        /// `multiline`
        Multiline = "multiline",
        /// `card_number`
        CardNumber = "card_number",
        /// `cvv`
        Cvv = "cvv",
        /// `iban`
        Iban = "iban",
        /// `ssh_private`
        SshPrivate = "ssh_private",
        /// `ssh_public`
        SshPublic = "ssh_public",
        /// `pin`
        Pin = "pin",
        /// `linked`: the value is the target `field_id`.
        Linked = "linked",
    }
}

/// `Field.kind`: a known kind, or any other text preserved as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    /// A kind this version knows.
    Known(KnownKind),
    /// Any other kind, shown as text. Must not be a known name (the encoder
    /// refuses that, so every kind has one representation).
    Unknown(String),
}

impl Schema for FieldKind {
    const MAX: usize = crate::codec::UNBOUNDED;
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let s = r.text()?;
        Ok(KnownKind::from_name(s).map_or_else(|| Self::Unknown(String::from(s)), Self::Known))
    }
    fn write(&self, w: &mut Writer) {
        w.text(match self {
            Self::Known(k) => k.name(),
            Self::Unknown(s) => s,
        });
    }
}

/// `Field.value` (`any`): text and bool are typed, everything else is kept.
/// `Debug` prints neither the text nor the boolean.
#[derive(Clone, PartialEq, Eq)]
pub enum FieldValue {
    /// A text value.
    Text(SecretString),
    /// A boolean value.
    Bool(bool),
    /// Any other item (for example the `field_id` of a `linked` field). Must
    /// not be text or bool (the encoder refuses that).
    Other(RawCbor),
}

impl fmt::Debug for FieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => write!(f, "Text({} bytes)", s.len()),
            Self::Bool(_) => f.write_str("Bool(..)"),
            Self::Other(raw) => write!(f, "Other({raw:?})"),
        }
    }
}

impl Schema for FieldValue {
    const MAX: usize = crate::codec::UNBOUNDED;
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.peek()? {
            Token::Text(s) => {
                r.next()?;
                Self::Text(SecretString::from(s))
            }
            Token::Bool(b) => {
                r.next()?;
                Self::Bool(b)
            }
            _ => Self::Other(RawCbor::read(r)?),
        })
    }
    fn write(&self, w: &mut Writer) {
        match self {
            Self::Text(s) => w.text(s.expose()),
            Self::Bool(b) => w.bool(*b),
            Self::Other(raw) => raw.write(w),
        }
    }
}

open_map! {
    /// One field of an item.
    pub struct Field {
        /// Random 8-byte id, unique within the item.
        req 1 => pub field_id: [u8; 8],
        /// Kind; unknown kinds are preserved.
        req 2 => pub kind: FieldKind,
        /// Label.
        req 3 => pub label: SecretString,
        /// Value.
        req 4 => pub value: FieldValue,
        /// Hidden by default.
        req 5 => pub sensitive: bool,
        /// Section: absent, `null` or a name (three distinct states).
        opt 6 => pub section: Option<SecretString>,
    }
}

impl Field {
    /// The target of a `linked` field: its value as an 8-byte `field_id`.
    /// `None` for other kinds and for a broken link (which is preserved,
    /// `protocol.md` §7.1).
    #[must_use]
    pub fn linked_target(&self) -> Option<[u8; 8]> {
        match (&self.kind, &self.value) {
            (FieldKind::Known(KnownKind::Linked), FieldValue::Other(raw)) => {
                match raw.as_bytes().split_first() {
                    // 0x48: byte string of length 8.
                    Some((0x48, id)) => <[u8; 8]>::try_from(id).ok(),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

text_enum! {
    /// Known URI match modes (`protocol.md` §13).
    pub enum MatchMode {
        /// `host` (the default when key 2 is absent).
        Host = "host",
        /// `domain`
        Domain = "domain",
        /// `exact`
        Exact = "exact",
        /// `prefix`
        Prefix = "prefix",
        /// `regex`
        Regex = "regex",
        /// `never`
        Never = "never",
    }
}

/// `Uri.match`: a known mode or any other text, preserved (unknown modes
/// never match).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriMatch {
    /// A mode this version knows.
    Known(MatchMode),
    /// Any other mode. Must not be a known name (the encoder refuses that).
    Unknown(String),
}

impl Schema for UriMatch {
    const MAX: usize = crate::codec::UNBOUNDED;
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let s = r.text()?;
        Ok(MatchMode::from_name(s).map_or_else(|| Self::Unknown(String::from(s)), Self::Known))
    }
    fn write(&self, w: &mut Writer) {
        w.text(match self {
            Self::Known(m) => m.name(),
            Self::Unknown(s) => s,
        });
    }
}

open_map! {
    /// One URI of an item. An absent mode and an explicit `"host"` are kept
    /// apart (`protocol.md` §7.1: no re-canonicalisation).
    pub struct Uri {
        /// The URI.
        req 1 => pub uri: SecretString,
        /// Match mode; absent means `host`.
        opt 2 => pub match_mode: UriMatch,
    }
}

open_map! {
    /// A former password value.
    pub struct PasswordHistoryEntry {
        /// The former value.
        req 1 => pub value: SecretString,
        /// When it was replaced.
        req 2 => pub replaced_at: u64,
    }
}

open_map! {
    /// An attachment reference (reserved, not part of the G0 freeze).
    pub struct Attachment {
        /// Attachment id = blob id.
        req 1 => pub blob_id: Id16,
        /// File name.
        req 2 => pub file_name: SecretString,
        /// Plaintext size in bytes.
        req 3 => pub size: u64,
        /// Attachment key.
        req 4 => pub key: Key32,
        /// `H(blob ciphertext)`.
        req 5 => pub blob_hash: Hash32,
        /// Media type.
        opt 6 => pub media_type: String,
    }
}

open_map! {
    /// A user-chosen sigil (`09` §5, ADR 0404).
    pub struct SigilOverride {
        /// One or two letters, or a symbol name (1 … 16 bytes). Often the
        /// item name's initials, so held as secret text (ADR 0523).
        req 1 => pub letters: SecretString as SecretTextLen<1, 16>,
        /// Tile colour index.
        req 2 => pub tile: u64,
    }
}

open_map! {
    /// An Android app bound to the item.
    pub struct AppLink {
        /// Package name.
        req 1 => pub package: SecretString,
        /// SHA-256 of the signing certificate.
        req 2 => pub cert_sha256: [u8; 32],
        /// `"assetlinks"` or `"user"`.
        req 3 => pub verified_by: String,
    }
}

open_map! {
    /// A stored passkey (C-11).
    pub struct Passkey {
        /// Credential id, 1 … 1023 bytes.
        req 1 => pub credential_id: SecretBytes as SecretBytesIn<1, 1023>,
        /// Relying party id.
        req 2 => pub rp_id: SecretString,
        /// User handle, 0 … 64 bytes.
        req 3 => pub user_handle: SecretBytes as SecretBytesIn<0, 64>,
        /// User name.
        req 4 => pub user_name: SecretString,
        /// User display name.
        opt 5 => pub display_name: SecretString,
        /// COSE algorithm (−7 ES256, −8 EdDSA).
        req 6 => pub alg: i128,
        /// Private key.
        req 7 => pub private_key: SecretBytes,
        /// Creation time.
        req 8 => pub created_at: u64,
    }
}

/// `Conflict.ref`: an `ItemBody` key or a `field_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictRef {
    /// An `ItemBody` key.
    Key(u64),
    /// A `field_id`.
    Field([u8; 8]),
}

impl Schema for ConflictRef {
    const MAX: usize = 9;
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.next()? {
            Token::Uint(k) => Ok(Self::Key(k)),
            Token::Bytes(b) => <[u8; 8]>::try_from(b)
                .map(Self::Field)
                .map_err(|_| DecodeError::WrongLength),
            _ => Err(DecodeError::WrongType),
        }
    }
    fn write(&self, w: &mut Writer) {
        match self {
            Self::Key(k) => w.uint(*k),
            Self::Field(id) => w.bytes(id),
        }
    }
}

open_map! {
    /// A losing value kept after a merge (`protocol.md` §7.2).
    pub struct Conflict {
        /// What the value belonged to.
        req 1 => pub reference: ConflictRef,
        /// The losing value.
        req 2 => pub value: RawCbor,
        /// Device that wrote it.
        req 3 => pub device_id: Id16,
        /// When.
        req 4 => pub time: u64,
    }
}

open_map! {
    /// The plaintext of an item (`protocol.md` §7.1). Keys 14–18 and 99 are
    /// typed; every unknown key is preserved.
    pub struct ItemBody {
        /// Schema version (currently 1).
        req 1 => pub schema_version: u64,
        /// Template id (`"login"`, `"card"`, …).
        req 2 => pub item_type: String,
        /// Name.
        req 3 => pub name: SecretString,
        /// Fields, `field_id`s unique.
        opt 4 => pub fields: Vec<Field>,
        /// URIs.
        opt 5 => pub uris: Vec<Uri>,
        /// Tags.
        opt 6 => pub tags: Vec<SecretString>,
        /// Notes.
        opt 7 => pub notes: SecretString,
        /// Favourite.
        opt 8 => pub favorite: bool,
        /// Ask for the master password before showing.
        opt 9 => pub reprompt: bool,
        /// Creation time.
        req 10 => pub created_at: u64,
        /// Modification time.
        req 11 => pub modified_at: u64,
        /// Trash time: absent, `null` or a time (three distinct states).
        opt 12 => pub trashed_at: Option<u64>,
        /// Archived.
        opt 13 => pub archived: bool,
        /// Password history, ≤ 20 entries.
        opt 14 => pub password_history: Vec<PasswordHistoryEntry> as List<PasswordHistoryEntry, 0, MAX_PASSWORD_HISTORY>,
        /// Attachments.
        opt 15 => pub attachments: Vec<Attachment>,
        /// Sigil override: absent, `null` or a value.
        opt 16 => pub sigil_override: Option<SigilOverride>,
        /// App links.
        opt 17 => pub app_links: Vec<AppLink>,
        /// Passkeys.
        opt 18 => pub passkeys: Vec<Passkey>,
        /// Merge conflicts.
        opt 99 => pub conflicts: Vec<Conflict>,
    }
    check check_item_body;
}

impl ItemBody {
    /// A body with only the required keys.
    #[must_use]
    pub fn new(item_type: String, name: SecretString, created_at: u64, modified_at: u64) -> Self {
        Self {
            schema_version: 1,
            item_type,
            name,
            fields: None,
            uris: None,
            tags: None,
            notes: None,
            favorite: None,
            reprompt: None,
            created_at,
            modified_at,
            trashed_at: None,
            archived: None,
            password_history: None,
            attachments: None,
            sigil_override: None,
            app_links: None,
            passkeys: None,
            conflicts: None,
            unknown: BTreeMap::new(),
        }
    }
}

/// `item-field-ids-unique`.
fn check_item_body(b: &ItemBody) -> Result<(), DecodeError> {
    if let Some(fields) = &b.fields {
        let mut ids: Vec<[u8; 8]> = fields.iter().map(|f| f.field_id).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|p| matches!(p, [a, b] if a == b)) {
            return Err(DecodeError::Rule(Rule::ItemFieldIdsUnique));
        }
    }
    Ok(())
}

// ------------------------------------------------ account-vault bodies --

text_enum! {
    /// Type of a [`VaultKeysBody`].
    pub enum VaultKeysType {
        /// `"vault-keys"`
        VaultKeys = "vault-keys",
    }
}

open_map! {
    /// Account-vault item holding the keys of one vault.
    pub struct VaultKeysBody {
        /// Schema version.
        req 1 => pub schema_version: u64,
        /// Always `"vault-keys"`.
        req 2 => pub item_type: VaultKeysType,
        /// Display name of the vault.
        req 3 => pub name: SecretString,
        /// Creation time.
        req 10 => pub created_at: u64,
        /// Modification time.
        req 11 => pub modified_at: u64,
        /// The vault.
        req 20 => pub vault_id: Id16,
        /// `"personal"` or `"shared"`.
        req 21 => pub vault_kind: String,
        /// Epoch → `VK[epoch]`, at least one.
        req 22 => pub keys: BTreeMap<u64, Key32> as UintMap<Key32, 1, { usize::MAX }>,
    }
}

text_enum! {
    /// Type of an [`AccountSettingsBody`].
    pub enum AccountSettingsType {
        /// `"account-settings"`
        AccountSettings = "account-settings",
    }
}

open_map! {
    /// Account-wide settings, stored in the account vault.
    pub struct AccountSettingsBody {
        /// Schema version.
        req 1 => pub schema_version: u64,
        /// Always `"account-settings"`.
        req 2 => pub item_type: AccountSettingsType,
        /// Name.
        req 3 => pub name: SecretString,
        /// Creation time.
        req 10 => pub created_at: u64,
        /// Modification time.
        req 11 => pub modified_at: u64,
        /// User-defined equivalent domain groups (2 … 64 domains each).
        opt 30 => pub domain_groups: Vec<Vec<SecretString>> as List<List<SecretString, 2, 64>, 0, { usize::MAX }>,
        /// Hosts the user confirmed for items.
        opt 31 => pub match_confirmations: Vec<MatchConfirmation>,
        /// Account-wide settings by registered key.
        opt 32 => pub settings: BTreeMap<u64, RawCbor> as UintMap<RawCbor, 0, { usize::MAX }>,
    }
}

open_map! {
    /// A host the user confirmed for an item.
    pub struct MatchConfirmation {
        /// Vault.
        req 1 => pub vault_id: Id16,
        /// Item.
        req 2 => pub item_id: Id16,
        /// Host in A-label form.
        req 3 => pub host: SecretString,
        /// When.
        req 4 => pub time: u64,
    }
}

text_enum! {
    /// Type of a [`ContactBody`].
    pub enum ContactType {
        /// `"contact"`
        Contact = "contact",
    }
}

open_map! {
    /// A pinned contact (reserved, Phase 4).
    pub struct ContactBody {
        /// Schema version.
        req 1 => pub schema_version: u64,
        /// Always `"contact"`.
        req 2 => pub item_type: ContactType,
        /// Display name.
        req 3 => pub name: SecretString,
        /// Creation time.
        req 10 => pub created_at: u64,
        /// Modification time.
        req 11 => pub modified_at: u64,
        /// The contact's account.
        req 40 => pub account_id: Id16,
        /// Pinned genesis hash.
        req 41 => pub genesis_hash: Hash32,
        /// Pinned `IK_sig_pub`.
        req 42 => pub ik_sig_pub: SigPub,
        /// Pinned `IK_kem_pub`.
        req 43 => pub ik_kem_pub: KemPub,
        /// Chain sequence at which the keys were pinned.
        req 44 => pub chain_seq: u64 as ChainSeqAny,
    }
}
