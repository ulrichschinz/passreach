//! Data model shared by all backends (subset of spec `protocol.md` / `spec/cddl`:
//! `Record`, `Commit`, `AeadSealed`, `vault_heads`, `ItemBody`, `Field`, `Uri`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// 16 random bytes.
pub type Id = [u8; 16];
/// SHA-512 truncated to 32 bytes.
pub type Hash = [u8; 32];

/// One validated deterministic CBOR item kept as raw bytes.
///
/// Only a codec can create it (`Codec::raw`), so holding one proves the bytes
/// were checked. Ordering is bytewise, which is the canonical map key order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawCbor(pub(crate) Vec<u8>);

impl RawCbor {
    /// The encoded item.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// `suite_id` (spec `protocol.md` §1.3). Only the draft suite 0 is valid before release 1.0;
/// `Pr1 = 1` is added when the spec admits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// PR1 draft, until the external audit is done.
    Draft = 0,
}

/// Output of `aead_seal`, spec `AeadSealed = [commit: hash32, nonce: nonce24, ct: bstr]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub commit: [u8; 32],
    pub nonce: [u8; 24],
    pub ct: Vec<u8>,
}

/// `kind` of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    Item = 0,
    Tombstone = 1,
}

/// Spec `Record` (20-vault.cddl), array of 10 elements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub suite: Suite,
    pub vault_id: Id,
    pub item_id: Id,
    pub revision: u64,
    pub base_revision: Option<u64>,
    pub kind: RecordKind,
    pub epoch: u32,
    pub wrapped_item_key: Sealed,
    pub sealed_body: Sealed,
}

/// One entry of `Commit.ops`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    pub item_id: Id,
    pub revision: u64,
    pub record_hash: Hash,
}

/// Spec `Commit` (20-vault.cddl), array of 13 elements. The signature lives in `SignedCommit`
/// beside the embedded bytes (not part of the spike).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub suite: Suite,
    pub vault_id: Id,
    pub counter: u64,
    pub parent_hash: Hash,
    pub epoch: u32,
    pub author_account_id: Id,
    pub author_device_id: Id,
    pub author_chain_seq: u64,
    pub ops: Vec<Op>,
    pub purged: Vec<Id>,
    pub state_root: Hash,
    pub time: u64,
}

/// Value of one `vault_heads` entry: `[counter, commit_hash]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub counter: u64,
    pub commit_hash: Hash,
}

/// Spec `vault_heads` (`{ * bstr => VaultHead }`, keys 16-byte ids sorted bytewise).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultHeads(pub BTreeMap<Id, Head>);

/// Entries of an open map that this version does not know: encoded key → encoded value.
pub type Unknown = BTreeMap<RawCbor, RawCbor>;

/// Spec `ItemBody` (30-item.cddl). Required keys 1, 2, 3, 10, 11 are plain fields;
/// keys 4..=13 are typed. Keys 14..=18 and 99 are schema-checked on decode and encode but
/// kept as raw entries in `unknown` (typed in C-04). Every other key is preserved there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ItemBody {
    pub schema_version: u64,
    pub item_type: String,
    pub name: String,
    pub fields: Option<Vec<Field>>,
    pub uris: Option<Vec<Uri>>,
    pub tags: Option<Vec<String>>,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
    pub reprompt: Option<bool>,
    pub created_at: u64,
    pub modified_at: u64,
    /// Outer `None`: key absent. `Some(None)`: key present with `null`.
    pub trashed_at: Option<Option<u64>>,
    pub archived: Option<bool>,
    pub unknown: Unknown,
}

/// Known field kinds (spec `protocol.md` §7.1), encoded as their text names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownKind {
    Text,
    Secret,
    Username,
    Password,
    Totp,
    Url,
    Email,
    Phone,
    Date,
    MonthYear,
    Boolean,
    Multiline,
    CardNumber,
    Cvv,
    Iban,
    SshPrivate,
    SshPublic,
    Pin,
    /// `value` holds the target `field_id`.
    Linked,
}

impl KnownKind {
    pub const ALL: [(KnownKind, &'static str); 19] = [
        (KnownKind::Text, "text"),
        (KnownKind::Secret, "secret"),
        (KnownKind::Username, "username"),
        (KnownKind::Password, "password"),
        (KnownKind::Totp, "totp"),
        (KnownKind::Url, "url"),
        (KnownKind::Email, "email"),
        (KnownKind::Phone, "phone"),
        (KnownKind::Date, "date"),
        (KnownKind::MonthYear, "month_year"),
        (KnownKind::Boolean, "boolean"),
        (KnownKind::Multiline, "multiline"),
        (KnownKind::CardNumber, "card_number"),
        (KnownKind::Cvv, "cvv"),
        (KnownKind::Iban, "iban"),
        (KnownKind::SshPrivate, "ssh_private"),
        (KnownKind::SshPublic, "ssh_public"),
        (KnownKind::Pin, "pin"),
        (KnownKind::Linked, "linked"),
    ];

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.iter().find(|(_, n)| *n == s).map(|(k, _)| *k)
    }

    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(k, _)| *k == self)
            .map_or("", |(_, n)| n)
    }
}

/// `Field.kind`: a known kind, or any other text preserved as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    Known(KnownKind),
    /// Must not be the name of a known kind (the encoder refuses it).
    Unknown(String),
}

/// `Field.value` (`any`): text or bool typed, anything else preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Text(String),
    Bool(bool),
    Other(RawCbor),
}

/// Spec `Field`: keys 1..=5 required, 6 optional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub field_id: [u8; 8],
    pub kind: FieldKind,
    pub label: String,
    pub value: FieldValue,
    pub sensitive: bool,
    pub section: Option<Option<String>>,
    pub unknown: Unknown,
}

impl Field {
    /// Target of a `linked` field: the value as an 8-byte field id.
    pub fn linked_target(&self) -> Option<[u8; 8]> {
        match (&self.kind, &self.value) {
            (FieldKind::Known(KnownKind::Linked), FieldValue::Other(raw)) => {
                let b = raw.as_bytes();
                // 0x48 = byte string of length 8
                match b.split_first() {
                    Some((0x48, id)) => <[u8; 8]>::try_from(id).ok(),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Known URI match modes, encoded as their text names (default `host`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchMode {
    Host,
    Domain,
    Exact,
    Prefix,
    Regex,
    Never,
}

impl MatchMode {
    pub const ALL: [(MatchMode, &'static str); 6] = [
        (MatchMode::Host, "host"),
        (MatchMode::Domain, "domain"),
        (MatchMode::Exact, "exact"),
        (MatchMode::Prefix, "prefix"),
        (MatchMode::Regex, "regex"),
        (MatchMode::Never, "never"),
    ];

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.iter().find(|(_, n)| *n == s).map(|(k, _)| *k)
    }

    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(k, _)| *k == self)
            .map_or("", |(_, n)| n)
    }
}

/// `Uri.match`: a known mode or any other text preserved (unknown modes never match).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriMatch {
    Known(MatchMode),
    /// Must not be the name of a known mode (the encoder refuses it).
    Unknown(String),
}

/// Spec `Uri`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    pub uri: String,
    pub match_mode: Option<UriMatch>,
    pub unknown: Unknown,
}
