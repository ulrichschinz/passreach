//! Data model shared by all backends (subset of 08 §3.3, §4.1, §5).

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

/// `suite_id` (08 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// PR1 draft, until the external audit is done.
    Draft = 0,
    /// PR1.
    Pr1 = 1,
}

/// Output of `aead_seal` (08 §2), encoded as closed map `{1: commit, 2: nonce, 3: ct}`.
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

/// 08 §4.1 `Record`, array of 10 elements.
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

/// 08 §4.1 `Commit`, array of 13 elements (signature travels beside it).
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

/// 08 §3.3 `vault_heads`: map keyed by 16-byte vault id, sorted bytewise.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultHeads(pub BTreeMap<Id, Head>);

/// Entries of an open map that this version does not know: encoded key → encoded value.
pub type Unknown = BTreeMap<RawCbor, RawCbor>;

/// 08 §5 `ItemBody` (keys 1..=13 typed; everything else, including the
/// not-yet-typed keys 14..=18 and 99, is preserved in `unknown`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ItemBody {
    pub schema_version: Option<u32>,
    pub item_type: Option<String>,
    pub name: Option<String>,
    pub fields: Option<Vec<Field>>,
    pub uris: Option<Vec<Uri>>,
    pub tags: Option<Vec<String>>,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
    pub reprompt: Option<bool>,
    pub created_at: Option<u64>,
    pub modified_at: Option<u64>,
    /// Outer `None`: key absent. `Some(None)`: key present with `null`.
    pub trashed_at: Option<Option<u64>>,
    pub archived: Option<bool>,
    pub unknown: Unknown,
}

/// Known field kinds, encoded as unsigned integers 0..=17.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KnownKind {
    Text = 0,
    Secret = 1,
    Username = 2,
    Password = 3,
    Totp = 4,
    Url = 5,
    Email = 6,
    Phone = 7,
    Date = 8,
    MonthYear = 9,
    Boolean = 10,
    Multiline = 11,
    CardNumber = 12,
    Cvv = 13,
    Iban = 14,
    SshPrivate = 15,
    SshPublic = 16,
    Pin = 17,
}

impl KnownKind {
    /// Number of known kinds; `linked` uses this code inside its array.
    pub const LINKED_CODE: u64 = 18;

    pub fn from_code(c: u64) -> Option<Self> {
        use KnownKind::*;
        const ALL: [KnownKind; 18] = [
            Text, Secret, Username, Password, Totp, Url, Email, Phone, Date, MonthYear, Boolean,
            Multiline, CardNumber, Cvv, Iban, SshPrivate, SshPublic, Pin,
        ];
        usize::try_from(c).ok().and_then(|i| ALL.get(i).copied())
    }
}

/// `Field.kind`: known code, `[18, field_id]` for linked, or anything else preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    Known(KnownKind),
    Linked([u8; 8]),
    Unknown(RawCbor),
}

/// `Field.value`: text or bool typed, anything else preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Text(String),
    Bool(bool),
    Other(RawCbor),
}

/// 08 §5 `Field`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub field_id: [u8; 8],
    pub kind: Option<FieldKind>,
    pub label: Option<String>,
    pub value: Option<FieldValue>,
    pub sensitive: Option<bool>,
    pub section: Option<Option<String>>,
    pub unknown: Unknown,
}

/// Known URI match modes, encoded as unsigned integers 0..=5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MatchMode {
    Host = 0,
    Domain = 1,
    Exact = 2,
    Prefix = 3,
    Regex = 4,
    Never = 5,
}

impl MatchMode {
    pub fn from_code(c: u64) -> Option<Self> {
        use MatchMode::*;
        const ALL: [MatchMode; 6] = [Host, Domain, Exact, Prefix, Regex, Never];
        usize::try_from(c).ok().and_then(|i| ALL.get(i).copied())
    }
}

/// `Uri.match`: known code or anything else preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriMatch {
    Known(MatchMode),
    Unknown(RawCbor),
}

/// 08 §5 `Uri`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    pub uri: String,
    pub match_mode: Option<UriMatch>,
    pub unknown: Unknown,
}
