// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Typed errors. No variant carries attacker-controlled data.

use core::fmt;

/// The validation stage a decode error belongs to, in the order the spec's
/// vector validator applies them (`spec/tools/validate.py`): the CBOR profile
/// first, then the CDDL schema, then the structural rules the CDDL cannot
/// express.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    /// Deterministic CBOR profile (`spec/protocol.md` §2.1).
    Encoding,
    /// The structure's CDDL rule (`spec/cddl/`), including size limits.
    Cddl,
    /// A rule outside the CDDL that one structure's bytes decide.
    Rule,
}

impl Stage {
    /// The stage name used by `spec/vectors` (`"encoding"`, `"cddl"`, `"rule"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::Cddl => "cddl",
            Self::Rule => "rule",
        }
    }
}

/// Declares [`Rule`]: one line per rule, `Variant = "rule-id"`, so the enum,
/// [`Rule::ALL`] and [`Rule::id`] cannot drift apart. A new spec rule is one
/// line here plus its check.
macro_rules! rules {
    ( $( $(#[$meta:meta])* $variant:ident = $id:literal, )* ) => {
        /// A structural rule outside the CDDL that `pr-format` enforces, in
        /// full or in the part one decoded structure decides without hashing,
        /// without signatures and without chain state (ADR 0521). The names
        /// are the rule ids of `spec/tools/validate.py`; the parts of a rule
        /// that `pr-format` leaves to `pr-account` or `pr-vault` are listed in
        /// `tools/vectors/handed-off-rules.json`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Rule {
            $( $(#[$meta])* $variant, )*
        }

        impl Rule {
            /// Every rule, for tests and tooling.
            pub const ALL: &'static [Rule] = &[$(Rule::$variant),*];

            /// The rule id as written in `spec/tools/validate.py` and the vectors.
            #[must_use]
            pub const fn id(self) -> &'static str {
                match self {
                    $( Self::$variant => $id, )*
                }
            }
        }
    };
}

rules! {
    /// `base_revision < revision`.
    RecordBaseBelowRevision = "record-base-below-revision",
    /// The body ciphertext minus the 16-byte tag is a padding step.
    RecordPaddingStep = "record-padding-step",
    /// A tombstone body is the empty padded plaintext (528-byte ciphertext).
    RecordTombstoneEmpty = "record-tombstone-empty",
    /// `Commit.ops` sorted by `item_id`, unique.
    CommitOpsSortedUnique = "commit-ops-sorted-unique",
    /// `Commit.purged` sorted, unique.
    CommitPurgedSortedUnique = "commit-purged-sorted-unique",
    /// No item is both in `ops` and in `purged`.
    CommitPurgedDisjoint = "commit-purged-disjoint",
    /// `parent_hash` is 32 zero bytes if and only if `counter` is 0.
    CommitParentHash = "commit-parent-hash",
    /// `field_id`s are unique within an `ItemBody`.
    ItemFieldIdsUnique = "item-field-ids-unique",
    /// `prev_hash` is 32 zero bytes if and only if `seq` is 0.
    ChainPrevHash = "chain-prev-hash",
    /// The genesis signer is the device of the first `DeviceCert`.
    ChainGenesisSigner = "chain-genesis-signer",
    /// `device_rename` names the device that signs it (SCR-10).
    ChainRenameSelf = "chain-rename-self",
    /// A device name has no control, line-separator or bidirectional
    /// formatting characters (SCR-10).
    DeviceNameText = "device-name-text",
    /// Account vault and personal vault of a genesis entry differ (SCR-22).
    GenesisVaultIds = "genesis-vault-ids",
    /// `StateList` sorted by `item_id`, unique.
    StateListSortedUnique = "state-list-sorted-unique",
    /// The remaining devices of `rotation_begin` are sorted and unique.
    RotationDevicesSortedUnique = "rotation-devices-sorted-unique",
    /// A map keyed by 16-byte ids holds at most 1024 entries.
    IdMapLimit = "id-map-limit",
    /// `VerifierUpdateRequest` carries at least one verifier, each with the
    /// hash of its envelope.
    VerifierUpdate = "verifier-update",
    /// `SnapshotResponse` records are sorted by `item_id`, unique.
    SnapshotRecordsSorted = "snapshot-records-sorted",
    /// The commit of a vault genesis bundle has counter 0.
    VaultGenesisCounterZero = "vault-genesis-counter-zero",
    /// Part: all entries of a chain page belong to one account and
    /// consecutive entries have consecutive `seq` (the `prev_hash` link
    /// needs a hash: `pr-account`).
    ChainPageLinked = "chain-page-linked",
    /// Part: the head `seq` is not below the last delivered entry (the head
    /// hash needs a hash: `pr-account`).
    ChainHeadHash = "chain-head-hash",
    /// Part: inside a page, `rotation_begin` is directly followed by its
    /// `identity_rotate` with the same signer and epoch, and the head is
    /// never an unpaired `rotation_begin` (epoch and device state:
    /// `pr-account`).
    ChainRotationOrder = "chain-rotation-order",
    /// Part: the entry is a genesis entry, its account and vault ids match
    /// the envelopes and the two vault geneses, and both vault
    /// genesis commits are authored by the genesis account and signer at
    /// `author_chain_seq` 0 (envelope hashes: `pr-account`).
    CreateAccountGenesis = "create-account-genesis",
    /// Part: the entry is a `pw_envelope_hash` entry (hash: `pr-account`).
    EnvelopeUpdateEntry = "envelope-update-entry",
    /// Part: the entry is a `recovery_set` entry of the envelope's account
    /// (hash: `pr-account`).
    RecoveryUpdateEntry = "recovery-update-entry",
    /// Part: the entries are `rotation_begin` then `identity_rotate`, and the
    /// key envelope has the new epoch (envelope hashes: `pr-account`).
    RekeyEntry = "rekey-entry",
    /// Part: `identity_rotate` has `seq + 1`, the epoch and the signer of
    /// `rotation_begin` (the `prev_hash` link: `pr-account`).
    RekeyAtomic = "rekey-atomic",
    /// Grants sorted by `device_id`, one per remaining device except the
    /// signer, and no other.
    RekeyGrants = "rekey-grants",
    /// `rotation_begin` and `identity_rotate` are uploaded as an adjacent pair.
    RestoreUpload = "restore-upload",
    /// Part: an envelope is uploaded exactly when the latest uploaded entry
    /// names one (whether it is the named one needs a hash: `pr-account`).
    RestoreEnvelope = "restore-envelope",
    /// Part: consecutive commits of a page have consecutive counters (the
    /// `parent_hash` link: `pr-vault`).
    CommitsConsecutive = "commits-consecutive",
    /// Part: the head counter is not below the last delivered commit (the
    /// head hash: `pr-vault`).
    CommitsHeadHash = "commits-head-hash",
    /// Part: every record has the item and revision of an op of the page
    /// (that its hash is the op's `record_hash`: `pr-vault`).
    CommitsRecordsMatch = "commits-records-match",
    /// The latest op of every item not purged later in the page has its record.
    CommitsRecordsComplete = "commits-records-complete",
    /// Part: records and ops name the same items and revisions, and every
    /// record is of the commit's vault (`record_hash`: `pr-vault`).
    PushRecordsMatchOps = "push-records-match-ops",
    /// `SnapshotResponse.next` is set only on a page with records and then
    /// is the `item_id` of the last record (exclusive cursor, SCR-03).
    SnapshotCursor = "snapshot-cursor",
    /// `ChainAppendRequest` carries only the entry types
    /// `POST /v1/account/chain` takes: `device_add`, `device_add_recovery`,
    /// `device_revoke`, `security_state`, `recovery_revoke`, `rotation_end`,
    /// `device_rename`.
    ChainAppendType = "chain-append-type",
    /// `AuditResponse` event ids are unique and strictly ascending.
    AuditAscending = "audit-ascending",
    /// A `ServerResponseSigInput` with the all-zero nonce has status 400,
    /// 429 or 503 (`spec/api.md` §1.7).
    ResponseZeroNonce = "response-zero-nonce",
}

/// Why a byte string was rejected by a decoder.
///
/// One variant per reason; [`DecodeError::stage`] tells which validation stage
/// it belongs to. When an input breaks several rules, which one is reported is
/// not specified, but the profile is always checked completely before the
/// schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodeError {
    // ---------------------------------------------------------- profile --
    /// Input ended inside an item (head, string body or missing element).
    Truncated,
    /// Bytes remain after the top-level item (also inside tag-24 content).
    TrailingBytes,
    /// Integer, length or tag argument not in shortest form.
    NonShortest,
    /// Indefinite-length string, array or map.
    IndefiniteLength,
    /// A floating-point value.
    Float,
    /// A tag other than 24.
    ForbiddenTag,
    /// Tag 24 does not enclose a byte string.
    EmbeddedNotBytes,
    /// A simple value other than `false`, `true`, `null` (includes `undefined`).
    SimpleValue,
    /// Reserved additional information (28…30) or a stray break byte.
    Malformed,
    /// A text string is not valid UTF-8.
    InvalidUtf8,
    /// An item at nesting depth 33 or more (`protocol.md` §2.1 rule 8).
    DepthExceeded,
    /// An array or map claims more elements than the remaining input can hold.
    LengthExceeded,
    /// Map keys not in strictly ascending bytewise order of their encoding.
    KeyOrder,
    /// The same map key twice.
    DuplicateKey,
    /// A map key that is neither an unsigned integer nor a 16-byte byte
    /// string, or a map that mixes both kinds.
    KeyType,
    // ----------------------------------------------------------- schema --
    /// Input larger than the limit of the structure (`protocol.md` §2.4).
    TooLarge,
    /// An item has a different CBOR type than the schema demands.
    WrongType,
    /// A fixed-size array, a byte string or a text string with a length the
    /// schema does not allow.
    WrongLength,
    /// An array or map with an element count outside the schema's range.
    CountRange,
    /// The `struct_type` text does not match.
    WrongStructType,
    /// The `suite` is not implemented (only suite 0 exists in this draft).
    UnsupportedSuite,
    /// An integer outside the range of its schema type.
    IntRange,
    /// A value outside an enumeration or a fixed value of the schema.
    InvalidValue,
    /// A map key the closed schema does not know.
    UnknownKey,
    /// A required map key is absent.
    MissingKey,
    /// A map key of the wrong kind for this schema (an id key in an
    /// integer-keyed map or the reverse).
    WrongKeyType,
    // ------------------------------------------------------------ rules --
    /// A structural rule outside the CDDL is broken.
    Rule(Rule),
}

impl DecodeError {
    /// The validation stage of this error.
    #[must_use]
    pub const fn stage(self) -> Stage {
        match self {
            Self::Truncated
            | Self::TrailingBytes
            | Self::NonShortest
            | Self::IndefiniteLength
            | Self::Float
            | Self::ForbiddenTag
            | Self::EmbeddedNotBytes
            | Self::SimpleValue
            | Self::Malformed
            | Self::InvalidUtf8
            | Self::DepthExceeded
            | Self::LengthExceeded
            | Self::KeyOrder
            | Self::DuplicateKey
            | Self::KeyType => Stage::Encoding,
            Self::TooLarge
            | Self::WrongType
            | Self::WrongLength
            | Self::CountRange
            | Self::WrongStructType
            | Self::UnsupportedSuite
            | Self::IntRange
            | Self::InvalidValue
            | Self::UnknownKey
            | Self::MissingKey
            | Self::WrongKeyType => Stage::Cddl,
            Self::Rule(_) => Stage::Rule,
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(r) => write!(f, "rule {} broken", r.id()),
            other => write!(f, "{other:?} ({} stage)", other.stage().name()),
        }
    }
}

impl core::error::Error for DecodeError {}

/// Why a value could not be encoded.
///
/// Every encoder decodes its own output again and requires the same value
/// back (ADR 0520), so a value that breaks a limit, a CDDL constraint or a
/// rule is refused instead of producing bytes a peer would reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncodeError {
    /// The encoding breaks a rule its decoder enforces; the reason is what
    /// the decoder reports.
    Invalid(DecodeError),
    /// The encoding is valid but decodes to a different value: the value has
    /// no canonical form of its own, for example an "unknown" slot that holds
    /// a value with a typed representation, or an unknown map entry that
    /// shadows a typed key.
    NotCanonical,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "value cannot be encoded: {e}"),
            Self::NotCanonical => f.write_str("value has no canonical encoding of its own"),
        }
    }
}

impl core::error::Error for EncodeError {}

impl From<DecodeError> for EncodeError {
    fn from(e: DecodeError) -> Self {
        Self::Invalid(e)
    }
}
