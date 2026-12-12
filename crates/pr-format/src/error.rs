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

/// A structural rule outside the CDDL that `pr-format` enforces (ADR 0306
/// ownership table, extended by ADR 0521). The names are the rule ids of
/// `spec/tools/validate.py`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// `base_revision < revision`.
    RecordBaseBelowRevision,
    /// The body ciphertext minus the 16-byte tag is a padding step.
    RecordPaddingStep,
    /// A tombstone body is the empty padded plaintext (528-byte ciphertext).
    RecordTombstoneEmpty,
    /// `Commit.ops` sorted by `item_id`, unique.
    CommitOpsSortedUnique,
    /// `Commit.purged` sorted, unique.
    CommitPurgedSortedUnique,
    /// No item is both in `ops` and in `purged`.
    CommitPurgedDisjoint,
    /// `parent_hash` is 32 zero bytes if and only if `counter` is 0.
    CommitParentHash,
    /// `field_id`s are unique within an `ItemBody`.
    ItemFieldIdsUnique,
    /// `prev_hash` is 32 zero bytes if and only if `seq` is 0.
    ChainPrevHash,
    /// The genesis signer is the device of the first `DeviceCert`.
    ChainGenesisSigner,
    /// `StateList` sorted by `item_id`, unique.
    StateListSortedUnique,
    /// The remaining devices of `rotation_begin` are sorted and unique.
    RotationDevicesSortedUnique,
    /// A map keyed by 16-byte ids holds at most 1024 entries.
    IdMapLimit,
    /// `VerifierUpdateRequest` carries at least one key.
    VerifierUpdate,
    /// `SnapshotResponse` records are sorted by `item_id`, unique.
    SnapshotRecordsSorted,
    /// The commit of a vault genesis bundle has counter 0.
    VaultGenesisCounterZero,
}

impl Rule {
    /// Every rule, for tests and tooling.
    pub const ALL: [Rule; 16] = [
        Rule::RecordBaseBelowRevision,
        Rule::RecordPaddingStep,
        Rule::RecordTombstoneEmpty,
        Rule::CommitOpsSortedUnique,
        Rule::CommitPurgedSortedUnique,
        Rule::CommitPurgedDisjoint,
        Rule::CommitParentHash,
        Rule::ItemFieldIdsUnique,
        Rule::ChainPrevHash,
        Rule::ChainGenesisSigner,
        Rule::StateListSortedUnique,
        Rule::RotationDevicesSortedUnique,
        Rule::IdMapLimit,
        Rule::VerifierUpdate,
        Rule::SnapshotRecordsSorted,
        Rule::VaultGenesisCounterZero,
    ];

    /// The rule id as written in `spec/tools/validate.py` and the vectors.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::RecordBaseBelowRevision => "record-base-below-revision",
            Self::RecordPaddingStep => "record-padding-step",
            Self::RecordTombstoneEmpty => "record-tombstone-empty",
            Self::CommitOpsSortedUnique => "commit-ops-sorted-unique",
            Self::CommitPurgedSortedUnique => "commit-purged-sorted-unique",
            Self::CommitPurgedDisjoint => "commit-purged-disjoint",
            Self::CommitParentHash => "commit-parent-hash",
            Self::ItemFieldIdsUnique => "item-field-ids-unique",
            Self::ChainPrevHash => "chain-prev-hash",
            Self::ChainGenesisSigner => "chain-genesis-signer",
            Self::StateListSortedUnique => "state-list-sorted-unique",
            Self::RotationDevicesSortedUnique => "rotation-devices-sorted-unique",
            Self::IdMapLimit => "id-map-limit",
            Self::VerifierUpdate => "verifier-update",
            Self::SnapshotRecordsSorted => "snapshot-records-sorted",
            Self::VaultGenesisCounterZero => "vault-genesis-counter-zero",
        }
    }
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
