//! Typed decode/encode errors. No variant carries attacker-controlled data.

/// Every reason a byte string or a value can be rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// Input ended inside an item (head, string body or missing element).
    Truncated,
    /// Bytes remain after the top-level item (also inside tag 24 content).
    TrailingBytes,
    /// Integer, length or tag argument not in shortest form.
    NonShortest,
    /// Indefinite-length string, array or map.
    IndefiniteLength,
    /// Any floating point value (half, single, double).
    Float,
    /// Any tag other than 24.
    ForbiddenTag,
    /// Simple value other than false, true, null (includes `undefined`).
    SimpleValue,
    /// Reserved additional information (28..30) or a stray break.
    Malformed,
    /// Text string is not valid UTF-8.
    InvalidUtf8,
    /// Nesting deeper than `limits::MAX_DEPTH`.
    DepthExceeded,
    /// Array/map claims more elements than the input can hold, or a schema
    /// limit (ops, purged, heads) is exceeded.
    LengthExceeded,
    /// Whole input larger than the limit of the structure.
    TooLarge,
    /// Map keys not in ascending bytewise order of their encoding.
    KeyOrder,
    /// Same map key twice (or an unknown entry that shadows a known key).
    DuplicateKey,
    /// Map key that is neither an unsigned integer nor a 16-byte byte string,
    /// a map mixing both, or not the key type the schema demands.
    KeyType,
    /// Key not in a closed schema.
    UnknownKey,
    /// Required key absent.
    MissingKey,
    /// Item has a different CBOR type than the schema demands.
    WrongType,
    /// Fixed-size array or byte string with a different length.
    WrongLength,
    /// `struct_type` string does not match.
    WrongStructType,
    /// `suite_id` not known.
    UnsupportedSuite,
    /// Integer outside the range of the schema type.
    IntRange,
    /// Value outside an enumeration, or an "unknown" slot holding a value
    /// that has a typed representation.
    InvalidValue,
    /// A spec rule that the CDDL cannot express but one structure's bytes
    /// decide (sorted/unique ops and purged, base < revision, padding step, ...).
    Rule,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}
