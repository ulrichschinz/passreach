// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The API of the F-03f spike (`spikes/f03f/codec`), mapped onto
//! `pr-format`, so that the spike's break and preservation tests run against
//! the production crate with their expectations unchanged where the
//! behaviour is unchanged. Differences are documented where the tests were
//! edited (`spike_strict.rs`, `spike_critique.rs`).

use pr_format::{Commit, DecodeError, EncodeError, ItemBody, RawCbor, Record, VaultHeads, Wire};
use std::marker::PhantomData;

/// The spike's error names. `CountRange` maps to `LengthExceeded`,
/// `WrongKeyType` to `KeyType`, `EmbeddedNotBytes` to `WrongType`, every
/// `Rule(_)` to `Rule`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TrailingBytes,
    NonShortest,
    IndefiniteLength,
    Float,
    ForbiddenTag,
    SimpleValue,
    Malformed,
    InvalidUtf8,
    DepthExceeded,
    LengthExceeded,
    TooLarge,
    KeyOrder,
    DuplicateKey,
    KeyType,
    UnknownKey,
    MissingKey,
    WrongType,
    WrongLength,
    WrongStructType,
    UnsupportedSuite,
    IntRange,
    InvalidValue,
    Rule,
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        use DecodeError as D;
        match e {
            D::Truncated => Self::Truncated,
            D::TrailingBytes => Self::TrailingBytes,
            D::NonShortest => Self::NonShortest,
            D::IndefiniteLength => Self::IndefiniteLength,
            D::Float => Self::Float,
            D::ForbiddenTag => Self::ForbiddenTag,
            D::EmbeddedNotBytes => Self::WrongType,
            D::SimpleValue => Self::SimpleValue,
            D::Malformed => Self::Malformed,
            D::InvalidUtf8 => Self::InvalidUtf8,
            D::DepthExceeded => Self::DepthExceeded,
            D::LengthExceeded | D::CountRange => Self::LengthExceeded,
            D::KeyOrder => Self::KeyOrder,
            D::DuplicateKey => Self::DuplicateKey,
            D::KeyType | D::WrongKeyType => Self::KeyType,
            D::TooLarge => Self::TooLarge,
            D::WrongType => Self::WrongType,
            D::WrongLength => Self::WrongLength,
            D::WrongStructType => Self::WrongStructType,
            D::UnsupportedSuite => Self::UnsupportedSuite,
            D::IntRange => Self::IntRange,
            D::InvalidValue => Self::InvalidValue,
            D::UnknownKey => Self::UnknownKey,
            D::MissingKey => Self::MissingKey,
            D::Rule(_) => Self::Rule,
        }
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        match e {
            EncodeError::Invalid(d) => d.into(),
            EncodeError::NotCanonical => Self::InvalidValue,
        }
    }
}

/// The spike's backend parameter; `pr-format` has one tokenizer.
pub trait Backend {}
/// The hand-written backend, now the only one.
pub struct Own;
impl Backend for Own {}

/// `Codec::<Own>::decode_record(bytes)` and so on.
pub struct Codec<B>(PhantomData<B>);

impl<B: Backend> Codec<B> {
    pub fn validate(input: &[u8]) -> Result<(), Error> {
        pr_format::validate(input).map_err(Error::from)
    }
    pub fn raw(input: &[u8]) -> Result<RawCbor, Error> {
        RawCbor::new(input).map_err(Error::from)
    }
    pub fn decode_record(input: &[u8]) -> Result<Record, Error> {
        Record::decode(input).map_err(Error::from)
    }
    pub fn encode_record(r: &Record) -> Result<Vec<u8>, Error> {
        r.encode().map_err(Error::from)
    }
    pub fn decode_commit(input: &[u8]) -> Result<Commit, Error> {
        Commit::decode(input).map_err(Error::from)
    }
    pub fn encode_commit(c: &Commit) -> Result<Vec<u8>, Error> {
        c.encode().map_err(Error::from)
    }
    pub fn decode_vault_heads(input: &[u8]) -> Result<VaultHeads, Error> {
        VaultHeads::decode(input).map_err(Error::from)
    }
    pub fn encode_vault_heads(h: &VaultHeads) -> Result<Vec<u8>, Error> {
        h.encode().map_err(Error::from)
    }
    pub fn decode_item_body(input: &[u8]) -> Result<ItemBody, Error> {
        ItemBody::decode(input).map_err(Error::from)
    }
    pub fn encode_item_body(b: &ItemBody) -> Result<Vec<u8>, Error> {
        b.encode().map_err(Error::from)
    }
}

/// Run a test body for every backend (one since ADR 0306).
#[macro_export]
macro_rules! for_backends {
    ($f:ident) => {
        $f::<$crate::common::spike::Own>();
    };
}

/// The spike's `ItemBody::default()`: required keys only, zero values.
pub fn default_body() -> ItemBody {
    let mut b = ItemBody::new(String::new(), String::new().into(), 0, 0);
    b.schema_version = 0;
    b
}
