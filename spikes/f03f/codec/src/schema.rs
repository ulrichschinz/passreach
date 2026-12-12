//! Schema layer, generic over the tokenizer backend.
//!
//! Outer structures (`Record`, `Commit`, `Sealed`, `VaultHeads`) are closed:
//! every deviation is an error. `ItemBody`, `Field` and `Uri` are open:
//! unknown entries are validated by the generic walker and kept as raw bytes.

use crate::error::Error;
use crate::limits::*;
use crate::model::*;
use crate::token::{Backend, Token, Tokenizer, Writer};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::marker::PhantomData;

/// Entry point: `Codec::<Own>::decode_record(bytes)` and so on.
pub struct Codec<B>(PhantomData<B>);

// ---------------------------------------------------------------- decoding

struct Dec<'a, B: Backend> {
    input: &'a [u8],
    t: B::Tok<'a>,
}

impl<'a, B: Backend> Dec<'a, B> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            t: B::Tok::new(input),
        }
    }

    fn remaining(&self) -> u64 {
        self.input.len().saturating_sub(self.t.pos()) as u64
    }

    /// Next token plus the checks that are the same for every backend.
    fn next(&mut self) -> Result<Token<'a>, Error> {
        let tok = self.t.next()?;
        match tok {
            Token::Tag(t) if t != 24 => Err(Error::ForbiddenTag),
            // Every element needs at least one byte: a larger claim can never be met.
            Token::Array(n) if n > self.remaining() => Err(Error::LengthExceeded),
            Token::Map(n) if n > self.remaining() / 2 => Err(Error::LengthExceeded),
            _ => Ok(tok),
        }
    }

    fn end(&self) -> Result<(), Error> {
        if self.t.pos() == self.input.len() {
            Ok(())
        } else {
            Err(Error::TrailingBytes)
        }
    }

    fn uint(&mut self) -> Result<u64, Error> {
        match self.next()? {
            Token::Uint(v) => Ok(v),
            _ => Err(Error::WrongType),
        }
    }

    fn u32(&mut self) -> Result<u32, Error> {
        u32::try_from(self.uint()?).map_err(|_| Error::IntRange)
    }

    fn uint_or_null(&mut self) -> Result<Option<u64>, Error> {
        match self.next()? {
            Token::Uint(v) => Ok(Some(v)),
            Token::Null => Ok(None),
            _ => Err(Error::WrongType),
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        match self.next()? {
            Token::Bytes(b) => Ok(b),
            _ => Err(Error::WrongType),
        }
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        <[u8; N]>::try_from(self.bytes()?).map_err(|_| Error::WrongLength)
    }

    fn string(&mut self) -> Result<String, Error> {
        match self.next()? {
            Token::Text(s) => Ok(String::from(s)),
            _ => Err(Error::WrongType),
        }
    }

    fn string_or_null(&mut self) -> Result<Option<String>, Error> {
        match self.next()? {
            Token::Text(s) => Ok(Some(String::from(s))),
            Token::Null => Ok(None),
            _ => Err(Error::WrongType),
        }
    }

    fn bool(&mut self) -> Result<bool, Error> {
        match self.next()? {
            Token::Bool(b) => Ok(b),
            _ => Err(Error::WrongType),
        }
    }

    fn array(&mut self) -> Result<u64, Error> {
        match self.next()? {
            Token::Array(n) => Ok(n),
            _ => Err(Error::WrongType),
        }
    }

    fn array_exact(&mut self, n: u64) -> Result<(), Error> {
        if self.array()? == n {
            Ok(())
        } else {
            Err(Error::WrongLength)
        }
    }

    fn map(&mut self) -> Result<u64, Error> {
        match self.next()? {
            Token::Map(n) => Ok(n),
            _ => Err(Error::WrongType),
        }
    }

    /// Read a map key and enforce strictly ascending bytewise order of the
    /// encoded keys (RFC 8949 §4.2.1). Profile (spec `protocol.md` §2.1 rule 5):
    /// a key is an unsigned integer or a 16-byte byte string; the schema decides which.
    fn key(&mut self, prev: &mut Option<&'a [u8]>) -> Result<(Token<'a>, &'a [u8]), Error> {
        let start = self.t.pos();
        let tok = self.next()?;
        match tok {
            Token::Uint(_) => {}
            Token::Bytes(b) if b.len() == 16 => {}
            _ => return Err(Error::KeyType),
        }
        let enc = self
            .input
            .get(start..self.t.pos())
            .ok_or(Error::Truncated)?;
        if let Some(p) = *prev {
            match p.cmp(enc) {
                Ordering::Less => {}
                Ordering::Equal => return Err(Error::DuplicateKey),
                Ordering::Greater => return Err(Error::KeyOrder),
            }
        }
        *prev = Some(enc);
        Ok((tok, enc))
    }

    /// Key of an integer-keyed map (every map except the named id-keyed ones).
    fn ukey(&mut self, prev: &mut Option<&'a [u8]>) -> Result<(u64, &'a [u8]), Error> {
        match self.key(prev)? {
            (Token::Uint(k), enc) => Ok((k, enc)),
            _ => Err(Error::KeyType),
        }
    }

    /// Validate one item of any shape at nesting `depth` (spec `protocol.md`
    /// §2.1 rule 8: top level 1, tag 24 counts one level). Recursion is bounded by `MAX_DEPTH`.
    fn walk(&mut self, depth: u32) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::DepthExceeded);
        }
        let inner = depth.saturating_add(1);
        match self.next()? {
            Token::Uint(_) | Token::Nint(_) | Token::Bytes(_) | Token::Text(_) => Ok(()),
            Token::Bool(_) | Token::Null => Ok(()),
            Token::Array(n) => {
                for _ in 0..n {
                    self.walk(inner)?;
                }
                Ok(())
            }
            Token::Map(n) => {
                let mut prev = None;
                let mut id_keys = None;
                for _ in 0..n {
                    let is_id = matches!(self.key(&mut prev)?.0, Token::Bytes(_));
                    // all keys unsigned integers, or all 16-byte ids; never mixed
                    if *id_keys.get_or_insert(is_id) != is_id {
                        return Err(Error::KeyType);
                    }
                    self.walk(inner)?;
                }
                Ok(())
            }
            // `next` lets only tag 24 through: the tag and its byte string sit at `depth`,
            // the embedded item at `depth + 1`.
            Token::Tag(_) => {
                let content = self.bytes()?;
                let mut d = Dec::<B>::new(content);
                d.walk(inner)?;
                d.end()
            }
        }
    }

    /// Validate one item and return its encoded bytes.
    fn raw(&mut self, depth: u32) -> Result<&'a [u8], Error> {
        let start = self.t.pos();
        self.walk(depth)?;
        self.input.get(start..self.t.pos()).ok_or(Error::Truncated)
    }

    fn suite(&mut self) -> Result<Suite, Error> {
        match self.uint()? {
            0 => Ok(Suite::Draft),
            _ => Err(Error::UnsupportedSuite),
        }
    }

    fn struct_type(&mut self, want: &str) -> Result<(), Error> {
        match self.next()? {
            Token::Text(s) if s == want => Ok(()),
            Token::Text(_) => Err(Error::WrongStructType),
            _ => Err(Error::WrongType),
        }
    }

    /// Spec `revision = uint .ge 1`.
    fn revision(&mut self) -> Result<u64, Error> {
        match self.uint()? {
            0 => Err(Error::IntRange),
            r => Ok(r),
        }
    }

    /// Spec `AeadSealed = [hash32, nonce24, bstr]`.
    fn sealed(&mut self) -> Result<Sealed, Error> {
        self.array_exact(3)?;
        Ok(Sealed {
            commit: self.fixed()?,
            nonce: self.fixed()?,
            ct: self.bytes()?.to_vec(),
        })
    }

    fn record(&mut self) -> Result<Record, Error> {
        self.array_exact(10)?;
        let suite = self.suite()?;
        self.struct_type("record")?;
        Ok(Record {
            suite,
            vault_id: self.fixed()?,
            item_id: self.fixed()?,
            revision: self.revision()?,
            base_revision: match self.next()? {
                Token::Uint(0) => return Err(Error::IntRange),
                Token::Uint(v) => Some(v),
                Token::Null => None,
                _ => return Err(Error::WrongType),
            },
            kind: match self.uint()? {
                0 => RecordKind::Item,
                1 => RecordKind::Tombstone,
                _ => return Err(Error::InvalidValue),
            },
            epoch: self.u32()?,
            wrapped_item_key: self.sealed()?,
            sealed_body: self.sealed()?,
        })
    }

    fn commit(&mut self) -> Result<Commit, Error> {
        self.array_exact(13)?;
        let suite = self.suite()?;
        self.struct_type("commit")?;
        let vault_id = self.fixed()?;
        let counter = self.uint()?;
        let parent_hash = self.fixed()?;
        let epoch = self.u32()?;
        let author_account_id = self.fixed()?;
        let author_device_id = self.fixed()?;
        let author_chain_seq = self.uint()?;
        let n = self.array()?;
        if n > MAX_OPS {
            return Err(Error::LengthExceeded);
        }
        let mut ops = Vec::with_capacity(cap(n));
        for _ in 0..n {
            self.array_exact(3)?;
            ops.push(Op {
                item_id: self.fixed()?,
                revision: self.revision()?,
                record_hash: self.fixed()?,
            });
        }
        let n = self.array()?;
        if n > MAX_PURGED {
            return Err(Error::LengthExceeded);
        }
        let mut purged = Vec::with_capacity(cap(n));
        for _ in 0..n {
            purged.push(self.fixed()?);
        }
        Ok(Commit {
            suite,
            vault_id,
            counter,
            parent_hash,
            epoch,
            author_account_id,
            author_device_id,
            author_chain_seq,
            ops,
            purged,
            state_root: self.fixed()?,
            time: self.uint()?,
        })
    }

    fn vault_heads(&mut self) -> Result<VaultHeads, Error> {
        let n = self.map()?;
        if n > MAX_HEADS {
            return Err(Error::LengthExceeded);
        }
        let mut heads = VaultHeads::default();
        let mut prev = None;
        for _ in 0..n {
            let id = match self.key(&mut prev)?.0 {
                Token::Bytes(b) => Id::try_from(b).map_err(|_| Error::KeyType)?,
                _ => return Err(Error::KeyType),
            };
            self.array_exact(2)?;
            heads.0.insert(
                id,
                Head {
                    counter: self.uint()?,
                    commit_hash: self.fixed()?,
                },
            );
        }
        Ok(heads)
    }

    /// Unknown entry of an open map: validate the value, keep key and value as raw bytes.
    fn keep(&mut self, unknown: &mut Unknown, key: &[u8], depth: u32) -> Result<(), Error> {
        let value = self.raw(depth)?;
        unknown.insert(RawCbor(key.to_vec()), RawCbor(value.to_vec()));
        Ok(())
    }

    /// Check one item against a leaf type of the CDDL (`depth`: depth of the item).
    fn check_ty(&mut self, ty: Ty, depth: u32) -> Result<(), Error> {
        let ok = match ty {
            Ty::Any => return self.walk(depth),
            Ty::Uint => matches!(self.next()?, Token::Uint(_)),
            Ty::Int => matches!(self.next()?, Token::Uint(_) | Token::Nint(_)),
            Ty::Text => matches!(self.next()?, Token::Text(_)),
            Ty::TextLen(lo, hi) => match self.next()? {
                Token::Text(s) if (lo..=hi).contains(&s.len()) => true,
                Token::Text(_) => return Err(Error::WrongLength),
                _ => false,
            },
            Ty::Bytes(lo, hi) => match self.next()? {
                Token::Bytes(b) if (lo..=hi).contains(&b.len()) => true,
                Token::Bytes(_) => return Err(Error::WrongLength),
                _ => false,
            },
            Ty::UintOrId8 => match self.next()? {
                Token::Uint(_) => true,
                Token::Bytes(b) if b.len() == 8 => true,
                Token::Bytes(_) => return Err(Error::WrongLength),
                _ => false,
            },
        };
        if ok { Ok(()) } else { Err(Error::WrongType) }
    }

    /// Check an open integer-keyed map (`* uint => any`) at `depth` against `keys`.
    fn check_open(&mut self, depth: u32, keys: &[KeySpec]) -> Result<(), Error> {
        let n = self.map()?;
        let inner = depth.saturating_add(1);
        let mut prev = None;
        let mut seen = 0u32; // bit i: keys[i] present
        for _ in 0..n {
            let (k, _) = self.ukey(&mut prev)?;
            match keys.iter().position(|s| s.0 == k) {
                Some(i) => {
                    seen |= 1u32.checked_shl(i as u32).unwrap_or(0);
                    let ty = keys.get(i).map_or(Ty::Any, |s| s.2);
                    self.check_ty(ty, inner)?;
                }
                None => self.walk(inner)?,
            }
        }
        for (i, s) in keys.iter().enumerate() {
            if s.1 && seen & 1u32.checked_shl(i as u32).unwrap_or(0) == 0 {
                return Err(Error::MissingKey);
            }
        }
        Ok(())
    }

    /// Check `[* Map]` (with an optional element limit) at `depth`.
    fn check_list(&mut self, depth: u32, max: u64, keys: &[KeySpec]) -> Result<(), Error> {
        let n = self.array()?;
        if n > max {
            return Err(Error::LengthExceeded);
        }
        let inner = depth.saturating_add(1);
        for _ in 0..n {
            self.check_open(inner, keys)?;
        }
        Ok(())
    }

    /// ItemBody keys 14..=18 and 99: schema-checked here, kept raw (typed in C-04).
    fn checked_raw(&mut self, key: u64) -> Result<Option<&'a [u8]>, Error> {
        let start = self.t.pos();
        match key {
            14 => self.check_list(2, MAX_PASSWORD_HISTORY, HISTORY)?,
            15 => self.check_list(2, u64::MAX, ATTACHMENT)?,
            16 => {
                let mut probe = Dec::<B>::new(self.input.get(start..).ok_or(Error::Truncated)?);
                if probe.next()? == Token::Null {
                    self.next()?;
                } else {
                    self.check_open(2, SIGIL)?;
                }
            }
            17 => self.check_list(2, u64::MAX, APP_LINK)?,
            18 => self.check_list(2, u64::MAX, PASSKEY)?,
            99 => self.check_list(2, u64::MAX, CONFLICT)?,
            _ => return Ok(None),
        }
        Ok(Some(
            self.input
                .get(start..self.t.pos())
                .ok_or(Error::Truncated)?,
        ))
    }

    fn item_body(&mut self) -> Result<ItemBody, Error> {
        let n = self.map()?;
        let mut b = ItemBody::default();
        let (mut sv, mut ty, mut name, mut created, mut modified) = (None, None, None, None, None);
        let mut prev = None;
        for _ in 0..n {
            let (key, enc) = self.ukey(&mut prev)?;
            match key {
                1 => sv = Some(self.uint()?),
                2 => ty = Some(self.string()?),
                3 => name = Some(self.string()?),
                4 => {
                    let m = self.array()?;
                    let mut v = Vec::with_capacity(cap(m));
                    for _ in 0..m {
                        v.push(self.field()?);
                    }
                    b.fields = Some(v);
                }
                5 => {
                    let m = self.array()?;
                    let mut v = Vec::with_capacity(cap(m));
                    for _ in 0..m {
                        v.push(self.uri()?);
                    }
                    b.uris = Some(v);
                }
                6 => {
                    let m = self.array()?;
                    let mut v = Vec::with_capacity(cap(m));
                    for _ in 0..m {
                        v.push(self.string()?);
                    }
                    b.tags = Some(v);
                }
                7 => b.notes = Some(self.string()?),
                8 => b.favorite = Some(self.bool()?),
                9 => b.reprompt = Some(self.bool()?),
                10 => created = Some(self.uint()?),
                11 => modified = Some(self.uint()?),
                12 => b.trashed_at = Some(self.uint_or_null()?),
                13 => b.archived = Some(self.bool()?),
                _ => match self.checked_raw(key)? {
                    Some(raw) => {
                        b.unknown
                            .insert(RawCbor(enc.to_vec()), RawCbor(raw.to_vec()));
                    }
                    None => self.keep(&mut b.unknown, enc, 2)?,
                },
            }
        }
        b.schema_version = sv.ok_or(Error::MissingKey)?;
        b.item_type = ty.ok_or(Error::MissingKey)?;
        b.name = name.ok_or(Error::MissingKey)?;
        b.created_at = created.ok_or(Error::MissingKey)?;
        b.modified_at = modified.ok_or(Error::MissingKey)?;
        check_item_body(&b)?;
        Ok(b)
    }

    fn field(&mut self) -> Result<Field, Error> {
        let n = self.map()?;
        let (mut field_id, mut kind, mut label, mut value, mut sensitive, mut section) =
            (None, None, None, None, None, None);
        let mut unknown = Unknown::new();
        let mut prev = None;
        for _ in 0..n {
            let (key, enc) = self.ukey(&mut prev)?;
            match key {
                1 => field_id = Some(self.fixed::<8>()?),
                2 => {
                    let s = self.string()?;
                    kind = Some(match KnownKind::from_name(&s) {
                        Some(k) => FieldKind::Known(k),
                        None => FieldKind::Unknown(s),
                    });
                }
                3 => label = Some(self.string()?),
                4 => value = Some(value_from::<B>(self.raw(4)?)?),
                5 => sensitive = Some(self.bool()?),
                6 => section = Some(self.string_or_null()?),
                _ => self.keep(&mut unknown, enc, 4)?,
            }
        }
        Ok(Field {
            field_id: field_id.ok_or(Error::MissingKey)?,
            kind: kind.ok_or(Error::MissingKey)?,
            label: label.ok_or(Error::MissingKey)?,
            value: value.ok_or(Error::MissingKey)?,
            sensitive: sensitive.ok_or(Error::MissingKey)?,
            section,
            unknown,
        })
    }

    fn uri(&mut self) -> Result<Uri, Error> {
        let n = self.map()?;
        let (mut uri, mut match_mode) = (None, None);
        let mut unknown = Unknown::new();
        let mut prev = None;
        for _ in 0..n {
            let (key, enc) = self.ukey(&mut prev)?;
            match key {
                1 => uri = Some(self.string()?),
                2 => {
                    let s = self.string()?;
                    match_mode = Some(match MatchMode::from_name(&s) {
                        Some(m) => UriMatch::Known(m),
                        None => UriMatch::Unknown(s),
                    });
                }
                _ => self.keep(&mut unknown, enc, 4)?,
            }
        }
        Ok(Uri {
            uri: uri.ok_or(Error::MissingKey)?,
            match_mode,
            unknown,
        })
    }
}

/// Leaf types of the CDDL used by the schema-checked (not yet typed) `ItemBody` keys.
#[derive(Clone, Copy)]
enum Ty {
    Any,
    Uint,
    Int,
    Text,
    /// `tstr .size (lo..hi)` in bytes.
    TextLen(usize, usize),
    /// `bstr .size (lo..hi)`.
    Bytes(usize, usize),
    /// `uint / bstr .size 8` (Conflict.ref).
    UintOrId8,
}

/// `(key, required, type)` of one entry of an open map.
struct KeySpec(u64, bool, Ty);

const ANY_LEN: usize = usize::MAX;
const HISTORY: &[KeySpec] = &[KeySpec(1, true, Ty::Text), KeySpec(2, true, Ty::Uint)];
const ATTACHMENT: &[KeySpec] = &[
    KeySpec(1, true, Ty::Bytes(16, 16)),
    KeySpec(2, true, Ty::Text),
    KeySpec(3, true, Ty::Uint),
    KeySpec(4, true, Ty::Bytes(32, 32)),
    KeySpec(5, true, Ty::Bytes(32, 32)),
    KeySpec(6, false, Ty::Text),
];
const SIGIL: &[KeySpec] = &[
    KeySpec(1, true, Ty::TextLen(1, 16)),
    KeySpec(2, true, Ty::Uint),
];
const APP_LINK: &[KeySpec] = &[
    KeySpec(1, true, Ty::Text),
    KeySpec(2, true, Ty::Bytes(32, 32)),
    KeySpec(3, true, Ty::Text),
];
const PASSKEY: &[KeySpec] = &[
    KeySpec(1, true, Ty::Bytes(1, 1023)),
    KeySpec(2, true, Ty::Text),
    KeySpec(3, true, Ty::Bytes(0, 64)),
    KeySpec(4, true, Ty::Text),
    KeySpec(5, false, Ty::Text),
    KeySpec(6, true, Ty::Int),
    KeySpec(7, true, Ty::Bytes(0, ANY_LEN)),
    KeySpec(8, true, Ty::Uint),
];
const CONFLICT: &[KeySpec] = &[
    KeySpec(1, true, Ty::UintOrId8),
    KeySpec(2, true, Ty::Any),
    KeySpec(3, true, Ty::Bytes(16, 16)),
    KeySpec(4, true, Ty::Uint),
];

/// Initial capacity for a collection with a claimed element count: never more
/// than a small constant, so a length prefix cannot drive allocation.
fn cap(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX).min(16)
}

/// Classify an already validated item as a field value.
fn value_from<B: Backend>(raw: &[u8]) -> Result<FieldValue, Error> {
    Ok(match Dec::<B>::new(raw).next()? {
        Token::Text(s) => FieldValue::Text(String::from(s)),
        Token::Bool(b) => FieldValue::Bool(b),
        _ => FieldValue::Other(RawCbor(raw.to_vec())),
    })
}

// ------------------------------------------------- rules outside the CDDL
// Spec rules that one structure's bytes decide (C-02 owns them). Rules that need
// vault state (revision progression, counter succession, state_root) belong to C-04.

fn sorted_unique(ids: impl Iterator<Item = Id>) -> Result<(), Error> {
    let mut prev: Option<Id> = None;
    for id in ids {
        if prev.is_some_and(|p| p >= id) {
            return Err(Error::Rule);
        }
        prev = Some(id);
    }
    Ok(())
}

/// Spec `protocol.md` §3.7: 512, 1024, ... 16 KiB, then multiples of 16 KiB.
fn is_padding_step(n: usize) -> bool {
    ((512..=16384).contains(&n) && n.is_power_of_two()) || (n > 16384 && n.is_multiple_of(16384))
}

fn check_record(r: &Record) -> Result<(), Error> {
    if r.revision == 0 || r.base_revision == Some(0) {
        return Err(Error::IntRange);
    }
    if r.wrapped_item_key.ct.len() != SEALED_KEY_CT
        || !(MIN_BODY_CT..=MAX_BODY_CT).contains(&r.sealed_body.ct.len())
    {
        return Err(Error::WrongLength);
    }
    // record-base-below-revision, record-padding-step, record-tombstone-empty
    let body = r.sealed_body.ct.len().saturating_sub(16);
    if r.base_revision.is_some_and(|b| b >= r.revision)
        || !is_padding_step(body)
        || (r.kind == RecordKind::Tombstone && body != 512)
    {
        return Err(Error::Rule);
    }
    Ok(())
}

fn check_commit(c: &Commit) -> Result<(), Error> {
    if c.ops.len() as u64 > MAX_OPS || c.purged.len() as u64 > MAX_PURGED {
        return Err(Error::LengthExceeded);
    }
    if c.author_chain_seq > MAX_CHAIN_SEQ || c.ops.iter().any(|o| o.revision == 0) {
        return Err(Error::IntRange);
    }
    // commit-ops-sorted-unique, commit-purged-sorted-unique, commit-purged-disjoint,
    // commit-parent-hash
    sorted_unique(c.ops.iter().map(|o| o.item_id))?;
    sorted_unique(c.purged.iter().copied())?;
    if c.purged
        .iter()
        .any(|p| c.ops.binary_search_by(|o| o.item_id.cmp(p)).is_ok())
        || (c.counter == 0) != (c.parent_hash == [0; 32])
    {
        return Err(Error::Rule);
    }
    Ok(())
}

/// item-field-ids-unique.
fn check_item_body(b: &ItemBody) -> Result<(), Error> {
    if let Some(fields) = &b.fields {
        let mut ids: Vec<[u8; 8]> = fields.iter().map(|f| f.field_id).collect();
        ids.sort_unstable();
        if ids.windows(2).any(|p| matches!(p, [a, b] if a == b)) {
            return Err(Error::Rule);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- encoding

/// Entries of an open map, collected encoded and sorted before writing.
struct OpenMap<B: Backend> {
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    _b: PhantomData<B>,
}

impl<B: Backend> OpenMap<B> {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            _b: PhantomData,
        }
    }

    fn put(&mut self, key: u64, f: impl FnOnce(&mut B::W)) {
        let mut kw = B::W::new();
        kw.uint(key);
        let mut vw = B::W::new();
        f(&mut vw);
        self.entries.push((kw.finish(), vw.finish()));
    }

    fn opt<T>(&mut self, key: u64, v: &Option<T>, f: impl FnOnce(&mut B::W, &T)) {
        if let Some(v) = v {
            self.put(key, |w| f(w, v));
        }
    }

    /// Add the unknown entries, sort, write. `typed`: keys this version writes from
    /// typed fields; they must not appear among the unknown entries.
    fn finish(mut self, unknown: &Unknown, typed: &[u64], w: &mut B::W) -> Result<(), Error> {
        for (k, v) in unknown {
            match Dec::<B>::new(&k.0).next()? {
                Token::Uint(x) if typed.contains(&x) => return Err(Error::DuplicateKey),
                Token::Uint(_) => {}
                _ => return Err(Error::KeyType),
            }
            self.entries.push((k.0.clone(), v.0.clone()));
        }
        self.entries.sort_by(|a, b| a.0.cmp(&b.0));
        if self
            .entries
            .windows(2)
            .any(|p| matches!(p, [a, b] if a.0 == b.0))
        {
            return Err(Error::DuplicateKey);
        }
        w.map(self.entries.len() as u64);
        for (k, v) in &self.entries {
            w.raw(k);
            w.raw(v);
        }
        Ok(())
    }
}

fn enc_sealed<W: Writer>(w: &mut W, s: &Sealed) {
    w.array(3);
    w.bytes(&s.commit);
    w.bytes(&s.nonce);
    w.bytes(&s.ct);
}

fn enc_opt_uint<W: Writer>(w: &mut W, v: Option<u64>) {
    match v {
        Some(v) => w.uint(v),
        None => w.null(),
    }
}

fn enc_record<W: Writer>(w: &mut W, r: &Record) -> Result<(), Error> {
    check_record(r)?;
    w.array(10);
    w.uint(r.suite as u64);
    w.text("record");
    w.bytes(&r.vault_id);
    w.bytes(&r.item_id);
    w.uint(r.revision);
    enc_opt_uint(w, r.base_revision);
    w.uint(r.kind as u64);
    w.uint(u64::from(r.epoch));
    enc_sealed(w, &r.wrapped_item_key);
    enc_sealed(w, &r.sealed_body);
    Ok(())
}

fn enc_commit<W: Writer>(w: &mut W, c: &Commit) -> Result<(), Error> {
    check_commit(c)?;
    w.array(13);
    w.uint(c.suite as u64);
    w.text("commit");
    w.bytes(&c.vault_id);
    w.uint(c.counter);
    w.bytes(&c.parent_hash);
    w.uint(u64::from(c.epoch));
    w.bytes(&c.author_account_id);
    w.bytes(&c.author_device_id);
    w.uint(c.author_chain_seq);
    w.array(c.ops.len() as u64);
    for op in &c.ops {
        w.array(3);
        w.bytes(&op.item_id);
        w.uint(op.revision);
        w.bytes(&op.record_hash);
    }
    w.array(c.purged.len() as u64);
    for id in &c.purged {
        w.bytes(id);
    }
    w.bytes(&c.state_root);
    w.uint(c.time);
    Ok(())
}

fn enc_vault_heads<W: Writer>(w: &mut W, h: &VaultHeads) -> Result<(), Error> {
    if h.0.len() as u64 > MAX_HEADS {
        return Err(Error::LengthExceeded);
    }
    w.map(h.0.len() as u64);
    // BTreeMap<[u8; 16], _> iterates bytewise ascending; equal key length makes that canonical.
    for (id, head) in &h.0 {
        w.bytes(id);
        w.array(2);
        w.uint(head.counter);
        w.bytes(&head.commit_hash);
    }
    Ok(())
}

fn enc_item_body<B: Backend>(w: &mut B::W, b: &ItemBody) -> Result<(), Error> {
    let mut m = OpenMap::<B>::new();
    m.put(1, |w| w.uint(b.schema_version));
    m.put(2, |w| w.text(&b.item_type));
    m.put(3, |w| w.text(&b.name));
    let mut err = Ok(());
    m.opt(4, &b.fields, |w, v| {
        w.array(v.len() as u64);
        for f in v {
            if let Err(e) = enc_field::<B>(w, f) {
                err = Err(e);
            }
        }
    });
    err?;
    let mut err = Ok(());
    m.opt(5, &b.uris, |w, v| {
        w.array(v.len() as u64);
        for u in v {
            if let Err(e) = enc_uri::<B>(w, u) {
                err = Err(e);
            }
        }
    });
    err?;
    m.opt(6, &b.tags, |w, v| {
        w.array(v.len() as u64);
        v.iter().for_each(|t| w.text(t));
    });
    m.opt(7, &b.notes, |w, v| w.text(v));
    m.opt(8, &b.favorite, |w, v| w.bool(*v));
    m.opt(9, &b.reprompt, |w, v| w.bool(*v));
    m.put(10, |w| w.uint(b.created_at));
    m.put(11, |w| w.uint(b.modified_at));
    m.opt(12, &b.trashed_at, |w, v| enc_opt_uint(w, *v));
    m.opt(13, &b.archived, |w, v| w.bool(*v));
    m.finish(&b.unknown, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13], w)
}

fn enc_field<B: Backend>(w: &mut B::W, f: &Field) -> Result<(), Error> {
    let mut m = OpenMap::<B>::new();
    m.put(1, |w| w.bytes(&f.field_id));
    let kind = match &f.kind {
        FieldKind::Known(k) => k.name(),
        // An "unknown" kind must not be a known name: one value, one encoding.
        FieldKind::Unknown(s) if KnownKind::from_name(s).is_some() => {
            return Err(Error::InvalidValue);
        }
        FieldKind::Unknown(s) => s.as_str(),
    };
    m.put(2, |w| w.text(kind));
    m.put(3, |w| w.text(&f.label));
    if let FieldValue::Other(raw) = &f.value {
        if !matches!(value_from::<B>(&raw.0)?, FieldValue::Other(_)) {
            return Err(Error::InvalidValue);
        }
    }
    m.put(4, |w| match &f.value {
        FieldValue::Text(s) => w.text(s),
        FieldValue::Bool(b) => w.bool(*b),
        FieldValue::Other(raw) => w.raw(&raw.0),
    });
    m.put(5, |w| w.bool(f.sensitive));
    m.opt(6, &f.section, |w, v| match v {
        Some(s) => w.text(s),
        None => w.null(),
    });
    m.finish(&f.unknown, &[1, 2, 3, 4, 5, 6], w)
}

fn enc_uri<B: Backend>(w: &mut B::W, u: &Uri) -> Result<(), Error> {
    let mut m = OpenMap::<B>::new();
    m.put(1, |w| w.text(&u.uri));
    let mode = match &u.match_mode {
        None => None,
        Some(UriMatch::Known(k)) => Some(k.name()),
        Some(UriMatch::Unknown(s)) if MatchMode::from_name(s).is_some() => {
            return Err(Error::InvalidValue);
        }
        Some(UriMatch::Unknown(s)) => Some(s.as_str()),
    };
    m.opt(2, &mode, |w, v| w.text(v));
    m.finish(&u.unknown, &[1, 2], w)
}

// ---------------------------------------------------------------- public API

fn sized(input: &[u8], max: usize) -> Result<(), Error> {
    if input.len() > max {
        Err(Error::TooLarge)
    } else {
        Ok(())
    }
}

impl<B: Backend> Codec<B> {
    /// Check that `input` is exactly one item of the deterministic profile (any shape).
    pub fn validate(input: &[u8]) -> Result<(), Error> {
        let mut d = Dec::<B>::new(input);
        d.walk(1)?;
        d.end()
    }

    /// Validate and wrap one item for use in an `unknown` map or slot.
    pub fn raw(input: &[u8]) -> Result<RawCbor, Error> {
        sized(input, MAX_ITEM_BODY_BYTES)?;
        Self::validate(input)?;
        Ok(RawCbor(input.to_vec()))
    }

    pub fn decode_record(input: &[u8]) -> Result<Record, Error> {
        sized(input, MAX_RECORD_BYTES)?;
        let mut d = Dec::<B>::new(input);
        let r = d.record()?;
        d.end()?;
        check_record(&r)?;
        Ok(r)
    }

    pub fn encode_record(r: &Record) -> Result<Vec<u8>, Error> {
        let mut w = B::W::new();
        enc_record(&mut w, r)?;
        let out = w.finish();
        sized(&out, MAX_RECORD_BYTES)?;
        Ok(out)
    }

    pub fn decode_commit(input: &[u8]) -> Result<Commit, Error> {
        sized(input, MAX_COMMIT_BYTES)?;
        let mut d = Dec::<B>::new(input);
        let c = d.commit()?;
        d.end()?;
        check_commit(&c)?;
        Ok(c)
    }

    pub fn encode_commit(c: &Commit) -> Result<Vec<u8>, Error> {
        let mut w = B::W::new();
        enc_commit(&mut w, c)?;
        Ok(w.finish())
    }

    pub fn decode_vault_heads(input: &[u8]) -> Result<VaultHeads, Error> {
        sized(input, MAX_HEADS_BYTES)?;
        let mut d = Dec::<B>::new(input);
        let h = d.vault_heads()?;
        d.end()?;
        Ok(h)
    }

    pub fn encode_vault_heads(h: &VaultHeads) -> Result<Vec<u8>, Error> {
        let mut w = B::W::new();
        enc_vault_heads(&mut w, h)?;
        Ok(w.finish())
    }

    pub fn decode_item_body(input: &[u8]) -> Result<ItemBody, Error> {
        sized(input, MAX_ITEM_BODY_BYTES)?;
        let mut d = Dec::<B>::new(input);
        let b = d.item_body()?;
        d.end()?;
        Ok(b)
    }

    /// Encode an item body. The output is decoded again and must give back `b`: raw entries
    /// moved to a deeper position, schema-checked keys 14..=18 and 99 with a wrong shape,
    /// and duplicate field ids are refused here instead of producing undecodable bytes.
    pub fn encode_item_body(b: &ItemBody) -> Result<Vec<u8>, Error> {
        let mut w = B::W::new();
        enc_item_body::<B>(&mut w, b)?;
        let out = w.finish();
        sized(&out, MAX_ITEM_BODY_BYTES)?;
        if Self::decode_item_body(&out)? != *b {
            return Err(Error::InvalidValue);
        }
        Ok(out)
    }
}
