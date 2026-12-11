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

    /// Read a map key (unsigned integer or byte string) and enforce strictly
    /// ascending bytewise order of the encoded keys (RFC 8949 §4.2.1).
    fn key(&mut self, prev: &mut Option<&'a [u8]>) -> Result<(Token<'a>, &'a [u8]), Error> {
        let start = self.t.pos();
        let tok = self.next()?;
        if !matches!(tok, Token::Uint(_) | Token::Bytes(_)) {
            return Err(Error::KeyType);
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

    /// Validate one item of any shape at nesting `depth`. Recursion is bounded by `MAX_DEPTH`.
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
                for _ in 0..n {
                    self.key(&mut prev)?;
                    self.walk(inner)?;
                }
                Ok(())
            }
            // `next` lets only tag 24 through: embedded CBOR, validated like everything else.
            Token::Tag(_) => {
                if inner > MAX_DEPTH {
                    return Err(Error::DepthExceeded);
                }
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
            1 => Ok(Suite::Pr1),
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

    fn sealed(&mut self) -> Result<Sealed, Error> {
        let n = self.map()?;
        let (mut commit, mut nonce, mut ct) = (None, None, None);
        let mut prev = None;
        for _ in 0..n {
            match self.key(&mut prev)?.0 {
                Token::Uint(1) => commit = Some(self.fixed::<32>()?),
                Token::Uint(2) => nonce = Some(self.fixed::<24>()?),
                Token::Uint(3) => ct = Some(self.bytes()?.to_vec()),
                Token::Uint(_) => return Err(Error::UnknownKey),
                _ => return Err(Error::KeyType),
            }
        }
        Ok(Sealed {
            commit: commit.ok_or(Error::MissingKey)?,
            nonce: nonce.ok_or(Error::MissingKey)?,
            ct: ct.ok_or(Error::MissingKey)?,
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
            revision: self.uint()?,
            base_revision: self.uint_or_null()?,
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
                revision: self.uint()?,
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
                Token::Bytes(b) => Id::try_from(b).map_err(|_| Error::WrongLength)?,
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

    fn item_body(&mut self) -> Result<ItemBody, Error> {
        let n = self.map()?;
        let mut b = ItemBody::default();
        let mut prev = None;
        for _ in 0..n {
            let (key, enc) = self.key(&mut prev)?;
            match key {
                Token::Uint(1) => b.schema_version = Some(self.u32()?),
                Token::Uint(2) => b.item_type = Some(self.string()?),
                Token::Uint(3) => b.name = Some(self.string()?),
                Token::Uint(4) => {
                    let m = self.array()?;
                    let mut v = Vec::with_capacity(cap(m));
                    for _ in 0..m {
                        v.push(self.field()?);
                    }
                    b.fields = Some(v);
                }
                Token::Uint(5) => {
                    let m = self.array()?;
                    let mut v = Vec::with_capacity(cap(m));
                    for _ in 0..m {
                        v.push(self.uri()?);
                    }
                    b.uris = Some(v);
                }
                Token::Uint(6) => {
                    let m = self.array()?;
                    let mut v = Vec::with_capacity(cap(m));
                    for _ in 0..m {
                        v.push(self.string()?);
                    }
                    b.tags = Some(v);
                }
                Token::Uint(7) => b.notes = Some(self.string()?),
                Token::Uint(8) => b.favorite = Some(self.bool()?),
                Token::Uint(9) => b.reprompt = Some(self.bool()?),
                Token::Uint(10) => b.created_at = Some(self.uint()?),
                Token::Uint(11) => b.modified_at = Some(self.uint()?),
                Token::Uint(12) => b.trashed_at = Some(self.uint_or_null()?),
                Token::Uint(13) => b.archived = Some(self.bool()?),
                _ => self.keep(&mut b.unknown, enc, 2)?,
            }
        }
        Ok(b)
    }

    fn field(&mut self) -> Result<Field, Error> {
        let n = self.map()?;
        let mut field_id = None;
        let (mut kind, mut label, mut value, mut sensitive, mut section) =
            (None, None, None, None, None);
        let mut unknown = Unknown::new();
        let mut prev = None;
        for _ in 0..n {
            let (key, enc) = self.key(&mut prev)?;
            match key {
                Token::Uint(1) => field_id = Some(self.fixed::<8>()?),
                Token::Uint(2) => kind = Some(kind_from::<B>(self.raw(4)?)?),
                Token::Uint(3) => label = Some(self.string()?),
                Token::Uint(4) => value = Some(value_from::<B>(self.raw(4)?)?),
                Token::Uint(5) => sensitive = Some(self.bool()?),
                Token::Uint(6) => section = Some(self.string_or_null()?),
                _ => self.keep(&mut unknown, enc, 4)?,
            }
        }
        let field_id = field_id.ok_or(Error::MissingKey)?;
        Ok(Field {
            field_id,
            kind,
            label,
            value,
            sensitive,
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
            let (key, enc) = self.key(&mut prev)?;
            match key {
                Token::Uint(1) => uri = Some(self.string()?),
                Token::Uint(2) => match_mode = Some(match_from::<B>(self.raw(4)?)?),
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

/// Initial capacity for a collection with a claimed element count: never more
/// than a small constant, so a length prefix cannot drive allocation.
fn cap(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX).min(16)
}

/// Classify an already validated item as a field kind.
fn kind_from<B: Backend>(raw: &[u8]) -> Result<FieldKind, Error> {
    let mut d = Dec::<B>::new(raw);
    match d.next()? {
        Token::Uint(c) => {
            if let Some(k) = KnownKind::from_code(c) {
                return Ok(FieldKind::Known(k));
            }
        }
        Token::Array(2) => {
            if let (Ok(Token::Uint(KnownKind::LINKED_CODE)), Ok(Token::Bytes(b))) =
                (d.next(), d.next())
            {
                if let Ok(id) = <[u8; 8]>::try_from(b) {
                    return Ok(FieldKind::Linked(id));
                }
            }
        }
        _ => {}
    }
    Ok(FieldKind::Unknown(RawCbor(raw.to_vec())))
}

/// Classify an already validated item as a field value.
fn value_from<B: Backend>(raw: &[u8]) -> Result<FieldValue, Error> {
    Ok(match Dec::<B>::new(raw).next()? {
        Token::Text(s) => FieldValue::Text(String::from(s)),
        Token::Bool(b) => FieldValue::Bool(b),
        _ => FieldValue::Other(RawCbor(raw.to_vec())),
    })
}

/// Classify an already validated item as a URI match mode.
fn match_from<B: Backend>(raw: &[u8]) -> Result<UriMatch, Error> {
    if let Token::Uint(c) = Dec::<B>::new(raw).next()? {
        if let Some(m) = MatchMode::from_code(c) {
            return Ok(UriMatch::Known(m));
        }
    }
    Ok(UriMatch::Unknown(RawCbor(raw.to_vec())))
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

    fn put(
        &mut self,
        key: u64,
        f: impl FnOnce(&mut B::W) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut kw = B::W::new();
        kw.uint(key);
        let mut vw = B::W::new();
        f(&mut vw)?;
        self.entries.push((kw.finish(), vw.finish()));
        Ok(())
    }

    fn opt<T>(
        &mut self,
        key: u64,
        v: &Option<T>,
        f: impl FnOnce(&mut B::W, &T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match v {
            Some(v) => self.put(key, |w| f(w, v)),
            None => Ok(()),
        }
    }

    /// Add the unknown entries, sort, write. `known_max`: keys 1..=known_max are typed
    /// and must not appear among the unknown entries.
    fn finish(mut self, unknown: &Unknown, known_max: u64, w: &mut B::W) -> Result<(), Error> {
        for (k, v) in unknown {
            match Dec::<B>::new(&k.0).next()? {
                Token::Uint(x) if (1..=known_max).contains(&x) => return Err(Error::DuplicateKey),
                Token::Uint(_) | Token::Bytes(_) => {}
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
    w.map(3);
    w.uint(1);
    w.bytes(&s.commit);
    w.uint(2);
    w.bytes(&s.nonce);
    w.uint(3);
    w.bytes(&s.ct);
}

fn enc_opt_uint<W: Writer>(w: &mut W, v: Option<u64>) {
    match v {
        Some(v) => w.uint(v),
        None => w.null(),
    }
}

fn enc_record<W: Writer>(w: &mut W, r: &Record) {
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
}

fn enc_commit<W: Writer>(w: &mut W, c: &Commit) -> Result<(), Error> {
    if c.ops.len() as u64 > MAX_OPS || c.purged.len() as u64 > MAX_PURGED {
        return Err(Error::LengthExceeded);
    }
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

// `&String` so the function fits `OpenMap::opt` for `Option<String>`.
#[allow(clippy::ptr_arg)]
fn enc_text<W: Writer>(w: &mut W, s: &String) -> Result<(), Error> {
    w.text(s);
    Ok(())
}

fn enc_bool<W: Writer>(w: &mut W, b: &bool) -> Result<(), Error> {
    w.bool(*b);
    Ok(())
}

fn enc_uint<W: Writer>(w: &mut W, v: &u64) -> Result<(), Error> {
    w.uint(*v);
    Ok(())
}

fn enc_item_body<B: Backend>(w: &mut B::W, b: &ItemBody) -> Result<(), Error> {
    let mut m = OpenMap::<B>::new();
    m.opt(1, &b.schema_version, |w, v| enc_uint(w, &u64::from(*v)))?;
    m.opt(2, &b.item_type, enc_text)?;
    m.opt(3, &b.name, enc_text)?;
    m.opt(4, &b.fields, |w, v| {
        w.array(v.len() as u64);
        v.iter().try_for_each(|f| enc_field::<B>(w, f))
    })?;
    m.opt(5, &b.uris, |w, v| {
        w.array(v.len() as u64);
        v.iter().try_for_each(|u| enc_uri::<B>(w, u))
    })?;
    m.opt(6, &b.tags, |w, v| {
        w.array(v.len() as u64);
        v.iter().try_for_each(|t| enc_text(w, t))
    })?;
    m.opt(7, &b.notes, enc_text)?;
    m.opt(8, &b.favorite, enc_bool)?;
    m.opt(9, &b.reprompt, enc_bool)?;
    m.opt(10, &b.created_at, enc_uint)?;
    m.opt(11, &b.modified_at, enc_uint)?;
    m.opt(12, &b.trashed_at, |w, v| {
        enc_opt_uint(w, *v);
        Ok(())
    })?;
    m.opt(13, &b.archived, enc_bool)?;
    m.finish(&b.unknown, 13, w)
}

fn enc_field<B: Backend>(w: &mut B::W, f: &Field) -> Result<(), Error> {
    let mut m = OpenMap::<B>::new();
    m.put(1, |w| {
        w.bytes(&f.field_id);
        Ok(())
    })?;
    m.opt(2, &f.kind, |w, k| {
        match k {
            FieldKind::Known(k) => w.uint(*k as u64),
            FieldKind::Linked(id) => {
                w.array(2);
                w.uint(KnownKind::LINKED_CODE);
                w.bytes(id);
            }
            FieldKind::Unknown(raw) => {
                // An "unknown" slot must not hold something that has a typed form,
                // otherwise two values would share one encoding.
                if !matches!(kind_from::<B>(&raw.0)?, FieldKind::Unknown(_)) {
                    return Err(Error::InvalidValue);
                }
                w.raw(&raw.0);
            }
        }
        Ok(())
    })?;
    m.opt(3, &f.label, enc_text)?;
    m.opt(4, &f.value, |w, v| {
        match v {
            FieldValue::Text(s) => w.text(s),
            FieldValue::Bool(b) => w.bool(*b),
            FieldValue::Other(raw) => {
                if !matches!(value_from::<B>(&raw.0)?, FieldValue::Other(_)) {
                    return Err(Error::InvalidValue);
                }
                w.raw(&raw.0);
            }
        }
        Ok(())
    })?;
    m.opt(5, &f.sensitive, enc_bool)?;
    m.opt(6, &f.section, |w, v| {
        match v {
            Some(s) => w.text(s),
            None => w.null(),
        }
        Ok(())
    })?;
    m.finish(&f.unknown, 6, w)
}

fn enc_uri<B: Backend>(w: &mut B::W, u: &Uri) -> Result<(), Error> {
    let mut m = OpenMap::<B>::new();
    m.put(1, |w| enc_text(w, &u.uri))?;
    m.opt(2, &u.match_mode, |w, v| {
        match v {
            UriMatch::Known(k) => w.uint(*k as u64),
            UriMatch::Unknown(raw) => {
                if !matches!(match_from::<B>(&raw.0)?, UriMatch::Unknown(_)) {
                    return Err(Error::InvalidValue);
                }
                w.raw(&raw.0);
            }
        }
        Ok(())
    })?;
    m.finish(&u.unknown, 2, w)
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
    /// Check that `input` is exactly one deterministic CBOR item (any shape).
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
        Ok(r)
    }

    pub fn encode_record(r: &Record) -> Result<Vec<u8>, Error> {
        let mut w = B::W::new();
        enc_record(&mut w, r);
        let out = w.finish();
        sized(&out, MAX_RECORD_BYTES)?;
        Ok(out)
    }

    pub fn decode_commit(input: &[u8]) -> Result<Commit, Error> {
        sized(input, MAX_COMMIT_BYTES)?;
        let mut d = Dec::<B>::new(input);
        let c = d.commit()?;
        d.end()?;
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

    /// Encode an item body. The output is re-validated by the strict walker, so
    /// raw values moved to a deeper position cannot smuggle in excessive nesting.
    pub fn encode_item_body(b: &ItemBody) -> Result<Vec<u8>, Error> {
        let mut w = B::W::new();
        enc_item_body::<B>(&mut w, b)?;
        let out = w.finish();
        sized(&out, MAX_ITEM_BODY_BYTES)?;
        Self::validate(&out)?;
        Ok(out)
    }
}
