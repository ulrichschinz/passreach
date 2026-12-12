// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The schema layer's building blocks: the [`Wire`] trait, the crate-private
//! `Schema`/`Codec` traits that every structure implements, the codecs for
//! CDDL leaf types and the public value types [`RawCbor`], [`Secret`],
//! [`SecretBytes`], [`SecretString`], [`Embedded`], [`Signed`] and
//! [`Signature`].

use crate::cbor::{Reader, Token, Writer, validate};
use crate::error::{DecodeError, EncodeError};
use crate::limits::{MAX_SIGNATURE, MIN_SIGNATURE};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

/// Implemented by every structure of `spec/cddl/`.
///
/// Decoding is strict: the input must be exactly one item of the
/// deterministic profile, match the structure's CDDL rule, and keep every
/// rule outside the CDDL that `pr-format` owns. Open structures preserve
/// unknown entries byte for byte. Encoding is canonical and refuses values
/// that would not decode to themselves (ADR 0520).
pub trait Wire: Sized {
    /// The CDDL rule name, as in `spec/cddl/` and `spec/vectors/`.
    const NAME: &'static str;
    /// Upper bound of the encoded size (`protocol.md` §2.4, ADR 0522).
    const MAX_BYTES: usize;

    /// Strict decode of exactly one item.
    ///
    /// # Errors
    /// The reason the input is not a valid encoding of this structure.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError>;

    /// Canonical encoding. The output is decoded again and must give back
    /// the same value.
    ///
    /// # Errors
    /// The value breaks a limit, a CDDL constraint or a rule, or has no
    /// canonical form of its own.
    fn encode(&self) -> Result<Vec<u8>, EncodeError>;
}

/// A structure or leaf type that reads and writes itself.
pub(crate) trait Schema: Sized {
    /// Read one value; the input has already passed the profile walker.
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError>;
    /// Write the canonical encoding. Never fails: whatever is written is
    /// decoded again by `encode_top`, which refuses bad values.
    fn write(&self, w: &mut Writer);
}

/// A codec for values of type `Value`: either a [`Schema`] type itself or an
/// adapter that adds a CDDL constraint (range, size, count) to a plain type.
pub(crate) trait Codec {
    /// The Rust type read and written.
    type Value;
    /// Read one value.
    fn read_value(r: &mut Reader<'_>) -> Result<Self::Value, DecodeError>;
    /// Write one value.
    fn write_value(v: &Self::Value, w: &mut Writer);
}

impl<T: Schema> Codec for T {
    type Value = T;
    fn read_value(r: &mut Reader<'_>) -> Result<T, DecodeError> {
        T::read(r)
    }
    fn write_value(v: &T, w: &mut Writer) {
        v.write(w);
    }
}

/// Top-level decode: size limit, profile, schema, no trailing bytes.
pub(crate) fn decode_top<T: Schema>(bytes: &[u8], max: usize) -> Result<T, DecodeError> {
    if bytes.len() > max {
        return Err(DecodeError::TooLarge);
    }
    validate(bytes)?;
    let mut r = Reader::new(bytes);
    let v = T::read(&mut r)?;
    r.end()?;
    Ok(v)
}

/// Top-level encode with the self-check of ADR 0520.
pub(crate) fn encode_top<T: Schema + PartialEq>(v: &T, max: usize) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    v.write(&mut w);
    let out = w.finish();
    let back: T = decode_top(&out, max)?;
    if back == *v {
        Ok(out)
    } else {
        Err(EncodeError::NotCanonical)
    }
}

/// Initial capacity for a collection with a claimed element count: never more
/// than a small constant, so a length prefix cannot drive allocation.
fn cap(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX).min(16)
}

/// `true` if `n` lies in `min..=max`.
fn in_range(n: u64, min: usize, max: usize) -> bool {
    n >= min as u64 && n <= max as u64
}

// ------------------------------------------------------------ leaf types --

impl Schema for u64 {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.uint()
    }
    fn write(&self, w: &mut Writer) {
        w.uint(*self);
    }
}

impl Schema for bool {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.next()? {
            Token::Bool(b) => Ok(b),
            _ => Err(DecodeError::WrongType),
        }
    }
    fn write(&self, w: &mut Writer) {
        w.bool(*self);
    }
}

/// CDDL `int`: the full CBOR integer range −2^64 … 2^64 − 1.
impl Schema for i128 {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.next()? {
            Token::Uint(v) => Ok(i128::from(v)),
            Token::Nint(n) => Ok(-1 - i128::from(n)),
            _ => Err(DecodeError::WrongType),
        }
    }
    fn write(&self, w: &mut Writer) {
        w.int(*self);
    }
}

impl Schema for String {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.text().map(String::from)
    }
    fn write(&self, w: &mut Writer) {
        w.text(self);
    }
}

/// `bstr .size N`.
impl<const N: usize> Schema for [u8; N] {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        <[u8; N]>::try_from(r.bytes()?).map_err(|_| DecodeError::WrongLength)
    }
    fn write(&self, w: &mut Writer) {
        w.bytes(self);
    }
}

/// `T / nil`.
impl<T: Schema> Schema for Option<T> {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        if r.null()? {
            Ok(None)
        } else {
            T::read(r).map(Some)
        }
    }
    fn write(&self, w: &mut Writer) {
        match self {
            Some(v) => v.write(w),
            None => w.null(),
        }
    }
}

/// `[* T]` without a bound.
impl<T: Schema> Schema for Vec<T> {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let n = r.array()?;
        let mut v = Vec::with_capacity(cap(n));
        for _ in 0..n {
            v.push(T::read(r)?);
        }
        Ok(v)
    }
    fn write(&self, w: &mut Writer) {
        w.array(self.len());
        for x in self {
            x.write(w);
        }
    }
}

// -------------------------------------------------------------- adapters --

/// `u32 = uint .le 4294967295`.
pub(crate) struct U32;

impl Codec for U32 {
    type Value = u32;
    fn read_value(r: &mut Reader<'_>) -> Result<u32, DecodeError> {
        u32::try_from(r.uint()?).map_err(|_| DecodeError::IntRange)
    }
    fn write_value(v: &u32, w: &mut Writer) {
        w.uint(u64::from(*v));
    }
}

/// `uint .and MIN..MAX` (inclusive).
pub(crate) struct UintIn<const MIN: u64, const MAX: u64>;

impl<const MIN: u64, const MAX: u64> Codec for UintIn<MIN, MAX> {
    type Value = u64;
    fn read_value(r: &mut Reader<'_>) -> Result<u64, DecodeError> {
        let v = r.uint()?;
        if (MIN..=MAX).contains(&v) {
            Ok(v)
        } else {
            Err(DecodeError::IntRange)
        }
    }
    fn write_value(v: &u64, w: &mut Writer) {
        w.uint(*v);
    }
}

/// `tstr .size (MIN..MAX)` in bytes (inclusive).
pub(crate) struct TextLen<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> Codec for TextLen<MIN, MAX> {
    type Value = String;
    fn read_value(r: &mut Reader<'_>) -> Result<String, DecodeError> {
        let s = r.text()?;
        if (MIN..=MAX).contains(&s.len()) {
            Ok(String::from(s))
        } else {
            Err(DecodeError::WrongLength)
        }
    }
    fn write_value(v: &String, w: &mut Writer) {
        w.text(v);
    }
}

/// `bstr .size (MIN..MAX)` (inclusive).
pub(crate) struct Bytes<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> Codec for Bytes<MIN, MAX> {
    type Value = Vec<u8>;
    fn read_value(r: &mut Reader<'_>) -> Result<Vec<u8>, DecodeError> {
        let b = r.bytes()?;
        if (MIN..=MAX).contains(&b.len()) {
            Ok(b.to_vec())
        } else {
            Err(DecodeError::WrongLength)
        }
    }
    fn write_value(v: &Vec<u8>, w: &mut Writer) {
        w.bytes(v);
    }
}

/// `[MIN*MAX C]`. The count is checked before any element is read.
pub(crate) struct List<C, const MIN: usize, const MAX: usize>(PhantomData<C>);

impl<C: Codec, const MIN: usize, const MAX: usize> Codec for List<C, MIN, MAX> {
    type Value = Vec<C::Value>;
    fn read_value(r: &mut Reader<'_>) -> Result<Self::Value, DecodeError> {
        let n = r.array()?;
        if !in_range(n, MIN, MAX) {
            return Err(DecodeError::CountRange);
        }
        let mut v = Vec::with_capacity(cap(n));
        for _ in 0..n {
            v.push(C::read_value(r)?);
        }
        Ok(v)
    }
    fn write_value(v: &Self::Value, w: &mut Writer) {
        w.array(v.len());
        for x in v {
            C::write_value(x, w);
        }
    }
}

/// `C / nil`.
pub(crate) struct Nullable<C>(PhantomData<C>);

impl<C: Codec> Codec for Nullable<C> {
    type Value = Option<C::Value>;
    fn read_value(r: &mut Reader<'_>) -> Result<Self::Value, DecodeError> {
        if r.null()? {
            Ok(None)
        } else {
            C::read_value(r).map(Some)
        }
    }
    fn write_value(v: &Self::Value, w: &mut Writer) {
        match v {
            Some(x) => C::write_value(x, w),
            None => w.null(),
        }
    }
}

/// `{ MIN*MAX uint => C }`; the profile walker has checked key order.
pub(crate) struct UintMap<C, const MIN: usize, const MAX: usize>(PhantomData<C>);

impl<C: Codec, const MIN: usize, const MAX: usize> Codec for UintMap<C, MIN, MAX> {
    type Value = BTreeMap<u64, C::Value>;
    fn read_value(r: &mut Reader<'_>) -> Result<Self::Value, DecodeError> {
        let n = r.map()?;
        if !in_range(n, MIN, MAX) {
            return Err(DecodeError::CountRange);
        }
        let mut m = BTreeMap::new();
        for _ in 0..n {
            let k = r.ukey()?;
            m.insert(k, C::read_value(r)?);
        }
        Ok(m)
    }
    fn write_value(v: &Self::Value, w: &mut Writer) {
        // Encoded unsigned integers sort bytewise like their values.
        w.map(v.len());
        for (k, x) in v {
            w.uint(*k);
            C::write_value(x, w);
        }
    }
}

// ------------------------------------------------------------- RawCbor --

/// One validated item of the deterministic profile, kept as its bytes: the
/// value of an unknown entry of an open map, or of an `any` slot.
///
/// Holding one proves the bytes were checked against the profile. Writing it
/// back reproduces them exactly. Its `Debug` output shows only the length
/// and its bytes are wiped on drop, because unknown values may hold secrets;
/// its equality and ordering are not constant-time.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawCbor(Vec<u8>);

impl RawCbor {
    /// Validate `bytes` as exactly one item of the profile and keep them.
    ///
    /// # Errors
    /// The profile rule the bytes break.
    pub fn new(bytes: &[u8]) -> Result<Self, DecodeError> {
        validate(bytes)?;
        Ok(Self(bytes.to_vec()))
    }

    /// The encoded item.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The item is `null`.
    #[must_use]
    pub fn is_null(&self) -> bool {
        self.0 == [0xf6]
    }
}

/// Unknown entries and `any` slots may hold secrets (a losing password in a
/// merge conflict), so the bytes are overwritten on drop like a
/// [`SecretBytes`], best effort (ADR 0523).
impl Drop for RawCbor {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

impl fmt::Debug for RawCbor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawCbor({} bytes)", self.0.len())
    }
}

impl Schema for RawCbor {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self(r.raw()?.to_vec()))
    }
    fn write(&self, w: &mut Writer) {
        w.raw(&self.0);
    }
}

/// Unknown entries of an open map: integer key → preserved value.
pub type Unknown = BTreeMap<u64, RawCbor>;

// ------------------------------------------------------------- secrets --

/// Overwrites the whole allocation of `v` (length and spare capacity) with
/// zeros and empties it. Safe code only: after `clear` every byte of the
/// allocation is spare capacity, which `spare_capacity_mut` exposes.
fn wipe_vec(v: &mut Vec<u8>) {
    v.clear();
    for b in v.spare_capacity_mut() {
        b.write(0);
    }
    core::hint::black_box(v);
}

/// Constant-time comparison of two equally long byte slices: no branch on
/// the content, no early exit.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    core::hint::black_box(diff) == 0
}

/// A fixed-size secret (key, seed, token).
///
/// - `Debug` prints the size only; there is no `Display`.
/// - Equality compares every byte without stopping at the first difference.
/// - The bytes are overwritten with zeros on drop, best effort (ADR 0523).
/// - The bytes are private: [`Secret::expose`] lends them, nothing moves
///   them out unwiped.
/// - `Clone` is implemented by hand (structures holding secrets are `Clone`);
///   each copy wipes itself on drop like the original.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Wrap secret bytes. The array passed in is a copy the caller still owns.
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// The secret bytes.
    #[must_use]
    pub const fn expose(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> Clone for Secret<N> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl<const N: usize> PartialEq for Secret<N> {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl<const N: usize> Eq for Secret<N> {}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(..)")
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&mut self.0);
    }
}

impl<const N: usize> Schema for Secret<N> {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        <[u8; N] as Schema>::read(r).map(Self)
    }
    fn write(&self, w: &mut Writer) {
        w.bytes(&self.0);
    }
}

/// A variable-length secret byte string (passkey private key, the exact
/// bytes of a pending rekey request that carry `k_auth`, credential ids).
///
/// Same guarantees as [`Secret`]: `Debug` prints the length only, equality
/// compares the length and then every byte without an early exit, the
/// whole allocation (including spare capacity) is overwritten on drop, best
/// effort (ADR 0523), and the bytes cannot be moved out.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Take ownership of secret bytes. Copies the caller made before (and
    /// earlier allocations of this `Vec`) are not wiped.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copy secret bytes into a new allocation of exactly their length.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// The secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes (not secret).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// No bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        Self::from_slice(&self.0)
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && ct_eq(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes({} bytes)", self.0.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

impl Schema for SecretBytes {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.bytes().map(Self::from_slice)
    }
    fn write(&self, w: &mut Writer) {
        w.bytes(&self.0);
    }
}

/// `bstr .size (MIN..MAX)` (inclusive) held as [`SecretBytes`].
pub(crate) struct SecretBytesIn<const MIN: usize, const MAX: usize>;

impl<const MIN: usize, const MAX: usize> Codec for SecretBytesIn<MIN, MAX> {
    type Value = SecretBytes;
    fn read_value(r: &mut Reader<'_>) -> Result<SecretBytes, DecodeError> {
        let b = r.bytes()?;
        if (MIN..=MAX).contains(&b.len()) {
            Ok(SecretBytes::from_slice(b))
        } else {
            Err(DecodeError::WrongLength)
        }
    }
    fn write_value(v: &SecretBytes, w: &mut Writer) {
        w.bytes(&v.0);
    }
}

/// Secret or sensitive text a user entered: passwords and other field
/// values, notes, password history, field labels, item and vault names,
/// URIs, tags, file names, passkey account names.
///
/// Same guarantees as [`SecretBytes`]: `Debug` prints the length only (no
/// `Display`), equality has no early exit inside equally long values, the
/// whole allocation is overwritten on drop (best effort, ADR 0523), and the
/// text cannot be moved out.
pub struct SecretString(String);

impl SecretString {
    /// Take ownership of the text. Earlier copies are not wiped.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Length in bytes (not secret).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Empty text.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self(String::from(s))
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self::from(self.0.as_str())
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len() && ct_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretString({} bytes)", self.0.len())
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // `into_bytes` keeps the allocation, so this wipes the text's memory.
        wipe_vec(&mut core::mem::take(&mut self.0).into_bytes());
    }
}

impl Schema for SecretString {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.text().map(Self::from)
    }
    fn write(&self, w: &mut Writer) {
        w.text(&self.0);
    }
}

// ----------------------------------------------------------- Signature --

/// A composite signature (`signature = bstr .size (4635..4730)`, ADR 0107).
///
/// `pr-format` never verifies signatures (that is `pr-crypto` and
/// `pr-account`); signature bytes are never a hash input or an identifier
/// (`protocol.md` §2.6).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(pub Vec<u8>);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({} bytes)", self.0.len())
    }
}

impl Schema for Signature {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Bytes::<MIN_SIGNATURE, MAX_SIGNATURE>::read_value(r).map(Self)
    }
    fn write(&self, w: &mut Writer) {
        w.bytes(&self.0);
    }
}

// ------------------------------------------------------------ Embedded --

/// `#6.24(bstr .cbor T)`: the embedded bytes exactly as received, and their
/// decoded value.
///
/// The bytes and the value cannot disagree: they are only set together, by
/// decoding or by [`Embedded::new`], which encodes once. Hashes and
/// signatures are computed over [`Embedded::hash_input`], never over a
/// re-encoding (`protocol.md` §2.6).
#[derive(Clone, PartialEq, Eq)]
pub struct Embedded<T> {
    raw: Vec<u8>,
    value: T,
}

/// Prints the decoded value (whose own `Debug` redacts secrets) and only
/// the length of the embedded bytes.
impl<T: fmt::Debug> fmt::Debug for Embedded<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Embedded")
            .field("raw", &format_args!("{} bytes", self.raw.len()))
            .field("value", &self.value)
            .finish()
    }
}

impl<T: Wire> Embedded<T> {
    /// Encode `value` once and keep both.
    ///
    /// # Errors
    /// As [`Wire::encode`].
    pub fn new(value: T) -> Result<Self, EncodeError> {
        let raw = value.encode()?;
        Ok(Self { raw, value })
    }

    /// Decode embedded content bytes (without the tag) and keep them.
    ///
    /// # Errors
    /// As [`Wire::decode`].
    pub fn from_content(raw: &[u8]) -> Result<Self, DecodeError> {
        let value = T::decode(raw)?;
        Ok(Self {
            raw: raw.to_vec(),
            value,
        })
    }
}

impl<T> Embedded<T> {
    /// The embedded bytes, as received.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The input of every hash and signature over this object: the embedded
    /// bytes, without tag and without any signature.
    #[must_use]
    pub fn hash_input(&self) -> &[u8] {
        &self.raw
    }

    /// The decoded value.
    #[must_use]
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// The decoded value, dropping the bytes.
    #[must_use]
    pub fn into_value(self) -> T {
        self.value
    }
}

impl<T: Schema> Schema for Embedded<T> {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let raw = r.embedded()?;
        let mut sub = Reader::new(raw);
        let value = T::read(&mut sub)?;
        sub.end()?;
        Ok(Self {
            raw: raw.to_vec(),
            value,
        })
    }
    fn write(&self, w: &mut Writer) {
        w.embedded(&self.raw);
    }
}

// -------------------------------------------------------------- Signed --

/// A signed object with one signature: `[#6.24(bstr .cbor T), signature]`
/// (`SignedCommit`, `SignedMemberLogEntry`, `SignedVaultKeyGrant`,
/// `SignedContactCard`).
///
/// `pr-format` does not verify the signature; it keeps the embedded bytes
/// for `pr-crypto`/`pr-account` to verify and hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<T> {
    /// The signed content, with its bytes as received.
    pub content: Embedded<T>,
    /// The signature over the content bytes.
    pub signature: Signature,
}

impl<T> Signed<T> {
    /// The input of every hash that refers to this object: the embedded
    /// content bytes. Never covers the signature (`protocol.md` §2.6).
    #[must_use]
    pub fn hash_input(&self) -> &[u8] {
        self.content.hash_input()
    }
}

impl<T: Schema> Schema for Signed<T> {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.array_exact(2)?;
        Ok(Self {
            content: Schema::read(r)?,
            signature: Schema::read(r)?,
        })
    }
    fn write(&self, w: &mut Writer) {
        w.array(2);
        self.content.write(w);
        self.signature.write(w);
    }
}
