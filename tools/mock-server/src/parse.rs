// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Typed views of the signed structures the mock needs to look into.
//! Inputs have passed the schema check; these helpers stay defensive anyway:
//! their refusals are not reachable through the API (ADR 0503).

use crate::cbor::{Value, encode};
use crate::error::{ApiError, ApiResult};
use crate::util::h;

/// A 16-byte id.
pub type Id = [u8; 16];
/// A 32-byte hash.
pub type Hash = [u8; 32];

/// Field `k` of a map.
pub fn field(v: &Value, k: u64) -> ApiResult<&Value> {
    v.get(k)
        .ok_or_else(|| ApiError::bad(format!("missing key {k}")))
}

/// Element `i` of an array.
pub fn elem(v: &Value, i: usize) -> ApiResult<&Value> {
    v.at(i)
        .ok_or_else(|| ApiError::bad(format!("missing element {i}")))
}

/// Fixed-length byte string.
pub fn fixed<const N: usize>(v: &Value) -> ApiResult<[u8; N]> {
    v.as_bytes()
        .and_then(|b| <[u8; N]>::try_from(b).ok())
        .ok_or_else(|| ApiError::bad(format!("expected {N} bytes")))
}

/// Unsigned integer.
pub fn uint(v: &Value) -> ApiResult<u64> {
    v.as_uint()
        .ok_or_else(|| ApiError::bad("expected an unsigned integer"))
}

/// Text.
pub fn text(v: &Value) -> ApiResult<&str> {
    v.as_text().ok_or_else(|| ApiError::bad("expected text"))
}

/// Array elements.
pub fn array(v: &Value) -> ApiResult<&[Value]> {
    v.as_array()
        .ok_or_else(|| ApiError::bad("expected an array"))
}

/// `true` for an all-zero signature. The mock's one signature convention
/// (ADR 0503): it verifies nothing, but treats a signature of only zero
/// bytes as invalid, so that `BadSignature` paths are testable against the
/// mock and against `passreachd` alike.
pub fn is_zero_sig(sig: &[u8]) -> bool {
    sig.iter().all(|b| *b == 0)
}

/// A `SignedChainEntry`.
#[derive(Clone, Debug)]
pub struct Entry {
    /// The whole signed entry, as received.
    pub signed: Value,
    /// `H(embedded entry bytes)`.
    pub hash: Hash,
    /// account_id.
    pub account: Id,
    /// seq.
    pub seq: u64,
    /// prev_hash.
    pub prev: Hash,
    /// type.
    pub typ: String,
    /// payload.
    pub payload: Value,
    /// signer (null for `device_add_recovery`).
    pub signer: Option<Id>,
    /// Signatures.
    pub sigs: Vec<Vec<u8>>,
}

impl Entry {
    /// Parses a schema-checked `SignedChainEntry`.
    pub fn parse(signed: &Value) -> ApiResult<Entry> {
        let Some(Value::Embedded { bytes, inner }) = signed.at(0) else {
            return Err(ApiError::bad("chain entry is not embedded"));
        };
        let sigs = array(elem(signed, 1)?)?
            .iter()
            .map(|s| {
                s.as_bytes()
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| ApiError::bad("signature is not bytes"))
            })
            .collect::<ApiResult<Vec<_>>>()?;
        let signer = match elem(inner, 8)? {
            Value::Null => None,
            v => Some(fixed::<16>(v)?),
        };
        let typ = text(elem(inner, 5)?)?.to_owned();
        let payload = elem(inner, 6)?.clone();
        // Request rule `chain-rename-self` (SCR-10): one entry decides it.
        if typ == "device_rename" && signer != Some(fixed::<16>(field(&payload, 1)?)?) {
            return Err(ApiError::bad("a device renames only itself"));
        }
        Ok(Entry {
            signed: signed.clone(),
            hash: h(bytes),
            account: fixed(elem(inner, 2)?)?,
            seq: uint(elem(inner, 3)?)?,
            prev: fixed(elem(inner, 4)?)?,
            typ,
            payload,
            signer,
            sigs,
        })
    }

    /// `true` if any signature is all zeros (ADR 0503).
    pub fn has_zero_sig(&self) -> bool {
        self.sigs.iter().any(|s| is_zero_sig(s))
    }
}

/// One op of a commit: `[item_id, revision, H(record)]`.
pub type Op = (Id, u64, Hash);

/// A `SignedCommit`.
#[derive(Clone, Debug)]
pub struct Commit {
    /// The whole signed commit, as received.
    pub signed: Value,
    /// Length of its encoding.
    pub size: usize,
    /// `H(embedded commit bytes)`.
    pub hash: Hash,
    /// vault_id.
    pub vault: Id,
    /// counter.
    pub counter: u64,
    /// parent_hash.
    pub parent: Hash,
    /// epoch.
    pub epoch: u64,
    /// author_account_id.
    pub author_account: Id,
    /// author_device_id.
    pub author_device: Id,
    /// author_chain_seq: the author's chain head seq when signing.
    pub author_chain_seq: u64,
    /// ops.
    pub ops: Vec<Op>,
    /// purged.
    pub purged: Vec<Id>,
    /// state_root.
    pub state_root: Hash,
    /// The signature.
    pub sig: Vec<u8>,
}

impl Commit {
    /// Parses a schema-checked `SignedCommit`.
    pub fn parse(signed: &Value) -> ApiResult<Commit> {
        let Some(Value::Embedded { bytes, inner }) = signed.at(0) else {
            return Err(ApiError::bad("commit is not embedded"));
        };
        let ops = array(elem(inner, 9)?)?
            .iter()
            .map(|op| {
                Ok((
                    fixed(elem(op, 0)?)?,
                    uint(elem(op, 1)?)?,
                    fixed(elem(op, 2)?)?,
                ))
            })
            .collect::<ApiResult<Vec<Op>>>()?;
        let purged = array(elem(inner, 10)?)?
            .iter()
            .map(fixed::<16>)
            .collect::<ApiResult<Vec<_>>>()?;
        Ok(Commit {
            signed: signed.clone(),
            size: encode(signed).len(),
            hash: h(bytes),
            vault: fixed(elem(inner, 2)?)?,
            counter: uint(elem(inner, 3)?)?,
            parent: fixed(elem(inner, 4)?)?,
            epoch: uint(elem(inner, 5)?)?,
            author_account: fixed(elem(inner, 6)?)?,
            author_device: fixed(elem(inner, 7)?)?,
            author_chain_seq: uint(elem(inner, 8)?)?,
            ops,
            purged,
            state_root: fixed(elem(inner, 11)?)?,
            sig: elem(signed, 1)?
                .as_bytes()
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        })
    }

    /// Checks the rules the validator checks outside CDDL: ops sorted and
    /// unique, purged sorted and unique, disjoint; parent zero iff counter 0.
    pub fn check_shape(&self) -> ApiResult<()> {
        if !self.ops.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err(ApiError::bad("ops are not sorted by item_id or not unique"));
        }
        if !self.purged.windows(2).all(|w| w[0] < w[1]) {
            return Err(ApiError::bad("purged is not sorted or not unique"));
        }
        if self
            .purged
            .iter()
            .any(|p| self.ops.iter().any(|o| o.0 == *p))
        {
            return Err(ApiError::bad("an item is both changed and purged"));
        }
        if (self.counter == 0) != (self.parent == [0u8; 32]) {
            return Err(ApiError::bad(
                "parent_hash must be zero exactly for counter 0",
            ));
        }
        Ok(())
    }
}

/// A `Record`.
#[derive(Clone, Debug)]
pub struct Record {
    /// The record value.
    pub value: Value,
    /// Its encoding.
    pub bytes: Vec<u8>,
    /// `H(enc(Record))`.
    pub hash: Hash,
    /// vault_id.
    pub vault: Id,
    /// item_id.
    pub item: Id,
    /// revision.
    pub revision: u64,
}

impl Record {
    /// Parses a schema-checked `Record`.
    pub fn parse(v: &Value) -> ApiResult<Record> {
        let bytes = encode(v);
        let base = elem(v, 5)?;
        let revision = uint(elem(v, 4)?)?;
        if let Some(b) = base.as_uint()
            && b >= revision
        {
            return Err(ApiError::bad("base_revision must be below revision"));
        }
        Ok(Record {
            value: v.clone(),
            hash: h(&bytes),
            bytes,
            vault: fixed(elem(v, 2)?)?,
            item: fixed(elem(v, 3)?)?,
            revision,
        })
    }
}

/// `state_root = H(enc(StateList))` of a state map.
pub fn state_root<'a, I: IntoIterator<Item = (&'a Id, &'a (u64, Hash))>>(state: I) -> Hash {
    let list = state
        .into_iter()
        .map(|(item, (rev, hash))| {
            Value::Array(vec![
                Value::bytes(item),
                Value::Uint(*rev),
                Value::bytes(hash),
            ])
        })
        .collect();
    h(&encode(&Value::Array(list)))
}
