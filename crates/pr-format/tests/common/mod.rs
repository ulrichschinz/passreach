// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Test helpers: an independent, deliberately dumb CBOR byte builder (so the
//! hand-built vectors do not depend on the code under test) and sample
//! values. Adopted from the F-03f spike.
#![allow(
    dead_code,
    unused_imports,
    clippy::cast_possible_truncation,
    reason = "each test file uses a different part; the builder casts checked values"
)]

pub mod mini;
pub mod spike;

use pr_format::*;
pub use spike::*;

/// Head with shortest-form argument.
pub fn head(major: u8, v: u64) -> Vec<u8> {
    let m = major << 5;
    if v < 24 {
        vec![m | v as u8]
    } else if v <= 0xff {
        vec![m | 24, v as u8]
    } else if v <= 0xffff {
        [vec![m | 25], (v as u16).to_be_bytes().to_vec()].concat()
    } else if v <= 0xffff_ffff {
        [vec![m | 26], (v as u32).to_be_bytes().to_vec()].concat()
    } else {
        [vec![m | 27], v.to_be_bytes().to_vec()].concat()
    }
}
pub fn u(v: u64) -> Vec<u8> {
    head(0, v)
}
pub fn n(v: u64) -> Vec<u8> {
    head(1, v)
}
pub fn b(v: &[u8]) -> Vec<u8> {
    [head(2, v.len() as u64), v.to_vec()].concat()
}
pub fn t(v: &str) -> Vec<u8> {
    [head(3, v.len() as u64), v.as_bytes().to_vec()].concat()
}
pub fn arr(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}
/// Map in exactly the given order (no sorting: tests need wrong orders too).
pub fn map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, pairs.len() as u64);
    for (k, v) in pairs {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}
pub fn tag(tag: u64, inner: Vec<u8>) -> Vec<u8> {
    [head(6, tag), inner].concat()
}
pub const NULL: u8 = 0xf6;

/// Spec `AeadSealed = [commit, nonce, ct]`.
pub fn sealed_items(ct: &[u8]) -> Vec<Vec<u8>> {
    vec![b(&[0xc0; 32]), b(&[0x4e; 24]), b(ct)]
}

pub fn sealed(ct: &[u8]) -> Vec<u8> {
    arr(&sealed_items(ct))
}

/// Body ciphertext of the smallest padding step (512 + 16-byte tag).
pub const BODY_CT: usize = 528;

/// The ten elements of a valid record, hand-encoded.
pub fn record_items() -> Vec<Vec<u8>> {
    vec![
        u(0),
        t("record"),
        b(&[0x11; 16]),
        b(&[0x22; 16]),
        u(7),
        u(6),
        u(0),
        u(3),
        sealed(&[0xaa; 48]),
        sealed(&[0xbb; BODY_CT]),
    ]
}

/// An `AeadSealed`-shaped value with the test commit and nonce.
pub fn sealed_value<const MIN: usize, const MAX: usize>(ct: Vec<u8>) -> Sealed<MIN, MAX> {
    Sealed {
        commit: [0xc0; 32],
        nonce: [0x4e; 24],
        ct,
    }
}

pub fn record_value() -> Record {
    Record {
        vault_id: [0x11; 16],
        item_id: [0x22; 16],
        revision: 7,
        base_revision: Some(6),
        kind: RecordKind::Item,
        epoch: 3,
        wrapped_item_key: sealed_value(vec![0xaa; 48]),
        sealed_body: sealed_value(vec![0xbb; BODY_CT]),
    }
}

/// Item id of op `i`: ascending in `i`, never equal to the purged id `[0x66; 16]`.
pub fn op_id(i: usize) -> [u8; 16] {
    let mut id = [0xab; 16];
    id[..2].copy_from_slice(&(i as u16).to_be_bytes());
    id
}

pub fn op_items(i: usize) -> Vec<Vec<u8>> {
    vec![b(&op_id(i)), u(i as u64 + 1), b(&[i as u8 ^ 0xff; 32])]
}

/// The thirteen elements of a valid commit with `ops` operations.
pub fn commit_items(ops: usize) -> Vec<Vec<u8>> {
    let ops: Vec<Vec<u8>> = (0..ops).map(|i| arr(&op_items(i))).collect();
    vec![
        u(0),
        t("commit"),
        b(&[0x11; 16]),
        u(42),
        b(&[0x33; 32]),
        u(3),
        b(&[0x44; 16]),
        b(&[0x55; 16]),
        u(9),
        arr(&ops),
        arr(&[b(&[0x66; 16])]),
        b(&[0x77; 32]),
        u(1_797_000_000),
    ]
}

pub fn commit_value(ops: usize) -> Commit {
    Commit {
        vault_id: [0x11; 16],
        counter: 42,
        parent_hash: [0x33; 32],
        epoch: 3,
        author_account_id: [0x44; 16],
        author_device_id: [0x55; 16],
        author_chain_seq: 9,
        ops: (0..ops)
            .map(|i| CommitOp {
                item_id: op_id(i),
                revision: i as u64 + 1,
                record_hash: [i as u8 ^ 0xff; 32],
            })
            .collect(),
        purged: vec![[0x66; 16]],
        state_root: [0x77; 32],
        time: 1_797_000_000,
    }
}

pub fn head_value(counter: u64) -> Vec<u8> {
    arr(&[u(counter), b(&[0x99; 32])])
}

/// A valid `vault_heads` map with two entries, keys ascending.
pub fn heads_pairs() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (b(&[0x01; 16]), head_value(5)),
        (b(&[0x02; 16]), head_value(300)),
    ]
}

pub fn field_pairs() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (u(1), b(&[0xf1; 8])),
        (u(2), t("password")),
        (u(3), t("Passwort")),
        (u(4), t("hunter2")),
        (u(5), vec![0xf5]),
        (u(6), vec![NULL]),
    ]
}

/// A valid item body using every typed key.
pub fn body_pairs() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (u(1), u(1)),
        (u(2), t("login")),
        (u(3), t("Beispiel")),
        (u(4), arr(&[map(&field_pairs())])),
        (
            u(5),
            arr(&[map(&[
                (u(1), t("https://example.com")),
                (u(2), t("domain")),
            ])]),
        ),
        (u(6), arr(&[t("arbeit"), t("privat")])),
        (u(7), t("Notiz äöü")),
        (u(8), vec![0xf4]),
        (u(9), vec![0xf5]),
        (u(10), u(1_700_000_000)),
        (u(11), u(1_797_000_000)),
        (u(12), vec![NULL]),
        (u(13), vec![0xf4]),
    ]
}

/// Drop element `i`.
pub fn without<T: Clone>(v: &[T], i: usize) -> Vec<T> {
    let mut v = v.to_vec();
    v.remove(i);
    v
}

/// Replace element `i`.
pub fn with<T: Clone>(v: &[T], i: usize, x: T) -> Vec<T> {
    let mut v = v.to_vec();
    v[i] = x;
    v
}
