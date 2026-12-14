// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Per-structure size ceilings (ADR 0522): `MAX_BYTES` is the largest
//! encoding the CDDL allows, capped by the spec limit or the response
//! ceiling, and it is checked before the profile pass.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use common::{record_value, sealed_value};
use pr_format::*;

/// A value at the CDDL maximum encodes to exactly `MAX_BYTES`.
fn exact<T: Wire>(v: &T) {
    assert_eq!(v.encode().unwrap().len(), T::MAX_BYTES, "{}", T::NAME);
}

#[test]
fn bounds_are_exact_for_maximal_values() {
    exact(&KdfParams {
        m_kib: 262_144,
        t: 16,
    });
    exact(&SealInfo {
        label: SealLabel::VaultKey,
        recipient_key_hash: [1; 32],
        scope: [2; 16],
        epoch: u32::MAX,
    });
    exact(&VaultHead {
        counter: u64::MAX,
        commit_hash: [3; 32],
    });
    exact(&ChainHead {
        seq: 9999,
        entry_hash: [3; 32],
    });
    exact(&AuthDeviceResponse {
        token: Secret::new([4; 32]),
        expires_in: u64::MAX,
    });
    exact(&ErrorBody {
        code: "c".repeat(64),
        detail: Some("d".repeat(1024)),
    });
    let mut r = record_value();
    r.revision = u64::MAX;
    r.base_revision = Some(u64::MAX - 1);
    r.epoch = u32::MAX;
    r.sealed_body = sealed_value(vec![0xbb; limits::MAX_BODY_CT]);
    exact(&r);
    exact(&CommitOp {
        item_id: [5; 16],
        revision: u64::MAX,
        record_hash: [6; 32],
    });
}

#[test]
fn bounds_are_derived_not_ceilings() {
    // Small structures are bounded by their CDDL, far below any ceiling.
    assert_eq!(SealInfo::MAX_BYTES, 97);
    assert_eq!(EmptyBody::MAX_BYTES, 1);
    const { assert!(Commit::MAX_BYTES < limits::MAX_COMMIT_BYTES) };
    const { assert!(Record::MAX_BYTES <= limits::MAX_RECORD_BYTES) };
    // Open structures fall back to the spec limit.
    assert_eq!(ItemBody::MAX_BYTES, limits::MAX_ITEM_BODY_BYTES);
    // Requests are capped at 9 MiB.
    assert_eq!(CreateAccountRequest::MAX_BYTES, limits::MAX_REQUEST_BYTES);
    // Every structure has a bound at most the response ceiling.
    for name in STRUCTURES {
        let max = max_bytes(name).unwrap();
        assert!(max > 0 && max <= limits::MAX_MESSAGE_BYTES, "{name}: {max}");
    }
    assert_eq!(max_bytes("NoSuchStructure"), None);
}

#[test]
fn oversize_is_refused_before_the_profile() {
    for name in STRUCTURES {
        let max = max_bytes(name).unwrap();
        if max > 1 << 20 {
            continue;
        }
        // Above the guard (2 × MAX_BYTES + 64) and not even CBOR: the size
        // check answers first, so the profile walk never sees the input.
        let junk = vec![0xff; 2 * max + 65];
        assert_eq!(
            roundtrip(name, &junk),
            Some(Roundtrip::Rejected(DecodeError::TooLarge)),
            "{name}"
        );
        // Below the guard, broken CBOR fails at the encoding stage first,
        // as the spec's validator orders the stages (item bodies have the
        // spec limit as both bound and cap, so no room between them).
        if max == limits::MAX_ITEM_BODY_BYTES {
            continue;
        }
        let junk = vec![0xff; max + 1];
        assert_eq!(
            roundtrip(name, &junk),
            Some(Roundtrip::Rejected(DecodeError::Malformed)),
            "{name}"
        );
    }
    // Canonical CBOR longer than any SealInfo but below the guard reaches
    // the schema, which names the reason.
    let mut b = vec![0x58, 96];
    b.extend([0; 96]);
    assert_eq!(SealInfo::decode(&b), Err(DecodeError::WrongType));
    // An item body over the 256 KiB spec limit whose schema is fine.
    let mut body = ItemBody::new("login".into(), "n".into(), 0, 0);
    body.notes = Some("x".repeat(256 * 1024).into());
    assert_eq!(
        body.encode(),
        Err(EncodeError::Invalid(DecodeError::TooLarge))
    );
}

// ------------------------------------------- caps of SCR-08 (ADR 0522) --
//
// Each cap is tested at its boundary: an input of exactly the cap is
// accepted, one byte more is refused. The inputs are built with the
// independent byte builder of `common`, so they do not depend on the
// encoder under test.

use common::{NULL, arr, b, head, head_value, op_id, record_items, sealed, t, u, with};

const MIB: usize = 1024 * 1024;

/// The verdict on `bytes` in a short form (a failed assertion must not print
/// megabytes of input).
fn verdict(name: &str, bytes: &[u8]) -> String {
    match roundtrip(name, bytes).unwrap() {
        Roundtrip::Accepted(Ok(out)) if out == bytes => "accepted".into(),
        Roundtrip::Accepted(Ok(out)) => format!("re-encoded to {} bytes", out.len()),
        Roundtrip::Accepted(Err(e)) => format!("accepted, encode failed: {e:?}"),
        Roundtrip::Rejected(e) => format!("{e:?}"),
    }
}

fn accepted(name: &str, bytes: &[u8]) {
    assert_eq!(
        verdict(name, bytes),
        "accepted",
        "{name}: {} bytes",
        bytes.len()
    );
}

fn too_large(name: &str, bytes: &[u8]) {
    assert_eq!(
        verdict(name, bytes),
        "TooLarge",
        "{name}: {} bytes",
        bytes.len()
    );
}

#[test]
fn page_caps_are_16_mib() {
    assert_eq!(limits::MAX_PAGE_RESPONSE_BYTES, 16 * MIB);
    assert_eq!(CommitsResponse::MAX_BYTES, 16 * MIB);
    assert_eq!(SnapshotResponse::MAX_BYTES, 16 * MIB);
}

#[test]
fn local_caps_are_exact() {
    assert_eq!(limits::MAX_LOCAL_SEALED_BYTES, 64 * MIB + 128);
    assert_eq!(LocalSealed::MAX_BYTES, limits::MAX_LOCAL_SEALED_BYTES);
    assert_eq!(limits::MAX_REKEY_PENDING_BYTES, 9 * MIB + 236);
    assert_eq!(RekeyPending::MAX_BYTES, limits::MAX_REKEY_PENDING_BYTES);
}

#[test]
fn state_list_is_bounded_by_the_item_limit() {
    assert_eq!(limits::MAX_VAULT_ITEMS, 100_000);
    // Array head of 100 000 (5 bytes) and 100 000 maximal `CommitOp`s of
    // 61 bytes each.
    assert_eq!(StateList::MAX_BYTES, 5 + 100_000 * 61);
    const { assert!(StateList::MAX_BYTES < limits::MAX_MESSAGE_BYTES) };
}

/// `LocalSealed` with a `ct` of `ct` bytes and the longest purpose.
fn local_sealed(ct: usize) -> Vec<u8> {
    arr(&[
        u(0),
        t("local-sealed"),
        b(&[1; 16]),
        t("rekey-pending"),
        sealed(&vec![0xcc; ct]),
    ])
}

#[test]
fn local_sealed_at_its_cap() {
    let max = local_sealed(67_108_880);
    assert_eq!(max.len(), limits::MAX_LOCAL_SEALED_BYTES);
    accepted("LocalSealed", &max);
    let over = local_sealed(67_108_881);
    assert_eq!(over.len(), limits::MAX_LOCAL_SEALED_BYTES + 1);
    too_large("LocalSealed", &over);
}

/// `RekeyPending` with a request of `request` bytes and maximal fixed fields.
fn rekey_pending(request: usize) -> Vec<u8> {
    arr(&[
        u(0),
        t("rekey-pending"),
        b(&[1; 16]),
        u(u64::from(u32::MAX)),
        b(&[2; 32]),
        b(&[3; 32]),
        b(&[4; limits::SIG_PRIV]),
        b(&[5; 32]),
        b(&vec![0x6e; request]),
        u(u64::MAX),
    ])
}

#[test]
fn rekey_pending_at_its_cap() {
    let max = rekey_pending(9 * MIB);
    assert_eq!(max.len(), limits::MAX_REKEY_PENDING_BYTES);
    accepted("RekeyPending", &max);
    let over = rekey_pending(9 * MIB + 1);
    assert_eq!(over.len(), limits::MAX_REKEY_PENDING_BYTES + 1);
    too_large("RekeyPending", &over);
}

/// A `CommitOp` for item `i` (ids ascending in `i`).
fn state_op(i: usize, revision: u64) -> Vec<u8> {
    let mut id = [0x5e; 16];
    id[..4].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
    arr(&[b(&id), u(revision), b(&[0x0f; 32])])
}

fn state_list(n: usize, revision: u64) -> Vec<u8> {
    let mut out = head(4, n as u64);
    for i in 0..n {
        out.extend(state_op(i, revision));
    }
    out
}

#[test]
fn state_list_at_the_item_limit() {
    // 100 000 items with the longest revisions: exactly the bound.
    let max = state_list(100_000, u64::MAX);
    assert_eq!(max.len(), StateList::MAX_BYTES);
    accepted("StateList", &max);
    // One item more, refused as too large ...
    too_large("StateList", &state_list(100_001, u64::MAX));
    // ... also when short revisions keep it below the byte bound: the
    // count is checked when it is read.
    let short = state_list(100_001, 1);
    assert!(short.len() < StateList::MAX_BYTES);
    too_large("StateList", &short);
    // The count is checked before the elements: a wrong-typed last element
    // is not reached.
    let mut wrong = state_list(100_001, 1);
    let last = state_op(100_000, 1).len();
    wrong.truncate(wrong.len() - last);
    wrong.extend(u(0));
    too_large("StateList", &wrong);
    // Below the limit the same element is a schema error.
    let mut wrong = state_list(100_000, 1);
    let last = state_op(99_999, 1).len();
    wrong.truncate(wrong.len() - last);
    wrong.extend(u(0));
    assert_eq!(verdict("StateList", &wrong), "WrongType");
}

// Pages of 16 MiB. A page is filled with records of padded sizes, then
// tuned to the byte by the number of purged ids of a commit (17 bytes
// each) and the signature length (4635 … 4730).

/// `ct` lengths of a record body, largest first (`protocol.md` §3.7 steps
/// plus the 16-byte tag).
fn body_cts() -> Vec<usize> {
    let mut steps: Vec<usize> = (2..=17).rev().map(|k| k * 16_384).collect();
    steps.extend([8192, 4096, 2048, 1024, 512]);
    steps.into_iter().map(|s| s + 16).collect()
}

/// A record of item `i` (revision 7, base 6) with a body ciphertext of `ct`.
fn page_record(i: usize, ct: usize) -> Vec<u8> {
    let items = with(&record_items(), 3, b(&op_id(i)));
    arr(&with(&items, 9, sealed(&vec![0xbb; ct])))
}

fn purged_id(j: usize) -> [u8; 16] {
    let mut id = [0xee; 16];
    id[..2].copy_from_slice(&u16::try_from(j).unwrap().to_be_bytes());
    id
}

/// A signed commit with ops on items `0..ops` at revision 7, `purged` ids
/// that no op names, and a signature of `sig` bytes.
fn page_commit(counter: u64, ops: usize, purged: usize, sig: usize) -> Vec<u8> {
    let ops: Vec<Vec<u8>> = (0..ops)
        .map(|i| arr(&[b(&op_id(i)), u(7), b(&[0x0f; 32])]))
        .collect();
    let purged: Vec<Vec<u8>> = (0..purged).map(|j| b(&purged_id(j))).collect();
    let commit = arr(&[
        u(0),
        t("commit"),
        b(&[0x11; 16]),
        u(counter),
        b(&[0x33; 32]),
        u(3),
        b(&[0x44; 16]),
        b(&[0x55; 16]),
        u(9),
        arr(&ops),
        arr(&purged),
        b(&[0x77; 32]),
        u(1_797_000_000),
    ]);
    arr(&[common::tag(24, b(&commit)), b(&vec![0x5a; sig])])
}

/// Which page to build.
#[derive(Clone, Copy)]
enum Page {
    /// `CommitsResponse`: one commit whose ops name every record.
    Commits,
    /// `SnapshotResponse`: the head commit and the records.
    Snapshot,
}

/// Map key, commit part and trailing part of a page with `n` records.
fn page_frame(page: Page, n: usize, purged: usize, sig: usize) -> (Vec<u8>, Vec<u8>) {
    match page {
        Page::Commits => (
            [
                vec![0xa3],
                u(1),
                arr(&[page_commit(42, n, purged, sig)]),
                u(2),
            ]
            .concat(),
            [u(3), head_value(42)].concat(),
        ),
        Page::Snapshot => (
            [vec![0xa3], u(1), page_commit(42, 0, purged, sig), u(2)].concat(),
            [u(3), vec![NULL]].concat(),
        ),
    }
}

fn page_len(page: Page, cts: &[usize], purged: usize, sig: usize) -> usize {
    let (front, back) = page_frame(page, cts.len(), purged, sig);
    // A record's length depends only on `ct` (every item id has 16 bytes).
    let fixed = page_record(0, 528).len() - b(&[0; 528]).len();
    let records: usize = cts
        .iter()
        .map(|&ct| fixed + head(2, ct as u64).len() + ct)
        .sum();
    front.len() + head(4, cts.len() as u64).len() + records + back.len()
}

/// A valid page of exactly `target` bytes.
fn page_of_len(page: Page, target: usize) -> Vec<u8> {
    let (min_sig, max_sig) = (limits::MIN_SIGNATURE, limits::MAX_SIGNATURE);
    // Fill with records up to a slack that the purged ids can close.
    let slack = 4000;
    let mut cts = Vec::new();
    for ct in body_cts() {
        loop {
            cts.push(ct);
            if page_len(page, &cts, 0, min_sig) + slack > target {
                cts.pop();
                break;
            }
        }
    }
    for purged in 0..=500 {
        // A signature of 4635 … 4730 bytes always has a 3-byte head, so the
        // page grows by one byte per signature byte.
        let short = page_len(page, &cts, purged, min_sig);
        let Some(sig) = target.checked_sub(short).map(|d| min_sig + d) else {
            break;
        };
        if sig <= max_sig {
            let (front, back) = page_frame(page, cts.len(), purged, sig);
            let mut out = front;
            out.extend(head(4, cts.len() as u64));
            for (i, &ct) in cts.iter().enumerate() {
                out.extend(page_record(i, ct));
            }
            out.extend(back);
            assert_eq!(out.len(), target);
            return out;
        }
    }
    panic!("no page of {target} bytes");
}

#[test]
fn commits_response_at_its_cap() {
    let max = page_of_len(Page::Commits, 16 * MIB);
    accepted("CommitsResponse", &max);
    too_large("CommitsResponse", &page_of_len(Page::Commits, 16 * MIB + 1));
}

#[test]
fn snapshot_response_at_its_cap() {
    let max = page_of_len(Page::Snapshot, 16 * MIB);
    accepted("SnapshotResponse", &max);
    too_large(
        "SnapshotResponse",
        &page_of_len(Page::Snapshot, 16 * MIB + 1),
    );
}
