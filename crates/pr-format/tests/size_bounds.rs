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
