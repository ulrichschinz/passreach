// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Structured edits of the honest chain (drop, duplicate, swap, change
//! signer, payload, seq, links, account, signatures; insert entries;
//! re-link and re-sign), then full and incremental verification.
//!
//! Oracles: nothing panics; full verification accepts exactly when the
//! independent reference model accepts (`pr_account_fuzz::model_accepts`);
//! an accepted chain verifies incrementally from every split point and
//! page size to the same state, whose head is the last entry; a chain that
//! verifies incrementally without leading overlap also verifies in full.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_account::{ChainRule, ChainState, HeadStatus};
use pr_account_fuzz::{SIG, edit, fixture, model_accepts};
use pr_crypto::h;
use pr_format::ChainHead;

fuzz_target!(|data: &[u8]| {
    let Some((&flags, ops)) = data.split_first() else {
        return;
    };
    let list = edit(ops, flags & 1 == 1);
    let pinned = fixture().genesis;
    let full = ChainState::verify_full(&list, &pinned, &SIG);
    let model = model_accepts(&list, &pinned);
    assert_eq!(
        full.is_ok(),
        model,
        "pr-account {:?} vs model {model}",
        full.as_ref().err()
    );
    let Ok(full) = full else {
        // Incremental verification from the honest prefix must not accept
        // what full verification refused, unless the batch starts with
        // entries the prefix already holds.
        let split = 1 + usize::from(flags >> 1) % list.len().max(1);
        if split < list.len()
            && let Ok(prefix) = ChainState::verify_full(&list[..split], &pinned, &SIG)
            && let Ok(st) = prefix.extend(&list[split..], &SIG)
        {
            let leading_overlap = list[split].entry().seq <= prefix.head_seq();
            assert!(
                leading_overlap,
                "incremental accepted {} entries full refused",
                st.len()
            );
        }
        return;
    };
    assert_eq!(full.len(), list.len());
    let last = list.last().unwrap();
    assert_eq!(
        full.head(),
        ChainHead {
            seq: last.entry().seq,
            entry_hash: h(last.hash_input())
        }
    );
    let head = full.head();
    let unpaired = full.rotation().is_some_and(|r| !r.rotated);
    let split = 1 + usize::from(flags >> 1) % list.len();
    let page = 1 + usize::from(flags >> 5);
    let mut st = ChainState::verify_full(&list[..split], &pinned, &SIG)
        .expect("prefix of an accepted chain");
    let mut rest = &list[split..];
    while !rest.is_empty() {
        let n = page.min(rest.len());
        let last_page = n == rest.len();
        match st.verify_page(&rest[..n], &head, &SIG) {
            Ok((next, status)) => {
                let want = if last_page {
                    HeadStatus::Current
                } else {
                    HeadStatus::More
                };
                assert_eq!(status, want);
                st = next;
            }
            // verify_full checks no head, so a full chain may end on an
            // unpaired rotation_begin; as the server's head it is refused.
            Err(e) => {
                assert!(
                    last_page && unpaired,
                    "incremental refused an accepted chain: {e:?}"
                );
                assert_eq!(e.rule, ChainRule::RotationOrder);
                return;
            }
        }
        rest = &rest[n..];
    }
    assert_eq!(st, full);
});
