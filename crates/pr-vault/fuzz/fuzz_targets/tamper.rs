// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Structured tampering with honest pages, so the fuzzer gets past the
//! decoder and the signature: pick a local state and a page of the honest
//! chain, then apply byte-driven edits (drop, duplicate, reorder commits;
//! swap, drop, duplicate, mutate records; change the head; replace a
//! commit's signature with another's). Verification must not panic, and a
//! page it accepts must lead to the honest state at its head.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_vault::verify_page;
use pr_vault_fuzz::fixture;

fuzz_target!(|data: &[u8]| {
    let fx = fixture();
    let n = fx.chain.len();
    let mut it = data.iter().copied();
    let mut next = || it.next().unwrap_or(0);
    let from = usize::from(next()) % n;
    let to = from + usize::from(next()) % (n - from);
    let local = match usize::from(next()) % (n + 1) {
        0 => None,
        k => Some(k - 1),
    };
    let mut page = fx.page(from, to);
    for _ in 0..usize::from(next()) % 6 {
        let (op, a, b) = (next() % 9, usize::from(next()), next());
        let nc = page.commits.len();
        let nr = page.records.len();
        match op {
            0 if nc > 0 => {
                page.commits.remove(a % nc);
            }
            1 if nc > 0 => {
                let c = page.commits[a % nc].clone();
                page.commits.insert(usize::from(b) % (nc + 1), c);
            }
            2 if nc > 1 => page.commits.swap(a % nc, usize::from(b) % nc),
            3 if nr > 1 => page.records.swap(a % nr, usize::from(b) % nr),
            4 if nr > 0 => {
                page.records.remove(a % nr);
            }
            5 if nr > 0 => {
                let r = &mut page.records[a % nr];
                let len = r.sealed_body.ct.len();
                r.sealed_body.ct[usize::from(b) % len] ^= 1;
            }
            6 => {
                // A record of another revision of the honest chain.
                let c = &fx.chain[a % n];
                if let Some(r) = c.records.get(usize::from(b) % c.records.len().max(1)) {
                    page.records.push(r.clone());
                }
            }
            7 => page.head = fx.chain[a % n].head(),
            8 if nc > 0 => {
                let sig = fx.chain[usize::from(b) % n].commit.signature.clone();
                page.commits[a % nc].signature = sig;
            }
            _ => page.head.commit_hash[a % 32] ^= b | 1,
        }
    }
    if let Ok(out) = verify_page(&fx.state(local), &page, &fx.table)
        && let Some(h) = out.state.head()
    {
        assert_eq!(
            out.state, fx.chain[h.counter as usize].state,
            "accepted a tampered page"
        );
        assert_eq!(h, &fx.chain[h.counter as usize].head());
    }
});
