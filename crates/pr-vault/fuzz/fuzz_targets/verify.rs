// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Raw bytes as each wire structure pr-vault verifies: a commits page
//! against every honest local state, a snapshot page, a record (opened with
//! the vault key), a commit push and a vault genesis bundle. Nothing may
//! panic; anything accepted must agree with the honest chain.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_format::{CommitPushRequest, CommitsResponse, Record, SnapshotResponse, VaultGenesis, Wire};
use pr_vault::{
    Replica, SnapshotPages, check_page_hashes, check_push, open_record, record_hash,
    verify_genesis, verify_page, verify_snapshot,
};
use pr_vault_fuzz::{VAULT, fixture};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, bytes)) = data.split_first() else {
        return;
    };
    let fx = fixture();
    match mode % 5 {
        0 => {
            if let Ok(page) = CommitsResponse::decode(bytes) {
                let _ = check_page_hashes(&page);
                for local in std::iter::once(None).chain((0..fx.chain.len()).map(Some)) {
                    if let Ok(out) = verify_page(&fx.state(local), &page, &fx.table) {
                        // Only the honest chain verifies (every commit is
                        // signed by the fixture's keys and nobody else's).
                        if let Some(h) = out.state.head() {
                            let honest = &fx.chain[h.counter as usize];
                            assert_eq!(out.state, honest.state, "accepted a state off the chain");
                        }
                        // Every delivered record is the state's (no older
                        // or purged revision rides along, ADR 0627).
                        for r in &out.records {
                            let s = out
                                .state
                                .item(&r.item_id)
                                .expect("record of an item not in the state");
                            assert_eq!(s.revision, r.revision, "record of another revision");
                            assert_eq!(s.record_hash, record_hash(r).unwrap());
                        }
                        // From the empty state the replica takes the page over
                        // and holds exactly the state's records.
                        if local.is_none() {
                            let mut replica = Replica::new([0xd0; 16], VAULT);
                            replica
                                .apply_page(out.clone(), &fx.keys)
                                .expect("verified page");
                            for (id, s) in out.state.items() {
                                if let Some(item) = replica.item(id) {
                                    assert_eq!(item.record().revision, s.revision);
                                }
                            }
                            assert!(
                                replica
                                    .items()
                                    .keys()
                                    .all(|id| out.state.item(id).is_some())
                            );
                        }
                    }
                }
            }
        }
        1 => {
            if let Ok(page) = SnapshotResponse::decode(bytes) {
                let mut pages = SnapshotPages::new();
                if pages.add(&page).is_ok()
                    && let Some((head, records)) = pages.finish()
                {
                    for local in [None, Some(0), Some(fx.chain.len() - 1)] {
                        if let Ok((s, _)) =
                            verify_snapshot(&fx.state(local), &head, &records, &fx.table)
                        {
                            let honest = &fx.chain[s.head().unwrap().counter as usize];
                            assert_eq!(s.items(), honest.state.items());
                        }
                    }
                }
            }
        }
        2 => {
            if let Ok(r) = Record::decode(bytes) {
                let _ = record_hash(&r);
                let _ = open_record(&fx.keys, &r);
            }
        }
        3 => {
            if let Ok(p) = CommitPushRequest::decode(bytes) {
                let _ = check_push(&p.commit, &p.records);
            }
        }
        _ => {
            if let Ok(g) = VaultGenesis::decode(bytes)
                && verify_genesis(VAULT, &g.commit, &g.records, &fx.table).is_ok()
            {
                assert_eq!(g.commit.content.raw(), fx.chain[0].commit.content.raw());
            }
        }
    }
});
