// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Damaged store files. The first byte chooses: `F`: the input is the whole
//! file; `W`: the input is a write-ahead log beside an honest file;
//! otherwise the input is a list of edits (page, offset, bytes) of an honest
//! file, with one entry per table.
//!
//! Oracles: nothing panics; every operation answers or fails; a file that
//! is refused at open is left as it was.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::{Cursor, block_on};
use pr_store::{SqliteStore, Store, StoreOp, Table};
use pr_store_fuzz::{clean, side, store_path};

const PAGE: usize = 4096;

fn honest() -> &'static [u8] {
    static B: OnceLock<Vec<u8>> = OnceLock::new();
    B.get_or_init(|| {
        clean();
        let store = SqliteStore::open(store_path()).unwrap();
        let mut ops = Vec::new();
        for (i, table) in (0u8..).zip(Table::ALL) {
            for n in 0..4u8 {
                ops.push(StoreOp::Put {
                    table,
                    key: vec![i, n],
                    // The last value needs overflow pages.
                    value: vec![n; if n == 3 { 9000 } else { 40 }],
                });
            }
        }
        block_on(store.commit(ops)).unwrap();
        drop(store);
        let bytes = std::fs::read(store_path()).unwrap();
        assert_eq!(bytes.len() % PAGE, 0);
        bytes
    })
}

fn edited(edits: &[u8]) -> Vec<u8> {
    let mut file = honest().to_vec();
    let mut c = Cursor(edits);
    while !c.is_empty() {
        let page = usize::from(c.byte()) % (file.len() / PAGE);
        // Half of the edits hit the page header and the cell pointers.
        let at = usize::from(c.u16());
        let at = page * PAGE
            + if at & 1 == 0 {
                (at >> 1) % 64
            } else {
                (at >> 1) % PAGE
            };
        let n = usize::from(c.byte() % 8) + 1;
        for (dst, src) in file[at..].iter_mut().zip(c.take(n)) {
            *dst = *src;
        }
    }
    file
}

fuzz_target!(|data: &[u8]| {
    let (file, wal) = match data.split_first() {
        Some((b'F', rest)) => (rest.to_vec(), None),
        Some((b'W', rest)) => (honest().to_vec(), Some(rest)),
        _ => (edited(data), None),
    };
    clean();
    std::fs::write(store_path(), &file).unwrap();
    if let Some(wal) = wal {
        std::fs::write(side("-wal"), wal).unwrap();
    }
    match SqliteStore::open(store_path()) {
        Err(e) => {
            if e.to_string().contains(": open") && wal.is_none() {
                assert!(
                    std::fs::read(store_path()).unwrap() == file,
                    "a refused file was changed: {e}"
                );
            }
        }
        Ok(store) => {
            for table in Table::ALL {
                let _ = block_on(store.scan(table, &[]));
                let _ = block_on(store.get(table, &[0, 1]));
                let _ = block_on(store.commit(vec![
                    StoreOp::Put {
                        table,
                        key: b"new".to_vec(),
                        value: vec![1; 100],
                    },
                    StoreOp::Delete {
                        table,
                        key: vec![0, 3],
                    },
                ]));
                let _ = block_on(store.scan(table, b"n"));
            }
        }
    }
    clean();
});
