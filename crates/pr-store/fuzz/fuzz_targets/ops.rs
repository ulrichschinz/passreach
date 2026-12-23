// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A script of commits, reads and reopens on the SQLite store and on the
//! in-memory model. Oracle: both always hold the same entries in the same
//! order.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::{Cursor, block_on};
use pr_store::{MemoryStore, SqliteStore, Store, StoreOp, Table};
use pr_store_fuzz::{clean, store_path};

fn table(c: &mut Cursor<'_>) -> Table {
    Table::ALL[usize::from(c.byte()) % Table::ALL.len()]
}

/// Short keys, so that they collide and share prefixes.
fn key(c: &mut Cursor<'_>) -> Vec<u8> {
    let n = usize::from(c.byte() % 6);
    c.take(n).to_vec()
}

fn same(a: &dyn Store, b: &dyn Store, table: Table, prefix: &[u8]) {
    assert_eq!(
        block_on(a.scan(table, prefix)).unwrap(),
        block_on(b.scan(table, prefix)).unwrap()
    );
}

fuzz_target!(|data: &[u8]| {
    clean();
    let mut c = Cursor(data);
    let model = MemoryStore::new();
    let mut store = SqliteStore::open(store_path()).unwrap();
    while !c.is_empty() {
        match c.byte() % 8 {
            0 => {
                drop(store);
                store = SqliteStore::open(store_path()).unwrap();
            }
            1 => {
                let (t, k) = (table(&mut c), key(&mut c));
                assert_eq!(
                    block_on(store.get(t, &k)).unwrap(),
                    block_on(model.get(t, &k)).unwrap()
                );
            }
            2 => {
                let t = table(&mut c);
                same(&store, &model, t, &key(&mut c));
            }
            3 => drop(store.commit(vec![StoreOp::Put {
                table: table(&mut c),
                key: key(&mut c),
                value: c.bytes().to_vec(),
            }])),
            _ => {
                let ops: Vec<StoreOp> = (0..c.byte() % 8)
                    .map(|_| {
                        let table = table(&mut c);
                        let key = key(&mut c);
                        if c.byte() % 3 == 0 {
                            StoreOp::Delete { table, key }
                        } else {
                            let value = c.bytes().to_vec();
                            StoreOp::Put { table, key, value }
                        }
                    })
                    .collect();
                block_on(store.commit(ops.clone())).unwrap();
                block_on(model.commit(ops)).unwrap();
            }
        }
    }
    drop(store);
    let store = SqliteStore::open(store_path()).unwrap();
    for t in Table::ALL {
        same(&store, &model, t, b"");
    }
    drop(store);
    clean();
});
