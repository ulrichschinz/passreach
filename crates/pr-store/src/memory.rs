// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The in-memory store: reference model of the shared test suite.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::{BoxFuture, Entries, Guard, Store, StoreError, StoreOp, Table, prefix_end};

type Tables = BTreeMap<(Table, Vec<u8>), Vec<u8>>;

/// A [`Store`] in memory, for tests and as the model the persistent
/// implementations are compared against. Nothing survives a restart.
#[derive(Debug, Default)]
pub struct MemoryStore {
    tables: Mutex<Tables>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn read<T>(&self, f: impl FnOnce(&Tables) -> T) -> T {
        f(&self.tables.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn apply(&self, guard: Option<&Guard>, ops: Vec<StoreOp>) -> bool {
        let mut tables = self.tables.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(g) = guard
            && tables.get(&(g.table, g.key.clone())) != g.value.as_ref()
        {
            return false;
        }
        for op in ops {
            match op {
                StoreOp::Put { table, key, value } => {
                    tables.insert((table, key), value);
                }
                StoreOp::Delete { table, key } => {
                    tables.remove(&(table, key));
                }
            }
        }
        true
    }
}

impl Store for MemoryStore {
    fn get(&self, table: Table, key: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        let value = self.read(|t| t.get(&(table, key.to_vec())).cloned());
        Box::pin(async move { Ok(value) })
    }

    fn scan(&self, table: Table, prefix: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        let end = prefix_end(prefix);
        let entries = self.read(|t| {
            t.range((table, prefix.to_vec())..)
                .take_while(|((t, k), _)| *t == table && end.as_ref().is_none_or(|end| k < end))
                .map(|((_, k), v)| (k.clone(), v.clone()))
                .collect()
        });
        Box::pin(async move { Ok(entries) })
    }

    // Like the persistent stores, nothing happens until the future is
    // polled: a dropped commit changes nothing.
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            self.apply(None, ops);
            Ok(())
        })
    }

    fn commit_if(
        &self,
        guard: Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.apply(Some(&guard), ops)) })
    }
}
