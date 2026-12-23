// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A new device before it is stored (ADR 0742). The vaults are opened and
//! checked in a client of their own whose store and secure slots are in
//! memory. Only when every check has passed does its state move to this
//! client: to the disk in one transaction, then to memory. Until then the
//! disk and this client know nothing of the account.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use pr_store::{MemoryStore, StoreOp, Table};
use zeroize::Zeroizing;

use super::{RealClient, TrustState, internal, persist};
use crate::platform::{Argon2Hint, Platform, PlatformError};
use crate::*;

/// The platform of the real client, but with secure slots in memory.
struct SlotsInMemory {
    inner: Arc<dyn Platform>,
    slots: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

impl SlotsInMemory {
    fn with<T>(&self, f: impl FnOnce(&mut BTreeMap<String, Zeroizing<Vec<u8>>>) -> T) -> T {
        f(&mut self.slots.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Platform for SlotsInMemory {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        self.inner.random(buf)
    }

    fn now(&self) -> u64 {
        self.inner.now()
    }

    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        let v = self.with(|s| s.get(name).map(|v| SecretBytes::from(v.to_vec())));
        Box::pin(async move { Ok(v) })
    }

    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        let value = Zeroizing::new(value.expose().to_vec());
        self.with(|s| s.insert(name.to_owned(), value));
        Box::pin(async { Ok(()) })
    }

    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.with(|s| s.remove(name));
        Box::pin(async { Ok(()) })
    }

    fn argon2_hint(&self) -> Argon2Hint {
        self.inner.argon2_hint()
    }
}

impl RealClient {
    /// Refuses to set a device up where one is already: in this client, or
    /// in its store, also if that one could not be loaded. Its unsent
    /// changes open with its keys only, which a new device would replace.
    pub(super) async fn require_unused(&self) -> ClientResult<()> {
        if self.lock_inner().account.is_some() {
            return Err(ClientError::AccountExists);
        }
        match &self.storage {
            Some(s) => s.require_unused().await,
            None => Ok(()),
        }
    }

    /// An empty client with the network of this one. A lock of this client
    /// ends its requests as well.
    pub(super) fn staging(&self) -> Self {
        match &self.storage {
            None => Self::new(self.http.clone()),
            Some(s) => Self::with_storage(
                self.http.clone(),
                Arc::new(MemoryStore::new()),
                Arc::new(SlotsInMemory {
                    inner: s.platform.clone(),
                    slots: Mutex::default(),
                }),
            ),
        }
    }

    /// Takes the account of `stage` over. If this client was locked since
    /// `generation`, the device is stored but stays locked (ADR 0710).
    pub(super) async fn take_stage(&self, stage: &Self, generation: u64) -> ClientResult<()> {
        self.require_unused().await?;
        let (account_id, ask) =
            stage.with_account(|a| Ok((*a.chain.account_id(), Zeroizing::new(*a.ask.expose()))))?;
        if let (Some(to), Some(from)) = (&self.storage, &stage.storage) {
            stage.flush(false).await?;
            stage.flush(true).await?;
            let mut rows = Vec::new();
            for table in Table::ALL {
                let part = from.store.scan(table, &[]).await.map_err(internal)?;
                rows.extend(part.into_iter().map(|(key, value)| StoreOp::Put {
                    table,
                    key,
                    value,
                }));
            }
            let known = from.known_ask(&account_id).await?.map(Zeroizing::new);
            let known = known.as_ref().unwrap_or(&ask);
            to.save_first(&account_id, &ask, known, rows).await?;
        }
        let (account, stored_head) = {
            let mut s = stage.lock_inner();
            (s.account.take(), s.stored_head.take())
        };
        let mut account = account.ok_or(ClientError::NoAccount)?;
        let mut g = self.lock_inner();
        if g.account.is_some() {
            return Err(ClientError::AccountExists);
        }
        let locked = self.cut.generation() != generation;
        if locked {
            account.vaults = None;
            if account.sealed_device.is_some() {
                account.device = None;
            }
        }
        g.account = Some(account);
        g.stored_head = stored_head;
        g.trust = TrustState::Ok;
        g.connection = Connection::Online;
        if locked {
            return Err(ClientError::Locked);
        }
        Ok(())
    }
}

impl persist::Storage {
    /// `AccountExists` if the store holds a device or unsent changes.
    async fn require_unused(&self) -> ClientResult<()> {
        let unsent = self.store.scan(Table::Outbox, &[]).await;
        if self.has_device().await? || !unsent.map_err(internal)?.is_empty() {
            return Err(ClientError::AccountExists);
        }
        Ok(())
    }
}
