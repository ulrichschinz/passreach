// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A long-lived process beside others on one store (ADR 0721, ADR 0827).

use super::RealClient;
use crate::ClientResult;

impl RealClient {
    /// Brings the open vaults, the account chain and the settings to what
    /// other processes on this device have stored since. Asks no server, so
    /// it also works while none can be reached; a sync does the same and
    /// more, but only once the server has answered.
    ///
    /// # Errors
    /// [`crate::ClientError::Locked`], or that the store cannot be read.
    pub async fn take_from_disk(&self) -> ClientResult<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        self.with_vaults(|_, _| Ok(()))?;
        self.load_settings(storage).await?;
        // The order of a sync: the branch, its chain, then the vaults, whose
        // pages verify against the chain.
        self.follow_branch().await?;
        self.take_stored_chain().await?;
        self.refresh(false).await?;
        self.refresh(true).await
    }

    /// Whether another process on this device has renewed the keys and only
    /// the master password opens them: this one has to lock and unlock to go
    /// on. After a renewal by another device a sync gets the keys instead, so
    /// one is tried first; without a server the answer comes from the disk.
    ///
    /// # Errors
    /// [`crate::ClientError::Locked`], or that the store cannot be read.
    pub async fn needs_unlock_for_new_keys(&self) -> ClientResult<bool> {
        let behind =
            || self.with_vaults(|v, a| Ok((!v.follows(&a.chain)).then(|| a.chain.epoch())));
        if behind()?.is_none() {
            return Ok(false);
        }
        let _ = crate::SyncApi::now(self).await;
        match behind()? {
            Some(epoch) => self.keys_are_on_disk(epoch).await,
            None => Ok(false),
        }
    }
}
