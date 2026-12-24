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
}
