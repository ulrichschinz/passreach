// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Revoking a device (`08` §7.3, `spec/protocol.md` §5.2 `device_revoke`,
//! ADR 0126: master password only).
//!
//! "Revoke only" ([`WasUnlocked::No`]) appends a signed `device_revoke`
//! with the current vault heads. A revocation that needs a key rotation
//! (`Yes`, `Unsure`) runs the rotation (R-02, `real/rotation.rs`) with the
//! device left out of `remaining`: from `rotation_begin` on it counts as
//! revoked (`spec/protocol.md` §5.3).

use std::collections::BTreeMap;

use pr_account::Composite;
use pr_format::{VaultHead, VaultHeads};

use super::{RealClient, internal, now_secs, sync_err};
use crate::*;

impl RealClient {
    /// The devices of the verified chain; `last_seen` from the server's
    /// `GET /v1/devices` when it answers (display only, never trusted for
    /// names or status).
    pub(super) async fn devices_impl(&self) -> ClientResult<Vec<Device>> {
        let mut list = super::extras::devices(self).await?;
        let seen = match self.ensure_session().await {
            Ok(api) => api.devices().await.ok(),
            Err(_) => None,
        };
        if let Some(seen) = seen {
            for d in &mut list {
                let id = d.id.to_bytes();
                d.last_seen = seen
                    .devices
                    .iter()
                    .find(|s| s.device_id == id)
                    .and_then(|s| s.last_seen);
            }
        }
        Ok(list)
    }

    /// `rename_this_device` (`spec/protocol.md` §5.2 `device_rename`,
    /// SCR-10): this device signs its own new name into the chain. The same
    /// name again writes nothing.
    pub(super) async fn rename_this_device_impl(&self, name: String) -> ClientResult<()> {
        let name = DeviceInfo::parse_name(&name).map_err(|r| ClientError::invalid("name", r))?;
        // Sync first and keep the gate: the entry must extend the newest
        // head, and no live sync may replace the chain in between.
        let _pass = self.sync_gate.enter().await;
        self.sync_in_gate().await?;
        let (api, chain, device) = self.with_account(|a| {
            Ok((
                a.api.clone(),
                a.chain.clone(),
                a.device.clone().ok_or(ClientError::Locked)?,
            ))
        })?;
        if chain
            .device(&device.device_id)
            .is_some_and(|d| d.name == name)
        {
            return Ok(());
        }
        let (entry, next) =
            pr_account::device_rename(&chain, device.signer(), name, now_secs(), &Composite)
                .map_err(internal)?;
        api.chain_append(entry).await.map_err(sync_err)?;
        self.with_account(|a| {
            a.chain = next;
            Ok(())
        })
    }

    pub(super) async fn revoke_impl(
        &self,
        id: DeviceId,
        was_unlocked: WasUnlocked,
        proof: AccessProof,
    ) -> ClientResult<RevokeOutcome> {
        // ADR 0126: the master password, checked before anything else.
        let AccessProof::Password(pw) = proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        let password = pw.clone();
        let (salt, kdf) = self.with_account(|a| {
            pr_account::check_pw_envelope(&a.chain, &a.pw_envelope).map_err(internal)?;
            let kdf = pr_account::envelope_kdf(&a.pw_envelope).map_err(internal)?;
            Ok((a.pw_envelope.salt, kdf))
        })?;
        let pw = super::derive_password(self.platform(), &pw, salt, &kdf).await?;
        self.with_account(|a| {
            pr_account::open_pw_envelope(&a.chain, &a.pw_envelope, &pw, &a.ask)
                .map(|_| ())
                .map_err(|e| match e {
                    pr_account::AccountError::Decrypt => ClientError::WrongPassword { attempts: 1 },
                    other => internal(other),
                })
        })?;
        let target = id.to_bytes();
        let (chain, device, heads, recovery) = self.with_vaults(|v, a| {
            if target == a.device_id {
                return Err(ClientError::invalid("id", InvalidReason::NotAllowed));
            }
            if !a.chain.devices().any(|d| d.cert.device_id == target) {
                return Err(ClientError::NotFound {
                    what: NotFoundKind::Device,
                });
            }
            if !a.chain.is_active(&target) {
                return Err(ClientError::InvalidState {
                    reason: "the device is already revoked".to_owned(),
                });
            }
            let mut heads = BTreeMap::new();
            for (vid, r) in [
                (*a.chain.account_vault_id(), &v.account),
                (a.personal_vault_id, &v.personal),
            ] {
                if let Some(h) = r.state().head() {
                    heads.insert(
                        vid,
                        VaultHead {
                            counter: h.counter,
                            commit_hash: h.commit_hash,
                        },
                    );
                }
            }
            Ok((
                a.chain.clone(),
                a.device.clone().ok_or(ClientError::Locked)?,
                heads,
                a.chain.recovery_envelope_hash().is_some(),
            ))
        })?;
        if was_unlocked != WasUnlocked::No {
            if chain.rotation().is_some() {
                // `rotate_impl` would only resume the open rotation and
                // leave this device in `remaining`.
                return Err(ClientError::InvalidState {
                    reason: "finish the open key rotation (confirm its new emergency kit) first"
                        .to_owned(),
                });
            }
            drop((chain, device, heads));
            self.rotate_impl(AccessProof::Password(password), vec![target])
                .await?;
            // Every password the revoked device could have read.
            let change_passwords = self.with_vaults(|v, _| {
                Ok(v.personal
                    .visible()
                    .filter(|(_, b)| b.item_type == "login")
                    .map(|(id, b)| super::items::summary(id, b))
                    .collect())
            })?;
            return Ok(RevokeOutcome {
                rotation_started: true,
                change_passwords,
                offer_new_recovery_code: recovery,
            });
        }
        let api = self.ensure_session().await?;
        let (entry, chain) = pr_account::device_revoke(
            &chain,
            device.signer(),
            target,
            VaultHeads(heads),
            now_secs(),
            &Composite,
        )
        .map_err(internal)?;
        api.chain_append(entry).await.map_err(sync_err)?;
        self.with_account(|a| {
            a.chain = chain;
            Ok(())
        })?;
        Ok(RevokeOutcome {
            rotation_started: false,
            change_passwords: Vec::new(),
            offer_new_recovery_code: recovery,
        })
    }
}
