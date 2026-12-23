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

use pr_account::{ChainState, Composite, DeviceOrigin};
use pr_format::{Id16, VaultHead, VaultHeads};

use super::{RealClient, internal, now_secs, sync_err};
use crate::*;

/// A revocation has to wait for the open rotation: `rotate_impl` would only
/// resume it and leave the device in its fixed `remaining`.
pub(super) fn rotation_open() -> ClientError {
    ClientError::InvalidState {
        reason: "finish the open key rotation (confirm its new emergency kit) first".to_owned(),
    }
}

/// Checks that `target` is another, active device.
fn check_target(chain: &ChainState, own: &Id16, target: &Id16) -> ClientResult<()> {
    if target == own {
        return Err(ClientError::invalid("id", InvalidReason::NotAllowed));
    }
    if chain.device(target).is_none() {
        return Err(ClientError::NotFound {
            what: NotFoundKind::Device,
        });
    }
    if !chain.is_active(target) {
        return Err(ClientError::InvalidState {
            reason: "the device is already revoked".to_owned(),
        });
    }
    Ok(())
}

/// The devices that stay, from the list the user confirmed (SCR-15): it
/// must be from a chain with the same devices, and name only active ones,
/// this one included and the removed one not.
pub(super) fn confirmed(
    chain: &ChainState,
    own: &Id16,
    removing: Option<Id16>,
    stay: &StayChoice,
) -> ClientResult<Vec<Id16>> {
    if !pr_account::devices_unchanged_since(chain, stay.head_seq) {
        return Err(ClientError::DevicesChanged);
    }
    let ids: Vec<Id16> = stay.remaining.iter().map(DeviceId::to_bytes).collect();
    if !ids.contains(own)
        || removing.is_some_and(|r| ids.contains(&r))
        || !ids.iter().all(|d| chain.is_active(d))
    {
        return Err(ClientError::invalid("stay", InvalidReason::NotAllowed));
    }
    Ok(ids)
}

impl RealClient {
    /// The devices that can stay (`spec/protocol.md` §5.6), from the chain
    /// after a sync.
    pub(super) async fn stay_preview_impl(
        &self,
        removing: Option<DeviceId>,
    ) -> ClientResult<StayPreview> {
        self.sync_impl().await?;
        let removing = removing.map(|d| d.to_bytes());
        self.with_account(|a| {
            if let Some(target) = &removing {
                check_target(&a.chain, &a.device_id, target)?;
            }
            let mut out = Vec::new();
            for c in pr_account::stay_candidates(&a.chain, &a.device_id, removing.as_slice()) {
                let Some(d) = a.chain.device(&c.device_id) else {
                    continue;
                };
                let adder = c.added_by.and_then(|id| a.chain.device(&id));
                let added_by = match (c.origin, adder) {
                    (DeviceOrigin::Genesis, _) => AddedBy::FirstDevice,
                    (DeviceOrigin::Paired, Some(by)) => AddedBy::Device {
                        id: DeviceId::from_bytes(by.cert.device_id),
                        name: by.cert.name.clone(),
                    },
                    _ => AddedBy::KitOrRecoveryCode,
                };
                let doubt = c.doubt.map(|d| match d {
                    pr_account::StayDoubt::AddedBySuspect => StayDoubt::AddedBySuspect,
                    pr_account::StayDoubt::Unattributed => StayDoubt::Unattributed,
                });
                out.push(StayDevice {
                    device: super::extras::device_of(d, &a.device_id),
                    added_at: c.added_at,
                    added_by,
                    stays: doubt.is_none(),
                    doubt,
                });
            }
            Ok(StayPreview {
                head_seq: a.chain.head_seq(),
                devices: out,
            })
        })
    }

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

    pub(super) async fn revoke_impl(
        &self,
        id: DeviceId,
        was_unlocked: WasUnlocked,
        stay: StayChoice,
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
        // "Revoke only" works on the current chain and vault heads, like a
        // rotation (which syncs in `rotate_impl`): a list from before
        // another device joined is refused here, not by the server.
        let _pass = if was_unlocked == WasUnlocked::No {
            let pass = self.sync_gate.enter().await;
            self.sync_in_gate().await?;
            Some(pass)
        } else {
            None
        };
        let (chain, device, heads, recovery) = self.with_vaults(|v, a| {
            check_target(&a.chain, &a.device_id, &target)?;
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
                return Err(rotation_open());
            }
            drop((chain, device, heads));
            self.rotate_impl(AccessProof::Password(password), Some(target), stay)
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
        let own = device.signer().device_id;
        let remaining = confirmed(&chain, &own, Some(target), &stay)?;
        // The device itself last: if the connection fails in between, it is
        // still in the list, and repeating the call shows who is left.
        let leaving = chain
            .active_devices()
            .into_iter()
            .filter(|d| *d != target && !remaining.contains(d))
            .chain(std::iter::once(target));
        let api = self.own_ready().await?;
        let mut chain = chain;
        for id in leaving {
            let (entry, next) = pr_account::device_revoke(
                &chain,
                device.signer(),
                id,
                VaultHeads(heads.clone()),
                now_secs(),
                &Composite,
            )
            .map_err(internal)?;
            // On disk with each step (ADR 0725): a server restored right
            // afterwards gets the revocation back from here.
            let pages = self.own_pages(&next, vec![entry.clone()], |_| {}).await?;
            if let Err(e) = api.chain_append(entry).await {
                let e = sync_err(e);
                if matches!(&e, ClientError::Server { code } if code == "ChainConflict") {
                    // Another device was faster: the user confirms again,
                    // from the current chain.
                    self.sync_in_gate().await?;
                    return Err(ClientError::DevicesChanged);
                }
                return Err(e);
            }
            self.take_own(next.clone(), None, &pages).await?;
            chain = next;
        }
        Ok(RevokeOutcome {
            rotation_started: false,
            change_passwords: Vec::new(),
            offer_new_recovery_code: recovery,
        })
    }
}
