// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Building blocks of the key rotation (`spec/protocol.md` §5.6, §8).
//!
//! - [`prepare_rekey`]: the whole `PUT /v1/account/rekey` request
//!   (`rotation_begin` + `identity_rotate`, new envelopes with a new URK and
//!   a new ASK, new `k_auth`, one grant per remaining device), verified like
//!   a receiver would verify it.
//! - [`accept_rekey_grant`]: the three acceptance conditions of §8.2, the
//!   grant opened with `open_from_bounded(limits::REKEY_GRANT)` (SCR-08).
//! - [`rotation_end`].
//!
//! Re-encrypting the vaults (step 2) is `pr-vault`'s; the write-ahead
//! record (`RekeyPending`) and the kit confirmation are the client's
//! (C-07, R-02).

use alloc::boxed::Box;
use alloc::vec::Vec;

use pr_crypto::{
    KdfParams, KemPrivateKey, KemPublicKey, SealInfo, SealLabel, SigningKey, SymmetricKey, limits,
};
use pr_format::{
    ChainPayload, DeviceGrant, Id16, IdentityKeys, IdentityRotatePayload, KeyEnvelope, RekeyGrant,
    RekeyRequest, RotationBeginPayload, RotationEndPayload, SealedRekeyGrant, Secret, StoredGrant,
    VaultHeads, Wire,
};

use crate::account::{Signer, append, sign_entry};
use crate::ask::AccountSecretKey;
use crate::chain::ChainState;
use crate::checks::{self, hash_of};
use crate::envelope::{
    PasswordKey, Urk, open_key_envelope_unanchored, seal_key_envelope, seal_pw_envelope,
};
use crate::error::{AccountError, GrantError, RotationError};
use crate::roots::{VaultRoots, vault_root, vault_root_hash};
use crate::sig::{EntrySigner, SignatureCheck};

/// At most 64 devices per rotation (`spec/protocol.md` §2.4).
pub const MAX_REMAINING: usize = 64;

/// `ASK_new ≠ ASK_old` (`spec/protocol.md` §8.1, ADR 0113): with the old
/// ASK, envelopes from before the rotation would still open.
fn require_new_ask(new: &AccountSecretKey, old: &AccountSecretKey) -> Result<(), RotationError> {
    if new.ct_eq(old) {
        return Err(RotationError::SameAsk);
    }
    Ok(())
}

/// What [`prepare_rekey`] needs.
pub struct RekeyInput<'a> {
    /// The verified chain at its head.
    pub state: &'a ChainState,
    /// The signing device; must be in `remaining`.
    pub signer: Signer<'a>,
    /// The current `IK_sig` (from the key envelope).
    pub current_ik: &'a dyn EntrySigner,
    /// The current ASK; the new one must differ.
    pub old_ask: &'a AccountSecretKey,
    /// The vault roots this device holds; the new key envelope hands them on
    /// (SCR-22). Only those that match the chain count.
    pub roots: &'a VaultRoots,
    /// The devices that stay; every other device counts as revoked from
    /// `rotation_begin` on.
    pub remaining: Vec<Id16>,
    /// The current heads of all vaults (`HeadsStale` otherwise).
    pub vault_heads: VaultHeads,
    /// The master password (asked again, `spec/protocol.md` §9.4).
    pub password: &'a dyn PasswordKey,
    /// KDF parameters of the new password envelope.
    pub kdf: KdfParams,
    /// `envelope_version` of the new password envelope.
    pub envelope_version: u64,
    /// Time (informational).
    pub time: u64,
}

/// A prepared rotation: the request and every new secret. The client
/// stores all of it as `RekeyPending` before sending (ADR 0121).
pub struct PreparedRekey {
    /// `PUT /v1/account/rekey`.
    pub request: RekeyRequest,
    /// The new account epoch.
    pub epoch: u32,
    /// The new URK.
    pub urk: Urk,
    /// The new ASK (a new emergency kit is required).
    pub ask: AccountSecretKey,
    /// The new `IK_sig`.
    pub identity_sig: SigningKey,
    /// The new `IK_kem`.
    pub identity_kem: KemPrivateKey,
    /// The new `K_auth`.
    pub k_auth: SymmetricKey,
    /// The chain after both entries.
    pub state: ChainState,
}

impl core::fmt::Debug for PreparedRekey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedRekey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The checks of `spec/protocol.md` §5.3 rule 5 before anything is signed. An
/// open rotation is no obstacle: the new one replaces it (SCR-22).
fn plan(
    state: &ChainState,
    signer: &Id16,
    remaining: &mut Vec<Id16>,
) -> Result<u32, RotationError> {
    remaining.sort_unstable();
    remaining.dedup();
    if remaining.is_empty() || remaining.len() > MAX_REMAINING {
        return Err(RotationError::RemainingSize);
    }
    if !remaining.contains(signer) {
        return Err(RotationError::SignerNotRemaining);
    }
    if !remaining.iter().all(|d| state.is_active(d)) {
        return Err(RotationError::DeviceNotActive);
    }
    state
        .epoch()
        .checked_add(1)
        .ok_or(RotationError::EpochOverflow)
}

/// The `SealInfo` of a rotation grant (`spec/protocol.md` §8.2).
fn grant_info(kem_pub: &KemPublicKey, account_id: &Id16, epoch: u32) -> SealInfo {
    SealInfo::new(SealLabel::Rekey, kem_pub, *account_id, epoch)
}

/// Prepare the atomic rekey step (`spec/protocol.md` §8.1 step 1).
///
/// # Errors
/// [`AccountError::Rotation`] (signer not remaining, inactive device, size), [`AccountError::DeviceNotActive`],
/// [`AccountError::Chain`] (`current_ik` is not the current `IK_sig`),
/// crypto errors.
pub fn prepare_rekey(
    input: RekeyInput<'_>,
    check: &impl SignatureCheck,
) -> Result<PreparedRekey, AccountError> {
    let RekeyInput {
        state,
        signer,
        current_ik,
        old_ask,
        roots,
        mut remaining,
        vault_heads,
        password,
        kdf,
        envelope_version,
        time,
    } = input;
    if !state.is_active(&signer.device_id) {
        return Err(AccountError::DeviceNotActive);
    }
    let epoch = plan(state, &signer.device_id, &mut remaining)?;
    let account_id = *state.account_id();

    let urk = SymmetricKey::generate()?;
    let ask = AccountSecretKey::generate()?;
    require_new_ask(&ask, old_ask)?;
    let identity_sig = SigningKey::generate()?;
    let identity_kem = KemPrivateKey::generate()?;
    let (pw_envelope, k_auth) = seal_pw_envelope(
        &account_id,
        &urk,
        &ask,
        password,
        kdf,
        time,
        envelope_version,
    )?;
    let keys = IdentityKeys {
        ik_sig_priv: Secret::new(*identity_sig.to_seed_bytes()),
        ik_kem_priv: Secret::new(*identity_kem.to_seed()),
        ask: Secret::new(*ask.expose()),
        vault_roots: roots.matching(state)?.for_envelope(epoch),
    };
    let key_envelope = seal_key_envelope(&account_id, epoch, &urk, &keys)?;

    let begin_payload = RotationBeginPayload {
        epoch,
        remaining: remaining.clone(),
        vault_heads,
    };
    let begin = sign_entry(
        state.next_entry(
            ChainPayload::RotationBegin(begin_payload),
            Some(signer.device_id),
            time,
        ),
        &[signer.key],
    )?;
    let after_begin_head = pr_format::ChainHead {
        seq: begin.entry().seq,
        entry_hash: pr_crypto::h(begin.hash_input()),
    };
    let rotate_payload = IdentityRotatePayload {
        ik_sig_pub: *identity_sig.verifying_key().as_bytes(),
        ik_kem_pub: *identity_kem.public_key().as_bytes(),
        pw_envelope_hash: hash_of(&pw_envelope)?,
        key_envelope_hash: hash_of(&key_envelope)?,
        epoch,
        vault_root_hash: vault_root_hash(
            &account_id,
            epoch,
            &vault_root(&account_id, epoch, &urk)?,
        )?,
    };
    let rotate = sign_entry(
        pr_format::ChainEntry {
            account_id,
            seq: after_begin_head.seq.saturating_add(1),
            prev_hash: after_begin_head.entry_hash,
            payload: ChainPayload::IdentityRotate(Box::new(rotate_payload)),
            time,
            signer: Some(signer.device_id),
        },
        &[signer.key, current_ik, &identity_sig],
    )?;

    let mut grants = Vec::with_capacity(remaining.len());
    let plain = pr_format::RekeyGrant {
        account_id,
        epoch,
        urk: Secret::new(*urk.as_bytes()),
        ask: Secret::new(*ask.expose()),
    };
    let plain = zeroize::Zeroizing::new(plain.encode()?);
    for id in remaining.iter().filter(|d| **d != signer.device_id) {
        let device = state.device(id).ok_or(RotationError::DeviceNotActive)?;
        let kem_pub = KemPublicKey::from_bytes(&device.cert.kem_pub)?;
        let s = pr_crypto::seal_to_bounded(
            &kem_pub,
            &grant_info(&kem_pub, &account_id, epoch),
            &plain,
            limits::REKEY_GRANT,
        )?;
        grants.push(DeviceGrant {
            device_id: *id,
            sealed: SealedRekeyGrant {
                kem_ct: s.kem_ct,
                sealed: s.sealed,
            },
        });
    }

    let request = RekeyRequest {
        rotation_begin: begin,
        identity_rotate: rotate,
        pw_envelope,
        key_envelope,
        k_auth: Secret::new(*k_auth.as_bytes()),
        grants,
    };
    // The request must survive the decoder and every check a receiver runs.
    request.encode()?;
    let next = apply_rekey(state, &request, check)?;
    Ok(PreparedRekey {
        request,
        epoch,
        urk,
        ask,
        identity_sig,
        identity_kem,
        k_auth,
        state: next,
    })
}

/// Apply a rekey request against the verified chain: `rekey-atomic`,
/// `rekey-entry`, then both entries as one step.
///
/// # Errors
/// As [`checks::check_rekey_request`] and [`ChainState::extend`].
pub fn apply_rekey(
    state: &ChainState,
    req: &RekeyRequest,
    check: &impl SignatureCheck,
) -> Result<ChainState, AccountError> {
    checks::check_rekey_request(req, check)?;
    Ok(state.extend(
        &[req.rotation_begin.clone(), req.identity_rotate.clone()],
        check,
    )?)
}

/// What an accepted grant yields.
pub struct AcceptedGrant {
    /// The new account epoch.
    pub epoch: u32,
    /// The new URK.
    pub urk: Urk,
    /// The new ASK.
    pub ask: AccountSecretKey,
    /// The identity keys from the new key envelope.
    pub identity: IdentityKeys,
    /// The vault roots: that of the new URK and those the envelope hands on.
    pub roots: VaultRoots,
    /// The epochs for which the envelope has no matching root.
    pub wrong_roots: Vec<u32>,
}

impl core::fmt::Debug for AcceptedGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AcceptedGrant")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Accept a rotation grant (`spec/protocol.md` §8.2) for device `own` with
/// `DK_kem` `own_kem`, whose account epoch so far is `own_epoch`:
///
/// 1. the grant's epoch is that of the latest `identity_rotate` of the
///    verified chain and higher than `own_epoch`; `own` is active;
/// 2. the URK in the grant opens the key envelope that `identity_rotate`
///    anchors;
/// 3. the ASK in the grant equals the ASK in that envelope; account and
///    epoch match;
/// 4. the vault root of that URK is the one `identity_rotate` commits to
///    (SCR-22).
///
/// The grant is opened with the `REKEY_GRANT` bound, so an oversized
/// ciphertext is refused before decapsulation.
///
/// # Errors
/// [`AccountError::Grant`]; the grant is to be discarded.
pub fn accept_rekey_grant(
    state: &ChainState,
    own: &Id16,
    own_kem: &KemPrivateKey,
    own_epoch: u32,
    grant: &StoredGrant,
    key_envelope: &KeyEnvelope,
) -> Result<AcceptedGrant, AccountError> {
    let epoch = state.epoch();
    if state.last_identity_rotate().is_none() || grant.epoch != epoch {
        return Err(GrantError::NotLatestEpoch.into());
    }
    if epoch <= own_epoch {
        return Err(GrantError::NotNewer.into());
    }
    if !state.is_active(own) {
        return Err(GrantError::DeviceNotActive.into());
    }
    if hash_of(key_envelope)? != *state.key_envelope_hash()
        || key_envelope.epoch != epoch
        || key_envelope.account_id != *state.account_id()
    {
        return Err(GrantError::KeyEnvelopeNotAnchored.into());
    }
    let info = grant_info(own_kem.public_key(), state.account_id(), epoch);
    let plain = pr_crypto::open_from_bounded(
        own_kem,
        &info,
        &grant.sealed.kem_ct,
        &grant.sealed.sealed,
        limits::REKEY_GRANT,
    )
    .map_err(|_| GrantError::Open)?;
    let g = RekeyGrant::decode(plain.expose()).map_err(|_| GrantError::Open)?;
    if g.account_id != *state.account_id() || g.epoch != epoch {
        return Err(GrantError::Open.into());
    }
    let urk = SymmetricKey::from_bytes(g.urk.expose());
    let identity =
        open_key_envelope_unanchored(key_envelope, &urk).map_err(|_| GrantError::UrkMismatch)?;
    let ask = AccountSecretKey::from_bytes(g.ask.expose());
    if !ask.ct_eq(&AccountSecretKey::from_bytes(identity.ask.expose())) {
        return Err(GrantError::AskMismatch.into());
    }
    let (roots, wrong_roots) =
        VaultRoots::from_envelope(state, &urk, &identity).map_err(|_| GrantError::VaultRoot)?;
    Ok(AcceptedGrant {
        epoch,
        urk,
        ask,
        identity,
        roots,
        wrong_roots,
    })
}

/// `rotation_end` after the vaults are re-encrypted (`spec/protocol.md`
/// §8.1 step 3).
///
/// # Errors
/// [`AccountError::Rotation`] with [`RotationError::NotOpen`],
/// [`AccountError::DeviceNotActive`], [`AccountError::Chain`].
pub fn rotation_end(
    state: &ChainState,
    signer: Signer<'_>,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(pr_format::SignedChainEntry, ChainState), AccountError> {
    let r = state
        .rotation()
        .filter(|r| r.rotated)
        .ok_or(RotationError::NotOpen)?;
    if !state.is_active(&signer.device_id) {
        return Err(AccountError::DeviceNotActive);
    }
    append(
        state,
        ChainPayload::RotationEnd(RotationEndPayload { epoch: r.epoch }),
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rotation_refuses_the_old_ask() {
        let old = AccountSecretKey::from_bytes(&[7; 32]);
        assert_eq!(
            require_new_ask(&AccountSecretKey::from_bytes(&[7; 32]), &old),
            Err(RotationError::SameAsk)
        );
        assert!(require_new_ask(&AccountSecretKey::from_bytes(&[8; 32]), &old).is_ok());
    }
}
