// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Vault roots (`spec/protocol.md` §4.3, §6.6; SCR-22, ADR 0800, 0801).
//!
//! Every account epoch has one root, derived from its URK. The keys of the
//! account vault and of the personal vault in that epoch come from it. The
//! roots of earlier epochs travel in the key envelope, and the chain carries
//! a commitment to each root, signed when its epoch began. A root counts only
//! if it matches that commitment ([`VaultRoots`] takes no other), so no
//! device can hand on a wrong one.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use pr_crypto::{SymmetricKey, hkdf, labelled_hash, labels};
use pr_format::{Hash32, Id16, IdentityKeys, Key32, Secret, VaultRootInput, Wire};
use zeroize::Zeroizing;

use crate::chain::ChainState;
use crate::envelope::Urk;
use crate::error::AccountError;

/// `VR[epoch]`: the root of one account epoch, from the URK of that epoch.
///
/// # Errors
/// [`AccountError::Crypto`].
pub fn vault_root(account_id: &Id16, epoch: u32, urk: &Urk) -> Result<SymmetricKey, AccountError> {
    let mut k = Zeroizing::new([0u8; 32]);
    let info: [&[u8]; 2] = [account_id, &epoch.to_be_bytes()];
    hkdf(urk.as_bytes(), &[], labels::VAULT_ROOT, &info, &mut k[..])?;
    Ok(SymmetricKey::from_zeroizing(k))
}

/// `VK[vault_id, epoch]`: the key of the account vault or the personal vault,
/// from the root of the epoch.
///
/// # Errors
/// [`AccountError::Crypto`].
pub fn vault_key(root: &SymmetricKey, vault_id: &Id16) -> Result<SymmetricKey, AccountError> {
    let mut k = Zeroizing::new([0u8; 32]);
    hkdf(
        root.as_bytes(),
        &[],
        labels::VAULT_KEY,
        &[vault_id],
        &mut k[..],
    )?;
    Ok(SymmetricKey::from_zeroizing(k))
}

/// `VC[epoch]`: the commitment to a root that `genesis` or `identity_rotate`
/// carries.
///
/// # Errors
/// [`AccountError::Encode`].
pub fn vault_root_hash(
    account_id: &Id16,
    epoch: u32,
    root: &SymmetricKey,
) -> Result<Hash32, AccountError> {
    let input = VaultRootInput {
        account_id: *account_id,
        epoch,
        root: Secret::new(*root.as_bytes()),
    };
    let bytes = Zeroizing::new(input.encode()?);
    Ok(labelled_hash(labels::VAULT_COMMITMENT, &bytes))
}

/// The roots a device holds, by epoch. Each one matched the commitment of its
/// epoch in the verified chain it was added with. The chain of a device can
/// change (a server that lost a rotation): [`VaultRoots::matching`] sorts out
/// what does not belong to another chain.
#[derive(Default)]
pub struct VaultRoots(BTreeMap<u32, SymmetricKey>);

impl core::fmt::Debug for VaultRoots {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl Clone for VaultRoots {
    fn clone(&self) -> Self {
        Self(self.iter().map(|(e, r)| (e, copy(r))).collect())
    }
}

fn copy(k: &SymmetricKey) -> SymmetricKey {
    SymmetricKey::from_bytes(k.as_bytes())
}

impl VaultRoots {
    /// Adds the root of `epoch` if it matches the commitment of `state`.
    /// `false`, and nothing changes, if it does not or the epoch is unknown.
    ///
    /// # Errors
    /// [`AccountError::Encode`].
    pub fn add(
        &mut self,
        state: &ChainState,
        epoch: u32,
        root: &SymmetricKey,
    ) -> Result<bool, AccountError> {
        let hash = vault_root_hash(state.account_id(), epoch, root)?;
        if state.vault_root_hash(epoch) != Some(&hash) {
            return Ok(false);
        }
        self.0.entry(epoch).or_insert_with(|| copy(root));
        Ok(true)
    }

    /// The roots the holder of `urk`, the URK of `state`'s epoch, gets from
    /// the opened key envelope of that epoch, and the epochs below for which
    /// the envelope has no matching root.
    ///
    /// # Errors
    /// [`AccountError::VaultRoot`] if the root of the URK itself does not
    /// match: whoever made this epoch committed to another one, and nobody
    /// could read what is written under it.
    pub fn from_envelope(
        state: &ChainState,
        urk: &Urk,
        keys: &IdentityKeys,
    ) -> Result<(Self, Vec<u32>), AccountError> {
        let mut roots = Self::default();
        let epoch = state.epoch();
        if !roots.add(state, epoch, &vault_root(state.account_id(), epoch, urk)?)? {
            return Err(AccountError::VaultRoot);
        }
        let mut given = keys.vault_roots.iter();
        let mut wrong = Vec::new();
        for e in 0..epoch {
            let fits = match given.next() {
                Some(r) => roots.add(state, e, &SymmetricKey::from_bytes(r.expose()))?,
                None => false,
            };
            if !fits {
                wrong.push(e);
            }
        }
        Ok((roots, wrong))
    }

    /// The root of `epoch`, if held.
    #[must_use]
    pub fn get(&self, epoch: u32) -> Option<&SymmetricKey> {
        self.0.get(&epoch)
    }

    /// Every root held, by epoch.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &SymmetricKey)> {
        self.0.iter().map(|(e, r)| (*e, r))
    }

    /// Takes over what `other` has and this one lacks.
    pub fn fill_from(&mut self, other: &Self) {
        for (e, r) in other.iter() {
            self.0.entry(e).or_insert_with(|| copy(r));
        }
    }

    /// Those of these roots that match the commitments of `state`.
    ///
    /// # Errors
    /// [`AccountError::Encode`].
    pub fn matching(&self, state: &ChainState) -> Result<Self, AccountError> {
        let mut out = Self::default();
        for (e, r) in self.iter() {
            out.add(state, e, r)?;
        }
        Ok(out)
    }

    /// The list for a key envelope of `epoch`: exactly the epochs below it,
    /// 32 zero bytes for a root that is not here.
    pub(crate) fn for_envelope(&self, epoch: u32) -> Vec<Key32> {
        let root = |e| {
            self.get(e)
                .map_or(Secret::new([0; 32]), |r| Secret::new(*r.as_bytes()))
        };
        (0..epoch).map(root).collect()
    }
}
