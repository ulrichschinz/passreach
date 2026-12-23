// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The vault keys of this device (`spec/protocol.md` §4.3, §6.6; SCR-22, ADR
//! 0800, 0801). They follow from the vault roots, one per account epoch: the
//! newest from the URK, the earlier ones from the key envelope. Only a root
//! that matches the commitment in the chain in use counts; whatever comes
//! from another chain, or from a device that put a false one into the
//! envelope, is as good as missing.
//!
//! The roots are kept on the disk as well, sealed under the device keys: a
//! device that has a root keeps it, whatever the next envelope says.

use pr_account::{ChainState, DeviceKeys, Urk, VaultRoots};
use pr_crypto::SymmetricKey;
use pr_format::{Id16, KeyEnvelope};
use pr_store::StoreOp;
use pr_vault::Keyring;

use super::{RealClient, Vaults, internal, persist, rotation};
use crate::ClientResult;

/// The keys of the account vault and of the personal vault. `roots` match
/// `chain`.
pub(super) fn rings(roots: &VaultRoots, chain: &ChainState) -> ClientResult<(Keyring, Keyring)> {
    let ring = |vault: &Id16| {
        let mut ring = Keyring::new();
        for (epoch, root) in roots.iter() {
            ring.insert(epoch, pr_account::vault_key(root, vault).map_err(internal)?);
        }
        Ok::<_, crate::ClientError>(ring)
    };
    Ok((
        ring(chain.account_vault_id())?,
        ring(chain.personal_vault_id())?,
    ))
}

/// The roots that count in `chain` for a device that holds `urk`, the URK of
/// `epoch`, and `known`, whatever it had before. The key envelope of the
/// chain fills the gaps if `urk` opens it.
///
/// The second value is `true` if that envelope holds a false root: one that
/// does not match, except for the zero bytes of a root that is missing here
/// as well (ADR 0801).
pub(super) fn gather(
    chain: &ChainState,
    envelope: &KeyEnvelope,
    urk: &Urk,
    epoch: u32,
    known: &VaultRoots,
) -> ClientResult<(VaultRoots, bool)> {
    let mut roots = known.matching(chain).map_err(internal)?;
    let own = pr_account::vault_root(chain.account_id(), epoch, urk).map_err(internal)?;
    roots.add(chain, epoch, &own).map_err(internal)?;
    let mut faulty = false;
    if epoch == chain.epoch()
        && let Ok(keys) = pr_account::open_key_envelope(chain, envelope, urk)
    {
        let mut given = keys.vault_roots.iter();
        for e in 0..epoch {
            let held = roots.get(e).is_some();
            let (fits, blank) = match given.next() {
                Some(r) => {
                    let root = SymmetricKey::from_bytes(r.expose());
                    let fits = roots.add(chain, e, &root).map_err(internal)?;
                    (fits, r.expose() == &[0; 32])
                }
                None => (false, true),
            };
            faulty |= !fits && (held || !blank);
        }
    }
    Ok((roots, faulty))
}

/// Epoch and root.
const ROW_LEN: usize = 4 + 32;

/// The row `vault-roots`.
pub(super) fn row(
    device: &DeviceKeys,
    account_id: &Id16,
    roots: &VaultRoots,
) -> ClientResult<StoreOp> {
    let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(roots.iter().count() * ROW_LEN));
    for (epoch, root) in roots.iter() {
        plain.extend_from_slice(&epoch.to_be_bytes());
        plain.extend_from_slice(root.as_bytes());
    }
    rotation::sealed_row(device, account_id, persist::META_VAULT_ROOTS, &plain)
}

impl Vaults {
    /// Whether this device holds the URK of the chain's epoch and with it the
    /// keys to write.
    pub(super) fn follows(&self, chain: &ChainState) -> bool {
        self.urk_epoch == chain.epoch() && self.roots.get(chain.epoch()).is_some()
    }

    /// Goes on with `roots`, which match `chain`, and opens what they open.
    pub(super) fn use_roots(&mut self, roots: VaultRoots, chain: &ChainState) -> ClientResult<()> {
        (self.account_keys, self.personal_keys) = rings(&roots, chain)?;
        self.roots = roots;
        self.account.reopen(&self.account_keys).map_err(internal)?;
        self.personal
            .reopen(&self.personal_keys)
            .map_err(internal)?;
        Ok(())
    }
}

impl RealClient {
    /// The roots on the disk that match `chain`; none if the row does not
    /// open. `None`: there is no row yet.
    pub(super) async fn stored_roots(
        &self,
        device: &DeviceKeys,
        chain: &ChainState,
    ) -> ClientResult<Option<VaultRoots>> {
        let row = self
            .open_row(device, chain.account_id(), persist::META_VAULT_ROOTS)
            .await?;
        if row.is_empty() {
            return Ok(None);
        }
        let mut roots = VaultRoots::default();
        for part in row.as_chunks::<ROW_LEN>().0 {
            if let Some((epoch, root)) = part.split_first_chunk::<4>()
                && let Ok(root) = root.try_into()
            {
                let root = SymmetricKey::from_bytes(root);
                roots
                    .add(chain, u32::from_be_bytes(*epoch), &root)
                    .map_err(internal)?;
            }
        }
        Ok(Some(roots))
    }

    /// Names the device that put false roots into the key envelope of
    /// `chain`'s epoch in the security log.
    pub(super) async fn tell_false_roots(&self, chain: &ChainState) {
        let signer = chain.epoch_signer(chain.epoch());
        self.tell(signer.into_iter().map(|by| (by, None)).collect())
            .await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pr_store::{MemoryStore, Store};

    use super::super::key_order_tests::{client, client_with, rotate};
    use super::*;
    use crate::*;

    /// The row on the disk holds roots of another chain (a server lost the
    /// rotation they come from) or nothing readable: neither counts, and the
    /// device opens everything all the same (ADR 0801).
    #[tokio::test(flavor = "multi_thread")]
    async fn roots_on_the_disk_that_do_not_fit_the_chain_do_not_count() {
        let (_other_mock, _, other) = client().await;
        rotate(&other).await.expect("rotated");
        let foreign = other.with_vaults(|v, _| Ok(v.roots.clone()));
        let foreign = foreign.expect("unlocked");

        let store = Arc::new(MemoryStore::new());
        let platform = Arc::new(crate::platform::FixedPlatform::new(1_000, 1));
        let open = |net: Arc<dyn pr_sync::Http>| {
            RealClient::with_storage(net, store.clone(), platform.clone())
        };
        let (_mock, net, c) = client_with(open).await;
        rotate(&c).await.expect("rotated");
        let (right, false_row) = c
            .with_vaults(|v, a| {
                let device = a.device.as_ref().expect("device");
                Ok((
                    v.roots.clone(),
                    row(device, a.chain.account_id(), &foreign)?,
                ))
            })
            .expect("unlocked");
        assert_eq!(foreign.iter().count(), 2);
        let damaged = StoreOp::Put {
            table: pr_store::Table::Meta,
            key: persist::META_VAULT_ROOTS.to_vec(),
            value: vec![7; 60],
        };
        drop(c);
        for op in [false_row, damaged] {
            store.commit(vec![op]).await.expect("written");
            let c = open(net.clone());
            c.load().await.expect("loads");
            let pw = SecretString::from("correct horse battery staple");
            c.unlock_with_password(pw).await.expect("opens");
            c.with_vaults(|v, a| {
                assert!(v.follows(&a.chain));
                let held: Vec<_> = v.roots.iter().map(|(e, r)| (e, *r.as_bytes())).collect();
                let want: Vec<_> = right.iter().map(|(e, r)| (e, *r.as_bytes())).collect();
                assert_eq!(held, want);
                Ok(())
            })
            .expect("unlocked");
            let list = c.vault().list(ListFilter::default()).await.expect("list");
            assert!(list.len() == 1 && list[0].damaged_by.is_none());
            c.sync().now().await.expect("sync");
        }
    }
}
