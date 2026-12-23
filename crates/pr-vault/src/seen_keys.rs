// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every key the `vault-keys` items of the account vault have ever held
//! (ADR 0790). Any device of the account can write such an item anew, so
//! what it holds now says little; what it once held is never forgotten here.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use pr_format::{Id16, ItemBody, Secret, VaultKeysBody, Wire};

/// Keys kept per epoch. Honest devices need one, or two if one was
/// exchanged; the limit is there because each damaged record is tried with
/// all of them.
const MAX_KEYS: usize = 32;

/// One key of an epoch, as a verified revision held it.
#[derive(Clone, Debug)]
pub struct SeenKey {
    /// The key.
    pub key: Secret<32>,
    /// This device saw it appear: in the first revision of the item, or in
    /// one after a revision without a key for this epoch.
    pub born: bool,
    /// The lowest commit counter of a record it opened on the branch of the
    /// account this device came from, if both branches have that commit
    /// ([`Replica::keep_vault_key`](crate::Replica::keep_vault_key)).
    pub used: Option<u64>,
}

type Epochs = BTreeMap<u32, Vec<SeenKey>>;

#[derive(Clone, Debug, Default)]
pub(crate) struct SeenKeys(BTreeMap<Id16, Epochs>);

/// The `vault-keys` item `body`, if it is one.
pub(crate) fn decode(body: &ItemBody) -> Option<VaultKeysBody> {
    if body.item_type != "vault-keys" {
        return None;
    }
    let bytes = zeroize::Zeroizing::new(body.encode().ok()?);
    VaultKeysBody::decode(&bytes).ok()
}

impl SeenKeys {
    /// Learns from a revision of a `vault-keys` item sealed under `epoch`.
    /// `first`: the item's first revision; `before`: the last one that opened.
    ///
    /// A key for a later epoch than the record's own cannot be meant
    /// honestly: that epoch did not exist yet. Whoever wrote it wants the
    /// next rotation to use it.
    pub(crate) fn learn(
        &mut self,
        body: &ItemBody,
        epoch: u32,
        first: bool,
        before: Option<&ItemBody>,
    ) {
        let Some(now) = decode(body) else { return };
        let before = before.and_then(decode);
        let before = before.filter(|b| b.vault_id == now.vault_id);
        let epochs = self.0.entry(now.vault_id).or_default();
        for (e, key) in now.keys.range(..=u64::from(epoch)) {
            let Ok(e32) = u32::try_from(*e) else { continue };
            let known = epochs.entry(e32).or_default();
            if known.iter().any(|k| k.key == *key) {
                continue;
            }
            let appeared = first || before.as_ref().is_some_and(|b| !b.keys.contains_key(e));
            if known.len() >= MAX_KEYS {
                known.pop();
            }
            known.push(SeenKey {
                key: key.clone(),
                born: appeared && known.is_empty(),
                used: None,
            });
        }
    }

    /// Takes over a key this device has read on another branch of the
    /// account. In front: whatever is written here later never displaces it.
    pub(crate) fn keep(
        &mut self,
        vault_id: &Id16,
        epoch: u32,
        key: &Secret<32>,
        used: Option<u64>,
    ) {
        let epochs = self.0.entry(*vault_id).or_default();
        let known = epochs.entry(epoch).or_default();
        if let Some(k) = known.iter_mut().find(|k| k.key == *key) {
            k.used = used.or(k.used);
            return;
        }
        known.truncate(MAX_KEYS - 1);
        known.insert(
            0,
            SeenKey {
                key: key.clone(),
                born: false,
                used,
            },
        );
    }

    pub(crate) fn of(&self, vault_id: &Id16) -> impl Iterator<Item = (u32, &[SeenKey])> {
        let epochs = self.0.get(vault_id).into_iter().flatten();
        epochs.map(|(e, k)| (*e, k.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: Id16 = [7; 16];

    fn key(n: u8) -> Secret<32> {
        Secret::new([n; 32])
    }

    fn seen(k: &SeenKeys) -> Vec<(u32, u8, Option<u64>)> {
        let all = k.of(&V);
        all.flat_map(|(e, ks)| ks.iter().map(move |k| (e, k.key.expose()[0], k.used)))
            .collect()
    }

    #[test]
    fn a_key_of_another_branch_is_kept_once_and_in_front() {
        let mut k = SeenKeys::default();
        k.keep(&V, 1, &key(1), None);
        k.keep(&V, 1, &key(2), Some(9));
        assert_eq!(seen(&k), [(1, 2, Some(9)), (1, 1, None)]);
        // Known already: only what is known about its use is added.
        k.keep(&V, 1, &key(1), Some(4));
        k.keep(&V, 1, &key(2), None);
        assert_eq!(seen(&k), [(1, 2, Some(9)), (1, 1, Some(4))]);
        assert!(k.of(&[8; 16]).next().is_none());
    }

    #[test]
    fn a_full_epoch_still_takes_a_key_of_another_branch() {
        let mut k = SeenKeys::default();
        for n in 0..40 {
            k.keep(&V, 0, &key(n), None);
        }
        let all = seen(&k);
        assert_eq!(all.len(), MAX_KEYS);
        assert_eq!(all[0], (0, 39, None));
    }
}
