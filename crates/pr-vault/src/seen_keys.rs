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
            });
        }
    }

    pub(crate) fn of(&self, vault_id: &Id16) -> impl Iterator<Item = (u32, &[SeenKey])> {
        let epochs = self.0.get(vault_id).into_iter().flatten();
        epochs.map(|(e, k)| (*e, k.as_slice()))
    }
}
