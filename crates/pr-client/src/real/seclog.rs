// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The security log of the real client (`docs/05` E-04, `spec/protocol.md`
//! §9.4): the account-wide entries come from the verified account chain
//! (devices added and revoked, password changed, recovery code set or
//! removed, keys rotated), so every device shows the same history and the
//! server cannot invent or hide one without breaking the chain. Entries
//! that only this device knows (emergency kit shown, secret revealed,
//! attachment opened) are kept locally in `meta` under `security-log`:
//! kind, time, device id and item id only, never a value.

use std::sync::MutexGuard;

use pr_store::{StoreOp, Table};

use super::{RealClient, internal, now_secs};
use crate::{ClientResult, DeviceId, ItemId, SecurityEvent, SecurityEventKind};

const META_SECURITY_LOG: &[u8] = b"security-log";
/// Local entries kept at most (the oldest are dropped).
const MAX_LOCAL: usize = 1000;
const RECORD: usize = 1 + 8 + 16 + 1 + 16;

fn code(k: SecurityEventKind) -> u8 {
    use SecurityEventKind as K;
    match k {
        K::DeviceAdded => 1,
        K::DeviceRevoked => 2,
        K::KeysRotated => 3,
        K::PasswordChanged => 4,
        K::RecoveryCodeCreated => 5,
        K::EmergencyKitUsed => 6,
        K::Exported => 7,
        K::Reanchored => 8,
        K::RecoveryCodeRemoved => 9,
        K::RecoveryCodeUsed => 10,
        K::SecretRevealed => 11,
        K::AttachmentOpened => 12,
        K::EmergencyKitShown => 13,
        K::AccountDataRepaired => 14,
    }
}

fn kind(c: u8) -> Option<SecurityEventKind> {
    use SecurityEventKind as K;
    Some(match c {
        1 => K::DeviceAdded,
        2 => K::DeviceRevoked,
        3 => K::KeysRotated,
        4 => K::PasswordChanged,
        5 => K::RecoveryCodeCreated,
        6 => K::EmergencyKitUsed,
        7 => K::Exported,
        8 => K::Reanchored,
        9 => K::RecoveryCodeRemoved,
        10 => K::RecoveryCodeUsed,
        11 => K::SecretRevealed,
        12 => K::AttachmentOpened,
        13 => K::EmergencyKitShown,
        14 => K::AccountDataRepaired,
        _ => return None,
    })
}

pub(super) fn encode(events: &[SecurityEvent]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + events.len() * RECORD);
    out.push(1);
    for e in events {
        out.push(code(e.kind));
        out.extend_from_slice(&e.time.to_be_bytes());
        out.extend_from_slice(&e.device_id.to_bytes());
        match &e.item_id {
            Some(i) => {
                out.push(1);
                out.extend_from_slice(&i.to_bytes());
            }
            None => out.extend_from_slice(&[0; 17]),
        }
    }
    out
}

/// Decodes the stored local log; a malformed store yields what decodes
/// up to the first bad record (display only, never trusted).
pub(super) fn decode(b: &[u8]) -> Vec<SecurityEvent> {
    let Some((&1, rest)) = b.split_first() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in rest.as_chunks::<RECORD>().0 {
        let Some(k) = kind(r[0]) else { break };
        let time = u64::from_be_bytes(r[1..9].try_into().unwrap_or_default());
        let dev: [u8; 16] = r[9..25].try_into().unwrap_or_default();
        let item: [u8; 16] = r[26..42].try_into().unwrap_or_default();
        out.push(SecurityEvent {
            kind: k,
            time,
            device_id: DeviceId::from_bytes(dev),
            item_id: (r[25] == 1).then(|| ItemId::from_bytes(item)),
        });
    }
    out
}

/// The security-log entry for a verified chain entry, if it is one the
/// user cares about. Device entries name the device concerned.
pub(super) fn of_chain(e: &pr_account::ChainEvent) -> Option<SecurityEvent> {
    use SecurityEventKind as K;
    let k = match e.kind {
        "genesis" | "device_add" => K::DeviceAdded,
        // A device that joined with the recovery code (ADR 0125).
        "device_add_recovery" => K::RecoveryCodeUsed,
        "device_revoke" => K::DeviceRevoked,
        "pw_envelope_hash" => K::PasswordChanged,
        "recovery_set" => K::RecoveryCodeCreated,
        "recovery_revoke" => K::RecoveryCodeRemoved,
        "rotation_end" => K::KeysRotated,
        _ => return None,
    };
    let dev = e.subject.or(e.signer).unwrap_or_default();
    Some(SecurityEvent {
        kind: k,
        time: e.time,
        device_id: DeviceId::from_bytes(dev),
        item_id: None,
    })
}

impl RealClient {
    fn local_log(&self) -> MutexGuard<'_, Option<Vec<SecurityEvent>>> {
        match self.local_log.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// Records a local entry by this device (kept in memory; written to
    /// storage by the next [`RealClient::flush_security_log`]).
    pub(super) fn log_local(&self, kind: SecurityEventKind, item_id: Option<ItemId>) {
        if let Ok(dev) = self.with_account(|a| Ok(a.device_id)) {
            self.log_local_of(dev, kind, item_id);
        }
    }

    /// [`Self::log_local`] about another device.
    pub(super) fn log_local_of(
        &self,
        dev: pr_format::Id16,
        kind: SecurityEventKind,
        item_id: Option<ItemId>,
    ) {
        let mut g = self.local_log();
        let v = g.get_or_insert_with(Vec::new);
        v.push(SecurityEvent {
            kind,
            time: now_secs(),
            device_id: DeviceId::from_bytes(dev),
            item_id,
        });
        if v.len() > MAX_LOCAL {
            let drop_n = v.len() - MAX_LOCAL;
            v.drain(..drop_n);
        }
    }

    /// Merges the stored local entries with the ones recorded since and
    /// writes them back (persistent clients).
    pub(super) async fn flush_security_log(&self) -> ClientResult<Vec<SecurityEvent>> {
        let Some(st) = &self.storage else {
            return Ok(self.local_log().clone().unwrap_or_default());
        };
        let stored = st
            .store
            .get(Table::Meta, META_SECURITY_LOG)
            .await
            .map_err(internal)?
            .map(|b| decode(&b))
            .unwrap_or_default();
        let merged = {
            let mut g = self.local_log();
            let fresh = g.take().unwrap_or_default();
            let mut all = stored;
            // Entries in memory that are not stored yet (the stored list is
            // a prefix of what this client wrote, so compare by content).
            for e in fresh {
                if !all.contains(&e) {
                    all.push(e);
                }
            }
            if all.len() > MAX_LOCAL {
                let drop_n = all.len() - MAX_LOCAL;
                all.drain(..drop_n);
            }
            *g = Some(Vec::new());
            all
        };
        st.store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key: META_SECURITY_LOG.to_vec(),
                value: encode(&merged),
            }])
            .await
            .map_err(internal)?;
        Ok(merged)
    }

    /// `Account::security_log`: chain entries and this device's local
    /// entries, newest first.
    pub(super) async fn security_log_impl(&self) -> ClientResult<Vec<SecurityEvent>> {
        let chain: Vec<SecurityEvent> =
            self.with_account(|a| Ok(a.chain.events().iter().filter_map(of_chain).collect()))?;
        let local = self.flush_security_log().await?;
        let mut all = chain;
        all.extend(local);
        all.sort_by_key(|e| core::cmp::Reverse(e.time));
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_log_round_trip() {
        let v = vec![
            SecurityEvent {
                kind: SecurityEventKind::EmergencyKitShown,
                time: 7,
                device_id: DeviceId::from_bytes([1; 16]),
                item_id: None,
            },
            SecurityEvent {
                kind: SecurityEventKind::SecretRevealed,
                time: 9,
                device_id: DeviceId::from_bytes([2; 16]),
                item_id: Some(ItemId::from_bytes([3; 16])),
            },
        ];
        assert_eq!(decode(&encode(&v)), v);
        assert!(decode(&[9, 1, 2]).is_empty());
    }

    const ALL: [SecurityEventKind; 14] = [
        SecurityEventKind::DeviceAdded,
        SecurityEventKind::DeviceRevoked,
        SecurityEventKind::KeysRotated,
        SecurityEventKind::PasswordChanged,
        SecurityEventKind::RecoveryCodeCreated,
        SecurityEventKind::EmergencyKitUsed,
        SecurityEventKind::Exported,
        SecurityEventKind::Reanchored,
        SecurityEventKind::RecoveryCodeRemoved,
        SecurityEventKind::RecoveryCodeUsed,
        SecurityEventKind::SecretRevealed,
        SecurityEventKind::AttachmentOpened,
        SecurityEventKind::EmergencyKitShown,
        SecurityEventKind::AccountDataRepaired,
    ];

    #[test]
    fn every_kind_has_its_own_stored_code() {
        let mut codes: Vec<u8> = ALL.iter().map(|k| code(*k)).collect();
        for k in ALL {
            assert_eq!(kind(code(k)), Some(k));
        }
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), ALL.len(), "codes are distinct");
        assert_eq!(kind(0), None);
        assert_eq!(kind(15), None);
        let v: Vec<SecurityEvent> = ALL
            .iter()
            .enumerate()
            .map(|(i, k)| SecurityEvent {
                kind: *k,
                time: u64::MAX - i as u64,
                device_id: DeviceId::from_bytes([i as u8; 16]),
                item_id: (i % 2 == 0).then(|| ItemId::from_bytes([0xa0 | i as u8; 16])),
            })
            .collect();
        let b = encode(&v);
        assert_eq!(b.len(), 1 + ALL.len() * RECORD);
        assert_eq!(decode(&b), v);
    }

    /// A damaged store is shown up to the first bad record, never past it
    /// and never with invented entries.
    #[test]
    fn damaged_store_decodes_only_the_good_prefix() {
        let ev = |k, t| SecurityEvent {
            kind: k,
            time: t,
            device_id: DeviceId::from_bytes([4; 16]),
            item_id: None,
        };
        let v = vec![
            ev(SecurityEventKind::SecretRevealed, 1),
            ev(SecurityEventKind::AttachmentOpened, 2),
            ev(SecurityEventKind::EmergencyKitShown, 3),
        ];
        let mut b = encode(&v);
        // An unknown kind in the second record: only the first survives.
        b[1 + RECORD] = 200;
        assert_eq!(decode(&b), v[..1].to_vec());
        // A cut-off last record is dropped.
        let b = encode(&v);
        assert_eq!(decode(&b[..b.len() - 1]), v[..2].to_vec());
        // Another format version: nothing.
        let mut b = encode(&v);
        b[0] = 2;
        assert!(decode(&b).is_empty());
        assert!(decode(&[]).is_empty());
    }

    #[test]
    fn chain_entries_map_to_log_entries() {
        let ev = |kind: &'static str, signer, subject| pr_account::ChainEvent {
            seq: 1,
            kind,
            time: 42,
            signer,
            subject,
        };
        let cases = [
            ("genesis", SecurityEventKind::DeviceAdded),
            ("device_add", SecurityEventKind::DeviceAdded),
            ("device_add_recovery", SecurityEventKind::RecoveryCodeUsed),
            ("device_revoke", SecurityEventKind::DeviceRevoked),
            ("pw_envelope_hash", SecurityEventKind::PasswordChanged),
            ("recovery_set", SecurityEventKind::RecoveryCodeCreated),
            ("recovery_revoke", SecurityEventKind::RecoveryCodeRemoved),
            ("rotation_end", SecurityEventKind::KeysRotated),
        ];
        for (name, want) in cases {
            let e = of_chain(&ev(name, Some([1; 16]), Some([2; 16]))).unwrap();
            assert_eq!(e.kind, want, "{name}");
            assert_eq!(e.time, 42);
            // The device concerned, not the signer.
            assert_eq!(e.device_id, DeviceId::from_bytes([2; 16]));
            assert_eq!(e.item_id, None);
        }
        // Without a subject: the signer.
        let e = of_chain(&ev("pw_envelope_hash", Some([1; 16]), None)).unwrap();
        assert_eq!(e.device_id, DeviceId::from_bytes([1; 16]));
        // Entries the user does not see.
        for name in ["rotation_begin", "vault_create", "other"] {
            assert!(of_chain(&ev(name, Some([1; 16]), None)).is_none(), "{name}");
        }
    }
}
