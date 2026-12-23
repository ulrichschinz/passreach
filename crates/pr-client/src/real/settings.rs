// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The settings of this device, kept across restarts (ADR 0713): one
//! versioned record in `meta` under `settings`. It holds only values that
//! say nothing about the user's accounts, so it is not sealed and can be
//! read while locked.
//!
//! The never-save list and the user's equivalent domains name web sites.
//! They must not lie on the disk in the clear, and the specification has no
//! sealed place for them yet (`local-purpose` is closed, the keys of
//! `AccountSettingsBody.32` are not registered); until it has one they live
//! in memory only.

use pr_store::{StoreOp, Table};

use super::persist::Storage;
use super::{RealClient, internal};
use crate::*;

const META_SETTINGS: &[u8] = b"settings";
/// Format version (first byte). A new version gets a new decoder; the old
/// one stays (ADR 0699).
const VERSION: u8 = 1;

pub(super) fn defaults() -> Settings {
    Settings {
        lock_timeout_secs: 900,
        timeout_action: TimeoutAction::Lock,
        clipboard_clear_secs: 30,
        equivalent_domains: Vec::new(),
        never_save_hosts: Vec::new(),
        default_match_mode: MatchMode::Host,
        server_urls: Vec::new(),
    }
}

fn check(s: &Settings) -> ClientResult<()> {
    let range = |argument| Err(ClientError::invalid(argument, InvalidReason::OutOfRange));
    if !(60..=604_800).contains(&s.lock_timeout_secs) {
        return range("lockTimeoutSecs");
    }
    if s.clipboard_clear_secs != 0 && !(5..=600).contains(&s.clipboard_clear_secs) {
        return range("clipboardClearSecs");
    }
    Ok(())
}

/// Version 1: `1 ‖ lock timeout (u32 BE) ‖ timeout action ‖ clipboard
/// (u32 BE) ‖ match mode`, 11 bytes.
fn encode(s: &Settings) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend_from_slice(&s.lock_timeout_secs.to_be_bytes());
    out.push(match s.timeout_action {
        TimeoutAction::Lock => 0,
        TimeoutAction::LockRequirePassword => 1,
    });
    out.extend_from_slice(&s.clipboard_clear_secs.to_be_bytes());
    out.push(match s.default_match_mode {
        MatchMode::Host => 0,
        MatchMode::Domain => 1,
        MatchMode::Exact => 2,
        MatchMode::Prefix => 3,
        MatchMode::Regex => 4,
        MatchMode::Never => 5,
    });
    out
}

/// `None` for anything but a well-formed version 1 record.
fn decode(b: &[u8]) -> Option<Settings> {
    let b: &[u8; 11] = b.try_into().ok()?;
    if b[0] != VERSION {
        return None;
    }
    let s = Settings {
        lock_timeout_secs: u32::from_be_bytes([b[1], b[2], b[3], b[4]]),
        timeout_action: match b[5] {
            0 => TimeoutAction::Lock,
            1 => TimeoutAction::LockRequirePassword,
            _ => return None,
        },
        clipboard_clear_secs: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
        default_match_mode: match b[10] {
            0 => MatchMode::Host,
            1 => MatchMode::Domain,
            2 => MatchMode::Exact,
            3 => MatchMode::Prefix,
            4 => MatchMode::Regex,
            5 => MatchMode::Never,
            _ => return None,
        },
        ..defaults()
    };
    check(&s).ok()?;
    Some(s)
}

async fn stored(storage: &Storage) -> ClientResult<Option<Vec<u8>>> {
    storage
        .store
        .get(Table::Meta, META_SETTINGS)
        .await
        .map_err(internal)
}

impl RealClient {
    /// Takes the stored settings over at the start. A record that does not
    /// decode (damaged, or of a newer version) leaves the defaults.
    pub(super) async fn load_settings(&self, storage: &Storage) -> ClientResult<()> {
        if let Some(s) = stored(storage).await?.as_deref().and_then(decode)
            && let Ok(mut g) = self.settings.lock()
        {
            *g = s;
        }
        Ok(())
    }

    pub(super) fn settings_get(&self) -> Settings {
        let mut s = self
            .settings
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| defaults());
        if let Ok(urls) = self.with_account(|a| Ok(a.urls.clone())) {
            s.server_urls = urls;
        }
        s
    }

    /// Reported as set only once it is on disk.
    pub(super) async fn settings_set(&self, settings: Settings) -> ClientResult<Settings> {
        check(&settings)?;
        if let Some(storage) = &self.storage {
            if stored(storage)
                .await?
                .and_then(|b| b.first().copied())
                .is_some_and(|v| v > VERSION)
            {
                return Err(ClientError::InvalidState {
                    reason: "the stored settings are of a newer version".to_owned(),
                });
            }
            storage
                .store
                .commit(vec![StoreOp::Put {
                    table: Table::Meta,
                    key: META_SETTINGS.to_vec(),
                    value: encode(&settings),
                }])
                .await
                .map_err(internal)?;
        }
        if let Ok(mut s) = self.settings.lock() {
            *s = settings;
        }
        Ok(self.settings_get())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;
    use std::sync::Arc;

    /// The fixture of version 1 (ADR 0699): these bytes must decode to these
    /// settings in every later version.
    const V1: [u8; 11] = [1, 0, 0, 0, 120, 1, 0, 0, 0, 10, 1];

    fn v1() -> Settings {
        Settings {
            lock_timeout_secs: 120,
            timeout_action: TimeoutAction::LockRequirePassword,
            clipboard_clear_secs: 10,
            default_match_mode: MatchMode::Domain,
            ..defaults()
        }
    }

    #[test]
    fn version_1_is_fixed() {
        assert_eq!(encode(&v1()), V1);
        assert_eq!(decode(&V1), Some(v1()));
        for mode in [
            MatchMode::Host,
            MatchMode::Domain,
            MatchMode::Exact,
            MatchMode::Prefix,
            MatchMode::Regex,
            MatchMode::Never,
        ] {
            let s = Settings {
                default_match_mode: mode,
                ..defaults()
            };
            assert_eq!(decode(&encode(&s)), Some(s));
        }
    }

    #[test]
    fn damaged_records_are_refused() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&V1[..10]), None);
        for (at, value) in [(0, 2), (4, 1), (5, 9), (9, 1), (10, 6)] {
            let mut b = V1;
            b[at] = value;
            assert_eq!(decode(&b), None, "byte {at}");
        }
    }

    fn client(store: &Arc<dyn pr_store::Store>) -> RealClient {
        RealClient::with_storage(
            Arc::new(pr_sync::native::HyperHttp::new()),
            Arc::clone(store),
            Arc::new(crate::platform::FixedPlatform::new(1_000, 1)),
        )
    }

    /// X-SETTINGS: a restarted client has the settings again, and names of
    /// web sites never reach the store in the clear.
    #[tokio::test]
    async fn settings_survive_a_restart() {
        let store: Arc<dyn pr_store::Store> = Arc::new(pr_store::MemoryStore::new());
        let c = client(&store);
        c.load().await.unwrap();
        c.settings_set(Settings {
            never_save_hosts: vec!["clinic.example".to_owned()],
            ..v1()
        })
        .await
        .unwrap();
        assert_eq!(c.settings_get().never_save_hosts, ["clinic.example"]);
        let raw = store.get(Table::Meta, META_SETTINGS).await.unwrap();
        assert_eq!(raw.as_deref(), Some(&V1[..]));

        let c = client(&store);
        c.load().await.unwrap();
        assert_eq!(c.settings_get(), v1());
        // A value out of range changes nothing.
        let bad = Settings {
            lock_timeout_secs: 0,
            ..v1()
        };
        assert!(c.settings_set(bad).await.is_err());
        assert_eq!(c.settings_get(), v1());
    }

    #[tokio::test]
    async fn a_newer_record_is_left_alone() {
        let store: Arc<dyn pr_store::Store> = Arc::new(pr_store::MemoryStore::new());
        let newer = vec![2, 7, 7];
        store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key: META_SETTINGS.to_vec(),
                value: newer.clone(),
            }])
            .await
            .unwrap();
        let c = client(&store);
        c.load().await.unwrap();
        assert_eq!(c.settings_get(), defaults());
        assert!(c.settings_set(v1()).await.is_err());
        let raw = store.get(Table::Meta, META_SETTINGS).await.unwrap();
        assert_eq!(raw, Some(newer));
    }
}
