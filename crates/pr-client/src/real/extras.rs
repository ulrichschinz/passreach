// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Small namespaces the sprint version answers itself: unlock methods
//! (none set up), devices from the verified chain, the password generator,
//! templates, settings (in memory).

use super::{RealClient, internal};
use crate::*;

pub(super) fn ready<'a, T: crate::MaybeSend + 'a>(r: ClientResult<T>) -> ApiFuture<'a, T> {
    Box::pin(async move { r })
}

pub(super) fn unlock_methods(c: &RealClient) -> ApiFuture<'_, UnlockMethods> {
    ready(c.with_account(|_| {
        Ok(UnlockMethods {
            pin: false,
            platform_key: false,
        })
    }))
}

fn platform_of(name: &str) -> DevicePlatform {
    match name {
        "chromium" => DevicePlatform::Chromium,
        "firefox" => DevicePlatform::Firefox,
        "android" => DevicePlatform::Android,
        _ => DevicePlatform::Cli,
    }
}

pub(super) fn devices(c: &RealClient) -> ApiFuture<'_, Vec<Device>> {
    ready(c.with_account(|a| {
        Ok(a.chain
            .devices()
            .map(|d| Device {
                id: DeviceId::from_bytes(d.cert.device_id),
                name: d.cert.name.clone(),
                platform: platform_of(&d.cert.platform),
                last_seen: None,
                this_device: d.cert.device_id == a.device_id,
                revoked: !d.is_active(),
            })
            .collect())
    }))
}

/// A uniform random index below `n` (rejection sampling on one byte).
fn pick(n: usize) -> ClientResult<usize> {
    debug_assert!(n > 0 && n <= 256);
    let limit = 256 - (256 % n);
    loop {
        let mut b = [0u8; 1];
        pr_crypto::random_bytes(&mut b).map_err(internal)?;
        if usize::from(b[0]) < limit {
            return Ok(usize::from(b[0]) % n);
        }
    }
}

/// A random password from the chosen character classes; every chosen
/// class occurs at least once.
pub(super) fn password(o: &PasswordOptions) -> ClientResult<SecretString> {
    if !(8..=128).contains(&o.length) {
        return Err(ClientError::invalid("length", InvalidReason::OutOfRange));
    }
    let keep = |c: &u8| !o.easy_to_type || !b"0O1lI|`'\"".contains(c);
    let mut classes: Vec<Vec<u8>> = Vec::new();
    if o.uppercase {
        classes.push((b'A'..=b'Z').filter(keep).collect());
    }
    if o.lowercase {
        classes.push((b'a'..=b'z').filter(keep).collect());
    }
    if o.digits {
        classes.push((b'0'..=b'9').filter(keep).collect());
    }
    if o.symbols {
        classes.push(
            b"!#$%&()*+,-./:;<=>?@[]^_{}~"
                .iter()
                .copied()
                .filter(keep)
                .collect(),
        );
    }
    if classes.is_empty() {
        return Err(ClientError::invalid("options", InvalidReason::Empty));
    }
    let all: Vec<u8> = classes.concat();
    for _ in 0..1000 {
        let mut out = String::with_capacity(o.length as usize);
        for _ in 0..o.length {
            out.push(char::from(all[pick(all.len())?]));
        }
        if classes
            .iter()
            .all(|cl| out.bytes().any(|b| cl.contains(&b)))
        {
            return Ok(SecretString::from(out));
        }
    }
    Err(internal("generator did not converge"))
}

pub(super) fn templates() -> Vec<Template> {
    let mut t: Vec<&pr_vault::Template> = pr_vault::templates().iter().collect();
    t.sort_by_key(|t| t.order);
    t.into_iter()
        .map(|t| Template {
            id: t.id.to_owned(),
            name: t.name.get(pr_vault::Language::En).to_owned(),
            has_uris: t.uris,
            fields: t
                .fields
                .iter()
                .map(|f| TemplateField {
                    kind: FieldKind::from_name(f.kind),
                    label: f.label.get(pr_vault::Language::En).to_owned(),
                    sensitive: f.sensitive,
                })
                .collect(),
        })
        .collect()
}

pub(super) fn default_settings() -> Settings {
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

impl RealClient {
    pub(super) fn settings_get(&self) -> Settings {
        let mut s = self
            .settings
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| default_settings());
        if let Ok(urls) = self.with_account(|a| Ok(a.urls.clone())) {
            s.server_urls = urls;
        }
        s
    }

    pub(super) fn settings_set(&self, settings: Settings) -> Settings {
        if let Ok(mut s) = self.settings.lock() {
            *s = settings;
        }
        self.settings_get()
    }
}
