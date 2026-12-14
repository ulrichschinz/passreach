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

fn gen_err(e: pr_gen::GenError) -> ClientError {
    match e {
        pr_gen::GenError::Length => ClientError::invalid("length", InvalidReason::OutOfRange),
        pr_gen::GenError::Words => ClientError::invalid("words", InvalidReason::OutOfRange),
        pr_gen::GenError::NoClass => ClientError::invalid("options", InvalidReason::Empty),
        pr_gen::GenError::Separator => ClientError::invalid("separator", InvalidReason::OutOfRange),
        pr_gen::GenError::Rng => internal("random source failed"),
        pr_gen::GenError::Email => ClientError::invalid("email", InvalidReason::Malformed),
        pr_gen::GenError::Domain => ClientError::invalid("domain", InvalidReason::Malformed),
    }
}

/// Kept generator history entries (as in the fake client).
pub(super) const GENERATED_LIMIT: usize = 50;

/// A random password (pr-gen: uniform, every chosen class at least once).
pub(super) fn password(o: &PasswordOptions) -> ClientResult<SecretString> {
    let spec = pr_gen::PasswordSpec {
        length: o.length,
        upper: o.uppercase,
        lower: o.lowercase,
        digits: o.digits,
        symbols: o.symbols,
        avoid_ambiguous: o.easy_to_type,
    };
    let pw = pr_gen::password(&spec).map_err(gen_err)?;
    Ok(SecretString::from(pw.as_str()))
}

/// A passphrase from the EFF large word list (pr-gen).
pub(super) fn passphrase(o: &PassphraseOptions) -> ClientResult<SecretString> {
    let spec = pr_gen::PassphraseSpec {
        words: o.words,
        separator: o.separator.clone(),
        capitalize: o.capitalize,
        include_number: o.include_number,
    };
    let p = pr_gen::passphrase(&spec).map_err(gen_err)?;
    Ok(SecretString::from(p.as_str()))
}

/// A user name (pr-gen).
pub(super) fn username(o: UsernameOptions) -> ClientResult<String> {
    let spec = match o {
        UsernameOptions::RandomWord => pr_gen::UsernameSpec::RandomWord,
        UsernameOptions::PlusAddress { email } => pr_gen::UsernameSpec::PlusAddress(email),
        UsernameOptions::CatchAll { domain } => pr_gen::UsernameSpec::CatchAll(domain),
    };
    pr_gen::username(&spec).map_err(gen_err)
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

    /// Keeps a generated password or passphrase for the session history,
    /// only while unlocked (newest first, at most [`GENERATED_LIMIT`]).
    pub(super) fn remember_generated(&self, value: &SecretString) {
        if self.with_vaults(|_, _| Ok(())).is_err() {
            return;
        }
        let mut g = match self.generated.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.insert(
            0,
            GeneratedValue {
                value: value.clone(),
                created_at: super::now_secs(),
            },
        );
        g.truncate(GENERATED_LIMIT);
    }

    /// The session history; `Locked` when locked.
    pub(super) fn generated_history(&self) -> ClientResult<Vec<GeneratedValue>> {
        self.with_vaults(|_, _| Ok(()))?;
        let g = match self.generated.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        Ok(g.clone())
    }

    /// Drops the session history (lock).
    pub(super) fn forget_generated(&self) {
        let mut g = match self.generated.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.clear();
    }

    pub(super) fn settings_set(&self, settings: Settings) -> Settings {
        if let Ok(mut s) = self.settings.lock() {
            *s = settings;
        }
        self.settings_get()
    }
}
