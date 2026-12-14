// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Password health for the real client (`Health::report`), computed on the
//! device from the unlocked replica through the public vault API: weak,
//! reused and year-old passwords, logins without a second factor. The same
//! rules as the fake client. Nothing leaves the device; the revealed
//! passwords live only in [`SecretString`]s and a map of their hashes.

use std::collections::{BTreeMap, BTreeSet};

use crate::api::Vault;
use crate::*;

use super::{RealClient, now_secs};

const YEAR: u64 = 365 * 86_400;

/// The same rule as the fake client: under 8 characters, or under 12 with
/// fewer than three character classes.
pub(super) fn is_weak(pw: &str) -> bool {
    let n = pw.chars().count();
    let classes = [
        pw.chars().any(|c| c.is_ascii_lowercase()),
        pw.chars().any(|c| c.is_ascii_uppercase()),
        pw.chars().any(|c| c.is_ascii_digit()),
        pw.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    n < 8 || (n < 12 && classes < 3)
}

pub(super) async fn report(c: &RealClient) -> Result<HealthReport, ClientError> {
    let now = now_secs();
    let items = Vault::list(c, ListFilter::default()).await?;
    let mut checked = 0u32;
    let mut weak = Vec::new();
    let mut old = Vec::new();
    let mut no_2fa = Vec::new();
    // Grouped by a hash of the password, never the password itself.
    let mut by_password: BTreeMap<[u8; 32], Vec<ItemSummary>> = BTreeMap::new();
    let mut flagged = BTreeSet::new();
    for sum in items {
        // Items that ask for the master password again are left out: the
        // report must not open them without that confirmation.
        if sum.template != "login" || sum.trashed_at.is_some() || sum.reprompt {
            continue;
        }
        let view = Vault::get(c, sum.id.clone()).await?;
        let Some(handle) = view.fields.iter().find_map(|f| match (&f.kind, &f.value) {
            (FieldKind::Password, FieldValue::Hidden { handle }) => Some(handle.clone()),
            _ => None,
        }) else {
            continue;
        };
        let pw = Vault::reveal(c, handle).await?;
        if pw.expose().is_empty() {
            continue;
        }
        checked += 1;
        if is_weak(pw.expose()) {
            weak.push(sum.clone());
            flagged.insert(sum.id.clone());
        }
        if now.saturating_sub(sum.modified_at) > YEAR {
            old.push(sum.clone());
            flagged.insert(sum.id.clone());
        }
        if !view.uris.is_empty() && !sum.has_totp && !sum.has_passkey {
            no_2fa.push(sum.clone());
        }
        by_password
            .entry(pr_crypto::h(pw.expose().as_bytes()))
            .or_default()
            .push(sum);
    }
    let reused: Vec<Vec<ItemSummary>> = by_password.into_values().filter(|g| g.len() > 1).collect();
    for g in &reused {
        for i in g {
            flagged.insert(i.id.clone());
        }
    }
    let flagged = u32::try_from(flagged.len()).unwrap_or(u32::MAX);
    let clean = checked.saturating_sub(flagged);
    let score = (clean * 100)
        .checked_div(checked)
        .map_or(100, |n| u8::try_from(n).unwrap_or(100));
    Ok(HealthReport {
        score,
        checked,
        weak,
        reused,
        old,
        no_second_factor: no_2fa,
        compromised: None,
    })
}

#[cfg(test)]
mod tests {
    use super::is_weak;

    #[test]
    fn weak_rule_matches_the_fake_client() {
        assert!(is_weak("abc12"));
        assert!(is_weak("password12"));
        assert!(!is_weak("Password12"));
        assert!(!is_weak("correcthorsebattery"));
    }
}
