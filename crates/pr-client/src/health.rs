// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The password health report (C-10 "Zustandsbericht", `07` §1.2, `09`
//! §6.3), computed locally from the decrypted vault. No network lookups:
//! the list of sites that offer one-time codes is built in.
//!
//! Both clients collect their logins into [`Login`]s and call [`build`];
//! only the weakness rule differs (the real client uses `pr-gen`'s
//! zxcvbn-style estimate). Passwords are only borrowed; nothing here copies,
//! stores or logs one.

use std::collections::{BTreeMap, BTreeSet};

use crate::{HealthReport, ItemSummary};

/// A password is "old" after one year without change.
pub(crate) const OLD_AFTER_SECS: u64 = 365 * 86_400;

/// Registrable domains known to offer TOTP codes (an offline, hand-kept
/// list; C-10 ships no remote list). Sorted for the binary search.
const TOTP_SITES: &[&str] = &[
    "1password.com",
    "adobe.com",
    "airbnb.com",
    "amazon.com",
    "amazon.de",
    "apple.com",
    "atlassian.com",
    "atlassian.net",
    "autodesk.com",
    "aws.amazon.com",
    "azure.com",
    "battle.net",
    "binance.com",
    "bitbucket.org",
    "bitwarden.com",
    "booking.com",
    "box.com",
    "cloudflare.com",
    "coinbase.com",
    "comdirect.de",
    "consorsbank.de",
    "dashlane.com",
    "datev.de",
    "dhl.de",
    "digitalocean.com",
    "discord.com",
    "docker.com",
    "dropbox.com",
    "ebay.com",
    "ebay.de",
    "elster.de",
    "epicgames.com",
    "evernote.com",
    "facebook.com",
    "figma.com",
    "gandi.net",
    "gitea.com",
    "github.com",
    "gitlab.com",
    "gmx.de",
    "gmx.net",
    "godaddy.com",
    "google.com",
    "heroku.com",
    "hetzner.com",
    "hetzner.de",
    "hubspot.com",
    "ikea.com",
    "instagram.com",
    "ionos.de",
    "kraken.com",
    "linkedin.com",
    "live.com",
    "mailbox.org",
    "mailchimp.com",
    "mastodon.social",
    "microsoft.com",
    "mozilla.org",
    "n26.com",
    "namecheap.com",
    "netcup.de",
    "nextcloud.com",
    "notion.so",
    "npmjs.com",
    "nvidia.com",
    "office.com",
    "okta.com",
    "openai.com",
    "outlook.com",
    "ovh.com",
    "paypal.com",
    "paypal.de",
    "posteo.de",
    "proton.me",
    "protonmail.com",
    "pypi.org",
    "reddit.com",
    "salesforce.com",
    "shopify.com",
    "slack.com",
    "snapchat.com",
    "sony.com",
    "soundcloud.com",
    "steampowered.com",
    "strato.de",
    "stripe.com",
    "t-online.de",
    "telekom.de",
    "tiktok.com",
    "trade-republic.com",
    "trello.com",
    "tumblr.com",
    "twitch.tv",
    "twitter.com",
    "ubisoft.com",
    "web.de",
    "wikipedia.org",
    "wordpress.com",
    "x.com",
    "xing.com",
    "yahoo.com",
    "zoho.com",
    "zoom.us",
];

/// The site at `host` (or a parent domain of it) is known to offer TOTP.
pub(crate) fn offers_totp(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut rest = host.as_str();
    loop {
        if TOTP_SITES.binary_search(&rest).is_ok() {
            return true;
        }
        match rest.split_once('.') {
            Some((_, parent)) if parent.contains('.') => rest = parent,
            _ => return false,
        }
    }
}

/// One login as the report sees it.
pub(crate) struct Login<'a> {
    /// Its list row (with `host`, `has_totp`, `has_passkey`).
    pub summary: ItemSummary,
    /// Its current password, borrowed from the decrypted vault.
    pub password: &'a str,
    /// When the password was last set, seconds since 1970.
    pub password_since: u64,
    /// It has at least one address.
    pub has_uri: bool,
}

/// The report over `logins` at time `now`.
pub(crate) fn build(
    logins: Vec<Login<'_>>,
    now: u64,
    is_weak: impl Fn(&str) -> bool,
) -> HealthReport {
    let mut weak = Vec::new();
    let mut old = Vec::new();
    let mut no_2fa = Vec::new();
    let mut totp_offered = Vec::new();
    let mut no_url = Vec::new();
    let mut by_password: BTreeMap<&str, Vec<ItemSummary>> = BTreeMap::new();
    let mut flagged = BTreeSet::new();
    let checked = u32::try_from(logins.len()).unwrap_or(u32::MAX);
    for l in logins {
        let sum = l.summary;
        if is_weak(l.password) {
            weak.push(sum.clone());
            flagged.insert(sum.id.clone());
        }
        if now.saturating_sub(l.password_since) > OLD_AFTER_SECS {
            old.push(sum.clone());
            flagged.insert(sum.id.clone());
        }
        if l.has_uri {
            if !sum.has_totp && !sum.has_passkey {
                if sum.host.as_deref().is_some_and(offers_totp) {
                    totp_offered.push(sum.clone());
                }
                no_2fa.push(sum.clone());
            }
        } else {
            no_url.push(sum.clone());
        }
        by_password.entry(l.password).or_default().push(sum);
    }
    let reused: Vec<Vec<ItemSummary>> = by_password.into_values().filter(|g| g.len() > 1).collect();
    for g in &reused {
        for i in g {
            flagged.insert(i.id.clone());
        }
    }
    let flagged = u32::try_from(flagged.len()).unwrap_or(u32::MAX);
    let clean = checked.saturating_sub(flagged);
    let score = (u64::from(clean) * 100)
        .checked_div(u64::from(checked))
        .map_or(100, |n| u8::try_from(n).unwrap_or(100));
    let by_name = |v: &mut Vec<ItemSummary>| v.sort_by_key(|s| s.name.to_lowercase());
    by_name(&mut weak);
    by_name(&mut old);
    by_name(&mut no_2fa);
    by_name(&mut totp_offered);
    by_name(&mut no_url);
    HealthReport {
        score,
        checked,
        weak,
        reused,
        old,
        no_second_factor: no_2fa,
        totp_offered,
        no_url,
        compromised: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_list_is_sorted_and_matches_subdomains() {
        assert!(TOTP_SITES.windows(2).all(|w| w[0] < w[1]));
        assert!(offers_totp("github.com"));
        assert!(offers_totp("accounts.Google.com"));
        assert!(offers_totp("login.live.com."));
        assert!(!offers_totp("example.com"));
        assert!(!offers_totp("com"));
        assert!(!offers_totp("evilgithub.com"));
    }
}
