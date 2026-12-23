// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Emergency-kit data and the kit link, the QR payload of the kit
//! (`spec/protocol.md` §9.3, `docs/08` §11).
//!
//! `passreach:kit?u=<urls>&f=<server_id>&a=<account_id>&g=<genesis_hash>&k=<ASK>`:
//! `u` is 1–8 server URLs `https://host[:port]`, each canonically
//! percent-encoded (every byte outside the RFC 3986 unreserved set as `%XX`
//! in upper case) and joined with `,`; `f`, `a`, `g` are canonical Base32;
//! `k` is the 52-character ASK without separators. Parameters appear exactly
//! in this order. Rendering the QR image and the printable page is the
//! client's (C-07); showing the kit needs the master password and writes
//! `EmergencyKitShown` (`spec/protocol.md` §9.4).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use pr_format::{Hash32, Id16};
use zeroize::Zeroizing;

use crate::ask::{AccountSecretKey, base32_decode, base32_encode};
use crate::error::LinkError;

/// At most 8 server URLs.
pub const MAX_SERVER_URLS: usize = 8;

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// `https://host[:port]`: host a lower-case DNS name or a bracketed
/// lower-case IPv6 literal, port 1–65535 without leading zero; no path,
/// query or user info (`spec/tools/validate.py` `URL_RE`, port bound
/// ADR 0665).
fn valid_server_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let port = if let Some(v6) = rest.strip_prefix('[') {
        let Some(end) = v6.find(']') else {
            return false;
        };
        let (inner, after) = v6.split_at(end);
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':')
        {
            return false;
        }
        after.get(1..).unwrap_or_default()
    } else {
        let end = rest.find(':').unwrap_or(rest.len());
        let (host, after) = rest.split_at(end);
        let b = host.as_bytes();
        let edge = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        if b.is_empty()
            || !b.first().is_some_and(edge)
            || !b.last().is_some_and(edge)
            || !b.iter().all(|c| edge(c) || *c == b'.' || *c == b'-')
        {
            return false;
        }
        after
    };
    if port.is_empty() {
        return true;
    }
    let Some(p) = port.strip_prefix(':') else {
        return false;
    };
    !p.is_empty()
        && p.len() <= 5
        && !p.starts_with('0')
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u32>().is_ok_and(|n| (1..=65_535).contains(&n))
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if unreserved(b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'%' {
            let hex = b.get(i + 1..i + 3)?;
            // `from_str_radix` would take a sign.
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let text = core::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Check and canonicalise a list of server URLs.
///
/// # Errors
/// [`LinkError::ServerUrl`].
pub fn check_server_urls(urls: &[String]) -> Result<(), LinkError> {
    if urls.is_empty() || urls.len() > MAX_SERVER_URLS || !urls.iter().all(|u| valid_server_url(u))
    {
        return Err(LinkError::ServerUrl);
    }
    Ok(())
}

/// The data of an emergency kit (`docs/08` §11): everything a device needs
/// for the kit login (`spec/protocol.md` §9.2) besides the master password.
pub struct EmergencyKit {
    /// Server URLs, 1–8, `https://host[:port]`.
    pub server_urls: Vec<String>,
    /// `server_id = H(srv_sig_pub)`, the server fingerprint.
    pub server_id: Hash32,
    /// The account.
    pub account_id: Id16,
    /// The Genesis hash, the account's anchor.
    pub genesis_hash: Hash32,
    /// The Account Secret Key.
    pub ask: AccountSecretKey,
}

impl core::fmt::Debug for EmergencyKit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EmergencyKit")
            .field("server_urls", &self.server_urls)
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl EmergencyKit {
    /// The kit link, the payload of the QR code. It contains the ASK.
    ///
    /// # Errors
    /// [`LinkError::ServerUrl`] if the URLs are not valid.
    pub fn link(&self) -> Result<Zeroizing<String>, LinkError> {
        check_server_urls(&self.server_urls)?;
        let urls: Vec<String> = self.server_urls.iter().map(|u| percent_encode(u)).collect();
        Ok(Zeroizing::new(format!(
            "passreach:kit?u={}&f={}&a={}&g={}&k={}",
            urls.join(","),
            base32_encode(&self.server_id),
            base32_encode(&self.account_id),
            base32_encode(&self.genesis_hash),
            self.ask.to_compact().as_str(),
        )))
    }

    /// The ASK as printed: 13 groups of 4.
    #[must_use]
    pub fn ask_text(&self) -> Zeroizing<String> {
        self.ask.to_text()
    }

    /// The account id as canonical Base32 (as in the link).
    #[must_use]
    pub fn account_id_text(&self) -> String {
        base32_encode(&self.account_id)
    }

    /// The Genesis hash as canonical Base32 (as in the link).
    #[must_use]
    pub fn genesis_hash_text(&self) -> String {
        base32_encode(&self.genesis_hash)
    }

    /// The server fingerprint as canonical Base32 (as in the link).
    #[must_use]
    pub fn server_id_text(&self) -> String {
        base32_encode(&self.server_id)
    }

    /// Parse a kit link (strict, `spec/protocol.md` §9.3).
    ///
    /// # Errors
    /// [`LinkError`].
    pub fn from_link(text: &str) -> Result<Self, LinkError> {
        let rest = text
            .strip_prefix("passreach:kit?")
            .ok_or(LinkError::Scheme)?;
        let mut values = [""; 5];
        let mut parts = rest.split('&');
        for (slot, key) in values.iter_mut().zip(["u", "f", "a", "g", "k"]) {
            let part = parts.next().ok_or(LinkError::Parameters)?;
            let (k, v) = part.split_once('=').ok_or(LinkError::Parameters)?;
            if k != key {
                return Err(LinkError::Parameters);
            }
            *slot = v;
        }
        if parts.next().is_some() {
            return Err(LinkError::Parameters);
        }
        let [u, f, a, g, k] = values;
        let mut server_urls = Vec::new();
        for enc in u.split(',') {
            let url = percent_decode(enc).ok_or(LinkError::ServerUrl)?;
            if percent_encode(&url) != enc {
                return Err(LinkError::ServerUrl);
            }
            server_urls.push(url);
        }
        check_server_urls(&server_urls)?;
        Ok(Self {
            server_urls,
            server_id: base32_decode::<32>(f).map_err(LinkError::Value)?,
            account_id: base32_decode::<16>(a).map_err(LinkError::Value)?,
            genesis_hash: base32_decode::<32>(g).map_err(LinkError::Value)?,
            ask: AccountSecretKey::from_compact(k).map_err(LinkError::Value)?,
        })
    }
}
