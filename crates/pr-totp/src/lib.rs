// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach TOTP, HOTP and Steam codes and the otpauth URI parser.
//!
//! - HOTP (RFC 4226) and TOTP (RFC 6238) with HMAC-SHA-1, -SHA-256 and
//!   -SHA-512, 6 to 10 digits and any period.
//! - Steam Guard codes (5 characters from Steam's alphabet, 30 s period).
//! - `otpauth://totp/…`, `otpauth://hotp/…` and `steam://SECRET` URIs, and a
//!   bare base32 secret (the usual TOTP defaults).
//!
//! Everything fails closed: an unknown algorithm, a bad digit count, a zero
//! period or an empty or malformed secret is an error, never a fallback.

#![forbid(unsafe_code)]

mod sha1;

use sha2::Digest as _;
use zeroize::{Zeroize, Zeroizing};

/// The HMAC hash of a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1, the default of RFC 4226 and most issuers.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    /// The name used in otpauth URIs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    const fn block_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    fn hash(self, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::Sha1 => {
                let mut h = sha1::Sha1::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }
            Self::Sha256 => {
                let mut h = sha2::Sha256::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().as_slice().to_vec()
            }
            Self::Sha512 => {
                let mut h = sha2::Sha512::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().as_slice().to_vec()
            }
        })
    }

    /// HMAC (RFC 2104) of `msg` under `key`.
    fn hmac(self, key: &[u8], msg: &[u8]) -> Zeroizing<Vec<u8>> {
        let block = self.block_len();
        let mut k = if key.len() > block {
            self.hash(&[key])
        } else {
            Zeroizing::new(key.to_vec())
        };
        k.resize(block, 0);
        let ipad = Zeroizing::new(k.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
        let opad = Zeroizing::new(k.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
        let inner = self.hash(&[&ipad, msg]);
        self.hash(&[&opad, &inner])
    }
}

/// What kind of one-time code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Time-based (RFC 6238).
    Totp,
    /// Counter-based (RFC 4226) with the stored counter.
    Hotp {
        /// The next counter value.
        counter: u64,
    },
    /// Steam Guard: TOTP SHA-1, 30 s, 5 characters from Steam's alphabet.
    Steam,
}

/// Why a secret or URI was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The secret is empty or not valid base32.
    Secret,
    /// The URI is not an otpauth or steam URI this crate reads.
    Uri,
    /// An unknown algorithm name.
    Algorithm,
    /// Digits outside 6..=10 (5 for Steam).
    Digits,
    /// A zero or unparsable period.
    Period,
    /// A missing or unparsable HOTP counter.
    Counter,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Secret => "the secret is empty or not valid base32",
            Self::Uri => "not an otpauth:// or steam:// URI",
            Self::Algorithm => "unknown algorithm (SHA1, SHA256 or SHA512)",
            Self::Digits => "digits must be 6 to 10 (5 for Steam)",
            Self::Period => "the period must be a positive number of seconds",
            Self::Counter => "the HOTP counter is missing or not a number",
        })
    }
}

impl std::error::Error for Error {}

/// A one-time-code generator: secret plus parameters.
#[derive(Clone, PartialEq, Eq)]
pub struct Otp {
    secret: Zeroizing<Vec<u8>>,
    /// Kind (TOTP, HOTP, Steam).
    pub kind: Kind,
    /// HMAC hash.
    pub algorithm: Algorithm,
    /// Number of digits (characters for Steam).
    pub digits: u32,
    /// Period in seconds (TOTP and Steam).
    pub period: u64,
    /// Issuer from the URI, if any.
    pub issuer: Option<String>,
    /// Account name from the URI label, if any.
    pub account: Option<String>,
}

impl core::fmt::Debug for Otp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Otp")
            .field("secret", &"<redacted>")
            .field("kind", &self.kind)
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish()
    }
}

/// A code with its validity window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code {
    /// The code text.
    pub code: String,
    /// Seconds until the next code (TOTP and Steam); `None` for HOTP.
    pub remaining: Option<u64>,
    /// The period in seconds.
    pub period: u64,
}

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

impl Otp {
    /// A generator from raw secret bytes; the parameters are checked.
    ///
    /// # Errors
    /// [`Error::Secret`] on an empty secret, [`Error::Digits`] or
    /// [`Error::Period`] on parameters out of range.
    pub fn new(
        secret: Vec<u8>,
        kind: Kind,
        algorithm: Algorithm,
        digits: u32,
        period: u64,
    ) -> Result<Self, Error> {
        let secret = Zeroizing::new(secret);
        if secret.is_empty() {
            return Err(Error::Secret);
        }
        let digits_ok = match kind {
            Kind::Steam => digits == 5,
            Kind::Totp | Kind::Hotp { .. } => (6..=10).contains(&digits),
        };
        if !digits_ok {
            return Err(Error::Digits);
        }
        if period == 0 {
            return Err(Error::Period);
        }
        Ok(Self {
            secret,
            kind,
            algorithm,
            digits,
            period,
            issuer: None,
            account: None,
        })
    }

    /// Parses an `otpauth://`/`steam://` URI or a bare base32 secret
    /// (TOTP, SHA-1, 6 digits, 30 s).
    ///
    /// # Errors
    /// See [`Error`].
    pub fn parse(input: &str) -> Result<Self, Error> {
        let input = input.trim();
        if let Some(rest) = strip_prefix_ci(input, "steam://") {
            let secret = base32_decode(rest)?;
            return Self::new(secret, Kind::Steam, Algorithm::Sha1, 5, 30);
        }
        if let Some(rest) = strip_prefix_ci(input, "otpauth://") {
            return parse_otpauth(rest);
        }
        if input.contains("://") {
            return Err(Error::Uri);
        }
        Self::new(base32_decode(input)?, Kind::Totp, Algorithm::Sha1, 6, 30)
    }

    /// The HOTP value (RFC 4226 §5.3) for `counter`, as a decimal or Steam
    /// code.
    #[must_use]
    pub fn hotp(&self, counter: u64) -> String {
        let mac = self.algorithm.hmac(&self.secret, &counter.to_be_bytes());
        let offset = usize::from(mac[mac.len() - 1] & 0x0f);
        let bin = u32::from_be_bytes([
            mac[offset],
            mac[offset + 1],
            mac[offset + 2],
            mac[offset + 3],
        ]) & 0x7fff_ffff;
        if self.kind == Kind::Steam {
            let n = STEAM_ALPHABET.len() as u32;
            let mut v = bin;
            let mut out = String::with_capacity(5);
            for _ in 0..self.digits {
                out.push(char::from(STEAM_ALPHABET[(v % n) as usize]));
                v /= n;
            }
            return out;
        }
        let modulus = 10u64.pow(self.digits);
        let value = u64::from(bin) % modulus;
        format!("{value:0width$}", width = self.digits as usize)
    }

    /// The code at Unix time `unix_secs` (TOTP and Steam) or for the stored
    /// counter (HOTP).
    #[must_use]
    pub fn code_at(&self, unix_secs: u64) -> Code {
        match self.kind {
            Kind::Hotp { counter } => Code {
                code: self.hotp(counter),
                remaining: None,
                period: self.period,
            },
            Kind::Totp | Kind::Steam => Code {
                code: self.hotp(unix_secs / self.period),
                remaining: Some(self.period - unix_secs % self.period),
                period: self.period,
            },
        }
    }

    /// The code now, from the system clock (not on wasm32, where the
    /// caller passes `Date.now()` to [`Otp::code_at`]).
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn code_now(&self) -> Code {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.code_at(now)
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn parse_otpauth(rest: &str) -> Result<Otp, Error> {
    let (kind_str, rest) = rest.split_once('/').ok_or(Error::Uri)?;
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut secret: Option<Zeroizing<Vec<u8>>> = None;
    let mut algorithm = Algorithm::Sha1;
    let mut digits = None;
    let mut period = 30;
    let mut counter = None;
    let mut issuer = None;
    let mut encoder_steam = false;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = Zeroizing::new(percent_decode(v)?);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(Zeroizing::new(base32_decode(&v)?)),
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().replace('-', "").as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    _ => return Err(Error::Algorithm),
                }
            }
            "digits" => digits = Some(v.parse::<u32>().map_err(|_| Error::Digits)?),
            "period" => period = v.parse::<u64>().map_err(|_| Error::Period)?,
            "counter" => counter = Some(v.parse::<u64>().map_err(|_| Error::Counter)?),
            "issuer" => issuer = Some(v.to_string()),
            "encoder" => encoder_steam = v.eq_ignore_ascii_case("steam"),
            _ => {}
        }
    }
    let label = percent_decode(label)?;
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (Some(i.trim().to_owned()), a.trim().to_owned()),
        None => (None, label.trim().to_owned()),
    };
    let secret = secret.ok_or(Error::Secret)?;
    let kind = match kind_str.to_ascii_lowercase().as_str() {
        "totp" if encoder_steam => Kind::Steam,
        "totp" => Kind::Totp,
        "hotp" => Kind::Hotp {
            counter: counter.ok_or(Error::Counter)?,
        },
        "steam" => Kind::Steam,
        _ => return Err(Error::Uri),
    };
    let digits = digits.unwrap_or(if kind == Kind::Steam { 5 } else { 6 });
    let mut otp = Otp::new(secret.to_vec(), kind, algorithm, digits, period)?;
    otp.issuer = issuer.or(label_issuer).filter(|s| !s.is_empty());
    otp.account = Some(account).filter(|s| !s.is_empty());
    Ok(otp)
}

fn percent_decode(s: &str) -> Result<String, Error> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                // Two hex digits; from_str_radix alone would also take "+f".
                let hex = s
                    .get(i + 1..i + 3)
                    .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or(Error::Uri)?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| Error::Uri)?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Error::Uri)
}

/// Decodes RFC 4648 base32, case-insensitive, ignoring spaces, dashes and
/// padding.
///
/// # Errors
/// [`Error::Secret`] on an empty result or a character outside the alphabet.
pub fn base32_decode(s: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buf: u64 = 0;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b' ' | b'-' | b'=' => continue,
            _ => {
                out.zeroize();
                return Err(Error::Secret);
            }
        };
        buf = ((buf << 5) | u64::from(v)) & 0xffff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    buf.zeroize();
    if out.is_empty() {
        return Err(Error::Secret);
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
