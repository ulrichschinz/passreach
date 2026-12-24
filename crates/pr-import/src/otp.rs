// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! One-time-code settings of other programs (ADR 0826): what they say in
//! fields of their own becomes one `otpauth://` address, and whatever gives
//! no code here, or another one than there, is named.

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use pr_totp::{Algorithm, Kind, Otp};
use zeroize::Zeroizing;

/// Base64 with or without padding.
const B64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A line for the report if the one-time-code field `value` gives no code in
/// PassReach or not the one the source would show.
pub(crate) fn code_note(value: &str) -> Option<String> {
    match Otp::parse(value) {
        Err(e) => Some(format!(
            "its one-time code does not work here ({e}); the setting is taken over as it is"
        )),
        Ok(o) if matches!(o.kind, Kind::Hotp { .. }) => Some(
            "its one-time code is counted by use; PassReach does not count, so it shows only the next code"
                .to_owned(),
        ),
        Ok(_) => None,
    }
}

/// How a secret is written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    Utf8,
    Hex,
    Base32,
    Base64,
}

/// The settings of a code. Empty texts mean the default.
pub(crate) struct Settings<'a> {
    pub(crate) secret: &'a str,
    pub(crate) encoding: Encoding,
    pub(crate) algorithm: &'a str,
    /// The number of digits, or `S` for a Steam code.
    pub(crate) digits: &'a str,
    pub(crate) period: &'a str,
}

fn secret_bytes(text: &str, encoding: Encoding) -> Option<Zeroizing<Vec<u8>>> {
    let compact = || Zeroizing::new(text.split_whitespace().collect::<String>());
    let bytes = match encoding {
        Encoding::Utf8 => text.as_bytes().to_vec(),
        Encoding::Base32 => pr_totp::base32_decode(&compact()).ok()?,
        Encoding::Base64 => B64.decode(compact().as_bytes()).ok()?,
        Encoding::Hex => {
            let text = compact();
            // from_str_radix alone would also take "+f".
            if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
                .collect::<Option<_>>()?
        }
    };
    Some(Zeroizing::new(bytes)).filter(|b| !b.is_empty())
}

fn base32(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(5) * 8));
    for chunk in bytes.chunks(5) {
        let mut block = [0u8; 8];
        block[3..3 + chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes(block);
        for n in 0..(chunk.len() * 8).div_ceil(5) {
            let at = (bits >> (35 - 5 * n)) & 31;
            out.push(char::from(ALPHABET[at as usize]));
        }
    }
    out
}

fn percent(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The address that gives the codes of `s`, or why there is none (no value
/// in it).
pub(crate) fn address(s: &Settings<'_>, title: &str) -> Result<Zeroizing<String>, String> {
    if s.secret.to_ascii_uppercase().contains("{REF:") {
        return Err("its secret refers to another entry".to_owned());
    }
    let secret = secret_bytes(s.secret, s.encoding).ok_or("its secret is not readable")?;
    let number = |text: &str, default: u64, what: &str| match text.trim() {
        "" => Ok(default),
        t => t.parse().map_err(|_| format!("its {what} is not a number")),
    };
    let name = s.algorithm.trim().to_ascii_uppercase().replace('-', "");
    let algorithm = match name.strip_prefix("HMAC").unwrap_or(&name) {
        "" | "SHA1" => Algorithm::Sha1,
        "SHA256" => Algorithm::Sha256,
        "SHA512" => Algorithm::Sha512,
        _ => return Err("its algorithm is unknown".to_owned()),
    };
    let period = number(s.period, 30, "period")?;
    let steam = s.digits.trim().eq_ignore_ascii_case("s");
    let text = base32(&secret);
    let address = if steam {
        if period != 30 || algorithm != Algorithm::Sha1 {
            return Err("Steam codes have no settings of their own".to_owned());
        }
        Zeroizing::new(format!("steam://{}", text.as_str()))
    } else {
        let digits = number(s.digits, 6, "number of digits")?;
        let mut a = Zeroizing::new(format!(
            "otpauth://totp/{}?secret={}",
            percent(title),
            text.as_str()
        ));
        if algorithm != Algorithm::Sha1 {
            a.push_str(&format!("&algorithm={}", algorithm.name()));
        }
        if digits != 6 {
            a.push_str(&format!("&digits={digits}"));
        }
        if period != 30 {
            a.push_str(&format!("&period={period}"));
        }
        a
    };
    Otp::parse(&address).map_err(|e| e.to_string())?;
    Ok(address)
}

/// `KeeOtp`'s field `otp`: `key=…&step=30&size=6&type=Totp&…`. `None` if
/// `value` has another form.
pub(crate) fn keeotp(value: &str, title: &str) -> Option<Result<Zeroizing<String>, String>> {
    let pairs: Vec<(String, Zeroizing<String>)> = value
        .trim()
        .split('&')
        .map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((k.to_ascii_lowercase(), unpercent(v)?))
        })
        .collect::<Option<_>>()?;
    let get = |k: &str| {
        pairs
            .iter()
            .find(|(n, _)| n == k)
            .map_or("", |(_, v)| v.as_str())
    };
    if get("key").is_empty() {
        return None;
    }
    let known = ["key", "step", "size", "type", "otphashmode", "encoding"];
    if let Some((k, _)) = pairs
        .iter()
        .find(|(k, v)| !known.contains(&k.as_str()) && !matches!(v.as_str(), "" | "0"))
    {
        let name = crate::bitwarden_items::printable(k);
        return Some(Err(format!("it has the unknown setting \"{name}\"")));
    }
    let encoding = match get("encoding").to_ascii_lowercase().as_str() {
        "" | "base32" => Encoding::Base32,
        "base64" => Encoding::Base64,
        "hex" => Encoding::Hex,
        "utf8" => Encoding::Utf8,
        _ => return Some(Err("the encoding of its secret is unknown".to_owned())),
    };
    let digits = match get("type").to_ascii_lowercase().as_str() {
        "" | "totp" => get("size"),
        "steam" => "S",
        _ => return Some(Err("it is not counted by time".to_owned())),
    };
    Some(address(
        &Settings {
            secret: get("key"),
            encoding,
            algorithm: get("otphashmode"),
            digits,
            period: get("step"),
        },
        title,
    ))
}

/// Undoes percent encoding; a `+` stays one (Base64).
fn unpercent(s: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut rest = s.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b == b'%' {
            let (hex, tail) = tail.split_at_checked(2)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            out.push(u8::from_str_radix(core::str::from_utf8(hex).ok()?, 16).ok()?);
            rest = tail;
        } else {
            out.push(b);
        }
    }
    let text = core::str::from_utf8(&out).ok()?;
    Some(Zeroizing::new(text.to_owned()))
}

/// Whether two settings give the same codes.
pub(crate) fn same(a: &str, b: &str) -> bool {
    match (Otp::parse(a), Otp::parse(b)) {
        (Ok(a), Ok(b)) => {
            (a.kind, a.algorithm, a.digits, a.period) == (b.kind, b.algorithm, b.digits, b.period)
                && (0..4).all(|n| a.hotp(n) == b.hotp(n))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_is_the_one_of_rfc_4648() {
        for (plain, want) in [
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32(plain.as_bytes()).as_str(), want);
            assert_eq!(pr_totp::base32_decode(want).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn keeotp_settings() {
        let of = |v: &str| keeotp(v, "T").map(|r| r.map(|s| s.to_string()));
        assert_eq!(of("JBSWY3DPEHPK3PXP"), None);
        assert_eq!(of("otpauth://totp/x?secret=JBSWY3DP"), None);
        assert_eq!(
            of("key=JBSWY3DP&step=60&size=8&type=Totp&otpHashMode=Sha256"),
            Some(Ok(
                "otpauth://totp/T?secret=JBSWY3DP&algorithm=SHA256&digits=8&period=60".to_owned()
            ))
        );
        assert_eq!(
            of("key=Zm9%2FYg%3D%3D&encoding=base64").unwrap().unwrap(),
            "otpauth://totp/T?secret=MZXX6YQ"
        );
        assert_eq!(
            of("key=JBSWY3DP&type=Steam"),
            Some(Ok("steam://JBSWY3DP".to_owned()))
        );
        for bad in [
            "key=JBSWY3DP&type=Hotp&counter=3",
            "key=JBSWY3DP&slew=5",
            "key=JBSWY3DP&size=40",
            "key=J1",
        ] {
            assert!(matches!(of(bad), Some(Err(_))), "{bad}");
        }
    }
}
