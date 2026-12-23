// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `otpauth://` and `steam://` URIs and bare base32 secrets.
//!
//! An input that starts with a zero byte is a script: the harness builds a
//! URI from chosen parts, and the parser must give exactly these parts back.
//! Any other input is the text itself.
//!
//! Oracles: nothing panics; an accepted URI has parameters in range, only
//! well-formed percent escapes, and codes of the right shape at the edges of
//! time; base32 agrees with an independent decoder.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::{Cursor, known};
use pr_totp::{Algorithm, Kind, Otp, base32_decode};
use pr_totp_fuzz as reference;

fn check_codes(o: &Otp) {
    assert!(o.period > 0);
    let steam = o.kind == Kind::Steam;
    assert!(if steam {
        o.digits == 5
    } else {
        (6..=10).contains(&o.digits)
    });
    for t in [0, 59, o.period, u64::MAX] {
        let c = o.code_at(t);
        assert_eq!(c.code.len(), o.digits as usize);
        if steam {
            assert!(
                c.code
                    .bytes()
                    .all(|b| b"23456789BCDFGHJKMNPQRTVWXY".contains(&b))
            );
        } else {
            assert!(c.code.bytes().all(|b| b.is_ascii_digit()));
        }
        match o.kind {
            Kind::Hotp { counter } => {
                assert_eq!(c.remaining, None);
                assert_eq!(c.code, o.hotp(counter));
            }
            Kind::Totp | Kind::Steam => {
                let left = c.remaining.unwrap();
                assert!((1..=o.period).contains(&left));
                // The code stays the same until its window ends.
                assert_eq!(o.code_at(t.saturating_add(left - 1)).code, c.code);
            }
        }
    }
    assert!(format!("{o:?}").contains("<redacted>"));
}

fn raw(text: &str) {
    assert_eq!(base32_decode(text).ok(), reference::base32_decode(text));
    let Ok(o) = Otp::parse(text) else { return };
    check_codes(&o);
    let t = text.trim();
    if t.get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"))
    {
        let (label, query) = t[10..].split_once('?').unwrap_or((&t[10..], ""));
        let values = query.split('&').filter_map(|p| p.split_once('='));
        for part in values.map(|(_, v)| v).chain([label]) {
            assert!(
                reference::escapes_ok(part) || (part.contains("%+") && known("totp-percent-plus")),
                "accepted a malformed escape in {part:?}"
            );
        }
    }
}

fn script(data: &[u8]) {
    let mut c = Cursor(data);
    let secret = c.bytes();
    let algorithm =
        [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512][usize::from(c.byte() % 3)];
    let counter = c.u64();
    let (path, kind) = match c.byte() % 3 {
        0 => ("totp", Kind::Totp),
        1 => ("hotp", Kind::Hotp { counter }),
        _ => ("steam", Kind::Steam),
    };
    let digits = u32::from(c.byte() % 14);
    let period = c.u64() >> (c.byte() % 64);
    let (issuer, account) = (c.text(), c.text());
    let uri = format!(
        "otpauth://{path}/{}?secret={}&algorithm={}&digits={digits}&period={period}&counter={counter}&issuer={}",
        reference::encode(&account),
        reference::base32(secret),
        algorithm.name(),
        reference::encode(&issuer),
    );
    let want = Otp::new(secret.to_vec(), kind, algorithm, digits, period);
    let got = Otp::parse(&uri);
    let Ok(mut want) = want else {
        assert!(got.is_err(), "accepted {uri}");
        return;
    };
    // A label `issuer:account` names the issuer only if no parameter does.
    let (label_issuer, name) = match account.split_once(':') {
        Some((i, a)) => (Some(i.trim().to_owned()), a.trim()),
        None => (None, account.trim()),
    };
    want.issuer = Some(issuer).filter(|i| !i.is_empty());
    want.account = Some(name.to_owned()).filter(|a| !a.is_empty());
    let got = got.unwrap();
    if want.issuer.is_none() {
        // `issuer=` present but empty: either reading is fine.
        want.issuer = got.issuer.clone();
        assert!(got.issuer.is_none() || got.issuer == label_issuer);
    }
    assert!(got == want, "{uri}: {got:?} instead of {want:?}");
    check_codes(&got);
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((0, rest)) => script(rest),
        _ => {
            if let Ok(text) = std::str::from_utf8(data) {
                raw(text);
            }
        }
    }
});
