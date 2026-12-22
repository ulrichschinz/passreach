// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

use super::*;

const K20: &[u8] = b"12345678901234567890";
const K32: &[u8] = b"12345678901234567890123456789012";
const K64: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn sha1_rfc3174() {
    let mut h = sha1::Sha1::new();
    h.update(b"abc");
    assert_eq!(
        hex(&h.finalize()),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    let mut h = sha1::Sha1::new();
    h.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    assert_eq!(
        hex(&h.finalize()),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    let mut h = sha1::Sha1::new();
    for _ in 0..1000 {
        h.update(&[b'a'; 1000]);
    }
    assert_eq!(
        hex(&h.finalize()),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
}

#[test]
fn hotp_rfc4226_appendix_d() {
    let otp = Otp::new(
        K20.to_vec(),
        Kind::Hotp { counter: 0 },
        Algorithm::Sha1,
        6,
        30,
    )
    .unwrap();
    let want = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (c, w) in want.iter().enumerate() {
        assert_eq!(otp.hotp(c as u64), *w);
    }
}

#[test]
fn totp_rfc6238_appendix_b() {
    let rows: [(u64, &str, &str, &str); 6] = [
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];
    let s1 = Otp::new(K20.to_vec(), Kind::Totp, Algorithm::Sha1, 8, 30).unwrap();
    let s256 = Otp::new(K32.to_vec(), Kind::Totp, Algorithm::Sha256, 8, 30).unwrap();
    let s512 = Otp::new(K64.to_vec(), Kind::Totp, Algorithm::Sha512, 8, 30).unwrap();
    for (t, a, b, c) in rows {
        assert_eq!(s1.code_at(t).code, a, "sha1 t={t}");
        assert_eq!(s256.code_at(t).code, b, "sha256 t={t}");
        assert_eq!(s512.code_at(t).code, c, "sha512 t={t}");
    }
    assert_eq!(s1.code_at(59).remaining, Some(1));
    assert_eq!(s1.code_at(60).remaining, Some(30));
}

#[test]
fn base32() {
    assert_eq!(
        base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
        K20
    );
    assert_eq!(
        base32_decode("gezd gnbv-gy3tqojq gezdgnbvgy3tqojq").unwrap(),
        K20
    );
    assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
    assert_eq!(base32_decode(""), Err(Error::Secret));
    assert_eq!(base32_decode("ABC1"), Err(Error::Secret));
}

#[test]
fn otpauth_full() {
    let otp = Otp::parse(
        "otpauth://totp/ACME%20Co:john@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME+Co&algorithm=SHA1&digits=8&period=30",
    )
    .unwrap();
    assert_eq!(otp.kind, Kind::Totp);
    assert_eq!(otp.digits, 8);
    assert_eq!(otp.issuer.as_deref(), Some("ACME Co"));
    assert_eq!(otp.account.as_deref(), Some("john@example.com"));
    assert_eq!(otp.code_at(59).code, "94287082");
    assert!(format!("{otp:?}").contains("redacted"));
}

#[test]
fn otpauth_defaults_and_hotp() {
    let otp = Otp::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
    assert_eq!(
        (otp.digits, otp.period, otp.algorithm),
        (6, 30, Algorithm::Sha1)
    );
    let h =
        Otp::parse("otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=1").unwrap();
    assert_eq!(h.code_at(0).code, "287082");
    assert_eq!(h.code_at(0).remaining, None);
}

#[test]
fn rejects_fail_closed() {
    let s = "GEZDGNBVGY3TQOJQ";
    for bad in [
        format!("otpauth://totp/x?secret={s}&algorithm=MD5"),
        format!("otpauth://totp/x?secret={s}&digits=4"),
        format!("otpauth://totp/x?secret={s}&digits=11"),
        format!("otpauth://totp/x?secret={s}&period=0"),
        format!("otpauth://hotp/x?secret={s}"),
        "otpauth://totp/x?issuer=a".to_owned(),
        format!("otpauth://xotp/x?secret={s}"),
        format!("https://example.com/?secret={s}"),
        "otpauth://totp/x?secret=%zz".to_owned(),
    ] {
        assert!(Otp::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn bare_secret_and_steam() {
    let bare = Otp::parse(" GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ ").unwrap();
    assert_eq!(bare.code_at(59).code, "287082");
    let steam = Otp::parse("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
    assert_eq!(steam.kind, Kind::Steam);
    let c = steam.code_at(59);
    assert_eq!(c.code.len(), 5);
    assert!(c.code.bytes().all(|b| STEAM_ALPHABET.contains(&b)));
    // Steam uses the same truncated value as HOTP counter 1 (RFC 4226 Appendix D: 0x41397eea).
    let mut v: u32 = 1_094_287_082;
    let mut want = String::new();
    for _ in 0..5 {
        want.push(char::from(STEAM_ALPHABET[(v % 26) as usize]));
        v /= 26;
    }
    assert_eq!(c.code, want);
    let enc = Otp::parse("otpauth://totp/Steam:me?secret=GEZDGNBVGY3TQOJQ&encoder=steam").unwrap();
    assert_eq!(enc.kind, Kind::Steam);
    assert_eq!(enc.digits, 5);
}

/// Fuzz finding totp-percent-plus: `from_str_radix` takes a sign.
#[test]
fn a_percent_escape_has_two_hex_digits() {
    for label in ["a%+f", "a%-1", "a%f", "a%zz"] {
        let uri = format!("otpauth://totp/{label}?secret=JBSWY3DP");
        assert!(Otp::parse(&uri).is_err(), "{uri}");
    }
}
