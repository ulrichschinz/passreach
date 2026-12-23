// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Account Secret Key text and the kit link against the spec vectors
//! (`spec/vectors/text/AskText.json`, `KitLink.json`) and properties.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_account::{
    AccountError, AccountSecretKey, EmergencyKit, LinkError, TextError, base32_decode,
    base32_encode, check_server_urls, emergency_kit,
};
use proptest::prelude::*;

fn text_cases(structure: &str) -> Vec<serde_json::Value> {
    vector_file(structure)["vectors"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn ask_text_spec_vectors() {
    let cases = text_cases("AskText");
    assert!(cases.len() >= 6);
    for c in cases {
        let text = c["text"].as_str().unwrap();
        let r = AccountSecretKey::from_text(text);
        assert_eq!(r.is_ok(), c["valid"] == true, "AskText/{}", c["id"]);
        if let Ok(k) = r {
            assert_eq!(k.to_text().as_str(), text, "round trip");
        }
    }
}

#[test]
fn kit_link_spec_vectors() {
    let cases = text_cases("KitLink");
    assert!(cases.len() >= 4);
    for c in cases {
        let text = c["text"].as_str().unwrap();
        let r = EmergencyKit::from_link(text);
        assert_eq!(
            r.is_ok(),
            c["valid"] == true,
            "KitLink/{}: {:?}",
            c["id"],
            r.as_ref().err()
        );
        if let Ok(kit) = r {
            assert_eq!(kit.link().unwrap().as_str(), text, "round trip");
            assert_eq!(kit.server_urls.len(), 2);
            assert_eq!(kit.server_urls[1], "https://192.168.1.10:8443");
            // The ASK of the link is the one of the AskText vector.
            assert_eq!(
                kit.ask_text().as_str(),
                "F2KZ-4TJU-E4D5-TTBS-XVVI-VHPX-2X3Y-UMVN-HVLE-LU6O-DKYY-FAXL-PNLA"
            );
            assert_eq!(kit.account_id_text(), "5ES6DEQWWIJ3JQXI5CDYBLYTPE");
            assert!(kit.genesis_hash_text().starts_with("5DIDOVRW"));
            assert!(kit.server_id_text().starts_with("74IYKO6K"));
            assert!(!format!("{kit:?}").contains("F2KZ"));
        }
    }
}

#[test]
fn ask_errors_are_typed() {
    let good = "F2KZ-4TJU-E4D5-TTBS-XVVI-VHPX-2X3Y-UMVN-HVLE-LU6O-DKYY-FAXL-PNLA";
    let k = AccountSecretKey::from_text(good).unwrap();
    assert_eq!(format!("{k:?}"), "AccountSecretKey(..)");
    assert_eq!(
        AccountSecretKey::from_text(&good.replace('A', "B")).unwrap_err(),
        TextError::Checksum
    );
    assert_eq!(
        AccountSecretKey::from_text(&good.replace("F2KZ", "12KZ")).unwrap_err(),
        TextError::Character
    );
    assert_eq!(
        AccountSecretKey::from_text(&good[..good.len() - 5]).unwrap_err(),
        TextError::Length
    );
    assert_eq!(
        AccountSecretKey::from_compact("F2KZ").unwrap_err(),
        TextError::Length
    );
    // Typed input: case, spaces and separators do not matter, the check
    // bits still do.
    let typed = "f2kz 4tju e4d5 ttbs xvvi vhpx 2x3y umvn hvle lu6o dkyy faxl pnla";
    assert!(AccountSecretKey::from_typed(typed).unwrap().ct_eq(&k));
    assert_eq!(
        AccountSecretKey::from_typed(&typed.replace("pnla", "pnlb")).unwrap_err(),
        TextError::Checksum
    );
    assert_eq!(
        AccountError::from(TextError::Checksum),
        AccountError::Text(TextError::Checksum)
    );
}

#[test]
fn kit_link_errors_are_typed() {
    let a = account();
    let kit = emergency_kit(&a.state, vec!["https://a.example".into()], [7; 32], &a.ask).unwrap();
    let link = kit.link().unwrap().to_string();
    assert!(EmergencyKit::from_link(&link).is_ok());
    let e = |s: &str| EmergencyKit::from_link(s).unwrap_err();
    assert_eq!(
        e(&link.replace("passreach:kit?", "passreach:pair?")),
        LinkError::Scheme
    );
    assert_eq!(e(&link.replace("&f=", "&x=")), LinkError::Parameters);
    assert_eq!(e(&format!("{link}&z=1")), LinkError::Parameters);
    assert_eq!(e(&link.replace("&f=", "&f")), LinkError::Parameters);
    assert_eq!(e(link.split("&k=").next().unwrap()), LinkError::Parameters);
    assert_eq!(
        e(&link.replace("https%3A%2F%2F", "https://")),
        LinkError::ServerUrl
    );
    assert_eq!(
        e(&link.replace("https%3A%2F%2Fa", "https%3a%2f%2fa")),
        LinkError::ServerUrl
    );
    assert_eq!(
        e(&link.replace("https%3A%2F%2Fa", "http%3A%2F%2Fa")),
        LinkError::ServerUrl
    );
    assert_eq!(
        e(&link.replace("%3A%2F%2Fa", "%3A%2F%2F%ZZ")),
        LinkError::ServerUrl
    );
    assert_eq!(
        e(&link.replace("%3A%2F%2Fa", "%3A%2F%2F%+Fa")),
        LinkError::ServerUrl
    );
    assert_eq!(
        e(&link.replace("&a=", "&a=A")),
        LinkError::Value(TextError::Length)
    );
    // The last character of a 16-byte id carries 2 unused bits.
    let a_text = kit.account_id_text();
    let last = a_text.chars().last().unwrap();
    let flipped = if last == 'A' { 'B' } else { 'A' };
    let mut bad = a_text.clone();
    bad.pop();
    bad.push(flipped);
    if flipped != 'A' {
        assert_eq!(
            e(&link.replace(&format!("&a={a_text}"), &format!("&a={bad}"))),
            LinkError::Value(TextError::NonCanonical)
        );
    }
    assert!(matches!(
        emergency_kit(&a.state, vec![], [7; 32], &a.ask).unwrap_err(),
        AccountError::Link(LinkError::ServerUrl)
    ));
}

#[test]
fn server_url_rule() {
    let ok = |u: &str| check_server_urls(&[u.to_owned()]).is_ok();
    assert!(ok("https://a.example"));
    assert!(ok("https://passreach.tail1234.ts.net"));
    assert!(ok("https://192.168.1.10:8443"));
    assert!(ok("https://[fd7a:115c::1]:443"));
    assert!(ok("https://h:65535"));
    assert!(!ok("https://h:65536"));
    assert!(!ok("https://h:0"));
    assert!(!ok("https://h:08443"));
    assert!(!ok("https://h:"));
    assert!(!ok("https://h:12a"));
    assert!(!ok("https://Upper.example"));
    assert!(!ok("https://-a.example"));
    assert!(!ok("https://a.example-"));
    assert!(!ok("https://a.example/path"));
    assert!(!ok("https://user@a.example"));
    assert!(!ok("https://"));
    assert!(!ok("https://[]"));
    assert!(!ok("https://[FD7A::1]"));
    assert!(!ok("https://[fd7a::1"));
    assert!(!ok("https://[fd7a::1]x"));
    assert!(!ok("http://a.example"));
    let nine: Vec<String> = (0..9).map(|i| format!("https://h{i}.example")).collect();
    assert!(check_server_urls(&nine).is_err());
    assert!(check_server_urls(&nine[..8]).is_ok());
}

proptest! {
    #[test]
    fn ask_text_round_trips(bytes in proptest::array::uniform32(any::<u8>())) {
        let k = AccountSecretKey::from_bytes(&bytes);
        let text = k.to_text();
        prop_assert_eq!(text.len(), 64);
        prop_assert!(AccountSecretKey::from_text(&text).unwrap().ct_eq(&k));
        prop_assert!(AccountSecretKey::from_compact(&k.to_compact()).unwrap().ct_eq(&k));
        prop_assert!(AccountSecretKey::from_typed(&text.to_lowercase()).unwrap().ct_eq(&k));
    }

    /// One wrong character is always caught (check bits or canonical
    /// form), except when it hits only the key bits and the 4 check bits
    /// happen to match (1 in 16): then it is a different, valid key.
    #[test]
    fn ask_single_typos_never_give_the_same_key(bytes in proptest::array::uniform32(any::<u8>()), pos in 0usize..52, c in 0u8..32) {
        let k = AccountSecretKey::from_bytes(&bytes);
        let mut t: Vec<u8> = k.to_compact().as_bytes().to_vec();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        prop_assume!(t[pos] != alphabet[c as usize]);
        t[pos] = alphabet[c as usize];
        if let Ok(other) = AccountSecretKey::from_compact(std::str::from_utf8(&t).unwrap()) {
            prop_assert!(!other.ct_eq(&k));
        }
    }

    #[test]
    fn base32_round_trips(bytes in proptest::collection::vec(any::<u8>(), 16..=16)) {
        let arr: [u8; 16] = bytes.clone().try_into().unwrap();
        let t = base32_encode(&arr);
        prop_assert_eq!(t.len(), 26);
        prop_assert_eq!(base32_decode::<16>(&t).unwrap(), arr);
    }

    #[test]
    fn base32_20_and_32_round_trip(a in proptest::array::uniform20(any::<u8>()), b in proptest::array::uniform32(any::<u8>())) {
        prop_assert_eq!(base32_decode::<20>(&base32_encode(&a)).unwrap(), a);
        prop_assert_eq!(base32_decode::<32>(&base32_encode(&b)).unwrap(), b);
    }
}
