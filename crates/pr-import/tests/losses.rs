// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Values an importer could change or lose without a word (ADR 0826): CSV
//! with backslashes, the one-time-code settings of KeePass, references, and
//! what works differently here than in Bitwarden.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use pr_import::csv::{self, ColumnMap};
use pr_import::passreach::ExportItem;
use pr_import::{Records, bitwarden, keepass};
use pr_totp::Otp;

fn report(r: &Records) -> String {
    let lines: Vec<&str> = r.notes.iter().map(|n| n.text.as_str()).collect();
    lines.join("\n")
}

fn value<'a>(item: &'a ExportItem, label: &str) -> Option<&'a str> {
    let f = item.fields.iter().find(|f| f.label == label)?;
    Some(f.value.as_str())
}

// --- CSV -----------------------------------------------------------------------

fn generic(file: &str) -> Records {
    let map = "title=Account,username=Login Name,password=Password";
    let map = ColumnMap::parse(map).unwrap();
    Records::from(csv::import_generic(file.as_bytes(), &map).unwrap())
}

fn passwords(r: &Records) -> Vec<&str> {
    let of = |e: &'_ pr_import::Entry| e.item.fields.iter().position(|f| f.kind == "password");
    r.entries
        .iter()
        .filter_map(|e| Some(e.item.fields[of(e)?].value.as_str()))
        .collect()
}

#[test]
fn a_csv_that_escapes_with_backslashes_is_read_right() {
    let r = generic(concat!(
        "\"Account\",\"Login Name\",\"Password\"\n",
        "\"Shop\",\"dora\",\"pa\\\"ss\\\\word\"\n",
        "\"Bank\",\"\",\"a,\\\"\"\n",
        "\"Mail\",\"al\",\"end\\\\\"\n",
    ));
    assert_eq!(passwords(&r), ["pa\"ss\\word", "a,\"", "end\\"]);
    assert_eq!(value(&r.entries[2].item, "Username"), Some("al"));
    assert!(report(&r).contains("escapes quotes with backslashes"));
    assert!(!report(&r).contains("row "), "{}", report(&r));
    // The header of KeePass 1 is enough, also without a quote in a value.
    let r = generic(concat!(
        "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n",
        "\"Shop\",\"dora\",\"a\\\\b\",\"\",\"\"\n",
    ));
    assert_eq!(passwords(&r), ["a\\b"]);
}

/// Backslashes are common in a file that keeps to RFC 4180.
#[test]
fn a_csv_with_doubled_quotes_stays_what_it_was() {
    let r = generic(concat!(
        "Account,Login Name,Password\n",
        "Shop,DOMAIN\\dora,\"a\\\"\"b\"\n",
        "Path,x,\"c:\\\"\n",
    ));
    assert_eq!(passwords(&r), ["a\\\"b", "c:\\"]);
    assert_eq!(value(&r.entries[0].item, "Username"), Some("DOMAIN\\dora"));
    assert_eq!(report(&r), "");
}

#[test]
fn a_doubtful_csv_row_is_named() {
    let r = generic(concat!(
        "Account,Login Name,Password\n",
        "Fine,x,secret-1\n",
        "Junk,x,\"secret\"-2\n",
        "Space,x, \"secret,3\"\n",
        "Twice,x,\"secret\\\\4\"\n",
    ));
    let text = report(&r);
    for line in [
        "row 3: has a quote",
        "row 4: has a quote",
        "row 5: holds two",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    assert!(!text.contains("row 2"), "{text}");
    assert!(!text.contains("secret"), "{text}");
}

#[test]
fn a_csv_column_nobody_reads_is_named() {
    let file = b"name,url,username,password,\nShop,https://s.test,a,b,extra-value\n";
    let r = Records::from(csv::import(file).unwrap());
    let text = report(&r);
    assert!(text.contains("column 5 (without a name)"), "{text}");
    assert!(!text.contains("extra-value"));
    // A mapping to a column that is not there is refused, notes included.
    let map = ColumnMap::parse("title=name,notes=Remarks").unwrap();
    assert!(csv::import_generic(file, &map).is_err());
}

// --- KeePass -------------------------------------------------------------------

fn entry(strings: &[(&str, &str)]) -> Records {
    let strings: String = strings
        .iter()
        .map(|(k, v)| format!("<String><Key>{k}</Key><Value>{v}</Value></String>"))
        .collect();
    let file = format!(
        "<KeePassFile><Root><Group><Name>DB</Name><Entry><String><Key>Title</Key>\
         <Value>My Shop</Value></String>{strings}</Entry></Group></Root></KeePassFile>"
    );
    Records::from(keepass::import(file.as_bytes()).unwrap())
}

/// The item's code setting, and whether nothing is in doubt.
fn code(r: &Records) -> (Option<&str>, bool) {
    let item = &r.entries[0].item;
    let quiet = !report(r).contains("one-time code");
    (value(item, "One-time code"), quiet)
}

/// RFC 6238, appendix B: the secrets and the codes at 59 seconds.
#[test]
fn keepass_codes_are_the_ones_of_the_standard() {
    let sha1 = "12345678901234567890";
    let sha256 = "12345678901234567890123456789012";
    let sha512 = "1234567890123456789012345678901234567890123456789012345678901234";
    let hex = |s: &str| s.bytes().map(|b| format!("{b:02x}")).collect::<String>();
    let hex = [hex(sha1), hex(sha256)];
    for (strings, want) in [
        (
            vec![("TimeOtp-Secret", sha1), ("TimeOtp-Length", "8")],
            "94287082",
        ),
        (
            vec![
                ("TimeOtp-Secret-Hex", hex[0].as_str()),
                ("TimeOtp-Length", "8"),
            ],
            "94287082",
        ),
        (
            vec![
                (
                    "TimeOtp-Secret-Base32",
                    "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
                ),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Algorithm", "HMAC-SHA-1"),
            ],
            "94287082",
        ),
        (
            vec![
                ("TimeOtp-Secret-Base64", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="),
                ("TimeOtp-Length", "8"),
            ],
            "94287082",
        ),
        (
            vec![
                ("TimeOtp-Secret-Hex", hex[1].as_str()),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Algorithm", "HMAC-SHA-256"),
                ("TimeOtp-Period", "30"),
            ],
            "46119246",
        ),
        (
            vec![
                ("TimeOtp-Secret", sha512),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Algorithm", "HMAC-SHA-512"),
            ],
            "90693936",
        ),
        // KeeTrayTOTP and KeeOtp.
        (
            vec![
                ("TOTP Seed", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
                ("TOTP Settings", "30;8"),
            ],
            "94287082",
        ),
        (
            vec![("otp", "key=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&amp;size=8")],
            "94287082",
        ),
        (
            vec![(
                "otp",
                "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&amp;digits=8",
            )],
            "94287082",
        ),
    ] {
        let r = entry(&strings);
        let (Some(setting), true) = code(&r) else {
            panic!("{strings:?}: {}", report(&r));
        };
        assert_eq!(Otp::parse(setting).unwrap().code_at(59).code, want);
        // Nothing of it is left as a custom field.
        assert_eq!(r.entries[0].item.fields.len(), 1, "{strings:?}");
        assert!(r.entries[0].item.fields[0].sensitive);
    }
    let r = entry(&[
        ("TimeOtp-Secret-Base32", "JBSWY3DP"),
        ("TimeOtp-Period", "60"),
    ]);
    assert_eq!(Otp::parse(code(&r).0.unwrap()).unwrap().period, 60);
    let r = entry(&[("TOTP Seed", "JBSWY3DP"), ("TOTP Settings", "30;S")]);
    assert_eq!(code(&r).0, Some("steam://JBSWY3DP"));
}

/// What gives no code here stays, hidden, and is named without its value.
#[test]
fn keepass_codes_that_do_not_work_are_kept_and_named() {
    for (strings, word) in [
        (vec![("TimeOtp-Secret-Hex", "c0ffee1")], "not readable"),
        (
            vec![
                ("TimeOtp-Secret-Base32", "JBSWY3DP"),
                ("TimeOtp-Length", "4"),
            ],
            "digits",
        ),
        (
            vec![
                ("TimeOtp-Secret-Base32", "JBSWY3DP"),
                ("TimeOtp-Algorithm", "HMAC-MD5"),
            ],
            "algorithm is unknown",
        ),
        (
            vec![("TimeOtp-Secret", "{REF:P@I:00}")],
            "refers to another",
        ),
        (
            vec![
                ("HmacOtp-Secret-Base32", "JBSWY3DP"),
                ("HmacOtp-Counter", "7"),
            ],
            "counted by use",
        ),
        (
            vec![("otp", "key=JBSWY3DP&amp;type=Hotp")],
            "not counted by time",
        ),
        (vec![("otp", "c0ffee-1")], "not valid base32"),
    ] {
        let r = entry(&strings);
        let text = report(&r);
        assert_eq!(code(&r).0, None, "{strings:?}");
        let named = format!("My Shop: the one-time code in \"{}\"", strings[0].0);
        assert!(text.contains(&named) && text.contains(word), "{text}");
        let item = &r.entries[0].item;
        assert_eq!(item.fields.len(), strings.len(), "all of it is kept");
        assert!(item.fields[0].sensitive, "{strings:?}");
        assert!(!text.contains("JBSW") && !text.contains("c0ffee"), "{text}");
    }
    // Counted by use, but in a form that shows a code.
    let r = entry(&[("otp", "otpauth://hotp/x?secret=JBSWY3DP&amp;counter=1")]);
    assert!(code(&r).0.is_some());
    assert!(report(&r).contains("My Shop: its one-time code is counted by use"));
}

#[test]
fn a_second_keepass_code_is_not_lost() {
    let same = entry(&[
        ("TimeOtp-Secret-Base32", "JBSWY3DP"),
        ("otp", "otpauth://totp/x?secret=JBSWY3DP"),
    ]);
    assert_eq!(
        (code(&same).1, same.entries[0].item.fields.len()),
        (true, 1)
    );
    let other = entry(&[
        ("TimeOtp-Secret-Base32", "JBSWY3DP"),
        ("TimeOtp-Secret-Hex", "00112233445566778899"),
        ("otp", "otpauth://totp/x?secret=MZXW6YTB"),
    ]);
    let item = &other.entries[0].item;
    // KeePass takes the hexadecimal one first.
    let setting = Otp::parse(value(item, "One-time code").unwrap()).unwrap();
    let want = Otp::parse("AAISEM2EKVTHPCEZ").unwrap();
    assert_eq!(setting.hotp(1), want.hotp(1));
    assert_eq!(value(item, "TimeOtp-Secret-Base32"), Some("JBSWY3DP"));
    assert!(value(item, "otp").is_some());
    assert!(item.fields.iter().all(|f| f.sensitive));
    let text = report(&other);
    assert!(text.contains("second one-time code in \"otp\""), "{text}");
    assert!(text.contains("second one-time code in \"TimeOtp-Secret-Base32\""));
}

#[test]
fn keepass_references_and_empty_groups_are_named() {
    let r = entry(&[
        ("UserName", "{ref:U@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}"),
        ("Password", "x{REF:P@T:Other}y"),
        ("URL", "https://shop.test/{USERNAME}"),
        ("Notes", "write {PASSWORD} here"),
        ("PIN", "{S:Other}"),
    ]);
    let text = report(&r);
    for line in [
        "My Shop: \"UserName\" holds a KeePass reference ({REF:...})",
        "My Shop: \"Password\" holds a KeePass reference ({REF:...})",
        "My Shop: \"URL\" holds a KeePass reference ({USERNAME})",
        "My Shop: \"PIN\" holds a KeePass reference ({S:...})",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    assert!(!text.contains("\"Notes\"") && !text.contains("46C9") && !text.contains("Other"));
    assert_eq!(passwords(&r), ["x{REF:P@T:Other}y"]);

    let file = "<KeePassFile><Meta><RecycleBinUUID>B=</RecycleBinUUID></Meta><Root><Group><Name>DB</Name>\
        <Group><Name>Used</Name><Group><Name>Deep</Name><Entry></Entry></Group></Group>\
        <Group><Name>Empty</Name></Group><Group><UUID>B=</UUID><Name>Bin</Name></Group>\
        </Group></Root></KeePassFile>";
    let text = report(&Records::from(keepass::import(file.as_bytes()).unwrap()));
    assert!(text.contains("group Empty: is empty"), "{text}");
    for name in ["DB", "Used", "Deep", "Bin"] {
        assert!(!text.contains(&format!("group {name}:")), "{text}");
    }
}

// --- Bitwarden -----------------------------------------------------------------

#[test]
fn what_works_differently_than_in_bitwarden_is_named() {
    let json = r#"{"items":[
        {"type":1,"name":"Bad code","login":{"totp":"not a code!","password":"p"}},
        {"type":1,"name":"Counted","login":{"totp":"otpauth://hotp/x?secret=JBSWY3DP&counter=4"}},
        {"type":1,"name":"Fine","login":{"totp":"steam://JBSWY3DP","uris":[
            {"uri":"https://a.test","match":3},{"uri":"https://a.test/x","match":2}]}},
        {"type":1,"name":"Pattern","login":{"uris":[{"uri":"https://a.test"},{"uri":"^https://b","match":4}]}}],
        "folders":[5,{"id":"f"},{"id":"g","name":"Unused"}]}"#;
    let r = bitwarden::import(json.as_bytes(), None).unwrap();
    let text = report(&r);
    for line in [
        "Bad code: its one-time code does not work here",
        "Counted: its one-time code is counted by use",
        "Pattern: address 2 is a regular expression",
        "1 address(es) match by how they begin",
        "folder \"Unused\" is empty",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    assert_eq!(
        text.matches("an entry of \"folders\" is not readable")
            .count(),
        2
    );
    assert!(
        !text.contains("Fine") && !text.contains("not a code!"),
        "{text}"
    );
    // Taken over all the same.
    let kept = value(&r.entries[0].item, "One-time code");
    assert_eq!(kept, Some("not a code!"));
}

/// The same for a code in a CSV file.
#[test]
fn a_csv_code_that_does_not_work_is_named() {
    let map = ColumnMap::parse("title=a,totp=b").unwrap();
    let r = csv::import_generic(b"a,b\nShop,1!\nMail,JBSWY3DP\n", &map).unwrap();
    let text = report(&Records::from(r));
    assert!(
        text.contains("Shop: its one-time code does not work here"),
        "{text}"
    );
    assert!(!text.contains("Mail"), "{text}");
}
