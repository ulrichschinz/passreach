// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Moving in and out (ADR 0745): a synthetic Bitwarden export with every
//! item type and field, checked value by value after the way through the
//! vault's stored form, and the encrypted export PRX1 of the result.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::collections::BTreeSet;

use pr_import::passreach::{self, Export, ExportItem};
use pr_import::{Records, bitwarden, body};
use serde_json::Value;

#[path = "common/native.rs"]
mod native;
use native::native;

const FIXTURE: &str = include_str!("fixtures/bitwarden-full.json");
const NOW: u64 = 1_800_000_000;

/// The fixture with a 60 000 character note in place of `@LONG@`.
fn export() -> String {
    FIXTURE.replace("@LONG@", &long_note())
}

fn long_note() -> String {
    "Zeile äöü 0123456789 ".repeat(60_000 / 21)
}

fn read(json: &str) -> Records {
    bitwarden::import(json.as_bytes(), None).unwrap()
}

/// Every item as the vault stores it, read back, with the notes of storing.
fn stored(r: &Records) -> (Vec<ExportItem>, Vec<String>) {
    let mut notes: Vec<String> = r.notes.iter().map(|n| n.text.clone()).collect();
    let items = r
        .entries
        .iter()
        .map(|e| {
            assert_eq!(e.unmappable, None);
            let (b, more) = body::to_body(&e.item, NOW).unwrap();
            notes.extend(more);
            body::from_body(&b)
        })
        .collect();
    (items, notes)
}

fn item<'a>(items: &'a [ExportItem], name: &str) -> &'a ExportItem {
    items.iter().find(|i| i.name == name).expect(name)
}

/// `(kind, label, value, sensitive)` of every field.
fn fields(i: &ExportItem) -> Vec<(&str, &str, &str, bool)> {
    i.fields
        .iter()
        .map(|f| {
            (
                f.kind.as_str(),
                f.label.as_str(),
                f.value.as_str(),
                f.sensitive,
            )
        })
        .collect()
}

/// Every text of an item, one per line, with its times as numbers.
fn dump(i: &ExportItem) -> String {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let mut out = vec![i.name.clone(), i.notes.to_string()];
    out.extend(i.tags.iter().cloned());
    for f in &i.fields {
        out.extend([f.label.clone(), f.value.to_string()]);
    }
    out.extend(i.uris.iter().map(|u| u.uri.clone()));
    out.extend(i.password_history.iter().map(|h| h.value.to_string()));
    for p in &i.passkeys {
        out.extend([
            p.rp_id.clone(),
            p.user_name.clone(),
            p.display_name.clone().unwrap_or_default(),
            b64(&p.user_handle),
            b64(&p.credential_id),
        ]);
    }
    out.join("\n")
}

/// Walks every value of the export that holds something. It has to be in
/// the stored item, or its key has to be one of the reasoned exceptions; the
/// ones the user could miss have to be named in the report.
#[test]
fn no_value_of_the_export_disappears_silently() {
    fn walk(path: &str, v: &Value, out: &mut Vec<(String, String)>) {
        match v {
            Value::Object(o) => o
                .iter()
                .for_each(|(k, v)| walk(&format!("{path}.{k}"), v, out)),
            Value::Array(a) => a.iter().for_each(|v| walk(path, v, out)),
            Value::Null | Value::Bool(_) => {}
            Value::String(s) if s.is_empty() => {}
            Value::String(s) => out.push((path.to_owned(), s.clone())),
            Value::Number(n) => out.push((path.to_owned(), n.to_string())),
        }
    }
    let json = export();
    let records = read(&json);
    let (items, notes) = stored(&records);
    let report = notes.join("\n");
    let doc: Value = serde_json::from_str(&json).unwrap();
    // Checked one by one in the tests below: types, rules, flags, dates and
    // values with another form.
    let elsewhere = [
        ".type",
        ".reprompt",
        ".revisionDate",
        ".creationDate",
        ".deletedDate",
        ".archivedDate",
        ".passwordHistory.lastUsedDate",
        ".fields.type",
        ".fields.linkedId",
        ".login.uris.match",
        ".secureNote.type",
        ".card.expMonth",
        ".folderId",
        ".collectionIds",
        ".login.fido2Credentials.creationDate",
        ".login.fido2Credentials.keyValue",
        ".login.fido2Credentials.credentialId",
        ".login.fido2Credentials.discoverable",
    ];
    // Bitwarden's own ids and constants.
    let technical = [
        ".id",
        ".login.fido2Credentials.keyType",
        ".login.fido2Credentials.keyAlgorithm",
        ".login.fido2Credentials.keyCurve",
        ".login.fido2Credentials.counter",
    ];
    // Lost, and the report has to say so in these words.
    let named = [
        (
            ".login.passwordRevisionDate",
            "when the password was last changed",
        ),
        (
            ".login.fido2Credentials.rpName",
            "display name of the website",
        ),
        (".attachments.", "attachment \"contract.pdf\""),
        (".brandNew.k", "\"brandNew\" is unknown"),
        (".login.loginExtra", "\"login.loginExtra\" is unknown"),
    ];
    let mut seen = 0;
    for (n, source) in doc["items"].as_array().unwrap().iter().enumerate() {
        let mut leaves = Vec::new();
        walk("", source, &mut leaves);
        let text = dump(&items[n]);
        for (path, value) in leaves {
            seen += 1;
            if elsewhere.contains(&path.as_str()) || technical.contains(&path.as_str()) {
                continue;
            }
            if let Some((_, words)) = named.iter().find(|(p, _)| path.starts_with(p)) {
                assert!(report.contains(words), "{path} not reported:\n{report}");
                continue;
            }
            // The one passkey that cannot be used is named with its site.
            if path.starts_with(".login.fido2Credentials") && !text.contains(&value) {
                assert!(report.contains("passkey for rsa.example.test not taken over"));
                assert!(["rsa.example.test", "AAAA"].contains(&value.as_str()));
                continue;
            }
            // A linked field without a counterpart here is named by its label.
            if path == ".fields.name" && value == "Shows full name" {
                assert!(report.contains("linked field \"Shows full name\" not taken over"));
                continue;
            }
            assert!(text.contains(&value), "item {}: {path} = {value}", n + 1);
        }
    }
    assert!(seen > 150, "{seen}");
}

#[test]
fn a_login_keeps_every_field_kind_and_rule() {
    let (items, notes) = stored(&read(&export()));
    let i = item(&items, "Everything Login");
    assert_eq!(i.template, "login");
    assert_eq!(
        fields(i),
        [
            ("username", "Username", "alice@example.test", false),
            ("password", "Password", " pa\"ss\\wörd-4 ", true),
            (
                "totp",
                "One-time code",
                "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
                true
            ),
            ("text", "Customer no", "4711", false),
            ("secret", "Recovery", "hidden-secret-3", true),
            ("boolean", "Newsletter", "true", false),
            ("boolean", "Off switch", "false", false),
            ("linked", "Shows user", "", false),
            ("linked", "Shows password", "", false),
            ("text", "Empty one", "", false),
            ("multiline", "Two lines", "a\nb", false),
            // A custom field never becomes a built-in one by its name.
            ("text", "password", "decoy-text", false),
            ("text", "Same name", "1", false),
            ("text", "Same name", "2", false),
        ]
    );
    assert_eq!((i.fields[7].link, i.fields[8].link), (Some(0), Some(1)));
    assert!(i.fields[5].is_bool);
    let uris: Vec<_> = i
        .uris
        .iter()
        .map(|u| (u.uri.as_str(), u.match_mode.as_str()))
        .collect();
    assert_eq!(
        uris,
        [
            ("https://default.example.test/login", "host"),
            ("https://domain.example.test", "domain"),
            ("https://host.example.test:8443", "host"),
            ("https://prefix.example.test/app", "prefix"),
            ("https://exact.example.test/x?y=1", "exact"),
            ("^https://[a-z]+\\.regex\\.test/$", "regex"),
            ("https://never.example.test", "never"),
            ("androidapp://test.example.app", "host"),
        ]
    );
    assert_eq!(i.tags, ["Private/Money", "Team/Ops"]);
    assert_eq!(i.notes.as_str(), long_note());
    assert!(i.favorite && !i.reprompt && !i.archived);
    assert_eq!(i.created_at, Some(1_577_934_245));
    assert_eq!(i.modified_at, Some(1_709_373_600));
    assert_eq!(i.trashed_at, None);
    let history: Vec<_> = i
        .password_history
        .iter()
        .map(|h| (h.value.as_str(), h.replaced_at))
        .collect();
    assert_eq!(
        history,
        [
            ("newer-secret-2", Some(1_683_356_889)),
            ("older-secret-1", Some(1_651_820_889)),
        ],
        "newest first"
    );
    assert!(notes.iter().any(|n| n.starts_with("2 address(es) use")));
}

#[test]
fn passkeys_keep_id_key_and_user() {
    let (items, notes) = stored(&read(&export()));
    let p = &item(&items, "Everything Login").passkeys;
    assert_eq!(p.len(), 2);
    assert_eq!(
        p[0].credential_id,
        [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef
        ]
    );
    assert_eq!(p[0].rp_id, "example.test");
    assert_eq!(p[0].user_handle, b"user-handle");
    assert_eq!(p[0].user_name, "alice");
    assert_eq!(p[0].display_name.as_deref(), Some("Alice Ä"));
    assert_eq!(p[0].alg, -7);
    assert_eq!(p[0].created_at, 1_672_531_200);
    // The scalar inside the PKCS#8 file, not the file itself.
    use base64::Engine as _;
    let doc: Value = serde_json::from_str(FIXTURE).unwrap();
    let pkcs8 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            doc["items"][0]["login"]["fido2Credentials"][0]["keyValue"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(p[0].private_key.len(), 32);
    assert!(pkcs8.windows(32).any(|w| w == p[0].private_key.as_slice()));
    let key = pr_crypto::webauthn::Es256Key::from_bytes(&p[0].private_key).unwrap();
    assert!(
        pkcs8.windows(65).any(|w| w == key.public_sec1()),
        "the key belongs to the public key in the file"
    );
    assert_eq!(p[1].credential_id, [1, 2, 3, 4, 5, 6, 7, 8]);
    let report = notes.join("\n");
    assert!(report.contains("passkey for counted.example.test: Bitwarden counted its uses (7)"));
    assert!(report.contains("passkey for rsa.example.test not taken over"));
}

#[test]
fn other_types_and_states() {
    let (items, notes) = stored(&read(&export()));
    let report = notes.join("\n");
    let r = item(&items, "Reprompt Login");
    assert!(r.reprompt);
    assert_eq!(r.uris[0].match_mode, "never");
    assert!(report.contains("Reprompt Login: address 1 has an unknown match rule"));

    let n = item(&items, "Sichere Notiz – ünïcode 日本語 🔐");
    assert_eq!(n.template, "note");
    assert_eq!(
        n.notes.as_str(),
        "Zeile 1\r\nZeile 2\t\u{202b}עברית\u{202c} 👩‍👩‍👧 e\u{301}",
        "byte for byte: no normalisation"
    );
    assert_eq!(
        fields(n),
        [("secret", "Hidden in note", "note-secret-6", true)]
    );

    let c = item(&items, "Card");
    assert_eq!(c.template, "card");
    assert_eq!(
        fields(c),
        [
            ("text", "Cardholder name", "Alice Example", false),
            ("text", "Brand", "Visa", false),
            ("card_number", "Card number", "4111111111111111", true),
            ("month_year", "Expiry date", "04/2031", false),
            ("cvv", "Security code", "987", true),
            ("secret", "PIN", "card-pin-7", true),
            ("linked", "Shows number", "", false),
            ("linked", "Shows month", "", false),
        ]
    );
    assert_eq!((c.fields[6].link, c.fields[7].link), (Some(2), Some(3)));
    assert!(report.contains("\"Shows month\" now shows the whole date"));

    let i = item(&items, "Identity");
    assert_eq!(i.template, "identity");
    assert_eq!(
        fields(i),
        [
            ("text", "Title", "Dr", false),
            ("text", "First name", "Alice", false),
            ("text", "Middle name", "M", false),
            ("text", "Last name", "Example", false),
            ("text", "Company", "Example Ltd", false),
            ("email", "Email", "alice@example.test", false),
            ("phone", "Phone", "+43 1 234", false),
            ("username", "Username", "alice.id", false),
            ("secret", "Social security number", "ssn-secret-8", true),
            ("secret", "Passport number", "pass-secret-9", true),
            ("secret", "Licence number", "lic-secret-10", true),
            (
                "multiline",
                "Address",
                "Street 1\nFloor 2\nDoor 3\nTown\nState\n12345\nAT",
                false
            ),
        ]
    );
    assert!(report.contains("linked field \"Shows full name\" not taken over"));

    let s = item(&items, "SSH key");
    assert_eq!(s.template, "ssh-key");
    assert_eq!(s.fields[0].kind, "ssh_private");
    assert!(s.fields[0].sensitive);

    assert_eq!(item(&items, "In the trash").trashed_at, Some(1_712_297_228));
    assert!(item(&items, "Archived").archived);
    let f = item(&items, "From the future");
    assert_eq!(
        fields(f),
        [
            ("secret", "newThing.plate", "future-secret-16", true),
            ("secret", "newThing.tags.1", "x", true),
        ]
    );
    assert!(report.contains("From the future: item type 9 is unknown"));
    assert!(report.contains("folder \"Empty folder\" is empty"));
    assert!(items.iter().any(|i| i.name == "(untitled 14)"));
}

/// The report is shown and may be saved: no secret value in it.
#[test]
fn the_report_holds_no_secret() {
    let (_, notes) = stored(&read(&export()));
    let report = notes.join("\n");
    let doc: Value = serde_json::from_str(FIXTURE).unwrap();
    let secrets: Vec<String> = FIXTURE
        .split(['"', '\n', ' ', '\\'])
        .filter(|w| w.contains("-secret-") || w.contains("KEY-11"))
        .map(str::to_owned)
        .collect();
    assert!(secrets.len() >= 19, "{secrets:?}");
    for s in secrets.iter().map(String::as_str).chain([
        "4111111111111111",
        "987",
        "JBSWY3DPEHPK3PXP",
        "decoy-text",
        doc["items"][0]["login"]["fido2Credentials"][0]["keyValue"]
            .as_str()
            .unwrap(),
    ]) {
        assert!(!report.contains(s), "{s}\n{report}");
    }
}

/// The password-protected export gives exactly the same.
#[test]
fn protected_export_is_the_same() {
    let sealed = bitwarden::seal_protected(export().as_bytes(), "file password").unwrap();
    assert_eq!(
        bitwarden::import(sealed.as_bytes(), Some("file password")).unwrap(),
        read(&export())
    );
}

/// PRX1 returns every stored field of every item.
#[test]
fn prx1_returns_everything() {
    let (items, _) = stored(&read(&export()));
    let export = Export {
        items,
        omitted: Vec::new(),
    };
    let file = passreach::seal(&export, b"pw", &pr_crypto::KdfParams::PIN).unwrap();
    let back = passreach::open(&file, b"pw").unwrap();
    assert_eq!(back, export);
    assert!(back.left_out().is_empty());
    // Into a vault again: same content, only the field ids are new.
    let records = Records::from(back);
    assert!(records.notes.is_empty());
    let (again, notes) = stored(&records);
    assert_eq!(again, export.items);
    assert!(notes.is_empty(), "{notes:?}");
}

/// The same for an item made here, with every field an item can have. The
/// comparison is with what went in, so a step that drops a field shows.
#[test]
fn prx1_returns_everything_of_a_native_item() {
    let item = native();
    let (mut b, notes) = body::to_body(&item, NOW).unwrap();
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(body::from_body(&b), item);
    // Only the name and size of an attachment are in an export, and the
    // export and its import say so.
    b.attachments = Some(vec![pr_format::Attachment {
        blob_id: [1; 16],
        file_name: "scan.pdf".into(),
        size: 77,
        key: pr_format::Key32::new([2; 32]),
        blob_hash: [3; 32],
        media_type: None,
        unknown: Default::default(),
    }]);
    let export = Export {
        items: vec![body::from_body(&b)],
        omitted: Vec::new(),
    };
    let file = passreach::seal(&export, b"pw", &pr_crypto::KdfParams::PIN).unwrap();
    let back = passreach::open(&file, b"pw").unwrap();
    assert_eq!(back, export);
    let named = back.left_out();
    assert_eq!(named.len(), 1);
    assert!(named[0].contains("scan.pdf") && named[0].contains("77 bytes"));
    let records = Records::from(back);
    assert!(records.notes[0].text.contains("scan.pdf"));
    assert_eq!(stored(&records).0, [item]);
}

/// Requires a line in `left_out` for every way `b`, the item after the way
/// through Bitwarden, differs from `a`.
fn every_difference_is_named(a: &ExportItem, b: &ExportItem, left_out: &[String]) {
    let prefix = format!("{}: ", a.name);
    let lines: Vec<&str> = left_out
        .iter()
        .filter_map(|l| l.strip_prefix(&prefix))
        .collect();
    let named = |what: &str, detail: &str| {
        assert!(
            lines.iter().any(|l| l.contains(what) && l.contains(detail)),
            "{prefix}{what} {detail} is not named:\n{lines:#?}"
        );
    };
    if a.template != b.template {
        named("item type", &a.template);
    }
    let mut rest: Vec<_> = b.fields.iter().collect();
    for f in &a.fields {
        let quoted = format!("\"{}\"", f.label);
        if let Some(s) = &f.section {
            named("section(s)", &format!("\"{s}\""));
        }
        // By label, else a built-in field under Bitwarden's label.
        let at = rest
            .iter()
            .position(|x| x.label == f.label && x.value == f.value)
            .or_else(|| {
                rest.iter()
                    .position(|x| x.kind == f.kind && x.value == f.value)
            });
        let Some(at) = at else {
            named("linked field", &quoted);
            continue;
        };
        let g = rest.remove(at);
        if g.label != f.label {
            named("own label(s)", &quoted);
        }
        if g.kind != f.kind {
            named("field type of", &format!("{quoted} ({})", f.kind));
        }
        if g.sensitive != f.sensitive {
            named("is hidden", &quoted);
        }
        let target = |i: &ExportItem, l: Option<usize>| l.map(|l| i.fields[l].value.to_string());
        assert_eq!(target(a, f.link), target(b, g.link), "{quoted}");
    }
    for (n, u) in a.uris.iter().enumerate() {
        match b.uris.get(n) {
            Some(v) => {
                assert_eq!(u.uri, v.uri);
                if u.match_mode != v.match_mode {
                    named("match rule(s)", &u.match_mode);
                }
            }
            None => {
                let at = rest.iter().position(|f| f.value.as_str() == u.uri);
                rest.remove(at.expect("the address is a text field"));
                named("match rule(s)", &u.match_mode);
            }
        }
    }
    assert!(rest.is_empty(), "made up: {rest:?}");
    if a.tags != b.tags {
        named("further tag(s)", "");
        assert_eq!(a.tags[..1], b.tags[..]);
        assert!(
            b.notes
                .ends_with(&format!("Tags: {}", a.tags[1..].join(", ")))
        );
        assert!(b.notes.starts_with(a.notes.as_str()));
    } else {
        assert_eq!(a.notes, b.notes);
    }
    assert_eq!(a.password_history, b.password_history);
    assert_eq!((a.favorite, a.reprompt), (b.favorite, b.reprompt));
    assert_eq!((a.created_at, a.modified_at), (b.created_at, b.modified_at));
    if a.archived != b.archived {
        named("archived", "");
    }
    if a.passkeys != b.passkeys {
        named("passkey(s)", "");
    }
    if a.app_links != b.app_links || a.sigil != b.sigil {
        named("app links or own sign", "");
    }
    for f in &a.attachments {
        named("attachment", &f.name);
    }
}

/// The Bitwarden export and import of the result keep what Bitwarden can
/// hold; every single difference of every item is named.
#[test]
fn back_to_bitwarden() {
    use pr_import::passreach::{ExportAttachment, ExportUri};
    let (mut items, _) = stored(&read(&export()));
    let mut made_here = native();
    made_here.trashed_at = None;
    made_here.attachments.push(ExportAttachment {
        name: "scan.pdf".into(),
        size: 77,
    });
    items.push(made_here);
    // Addresses and sections of items that are no login.
    let mut card = item(&items, "Card").clone();
    card.name = "Card with address".into();
    card.fields[2].label = "Main card".into();
    card.fields[2].section = Some("Bank".into());
    card.fields[2].sensitive = false;
    for mode in ["never", "host"] {
        card.uris.push(ExportUri {
            uri: format!("https://{mode}.example.test"),
            match_mode: mode.into(),
        });
    }
    items.push(card);
    let (json, left_out) = bitwarden::export_json(&items).unwrap();
    let (back, _) = stored(&read(&json));
    let (trash, kept): (Vec<_>, Vec<_>) = items.iter().partition(|i| i.trashed_at.is_some());
    assert_eq!((trash.len(), back.len()), (1, kept.len()));
    assert!(left_out.contains(&"In the trash: is in the trash; not exported".to_owned()));
    for (a, b) in kept.iter().zip(&back) {
        assert_eq!(a.name, b.name);
        every_difference_is_named(a, b, &left_out);
    }
    // No secret in the lines, and nothing about items that lose nothing.
    let text = left_out.join("\n");
    assert!(!text.contains("-secret-"), "{text}");
    for name in ["Reprompt Login: ", "Twin: ", "Card: "] {
        assert!(!text.contains(name), "{name}\n{text}");
    }
    // The values themselves are all there, also in items that become notes.
    assert!(dump(item(&back, "SSH key")).contains("SYNTHETIC-PRIVATE-KEY-11\nline 2"));
}

const KEEPASS: &str = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta>
    <Generator>KeePass</Generator><DatabaseDescription>DB-VALUE-1</DatabaseDescription>
    <MaintenanceHistoryDays>365</MaintenanceHistoryDays>
    <CustomData><Item><Key>DBPLUGIN</Key><Value>DB-VALUE-2</Value></Item></CustomData>
  </Meta>
  <Root><Group>
    <UUID>ROOT=</UUID><Name>Database</Name><Notes>GROUP-VALUE-1</Notes><IconID>48</IconID>
    <Entry>
      <UUID>E1=</UUID><IconID>0</IconID><ForegroundColor>#FF0000</ForegroundColor>
      <OverrideURL>cmd://OVERRIDE-VALUE</OverrideURL>
      <Times><CreationTime>2024-01-01T00:00:00Z</CreationTime><Expires>False</Expires></Times>
      <String><Key>Title</Key><Value>Shop &amp; Co</Value></String>
      <String><Key>UserName</Key><Value>dora</Value></String>
      <String><Key>Password</Key><Value ProtectInMemory="True">kp-secret-1</Value></String>
      <String><Key>Door</Key><Value ProtectInMemory="True">kp-secret-2</Value></String>
      <AutoType><Enabled>True</Enabled><DefaultSequence>{AUTOTYPE-VALUE}</DefaultSequence>
        <Association><Window>WINDOW-VALUE</Window><KeystrokeSequence>{X}</KeystrokeSequence></Association></AutoType>
      <CustomData><Item><Key>CDK</Key><Value>CD-VALUE</Value></Item></CustomData>
      <BrandNew><Deep>NEW-VALUE</Deep></BrandNew>
      <History><Entry><OverrideURL>OLD-VALUE</OverrideURL></Entry></History>
    </Entry>
    <Group>
      <UUID>SUB=</UUID><Name>Work</Name><Notes>GROUP-VALUE-2</Notes>
      <DefaultAutoTypeSequence>GROUP-VALUE-3</DefaultAutoTypeSequence>
      <Tags>grouptag</Tags><EnableSearching>null</EnableSearching>
      <CustomData><Item><Key>GPLUGIN</Key><Value>GROUP-VALUE-4</Value></Item></CustomData>
      <Entry><String><Key>Title</Key><Value>Memo</Value></String></Entry>
    </Group>
  </Group></Root>
</KeePassFile>"#;

/// Every filled element of a KeePass export is in an item or named.
#[test]
fn no_element_of_a_keepass_export_disappears_silently() {
    let r = Records::from(pr_import::keepass::import(KEEPASS.as_bytes()).unwrap());
    let (items, notes) = stored(&r);
    let held = items.iter().map(dump).collect::<Vec<_>>().join("\n");
    for line in [
        "Shop & Co: \"OverrideURL\" is not imported",
        "Shop & Co: \"AutoType/DefaultSequence\" is not imported",
        "Shop & Co: \"AutoType/Association/Window\" is not imported",
        "Shop & Co: plugin data \"CDK\" is not imported",
        "Shop & Co: \"BrandNew/Deep\" is not imported",
        "Shop & Co: 1 older version(s) of the entry not imported",
        "group Database: \"Notes\" is not imported",
        "group Work: \"Notes\" is not imported",
        "group Work: \"DefaultAutoTypeSequence\" is not imported",
        "group Work: \"Tags\" is not imported",
        "group Work: plugin data \"GPLUGIN\" is not imported",
        "database: \"DatabaseDescription\" is not imported",
        "database: plugin data \"DBPLUGIN\" is not imported",
    ] {
        assert!(notes.iter().any(|n| n == line), "{line}\n{notes:#?}");
    }
    let report = notes.join("\n");
    assert!(!report.contains("-VALUE") && !report.contains("-secret-"));
    // Any other text of the file is in an item or one of the reasoned
    // exceptions; a value of an element is covered by the element's line.
    let covered = [
        // The closing line, ids and the database's own settings.
        "UUID",
        "IconID",
        "ForegroundColor",
        "CreationTime",
        "Expires",
        "Enabled",
        "EnableSearching",
        "Generator",
        "MaintenanceHistoryDays",
        // The name of the root group is the database, not a folder.
        "Name",
    ];
    let mut seen = 0;
    for part in KEEPASS.split("</").collect::<Vec<_>>().windows(2) {
        let Some((_, text)) = part[0].rsplit_once('>') else {
            continue;
        };
        let element = part[1].split('>').next().unwrap();
        let text = text.trim().replace("&amp;", "&");
        if text.is_empty() || covered.contains(&element) {
            continue;
        }
        seen += 1;
        let ok = held.contains(&text)
            || report.contains(&format!("{element}\" is not imported"))
            || report.contains(&format!("plugin data \"{text}\""))
            // Built-in keys; values of plugin data, named by their key.
            || matches!(text.as_str(), "Title" | "UserName" | "Password")
            || ["DB-VALUE-2", "CD-VALUE", "GROUP-VALUE-4"].contains(&text.as_str());
        assert!(ok, "<{element}>{text}\n{report}");
    }
    assert!(seen > 20, "{seen}");
}

/// Values the reader changes: a linked field with a value, a checkbox that
/// is neither on nor off, a passkey that is not discoverable.
#[test]
fn odd_bitwarden_values_are_named() {
    let mut doc: Value = serde_json::from_str(&export()).unwrap();
    let login = &mut doc["items"][0];
    login["fields"][4]["value"] = "lost-value".into();
    login["fields"][2]["value"] = "yes".into();
    login["login"]["fido2Credentials"][0]["discoverable"] = "false".into();
    let before = stored(&read(&export())).1.join("\n");
    let (items, notes) = stored(&read(&doc.to_string()));
    let report = notes.join("\n");
    for words in [
        "Everything Login: linked field \"Shows user\" also holds a value",
        "Everything Login: custom field \"Newsletter\" is a checkbox that is neither",
        "Everything Login: passkey for example.test: Bitwarden offers it only after the user name",
    ] {
        assert!(report.contains(words), "{words}\n{report}");
        assert!(!before.contains(words), "{words}");
    }
    assert!(!report.contains("lost-value"));
    let i = item(&items, "Everything Login");
    let f = i.fields.iter().find(|f| f.label == "Newsletter").unwrap();
    assert_eq!((f.kind.as_str(), f.value.as_str()), ("text", "yes"));
    assert!(!f.is_bool);
}

#[test]
fn content_hash_ignores_how_the_vault_is_organised() {
    let r = read(&export());
    let body_of = |i: &ExportItem| body::to_body(i, NOW).unwrap().0;
    let base = &r.entries[0].item;
    let hash = body::content_hash(&body_of(base));
    let same = ExportItem {
        tags: vec!["other".into()],
        favorite: false,
        archived: true,
        trashed_at: Some(1),
        created_at: None,
        modified_at: None,
        ..base.clone()
    };
    assert_eq!(hash, body::content_hash(&body_of(&same)));
    // Every other difference counts.
    let mut others = vec![base.clone(); 8];
    others[0].name.push('x');
    others[1].fields[1].value.push('x');
    others[2].uris[0].match_mode = "never".into();
    others[3].notes.push('x');
    others[4].password_history.pop();
    others[5].passkeys.pop();
    others[6].fields[7].link = Some(1);
    others[7].reprompt = true;
    let mut hashes: BTreeSet<[u8; 32]> = others
        .iter()
        .map(|i| body::content_hash(&body_of(i)))
        .collect();
    hashes.insert(hash);
    assert_eq!(hashes.len(), 9);
    // Same to a person: name in another case, other password.
    let mut twin = base.clone();
    twin.name = twin.name.to_uppercase();
    twin.fields[1].value.push('x');
    assert_eq!(
        body::identity(&body_of(base)),
        body::identity(&body_of(&twin))
    );
    twin.fields[0].value.push('x');
    assert_ne!(
        body::identity(&body_of(base)),
        body::identity(&body_of(&twin))
    );
}

#[test]
fn what_an_item_cannot_hold_is_refused_or_named() {
    use pr_import::passreach::{ExportField, ExportHistory};
    use zeroize::Zeroizing;
    let mut i = ExportItem {
        template: "note".into(),
        name: "Big".into(),
        notes: Zeroizing::new("x".repeat(256 * 1024)),
        ..ExportItem::default()
    };
    let why = body::to_body(&i, NOW).unwrap_err();
    assert!(why.contains("too large"), "{why}");
    i.notes = Zeroizing::new("x".repeat(255 * 1024));
    i.password_history = (0..23)
        .map(|n| ExportHistory {
            value: Zeroizing::new(format!("old{n}")),
            replaced_at: None,
        })
        .collect();
    i.fields = vec![ExportField {
        kind: "linked".into(),
        label: "Broken".into(),
        section: None,
        sensitive: false,
        value: Zeroizing::new(String::new()),
        link: None,
        is_bool: false,
    }];
    let (b, notes) = body::to_body(&i, NOW).unwrap();
    assert_eq!(b.password_history.as_ref().map(Vec::len), Some(20));
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert!(notes[0].contains("Broken") && notes[1].contains("3 oldest former passwords"));
    i.name = " ".into();
    assert!(body::to_body(&i, NOW).is_err());
}

/// Data an export cannot carry is named in the export itself.
#[test]
fn unexportable_data_is_named() {
    use pr_format::{Conflict, ConflictRef, Field, FieldKind, FieldValue, KnownKind, RawCbor};
    let (item, _) = {
        let r = read(&export());
        (r.entries[1].item.clone(), ())
    };
    let (mut b, _) = body::to_body(&item, NOW).unwrap();
    b.conflicts = Some(vec![Conflict {
        reference: ConflictRef::Key(3),
        value: RawCbor::new(&[0x61, b'x']).unwrap(),
        device_id: [1; 16],
        time: 1,
        unknown: Default::default(),
    }]);
    b.unknown.insert(77, RawCbor::new(&[0x01]).unwrap());
    let field = |kind, label: &str, raw: &[u8]| Field {
        field_id: [raw[0]; 8],
        kind: FieldKind::Known(kind),
        label: label.into(),
        value: FieldValue::Other(RawCbor::new(raw).unwrap()),
        sensitive: false,
        section: None,
        unknown: Default::default(),
    };
    let fields = b.fields.get_or_insert_with(Vec::new);
    fields.push(field(KnownKind::Linked, "Dangling", &[0x02]));
    fields.push(field(KnownKind::Text, "Odd", &[0x03]));
    let e = body::from_body(&b);
    let text = e.left_out().collect::<Vec<_>>().join("\n");
    for words in [
        "1 unresolved conflict value",
        "newer version",
        "Dangling",
        "Odd",
    ] {
        assert!(text.contains(words), "{words}\n{text}");
    }
}

#[test]
fn unreadable_parts_are_named_not_skipped() {
    let json = r#"{"items":[7,{"type":1,"name":"Odd","folderId":"nope","collectionIds":["x"],
        "creationDate":"soon","favorite":true,"reprompt":1,
        "fields":[3,{"value":"v"},{"name":"t","type":8,"value":"w"},{"name":"u","type":"x","value":"y"}],
        "passwordHistory":["p"],
        "login":{"uri":"https://old.test","uris":["z",{"uri":"https://new.test","uriChecksum":"c"}],
          "username":{"a":"b"},"fido2Credentials":["q",{"rpId":""},{"rpId":"a.test","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256","credentialId":"?"},
          {"rpId":"b.test","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256","credentialId":"b64.AQ","keyValue":"AAAA"}]}}],
        "folders":[5,{"id":"f","name":"n","colour":"red"}],"extra":"root"}"#;
    let r = read(json);
    assert_eq!(r.entries.len(), 2);
    assert!(r.entries[0].unmappable.is_some());
    let i = &r.entries[1].item;
    assert_eq!(i.uris.len(), 2);
    assert_eq!(i.fields.len(), 3);
    let text = r
        .notes
        .iter()
        .map(|n| n.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for words in [
        "its folder is not in the file",
        "a collection of it is not in the file",
        "\"creationDate\" is not a readable date",
        "a custom field is not readable",
        "without a name",
        "unknown type 8",
        "\"u\" has an unknown type",
        "a former password is not readable",
        "an address is not readable",
        "\"login.username\" is unknown",
        "a passkey is not readable",
        "names no website",
        "a.test not taken over: its credential id",
        "b.test not taken over: its key is not readable",
        "\"folders.colour\"",
        "\"extra\" is unknown",
    ] {
        assert!(text.contains(words), "{words}\n{text}");
    }
    assert!(bitwarden::import(b"{\"a\":1}", None).is_err());
}

/// CSV and KeePass entries take the same way.
#[test]
fn csv_records_keep_their_roles() {
    let csv = b"name,url,username,password,note\nMail,https://mail.test,al,pw-1,\"a\nb\"\nRow,https://r.test,x,y,z,surplus\n";
    let r = Records::from(pr_import::csv::import(csv).unwrap());
    let (items, notes) = stored(&r);
    assert_eq!(
        fields(&items[0]),
        [
            ("username", "Username", "al", false),
            ("password", "Password", "pw-1", true)
        ]
    );
    assert_eq!(items[0].uris[0].uri, "https://mail.test");
    assert_eq!(items[0].notes.as_str(), "a\nb");
    assert_eq!(items[0].created_at, Some(NOW));
    assert!(notes.iter().any(|n| n.contains("row 3: has more cells")));
    assert!(!notes.iter().any(|n| n.contains("surplus")));
}

/// Fuzz finding import-blank-title: every source gives an entry without a
/// usable name one, as the vault refuses a blank name and the entry would be
/// left out.
#[test]
fn an_entry_without_a_name_is_taken_over() {
    let bitwarden = read(r#"{"items":[{"type":1,"name":" ","login":{"password":"p"}}]}"#);
    let csv = |text: &str| Records::from(pr_import::csv::import(text.as_bytes()).unwrap());
    let export = Export {
        items: vec![ExportItem {
            name: " ".to_owned(),
            template: "login".to_owned(),
            ..ExportItem::default()
        }],
        ..Export::default()
    };
    for (records, name) in [
        (bitwarden, "(untitled 1)"),
        (
            csv("name,url,username,password\n,file:///x,u,p\n"),
            "Imported 1",
        ),
        (
            csv("name,url,username,password\n \t,https:// /x,u,p\n"),
            "Imported 1",
        ),
        (
            csv("name,url,username,password\n,https://x.test/a,u,p\n"),
            "x.test",
        ),
        (Records::from(export), "(untitled 1)"),
    ] {
        let (items, _) = stored(&records);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, name);
    }
}
