// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! CSV imports. The first byte chooses:
//!
//! - `M`: the first line is a column mapping, the rest the file;
//! - `G`: a script; the harness writes a Chrome or Firefox export of
//!   chosen rows (RFC 4180 quoting, CRLF or LF, with or without BOM), and the
//!   import must give exactly these rows back;
//! - anything else: the input is the file.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::Cursor;
use pr_import::csv::{ColumnMap, Dialect, detect, import, import_generic};
use pr_import::{FieldRole, ImportedItem};
use pr_import_fuzz::{CANARY, check_error, check_import, check_no_canary};

fn cell(value: &str, always: bool, out: &mut String) {
    if always || value.contains(['"', ',', '\r', '\n']) {
        out.push('"');
        out.push_str(&value.replace('"', "\"\""));
        out.push('"');
    } else {
        out.push_str(value);
    }
}

fn value(item: &ImportedItem, role: FieldRole) -> &str {
    let mut all = item.fields.iter().filter(|f| f.role == role);
    let v = all.next().map_or("", |f| f.value.as_str());
    assert!(all.next().is_none());
    v
}

fn generated(data: &[u8]) {
    let mut c = Cursor(data);
    let flags = c.byte();
    let chrome = flags & 1 == 0;
    let eol = if flags & 2 == 0 { "\r\n" } else { "\n" };
    let quote = flags & 4 != 0;
    let mut out = String::from(if flags & 8 == 0 { "" } else { "\u{feff}" });
    out.push_str(if chrome {
        "name,url,username,password,note"
    } else {
        "url,username,password,httpRealm"
    });
    out.push_str(eol);
    let mut rows = Vec::new();
    while !c.is_empty() && rows.len() < 20 {
        let mut row: [String; 5] = std::array::from_fn(|_| c.text());
        row[3].push_str(CANARY);
        let [name, url, user, pw, note] = &row;
        let cells: &[&String] = if chrome {
            &[name, url, user, pw, note]
        } else {
            &[url, user, pw, note]
        };
        for (i, v) in cells.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            cell(v, quote, &mut out);
        }
        out.push_str(eol);
        rows.push(row);
    }
    let want = if chrome {
        Dialect::Chrome
    } else {
        Dialect::Firefox
    };
    assert_eq!(detect(out.as_bytes()), Some(want));
    let got = import(out.as_bytes()).unwrap();
    check_import(&got);
    check_no_canary(&got);
    assert_eq!(got.items.len(), rows.len(), "{out:?}");
    for (item, [name, url, user, pw, note]) in got.items.iter().zip(&rows) {
        assert_eq!(value(item, FieldRole::Username), user);
        assert_eq!(value(item, FieldRole::Password), pw);
        assert_eq!(value(item, FieldRole::Uri), url.trim());
        if chrome {
            assert_eq!(item.notes.as_ref().map_or("", |n| n.as_str()), note);
            if !name.trim().is_empty() {
                assert_eq!(item.title, name.trim());
            }
        } else {
            assert!(item.notes.is_none());
        }
    }
}

fn file(data: &[u8]) {
    let dialect = detect(data);
    match import(data) {
        Ok(i) => {
            assert!(dialect.is_some());
            check_import(&i);
        }
        Err(e) => check_error(&e),
    }
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((b'G', rest)) => generated(rest),
        Some((b'M', rest)) => {
            let at = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
            let (spec, body) = rest.split_at(at);
            let Ok(spec) = std::str::from_utf8(spec) else {
                return;
            };
            let Ok(map) = ColumnMap::parse(spec) else {
                return;
            };
            match import_generic(body.get(1..).unwrap_or(&[]), &map) {
                Ok(i) => check_import(&i),
                Err(e) => check_error(&e),
            }
        }
        _ => file(data),
    }
});
