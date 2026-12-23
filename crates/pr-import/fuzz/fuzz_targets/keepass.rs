// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! KeePass 2.x XML. An input that starts with `G` is a script: the harness
//! writes a document of chosen groups, entries, history and escapes, and
//! the import must give exactly the current entries back. Any other input is
//! the file.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::{Cursor, known};
use pr_import::FieldRole;
use pr_import::keepass::import;
use pr_import_fuzz::{CANARY, check_error, check_import, check_no_canary};

/// Text without the characters XML 1.0 cannot carry.
fn xml_text(c: &mut Cursor<'_>) -> String {
    c.text()
        .chars()
        .filter(|&x| x >= ' ' && x != '\u{fffe}' && x != '\u{ffff}')
        .collect()
}

/// Writes `value` as XML text in one of the forms a writer may choose.
fn escape(value: &str, form: u8, out: &mut String) {
    let form = form % 4;
    if form == 3 && !value.contains("]]>") {
        // Known: the importer decodes entities inside CDATA.
        if !(value.contains('&') && known("keepass-cdata-entities")) {
            out.push_str(&format!("<![CDATA[{value}]]>"));
            return;
        }
    }
    for ch in value.chars() {
        match (ch, form) {
            ('&', 0) => out.push_str("&amp;"),
            ('<', 0) => out.push_str("&lt;"),
            ('>', 0) => out.push_str("&gt;"),
            ('"', 0) => out.push_str("&quot;"),
            ('\'', 0) => out.push_str("&apos;"),
            ('&' | '<' | '>', 2) => out.push_str(&format!("&#x{:X};", u32::from(ch))),
            ('&' | '<' | '>', _) => out.push_str(&format!("&#{};", u32::from(ch))),
            _ => out.push(ch),
        }
    }
}

fn string(key: &str, value: &str, form: u8, out: &mut String) {
    out.push_str(&format!("<String><Key>{key}</Key>"));
    if value.is_empty() && form % 2 == 1 {
        out.push_str("<Value/>");
    } else {
        out.push_str("<Value ProtectInMemory=\"True\">");
        escape(value, form, out);
        out.push_str("</Value>");
    }
    out.push_str("</String>\n");
}

fn entry(v: &[String; 5], form: u8, inner: &str, out: &mut String) {
    out.push_str("<Entry>\n");
    for (key, value) in ["Title", "UserName", "Password", "Notes", "PIN"]
        .iter()
        .zip(v)
    {
        string(key, value, form, out);
    }
    out.push_str(inner);
    out.push_str("</Entry>\n");
}

fn generated(data: &[u8]) {
    let mut c = Cursor(data);
    let mut body = String::new();
    let mut want = Vec::new();
    let mut open: Vec<String> = Vec::new();
    while !c.is_empty() && want.len() < 12 {
        match c.byte() % 4 {
            0 if open.len() < 20 => {
                let name = xml_text(&mut c).trim().to_owned();
                body.push_str("<Group><Name>");
                escape(&name, 0, &mut body);
                body.push_str("</Name>\n");
                open.push(name);
            }
            1 if !open.is_empty() => {
                open.pop();
                body.push_str("</Group>\n");
            }
            _ => {
                let form = c.byte();
                let mut v: [String; 5] = std::array::from_fn(|_| xml_text(&mut c));
                if form & 0x40 != 0 {
                    v[2].push_str(CANARY);
                }
                let mut inner = String::new();
                if form & 0x80 != 0 {
                    let old = std::array::from_fn(|i| format!("old {i}"));
                    inner.push_str("<History>");
                    entry(&old, 0, "", &mut inner);
                    inner.push_str("</History>");
                }
                entry(&v, form, &inner, &mut body);
                want.push((v, open.join("/")));
            }
        }
    }
    body.push_str(&"</Group>".repeat(open.len()));
    let doc = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeePassFile><Meta/><Root>\
         <Group><Name>Root</Name>{body}</Group></Root></KeePassFile>"
    );
    let got = import(doc.as_bytes()).unwrap();
    check_import(&got);
    check_no_canary(&got);
    assert_eq!(got.items.len(), want.len());
    for (item, ([title, user, pw, notes, pin], path)) in got.items.iter().zip(&want) {
        let field = |role| {
            let mut f = item.fields.iter().filter(|f| f.role == role);
            let v = f.next().map_or("", |f| f.value.as_str());
            assert!(f.next().is_none());
            v
        };
        let shown = if title.is_empty() { "Untitled" } else { title };
        assert_eq!(item.title, shown, "{doc}");
        assert_eq!(field(FieldRole::Username), user, "{doc}");
        assert_eq!(field(FieldRole::Password), pw, "{doc}");
        assert_eq!(field(FieldRole::Custom), pin, "{doc}");
        assert_eq!(
            item.notes.as_ref().map_or("", |n| n.as_str()),
            notes,
            "{doc}"
        );
        let tag = item.tags.first().map_or("", String::as_str);
        assert_eq!(tag, path, "{doc}");
    }
}

fuzz_target!(|data: &[u8]| {
    if let Some((b'G', rest)) = data.split_first() {
        generated(rest);
        return;
    }
    match import(data) {
        Ok(i) => check_import(&i),
        Err(e) => check_error(&e),
    }
});
