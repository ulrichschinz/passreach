// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! KeePass 2.x XML export (File > Export > KeePass XML (2.x)). The export
//! is plaintext: values marked `ProtectInMemory="True"` arrive in clear.
//! Groups become tags (path `A/B`), entries become logins or notes, history
//! entries and the recycle bin are skipped, binaries are reported.
//!
//! The parser is a small tag scanner for exactly this document shape (no
//! DTD, no external entities, no namespaces), so there is nothing to expand.

use zeroize::Zeroizing;

use crate::bitwarden_items::printable;
use crate::{
    FieldRole, Import, ImportError, ImportReport, ImportedField, ImportedItem, ImportedKind,
};

const MAX_LEN: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Debug)]
enum Tok<'a> {
    Open {
        name: &'a str,
        attrs: &'a str,
        empty: bool,
    },
    Close(&'a str),
    Text(&'a str),
    /// The content of a CDATA section: taken as it is, entities included.
    Cdata(&'a str),
}

fn tokens(s: &str) -> Result<Vec<Tok<'_>>, ImportError> {
    let bad = |m: &str| ImportError::Format(format!("KeePass XML: {m}"));
    let mut out = Vec::new();
    let mut i = 0;
    let b = s.as_bytes();
    while i < b.len() {
        if b[i] == b'<' {
            let rest = &s[i..];
            if rest.starts_with("<?") {
                i += rest.find("?>").ok_or_else(|| bad("unterminated <?"))? + 2;
            } else if rest.starts_with("<!--") {
                i += rest
                    .find("-->")
                    .ok_or_else(|| bad("unterminated comment"))?
                    + 3;
            } else if rest.starts_with("<![CDATA[") {
                let end = rest.find("]]>").ok_or_else(|| bad("unterminated CDATA"))?;
                out.push(Tok::Cdata(&rest[9..end]));
                i += end + 3;
            } else if rest.starts_with("<!") {
                return Err(bad("DOCTYPE not accepted"));
            } else {
                let end = rest.find('>').ok_or_else(|| bad("unterminated tag"))?;
                let inner = &rest[1..end];
                i += end + 1;
                if let Some(name) = inner.strip_prefix('/') {
                    out.push(Tok::Close(name.trim()));
                } else {
                    let (inner, empty) = match inner.strip_suffix('/') {
                        Some(x) => (x, true),
                        None => (inner, false),
                    };
                    let (name, attrs) =
                        inner.split_once(char::is_whitespace).unwrap_or((inner, ""));
                    out.push(Tok::Open { name, attrs, empty });
                }
            }
        } else {
            let end = s[i..].find('<').map_or(s.len(), |e| i + e);
            out.push(Tok::Text(&s[i..end]));
            i = end;
        }
    }
    Ok(out)
}

fn unescape(t: &str, out: &mut String) -> Result<(), ImportError> {
    let mut rest = t;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let end = rest
            .find(';')
            .ok_or_else(|| ImportError::Format("KeePass XML: bad entity".into()))?;
        let ent = &rest[1..end];
        let ch = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let (digits, radix) = match ent.strip_prefix("#x").or(ent.strip_prefix("#X")) {
                    Some(h) => (h, 16),
                    None => (ent.strip_prefix('#').unwrap_or(""), 10),
                };
                // The text may be part of a password, so the error does not
                // show it; from_str_radix would also take a sign.
                Some(digits)
                    .filter(|d| d.chars().all(|c| c.is_digit(radix)))
                    .and_then(|d| u32::from_str_radix(d, radix).ok())
                    .and_then(char::from_u32)
                    .ok_or_else(|| ImportError::Format("KeePass XML: unknown entity".into()))?
            }
        };
        out.push(ch);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(())
}

#[derive(Default)]
struct Entry {
    strings: Vec<(String, Zeroizing<String>, bool)>,
    binaries: usize,
    versions: usize,
    expires: bool,
    tags: String,
    /// Lines about elements that are not taken over.
    lost: Vec<String>,
}

/// A group while its element is open.
#[derive(Default)]
struct Group {
    name: String,
    uuid: String,
    lost: Vec<String>,
}

/// Settings of an entry or group that the closing line of the report covers
/// for the whole file (paths below the element).
fn is_setting(path: &str) -> bool {
    path.starts_with("Times/")
        || matches!(
            path,
            "UUID"
                | "IconID"
                | "CustomIconUUID"
                | "ForegroundColor"
                | "BackgroundColor"
                | "QualityCheck"
                | "PreviousParentGroup"
                | "AutoType/Enabled"
                | "AutoType/DataTransferObfuscation"
                | "IsExpanded"
                | "EnableAutoType"
                | "EnableSearching"
                | "LastTopVisibleEntry"
        )
}

/// A line for a filled element nothing else reads, or `None` if another line
/// covers it. Of plugin data the key is a name; of everything else only the
/// element is named, never its text.
fn leftover(path: &str, text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || is_setting(path) {
        return None;
    }
    match path {
        "CustomData/Item/Key" => Some(format!(
            "plugin data \"{}\" is not imported",
            printable(text)
        )),
        // Counted as an attachment.
        "Binary/Key" | "Binary/Value" => None,
        // Named by the key.
        "CustomData/Item/Value" | "CustomData/Item/LastModificationTime" => None,
        _ => Some(format!("\"{}\" is not imported", printable(path))),
    }
}

fn push_once(lines: &mut Vec<String>, line: String) {
    if !lines.contains(&line) {
        lines.push(line);
    }
}

impl Entry {
    fn title(&self) -> Option<&str> {
        self.strings
            .iter()
            .find(|(k, v, _)| k == "Title" && !v.trim().is_empty())
            .map(|(_, v, _)| v.as_str())
    }
}

/// Imports a KeePass 2.x XML export.
///
/// # Errors
/// [`ImportError::Format`] for anything that is not a well-formed KeePass
/// XML export (including a DOCTYPE, which is refused).
#[allow(
    clippy::too_many_lines,
    reason = "one event loop over the token stream"
)]
pub fn import(bytes: &[u8]) -> Result<Import, ImportError> {
    if bytes.len() > MAX_LEN {
        return Err(ImportError::Format("KeePass XML larger than 64 MiB".into()));
    }
    let s = core::str::from_utf8(bytes)
        .map_err(|_| ImportError::Format("KeePass XML is not UTF-8".into()))?;
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    let toks = tokens(s)?;
    if !toks.iter().any(|t| {
        matches!(
            t,
            Tok::Open {
                name: "KeePassFile",
                ..
            }
        )
    }) {
        return Err(ImportError::Format(
            "not a KeePass XML export (no <KeePassFile>)".into(),
        ));
    }
    let mut stack: Vec<&str> = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    let mut recycle_uuid = String::new();
    let mut entry: Option<Entry> = None;
    let mut key = String::new();
    let mut val = Zeroizing::new(String::new());
    let mut protected = false;
    let mut items = Vec::new();
    let mut report = ImportReport::default();
    let mut text = Zeroizing::new(String::new());
    for t in &toks {
        match t {
            Tok::Open { name, attrs, empty } => {
                text.clear();
                if *name == "Group" && !*empty {
                    groups.push(Group::default());
                }
                let in_history = stack.contains(&"History");
                if let (true, Some(e)) = (*name == "Entry" && in_history, entry.as_mut()) {
                    e.versions += 1;
                }
                if *name == "Entry" && !*empty && !in_history {
                    entry = Some(Entry::default());
                }
                if *name == "Value" && stack.last() == Some(&"String") {
                    protected = attrs.contains("ProtectInMemory=\"True\"")
                        || attrs.contains("Protected=\"True\"");
                    val.clear();
                }
                if let (true, Some(e)) = (
                    *name == "Binary" && stack.last() == Some(&"Entry") && !in_history,
                    entry.as_mut(),
                ) {
                    e.binaries += 1;
                }
                if !*empty {
                    stack.push(name);
                    if stack.len() > MAX_DEPTH {
                        return Err(ImportError::Format("KeePass XML nested too deep".into()));
                    }
                } else if *name == "Value" && stack.last() == Some(&"String") {
                    val.clear();
                }
            }
            Tok::Text(x) => {
                if !stack.contains(&"History") {
                    unescape(x, &mut text)?;
                }
            }
            Tok::Cdata(x) => {
                if !stack.contains(&"History") {
                    text.push_str(x);
                }
            }
            Tok::Close(name) => {
                let top = stack.pop();
                if top != Some(name) {
                    return Err(ImportError::Format(format!(
                        "KeePass XML: </{name}> does not close <{}>",
                        top.unwrap_or("")
                    )));
                }
                let parent = stack.last().copied();
                let in_history = stack.contains(&"History");
                match (*name, parent) {
                    ("RecycleBinUUID", Some("Meta")) => recycle_uuid = text.trim().to_owned(),
                    ("Name", Some("Group")) => {
                        if let Some(g) = groups.last_mut() {
                            g.name = text.trim().to_owned();
                        }
                    }
                    ("UUID", Some("Group")) => {
                        if let Some(g) = groups.last_mut() {
                            g.uuid = text.trim().to_owned();
                        }
                    }
                    ("Key", Some("String")) => key = text.to_string(),
                    ("Value", Some("String")) => {
                        val.clear();
                        val.push_str(&text);
                    }
                    ("String", Some("Entry")) if !in_history => {
                        if let Some(e) = entry.as_mut() {
                            e.strings.push((
                                core::mem::take(&mut key),
                                core::mem::replace(&mut val, Zeroizing::new(String::new())),
                                protected,
                            ));
                        }
                        protected = false;
                    }
                    ("Expires", Some("Times")) if !in_history => {
                        if let Some(e) = entry.as_mut() {
                            e.expires = text.trim().eq_ignore_ascii_case("true");
                        }
                    }
                    ("Tags", Some("Entry")) if !in_history => {
                        if let Some(e) = entry.as_mut() {
                            e.tags = text.trim().to_owned();
                        }
                    }
                    ("Entry", _) if !in_history => {
                        if let Some(e) = entry.take() {
                            let in_bin = !recycle_uuid.is_empty()
                                && recycle_uuid != "AAAAAAAAAAAAAAAAAAAAAA=="
                                && groups.iter().any(|g| g.uuid == recycle_uuid);
                            let path: Vec<&str> =
                                groups.iter().skip(1).map(|g| g.name.as_str()).collect();
                            if in_bin {
                                let title = e.title().unwrap_or("an entry").to_owned();
                                report
                                    .skipped
                                    .push(format!("{title}: is in the recycle bin; skipped"));
                            } else {
                                items.push(to_item(e, &path, &mut report));
                            }
                        }
                    }
                    ("Group", _) => {
                        if let Some(g) = groups.pop() {
                            let lines = g.lost.iter().map(|l| format!("group {}: {l}", g.name));
                            report.skipped.extend(lines);
                        }
                    }
                    _ if !in_history => {
                        let owner = stack
                            .iter()
                            .rposition(|n| matches!(*n, "Entry" | "Group" | "Meta"));
                        if let Some(at) = owner {
                            let mut path = stack[at + 1..].join("/");
                            if !path.is_empty() {
                                path.push('/');
                            }
                            path.push_str(name);
                            match stack[at] {
                                "Entry" => {
                                    if let (Some(e), Some(l)) =
                                        (entry.as_mut(), leftover(&path, &text))
                                    {
                                        push_once(&mut e.lost, l);
                                    }
                                }
                                "Group" => {
                                    if let (Some(g), Some(l)) =
                                        (groups.last_mut(), leftover(&path, &text))
                                    {
                                        push_once(&mut g.lost, l);
                                    }
                                }
                                // Of the database itself only what a user
                                // or a plugin wrote; the rest are settings.
                                _ if matches!(
                                    path.as_str(),
                                    "DatabaseName"
                                        | "DatabaseDescription"
                                        | "DefaultUserName"
                                        | "CustomData/Item/Key"
                                ) =>
                                {
                                    if let Some(l) = leftover(&path, &text) {
                                        report.skipped.push(format!("database: {l}"));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
                text.clear();
            }
        }
    }
    if !stack.is_empty() {
        return Err(ImportError::Format("KeePass XML: unclosed elements".into()));
    }
    if !items.is_empty() {
        report.skipped.push(
            "times, icons, colours and the display, search and auto-type switches of KeePass are not imported".into(),
        );
    }
    report.imported = items.len();
    Ok(Import { items, report })
}

fn to_item(e: Entry, path: &[&str], report: &mut ImportReport) -> ImportedItem {
    let mut title = String::new();
    let mut notes = None;
    let mut fields = Vec::new();
    for (k, v, protected) in e.strings {
        let builtin = matches!(
            k.as_str(),
            "Title" | "Notes" | "UserName" | "Password" | "URL"
        );
        if v.is_empty() && (builtin || k.is_empty()) {
            continue;
        }
        let (name, secret, role) = match k.as_str() {
            "Title" => {
                title = v.to_string();
                continue;
            }
            "Notes" => {
                notes = Some(v);
                continue;
            }
            "UserName" => ("username", false, FieldRole::Username),
            "Password" => ("password", true, FieldRole::Password),
            "URL" => ("uri", false, FieldRole::Uri),
            "otp" | "TimeOtp-Secret-Base32" => ("totp", true, FieldRole::Totp),
            other => (other, protected, FieldRole::Custom),
        };
        fields.push(ImportedField {
            name: name.to_owned(),
            value: v,
            secret,
            role,
            uri_match: None,
        });
    }
    if title.trim().is_empty() {
        title = "Untitled".into();
    }
    if e.binaries > 0 {
        report.skipped.push(format!(
            "{title}: {} attachment(s) not imported",
            e.binaries
        ));
    }
    if e.versions > 0 {
        report.skipped.push(format!(
            "{title}: {} older version(s) of the entry not imported",
            e.versions
        ));
    }
    if e.expires {
        report
            .skipped
            .push(format!("{title}: its expiry date is not imported"));
    }
    report
        .skipped
        .extend(e.lost.iter().map(|l| format!("{title}: {l}")));
    let mut tags = Vec::new();
    if !path.is_empty() {
        tags.push(path.join("/"));
    }
    tags.extend(
        e.tags
            .split([',', ';'])
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned),
    );
    let kind = if fields.iter().any(|f| f.role != FieldRole::Custom) {
        ImportedKind::Login
    } else {
        ImportedKind::Note
    };
    ImportedItem {
        kind,
        title,
        fields,
        notes,
        tags,
        favorite: false,
        reprompt: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta><Generator>KeePass</Generator><RecycleBinUUID>BIN=</RecycleBinUUID></Meta>
  <Root>
    <Group>
      <UUID>ROOT=</UUID><Name>Database</Name>
      <Entry>
        <UUID>E1=</UUID><Times><Expires>True</Expires></Times><Tags>web; shop</Tags>
        <String><Key>Title</Key><Value>Mail &amp; Co</Value></String>
        <String><Key>UserName</Key><Value>dora</Value></String>
        <String><Key>Password</Key><Value ProtectInMemory="True">p&lt;w&#33;</Value></String>
        <String><Key>URL</Key><Value>https://mail.example</Value></String>
        <String><Key>Notes</Key><Value>line1
line2</Value></String>
        <String><Key>PIN</Key><Value ProtectInMemory="True">9999</Value></String>
        <String><Key>Empty</Key><Value /></String>
        <Binary><Key>a.txt</Key><Value Ref="0" /></Binary>
        <History>
          <Entry><String><Key>Password</Key><Value ProtectInMemory="True">OLDPW</Value></String></Entry>
        </History>
      </Entry>
      <Group>
        <UUID>SUB=</UUID><Name>Work</Name>
        <Entry>
          <String><Key>Title</Key><Value>Memo</Value></String>
          <String><Key>Notes</Key><Value><![CDATA[a <b> c]]></Value></String>
        </Entry>
      </Group>
      <Group>
        <UUID>BIN=</UUID><Name>Recycle Bin</Name>
        <Entry><String><Key>Title</Key><Value>Gone</Value></String></Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#;

    #[test]
    fn sample_export() {
        let r = import(SAMPLE.as_bytes()).unwrap();
        assert_eq!(r.items.len(), 2, "{:?}", r.report);
        let a = &r.items[0];
        assert_eq!(a.title, "Mail & Co");
        assert_eq!(a.kind, ImportedKind::Login);
        let pw = a
            .fields
            .iter()
            .find(|f| f.role == FieldRole::Password)
            .unwrap();
        assert_eq!(pw.value.as_str(), "p<w!");
        assert!(pw.secret);
        let pin = a.fields.iter().find(|f| f.name == "PIN").unwrap();
        assert!(pin.secret && pin.role == FieldRole::Custom);
        assert!(
            a.fields
                .iter()
                .any(|f| f.name == "Empty" && f.value.is_empty())
        );
        assert_eq!(a.notes.as_deref().map(String::as_str), Some("line1\nline2"));
        assert_eq!(a.tags, vec!["web".to_owned(), "shop".to_owned()]);
        let m = &r.items[1];
        assert_eq!(m.kind, ImportedKind::Note);
        assert_eq!(m.tags, vec!["Work".to_owned()]);
        assert_eq!(m.notes.as_deref().map(String::as_str), Some("a <b> c"));
        let rep = r.report.skipped.join("\n");
        assert!(
            rep.contains("attachment")
                && rep.contains("Gone: is in the recycle bin")
                && rep.contains("Mail & Co: 1 older version")
                && rep.contains("expiry date")
                && rep.contains("icons"),
            "{rep}"
        );
        assert!(!rep.contains("OLDPW") && !rep.contains("p<w"));
    }

    fn one(entry: &str) -> ImportedItem {
        let file = format!("<KeePassFile><Root><Entry>{entry}</Entry></Root></KeePassFile>");
        import(file.as_bytes()).unwrap().items.remove(0)
    }

    /// Fuzz finding keepass-cdata-entities: CDATA is taken as it is.
    #[test]
    fn cdata_is_not_unescaped() {
        for value in ["&amp;", "a & b", "&", "p&lt;w;", "&#65;"] {
            let it = one(&format!(
                "<String><Key>Password</Key><Value>x&amp;<![CDATA[{value}]]></Value></String>"
            ));
            assert_eq!(it.fields[0].value.as_str(), format!("x&{value}"));
        }
    }

    /// Fuzz finding import-blank-title: the vault refuses a blank name.
    #[test]
    fn a_blank_title_becomes_a_name() {
        let it = one("<String><Key>Title</Key><Value> </Value></String>");
        assert_eq!(it.title, "Untitled");
    }

    #[test]
    fn rejects_malformed() {
        assert!(import(b"<x></x>").is_err());
        assert!(import(b"<!DOCTYPE x [<!ENTITY a \"b\">]><KeePassFile></KeePassFile>").is_err());
        assert!(import(b"<KeePassFile><Root></KeePassFile>").is_err());
        assert!(import(b"<KeePassFile><Root>&#+65;</Root></KeePassFile>").is_err());
        // The message shows nothing of the text, which may be a password.
        let e = import(b"<KeePassFile><Root>&bogus;</Root></KeePassFile>").unwrap_err();
        assert!(!e.to_string().contains("bogus"), "{e}");
        assert!(import(b"<KeePassFile><Root>").is_err());
    }
}
