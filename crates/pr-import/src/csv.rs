// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! CSV imports: Bitwarden CSV, Chrome/Edge and Firefox password CSV, and a
//! generic CSV with a column mapping. The format is detected from the header
//! row; [`import_generic`] takes an explicit mapping.
//!
//! CSV is plaintext on disk: the caller should tell the user to delete the
//! file after the import. Values are held in [`Zeroizing`] buffers here.

use zeroize::Zeroizing;

use crate::{
    FieldRole, Import, ImportError, ImportReport, ImportedField, ImportedItem, ImportedKind,
};

/// Largest accepted CSV file (16 MiB): fail closed on absurd inputs.
const MAX_LEN: usize = 16 * 1024 * 1024;

/// Detected CSV dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// Bitwarden CSV export (`folder,favorite,type,name,notes,fields,...`).
    Bitwarden,
    /// Chrome / Edge / Brave password CSV (`name,url,username,password[,note]`).
    Chrome,
    /// Firefox password CSV (`url,username,password,httpRealm,...`).
    Firefox,
}

/// Which column holds what, for the generic import. Column names are
/// compared case-insensitively against the header row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnMap {
    /// Title column.
    pub title: Option<String>,
    /// Website URI column.
    pub url: Option<String>,
    /// User name column.
    pub username: Option<String>,
    /// Password column.
    pub password: Option<String>,
    /// Notes column.
    pub notes: Option<String>,
    /// TOTP column.
    pub totp: Option<String>,
    /// Folder / tag column.
    pub folder: Option<String>,
}

impl ColumnMap {
    /// Parses `title=Name,url=Website,...` (keys: title, url, username,
    /// password, notes, totp, folder).
    ///
    /// # Errors
    /// [`ImportError::Format`] for an unknown key or a missing `=`.
    pub fn parse(spec: &str) -> Result<Self, ImportError> {
        let mut m = Self::default();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| ImportError::Format(format!("mapping `{part}` has no `=`")))?;
            let v = Some(v.trim().to_owned());
            match k.trim() {
                "title" | "name" => m.title = v,
                "url" | "uri" => m.url = v,
                "username" | "user" => m.username = v,
                "password" => m.password = v,
                "notes" | "note" => m.notes = v,
                "totp" => m.totp = v,
                "folder" | "tag" => m.folder = v,
                other => {
                    return Err(ImportError::Format(format!(
                        "unknown mapping key `{other}`"
                    )));
                }
            }
        }
        Ok(m)
    }
}

type Row = Vec<Zeroizing<String>>;

/// The rows of a file, and what is doubtful about them.
#[derive(Debug, Default)]
struct Rows {
    rows: Vec<Row>,
    /// Rows with a quote where the format has none: their cells may be wrong.
    odd: Vec<usize>,
    /// Rows with two backslashes in a row in a quoted cell.
    doubled: Vec<usize>,
    /// `\"` and `\\` were read as an escaped quote and backslash.
    escaped: bool,
}

/// Reads the rows. A UTF-8 BOM is skipped. Empty lines are dropped.
///
/// The format is RFC 4180 (quoted fields, doubled quotes, CRLF or LF,
/// embedded newlines in quotes). Some programs, KeePass 1.x among them,
/// escape with backslashes instead. The two are told apart by the whole
/// file: if it breaks the rules of RFC 4180 and keeps those of the other
/// form, it is read as the other form (ADR 0826).
fn parse_rows(bytes: &[u8]) -> Result<Rows, ImportError> {
    if bytes.len() > MAX_LEN {
        return Err(ImportError::Format("CSV file larger than 16 MiB".into()));
    }
    let text =
        core::str::from_utf8(bytes).map_err(|_| ImportError::Format("CSV is not UTF-8".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let plain = scan(text, false);
    let keepass1 = plain.as_ref().is_ok_and(|r| {
        r.rows.first().is_some_and(|h| {
            h.iter().map(|c| c.as_str()).eq([
                "Account",
                "Login Name",
                "Password",
                "Web Site",
                "Comments",
            ])
        })
    });
    if (keepass1 || plain.as_ref().map_or(true, |r| !r.odd.is_empty()))
        && let Ok(r) = scan(text, true)
        && r.odd.is_empty()
        && (keepass1 || r.escaped)
    {
        return Ok(r);
    }
    plain
}

fn scan(text: &str, escaped: bool) -> Result<Rows, ImportError> {
    let mut out = Rows::default();
    let mut row: Row = Vec::new();
    let mut cell = Zeroizing::new(String::new());
    let mut quoted = false;
    // Right behind the closing quote of a cell.
    let mut closed = false;
    let mut chars = text.chars().peekable();
    let mut any = false;
    let mut odd = false;
    let mut doubled = false;
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                '"' => {
                    quoted = false;
                    closed = true;
                }
                '\\' if escaped => match chars.peek() {
                    Some(&n @ ('"' | '\\')) => {
                        chars.next();
                        cell.push(n);
                        out.escaped = true;
                    }
                    // Nothing says what this one means.
                    _ => {
                        cell.push(c);
                        odd = true;
                    }
                },
                _ => {
                    doubled |= c == '\\' && chars.peek() == Some(&'\\');
                    cell.push(c);
                }
            }
            continue;
        }
        match c {
            '"' if cell.is_empty() && !closed => {
                quoted = true;
                any = true;
            }
            ',' => {
                row.push(core::mem::replace(&mut cell, Zeroizing::new(String::new())));
                closed = false;
                any = true;
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                if any || !cell.is_empty() {
                    row.push(core::mem::replace(&mut cell, Zeroizing::new(String::new())));
                    out.push(core::mem::take(&mut row), odd, doubled);
                }
                (any, odd, doubled, closed) = (false, false, false, false);
            }
            _ => {
                odd |= closed || c == '"';
                cell.push(c);
            }
        }
    }
    if quoted {
        return Err(ImportError::Format("unterminated quoted CSV field".into()));
    }
    if any || !cell.is_empty() {
        row.push(cell);
        out.push(row, odd, doubled);
    }
    Ok(out)
}

impl Rows {
    fn push(&mut self, row: Row, odd: bool, doubled: bool) {
        if odd {
            self.odd.push(self.rows.len());
        }
        if doubled {
            self.doubled.push(self.rows.len());
        }
        self.rows.push(row);
    }

    /// Lines for the report. `known` is a format that never escapes with
    /// backslashes.
    fn doubts(&self, known: bool, report: &mut ImportReport) {
        if self.escaped {
            report.skipped.push(
                "the file escapes quotes with backslashes, as KeePass 1 does, and was read that way"
                    .to_owned(),
            );
        }
        for n in &self.odd {
            report.skipped.push(format!(
                "row {}: has a quote where the format allows none; its values may be wrong, please compare them with the source",
                n + 1
            ));
        }
        if known || self.escaped {
            return;
        }
        for n in &self.doubled {
            report.skipped.push(format!(
                "row {}: holds two backslashes in a row, which were taken over as two; if the program that wrote the file doubles them, please correct the value",
                n + 1
            ));
        }
    }
}

fn header_index(header: &[Zeroizing<String>], name: &str) -> Option<usize> {
    header
        .iter()
        .position(|h| h.trim().eq_ignore_ascii_case(name))
}

/// Detects the dialect from the header row.
#[must_use]
pub fn detect(bytes: &[u8]) -> Option<Dialect> {
    let rows = parse_rows(bytes).ok()?;
    let h = rows.rows.first()?;
    let has = |n: &str| header_index(h, n).is_some();
    if has("login_password") && has("type") && has("name") {
        Some(Dialect::Bitwarden)
    } else if has("httprealm") && has("password") {
        Some(Dialect::Firefox)
    } else if has("url") && has("username") && has("password") && has("name") {
        Some(Dialect::Chrome)
    } else {
        None
    }
}

/// Imports a CSV export whose dialect is detected from the header.
///
/// # Errors
/// [`ImportError::Format`] if the CSV is malformed or the dialect unknown
/// (use [`import_generic`] with a column mapping then).
pub fn import(bytes: &[u8]) -> Result<Import, ImportError> {
    let dialect = detect(bytes);
    let map = match dialect {
        Some(Dialect::Bitwarden) => return import_bitwarden(bytes),
        Some(Dialect::Chrome) => ColumnMap {
            title: Some("name".into()),
            url: Some("url".into()),
            username: Some("username".into()),
            password: Some("password".into()),
            // Older versions have no such column.
            notes: parse_rows(bytes)?
                .rows
                .first()
                .and_then(|h| header_index(h, "note"))
                .map(|_| "note".into()),
            ..ColumnMap::default()
        },
        Some(Dialect::Firefox) => ColumnMap {
            url: Some("url".into()),
            username: Some("username".into()),
            password: Some("password".into()),
            ..ColumnMap::default()
        },
        None => return Err(ImportError::Format(
            "unknown CSV layout; give a column mapping (--map title=...,username=...,password=...)"
                .into(),
        )),
    };
    import_mapped(bytes, &map, true)
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = host.rsplit('@').next().unwrap_or(host);
    host.to_owned()
}

fn field(name: &str, value: &str, secret: bool, role: FieldRole) -> ImportedField {
    ImportedField {
        name: name.to_owned(),
        value: Zeroizing::new(value.to_owned()),
        secret,
        role,
        uri_match: None,
    }
}

/// The name of column `i` for the report; one without a name counts only if
/// a row has something in it.
fn column_name(i: usize, name: &str, body: &[Row]) -> Option<String> {
    let name = name.trim();
    if !name.is_empty() {
        return Some(name.to_owned());
    }
    body.iter()
        .any(|r| r.get(i).is_some_and(|c| !c.trim().is_empty()))
        .then(|| format!("column {} (without a name)", i + 1))
}

/// Names the rows with more filled cells than the header has columns: a
/// broken export must not lose them quietly.
fn long_rows(
    header: &[Zeroizing<String>],
    body: &[Vec<Zeroizing<String>>],
    report: &mut ImportReport,
) {
    for (n, row) in body.iter().enumerate() {
        if row.iter().skip(header.len()).any(|c| !c.trim().is_empty()) {
            report.skipped.push(format!(
                "row {}: has more cells than the header; the extra ones are not imported",
                n + 2
            ));
        }
    }
}

/// Imports a CSV with an explicit column mapping. Columns of the header that
/// are not mapped are reported (by name only) and not imported.
///
/// # Errors
/// [`ImportError::Format`] if the CSV is malformed, a mapped column is
/// missing from the header, or nothing at all is mapped.
pub fn import_generic(bytes: &[u8], map: &ColumnMap) -> Result<Import, ImportError> {
    import_mapped(bytes, map, false)
}

fn import_mapped(bytes: &[u8], map: &ColumnMap, known: bool) -> Result<Import, ImportError> {
    let rows = parse_rows(bytes)?;
    let (header, body) = rows
        .rows
        .split_first()
        .ok_or_else(|| ImportError::Format("empty CSV".into()))?;
    let col = |n: &Option<String>| -> Result<Option<usize>, ImportError> {
        match n {
            None => Ok(None),
            Some(n) => header_index(header, n)
                .map(Some)
                .ok_or_else(|| ImportError::Format(format!("column `{n}` not in the header"))),
        }
    };
    let c_title = col(&map.title)?;
    let c_url = col(&map.url)?;
    let c_user = col(&map.username)?;
    let c_pw = col(&map.password)?;
    let c_notes = col(&map.notes)?;
    let c_totp = col(&map.totp)?;
    let c_folder = col(&map.folder)?;
    let used: Vec<usize> = [c_title, c_url, c_user, c_pw, c_notes, c_totp, c_folder]
        .into_iter()
        .flatten()
        .collect();
    if used.is_empty() {
        return Err(ImportError::Format(
            "the column mapping maps nothing".into(),
        ));
    }
    let mut report = ImportReport::default();
    let unmapped: Vec<String> = header
        .iter()
        .enumerate()
        .filter(|(i, _)| !used.contains(i))
        .filter_map(|(i, h)| column_name(i, h, body))
        .collect();
    if !unmapped.is_empty() {
        report
            .skipped
            .push(format!("columns not imported: {}", unmapped.join(", ")));
    }
    rows.doubts(known, &mut report);
    long_rows(header, body, &mut report);
    let mut items = Vec::new();
    for (n, row) in body.iter().enumerate() {
        let get =
            |c: Option<usize>| -> &str { c.and_then(|i| row.get(i)).map_or("", |s| s.as_str()) };
        let url = get(c_url).trim();
        let user = get(c_user);
        let pw = get(c_pw);
        let totp = get(c_totp);
        let notes = get(c_notes);
        let mut title = get(c_title).trim().to_owned();
        if title.is_empty() {
            host_of(url).trim().clone_into(&mut title);
        }
        // An address without a host, such as file:///x, names nothing.
        if title.is_empty() {
            title = format!("Imported {}", n + 1);
        }
        if url.is_empty() && user.is_empty() && pw.is_empty() && notes.is_empty() && totp.is_empty()
        {
            report
                .skipped
                .push(format!("row {}: empty, skipped", n + 2));
            continue;
        }
        let mut fields = Vec::new();
        if !user.is_empty() {
            fields.push(field("username", user, false, FieldRole::Username));
        }
        if !pw.is_empty() {
            fields.push(field("password", pw, true, FieldRole::Password));
        }
        if !totp.is_empty() {
            fields.push(field("totp", totp, true, FieldRole::Totp));
        }
        if !url.is_empty() {
            fields.push(field("uri", url, false, FieldRole::Uri));
        }
        let kind = if fields.is_empty() {
            ImportedKind::Note
        } else {
            ImportedKind::Login
        };
        let folder = get(c_folder).trim();
        items.push(ImportedItem {
            kind,
            title,
            fields,
            notes: (!notes.is_empty()).then(|| Zeroizing::new(notes.to_owned())),
            tags: if folder.is_empty() {
                Vec::new()
            } else {
                vec![folder.to_owned()]
            },
            favorite: false,
            reprompt: false,
        });
    }
    report.imported = items.len();
    Ok(Import { items, report })
}

/// Whether `s` starts like an address with a scheme (`https://`, ...).
fn has_scheme(s: &str) -> bool {
    s.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// Whether `s` starts with a host name (`example.com/x`, `localhost:80`).
fn has_host(s: &str) -> bool {
    let host = s.split(['/', '?', '#', ':']).next().unwrap_or_default();
    if host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    labels.len() > 1
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        })
        && labels.last().is_some_and(|l| {
            l.chars().count() > 1 && l.chars().all(|c| c.is_alphabetic()) || l.starts_with("xn--")
        })
}

/// The addresses of a `login_uri` cell. Bitwarden joins them with commas and
/// does not escape a comma inside one, so a comma separates only if a new
/// address (scheme or host name) follows. The second value is a line for the
/// report if that was a guess.
fn addresses(cell: &str) -> (Vec<String>, Option<&'static str>) {
    let mut out: Vec<String> = Vec::new();
    let mut note = None;
    for (n, part) in cell.split(',').enumerate() {
        let next = part.trim();
        let starts = next.is_empty() || has_scheme(next) || has_host(next);
        match out.last_mut() {
            Some(last) if !starts => {
                last.push(',');
                last.push_str(part.trim_end());
                note = Some(
                    "an address contains a comma and was kept as one address; please check it",
                );
            }
            _ if next.is_empty() => {
                // `a,,b` or a trailing comma: maybe part of the address.
                if n > 0 && !cell.trim().is_empty() {
                    note = Some(
                        "a comma at the end of an address was left out; please check its addresses",
                    );
                }
            }
            last => {
                // A comma in a path or query may be followed by a host name.
                let inside = last.is_some_and(|l| {
                    let rest = l.split_once("://").map_or(l.as_str(), |(_, r)| r);
                    rest.contains(['/', '?', '#'])
                });
                if inside && !has_scheme(next) {
                    note = Some(
                        "an address with a comma was split into two addresses; please check them",
                    );
                }
                out.push(next.to_owned());
            }
        }
    }
    (out, note)
}

/// Bitwarden CSV: `folder,favorite,type,name,notes,fields,reprompt,
/// login_uri,login_username,login_password,login_totp`. `login_uri` may hold
/// several URIs separated by commas (see [`addresses`]); `fields` holds `name: value` lines
/// (imported as custom fields marked secret: the CSV does not say which were
/// hidden, so all are treated as hidden to fail closed).
fn import_bitwarden(bytes: &[u8]) -> Result<Import, ImportError> {
    let rows = parse_rows(bytes)?;
    let (header, body) = rows
        .rows
        .split_first()
        .ok_or_else(|| ImportError::Format("empty CSV".into()))?;
    let ix = |n: &str| header_index(header, n);
    let mut report = ImportReport::default();
    const KNOWN: [&str; 12] = [
        "folder",
        "collections",
        "favorite",
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ];
    let unknown: Vec<String> = header
        .iter()
        .enumerate()
        .filter(|(_, h)| !KNOWN.iter().any(|k| k.eq_ignore_ascii_case(h.trim())))
        .filter_map(|(i, h)| column_name(i, h, body))
        .collect();
    if !unknown.is_empty() {
        report
            .skipped
            .push(format!("columns not imported: {}", unknown.join(", ")));
    }
    rows.doubts(true, &mut report);
    long_rows(header, body, &mut report);
    let mut items = Vec::new();
    for (n, row) in body.iter().enumerate() {
        let get =
            |name: &str| -> &str { ix(name).and_then(|i| row.get(i)).map_or("", |s| s.as_str()) };
        let title = get("name").trim().to_owned();
        let title = if title.is_empty() {
            format!("Imported {}", n + 1)
        } else {
            title
        };
        let kind = match get("type").trim() {
            "login" => ImportedKind::Login,
            "note" => ImportedKind::Note,
            other => {
                report.skipped.push(format!(
                    "{title}: item type `{other}` not supported in Bitwarden CSV"
                ));
                continue;
            }
        };
        let mut fields = Vec::new();
        let user = get("login_username");
        if !user.is_empty() {
            fields.push(field("username", user, false, FieldRole::Username));
        }
        let pw = get("login_password");
        if !pw.is_empty() {
            fields.push(field("password", pw, true, FieldRole::Password));
        }
        let totp = get("login_totp");
        if !totp.is_empty() {
            fields.push(field("totp", totp, true, FieldRole::Totp));
        }
        let (uris, note) = addresses(get("login_uri"));
        for uri in &uris {
            fields.push(field("uri", uri, false, FieldRole::Uri));
        }
        if let Some(note) = note {
            report.skipped.push(format!("{title}: {note}"));
        }
        for line in get("fields").lines().filter(|l| !l.trim().is_empty()) {
            match line.split_once(": ") {
                Some((k, v)) => fields.push(field(k.trim(), v, true, FieldRole::Custom)),
                None => report.skipped.push(format!(
                    "{title}: custom field line without `name: value` skipped"
                )),
            }
        }
        let notes = get("notes");
        // The export of an organisation has `collections` instead.
        let mut folder = get("folder").trim();
        if folder.is_empty() {
            folder = get("collections").trim();
        }
        items.push(ImportedItem {
            kind,
            title,
            fields,
            notes: (!notes.is_empty()).then(|| Zeroizing::new(notes.to_owned())),
            tags: if folder.is_empty() {
                Vec::new()
            } else {
                vec![folder.to_owned()]
            },
            favorite: get("favorite").trim() == "1",
            reprompt: get("reprompt").trim() == "1",
        });
    }
    report.imported = items.len();
    Ok(Import { items, report })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(i: &ImportedItem, role: FieldRole) -> Option<&str> {
        i.fields
            .iter()
            .find(|f| f.role == role)
            .map(|f| f.value.as_str())
    }

    #[test]
    fn rfc4180_quotes_and_newlines() {
        let rows =
            parse_rows(b"a,b,c\r\n\"x,1\",\"he said \"\"hi\"\"\",\"l1\nl2\"\n\n,,\n").unwrap();
        assert!(rows.odd.is_empty() && !rows.escaped);
        let rows = rows.rows;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1][0].as_str(), "x,1");
        assert_eq!(rows[1][1].as_str(), "he said \"hi\"");
        assert_eq!(rows[1][2].as_str(), "l1\nl2");
        assert_eq!(rows[2].len(), 3);
        assert!(parse_rows(b"a,\"b\n").is_err());
        assert!(parse_rows(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn chrome() {
        let csv = b"\xef\xbb\xbfname,url,username,password,note\nShop,https://shop.example/login,ann,s3cret,hi\n,https://x.example,bob,pw,\n";
        assert_eq!(detect(csv), Some(Dialect::Chrome));
        let r = import(csv).unwrap();
        assert_eq!(r.items.len(), 2);
        let a = &r.items[0];
        assert_eq!(a.title, "Shop");
        assert_eq!(f(a, FieldRole::Username), Some("ann"));
        assert_eq!(f(a, FieldRole::Password), Some("s3cret"));
        assert!(
            a.fields
                .iter()
                .find(|x| x.role == FieldRole::Password)
                .unwrap()
                .secret
        );
        assert_eq!(f(a, FieldRole::Uri), Some("https://shop.example/login"));
        assert_eq!(a.notes.as_deref().map(String::as_str), Some("hi"));
        assert_eq!(r.items[1].title, "x.example");
    }

    #[test]
    fn firefox() {
        let csv = b"\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\"https://ff.example\",\"carl\",\"pw\",,\"https://ff.example\",\"{1}\",\"1\",\"1\",\"1\"\n";
        assert_eq!(detect(csv), Some(Dialect::Firefox));
        let r = import(csv).unwrap();
        assert_eq!(r.items[0].title, "ff.example");
        assert_eq!(f(&r.items[0], FieldRole::Username), Some("carl"));
        assert!(r.report.skipped[0].contains("httpRealm"));
        assert!(!r.report.skipped.iter().any(|l| l.contains("pw")));
    }

    #[test]
    fn bitwarden_csv() {
        let csv = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nBank,1,login,My Bank,n1,\"pin: 1234\",1,\"https://a.example,https://b.example\",u,p,otpauth://totp/x?secret=AAAA\n,,note,Memo,text,,,,,,\n,,card,Visa,,,,,,,\n";
        assert_eq!(detect(csv), Some(Dialect::Bitwarden));
        let r = import(csv).unwrap();
        assert_eq!(r.items.len(), 2);
        let b = &r.items[0];
        assert!(b.favorite && b.reprompt);
        assert_eq!(b.tags, vec!["Bank".to_owned()]);
        assert_eq!(
            b.fields.iter().filter(|x| x.role == FieldRole::Uri).count(),
            2
        );
        let pin = b.fields.iter().find(|x| x.name == "pin").unwrap();
        assert!(pin.secret && pin.role == FieldRole::Custom);
        assert_eq!(f(b, FieldRole::Totp), Some("otpauth://totp/x?secret=AAAA"));
        assert_eq!(r.items[1].kind, ImportedKind::Note);
        assert!(r.report.skipped[0].contains("Visa"));
    }

    #[test]
    fn a_comma_in_an_address_is_kept_or_named() {
        let uris = |cell: &str| {
            let csv = format!(
                "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Shop,,,,\"{cell}\",u,p,\n"
            );
            let r = import(csv.as_bytes()).unwrap();
            let uris: Vec<String> = r.items[0]
                .fields
                .iter()
                .filter(|f| f.role == FieldRole::Uri)
                .map(|f| f.value.to_string())
                .collect();
            (uris, r.report.skipped)
        };
        for (cell, want, line) in [
            (
                "https://a.test/x?a=1,2",
                &["https://a.test/x?a=1,2"][..],
                Some("kept as one"),
            ),
            (
                "https://a.test/x?a=1,2,https://b.test",
                &["https://a.test/x?a=1,2", "https://b.test"],
                Some("kept as one"),
            ),
            (
                "https://a.test/x, androidapp://b.app",
                &["https://a.test/x", "androidapp://b.app"],
                None,
            ),
            (
                "a.test,localhost:81,192.0.2.1",
                &["a.test", "localhost:81", "192.0.2.1"],
                None,
            ),
            (
                "https://a.test/x?h=1,b.test",
                &["https://a.test/x?h=1", "b.test"],
                Some("was split"),
            ),
            ("https://a.test/x,", &["https://a.test/x"], Some("left out")),
            ("", &[], None),
        ] {
            let (got, report) = uris(cell);
            assert_eq!(got, want, "{cell}");
            assert_eq!(report.len(), usize::from(line.is_some()), "{report:?}");
            if let Some(line) = line {
                assert!(report[0].starts_with("Shop: ") && report[0].contains(line));
                assert!(!report[0].contains("a.test"), "{report:?}");
            }
        }
    }

    #[test]
    fn generic_mapping() {
        let csv = b"Site,Login,Secret,Group,Extra\nhttps://g.example,gina,pw,Work,zzz\n";
        assert!(detect(csv).is_none());
        assert!(import(csv).is_err());
        let map = ColumnMap::parse("url=Site,username=login,password=Secret,folder=Group").unwrap();
        let r = import_generic(csv, &map).unwrap();
        assert_eq!(r.items[0].tags, vec!["Work".to_owned()]);
        assert_eq!(f(&r.items[0], FieldRole::Password), Some("pw"));
        assert!(r.report.skipped[0].contains("Extra"));
        assert!(ColumnMap::parse("bogus=x").is_err());
        assert!(import_generic(csv, &ColumnMap::parse("password=Nope").unwrap()).is_err());
        assert!(import_generic(csv, &ColumnMap::default()).is_err());
    }
}
