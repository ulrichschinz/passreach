// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The fake's stand-in for the encrypted PassReach export (PRX1).
//!
//! NOT ENCRYPTION. The items are written in a line format and scrambled
//! with a keystream derived from the password by SplitMix64, so that an
//! export and the safety export of "take over server state" can be read
//! back with the right password and fail with the wrong one. Anyone can
//! unscramble it; the real format comes with C-09 (ADR 0577).

use crate::fake::data::{FieldData, ItemData};
use crate::platform::splitmix64;
use crate::{FieldId, FieldKind, MatchMode, UriView};

const MAGIC: &[u8] = b"PRX1-FAKE-NOT-ENCRYPTED\n";
const CHECK: &str = "prx1-fake-ok";

fn keystream(password: &str, data: &mut [u8]) {
    let mut h = 0x7072_7831_u64;
    for b in password.bytes() {
        h = h.rotate_left(9) ^ u64::from(b);
        let _ = splitmix64(&mut h);
    }
    for chunk in data.chunks_mut(8) {
        let k = splitmix64(&mut h).to_le_bytes();
        for (d, k) in chunk.iter_mut().zip(k) {
            *d ^= k;
        }
    }
}

fn esc(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

fn unesc(v: &str) -> String {
    let mut out = String::new();
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn mode_name(m: MatchMode) -> &'static str {
    match m {
        MatchMode::Host => "host",
        MatchMode::Domain => "domain",
        MatchMode::Exact => "exact",
        MatchMode::Prefix => "prefix",
        MatchMode::Regex => "regex",
        MatchMode::Never => "never",
    }
}

fn mode_of(name: &str) -> MatchMode {
    match name {
        "domain" => MatchMode::Domain,
        "exact" => MatchMode::Exact,
        "prefix" => MatchMode::Prefix,
        "regex" => MatchMode::Regex,
        "never" => MatchMode::Never,
        _ => MatchMode::Host,
    }
}

/// Writes `items` scrambled with `password`.
pub(crate) fn seal(items: &[ItemData], password: &str) -> Vec<u8> {
    let mut text = format!("{CHECK}\n");
    for d in items {
        text.push_str(&format!(
            "I\t{}\t{}\t{}\t{}\t{}\n",
            esc(&d.template),
            esc(&d.name),
            esc(&d.notes),
            esc(&d.tags.join(",")),
            u8::from(d.favorite)
        ));
        for f in &d.fields {
            text.push_str(&format!(
                "F\t{}\t{}\t{}\t{}\n",
                esc(f.kind.name()),
                esc(&f.label),
                u8::from(f.sensitive),
                esc(&f.value)
            ));
        }
        for u in &d.uris {
            text.push_str(&format!(
                "U\t{}\t{}\n",
                mode_name(u.match_mode),
                esc(&u.uri)
            ));
        }
    }
    let mut body = text.into_bytes();
    keystream(password, &mut body);
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&body);
    out
}

/// Whether `bytes` look like this format.
pub(crate) fn is_prx(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Reads a file written by [`seal`]; `None` if the password is wrong or the
/// file is damaged. Field ids are new.
pub(crate) fn open(
    bytes: &[u8],
    password: &str,
    mut new_id: impl FnMut() -> FieldId,
) -> Option<Vec<ItemData>> {
    let mut body = bytes.strip_prefix(MAGIC)?.to_vec();
    keystream(password, &mut body);
    let text = String::from_utf8(body).ok()?;
    let mut lines = text.lines();
    if lines.next()? != CHECK {
        return None;
    }
    let mut items: Vec<ItemData> = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.as_slice() {
            ["I", template, name, notes, tags, favorite] => items.push(ItemData {
                template: unesc(template),
                name: unesc(name),
                notes: unesc(notes),
                tags: unesc(tags)
                    .split(',')
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned)
                    .collect(),
                favorite: *favorite == "1",
                ..ItemData::default()
            }),
            ["F", kind, label, sensitive, value] => items.last_mut()?.fields.push(FieldData {
                id: new_id(),
                kind: FieldKind::from_name(&unesc(kind)),
                label: unesc(label),
                section: None,
                sensitive: *sensitive == "1",
                value: unesc(value),
            }),
            ["U", mode, uri] => items.last_mut()?.uris.push(UriView {
                uri: unesc(uri),
                match_mode: mode_of(mode),
            }),
            _ => return None,
        }
    }
    Some(items)
}
