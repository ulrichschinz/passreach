// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The sample account holds exactly the published sample vault
//! (`tests/contract/sample-vault.json`, ADR 0579). The tests that name
//! sample items (`Mail`, `Shop`, …) rely on it, so a real client's fixture
//! must load this file into its sample account.

use std::collections::BTreeMap;

use pr_client::{AccessProof, Client, FieldValue, ItemView, ListFilter, ListView, SecretString};

use crate::{block_on, fixture, unlocked};

/// A JSON value (enough for the sample file).
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m.get(key).unwrap_or(&Json::Null),
            _ => &Json::Null,
        }
    }
    pub fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    pub fn bool(&self) -> bool {
        matches!(self, Json::Bool(true))
    }
    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("not an array: {other:?}"),
        }
    }
}

/// Parses JSON text (strict enough for files this crate writes).
pub fn parse(text: &str) -> Json {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0;
    let v = value(&chars, &mut pos);
    skip_ws(&chars, &mut pos);
    assert_eq!(pos, chars.len(), "trailing data");
    v
}

fn skip_ws(c: &[char], p: &mut usize) {
    while *p < c.len() && c[*p].is_whitespace() {
        *p += 1;
    }
}

fn value(c: &[char], p: &mut usize) -> Json {
    skip_ws(c, p);
    match c[*p] {
        '{' => {
            *p += 1;
            let mut m = BTreeMap::new();
            loop {
                skip_ws(c, p);
                if c[*p] == '}' {
                    *p += 1;
                    return Json::Obj(m);
                }
                let Json::Str(k) = value(c, p) else {
                    panic!("key")
                };
                skip_ws(c, p);
                assert_eq!(c[*p], ':');
                *p += 1;
                m.insert(k, value(c, p));
                skip_ws(c, p);
                if c[*p] == ',' {
                    *p += 1;
                }
            }
        }
        '[' => {
            *p += 1;
            let mut a = Vec::new();
            loop {
                skip_ws(c, p);
                if c[*p] == ']' {
                    *p += 1;
                    return Json::Arr(a);
                }
                a.push(value(c, p));
                skip_ws(c, p);
                if c[*p] == ',' {
                    *p += 1;
                }
            }
        }
        '"' => {
            *p += 1;
            let mut s = String::new();
            loop {
                let ch = c[*p];
                *p += 1;
                match ch {
                    '"' => return Json::Str(s),
                    '\\' => {
                        let e = c[*p];
                        *p += 1;
                        match e {
                            'n' => s.push('\n'),
                            't' => s.push('\t'),
                            'u' => {
                                let hex: String = c[*p..*p + 4].iter().collect();
                                *p += 4;
                                s.push(
                                    char::from_u32(u32::from_str_radix(&hex, 16).unwrap()).unwrap(),
                                );
                            }
                            other => s.push(other),
                        }
                    }
                    other => s.push(other),
                }
            }
        }
        't' => {
            *p += 4;
            Json::Bool(true)
        }
        'f' => {
            *p += 5;
            Json::Bool(false)
        }
        'n' => {
            *p += 4;
            Json::Null
        }
        _ => {
            let start = *p;
            while *p < c.len() && (c[*p].is_ascii_digit() || "-+.eE".contains(c[*p])) {
                *p += 1;
            }
            Json::Num(c[start..*p].iter().collect::<String>().parse().unwrap())
        }
    }
}

/// The published sample vault.
pub fn sample_json() -> Json {
    parse(include_str!("sample-vault.json"))
}

fn all_items(c: &dyn Client) -> Vec<ItemView> {
    let mut out = Vec::new();
    for view in [ListView::All, ListView::Archive, ListView::Trash] {
        for s in block_on(c.vault().list(ListFilter {
            view,
            ..ListFilter::default()
        }))
        .unwrap()
        {
            out.push(block_on(c.vault().get(s.id)).unwrap());
        }
    }
    out
}

fn mode_name(m: pr_client::MatchMode) -> &'static str {
    use pr_client::MatchMode as M;
    match m {
        M::Host => "host",
        M::Domain => "domain",
        M::Exact => "exact",
        M::Prefix => "prefix",
        M::Regex => "regex",
        M::Never => "never",
    }
}

#[test]
fn the_sample_account_holds_the_published_sample_vault() {
    let json = sample_json();
    let items = json.get("items").arr();
    let c = unlocked();
    let c = &*c;
    let have = all_items(c);
    assert_eq!(have.len(), items.len(), "same number of items");
    // Reveal needs "confirm again" for reprompt items.
    block_on(
        c.account()
            .confirm_access(AccessProof::Password(SecretString::from(
                fixture().password(),
            ))),
    )
    .unwrap();
    let mut names: Vec<&str> = items.iter().map(|i| i.get("name").str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), items.len(), "names are unique");
    for want in items {
        let name = want.get("name").str();
        let got = have
            .iter()
            .find(|v| v.summary.name == name)
            .unwrap_or_else(|| panic!("{name} missing"));
        let s = &got.summary;
        assert_eq!(s.template, want.get("template").str(), "{name}");
        assert_eq!(got.notes, want.get("notes").str(), "{name}");
        let tags: Vec<&str> = want.get("tags").arr().iter().map(Json::str).collect();
        assert_eq!(s.tags, tags, "{name}");
        assert_eq!(s.favorite, want.get("favorite").bool(), "{name}");
        assert_eq!(s.archived, want.get("archived").bool(), "{name}");
        assert_eq!(s.trashed_at.is_some(), want.get("trashed").bool(), "{name}");
        assert_eq!(s.reprompt, want.get("reprompt").bool(), "{name}");
        let uris: Vec<(String, String)> = got
            .uris
            .iter()
            .map(|u| (u.uri.clone(), mode_name(u.match_mode).to_owned()))
            .collect();
        let want_uris: Vec<(String, String)> = want
            .get("uris")
            .arr()
            .iter()
            .map(|u| {
                (
                    u.get("uri").str().to_owned(),
                    u.get("match").str().to_owned(),
                )
            })
            .collect();
        assert_eq!(uris, want_uris, "{name}");
        let apps: Vec<&str> = want
            .get("appLinks")
            .arr()
            .iter()
            .map(|a| a.get("package").str())
            .collect();
        assert_eq!(
            got.app_links
                .iter()
                .map(|a| a.package.as_str())
                .collect::<Vec<_>>(),
            apps,
            "{name}"
        );
        assert_eq!(
            got.attachments.len(),
            want.get("attachments").arr().len(),
            "{name}"
        );
        // Passkeys by relying party and user name (a real client's import
        // creates its own credentials, so their ids may differ).
        let want_passkeys: Vec<(&str, &str)> = want
            .get("passkeys")
            .arr()
            .iter()
            .map(|p| (p.get("rpId").str(), p.get("userName").str()))
            .collect();
        let got_passkeys: Vec<(&str, &str)> = got
            .passkeys
            .iter()
            .map(|p| (p.rp_id.as_str(), p.user_name.as_str()))
            .collect();
        assert_eq!(got_passkeys, want_passkeys, "{name}");
        let fields = want.get("fields").arr();
        assert_eq!(got.fields.len(), fields.len(), "{name}");
        for (f, w) in got.fields.iter().zip(fields) {
            assert_eq!(f.kind.name(), w.get("kind").str(), "{name}");
            assert_eq!(f.label, w.get("label").str(), "{name}");
            assert_eq!(f.sensitive, w.get("sensitive").bool(), "{name}");
            let section = match w.get("section") {
                Json::Str(s) => Some(s.clone()),
                _ => None,
            };
            assert_eq!(f.section, section, "{name}");
            match &f.value {
                FieldValue::Plain { value } => assert_eq!(value, w.get("value").str(), "{name}"),
                FieldValue::Hidden { handle } => {
                    if s.trashed_at.is_none() {
                        let v = block_on(c.vault().reveal(handle.clone())).unwrap();
                        assert_eq!(v.expose(), w.get("value").str(), "{name} {}", f.label);
                    }
                }
                FieldValue::Linked { target, broken } => {
                    let index = target
                        .as_ref()
                        .and_then(|t| got.fields.iter().position(|g| &g.field_id == t));
                    match w.get("linkedTo") {
                        Json::Num(n) => {
                            assert!(!broken);
                            assert_eq!(index.map(|i| i as f64), Some(*n), "{name}");
                        }
                        _ => assert!(broken, "{name}"),
                    }
                }
            }
        }
    }
    let settings = block_on(c.settings().get()).unwrap();
    let eq: Vec<Vec<String>> = json
        .get("equivalentDomains")
        .arr()
        .iter()
        .map(|g| g.arr().iter().map(|d| d.str().to_owned()).collect())
        .collect();
    assert_eq!(settings.equivalent_domains, eq);
}
