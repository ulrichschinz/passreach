// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Search of the real client (C-13): several terms (all must match),
//! prefix and substring matches, one typo tolerated from five characters,
//! ranking name > address > user name > rest, and filters in the query:
//! `#tag` (with sub-tags), `type:<template>`, `is:fav`, `is:totp`,
//! `is:passkey`. Sensitive values are never indexed (ADR 0574); the
//! documents live only in memory for the duration of one query.

/// What one item offers to the search, already lower-cased.
#[derive(Debug, Default, Clone)]
pub struct SearchDoc {
    /// The name.
    pub name: String,
    /// Web addresses.
    pub addresses: Vec<String>,
    /// User names and e-mail addresses.
    pub usernames: Vec<String>,
    /// All other non-sensitive text: notes, labels, field values.
    pub rest: Vec<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Template id.
    pub template: String,
    /// Favourite.
    pub favorite: bool,
    /// Has a TOTP field.
    pub has_totp: bool,
    /// Has a passkey.
    pub has_passkey: bool,
}

/// Score of `doc` for `query`; `None` if it does not match. An empty
/// query (or one made only of filters) matches with score 0.
#[must_use]
pub fn score(doc: &SearchDoc, query: &str) -> Option<u32> {
    let mut total = 0u32;
    for raw in query.split_whitespace() {
        let term = raw.to_lowercase();
        if let Some(tag) = term.strip_prefix('#') {
            let prefix = format!("{tag}/");
            if !doc.tags.iter().any(|t| *t == tag || t.starts_with(&prefix)) {
                return None;
            }
            continue;
        }
        if let Some(t) = term.strip_prefix("type:") {
            if doc.template != t {
                return None;
            }
            continue;
        }
        if let Some(flag) = term.strip_prefix("is:") {
            let ok = match flag {
                "fav" | "favorite" | "favourite" => doc.favorite,
                "totp" | "otp" => doc.has_totp,
                "passkey" => doc.has_passkey,
                _ => return None,
            };
            if !ok {
                return None;
            }
            continue;
        }
        total += term_score(doc, &term)?;
    }
    Some(total)
}

fn term_score(doc: &SearchDoc, term: &str) -> Option<u32> {
    let groups: [(&[String], u32); 3] =
        [(&doc.addresses, 60), (&doc.usernames, 40), (&doc.rest, 20)];
    let name = std::slice::from_ref(&doc.name);
    if let Some(s) = exact(name, term, 100) {
        return Some(s);
    }
    for (texts, w) in groups {
        if let Some(s) = exact(texts, term, w) {
            return Some(s);
        }
    }
    if term.chars().count() >= 5 {
        for (texts, w) in std::iter::once((name, 100)).chain(groups) {
            if texts.iter().any(|t| words(t).any(|word| near(term, word))) {
                return Some(w / 2);
            }
        }
    }
    None
}

/// Exact substring match; a word prefix earns a bonus.
fn exact(texts: &[String], term: &str, weight: u32) -> Option<u32> {
    let mut best = None;
    for t in texts {
        if t.contains(term) {
            let bonus = if words(t).any(|w| w.starts_with(term)) {
                10
            } else {
                0
            };
            best = best.max(Some(weight + bonus));
        }
    }
    best
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
}

/// Whether `word` or a prefix of it is within one edit of `term`.
fn near(term: &str, word: &str) -> bool {
    let t: Vec<char> = term.chars().collect();
    let w: Vec<char> = word.chars().collect();
    [t.len().saturating_sub(1), t.len(), t.len() + 1]
        .into_iter()
        .filter(|&n| n > 0 && n <= w.len())
        .any(|n| within_one_edit(&t, &w[..n]))
}

fn within_one_edit(a: &[char], b: &[char]) -> bool {
    match a.len().abs_diff(b.len()) {
        0 => a.iter().zip(b).filter(|(x, y)| x != y).count() <= 1 || transposed(a, b),
        1 => {
            let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
            let i = short.iter().zip(long).take_while(|(x, y)| x == y).count();
            short[i..] == long[i + 1..]
        }
        _ => false,
    }
}

fn transposed(a: &[char], b: &[char]) -> bool {
    let diffs: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    matches!(diffs.as_slice(), [i, j] if *j == i + 1 && a[*i] == b[*j] && a[*j] == b[*i])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(name: &str) -> SearchDoc {
        SearchDoc {
            name: name.to_lowercase(),
            addresses: vec!["https://mail.example.org/login".into()],
            usernames: vec!["alice@example.org".into()],
            rest: vec!["recovery codes in the safe".into()],
            tags: vec!["work/it".into()],
            template: "login".into(),
            favorite: true,
            ..SearchDoc::default()
        }
    }

    #[test]
    fn ranking_name_over_address_over_user_over_rest() {
        let d = doc("Mailbox");
        let name = score(&d, "mailbox").unwrap();
        let addr = score(&d, "example.org/login").unwrap();
        let user = score(&d, "alice").unwrap();
        let rest = score(&d, "safe").unwrap();
        assert!(
            name > addr && addr > user && user > rest,
            "{name} {addr} {user} {rest}"
        );
    }

    #[test]
    fn typo_only_from_five_characters() {
        let d = doc("Mailbox");
        assert!(score(&d, "mialbox").is_some());
        assert!(score(&d, "safr").is_none());
        assert!(score(&d, "recovrey").is_some());
    }

    #[test]
    fn filters() {
        let d = doc("Mailbox");
        assert!(score(&d, "#work").is_some());
        assert!(score(&d, "#work/it mail").is_some());
        assert!(score(&d, "#wor").is_none());
        assert!(score(&d, "type:login is:fav").is_some());
        assert!(score(&d, "type:card").is_none());
        assert!(score(&d, "is:totp").is_none());
        assert!(score(&d, "is:unknown").is_none());
        assert!(score(&d, "mail nothere").is_none());
    }

    #[test]
    fn many_items_are_fast() {
        let docs: Vec<SearchDoc> = (0..10_000).map(|i| doc(&format!("Item {i}"))).collect();
        let start = std::time::Instant::now();
        let hits = docs
            .iter()
            .filter(|d| score(d, "item 99 recovrey").is_some())
            .count();
        assert!(hits > 0);
        // Generous bound for debug builds; the budget (50 ms) is for release.
        assert!(start.elapsed().as_millis() < 2_000);
    }
}
