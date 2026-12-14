// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Full-text search of the fake (`07` §1.1 "Suche"): several terms, `#tag`
//! filters, `type:`/`is:` filters as in the real client (C-13), one typo
//! tolerated in terms of four or more characters.
//! Sensitive values are never searched: a search over passwords would be
//! an oracle for them (ADR 0574).

use crate::fake::data::ItemRecord;

/// Score of `record` for the query, `None` if it does not match.
pub(crate) fn score(record: &ItemRecord, query: &str) -> Option<u32> {
    let d = &record.data;
    let mut words: Vec<String> = Vec::new();
    let mut push = |text: &str| {
        words.extend(
            text.split(|c: char| !c.is_alphanumeric())
                .filter(|w| !w.is_empty())
                .map(str::to_lowercase),
        );
    };
    push(&d.name);
    push(&d.notes);
    push(&d.template);
    for u in &d.uris {
        push(&u.uri);
    }
    for f in &d.fields {
        push(&f.label);
        if !f.sensitive {
            push(&f.value);
        }
    }
    for t in &d.tags {
        push(t);
    }
    let name = d.name.to_lowercase();
    let mut total = 0;
    let mut any = false;
    for term in query.split_whitespace() {
        let term = term.to_lowercase();
        if let Some(t) = term.strip_prefix("type:") {
            if d.template != t {
                return None;
            }
            any = true;
            continue;
        }
        if let Some(flag) = term.strip_prefix("is:") {
            let ok = match flag {
                "fav" | "favorite" | "favourite" => d.favorite,
                "totp" | "otp" => d.fields.iter().any(|f| f.kind == crate::FieldKind::Totp),
                "passkey" => !d.passkeys.is_empty(),
                _ => false,
            };
            if !ok {
                return None;
            }
            any = true;
            continue;
        }
        if let Some(tag) = term.strip_prefix('#') {
            let tag_matches = d.tags.iter().any(|t| {
                let t = t.to_lowercase();
                t == tag || t.starts_with(&format!("{tag}/"))
            });
            if !tag_matches {
                return None;
            }
            any = true;
            continue;
        }
        any = true;
        if name.contains(&term) {
            total += 3;
        } else if words.iter().any(|w| w.contains(&term)) {
            total += 2;
        } else if term.chars().count() >= 4 && words.iter().any(|w| near(&term, w)) {
            total += 1;
        } else {
            return None;
        }
    }
    any.then_some(total)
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

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    #[test]
    fn edits() {
        assert!(within_one_edit(&chars("bank"), &chars("bunk")));
        assert!(within_one_edit(&chars("bank"), &chars("bnak")));
        assert!(within_one_edit(&chars("bank"), &chars("banks")));
        assert!(within_one_edit(&chars("banks"), &chars("bank")));
        assert!(!within_one_edit(&chars("bank"), &chars("bunks")));
        assert!(!within_one_edit(&chars("bank"), &chars("bnka")));
        assert!(near("mial", "mailbox"));
        assert!(!near("xyzw", "mailbox"));
    }
}
