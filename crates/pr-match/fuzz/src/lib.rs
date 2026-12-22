// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Reference implementations for the pr-match fuzz targets, written from
//! RFC 3492 and <https://publicsuffix.org/list/>, not from `pr-match`.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::missing_panics_doc,
    reason = "fuzz harness, not shipped: a broken reference must stop the run"
)]

use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Decodes one Punycode label without its `xn--` (RFC 3492 §6.2).
#[must_use]
pub fn punycode_decode(s: &str) -> Option<String> {
    let (mut out, rest): (Vec<char>, &str) = match s.rsplit_once('-') {
        Some((basic, rest)) => (basic.chars().collect(), rest),
        None => (Vec::new(), s),
    };
    let (mut n, mut i, mut bias, mut first) = (128u64, 0u64, 72u64, true);
    let mut digits = rest.bytes();
    while digits.len() > 0 {
        let start = i;
        let (mut w, mut k) = (1u64, 36u64);
        loop {
            let d = u64::from(match digits.next()? {
                b @ b'a'..=b'z' => b - b'a',
                b @ b'0'..=b'9' => b - b'0' + 26,
                _ => return None,
            });
            i = i.checked_add(d.checked_mul(w)?)?;
            let t = k.saturating_sub(bias).clamp(1, 26);
            if d < t {
                break;
            }
            w = w.checked_mul(36 - t)?;
            k += 36;
        }
        let len = out.len() as u64 + 1;
        let mut delta = (i - start) / if first { 700 } else { 2 };
        first = false;
        delta += delta / len;
        let mut j = 0;
        while delta > 455 {
            delta /= 35;
            j += 36;
        }
        bias = j + 36 * delta / (delta + 38);
        n += i / len;
        i %= len;
        out.insert(
            usize::try_from(i).ok()?,
            char::from_u32(u32::try_from(n).ok()?)?,
        );
        i += 1;
    }
    Some(out.into_iter().collect())
}

struct Rules(BTreeSet<Vec<String>>);

/// The rules as label lists, last label first; `*` and `!` are kept.
fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| {
        Rules(
            include_str!("../../data/public_suffix_list.dat")
                .lines()
                .map(|l| l.split_whitespace().next().unwrap_or(""))
                .filter(|l| !l.is_empty() && !l.starts_with("//"))
                .map(|rule| {
                    let (bang, rule) = match rule.strip_prefix('!') {
                        Some(r) => ("!", r),
                        None => ("", rule),
                    };
                    let mut labels: Vec<String> = rule
                        .split('.')
                        .map(|l| {
                            if l == "*" {
                                l.to_owned()
                            } else {
                                pr_match::normalize_host(l).expect("a rule label is a host label")
                            }
                        })
                        .collect();
                    if let Some(first) = labels.first_mut() {
                        first.insert_str(0, bang);
                    }
                    labels.reverse();
                    labels
                })
                .collect(),
        )
    })
}

/// The number of labels of the public suffix: the published algorithm, rule
/// by rule from the longest candidate down.
#[must_use]
pub fn suffix_labels(host: &str) -> usize {
    let r = &rules().0;
    let labels: Vec<&str> = host.split('.').rev().collect();
    let candidates = |n: usize, prefix: &str| {
        let mut l: Vec<String> = labels[..n].iter().map(|s| (*s).to_owned()).collect();
        if let Some(last) = l.last_mut() {
            last.insert_str(0, prefix);
        }
        l
    };
    // No rule has more than eight labels.
    let max = labels.len().min(8);
    for n in (1..=max).rev() {
        if r.contains(&candidates(n, "!")) {
            return n - 1;
        }
    }
    for n in (1..=max).rev() {
        let mut star = candidates(n, "");
        if r.contains(&star) {
            return n;
        }
        if let Some(last) = star.last_mut() {
            *last = "*".to_owned();
        }
        if r.contains(&star) {
            return n;
        }
    }
    1
}
