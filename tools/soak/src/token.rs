// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every value the test writes is a unique token, so a value can be found
//! again wherever the client put it: in a field, in the password history,
//! in a conflict entry or in an old revision.

use std::collections::BTreeSet;

const DIGITS: usize = 10;

/// The token with number `n` (fixed width: no token contains another).
pub fn token(n: u64) -> String {
    format!("tk{n:010}z")
}

/// All tokens in `bytes` (an encoded item body or a text).
pub fn tokens_in(bytes: &[u8]) -> BTreeSet<String> {
    let len = DIGITS + 3;
    bytes
        .windows(len)
        .filter(|w| {
            w.starts_with(b"tk")
                && w.ends_with(b"z")
                && w[2..len - 1].iter().all(u8::is_ascii_digit)
        })
        .filter_map(|w| core::str::from_utf8(w).ok().map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_found_inside_other_text() {
        let (a, b) = (token(1), token(12_345));
        let text = format!("https://{a}.example/x{b}{b}tk12z");
        assert_eq!(tokens_in(text.as_bytes()), BTreeSet::from([a, b]));
        assert!(tokens_in(b"tk").is_empty());
    }
}
