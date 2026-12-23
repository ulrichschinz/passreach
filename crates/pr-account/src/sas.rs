// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The safety number of a pairing (`spec/protocol.md` §9.1 step 3, SCR-16):
//! six words from one fixed list, the same in every language of the user
//! interface, so that two devices always show the same text.

use alloc::string::String;

use pr_crypto::labels::SAS;
use pr_format::{SasInput, Wire};
use zeroize::Zeroizing;

use crate::error::AccountError;

/// The normative word list: 2048 words, sorted, one per line.
const LIST: &str = include_str!("../../../spec/sas-words.txt");

/// Words of a safety number; each stands for [`WORD_BITS`] bits.
pub const SAFETY_WORDS: usize = 6;

/// Bits per word: 2048 = 2^11 words.
const WORD_BITS: usize = 11;

/// The safety number: the first 66 bits of
/// `H("passreach/v1/sas" ‖ 0x00 ‖ enc(SasInput))`, most significant bit
/// first, as six 11-bit indexes into the word list, joined by spaces.
///
/// # Errors
/// [`AccountError::Encode`] if `input` does not encode.
pub fn safety_number(input: &SasInput) -> Result<String, AccountError> {
    // The input holds the pairing secret.
    let bytes = Zeroizing::new(input.encode()?);
    let digest = pr_crypto::labelled_hash(SAS, &bytes);
    let mut out = String::new();
    for word in 0..SAFETY_WORDS {
        let index = (word * WORD_BITS..(word + 1) * WORD_BITS).fold(0usize, |acc, bit| {
            let byte = digest.get(bit / 8).copied().unwrap_or_default();
            (acc << 1) | usize::from((byte >> (7 - bit % 8)) & 1)
        });
        if word > 0 {
            out.push(' ');
        }
        out.push_str(LIST.lines().nth(index).unwrap_or_default());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;

    #[test]
    fn the_list_has_2048_distinct_words() {
        let words: Vec<&str> = LIST.lines().collect();
        assert_eq!(words.len(), 1 << WORD_BITS);
        assert!(words.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
        assert!(
            words
                .iter()
                .all(|w| (4..=7).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase()))
        );
        let prefixes: BTreeSet<&str> = words.iter().map(|w| &w[..4]).collect();
        assert_eq!(prefixes.len(), words.len(), "four letters name a word");
        // At least 64 bits (review finding: 36 bits could be searched).
        const { assert!(SAFETY_WORDS * WORD_BITS >= 64) };
    }
}
