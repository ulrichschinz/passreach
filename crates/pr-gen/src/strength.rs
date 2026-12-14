// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Strength estimate of an arbitrary password, zxcvbn-style (C-10).
//!
//! The password is split into the cheapest sequence of patterns, the way an
//! attacker who knows the patterns would guess it:
//!
//! * a word from the built-in list of common passwords, rated by its rank,
//!   also with simple letter substitutions undone (`p@ssw0rd`);
//! * a word from the EFF large word list (12.9 bits, one bit more when it
//!   is capitalised);
//! * a run of one repeated character, an ascending or descending sequence
//!   (`abcd`, `4321`) or a row on a QWERTY/QWERTZ keyboard (`qwert`,
//!   `asdf`): the first character plus `log2` of the run length;
//! * any other character: `log2` of the alphabet the password draws from.
//!
//! The minimum total over all splits is the estimate in bits. It runs
//! entirely offline and never stores or logs the password. It is an
//! estimate, not a guarantee: [`crate::Strength::of`] turns it into the
//! meter's label, and the health report calls a password weak below 50 bits.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Common passwords and password stems, most common first. Hand-picked
/// from the patterns every public breach analysis lists (English and
/// German); facts, not a copied list.
const COMMON: &[&str] = &[
    "123456",
    "password",
    "12345678",
    "qwerty",
    "123456789",
    "12345",
    "1234",
    "111111",
    "1234567",
    "dragon",
    "123123",
    "baseball",
    "abc123",
    "football",
    "monkey",
    "letmein",
    "696969",
    "shadow",
    "master",
    "666666",
    "qwertyuiop",
    "123321",
    "mustang",
    "1234567890",
    "michael",
    "654321",
    "superman",
    "1qaz2wsx",
    "7777777",
    "121212",
    "000000",
    "qazwsx",
    "123qwe",
    "killer",
    "trustno1",
    "jordan",
    "jennifer",
    "zxcvbnm",
    "asdfgh",
    "hunter",
    "buster",
    "soccer",
    "harley",
    "batman",
    "andrew",
    "tigger",
    "sunshine",
    "iloveyou",
    "2000",
    "charlie",
    "robert",
    "thomas",
    "hockey",
    "ranger",
    "daniel",
    "starwars",
    "klaster",
    "112233",
    "george",
    "computer",
    "michelle",
    "jessica",
    "pepper",
    "1111",
    "zxcvbn",
    "555555",
    "11111111",
    "131313",
    "freedom",
    "777777",
    "pass",
    "maggie",
    "159753",
    "aaaaaa",
    "ginger",
    "princess",
    "joshua",
    "cheese",
    "amanda",
    "summer",
    "love",
    "ashley",
    "nicole",
    "chelsea",
    "biteme",
    "matthew",
    "access",
    "yankees",
    "987654321",
    "dallas",
    "austin",
    "thunder",
    "taylor",
    "matrix",
    "admin",
    "welcome",
    "login",
    "passw0rd",
    "hello",
    "secret",
    "qwerty123",
    "password1",
    "admin123",
    "root",
    "changeme",
    "default",
    "guest",
    "test",
    "test123",
    "abcdef",
    "abcd1234",
    "qwertz",
    "hallo",
    "passwort",
    "geheim",
    "schatz",
    "sommer",
    "winter",
    "fruehling",
    "herbst",
    "sonne",
    "blume",
    "fussball",
    "schalke",
    "bayern",
    "borussia",
    "hallo123",
    "passwort1",
    "ficken",
    "arschloch",
    "lieblings",
    "mausi",
    "hase",
    "schnucki",
    "berlin",
    "hamburg",
    "muenchen",
    "deutschland",
    "mercedes",
    "porsche",
    "volkswagen",
    "januar",
    "februar",
    "maerz",
    "april",
    "juni",
    "juli",
    "august",
    "september",
    "oktober",
    "november",
    "dezember",
    "montag",
    "freitag",
    "samstag",
    "sonntag",
    "katze",
    "hund",
    "liebe",
    "familie",
    "pokemon",
    "minecraft",
    "starcraft",
    "warcraft",
    "google",
    "facebook",
    "apple",
    "microsoft",
    "samsung",
    "iphone",
    "android",
    "linkedin",
    "twitter",
    "spotify",
    "netflix",
    "amazon",
    "dropbox",
    "github",
    "monday",
    "friday",
    "sunday",
    "january",
    "december",
    "spring",
    "autumn",
    "orange",
    "banana",
    "chocolate",
    "flower",
    "purple",
    "silver",
    "golden",
    "diamond",
    "angel",
    "lovely",
    "family",
    "forever",
    "whatever",
    "asdfghjkl",
    "qwer1234",
    "1q2w3e4r",
    "1q2w3e",
    "zaq12wsx",
    "q1w2e3r4",
    "passpass",
];

/// Substitutions undone before a word lookup.
fn unleet(c: char) -> char {
    match c {
        '4' | '@' => 'a',
        '3' => 'e',
        '1' | '!' | '|' => 'i',
        '0' => 'o',
        '5' | '$' => 's',
        '7' => 't',
        '8' => 'b',
        '9' => 'g',
        'ä' => 'a',
        'ö' => 'o',
        'ü' => 'u',
        _ => c,
    }
}

/// Lower-cased word → rank (1-based) in [`COMMON`].
fn common() -> &'static HashMap<&'static str, usize> {
    static MAP: OnceLock<HashMap<&'static str, usize>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for (i, w) in COMMON.iter().enumerate() {
            m.entry(*w).or_insert(i + 1);
        }
        m
    })
}

/// The EFF words, for lookup.
fn eff() -> &'static std::collections::HashSet<&'static str> {
    static SET: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| super::words().into_iter().collect())
}

/// Keyboard rows, QWERTY and QWERTZ.
const ROWS: &[&str] = &[
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "qwertzuiop",
    "yxcvbnm",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
];

/// `b` follows `a` on a keyboard row or in a sequence, in either direction.
fn adjacent(a: char, b: char) -> bool {
    let (la, lb) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    if la == lb {
        return false;
    }
    let (ua, ub) = (u32::from(la), u32::from(lb));
    if la.is_ascii_alphanumeric() && lb.is_ascii_alphanumeric() && ua.abs_diff(ub) == 1 {
        return true;
    }
    ROWS.iter().any(|row| {
        row.as_bytes().windows(2).any(|w| {
            let (x, y) = (char::from(w[0]), char::from(w[1]));
            (x == la && y == lb) || (x == lb && y == la)
        })
    })
}

/// Size of the alphabet `pw` draws from (at least 10).
fn pool(pw: &[char]) -> f64 {
    let mut n = 0u32;
    if pw.iter().any(char::is_ascii_lowercase) {
        n += 26;
    }
    if pw.iter().any(char::is_ascii_uppercase) {
        n += 26;
    }
    if pw.iter().any(char::is_ascii_digit) {
        n += 10;
    }
    if pw
        .iter()
        .any(|c| c.is_ascii() && !c.is_ascii_alphanumeric())
    {
        n += 33;
    }
    if pw.iter().any(|c| !c.is_ascii()) {
        n += 100;
    }
    f64::from(n.max(10))
}

/// Longest word considered by the dictionary matcher.
const MAX_WORD: usize = 24;
/// Characters beyond this are rated as plain characters only.
const MAX_SCAN: usize = 128;

/// `n` as a float (lengths here are small).
fn float(n: usize) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

fn log2(n: usize) -> f64 {
    float(n.max(1)).log2()
}

/// Bits of a dictionary word `w` (lower-case), if it is one.
fn word_bits(raw: &[char]) -> Option<f64> {
    let lower: String = raw.iter().flat_map(|c| c.to_lowercase()).collect();
    let plain: String = lower.chars().map(unleet).collect();
    let capital = raw.first().is_some_and(|c| c.is_uppercase())
        && raw.iter().skip(1).all(|c| !c.is_uppercase());
    let upper_extra = if raw.iter().all(|c| !c.is_lowercase()) || capital {
        1.0
    } else if raw.iter().any(|c| c.is_uppercase()) {
        log2(raw.len()) + 1.0
    } else {
        0.0
    };
    let leet_extra = if plain == lower { 0.0 } else { 1.0 };
    let rank = common()
        .get(lower.as_str())
        .or_else(|| common().get(plain.as_str()))
        .copied();
    let mut best: Option<f64> = rank.map(|r| log2(r) + 1.0 + upper_extra + leet_extra);
    if raw.len() >= 3 && (eff().contains(lower.as_str()) || eff().contains(plain.as_str())) {
        let b = log2(super::WORDLIST_LEN) + upper_extra + leet_extra;
        best = Some(best.map_or(b, |x| x.min(b)));
    }
    best
}

/// Estimated guessing entropy of `pw` in bits.
pub fn estimate_bits(pw: &str) -> f64 {
    let all: Vec<char> = pw.chars().collect();
    if all.is_empty() {
        return 0.0;
    }
    let scan = &all[..all.len().min(MAX_SCAN)];
    let per_char = pool(&all).log2();
    let n = scan.len();
    // best[i]: cheapest cover of scan[..i].
    let mut best = vec![f64::INFINITY; n + 1];
    best[0] = 0.0;
    for i in 0..n {
        let base = best[i];
        if !base.is_finite() {
            continue;
        }
        // One plain character.
        best[i + 1] = best[i + 1].min(base + per_char);
        // Repeats and sequences/keyboard rows of at least 3.
        let mut rep = i + 1;
        while rep < n && scan[rep] == scan[i] {
            rep += 1;
        }
        let mut seq = i + 1;
        while seq < n && adjacent(scan[seq - 1], scan[seq]) {
            seq += 1;
        }
        for end in [rep, seq] {
            for (len, slot) in best.iter_mut().enumerate().take(end + 1).skip(i + 3) {
                let b = base + per_char.min(5.0) + log2(len - i);
                *slot = slot.min(b);
            }
        }
        // Dictionary words of at least 3 characters (common list) or 3 (EFF).
        for j in (i + 3)..=n.min(i + MAX_WORD) {
            if let Some(w) = word_bits(&scan[i..j]) {
                best[j] = best[j].min(base + w);
            }
        }
    }
    let rest = float(all.len() - n) * per_char;
    // Each extra pattern costs the attacker a little: one bit per piece
    // would need the split; a flat bit keeps single words from reaching 0.
    best[n] + rest + 1.0
}

/// Weak by the health report's rule: below 50 bits.
pub fn is_weak(pw: &str) -> bool {
    crate::Strength::of(estimate_bits(pw)) == crate::Strength::Weak
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_passwords_are_weak() {
        for pw in [
            "password",
            "123456",
            "P@ssw0rd",
            "qwertz",
            "Sommer2024!",
            "hallo123",
            "aaaaaaaaaaaaaaaa",
            "abcdefghijklmnop",
            "Passwort1",
        ] {
            assert!(is_weak(pw), "{pw} = {}", estimate_bits(pw));
        }
    }

    #[test]
    fn random_passwords_are_not_weak() {
        for pw in [
            "k9#Vq2!xLm8@Zr4t",
            "Xr7#mQ2v!Lp9wZ4k",
            "correct-horse-battery-staple-orbit",
            "hT6$wq9Lz3!pRm2N",
        ] {
            assert!(!is_weak(pw), "{pw} = {}", estimate_bits(pw));
        }
    }

    #[test]
    fn longer_random_is_stronger() {
        assert!(estimate_bits("k9#Vq2!x") < estimate_bits("k9#Vq2!xLm8@Zr4t"));
        assert!(estimate_bits("") == 0.0);
    }

    #[test]
    fn long_input_is_bounded() {
        let long = "a1B!".repeat(500);
        assert!(estimate_bits(&long).is_finite());
    }
}
