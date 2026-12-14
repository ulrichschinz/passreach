// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach password and passphrase generator with strength estimation
//! (`07` §4.4).
//!
//! * [`password`]: random characters from the chosen classes; every chosen
//!   class occurs at least once. The result is uniform over all strings of
//!   the chosen length and alphabet that contain every class (whole-string
//!   rejection), and [`password_entropy`] is the exact `log2` of that count.
//! * [`passphrase`]: words from the EFF large word list (7776 words, CC-BY
//!   3.0 US, `data/eff_large_wordlist.txt`), joined by a separator,
//!   optionally capitalised and with one digit appended to one word.
//!
//! All randomness comes from [`pr_crypto::random_bytes`] (the OS CSPRNG) by
//! way of [`OsRandom`]; indices are drawn by rejection sampling on 32-bit
//! values ([`uniform_below`]), so there is no modulo bias. Generated values
//! are returned in [`Zeroizing`] strings and wiped on drop.

#![forbid(unsafe_code)]

use zeroize::Zeroizing;

pub mod strength;
pub use strength::{estimate_bits, is_weak};

/// Upper-case letters.
pub const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Lower-case letters.
pub const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
/// Digits.
pub const DIGITS: &str = "0123456789";
/// Symbols (printable ASCII that survives most password forms).
pub const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{}~";
/// Characters left out with `avoid_ambiguous` (easy to confuse).
pub const AMBIGUOUS: &str = "0O1lI|`'\"";

/// Smallest and largest password length.
pub const PASSWORD_LENGTH: core::ops::RangeInclusive<u32> = 8..=128;
/// Smallest and largest number of passphrase words.
pub const PASSPHRASE_WORDS: core::ops::RangeInclusive<u32> = 3..=20;
/// Longest passphrase separator, in characters.
pub const MAX_SEPARATOR_CHARS: usize = 8;

/// The EFF large word list, verbatim (`dice-digits<TAB>word` per line).
const EFF_LARGE: &str = include_str!("../data/eff_large_wordlist.txt");
/// Number of words in the EFF large list (6^5).
pub const WORDLIST_LEN: usize = 7776;

/// Why a value could not be generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenError {
    /// Password length outside [`PASSWORD_LENGTH`].
    Length,
    /// Word count outside [`PASSPHRASE_WORDS`].
    Words,
    /// No character class chosen.
    NoClass,
    /// Separator too long or containing control characters.
    Separator,
    /// The OS random source failed (fail closed: no value).
    Rng,
    /// Not an e-mail address `local@domain.tld`.
    Email,
    /// Not a domain with a dot.
    Domain,
}

impl core::fmt::Display for GenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Length => "password length must be 8 to 128",
            Self::Words => "passphrase word count must be 3 to 20",
            Self::NoClass => "choose at least one character class",
            Self::Separator => "separator: at most 8 printable characters",
            Self::Rng => "the random source failed",
            Self::Email => "not an e-mail address",
            Self::Domain => "not a domain",
        })
    }
}

impl std::error::Error for GenError {}

/// A source of random bytes. Production code uses [`OsRandom`]; tests may
/// inject a deterministic one.
pub trait Random {
    /// Fills `buf` completely or fails.
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), GenError>;
}

/// The OS CSPRNG through [`pr_crypto::random_bytes`].
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), GenError> {
        pr_crypto::random_bytes(buf).map_err(|_| GenError::Rng)
    }
}

/// A uniform integer in `0..n` for `1 <= n <= 2^32 - 1`, by rejection
/// sampling: 32-bit values at or above the largest multiple of `n` are
/// thrown away, so every residue is equally likely.
pub fn uniform_below(rng: &mut dyn Random, n: u32) -> Result<u32, GenError> {
    assert!(n > 0, "uniform_below(0)");
    // Largest multiple of n that fits in 2^32, computed without overflow:
    // the count of rejected values is 2^32 mod n.
    let reject = (u64::from(u32::MAX) + 1) % u64::from(n);
    let zone = (u64::from(u32::MAX) + 1) - reject;
    loop {
        let mut b = [0u8; 4];
        rng.fill(&mut b)?;
        let r = u64::from(u32::from_le_bytes(b));
        if r < zone {
            // r < zone <= 2^32, and r % n < n <= u32::MAX.
            return Ok(u32::try_from(r % u64::from(n)).unwrap_or(0));
        }
    }
}

fn index_below(rng: &mut dyn Random, n: usize) -> Result<usize, GenError> {
    let n32 = u32::try_from(n).map_err(|_| GenError::Length)?;
    Ok(uniform_below(rng, n32)? as usize)
}

/// Options for a random password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordSpec {
    /// Length in characters, [`PASSWORD_LENGTH`].
    pub length: u32,
    /// Upper-case letters.
    pub upper: bool,
    /// Lower-case letters.
    pub lower: bool,
    /// Digits.
    pub digits: bool,
    /// Symbols.
    pub symbols: bool,
    /// Leave out [`AMBIGUOUS`] characters.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordSpec {
    fn default() -> Self {
        Self {
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

impl PasswordSpec {
    /// The character classes this spec chooses, each without ambiguous
    /// characters if asked; empty classes are dropped.
    pub fn classes(&self) -> Vec<Vec<char>> {
        let keep = |c: &char| !self.avoid_ambiguous || !AMBIGUOUS.contains(*c);
        [
            (self.upper, UPPER),
            (self.lower, LOWER),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, set)| set.chars().filter(keep).collect::<Vec<char>>())
        .filter(|cl| !cl.is_empty())
        .collect()
    }

    fn check(&self) -> Result<Vec<Vec<char>>, GenError> {
        if !PASSWORD_LENGTH.contains(&self.length) {
            return Err(GenError::Length);
        }
        let classes = self.classes();
        if classes.is_empty() {
            return Err(GenError::NoClass);
        }
        if classes.len() > self.length as usize {
            return Err(GenError::Length);
        }
        Ok(classes)
    }
}

/// A random password from the OS CSPRNG.
pub fn password(spec: &PasswordSpec) -> Result<Zeroizing<String>, GenError> {
    password_with(&mut OsRandom, spec)
}

/// A random password from `rng`: uniform over the strings of `spec.length`
/// characters from the union alphabet that contain every chosen class.
pub fn password_with(
    rng: &mut dyn Random,
    spec: &PasswordSpec,
) -> Result<Zeroizing<String>, GenError> {
    let classes = spec.check()?;
    let all: Vec<char> = classes.concat();
    // With length >= 8 and at most four classes the acceptance probability
    // is far above 1/2 for every allowed spec, so the loop ends quickly; the
    // bound only stops a broken random source from spinning forever.
    for _ in 0..10_000 {
        let mut out = Zeroizing::new(String::with_capacity(spec.length as usize));
        for _ in 0..spec.length {
            out.push(all[index_below(rng, all.len())?]);
        }
        if classes
            .iter()
            .all(|cl| out.chars().any(|c| cl.contains(&c)))
        {
            return Ok(out);
        }
    }
    Err(GenError::Rng)
}

/// Exact entropy in bits of [`password`] for `spec`: `log2` of the number of
/// strings of `length` characters from the union alphabet that contain at
/// least one character of every class (inclusion–exclusion).
pub fn password_entropy(spec: &PasswordSpec) -> Result<f64, GenError> {
    let classes = spec.check()?;
    let n = classes.iter().map(Vec::len).sum::<usize>() as f64;
    let len = f64::from(spec.length);
    // fraction = sum over subsets S of classes of (-1)^|S| ((n - |S|)/n)^len
    let k = classes.len();
    let mut fraction = 0.0_f64;
    for mask in 0u32..(1 << k) {
        let missing: usize = (0..k)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| classes[i].len())
            .sum();
        let term = ((n - missing as f64) / n).powf(len);
        if mask.count_ones() % 2 == 0 {
            fraction += term;
        } else {
            fraction -= term;
        }
    }
    Ok(len * n.log2() + fraction.log2())
}

/// Options for a passphrase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassphraseSpec {
    /// Number of words, [`PASSPHRASE_WORDS`].
    pub words: u32,
    /// Separator between words, at most [`MAX_SEPARATOR_CHARS`] printable
    /// characters (may be empty).
    pub separator: String,
    /// Capitalise each word.
    pub capitalize: bool,
    /// Append one random digit to one random word.
    pub include_number: bool,
}

impl Default for PassphraseSpec {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".to_owned(),
            capitalize: false,
            include_number: false,
        }
    }
}

impl PassphraseSpec {
    fn check(&self) -> Result<(), GenError> {
        if !PASSPHRASE_WORDS.contains(&self.words) {
            return Err(GenError::Words);
        }
        if self.separator.chars().count() > MAX_SEPARATOR_CHARS
            || self.separator.chars().any(char::is_control)
        {
            return Err(GenError::Separator);
        }
        Ok(())
    }
}

/// The word at `index` of the EFF large list (`index < WORDLIST_LEN`).
pub fn word(index: usize) -> Option<&'static str> {
    EFF_LARGE
        .lines()
        .nth(index)
        .and_then(|l| l.split('\t').nth(1))
}

fn words() -> Vec<&'static str> {
    EFF_LARGE
        .lines()
        .filter_map(|l| l.split('\t').nth(1))
        .collect()
}

/// A passphrase from the OS CSPRNG.
pub fn passphrase(spec: &PassphraseSpec) -> Result<Zeroizing<String>, GenError> {
    passphrase_with(&mut OsRandom, spec)
}

/// A passphrase from `rng`: `spec.words` independent uniform picks from the
/// EFF large list.
pub fn passphrase_with(
    rng: &mut dyn Random,
    spec: &PassphraseSpec,
) -> Result<Zeroizing<String>, GenError> {
    spec.check()?;
    let list = words();
    debug_assert_eq!(list.len(), WORDLIST_LEN);
    let number_at = if spec.include_number {
        Some((
            index_below(rng, spec.words as usize)?,
            index_below(rng, 10)?,
        ))
    } else {
        None
    };
    let mut out = Zeroizing::new(String::new());
    for i in 0..spec.words as usize {
        if i > 0 {
            out.push_str(&spec.separator);
        }
        let w = list[index_below(rng, list.len())?];
        if spec.capitalize {
            let mut cs = w.chars();
            if let Some(first) = cs.next() {
                out.extend(first.to_uppercase());
                out.push_str(cs.as_str());
            }
        } else {
            out.push_str(w);
        }
        if let Some((at, digit)) = number_at
            && at == i
        {
            out.push(char::from(b'0' + digit as u8));
        }
    }
    Ok(out)
}

/// Entropy in bits of [`passphrase`] for `spec`: `words * log2(7776)`, plus
/// `log2(10 * words)` for the digit. Capitalising adds nothing (it is
/// fixed, not random). Counted from the generator, not from the output.
pub fn passphrase_entropy(spec: &PassphraseSpec) -> Result<f64, GenError> {
    spec.check()?;
    let w = f64::from(spec.words);
    let mut bits = w * (WORDLIST_LEN as f64).log2();
    if spec.include_number {
        bits += (10.0 * w).log2();
    }
    Ok(bits)
}

/// Kinds of generated user names (`07` §4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsernameSpec {
    /// A random word from the EFF list (hyphens dropped) and two digits.
    RandomWord,
    /// `local+word@domain` from the user's address.
    PlusAddress(String),
    /// `word00@domain` for a catch-all domain.
    CatchAll(String),
}

fn plain_domain(d: &str) -> bool {
    d.contains('.')
        && !d.starts_with('.')
        && !d.ends_with('.')
        && d.chars()
            .all(|c| c.is_alphanumeric() || c == '.' || c == '-')
}

/// A user name from the OS CSPRNG.
pub fn username(spec: &UsernameSpec) -> Result<String, GenError> {
    username_with(&mut OsRandom, spec)
}

/// A user name from `rng`.
pub fn username_with(rng: &mut dyn Random, spec: &UsernameSpec) -> Result<String, GenError> {
    let list = words();
    let w: String = list[index_below(rng, list.len())?]
        .chars()
        .filter(|c| *c != '-')
        .collect();
    let n = uniform_below(rng, 100)?;
    match spec {
        UsernameSpec::RandomWord => Ok(format!("{w}{n:02}")),
        UsernameSpec::PlusAddress(email) => {
            let (local, domain) = email
                .trim()
                .split_once('@')
                .filter(|(l, d)| {
                    !l.is_empty() && !l.contains(char::is_whitespace) && plain_domain(d)
                })
                .ok_or(GenError::Email)?;
            Ok(format!("{local}+{w}@{domain}"))
        }
        UsernameSpec::CatchAll(domain) => {
            let domain = domain.trim().trim_start_matches('@');
            if !plain_domain(domain) {
                return Err(GenError::Domain);
            }
            Ok(format!("{w}{n:02}@{domain}"))
        }
    }
}

/// A coarse strength label for an entropy in bits (`09` strength meter).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// Below 50 bits.
    Weak,
    /// 50 to below 75 bits.
    Fair,
    /// 75 to below 100 bits.
    Strong,
    /// 100 bits or more.
    VeryStrong,
}

impl Strength {
    /// The label for `bits`.
    pub fn of(bits: f64) -> Self {
        if bits >= 100.0 {
            Self::VeryStrong
        } else if bits >= 75.0 {
            Self::Strong
        } else if bits >= 50.0 {
            Self::Fair
        } else {
            Self::Weak
        }
    }

    /// English name, lower case.
    pub fn name(self) -> &'static str {
        match self {
            Self::Weak => "weak",
            Self::Fair => "fair",
            Self::Strong => "strong",
            Self::VeryStrong => "very strong",
        }
    }
}

#[cfg(test)]
mod tests;
