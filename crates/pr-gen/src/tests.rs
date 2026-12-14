// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

use super::*;

/// Replays fixed 32-bit values (little endian), then fails.
struct Script(Vec<u32>);

impl Random for Script {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), GenError> {
        assert_eq!(buf.len(), 4);
        if self.0.is_empty() {
            return Err(GenError::Rng);
        }
        buf.copy_from_slice(&self.0.remove(0).to_le_bytes());
        Ok(())
    }
}

/// Always fails.
struct Broken;
impl Random for Broken {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), GenError> {
        Err(GenError::Rng)
    }
}

#[test]
fn wordlist_is_the_eff_large_list() {
    assert_eq!(words().len(), WORDLIST_LEN);
    assert_eq!(word(0), Some("abacus"));
    assert_eq!(word(WORDLIST_LEN - 1), Some("zoom"));
    assert_eq!(word(WORDLIST_LEN), None);
    let mut sorted = words();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), WORDLIST_LEN, "words are unique");
}

#[test]
fn uniform_below_rejects_the_biased_tail() {
    // n = 3: 2^32 mod 3 = 1, so only u32::MAX is rejected.
    let mut r = Script(vec![u32::MAX, 4]);
    assert_eq!(uniform_below(&mut r, 3), Ok(1));
    // n = 2^31 + 1: everything >= 2^31 + 1 is rejected.
    let n = (1u32 << 31) + 1;
    let mut r = Script(vec![u32::MAX, n, n - 1]);
    assert_eq!(uniform_below(&mut r, n), Ok(n - 1));
    // n = 1 never rejects.
    let mut r = Script(vec![u32::MAX]);
    assert_eq!(uniform_below(&mut r, 1), Ok(0));
}

#[test]
fn rng_failure_fails_closed() {
    assert_eq!(uniform_below(&mut Broken, 10), Err(GenError::Rng));
    assert_eq!(
        password_with(&mut Broken, &PasswordSpec::default()),
        Err(GenError::Rng)
    );
    assert_eq!(
        passphrase_with(&mut Broken, &PassphraseSpec::default()),
        Err(GenError::Rng)
    );
}

#[test]
fn password_respects_the_spec() {
    for _ in 0..200 {
        let spec = PasswordSpec {
            length: 12,
            avoid_ambiguous: true,
            ..PasswordSpec::default()
        };
        let pw = password(&spec).unwrap();
        assert_eq!(pw.chars().count(), 12);
        assert!(pw.chars().any(|c| UPPER.contains(c)));
        assert!(pw.chars().any(|c| LOWER.contains(c)));
        assert!(pw.chars().any(|c| DIGITS.contains(c)));
        assert!(pw.chars().any(|c| SYMBOLS.contains(c)));
        assert!(!pw.chars().any(|c| AMBIGUOUS.contains(c)));
    }
    let digits_only = PasswordSpec {
        upper: false,
        lower: false,
        symbols: false,
        ..PasswordSpec::default()
    };
    assert!(
        password(&digits_only)
            .unwrap()
            .chars()
            .all(|c| c.is_ascii_digit())
    );
}

#[test]
fn password_rejects_bad_specs() {
    let none = PasswordSpec {
        upper: false,
        lower: false,
        digits: false,
        symbols: false,
        ..PasswordSpec::default()
    };
    assert_eq!(password(&none), Err(GenError::NoClass));
    assert_eq!(password_entropy(&none), Err(GenError::NoClass));
    for length in [0, 7, 129, u32::MAX] {
        let s = PasswordSpec {
            length,
            ..PasswordSpec::default()
        };
        assert_eq!(password(&s), Err(GenError::Length));
    }
}

#[test]
fn password_entropy_is_exact() {
    // One class: plain length * log2(alphabet).
    let digits = PasswordSpec {
        length: 10,
        upper: false,
        lower: false,
        symbols: false,
        ..PasswordSpec::default()
    };
    assert!((password_entropy(&digits).unwrap() - 10.0 * 10f64.log2()).abs() < 1e-9);
    // Two classes, length 8: 36^8 - 26^8 - 10^8 strings (letters+digits).
    let ld = PasswordSpec {
        length: 8,
        upper: false,
        symbols: false,
        ..PasswordSpec::default()
    };
    let exact = (36f64.powi(8) - 26f64.powi(8) - 10f64.powi(8)).log2();
    assert!((password_entropy(&ld).unwrap() - exact).abs() < 1e-9);
    // Default (20 chars, 4 classes, 89 symbols): a little under 20*log2(89).
    let d = password_entropy(&PasswordSpec::default()).unwrap();
    assert!(
        d < 20.0 * 89f64.log2() && d > 20.0 * 89f64.log2() - 1.0,
        "{d}"
    );
    // The largest allowed spec stays finite.
    let big = PasswordSpec {
        length: 128,
        ..PasswordSpec::default()
    };
    assert!(password_entropy(&big).unwrap().is_finite());
}

#[test]
fn passphrase_respects_the_spec() {
    let spec = PassphraseSpec {
        words: 6,
        separator: " · ".to_owned(),
        capitalize: true,
        include_number: true,
    };
    for _ in 0..100 {
        let p = passphrase(&spec).unwrap();
        let parts: Vec<&str> = p.split(" · ").collect();
        assert_eq!(parts.len(), 6);
        assert!(
            parts
                .iter()
                .all(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
        );
        let with_digit: Vec<_> = parts
            .iter()
            .filter(|w| w.ends_with(|c: char| c.is_ascii_digit()))
            .collect();
        assert_eq!(with_digit.len(), 1, "{}", *p);
    }
    let plain = passphrase(&PassphraseSpec::default()).unwrap();
    let list = words();
    // EFF words may contain '-', so split on the known word set instead:
    // every generated word is from the list (checked via the scripted rng).
    let mut r = Script(vec![0, 1, 7775, 2, 3]);
    let p = passphrase_with(&mut r, &PassphraseSpec::default()).unwrap();
    assert_eq!(&*p, "abacus-abdomen-zoom-abdominal-abide");
    assert!(!plain.is_empty() && list.len() == WORDLIST_LEN);
}

#[test]
fn passphrase_rejects_bad_specs() {
    for words in [0, 2, 21] {
        let s = PassphraseSpec {
            words,
            ..PassphraseSpec::default()
        };
        assert_eq!(passphrase(&s), Err(GenError::Words));
    }
    for sep in ["123456789", "\n", "a\u{7}"] {
        let s = PassphraseSpec {
            separator: sep.to_owned(),
            ..PassphraseSpec::default()
        };
        assert_eq!(passphrase(&s), Err(GenError::Separator));
    }
}

#[test]
fn passphrase_entropy_values() {
    let five = passphrase_entropy(&PassphraseSpec::default()).unwrap();
    assert!((five - 5.0 * 7776f64.log2()).abs() < 1e-9);
    assert!((five - 64.62).abs() < 0.01);
    let n = PassphraseSpec {
        include_number: true,
        ..PassphraseSpec::default()
    };
    assert!((passphrase_entropy(&n).unwrap() - five - 50f64.log2()).abs() < 1e-9);
    assert_eq!(Strength::of(five), Strength::Fair);
    assert_eq!(Strength::of(130.0), Strength::VeryStrong);
    assert_eq!(Strength::of(10.0), Strength::Weak);
}

/// Pearson chi-square statistic for observed counts against a uniform
/// expectation.
fn chi_square(counts: &[u64]) -> f64 {
    let total: u64 = counts.iter().sum();
    let e = total as f64 / counts.len() as f64;
    counts.iter().map(|&o| (o as f64 - e).powi(2) / e).sum()
}

/// Upper bound for chi-square with `df` degrees of freedom far in the tail
/// (Wilson–Hilferty, z = 5: false-alarm rate about 3e-7 per check).
fn chi_bound(df: usize) -> f64 {
    let k = df as f64;
    let z = 5.0;
    k * (1.0 - 2.0 / (9.0 * k) + z * (2.0 / (9.0 * k)).sqrt()).powi(3)
}

#[test]
fn uniform_below_is_uniform() {
    // n = 7 does not divide 2^32: a modulo-biased sampler would still pass a
    // small sample, but a broken rejection bound or off-by-one would not.
    for n in [2u32, 7, 10, 89, 7776] {
        let mut counts = vec![0u64; n as usize];
        let draws = 200 * n as usize;
        for _ in 0..draws.max(20_000) {
            counts[uniform_below(&mut OsRandom, n).unwrap() as usize] += 1;
        }
        let x = chi_square(&counts);
        assert!(x < chi_bound(n as usize - 1), "n={n} chi2={x}");
    }
}

#[test]
fn password_characters_are_uniform_per_position() {
    // Single class: no rejection, every position uniform over 26 letters.
    let spec = PasswordSpec {
        length: 8,
        upper: false,
        digits: false,
        symbols: false,
        ..PasswordSpec::default()
    };
    let mut counts = [0u64; 26];
    for _ in 0..4000 {
        for c in password(&spec).unwrap().bytes() {
            counts[usize::from(c - b'a')] += 1;
        }
    }
    let x = chi_square(&counts);
    assert!(x < chi_bound(25), "chi2={x}");
}

#[test]
fn passphrase_words_are_uniform() {
    // Bucket word indices into 36 bins of 216 words (6^5 / 36).
    let list = words();
    let mut counts = [0u64; 36];
    let spec = PassphraseSpec {
        words: 10,
        separator: " ".to_owned(),
        ..PassphraseSpec::default()
    };
    for _ in 0..2000 {
        let p = passphrase(&spec).unwrap();
        for w in p.split(' ') {
            let i = list.binary_search(&w).expect("word from the list");
            counts[i / 216] += 1;
        }
    }
    let x = chi_square(&counts);
    assert!(x < chi_bound(35), "chi2={x}");
}

#[test]
fn usernames() {
    let mut r = Script(vec![0, 7]);
    assert_eq!(
        username_with(&mut r, &UsernameSpec::RandomWord).unwrap(),
        "abacus07"
    );
    let mut r = Script(vec![1, 42]);
    assert_eq!(
        username_with(&mut r, &UsernameSpec::PlusAddress("me@mail.test".into())).unwrap(),
        "me+abdomen@mail.test"
    );
    let mut r = Script(vec![7775, 3]);
    assert_eq!(
        username_with(&mut r, &UsernameSpec::CatchAll("@example.org".into())).unwrap(),
        "zoom03@example.org"
    );
    for bad in ["me", "@mail.test", "me@localhost", "a b@mail.test"] {
        assert_eq!(
            username(&UsernameSpec::PlusAddress(bad.into())),
            Err(GenError::Email),
            "{bad}"
        );
    }
    assert_eq!(
        username(&UsernameSpec::CatchAll("localhost".into())),
        Err(GenError::Domain)
    );
    let u = username(&UsernameSpec::RandomWord).unwrap();
    assert!(!u.contains('-') && u.len() > 2);
}
