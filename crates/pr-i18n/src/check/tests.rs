// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every rule is shown to fail on a planted fault, and the real files pass.

use std::path::Path;

use super::*;

const TERMS: &str = r#"
[[term]]
de = ["Tresor", "Tresors"]
en = ["vault", "vaults"]

[[term]]
de = ["Siegel"]
en = ["seal"]

[[term]]
de = ["Heimsiegel"]
en = ["home seal"]

[[forbidden]]
lang = "de"
case = "sensitive"
reason = "Du-Form"
words = ["Sie", "Ihr"]

[[forbidden]]
lang = "de"
reason = "Tresor"
words = ["Vault", "Passwort-Safe"]
"#;

const DE: &str = "title = Dein Tresor ist zu.\nhost = Siegel von { $host }\nhome = Dein Heimsiegel\n-brand = PassReach\nsave = In { -brand } speichern?\n";
const EN: &str = "title = Your vault is locked.\nhost = Seal of { $host }\nhome = Your home seal\n-brand = PassReach\nsave = Save in { -brand }?\n";

fn src(lang: &str, file: &str, text: &str) -> Source {
    Source {
        lang: lang.into(),
        file: file.into(),
        text: text.into(),
    }
}

fn run(de: &str, en: &str) -> Vec<Finding> {
    check(
        &[src("de", "a.ftl", de), src("en", "a.ftl", en)],
        &Terms::parse(TERMS).unwrap(),
    )
}

fn rules(findings: &[Finding]) -> Vec<Rule> {
    findings.iter().map(|f| f.rule).collect()
}

#[test]
fn the_clean_fixture_passes() {
    assert_eq!(run(DE, EN), vec![]);
}

#[test]
fn planted_missing_key_in_de_fails() {
    let f = run(&DE.replace("title = Dein Tresor ist zu.\n", ""), EN);
    assert_eq!(rules(&f), vec![Rule::Missing], "{f:?}");
    assert_eq!(
        f[0].to_string(),
        "en/a.ftl:1: [missing-key] `title` is missing in de"
    );
}

#[test]
fn planted_missing_key_in_en_fails() {
    let f = run(&format!("{DE}extra = Nur hier.\n"), EN);
    assert_eq!(rules(&f), vec![Rule::Missing]);
    assert!(f[0].message.contains("`extra` is missing in en"));
}

#[test]
fn planted_missing_attribute_fails() {
    let f = run(
        &DE.replace(
            "home = Dein Heimsiegel\n",
            "home = Dein Heimsiegel\n    .aria-label = Heimsiegel\n",
        ),
        EN,
    );
    assert_eq!(rules(&f), vec![Rule::Missing]);
    assert!(
        f[0].message
            .contains("attribute `home.aria-label` is missing in en")
    );
}

#[test]
fn planted_undefined_variable_fails() {
    // de uses $name, which en (and therefore the caller) does not have.
    let f = run(&DE.replace("{ $host }", "{ $name }"), EN);
    assert_eq!(rules(&f), vec![Rule::Variables, Rule::Variables], "{f:?}");
    assert!(
        f.iter()
            .any(|x| x.message.contains("uses $name in de but not in en"))
    );
    assert!(
        f.iter()
            .any(|x| x.message.contains("uses $host in en but not in de"))
    );
}

#[test]
fn planted_unused_variable_fails() {
    let f = run(
        &DE.replace("Siegel von { $host }", "Siegel dieser Seite"),
        EN,
    );
    assert_eq!(rules(&f), vec![Rule::Variables]);
    assert!(f[0].message.contains("uses $host in en but not in de"));
}

#[test]
fn variables_inside_plural_variants_count() {
    let de = format!(
        "{DE}n = {{ $count ->\n    [one] ein Tresor\n   *[other] {{ $count }} Tresore\n}}\n"
    );
    let en =
        format!("{EN}n = {{ $count ->\n    [one] one vault\n   *[other] {{ $total }} vaults\n}}\n");
    let f = run(&de, &en);
    assert_eq!(rules(&f), vec![Rule::Variables], "{f:?}");
    assert!(f[0].message.contains("$total in en"));
}

#[test]
fn planted_exclamation_mark_fails_in_either_language() {
    let f = run(&DE.replace("zu.", "zu!"), EN);
    assert_eq!(rules(&f), vec![Rule::Exclamation]);
    assert_eq!(
        f[0].to_string(),
        "de/a.ftl:1: [exclamation-mark] `title` contains `!`; messages use no exclamation marks"
    );
    let f = run(DE, &EN.replace("locked.", "locked！"));
    assert_eq!(rules(&f), vec![Rule::Exclamation]);
}

#[test]
fn exclamation_marks_in_comments_are_allowed() {
    assert_eq!(run(&format!("# Achtung!\n{DE}"), EN), vec![]);
}

#[test]
fn planted_sie_form_fails() {
    let f = run(&DE.replace("Dein Tresor ist zu.", "Ihr Tresor ist zu."), EN);
    assert_eq!(rules(&f), vec![Rule::Forbidden]);
    assert!(f[0].message.contains("„Ihr“: Du-Form"));
    // Case-sensitive: the lower-case "sie" (she/they) is fine.
    assert_eq!(
        run(&DE.replace("ist zu.", "ist zu, sie ist sicher."), EN),
        vec![]
    );
}

#[test]
fn planted_banned_word_fails_and_is_matched_as_whole_word() {
    let f = run(
        &DE.replace("Dein Tresor ist zu.", "Dein Tresor (Passwort-Safe) ist zu."),
        EN,
    );
    assert_eq!(rules(&f), vec![Rule::Forbidden], "{f:?}");
    assert!(f[0].message.contains("„Passwort-Safe“"));
    // Case-insensitive list: "vault" in German text is caught as well.
    let f = run(
        &DE.replace("Dein Tresor ist zu.", "Dein Tresor (vault) ist zu."),
        EN,
    );
    assert_eq!(rules(&f), vec![Rule::Forbidden]);
    // Not inside a longer word.
    assert_eq!(
        run(&DE.replace("ist zu.", "ist zu. Vaultwarden"), EN),
        vec![]
    );
}

#[test]
fn banned_words_in_string_literals_count() {
    let f = run(
        &DE.replace("Dein Tresor ist zu.", "Dein Tresor ist zu. { \"Vault\" }"),
        EN,
    );
    assert_eq!(rules(&f), vec![Rule::Forbidden]);
}

#[test]
fn planted_term_mismatch_fails() {
    let f = run(
        DE,
        &EN.replace("Your vault is locked.", "Your safe is locked."),
    );
    assert_eq!(rules(&f), vec![Rule::TermPair]);
    assert!(
        f[0].message
            .contains("„Tresor“/“vault” in de but not in en"),
        "{}",
        f[0]
    );
    // "home seal" does not also count as "seal".
    let f = run(
        &DE.replace("Dein Heimsiegel", "Dein Heimsiegel und Siegel"),
        EN,
    );
    assert_eq!(rules(&f), vec![Rule::TermPair]);
    assert!(f[0].message.contains("„Siegel“/“seal” in de but not in en"));
}

#[test]
fn planted_undefined_reference_fails() {
    let f = run(&DE.replace("{ -brand }", "{ -marke }"), EN);
    assert_eq!(rules(&f), vec![Rule::Reference]);
    assert!(f[0].message.contains("refers to `-marke`"));
    let f = run(
        &format!("{DE}r = {{ nowhere }}\n"),
        &format!("{EN}r = {{ nowhere }}\n"),
    );
    assert_eq!(rules(&f), vec![Rule::Reference, Rule::Reference]);
}

#[test]
fn planted_duplicate_and_syntax_error_fail() {
    let f = run(&format!("{DE}title = Noch einmal Tresor.\n"), EN);
    assert_eq!(rules(&f), vec![Rule::Duplicate]);
    assert!(f[0].message.contains("already defined in de/a.ftl:1"));
    let f = run(&format!("{DE}kaputt = {{ $x\n"), EN);
    assert!(rules(&f).contains(&Rule::Syntax), "{f:?}");
    assert_eq!(
        f.iter().find(|x| x.rule == Rule::Syntax).map(|x| x.line),
        Some(6)
    );
}

#[test]
fn planted_file_only_in_one_language_fails() {
    let terms = Terms::parse(TERMS).unwrap();
    let f = check(
        &[
            src("de", "a.ftl", DE),
            src("en", "a.ftl", EN),
            src("de", "b.ftl", ""),
        ],
        &terms,
    );
    assert_eq!(rules(&f), vec![Rule::FileSet]);
    assert_eq!(
        f[0].to_string(),
        "de/b.ftl:0: [file-set] file exists in de but not in en"
    );
}

#[test]
fn malformed_term_lists_are_rejected() {
    for (bad, want) in [
        ("x = 1", "unknown key `x`"),
        ("term = 1", "array of tables"),
        ("[[term]]\nde = [\"A\"]", "`en` must be a list"),
        ("[[term]]\nde = []\nen = [\"a\"]", "must not be empty"),
        ("[[term]]\nde = [1]\nen = [\"a\"]", "strings only"),
        (
            "[[forbidden]]\nlang = \"fr\"\nreason = \"r\"\nwords = [\"a\"]",
            "`lang` must be",
        ),
        (
            "[[forbidden]]\nlang = \"de\"\nreason = \"r\"\ncase = \"x\"\nwords = [\"a\"]",
            "unknown case",
        ),
        (
            "[[forbidden]]\nlang = \"de\"\nwords = [\"a\"]",
            "`reason` is required",
        ),
        (
            "[[term]]\nde = [\"Tresor\"]\nen = [\"vault\"]\n[[forbidden]]\nlang = \"de\"\nreason = \"r\"\nwords = [\"tresor\"]",
            "both a fixed term",
        ),
        ("[[", "not valid TOML"),
    ] {
        let err = Terms::parse(bad).unwrap_err();
        assert!(err.contains(want), "{bad:?}: {err}");
    }
}

#[test]
fn the_repository_files_pass_every_rule() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../i18n");
    let (findings, summary) = check_dir(&root).unwrap();
    let report: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert!(findings.is_empty(), "{}", report.join("\n"));
    assert_eq!(summary.files, crate::FILES.len());
    assert!((80..=160).contains(&summary.keys), "{} keys", summary.keys);
}

#[test]
fn unreadable_directories_are_errors() {
    assert!(check_dir(Path::new("/nonexistent/i18n")).is_err());
}
