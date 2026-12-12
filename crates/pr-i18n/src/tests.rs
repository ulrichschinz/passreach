// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeSet;
use std::path::Path;

use super::*;

/// Removes the isolation marks around placeables for readable assertions.
fn plain(s: &str) -> String {
    s.replace(['\u{2068}', '\u{2069}'], "")
}

fn args_count(n: i64) -> FluentArgs<'static> {
    let mut args = FluentArgs::new();
    args.set("count", n);
    args
}

#[test]
fn every_embedded_file_is_listed_and_every_listed_file_exists() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../i18n");
    for locale in Locale::ALL {
        let on_disk: BTreeSet<String> = std::fs::read_dir(root.join(locale.tag()))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".ftl"))
            .collect();
        let embedded: BTreeSet<String> = locale
            .sources()
            .iter()
            .map(|(f, _)| (*f).to_owned())
            .collect();
        let listed: BTreeSet<String> = FILES.iter().map(|f| (*f).to_owned()).collect();
        assert_eq!(
            on_disk, embedded,
            "i18n/{locale}: embed! list differs from the directory"
        );
        assert_eq!(
            listed, embedded,
            "FILES differs from the embedded files of {locale}"
        );
    }
}

#[test]
fn both_locales_load_without_errors() {
    for locale in Locale::ALL {
        let l = Localizer::try_new(locale).unwrap();
        assert_eq!(l.locale(), locale);
    }
}

#[test]
fn negotiation_matches_the_language_subtag_and_falls_back_to_english() {
    assert_eq!(negotiate(&["de-DE"]), Locale::De);
    assert_eq!(negotiate(&["de-CH", "en"]), Locale::De);
    assert_eq!(negotiate(&["de_AT.UTF-8"]), Locale::De);
    assert_eq!(negotiate(&["fr-FR", "de"]), Locale::De);
    assert_eq!(negotiate(&["en-GB", "de"]), Locale::En);
    assert_eq!(negotiate(&["fr-FR", "it"]), Locale::En);
    assert_eq!(negotiate(&["not a tag!", "de"]), Locale::De);
    assert_eq!(negotiate::<&str>(&[]), Locale::En);
    assert_eq!(negotiate(&["C"]), Locale::En);
}

#[test]
fn formats_the_fixed_example_sentences_verbatim() {
    let de = Localizer::new(Locale::De);
    assert_eq!(de.format("lock-title", None), "Dein Tresor ist zu.");
    assert_eq!(
        de.format("popup-copied", None),
        "Kopiert. In 30 Sekunden wieder weg."
    );
    assert_eq!(
        de.format("popup-wrong-site", None),
        "Diese Seite ist nicht die, für die der Eintrag gespeichert wurde."
    );
    assert_eq!(
        de.format("conn-identity-title", None),
        "Der Server antwortet, aber er ist nicht deiner."
    );
    let en = Localizer::new(Locale::En);
    assert_eq!(en.format("lock-title", None), "Your vault is locked.");
}

#[test]
fn plural_forms_follow_the_locale() {
    let de = Localizer::new(Locale::De);
    assert_eq!(
        plain(&de.format("lock-attempts", Some(&args_count(1)))),
        "Bisher ein Versuch."
    );
    assert_eq!(
        plain(&de.format("lock-attempts", Some(&args_count(4)))),
        "Bisher 4 Versuche."
    );
    let en = Localizer::new(Locale::En);
    assert_eq!(
        plain(&en.format("lock-attempts", Some(&args_count(1)))),
        "One attempt so far."
    );
    assert_eq!(
        plain(&en.format("lock-attempts", Some(&args_count(0)))),
        "0 attempts so far."
    );
    let mut secs = FluentArgs::new();
    secs.set("seconds", 1);
    assert_eq!(
        plain(&en.format("lock-wait", Some(&secs))),
        "Try again in one second."
    );
}

#[test]
fn placeables_are_isolated_and_terms_resolve() {
    let mut args = FluentArgs::new();
    args.set("host", "\u{202E}moc.knab");
    let de = Localizer::new(Locale::De);
    let text = de.format("conn-dns-body", Some(&args));
    assert!(
        text.starts_with("\u{2068}\u{202E}moc.knab\u{2069} ist in diesem Netz"),
        "{text}"
    );
    assert_eq!(
        de.format("popup-page-save-hint", None),
        "In PassReach speichern?"
    );
}

#[test]
fn missing_keys_fall_back_to_english_then_to_the_key() {
    let primary = [("a.ftl", "only-de = Nur deutsch\nboth = Beide\n")];
    let fallback = [(
        "a.ftl",
        "only-en = English only\nboth = Both\nwith-attr = x\n    .label = Label\n",
    )];
    let l = Localizer::from_sources(Locale::De, &primary, &fallback).unwrap();
    assert_eq!(l.format("both", None), "Beide");
    assert_eq!(l.format("only-de", None), "Nur deutsch");
    assert_eq!(l.format("only-en", None), "English only");
    assert_eq!(l.format("with-attr.label", None), "Label");
    assert_eq!(l.try_format("with-attr.missing", None), None);
    assert_eq!(l.try_format("nowhere", None), None);
    assert_eq!(l.format("nowhere", None), "nowhere");
}

#[test]
fn a_missing_argument_stays_visible() {
    let en = Localizer::new(Locale::En);
    assert_eq!(
        plain(&en.format("status-pending", None)),
        "{$count} pending"
    );
}

#[test]
fn broken_sources_are_reported_not_panicked() {
    let err = Localizer::from_sources(Locale::De, &[("bad.ftl", "= no id\n")], &[]).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("i18n/de/bad.ftl: 1 syntax error"),
        "{err}"
    );
    let dup = [("dup.ftl", "a = 1\na = 2\n")];
    let err = Localizer::from_sources(Locale::De, &dup, &[]).unwrap_err();
    assert!(err.to_string().contains("duplicate"), "{err}");
}

#[test]
fn localizer_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Localizer>();
    assert_eq!(
        format!("{:?}", Localizer::new(Locale::De)),
        "Localizer { locale: De, .. }"
    );
    assert_eq!(Locale::De.to_string(), "de");
}
