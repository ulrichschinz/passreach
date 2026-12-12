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

/// The same table is checked in `apps/extension/tests/i18n.spec.ts`.
pub(crate) const NEGOTIATION_CASES: &[(&str, &str)] = &[
    ("", "en"),
    (" ", "en"),
    ("*", "en"),
    ("de-AT", "de"),
    ("DE", "de"),
    ("de_AT.UTF-8", "de"),
    ("de-AT,de;q=0.9,en;q=0.8", "de"),
    ("en;q=0.5, de-AT", "de"),
    ("de;q=0, en", "en"),
    ("de;q=abc, en", "en"),
    ("de;q=0.9", "de"),
    ("en-US,de", "en"),
    ("de:en", "de"),
    ("fr:de", "de"),
    ("x-klingon", "en"),
    ("i-default", "en"),
    ("zh-Hant-TW", "en"),
    ("de-", "de"),
    ("-de", "en"),
    ("\u{0}", "en"),
    ("dé", "en"),
    ("deu", "de"),
    ("ger", "de"),
    ("C", "en"),
    ("POSIX", "en"),
    ("C.UTF-8", "en"),
    ("de@euro", "de"),
    (" de", "de"),
    ("de ", "de"),
];

#[test]
fn negotiation_table() {
    for (tag, want) in NEGOTIATION_CASES {
        assert_eq!(negotiate(&[*tag]).tag(), *want, "{tag:?}");
    }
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

// --- Golden file shared with the TypeScript loader ----------------------------

#[derive(Clone, Copy)]
enum Arg {
    Int(i64),
    Float(f64),
    Str(&'static str),
}

/// Argument sets used for every message; the TypeScript test reads them
/// back from the golden file, so both loaders format the same input.
fn arg_sets() -> Vec<Vec<(&'static str, Arg)>> {
    let strings = [
        ("host", Arg::Str("\u{202E}moc.knab<b>x</b>&amp;")),
        ("port", Arg::Str("8443")),
        ("date", Arg::Str("12.12.2026")),
        (
            "fingerprint",
            Arg::Str("amber otter · cold river · six lamps · tin crow"),
        ),
        ("query", Arg::Str("<img src=x onerror=alert(1)>")),
        ("saved", Arg::Str("bank.example")),
        ("current", Arg::Str("bank.example.evil")),
        ("frameHost", Arg::Str("evil.example")),
        ("pageHost", Arg::Str("bank.example")),
        ("name", Arg::Str("Bank")),
    ];
    let numbers = |n: Arg| -> Vec<(&'static str, Arg)> {
        [
            "count", "seconds", "step", "total", "min", "length", "position",
        ]
        .iter()
        .map(|k| (*k, n))
        .collect()
    };
    let mut sets = vec![Vec::new()];
    for n in [
        Arg::Int(0),
        Arg::Int(1),
        Arg::Int(2),
        Arg::Int(1234),
        Arg::Int(65535),
        Arg::Float(1.5),
    ] {
        let mut set: Vec<(&'static str, Arg)> = strings.to_vec();
        set.extend(numbers(n));
        sets.push(set);
    }
    // A number where the messages expect a string: no digit grouping either.
    sets.push(vec![
        ("port", Arg::Int(8443)),
        ("count", Arg::Int(1_000_000)),
    ]);
    sets
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 || !c.is_ascii() => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn message_ids() -> Vec<String> {
    Locale::En
        .sources()
        .iter()
        .flat_map(|(_, src)| src.lines())
        .filter_map(|l| {
            let (id, _) = l.split_once(" =")?;
            let ok = id.starts_with(|c: char| c.is_ascii_lowercase())
                && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
            ok.then(|| id.to_owned())
        })
        .collect()
}

/// Variable names used by message `id` in any locale (from its source block).
fn vars_of(id: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    for locale in Locale::ALL {
        for (_, src) in locale.sources() {
            let mut inside = false;
            for line in src.lines() {
                if line.starts_with(|c: char| c.is_ascii_lowercase() || c == '-') {
                    inside = line.starts_with(&format!("{id} ="));
                }
                if inside {
                    for part in line.split('$').skip(1) {
                        let name: String = part
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                            .collect();
                        vars.insert(name);
                    }
                }
            }
        }
    }
    vars
}

fn golden() -> String {
    let sets = arg_sets();
    let mut cases = Vec::new();
    for locale in Locale::ALL {
        let l = Localizer::new(locale);
        for id in message_ids() {
            let vars = vars_of(&id);
            let mut seen = BTreeSet::new();
            for full in &sets {
                let set: Vec<(&str, Arg)> = full
                    .iter()
                    .filter(|(k, _)| vars.contains(*k))
                    .copied()
                    .collect();
                let key: Vec<&str> = set.iter().map(|(k, _)| *k).collect();
                // Skip repeats: same names and, for empty sets, nothing new.
                let sig = format!(
                    "{key:?}{}",
                    set.iter()
                        .map(|(_, v)| match v {
                            Arg::Int(n) => n.to_string(),
                            Arg::Float(f) => f.to_string(),
                            Arg::Str(s) => (*s).to_owned(),
                        })
                        .collect::<Vec<_>>()
                        .join("|")
                );
                if !seen.insert(sig) {
                    continue;
                }
                let mut args = FluentArgs::new();
                let mut json_args = Vec::new();
                for (k, v) in &set {
                    match *v {
                        Arg::Int(n) => {
                            args.set(*k, n);
                            json_args.push(format!("{}: {n}", json_string(k)));
                        }
                        Arg::Float(f) => {
                            args.set(*k, f);
                            json_args.push(format!("{}: {f}", json_string(k)));
                        }
                        Arg::Str(s) => {
                            args.set(*k, s);
                            json_args.push(format!("{}: {}", json_string(k), json_string(s)));
                        }
                    }
                }
                let text = l.format(&id, if set.is_empty() { None } else { Some(&args) });
                cases.push(format!(
                    "    {{\"locale\": \"{locale}\", \"id\": {}, \"args\": {{{}}}, \"text\": {}}}",
                    json_string(&id),
                    json_args.join(", "),
                    json_string(&text)
                ));
            }
        }
    }
    format!(
        "{{\n  \"note\": \"Written by `PR_I18N_BLESS=1 cargo test -p pr-i18n golden`; read by apps/extension/tests/i18n.spec.ts.\",\n  \"negotiation\": [\n{}\n  ],\n  \"cases\": [\n{}\n  ]\n}}\n",
        NEGOTIATION_CASES
            .iter()
            .map(|(tag, _)| format!("    [{}, \"{}\"]", json_string(tag), negotiate(&[*tag])))
            .collect::<Vec<_>>()
            .join(",\n"),
        cases.join(",\n")
    )
}

#[test]
fn golden_file_matches_the_rust_output() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../i18n/testdata/golden.json");
    let now = golden();
    if std::env::var_os("PR_I18N_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &now).unwrap();
    }
    let stored = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        stored == now,
        "{} is stale; run `PR_I18N_BLESS=1 cargo test -p pr-i18n golden` and commit it",
        path.display()
    );
}

#[test]
fn numbers_have_no_digit_grouping() {
    let mut args = FluentArgs::new();
    args.set("count", 1234);
    let de = Localizer::new(Locale::De);
    assert_eq!(
        plain(&de.format("status-pending", Some(&args))),
        "1234 ausstehend"
    );
}
