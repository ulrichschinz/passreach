// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach user texts for the Rust clients (CLI, admin tool, later Android).
//!
//! The Fluent files in `i18n/{de,en}/*.ftl` are the one source of user texts
//! for every client (docs/07 §3). This crate embeds them at compile time,
//! picks a locale from the user's preferences, and formats messages with a
//! fallback to English for keys a locale lacks (docs/07 §5).
//!
//! ```
//! use pr_i18n::{FluentArgs, Localizer};
//!
//! let l10n = Localizer::negotiate(&["de-AT", "en"]);
//! assert_eq!(l10n.format("lock-title", None), "Dein Tresor ist zu.");
//!
//! let mut args = FluentArgs::new();
//! args.set("count", 3);
//! assert_eq!(
//!     l10n.format("lock-attempts", Some(&args)),
//!     "Bisher \u{2068}3\u{2069} Versuche."
//! );
//! ```
//!
//! Variables are wrapped in Unicode isolation marks (U+2068 … U+2069), as
//! in the TypeScript loader, so that a host name or item name carrying
//! bidirectional control characters cannot reorder the sentence around it
//! (ADR 0420).
//!
//! With the feature `check`, the module [`check`] provides the repository
//! check run by `just i18n` (ADR 0421).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::fmt;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentError, FluentResource};
use unic_langid::LanguageIdentifier;

pub use fluent_bundle::{FluentArgs, FluentValue};

#[cfg(feature = "check")]
pub mod check;

/// A locale PassReach ships texts for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Locale {
    /// English, the fallback for every missing key.
    En,
    /// German.
    De,
}

impl Locale {
    /// Every supported locale, the fallback first.
    pub const ALL: [Locale; 2] = [Locale::En, Locale::De];

    /// The locale every lookup falls back to.
    pub const FALLBACK: Locale = Locale::En;

    /// The BCP 47 tag, which is also the directory name below `i18n/`.
    pub fn tag(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::De => "de",
        }
    }

    /// The embedded Fluent files of this locale as `(file name, source)`.
    pub fn sources(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Locale::En => EN,
            Locale::De => DE,
        }
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

/// Embeds `i18n/<lang>/<file>` for every listed file. A test checks that the
/// list matches the directory, so a new file cannot be forgotten.
macro_rules! embed {
    ($lang:literal: $($file:literal),+ $(,)?) => {
        &[$((
            $file,
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../i18n/", $lang, "/", $file)),
        )),+]
    };
}

/// The names of the Fluent files, identical for every locale.
pub const FILES: [&str; 8] = [
    "common.ftl",
    "connection.ftl",
    "lock.ftl",
    "menus.ftl",
    "passkey.ftl",
    "popup.ftl",
    "setup.ftl",
    "status.ftl",
];

static EN: &[(&str, &str)] = embed!("en":
    "common.ftl", "connection.ftl", "lock.ftl", "menus.ftl", "passkey.ftl", "popup.ftl",
    "setup.ftl", "status.ftl");
static DE: &[(&str, &str)] = embed!("de":
    "common.ftl", "connection.ftl", "lock.ftl", "menus.ftl", "passkey.ftl", "popup.ftl",
    "setup.ftl", "status.ftl");

/// Picks the supported locale for a list of preferred language tags, most
/// preferred first.
///
/// Each item may be a single tag (`de-AT`, from `navigator.languages`), a
/// POSIX locale (`de_DE.UTF-8`, from `LANG`), a colon-separated list (the
/// `LANGUAGE` variable, `de:en`) or an `Accept-Language` value
/// (`fr;q=0.5, de-AT`), whose entries are ordered by their `q` weight;
/// `q=0` excludes an entry. Only the language subtag counts, compared
/// without case and with surrounding whitespace and a trailing `-` removed;
/// the three-letter codes `deu`, `ger` and `eng` count as well. Without any
/// match the result is English. The TypeScript loader implements the same
/// rules (`apps/extension/src/i18n/core.ts`, ADR 0423).
pub fn negotiate<S: AsRef<str>>(requested: &[S]) -> Locale {
    let mut candidates: Vec<(f64, usize, &str)> = Vec::new();
    for item in requested {
        for entry in item.as_ref().split([',', ':']) {
            let mut parts = entry.split(';');
            let tag = parts.next().unwrap_or_default();
            let mut q = 1.0_f64;
            for param in parts {
                if let Some(value) = param.trim().strip_prefix("q=") {
                    // Plain decimals only ("0.5", "1", ".5"), as in TypeScript.
                    let value = value.trim();
                    let plain = !value.is_empty()
                        && value.chars().all(|c| c.is_ascii_digit() || c == '.')
                        && value.chars().any(|c| c.is_ascii_digit());
                    q = if plain {
                        value.parse().unwrap_or(-1.0)
                    } else {
                        -1.0
                    };
                }
            }
            if q > 0.0 && q <= 1.0 {
                candidates.push((q, candidates.len(), tag));
            }
        }
    }
    // Stable order: weight first, then position.
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    candidates
        .into_iter()
        .find_map(|(_, _, tag)| language_of(tag))
        .unwrap_or(Locale::FALLBACK)
}

/// The supported locale named by the language subtag of one tag, if any.
fn language_of(tag: &str) -> Option<Locale> {
    let tag = tag.trim().trim_end_matches(['-', '_']);
    let language = tag.split(['-', '_', '.', '@']).next().unwrap_or_default();
    if !(2..=3).contains(&language.len()) || !language.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let language = match language.to_ascii_lowercase().as_str() {
        "deu" | "ger" => "de".to_owned(),
        "eng" => "en".to_owned(),
        other => other.to_owned(),
    };
    Locale::ALL.into_iter().find(|l| l.tag() == language)
}

/// An embedded Fluent file failed to load. The repository tests and the
/// `just i18n` check make this unreachable in a release build.
#[derive(Debug)]
pub struct LoadError {
    locale: Locale,
    file: &'static str,
    detail: String,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "i18n/{}/{}: {}", self.locale, self.file, self.detail)
    }
}

impl std::error::Error for LoadError {}

type Bundle = FluentBundle<FluentResource>;

fn bundle(locale: Locale) -> Result<Bundle, LoadError> {
    bundle_from(locale, locale.sources())
}

fn bundle_from(locale: Locale, sources: &[(&'static str, &str)]) -> Result<Bundle, LoadError> {
    let id: LanguageIdentifier = locale.tag().parse().map_err(|e| LoadError {
        locale,
        file: "-",
        detail: format!("invalid language tag: {e}"),
    })?;
    let mut bundle = FluentBundle::new_concurrent(vec![id]);
    for &(file, source) in sources {
        let resource =
            FluentResource::try_new(source.to_owned()).map_err(|(_, errors)| LoadError {
                locale,
                file,
                detail: format!(
                    "{} syntax error(s), first: {:?}",
                    errors.len(),
                    errors.first()
                ),
            })?;
        bundle
            .add_resource(resource)
            .map_err(|errors: Vec<FluentError>| LoadError {
                locale,
                file,
                detail: format!(
                    "{} duplicate id(s), first: {:?}",
                    errors.len(),
                    errors.first()
                ),
            })?;
    }
    Ok(bundle)
}

/// Formats messages in one locale, falling back to English per key.
///
/// `Localizer` is `Send + Sync`; build it once and share it.
pub struct Localizer {
    locale: Locale,
    /// The chosen locale first, then English (once).
    chain: Vec<Bundle>,
}

impl fmt::Debug for Localizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Localizer")
            .field("locale", &self.locale)
            .finish_non_exhaustive()
    }
}

impl Localizer {
    /// Loads the embedded texts for `locale` and for the English fallback.
    pub fn try_new(locale: Locale) -> Result<Self, LoadError> {
        let mut chain = vec![bundle(locale)?];
        if locale != Locale::FALLBACK {
            chain.push(bundle(Locale::FALLBACK)?);
        }
        Ok(Self { locale, chain })
    }

    /// Builds a localizer from given sources instead of the embedded files
    /// (tests only): `primary` for `locale`, `fallback` for English.
    #[cfg(test)]
    fn from_sources(
        locale: Locale,
        primary: &[(&'static str, &str)],
        fallback: &[(&'static str, &str)],
    ) -> Result<Self, LoadError> {
        Ok(Self {
            locale,
            chain: vec![
                bundle_from(locale, primary)?,
                bundle_from(Locale::FALLBACK, fallback)?,
            ],
        })
    }

    /// Like [`Localizer::try_new`], but never fails: if the requested locale
    /// cannot be loaded, English is used, and if that fails too, every
    /// lookup returns its key. Neither can happen with files that pass
    /// `just i18n`.
    pub fn new(locale: Locale) -> Self {
        Self::try_new(locale)
            .or_else(|_| Self::try_new(Locale::FALLBACK))
            .unwrap_or(Self {
                locale: Locale::FALLBACK,
                chain: Vec::new(),
            })
    }

    /// [`negotiate`] followed by [`Localizer::new`].
    pub fn negotiate<S: AsRef<str>>(requested: &[S]) -> Self {
        Self::new(negotiate(requested))
    }

    /// The locale chosen for this localizer.
    pub fn locale(&self) -> Locale {
        self.locale
    }

    /// Formats the message `id`, or its attribute with `id.attribute`.
    ///
    /// Returns `None` if no locale in the chain has the message.
    pub fn try_format(&self, id: &str, args: Option<&FluentArgs<'_>>) -> Option<String> {
        let (message_id, attribute) = match id.split_once('.') {
            Some((m, a)) => (m, Some(a)),
            None => (id, None),
        };
        self.chain.iter().find_map(|bundle| {
            let message = bundle.get_message(message_id)?;
            let pattern = match attribute {
                Some(name) => message.get_attribute(name)?.value(),
                None => message.value()?,
            };
            // Errors (for example a missing argument) leave a visible
            // `{$name}` in the text; that is the documented Fluent fallback.
            let mut errors = Vec::new();
            let text: Cow<'_, str> = bundle.format_pattern(pattern, args, &mut errors);
            Some(text.into_owned())
        })
    }

    /// Formats the message `id`; returns `id` itself if no locale has it,
    /// so a missing text is visible instead of fatal.
    pub fn format(&self, id: &str, args: Option<&FluentArgs<'_>>) -> String {
        self.try_format(id, args).unwrap_or_else(|| id.to_owned())
    }
}

#[cfg(test)]
mod tests;
