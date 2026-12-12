# 0422 — Fixed terms, their English equivalents and the first strings

- Status: accepted
- Date: 2026-12-12
- Work package: I-01

## Context
docs/09 §6.7 fixes German terms and the voice, but gives no English
equivalents and does not decide a few words the first screens need.

## Decision
- English equivalents: Tresor → vault, Eintrag → item, Siegel → seal,
  Heimsiegel → home seal, Code → code (TOTP only), Notfallkit → emergency
  kit, Gerät → device, Sicherheitsnummer → safety number.
- Two further fixed terms: Master-Passwort → master password (the spelling
  docs/09 uses; "Masterpasswort" is forbidden), and Fingerabdruck →
  fingerprint for the server fingerprint shown during setup and in the
  identity error (German UI avoids the loanword "Fingerprint").
- English UI uses US spelling and sentence case; German uses typographic
  quotes „…“, English “…”; both use the ellipsis character.
- The example sentences of docs/09 §6.7 are used verbatim, including the
  fixed "30 Sekunden" in „Kopiert. In 30 Sekunden wieder weg.“ (docs/07
  §4.2 also fixes 30 s). If the time becomes configurable, a new key with
  a variable replaces it.
- "Sie" and its forms are forbidden case-sensitively in German, which also
  rules out a capitalised „Sie“ meaning "it/they" at the start of a
  sentence; such sentences are rephrased. Blame and filler words
  ("Ups", "Leider", "oops", "unfortunately", "you must") are forbidden.
- The seed covers the lock screen, the status thread and diagnosis, the
  popup, the connection errors for VPN, DNS, TLS and server identity, the
  five setup steps and the safety-number check of pairing: 150 messages and
  one term (`-brand-name`) per language. Command words for the reach line,
  strength labels and the extension mode were left to their packages to
  stay within the size of this card.
- `$host` in connection errors is always the server name from setup, never
  a value the server sends (stated in the file).

## Consequences
Packages that add screens add their keys in both languages and must pass
the term list; a needed new term goes into `i18n/terms.toml` with its
English equivalent.
