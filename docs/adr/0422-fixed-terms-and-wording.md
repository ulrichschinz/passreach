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
- Connection errors are read by family members, not admins. Each one says
  what happened, what to try, and ends with the same fallback: „Sag der
  Person Bescheid, die den Server betreibt.“ / “Tell the person who runs the
  server.” Jargon is explained where it appears (VPN as remote access to
  the home network, a certificate as the server's ID card) or avoided
  (port, firewall, proxy, service). A certificate warning never suggests
  installing anything; it says to install nothing and to ask.
- `diag-vault-behind` (harmless: the server lacks changes this device has
  and gets them again, nothing to do) and `conn-rollback-body` (warning:
  the server shows a state that contradicts what this device knows) are
  worded so that they cannot be confused.
- "Login" means saved site credentials (`popup-save-manual` „Dieses Login
  speichern“ / “Save this login”); „Anmeldung“ / “sign-in” means the
  device's session with the server.
- English avoids contractions and writes the ellipsis without a space
  (“Unlocking…”). German follows Duden: a space before „…“ after a
  complete word („Wird entsperrt …“). The check enforces both and rejects
  three dots (rule `ellipsis`, ADR 0421).
- Security-relevant advice errs on the side of doing nothing: after an
  identity mismatch the user changes nothing and adds the device again only
  if the person who runs the server confirms it was set up again; a
  certificate issued for another name ends the connection without asking
  the user to check spelling or to connect anyway. User texts do not name `passreach-admin`; they
  refer to the person who runs the server. The product name is always
  `{ -brand-name }`. "du musst" joins the forbidden German phrases.
- `$port` is passed as a string, so no loader can group its digits.
- `$host` in connection errors is always the server name from setup, never
  a value the server sends (stated in the file).

## Consequences
Packages that add screens add their keys in both languages and must pass
the term list; a needed new term goes into `i18n/terms.toml` with its
English equivalent.
