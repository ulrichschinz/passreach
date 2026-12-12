// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// UI texts behind a small interface that work package I-01 replaces with its
// Fluent loader (ADR 0446). Message IDs are Fluent-style; placeholders use
// Fluent's `{ $name }` syntax so the catalogue can move into .ftl files
// unchanged. Texts follow docs/09 §6.7: du-form, short whole sentences, no
// exclamation marks, no blame. The four example sentences of §6.7 are quoted
// verbatim.

import { createContext } from "preact";
import { useContext } from "preact/hooks";

const de = {
  "vault-locked": "Dein Tresor ist zu.",
  "copied-toast": "Kopiert. In 30 Sekunden wieder weg.",
  "site-mismatch": "Diese Seite ist nicht die, für die der Eintrag gespeichert wurde.",
  "server-not-yours": "Der Server antwortet, aber er ist nicht deiner.",

  "reach-label": "Reichweite",
  "reach-placeholder": "Suchen oder > Befehl",
  "reach-mode-search": "Suche",
  "reach-mode-tag": "Tag",
  "reach-mode-command": "Befehl",
  "reach-results": "Treffer",
  "chip-new": "Neu",
  "chip-generator": "Generator",
  "chip-codes": "Codes",
  "section-here": "Hier",
  "section-related": "Verwandte Seiten",
  "section-recent": "Zuletzt benutzt",
  "related-this-page": "Diese Seite",
  "related-entry": "Eintrag",

  "key-enter": "Enter",
  "key-shift": "Umschalt",
  "key-alt": "Alt",
  "key-esc": "Esc",
  "key-mod": "Strg",
  "action-fill": "Füllen",
  "action-quick-view": "Schnellansicht",
  "action-back": "Zurück",
  "hint-password": "Passwort",
  "hint-username": "Benutzername",
  "hint-code": "Code",
  "hint-large": "Großanzeige",

  "field-show": "Zeigen",
  "field-hide": "Verdecken",
  "field-copy": "Kopieren",
  "field-copied": "Kopiert",
  "field-large": "Großanzeige",
  "field-hidden": "verdeckt",
  "large-display-label": "Großanzeige: { $length } Zeichen in Vierergruppen",
  "large-position": "Zeichen { $position }",
  "char-space": "Leerzeichen",

  "totp-label": "Code",
  "totp-remaining": "noch { $seconds } s",
  "totp-copy": "Code kopieren",

  "status-connected": "verbunden",
  "status-pending": "{ $count } ausstehend",
  "status-offline": "offline — Änderungen werden nachgereicht",
  "status-untrusted": "Server-Antworten werden abgelehnt",
  "status-untrusted-short": "Server nicht vertrauenswürdig",
  "status-what-to-do": "Was tun?",
  "status-open-diagnosis": "Diagnose öffnen",

  "wrong-password": "Das passt nicht.",
  "attempts": "Versuch { $count }",
  "empty-here": "Für diese Seite ist nichts gespeichert.",
  "create-login": "Login anlegen",

  "dialog-close": "Schließen",
  "cancel": "Abbrechen",
  "master-password": "Master-Passwort",
  "unlock": "Entsperren",
  "unlock-pin": "PIN",
  "unlock-passkey": "Passkey",
  "greeting-evening": "Guten Abend.",
  "revoke-title": "Gerät widerrufen",
  "revoke-body": "Das Gerät verliert sofort den Zugang zu deinem Tresor. Tipp seinen Namen ein, um zu bestätigen.",
  "revoke-name": "Name des Geräts",
  "revoke-confirm": "Widerrufen",
  "save-title": "In PassReach speichern?",
  "save": "Speichern",
  "save-not-now": "Nicht jetzt",
  "save-never": "Nie für diese Seite",
  "username": "Benutzername",
  "password": "Passwort",

  "menu-label": "Menü",
  "menu-lock": "Sperren",
  "menu-settings": "Einstellungen",
  "menu-open-vault": "Tresor öffnen",
} as const;

export type MessageId = keyof typeof de;
type Catalogue = Readonly<Record<MessageId, string>>;

const en: Catalogue = {
  "vault-locked": "Your vault is closed.",
  "copied-toast": "Copied. Gone again in 30 seconds.",
  "site-mismatch": "This page is not the one the entry was saved for.",
  "server-not-yours": "The server answers, but it is not yours.",

  "reach-label": "Reach",
  "reach-placeholder": "Search or > command",
  "reach-mode-search": "Search",
  "reach-mode-tag": "Tag",
  "reach-mode-command": "Command",
  "reach-results": "Results",
  "chip-new": "New",
  "chip-generator": "Generator",
  "chip-codes": "Codes",
  "section-here": "Here",
  "section-related": "Related sites",
  "section-recent": "Recently used",
  "related-this-page": "This page",
  "related-entry": "Entry",

  "key-enter": "Enter",
  "key-shift": "Shift",
  "key-alt": "Alt",
  "key-esc": "Esc",
  "key-mod": "Ctrl",
  "action-fill": "Fill",
  "action-quick-view": "Quick view",
  "action-back": "Back",
  "hint-password": "Password",
  "hint-username": "Username",
  "hint-code": "Code",
  "hint-large": "Large view",

  "field-show": "Show",
  "field-hide": "Hide",
  "field-copy": "Copy",
  "field-copied": "Copied",
  "field-large": "Large view",
  "field-hidden": "hidden",
  "large-display-label": "Large view: { $length } characters in groups of four",
  "large-position": "Character { $position }",
  "char-space": "space",

  "totp-label": "Code",
  "totp-remaining": "{ $seconds } s left",
  "totp-copy": "Copy code",

  "status-connected": "connected",
  "status-pending": "{ $count } pending",
  "status-offline": "offline — changes will be sent later",
  "status-untrusted": "Server replies are being rejected",
  "status-untrusted-short": "Server not trusted",
  "status-what-to-do": "What now?",
  "status-open-diagnosis": "Open diagnosis",

  "wrong-password": "That does not match.",
  "attempts": "Attempt { $count }",
  "empty-here": "Nothing is saved for this page.",
  "create-login": "Create login",

  "dialog-close": "Close",
  "cancel": "Cancel",
  "master-password": "Master password",
  "unlock": "Unlock",
  "unlock-pin": "PIN",
  "unlock-passkey": "Passkey",
  "greeting-evening": "Good evening.",
  "revoke-title": "Revoke device",
  "revoke-body": "The device loses access to your vault at once. Type its name to confirm.",
  "revoke-name": "Device name",
  "revoke-confirm": "Revoke",
  "save-title": "Save in PassReach?",
  "save": "Save",
  "save-not-now": "Not now",
  "save-never": "Never for this site",
  "username": "Username",
  "password": "Password",

  "menu-label": "Menu",
  "menu-lock": "Lock",
  "menu-settings": "Settings",
  "menu-open-vault": "Open vault",
};

export type Args = Readonly<Record<string, string | number>>;

/** What components need from I-01: a locale and a formatter. */
export interface Localizer {
  readonly locale: string;
  t: (id: MessageId, args?: Args) => string;
}

const catalogues: Readonly<Record<string, Catalogue>> = { de, en };

function format(pattern: string, locale: string, args?: Args): string {
  return pattern.replace(/\{ \$([a-z]+) \}/g, (_, name: string) => {
    const v = args?.[name];
    if (v === undefined) return `{$${name}}`;
    return typeof v === "number" ? v.toLocaleString(locale) : v;
  });
}

/** Built-in stand-in localizer; replaced by I-01's Fluent loader. */
export function builtinLocalizer(locale: "de" | "en"): Localizer {
  const cat = catalogues[locale] ?? de;
  return { locale, t: (id, args) => format(cat[id], locale, args) };
}

export const LocalizerContext = createContext<Localizer>(builtinLocalizer("de"));

/** The translate function of the nearest LocalizerContext. */
export function useT(): Localizer["t"] {
  return useContext(LocalizerContext).t;
}
