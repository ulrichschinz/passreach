// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Mounts a page of the extension: theme before the first paint, the I-01
// localizer for the browser's languages, reduced motion from the system.

import { render, type ComponentChildren } from "preact";
import { localizerFor, type Localizer } from "../i18n";
import { TextContext } from "../ui";
import { reportActivity } from "./activity";
import "./app.css";

export type ThemeChoice = "system" | "nacht" | "papier";

const THEME_KEY = "pr.theme";

/** The stored theme choice (not secret, so plain localStorage: it is read synchronously before the first paint). */
export function themeChoice(): ThemeChoice {
  try {
    const v = window.localStorage.getItem(THEME_KEY);
    return v === "nacht" || v === "papier" ? v : "system";
  } catch {
    return "system";
  }
}

export function applyTheme(choice: ThemeChoice): void {
  const root = document.documentElement;
  if (choice === "system") delete root.dataset["theme"];
  else root.dataset["theme"] = choice;
}

export function setThemeChoice(choice: ThemeChoice): void {
  try {
    window.localStorage.setItem(THEME_KEY, choice);
  } catch {
    // Storage refused (private mode): the choice holds for this page only.
  }
  applyTheme(choice);
}

export type LanguageChoice = "system" | "de" | "en";

const LANGUAGE_KEY = "pr.language";

/** The stored language choice (not secret; read synchronously before the first render). */
export function languageChoice(): LanguageChoice {
  try {
    const v = window.localStorage.getItem(LANGUAGE_KEY);
    return v === "de" || v === "en" ? v : "system";
  } catch {
    return "system";
  }
}

/** Stores the choice; the caller reloads so every text is rendered again. */
export function setLanguageChoice(choice: LanguageChoice): void {
  try {
    if (choice === "system") window.localStorage.removeItem(LANGUAGE_KEY);
    else window.localStorage.setItem(LANGUAGE_KEY, choice);
  } catch {
    // Storage refused (private mode): the browser's languages stay in use.
  }
}

/** The page's localizer; one per page: the chosen language, else the browser's. */
export const l10n: Localizer = (() => {
  const choice = languageChoice();
  return choice === "system" ? localizerFor() : localizerFor([choice]);
})();

export function mount(page: string, app: () => ComponentChildren): void {
  applyTheme(themeChoice());
  document.documentElement.lang = l10n.locale;
  document.body.dataset["page"] = page;
  reportActivity();
  const root = document.getElementById("app");
  if (root === null) throw new Error(`${page}: no #app element`);
  render(<TextContext.Provider value={l10n}>{app()}</TextContext.Provider>, root);
}
