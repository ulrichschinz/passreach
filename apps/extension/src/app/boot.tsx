// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Mounts a page of the extension: theme before the first paint, the I-01
// localizer for the browser's languages, reduced motion from the system.

import { render, type ComponentChildren } from "preact";
import { localizerFor, type Localizer } from "../i18n";
import { TextContext } from "../ui";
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

/** The page's localizer; one per page. */
export const l10n: Localizer = localizerFor();

export function mount(page: string, app: () => ComponentChildren): void {
  applyTheme(themeChoice());
  document.documentElement.lang = l10n.locale;
  document.body.dataset["page"] = page;
  const root = document.getElementById("app");
  if (root === null) throw new Error(`${page}: no #app element`);
  render(<TextContext.Provider value={l10n}>{app()}</TextContext.Provider>, root);
}
