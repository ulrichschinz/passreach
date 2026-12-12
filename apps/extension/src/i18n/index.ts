// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="vite/client" />

/**
 * The extension's user texts: the Fluent files from the repository's
 * `i18n/` directory, inlined into the bundle by Vite at build time. Nothing
 * is loaded over the network or from the extension package at run time.
 */

import { createLocalizer, LOCALES, negotiate, type Locale, type Localizer, type Sources } from "./core";

export { negotiate, createLocalizer, LOCALES, FALLBACK } from "./core";
export type { Args, Locale, Localizer, Sources } from "./core";

const files = import.meta.glob<string>("../../../../i18n/*/*.ftl", {
  query: "?raw",
  import: "default",
  eager: true,
});

function collect(): Sources {
  const sources: Record<Locale, string[]> = { en: [], de: [] };
  // Sorted by path, so the order is the same in every build.
  for (const path of Object.keys(files).sort()) {
    const match = /\/i18n\/([a-z]+)\/[^/]+\.ftl$/.exec(path);
    const lang = match?.[1];
    const text = files[path];
    if (lang !== undefined && text !== undefined && (LOCALES as readonly string[]).includes(lang)) {
      sources[lang as Locale].push(text);
    }
  }
  return sources;
}

/** The bundled sources of every supported locale. */
export const SOURCES: Sources = collect();

/** A localizer for the browser's preferred languages. */
export function localizerFor(languages: readonly string[] = navigator.languages): Localizer {
  return createLocalizer(negotiate(languages), SOURCES);
}
