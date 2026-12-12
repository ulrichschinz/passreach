// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/**
 * Locale negotiation and message formatting over Fluent sources (ADR 0423).
 *
 * This module is pure: it gets the `.ftl` texts as strings and never loads
 * anything. `./index.ts` feeds it the files Vite bundles from `i18n/`.
 * Behaviour matches the Rust loader `pr-i18n` (ADR 0420): language subtag
 * negotiation, fallback to English per key, then the key itself; isolation
 * marks around placeables.
 */

import { FluentBundle, FluentResource, type FluentVariable } from "@fluent/bundle";

/** Supported locales, the fallback first. */
export const LOCALES = ["en", "de"] as const;
export type Locale = (typeof LOCALES)[number];
export const FALLBACK: Locale = "en";

/** Fluent sources per locale: the content of every `.ftl` file. */
export type Sources = Readonly<Record<Locale, readonly string[]>>;

/** Arguments for placeables such as `{ $count }`. */
export type Args = Readonly<Record<string, FluentVariable>>;

function isLocale(tag: string): tag is Locale {
  return (LOCALES as readonly string[]).includes(tag);
}

/**
 * Picks the supported locale for preferred language tags, most preferred
 * first (for example `navigator.languages`). Only the language subtag
 * counts (`de-AT` → `de`); without a match the result is English.
 */
export function negotiate(requested: readonly string[]): Locale {
  for (const tag of requested) {
    const language = tag.trim().split(/[-_.@]/, 1)[0]?.toLowerCase() ?? "";
    if (/^[a-z]{2,3}$/.test(language) && isLocale(language)) {
      return language;
    }
  }
  return FALLBACK;
}

/** Formats messages in one locale with a per-key fallback to English. */
export interface Localizer {
  readonly locale: Locale;
  /** Problems found while loading (syntax errors, duplicate ids); empty normally. */
  readonly loadErrors: readonly string[];
  /** Formats `id` or `id.attribute`; `undefined` if no locale has it. */
  tryFormat(id: string, args?: Args): string | undefined;
  /** Formats `id` or `id.attribute`; returns `id` itself if no locale has it. */
  format(id: string, args?: Args): string;
}

function buildBundle(locale: Locale, sources: readonly string[], errors: string[]): FluentBundle {
  const bundle = new FluentBundle(locale);
  sources.forEach((text, index) => {
    const resource = new FluentResource(text);
    // FluentResource skips entries with syntax errors silently; such an
    // entry then looks like a missing key. The repository check
    // (`just i18n`) rejects syntax errors before any build.
    for (const err of bundle.addResource(resource)) {
      errors.push(`${locale} file #${String(index + 1)}: ${err.message}`);
    }
  });
  return bundle;
}

/** Builds a localizer for `locale` from the given sources. */
export function createLocalizer(locale: Locale, sources: Sources): Localizer {
  const loadErrors: string[] = [];
  const chain = [buildBundle(locale, sources[locale], loadErrors)];
  if (locale !== FALLBACK) {
    chain.push(buildBundle(FALLBACK, sources[FALLBACK], loadErrors));
  }

  function tryFormat(id: string, args?: Args): string | undefined {
    const dot = id.indexOf(".");
    const messageId = dot < 0 ? id : id.slice(0, dot);
    const attribute = dot < 0 ? undefined : id.slice(dot + 1);
    for (const bundle of chain) {
      const message = bundle.getMessage(messageId);
      if (message === undefined) continue;
      const pattern = attribute === undefined ? message.value : message.attributes[attribute];
      if (pattern === undefined || pattern === null) continue;
      // Errors (a missing argument) leave a visible `{$name}`, as in Rust.
      const errors: Error[] = [];
      return bundle.formatPattern(pattern, args ?? null, errors);
    }
    return undefined;
  }

  return {
    locale,
    loadErrors,
    tryFormat,
    format: (id, args) => tryFormat(id, args) ?? id,
  };
}
