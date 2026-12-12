// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/**
 * Locale negotiation and message formatting over Fluent sources (ADR 0423).
 *
 * This module is pure: it gets the `.ftl` texts as strings and never loads
 * anything. `./index.ts` feeds it the files Vite bundles from `i18n/`.
 * Behaviour matches the Rust loader `pr-i18n` (ADR 0420): the same
 * negotiation rules, fallback to English per key, then the key itself;
 * isolation marks around variables; numbers without digit grouping. A
 * golden file written by the Rust tests (`i18n/testdata/golden.json`)
 * proves that both give the same text.
 */

import { FluentBundle, FluentNumber, FluentResource, type FluentVariable } from "@fluent/bundle";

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

const ALIASES: Readonly<Record<string, string>> = { deu: "de", ger: "de", eng: "en" };

/** The supported locale named by the language subtag of one tag, if any. */
function languageOf(tag: string): Locale | undefined {
  const trimmed = tag.trim().replace(/[-_]+$/, "");
  const first = trimmed.split(/[-_.@]/, 1)[0] ?? "";
  if (!/^[A-Za-z]{2,3}$/.test(first)) return undefined;
  const lower = first.toLowerCase();
  const language = ALIASES[lower] ?? lower;
  return isLocale(language) ? language : undefined;
}

/**
 * Picks the supported locale for preferred language tags, most preferred
 * first. Same rules as `pr_i18n::negotiate`: an item may be one tag
 * (`navigator.languages`), a POSIX locale (`de_DE.UTF-8`), a colon list
 * (`de:en`) or an Accept-Language value ordered by `q` (`q=0` excludes).
 * Only the language subtag counts; without a match the result is English.
 * Anything that is not an array of strings is ignored.
 */
export function negotiate(requested: readonly unknown[]): Locale {
  if (!Array.isArray(requested)) return FALLBACK;
  const candidates: { q: number; order: number; tag: string }[] = [];
  for (const item of requested) {
    if (typeof item !== "string") continue;
    for (const entry of item.split(/[,:]/)) {
      const [tag = "", ...params] = entry.split(";");
      let q = 1;
      for (const param of params) {
        const p = param.trim();
        if (p.startsWith("q=")) {
          const value = p.slice(2).trim();
          // Like Rust's f64 parsing: a plain decimal number, else invalid.
          q = /^(\d+\.?\d*|\.\d+)$/.test(value) ? Number(value) : -1;
        }
      }
      if (q > 0 && q <= 1) candidates.push({ q, order: candidates.length, tag });
    }
  }
  candidates.sort((a, b) => b.q - a.q || a.order - b.order);
  for (const c of candidates) {
    const found = languageOf(c.tag);
    if (found !== undefined) return found;
  }
  return FALLBACK;
}

/**
 * A number that prints like the Rust loader: no digit grouping and a dot as
 * decimal separator ("8443", "1.5"), while plural selection still uses the
 * locale's rules.
 */
class PlainNumber extends FluentNumber {
  override toString(): string {
    return String(this.value);
  }
}

function plainArgs(args: Args | undefined): Record<string, FluentVariable> | null {
  if (args === undefined) return null;
  const out: Record<string, FluentVariable> = {};
  for (const [name, value] of Object.entries(args)) {
    out[name] = typeof value === "number" ? new PlainNumber(value) : value;
  }
  return out;
}

/** Formats messages in one locale with a per-key fallback to English. */
export interface Localizer {
  readonly locale: Locale;
  /** Problems found while loading (duplicate ids); empty normally. */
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
    const values = plainArgs(args);
    for (const bundle of chain) {
      const message = bundle.getMessage(messageId);
      if (message === undefined) continue;
      // Own properties only: "lock-title.constructor" must not reach Object.prototype.
      const pattern =
        attribute === undefined
          ? message.value
          : Object.hasOwn(message.attributes, attribute)
            ? message.attributes[attribute]
            : undefined;
      if (pattern === undefined || pattern === null) continue;
      // Errors (a missing argument) leave a visible `{$name}`, as in Rust.
      // A value that throws while being printed must not break the caller.
      try {
        return bundle.formatPattern(pattern, values, []);
      } catch {
        return undefined;
      }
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
