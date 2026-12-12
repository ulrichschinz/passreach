// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Unit tests of the TypeScript loader. They need no browser page; they run
// in Playwright's Node process (once per configured browser project).

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { createLocalizer, FALLBACK, LOCALES, negotiate, type Sources } from "../src/i18n/core";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../../i18n");

function read(lang: string): string[] {
  const dir = join(root, lang);
  return readdirSync(dir)
    .filter((f) => f.endsWith(".ftl"))
    .sort()
    .map((f) => readFileSync(join(dir, f), "utf8"));
}

const sources: Sources = { en: read("en"), de: read("de") };
const plain = (s: string) => s.replace(/[⁨⁩]/g, "");

test("negotiation uses the language subtag and falls back to English", () => {
  expect(negotiate(["de-DE"])).toBe("de");
  expect(negotiate(["fr-FR", "de"])).toBe("de");
  expect(negotiate(["en-GB", "de"])).toBe("en");
  expect(negotiate(["fr", "it"])).toBe("en");
  expect(negotiate([])).toBe(FALLBACK);
  expect(LOCALES).toEqual(["en", "de"]);
});

test("both locales load the repository files without errors", () => {
  for (const locale of LOCALES) {
    const l = createLocalizer(locale, sources);
    expect(l.loadErrors).toEqual([]);
    expect(l.locale).toBe(locale);
  }
});

test("the example sentences of docs/09 §6.7 come out verbatim", () => {
  const de = createLocalizer("de", sources);
  expect(de.format("lock-title")).toBe("Dein Tresor ist zu.");
  expect(de.format("popup-copied")).toBe("Kopiert. In 30 Sekunden wieder weg.");
  expect(de.format("popup-wrong-site")).toBe(
    "Diese Seite ist nicht die, für die der Eintrag gespeichert wurde.",
  );
  expect(de.format("conn-identity-title")).toBe("Der Server antwortet, aber er ist nicht deiner.");
  expect(createLocalizer("en", sources).format("lock-title")).toBe("Your vault is locked.");
});

test("plural forms follow the locale", () => {
  const de = createLocalizer("de", sources);
  expect(plain(de.format("lock-attempts", { count: 1 }))).toBe("Bisher ein Versuch.");
  expect(plain(de.format("lock-attempts", { count: 4 }))).toBe("Bisher 4 Versuche.");
  const en = createLocalizer("en", sources);
  expect(plain(en.format("lock-attempts", { count: 1 }))).toBe("One attempt so far.");
  expect(plain(en.format("lock-attempts", { count: 0 }))).toBe("0 attempts so far.");
  expect(plain(en.format("lock-wait", { seconds: 1 }))).toBe("Try again in one second.");
});

test("variables are isolated and terms resolve", () => {
  const de = createLocalizer("de", sources);
  const text = de.format("conn-dns-body", { host: "‮moc.knab" });
  expect(text.startsWith("⁨‮moc.knab⁩ ist in diesem Netz")).toBe(true);
  // @fluent/bundle also isolates term references; fluent-rs does not (ADR 0423).
  expect(de.format("popup-page-save-hint")).toBe("In \u2068PassReach\u2069 speichern?");
});

test("missing keys fall back to English, then to the key", () => {
  const l = createLocalizer("de", {
    de: ["only-de = Nur deutsch\nboth = Beide\n"],
    en: ["only-en = English only\nboth = Both\nwith-attr = x\n    .label = Label\n"],
  });
  expect(l.format("both")).toBe("Beide");
  expect(l.format("only-de")).toBe("Nur deutsch");
  expect(l.format("only-en")).toBe("English only");
  expect(l.format("with-attr.label")).toBe("Label");
  expect(l.tryFormat("with-attr.missing")).toBeUndefined();
  expect(l.tryFormat("nowhere")).toBeUndefined();
  expect(l.format("nowhere")).toBe("nowhere");
});

test("a missing argument stays visible and duplicates are reported", () => {
  const en = createLocalizer("en", sources);
  expect(plain(en.format("status-pending"))).toBe("{$count} pending");
  const dup = createLocalizer("de", { de: ["a = 1\na = 2\n"], en: [] });
  expect(dup.loadErrors.length).toBe(1);
  expect(dup.format("a")).toBe("1");
});

// --- Same output as the Rust loader (golden file from pr-i18n's tests) ---------

interface Golden {
  negotiation: [string, string][];
  cases: { locale: "en" | "de"; id: string; args: Record<string, string | number>; text: string }[];
}
const golden = JSON.parse(readFileSync(join(root, "testdata/golden.json"), "utf8")) as Golden;

test("negotiation matches the Rust loader on every table entry", () => {
  expect(golden.negotiation.length).toBeGreaterThan(20);
  for (const [tag, want] of golden.negotiation) {
    expect(negotiate([tag]), JSON.stringify(tag)).toBe(want);
  }
});

test("every message formats exactly as in Rust, numbers included", () => {
  expect(golden.cases.length).toBeGreaterThan(300);
  const localizers = { en: createLocalizer("en", sources), de: createLocalizer("de", sources) };
  for (const c of golden.cases) {
    const args = Object.keys(c.args).length > 0 ? c.args : undefined;
    // @fluent/bundle also isolates term references; fluent-rs does not.
    const ts = localizers[c.locale].format(c.id, args).replaceAll("⁨PassReach⁩", "PassReach");
    expect(ts, `${c.locale} ${c.id} ${JSON.stringify(c.args)}`).toBe(c.text);
  }
});

test("numbers print without digit grouping in both locales", () => {
  const de = createLocalizer("de", sources);
  expect(plain(de.format("status-pending", { count: 1234 }))).toBe("1234 ausstehend");
  expect(plain(de.format("status-pending", { count: 1.5 }))).toBe("1.5 ausstehend");
});

test("odd inputs never throw", () => {
  const de = createLocalizer("de", sources);
  expect(negotiate(undefined as unknown as string[])).toBe("en");
  expect(negotiate([null, 123, "de"])).toBe("de");
  expect(de.tryFormat("lock-title.constructor")).toBeUndefined();
  expect(de.tryFormat("lock-title.__proto__")).toBeUndefined();
  const evil = { toString: () => { throw new Error("boom"); } } as unknown as string;
  expect(() => de.format("conn-dns-body", { host: evil })).not.toThrow();
});
