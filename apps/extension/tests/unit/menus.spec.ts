// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Context menu, keyboard commands and address bar (E-05): the entries,
// the action ids shared with the manifest's commands, and the matching.

import { expect, test } from "@playwright/test";
import { ACTIONS, escapeXml, isAction, menuEntries, omniboxMatches } from "../../src/background/menu-items";
import { createLocalizer, SOURCES_FOR_TEST } from "./localizer-sources";
import { manifest } from "../../build/manifest.mjs";

test("menu: four fills, a separator, the generator; editable fields only; texts in both languages", () => {
  for (const lang of ["en", "de"] as const) {
    const t = createLocalizer(lang, SOURCES_FOR_TEST);
    const entries = menuEntries(t);
    expect(entries.map((e) => e.id)).toEqual(["fill-login", "fill-username", "fill-password", "fill-otp", "sep-generate", "generate-password"]);
    for (const e of entries) {
      expect(e.contexts).toEqual(["editable"]);
      if (e.type !== "separator") expect(e.title).not.toMatch(/^menu-/);
    }
  }
  expect(menuEntries(createLocalizer("de", SOURCES_FOR_TEST))[2]?.title).toBe("Passwort ausfüllen");
});

test("every action is a command of both manifests, with contextMenus and the omnibox keyword", () => {
  for (const browser of ["chromium", "firefox"] as const) {
    const m = manifest(browser, { manifest: "0.0.1", name: "0.0.1" }) as unknown as { commands: Record<string, unknown>; permissions: string[]; omnibox: { keyword: string } };
    for (const a of ACTIONS) expect(Object.keys(m.commands)).toContain(a);
    expect(m.permissions).toContain("contextMenus");
    expect(m.omnibox.keyword).toBe("pr");
  }
  expect(isAction("fill-otp")).toBe(true);
  expect(isAction("_execute_action")).toBe(false);
  expect(isAction(3)).toBe(false);
});

test("address bar: title or host, case-insensitive, at most five; nothing for empty input", () => {
  const items = Array.from({ length: 8 }, (_, i) => ({ id: `id${String(i)}`, name: `Mail ${String(i)}`, host: i === 0 ? "example.org" : undefined }));
  expect(omniboxMatches(items, "  ")).toEqual([]);
  expect(omniboxMatches(items, "MAIL")).toHaveLength(5);
  expect(omniboxMatches(items, "example").map((i) => i.id)).toEqual(["id0"]);
  expect(escapeXml(`a<b>&"c'`)).toBe("a&lt;b&gt;&amp;&quot;c&apos;");
});
