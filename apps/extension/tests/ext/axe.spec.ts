// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// axe (WCAG 2.0/2.1 A and AA, 2.2 AA) on the extension's real views in both
// themes, in Chromium (09 §11 point 4, ADR 0444). axe needs a Playwright
// page, which only the Chromium driver has; Firefox runs the same views in
// views.spec.ts, and the components' axe runs in both browsers on the
// pattern book (patterns.spec.ts).

import AxeBuilder from "@axe-core/playwright";
import { send, waitFor, waitReady, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const POPUP = { width: 380, height: 560 };
const TAB = { width: 1280, height: 800 };

async function axe(d: ExtDriver, name: string) {
  if (d.page === undefined) throw new Error("no page");
  const result = await new AxeBuilder({ page: d.page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const summary = result.violations.map((v) => `${v.id}: ${v.help} (${String(v.nodes.length)}) ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(" | ")}`);
  expect(summary, `${name}: axe violations`).toEqual([]);
}

for (const scheme of ["dark", "light"] as const) {
  test.describe(scheme, () => {
    test.use({ extScheme: scheme });

    test("axe finds no violations in the views", async ({ driver: d }) => {
      test.skip(d.name !== "chromium", "axe needs a Playwright page (Chromium driver only)");
      test.setTimeout(120_000);
      await d.open("setup.html", TAB);
      await waitReady(d);
      await axe(d, "setup");

      await d.open("vault.html", TAB);
      await send(d, "demo.reset", { scenario: "locked", extraItems: 0 });
      await send(d, "demo.page", { url: "https://login.example.com/" });
      await d.open("popup.html", POPUP);
      expect(await waitReady(d)).toBe("lock");
      await axe(d, "popup lock");
      await d.open("vault.html", TAB);
      expect(await waitReady(d)).toBe("lock");
      await axe(d, "vault lock");

      await send(d, "lock.password", { password: "correct horse battery staple" });
      await d.open("popup.html", POPUP);
      expect(await waitReady(d)).toBe("list");
      await axe(d, "popup list");
      for (const [hash, ready] of [["", "items"], ["#health", "health"], ["#devices", "devices"], ["#settings", "settings"], ["#diagnosis", "diagnosis"]] as const) {
        await d.open(`vault.html${hash}`, TAB);
        await waitFor(d, (r) => document.body.dataset["ready"] === r, ready);
        await axe(d, `vault ${ready}`);
      }
      await d.open("vault.html", TAB);
      await waitFor(d, () => document.body.dataset["ready"] === "items", null);
      await d.press("ArrowDown", "Enter");
      await waitFor(d, () => document.body.dataset["ready"] === "item", null);
      await axe(d, "vault item");
    });
  });
}

// 09 §11 point 1: the views work at 200 % text, nothing scrolls sideways
// (both browsers; the screenshots go with the others).
test("at 200 % text nothing scrolls sideways", async ({ driver: d }) => {
  test.setTimeout(120_000);
  await d.open("vault.html", TAB);
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await send(d, "demo.page", { url: "https://login.verbraucherzentrale-niedersachsen.de/" });
  const views: [string, { width: number; height: number }, string][] = [
    ["popup.html", POPUP, "list"],
    ["vault.html", TAB, "items"],
    ["vault.html?in=panel", { width: 400, height: 800 }, "items"],
    ["vault.html#health", TAB, "health"],
    ["vault.html#devices", TAB, "devices"],
    ["vault.html#settings", TAB, "settings"],
    ["setup.html", TAB, "setup"],
  ];
  for (const [path, size, ready] of views) {
    await d.open(path, size);
    await waitFor(d, (r) => document.body.dataset["ready"] === r, ready);
    const wide = await d.evaluate(() => {
      document.documentElement.style.fontSize = "200%";
      return new Promise<string[]>((ok) =>
        requestAnimationFrame(() => {
          const doc = document.documentElement;
          const out: string[] = [];
          if (doc.scrollWidth > doc.clientWidth + 1) out.push(`page ${String(doc.scrollWidth)} > ${String(doc.clientWidth)}`);
          for (const el of Array.from(document.querySelectorAll<HTMLElement>("main, .pr-popup__scroll, .pr-vault__list, .pr-vault__detail"))) {
            if (el.scrollWidth > el.clientWidth + 1) out.push(`${el.className} ${String(el.scrollWidth)} > ${String(el.clientWidth)}`);
          }
          ok(out);
        }),
      );
    }, null);
    expect(wide, `${path} at 200 %`).toEqual([]);
  }
});
