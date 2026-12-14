// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Adopted from the D-01 design critique (round 1): the critic's own probe
// of the pattern book, kept so the next critique starts from the same
// measurements. Changes from the original: output goes to
// target/pattern-book/review/ instead of a temporary folder, the logged
// findings are now also asserted, and the code passes the project's lint.

import { expect, test, type Page } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const out = resolve(dirname(fileURLToPath(import.meta.url)), "../../../target/pattern-book/review");
mkdirSync(out, { recursive: true });
const log = (name: string, data: unknown) => {
  writeFileSync(`${out}/${name}.json`, JSON.stringify(data, null, 2));
};

async function open(page: Page, query: string) {
  await page.goto(`/patterns.html?${query}`);
  await expect(page.getByRole("heading", { level: 1, name: "Musterbuch" })).toBeVisible();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
}

for (const theme of ["nacht", "papier"]) {
  for (const text of ["100", "200"]) {
    test(`popup real size ${theme} ${text}`, async ({ page, browserName }) => {
      await page.setViewportSize({ width: 1400, height: 1000 });
      await open(page, `theme=${theme}&text=${text}`);
      const popups = page.locator(".pr-popup");
      const m = await popups.evaluateAll((els) =>
        els.map((e) => {
          const r = e.getBoundingClientRect();
          const s = e.querySelector(".pr-popup__scroll");
          return { w: r.width, h: r.height, scrollClient: s?.clientHeight ?? 0, scrollHeight: s?.scrollHeight ?? 0 };
        }),
      );
      log(`${browserName}-${theme}-${text}-popup-metrics`, m);
      for (const p of m) expect([p.w, p.h]).toEqual([380, 560]);
      const n = await popups.count();
      for (let i = 0; i < n; i++) {
        await popups.nth(i).screenshot({ path: `${out}/${browserName}-${theme}-${text}-popup${String(i)}.png` });
      }
    });
  }
}

test("network: only local requests, every font loaded", async ({ page, browserName }) => {
  const urls: string[] = [];
  page.on("request", (r) => urls.push(r.url()));
  await open(page, "theme=both");
  await page.waitForLoadState("networkidle");
  const external = urls.filter((u) => !u.startsWith(`http://127.0.0.1:${process.env["PR_EXT_PORT"] ?? "4173"}/`) && !u.startsWith("data:"));
  log(`${browserName}-network`, external);
  expect(external).toEqual([]);
  const fonts = await page.evaluate(() => Array.from(document.fonts).map((f) => `${f.family} ${f.status}`));
  log(`${browserName}-fonts`, fonts);
  for (const f of fonts) expect(f).toMatch(/loaded$/);
});

test("focus ring on every focusable: 2 px, 2 px offset", async ({ page, browserName }) => {
  await open(page, "theme=papier");
  const bad: string[] = [];
  const els = page.locator(".pb-sheet button, .pb-sheet input, .pb-sheet [tabindex='0']");
  const n = await els.count();
  for (let i = 0; i < n; i++) {
    const el = els.nth(i);
    if (!(await el.isVisible()) || (await el.isDisabled().catch(() => false))) continue;
    await el.focus();
    const s = await page.evaluate(() => {
      let e = document.activeElement as HTMLElement | null;
      const first = e;
      // The ring may be drawn on a :focus-within wrapper.
      while (e !== null) {
        const cs = getComputedStyle(e);
        if (cs.outlineStyle !== "none" && parseFloat(cs.outlineWidth) > 0) {
          return { tag: first?.className ?? "", on: e.className, w: cs.outlineWidth, off: cs.outlineOffset };
        }
        e = e.parentElement;
        if (e?.classList.contains("pb-sheet") === true) break;
      }
      return { tag: first?.className ?? "", on: null, w: "", off: "" };
    });
    if (s.on === null || s.w !== "2px" || s.off !== "2px") bad.push(JSON.stringify(s));
  }
  log(`${browserName}-focus`, { total: n, bad });
  expect(bad).toEqual([]);
});

test("grid, radii, fonts, motion", async ({ page, browserName }) => {
  await open(page, "theme=nacht");
  const r = await page.evaluate(() => {
    const off: string[] = [];
    const props = ["paddingTop", "paddingRight", "paddingBottom", "paddingLeft", "marginTop", "marginBottom", "marginLeft", "marginRight", "rowGap", "columnGap"] as const;
    for (const el of Array.from(document.querySelectorAll<HTMLElement>(".pb-sheet [class*='pr-']"))) {
      const cs = getComputedStyle(el);
      for (const p of props) {
        const v = parseFloat(cs[p]);
        // The lock screen is centred with margin-block: auto (popup.css), an
        // offset left over by the layout, not a spacing value.
        const centred = el.classList.contains("pr-lock") && (p === "marginTop" || p === "marginBottom");
        if (!centred && !Number.isNaN(v) && v !== 0 && v % 4 !== 0 && ![1, 2, 3].includes(v)) off.push(`${String(el.getAttribute("class")).split(" ")[0] ?? ""} ${p}=${cs[p]}`);
      }
    }
    const shadows = Array.from(document.querySelectorAll<HTMLElement>(".pb-sheet *"))
      .map((e) => `${String(e.getAttribute("class")).split(" ")[0] ?? ""}=${getComputedStyle(e).boxShadow}`)
      .filter((s) => !s.endsWith("=none") && !s.includes("inset"));
    return { offGrid: Array.from(new Set(off)), dropShadows: Array.from(new Set(shadows)) };
  });
  log(`${browserName}-metrics`, r);
  expect(r.offGrid).toEqual([]);
  // Outer shadows only on floating layers: the menu, the key list, and the
  // brass bands' 1 px ink edges (which are lines, not shadows).
  for (const s of r.dropShadows) expect(s).toMatch(/^(pr-menu__list|pr-thread__keys-list|pr-entry|pr-totp__flame|pr-slip__wick|pr-entry-section__title)=/);
});

test("Docht flip and password colours", async ({ page, browserName }) => {
  await open(page, "theme=nacht");
  await page.getByRole("button", { name: "Neuer Code" }).first().click();
  await page.waitForTimeout(30);
  const flips = await page.locator(".pr-totp__char--flip").evaluateAll((els) => els.map((e) => getComputedStyle(e).animationName));
  const colors = await page.evaluate(() => {
    const g = (s: string) => {
      const e = document.querySelector(s);
      return e === null ? null : getComputedStyle(e).color;
    };
    return { digit: g(".pr-pw__c--digit"), symbol: g(".pr-pw__c--symbol"), letter: g(".pr-pw__c--letter") };
  });
  log(`${browserName}-docht`, { flips, colors });
  expect(flips.length).toBeGreaterThan(0);
  expect(new Set(Object.values(colors)).size).toBe(3);
});

test("the slip's live region exists before any message", async ({ page, browserName }) => {
  await open(page, "theme=nacht");
  const r = await page
    .locator(".pr-popup .pr-slip-region")
    .first()
    .evaluate((e) => ({ role: e.getAttribute("role"), live: e.getAttribute("aria-live"), empty: e.textContent === "" }));
  log(`${browserName}-toast`, r);
  expect(r).toEqual({ role: "status", live: "polite", empty: true });
});
