// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Pattern book checks (work package D-01, docs/09 §11): axe without
// violations in both themes and at 200 % text, at most one filled brass
// surface per view, no clipped text at 200 %, keyboard use of the popup,
// reduced motion. Screenshots for the design critique go to
// target/pattern-book/ (not committed; ADR 0444).

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const shots = resolve(dirname(fileURLToPath(import.meta.url)), "../../../target/pattern-book");
const themes = ["nacht", "papier"] as const;

async function open(page: Page, query: string) {
  await page.goto(`/patterns.html?${query}`);
  await expect(page.getByRole("heading", { level: 1, name: "Musterbuch" })).toBeVisible();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
}

async function axe(page: Page) {
  const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const summary = result.violations.map((v) => `${v.id}: ${v.help} (${String(v.nodes.length)}) ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join(" | ")}`);
  expect(summary, "axe violations").toEqual([]);
}

for (const theme of themes) {
  test(`axe finds no violations in theme ${theme}`, async ({ page }) => {
    await open(page, `theme=${theme}`);
    await axe(page);
  });

  test(`axe finds no violations in theme ${theme} at 200 % text`, async ({ page }) => {
    await open(page, `theme=${theme}&text=200`);
    await axe(page);
  });

  test(`no text is cut off at 200 % in theme ${theme}`, async ({ page }) => {
    await open(page, `theme=${theme}&text=200`);
    const clipped = await page.evaluate(() => {
      const out: string[] = [];
      const doc = document.documentElement;
      if (doc.scrollWidth > doc.clientWidth + 1) out.push(`page scrolls sideways: ${String(doc.scrollWidth)} > ${String(doc.clientWidth)}`);
      for (const el of Array.from(document.querySelectorAll<HTMLElement>(".pb-sheet *"))) {
        if (el.closest(".pr-visually-hidden, .pr-sigil, svg, .pb-popup__scroll") !== null) continue;
        const cs = getComputedStyle(el);
        const hides = cs.overflowX !== "visible" || cs.textOverflow === "ellipsis";
        if (hides && el.scrollWidth > el.clientWidth + 1 && el.textContent.trim() !== "") {
          out.push(`${el.className}: "${el.textContent.slice(0, 40)}"`);
        }
      }
      return out;
    });
    expect(clipped).toEqual([]);
  });

  test(`at most one filled brass surface per view in theme ${theme}`, async ({ page }) => {
    await open(page, `theme=${theme}`);
    const counts = await page.evaluate(() => {
      const views = [
        ...Array.from(document.querySelectorAll(".pb-popup")),
        ...Array.from(document.querySelectorAll(".pb-plate")).filter((p) => p.querySelector(".pb-popup") === null),
      ];
      return views.map((v) => v.querySelectorAll("[data-brass-fill]").length);
    });
    expect(counts.length).toBeGreaterThan(10);
    for (const c of counts) expect(c).toBeLessThanOrEqual(1);
  });

  test(`screenshots for the design critique, theme ${theme}`, async ({ page, browserName }) => {
    await page.setViewportSize({ width: 900, height: 900 });
    for (const text of ["100", "200"]) {
      await open(page, `theme=${theme}&text=${text}`);
      await page.screenshot({ path: `${shots}/${browserName}-${theme}-${text}.png`, fullPage: true });
    }
    await open(page, `theme=${theme}`);
    // The Reichweite line always has focus in the real popup (docs/09 §6.2).
    await page.locator(".pb-popup").first().getByRole("combobox").focus();
    await page.locator(".pb-popup").first().screenshot({ path: `${shots}/${browserName}-${theme}-popup.png` });
  });
}

test("both themes side by side, screenshot", async ({ page, browserName }) => {
  await page.setViewportSize({ width: 1500, height: 1000 });
  await open(page, "theme=both");
  await expect(page.locator("[data-sheet=nacht]")).toBeVisible();
  await expect(page.locator("[data-sheet=papier]")).toBeVisible();
  await page.screenshot({ path: `${shots}/${browserName}-both.png`, fullPage: true });
});

test("the popup works with the keyboard alone", async ({ page }) => {
  await open(page, "theme=nacht");
  const popup = page.locator(".pb-popup").first();
  const input = popup.getByRole("combobox");
  await input.focus();
  const first = await input.getAttribute("aria-activedescendant");
  await page.keyboard.press("ArrowDown");
  const second = await input.getAttribute("aria-activedescendant");
  expect(second).not.toBe(first);
  await expect(popup.locator(`[id="${second ?? ""}"]`)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Alt+KeyP");
  await expect(popup.getByRole("status").filter({ hasText: "Kopiert. In 30 Sekunden wieder weg." })).toBeVisible();
  await page.keyboard.type("> gen");
  await expect(popup.getByRole("option", { name: "> generieren" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(input).toHaveValue("");
  await expect(input).toBeFocused();
});

test("secrets start hidden and copying gives visible feedback", async ({ page }) => {
  await open(page, "theme=nacht");
  const field = page.locator(".pr-field").filter({ hasText: "verdeckt" }).first();
  await expect(field).toContainText("••••");
  await expect(field).not.toContainText("vK7");
  await field.getByRole("button", { name: "Zeigen" }).click();
  await expect(field).toContainText("vK7");
  await field.getByRole("button", { name: "Kopieren" }).click();
  await expect(field.getByRole("button", { name: "Kopiert" })).toBeVisible();
  await expect(page.getByText("Kopiert. In 30 Sekunden wieder weg.").first()).toBeVisible();
});

test("the modal dialog traps focus and closes with Escape", async ({ page }) => {
  await open(page, "theme=papier");
  const opener = page.getByRole("button", { name: "Modalen Dialog öffnen" });
  await opener.click();
  const dialog = page.getByRole("dialog", { name: "Dein Tresor ist zu." });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByLabel("Master-Passwort")).toBeFocused();
  // Let the 200 ms rise finish; axe would measure a half-transparent dialog.
  await dialog.evaluate((el) => Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished)).then(() => undefined));
  await axe(page);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(opener).toBeFocused();
});

test("under reduced motion the Docht is a number", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await open(page, "theme=nacht");
  const totp = page.locator(".pr-totp").first();
  await expect(totp.locator(".pr-totp__wick")).toHaveCount(0);
  await expect(totp).toContainText(/noch \d+ s/);
  const duration = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--pr-motion-layer").trim());
  expect(duration).toMatch(/^0m?s$/);
});

test("the Docht turns vermilion with a number in the last five seconds", async ({ page }) => {
  await open(page, "theme=papier");
  const warn = page.locator(".pr-totp--warn").first();
  await expect(warn).toContainText("noch 3 s");
});

test("English texts load through the same interface", async ({ page }) => {
  await open(page, "theme=nacht&lang=en");
  await expect(page.getByText("Copied. Gone again in 30 seconds.").first()).toBeVisible();
  await axe(page);
});
