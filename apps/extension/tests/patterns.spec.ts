// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Pattern book checks (work package D-01, docs/09 §11): axe without
// violations in both themes and at 200 % text, at most one filled brass
// surface per view, nothing cut off at 200 % (the popup at its real size
// included), type sizes per theme mode, every popup key, the menu, reduced
// motion and the Heimsiegel. Screenshots for the design critique go to
// target/pattern-book/ (not committed; ADR 0444).

import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { I01_IDS, PENDING_IDS } from "../src/ui/text";

const here = dirname(fileURLToPath(import.meta.url));
const shots = resolve(here, "../../../target/pattern-book");
const themes = ["nacht", "papier"] as const;

/** Fluent wraps placeables in bidi isolation marks (U+2068, U+2069); compare without them. */
async function expectText(l: Locator, s: string, message?: string) {
  await expect.poll(async () => (await l.innerText()).replace(/[\u2068\u2069]/g, "").trim(), message === undefined ? {} : { message }).toBe(s);
}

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

  test(`no text is cut off at 200 % in theme ${theme}, scroll areas included`, async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 1000 });
    await open(page, `theme=${theme}&text=200`);
    const clipped = await page.evaluate(() => {
      const out: string[] = [];
      const doc = document.documentElement;
      if (doc.scrollWidth > doc.clientWidth + 1) out.push(`page scrolls sideways: ${String(doc.scrollWidth)} > ${String(doc.clientWidth)}`);
      for (const el of Array.from(document.querySelectorAll<HTMLElement>(".pb-sheet *"))) {
        if (el.closest(".pr-visually-hidden, .pr-sigil, svg") !== null) continue;
        const cs = getComputedStyle(el);
        const hides = cs.overflowX !== "visible" || cs.textOverflow === "ellipsis";
        if (hides && el.scrollWidth > el.clientWidth + 1 && el.textContent.trim() !== "") {
          out.push(`${el.className}: "${el.textContent.slice(0, 40)}"`);
        }
      }
      // A hostname breaks before a dot first: a label breaks inside only
      // when it does not fit on a line of its own, and then it fills that
      // line (critique round 3, N2). Its continuation lines carry the cue.
      for (const label of Array.from(document.querySelectorAll<HTMLElement>(".pr-hostname__label"))) {
        const cs = getComputedStyle(label);
        const lines = Math.round(label.getBoundingClientRect().height / parseFloat(cs.lineHeight));
        if (lines <= 1) continue;
        const line = label.parentElement?.closest<HTMLElement>(".pr-hostname__alabel, .pr-hostname")?.getBoundingClientRect().width ?? 0;
        const char = parseFloat(cs.fontSize);
        if (label.getBoundingClientRect().width < line - 2 * char) out.push(`hostname label breaks although it would fit a line: ${label.textContent}`);
        if (!cs.backgroundImage.includes("gradient")) out.push(`hostname label breaks without the continuation cue: ${label.textContent}`);
      }
      return out;
    });
    expect(clipped).toEqual([]);
  });

  test(`the popup at its real size works at 200 % in theme ${theme}`, async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 1000 });
    await open(page, `theme=${theme}&text=200`);
    const popups = page.locator(".pb-popup");
    const size = await popups.first().evaluate((p) => [p.getBoundingClientRect().width, p.getBoundingClientRect().height]);
    expect(size).toEqual([380, 560]);
    // Every control and hint inside every popup can be scrolled fully into
    // view, below the sticky line and above the status thread.
    const hidden = await popups.evaluateAll((els) => {
      const out: string[] = [];
      for (const p of els) {
        const scroll = p.querySelector<HTMLElement>(".pb-popup__scroll");
        if (scroll === null) continue;
        const sticky = p.querySelector<HTMLElement>(".pb-popup__reach");
        for (const el of Array.from(p.querySelectorAll<HTMLElement>(".pb-popup__scroll button, .pr-entry__hint, .pb-empty p, .pr-entry__title, .pr-hostname"))) {
          if (el.offsetParent === null) continue;
          el.scrollIntoView({ block: "end" });
          const box = el.getBoundingClientRect();
          const area = scroll.getBoundingClientRect();
          const s = sticky?.getBoundingClientRect();
          const underSticky = s !== undefined && sticky !== null && !sticky.contains(el) && box.top < s.bottom - 1 && box.bottom > s.top + 1;
          if (underSticky || box.top < area.top - 1 || box.bottom > area.bottom + 1 || box.left < area.left - 1 || box.right > area.right + 1) {
            out.push(`${el.className || el.tagName}: "${el.textContent.trim().slice(0, 30)}"`);
          }
        }
      }
      return out;
    });
    expect(hidden).toEqual([]);
    // With the head scrolled away the list keeps most of the popup.
    const listShare = await popups.first().evaluate((p) => {
      const scroll = p.querySelector<HTMLElement>(".pb-popup__scroll");
      const reach = p.querySelector<HTMLElement>(".pb-popup__reach");
      if (scroll === null || reach === null) return 0;
      scroll.scrollTop = scroll.scrollHeight;
      return (scroll.clientHeight - reach.getBoundingClientRect().height) / p.getBoundingClientRect().height;
    });
    expect(listShare).toBeGreaterThan(0.35);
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
    expect(counts.length).toBeGreaterThan(15);
    for (const c of counts) expect(c).toBeLessThanOrEqual(1);
  });

  test(`screenshots for the design critique, theme ${theme}`, async ({ page, browserName }) => {
    await page.setViewportSize({ width: 1400, height: 1000 });
    for (const text of ["100", "200"]) {
      await open(page, `theme=${theme}&text=${text}`);
      await page.screenshot({ path: `${shots}/${browserName}-${theme}-${text}.png`, fullPage: true });
      await page.locator(".pb-plate").first().screenshot({ path: `${shots}/${browserName}-${theme}-${text}-popups.png` });
    }
    await open(page, `theme=${theme}`);
    // The Reichweite line always has focus in the real popup (docs/09 §6.2).
    await page.locator(".pb-popup").first().getByRole("combobox").focus();
    await page.locator(".pb-popup").first().screenshot({ path: `${shots}/${browserName}-${theme}-popup.png` });
  });
}

test("type keeps the user's size in every theme mode (critique M1)", async ({ page }) => {
  for (const [query, scale] of [
    ["theme=both", 1],
    ["theme=nacht", 1],
    ["theme=papier", 1],
    ["theme=system", 1],
    ["theme=nacht&text=200", 2],
    ["theme=papier&text=200", 2],
  ] as const) {
    await open(page, query);
    const sizes = await page.evaluate(() => {
      const fs = (sel: string) => {
        const el = document.querySelector(sel);
        return el === null ? "missing" : getComputedStyle(el).fontSize;
      };
      return { root: fs("html"), body: fs("body"), button: fs(".pb-sheet .pr-button--filled"), key: fs(".pb-sheet .pr-key"), title: fs(".pb-sheet .pr-entry__title") };
    });
    expect(sizes, query).toEqual({
      root: `${String(16 * scale)}px`,
      body: `${String(14 * scale)}px`,
      button: `${String(14 * scale)}px`,
      key: `${String(12 * scale)}px`,
      title: `${String(14 * scale)}px`,
    });
  }
});

test("both themes side by side, screenshot", async ({ page, browserName }) => {
  await page.setViewportSize({ width: 1600, height: 1000 });
  await open(page, "theme=both");
  await expect(page.locator("[data-sheet=nacht]")).toBeVisible();
  await expect(page.locator("[data-sheet=papier]")).toBeVisible();
  await page.screenshot({ path: `${shots}/${browserName}-both.png`, fullPage: true });
});

test("every popup key does what docs/09 §6.2 says", async ({ page }) => {
  await open(page, "theme=nacht");
  const popup = page.locator(".pb-popup").first();
  const input = popup.getByRole("combobox");
  const slip = popup.locator(".pr-slip-region");
  await input.focus();

  const first = await input.getAttribute("aria-activedescendant");
  await page.keyboard.press("ArrowDown");
  const second = await input.getAttribute("aria-activedescendant");
  expect(second).not.toBe(first);
  await expect(popup.locator(`[id="${second ?? ""}"]`)).toHaveAttribute("aria-selected", "true");

  await page.keyboard.press("Enter");
  await expectText(slip, "Example — Arbeit wird gefüllt.");

  await page.keyboard.press("Shift+Enter");
  await expect(popup.getByRole("heading", { name: "Example — Arbeit" })).toBeVisible();
  await expect(popup.locator(".pr-field").first()).toContainText("a.berg@firma.example");
  await page.keyboard.press("Escape");
  await expect(popup.getByRole("heading", { name: "Example — Arbeit" })).toHaveCount(0);

  await page.keyboard.press("Alt+KeyG");
  await expect(popup.getByRole("group", { name: /Großanzeige: \u2068?16\u2069? Zeichen/ })).toBeVisible();
  await page.keyboard.press("Escape");

  await page.keyboard.press("Alt+KeyP");
  await expectText(slip, "Kopiert. In 30 Sekunden wieder weg.");
  await page.keyboard.press("Alt+KeyC");
  await expectText(slip, "Für diesen Eintrag gibt es keinen Code.");
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("Alt+KeyC");
  await expectText(slip, "Kopiert. In 30 Sekunden wieder weg.");
  await page.keyboard.press("Alt+KeyU");
  await expectText(slip, "Kopiert. In 30 Sekunden wieder weg.");

  await page.keyboard.type("zzzz");
  await expect(popup.getByText(/Keine Treffer für „\u2068?zzzz\u2069?“\./)).toBeVisible();
  for (const key of ["Alt+KeyP", "Alt+KeyU", "Alt+KeyC", "Alt+KeyG", "Enter", "Shift+Enter"]) {
    await page.keyboard.press(key);
    await expectText(slip, "Wähle zuerst einen Eintrag aus.", key);
  }
  await page.keyboard.press("Escape");
  await expect(input).toHaveValue("");
  await expect(input).toBeFocused();

  // "> sperren" locks: the lock screen rises with its seal drawn (ADR 0445).
  await page.keyboard.type("> sperren");
  await page.keyboard.press("Enter");
  await expect(popup.getByRole("heading", { name: "Dein Tresor ist zu." })).toBeVisible();
  await expect(popup.getByText("gesperrt")).toBeVisible();
  const field = popup.getByLabel("Master-Passwort");
  await field.fill("falsch");
  await field.press("Enter");
  await expect(popup.getByText("Das passt nicht.")).toBeVisible();
  await expect(popup.getByText(/Bisher ein Versuch\./)).toBeVisible();
  await field.fill("richtig");
  await field.press("Enter");
  await expect(popup.getByRole("combobox")).toBeVisible();
  await expect(popup.getByText("verbunden")).toBeVisible();
});

test("the key hints sit behind one ? key in the thread", async ({ page }) => {
  await open(page, "theme=papier");
  const popup = page.locator(".pb-popup").first();
  const keys = popup.getByRole("button", { name: "Tastenkürzel" });
  await keys.click();
  await expect(popup.locator(".pr-thread__keys-list")).toBeVisible();
  await expect(popup.locator(".pr-thread__keys-list")).toContainText("Großanzeige");
  await page.keyboard.press("Escape");
  await expect(popup.locator(".pr-thread__keys-list")).toBeHidden();
});

test("the menu: arrows, Home, End, Esc, Tab and an outside click", async ({ page }) => {
  await open(page, "theme=nacht");
  const popup = page.locator(".pb-popup").first();
  const button = popup.getByRole("button", { name: "Menü" });
  await button.focus();
  await page.keyboard.press("Enter");
  const menu = popup.getByRole("menu");
  await expect(popup.getByRole("menuitem", { name: "Sperren" })).toBeFocused();
  await page.keyboard.press("End");
  await expect(popup.getByRole("menuitem", { name: "Tresor öffnen" })).toBeFocused();
  await page.keyboard.press("Home");
  await expect(popup.getByRole("menuitem", { name: "Sperren" })).toBeFocused();
  await page.keyboard.press("ArrowUp");
  await expect(popup.getByRole("menuitem", { name: "Tresor öffnen" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).toHaveCount(0);
  await expect(button).toBeFocused();
  await page.keyboard.press("Enter");
  await page.keyboard.press("Tab");
  await expect(menu).toHaveCount(0);
  await button.click();
  await expect(menu).toHaveCount(1);
  await page.mouse.click(5, 5);
  await expect(menu).toHaveCount(0);
});

test("secrets start hidden; the large display keeps the eye honest; copy gives feedback", async ({ page }) => {
  await open(page, "theme=nacht");
  const field = page.locator(".pr-field").filter({ hasText: "Passwort — verdeckt" }).first();
  await expect(field).toContainText("••••");
  await expect(field).not.toContainText("vK7");
  await field.getByRole("button", { name: "Großanzeige" }).click();
  await expect(field.getByRole("button", { name: "Verdecken" })).toBeVisible();
  await expect(field.getByRole("group", { name: /Großanzeige/ })).toContainText(/Zeichen \u2068?3\u2069?:/);
  await field.getByRole("button", { name: "Verdecken" }).click();
  await expect(field.getByRole("group", { name: /Großanzeige/ })).toHaveCount(0);
  await expect(field).toContainText("••••");
  await field.getByRole("button", { name: "Kopieren" }).click();
  await expect(field.getByRole("button", { name: "Kopiert" })).toBeVisible();
  await expect(page.getByText(/Kopiert\. In 30 Sekunden wieder weg\./).first()).toBeVisible();
});

test("the modal dialog shows the Heimsiegel, traps focus and closes with Escape", async ({ page }) => {
  await open(page, "theme=papier");
  const opener = page.getByRole("button", { name: "Modalen Dialog öffnen" });
  await opener.click();
  const dialog = page.getByRole("dialog", { name: "Dein Tresor ist zu." });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("img", { name: "Dein Heimsiegel" })).toBeVisible();
  await expect(dialog.getByLabel("Master-Passwort")).toBeFocused();
  // Let the rise and the unfold finish; axe would measure them half-way.
  await dialog.evaluate((el) => Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished)).then(() => undefined));
  await page.waitForTimeout(400);
  await axe(page);
  // The page behind a modal <dialog> is inert: Tab stays in the dialog or
  // leaves for the browser's own controls, never reaches the page.
  for (let i = 0; i < 4; i++) {
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement === document.body || document.activeElement?.closest("dialog") !== null)).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(opener).toBeFocused();
});

test("Entfalten: the seal's strokes draw in over 320 ms and fold back", async ({ page }) => {
  await open(page, "theme=nacht");
  const plate = page.locator(".pb-plate").filter({ hasText: "Heimsiegel und Entfalten" }).first();
  const seal = plate.locator(".pr-seal").first();
  await expect(seal).toHaveAttribute("data-drawn", "true");
  const timing = await seal.locator(".pr-seal__stroke").last().evaluate((el) => {
    const cs = getComputedStyle(el);
    return { duration: cs.transitionDuration, delay: cs.transitionDelay, offset: cs.strokeDashoffset };
  });
  // Each stroke takes half of 320 ms; the last starts just before the other half ends.
  expect(timing.duration).toBe("0.16s");
  expect(parseFloat(timing.delay)).toBeLessThan(0.16);
  expect(parseFloat(timing.offset)).toBe(0);
  await plate.getByRole("button", { name: "Falten" }).click();
  await expect(seal).toHaveAttribute("data-drawn", "false");
  await page.waitForTimeout(450);
  expect(await seal.locator(".pr-seal__stroke").first().evaluate((el) => parseFloat(getComputedStyle(el).strokeDashoffset))).toBe(1);
});

test("under reduced motion the Docht is a number and nothing moves", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await open(page, "theme=nacht");
  const totp = page.locator(".pr-totp").first();
  await expect(totp.locator(".pr-totp__wick")).toHaveCount(0);
  await expect(totp).toContainText(/noch \u2068?\d+\u2069? s/);
  const durations = await page.evaluate(() => {
    const cs = getComputedStyle(document.documentElement);
    const stroke = document.querySelector(".pr-seal__stroke");
    return [cs.getPropertyValue("--pr-motion-layer").trim(), cs.getPropertyValue("--pr-motion-unfold").trim(), stroke === null ? "missing" : getComputedStyle(stroke).transitionDuration];
  });
  for (const d of durations) expect(d).toMatch(/^0m?s$/);
});

test("the Docht turns vermilion with a number in the last five seconds", async ({ page }) => {
  await open(page, "theme=papier");
  await expect(page.locator(".pr-totp--warn").first()).toContainText(/noch \u2068?3\u2069? s/);
});

test("English texts load through I-01's localizer", async ({ page }) => {
  await open(page, "theme=nacht&lang=en");
  await expect(page.getByText("Copied. Cleared from the clipboard in 30 seconds.").first()).toBeVisible();
  await axe(page);
});

test("no message ID shows up as raw text in either language", async ({ page }) => {
  for (const lang of ["de", "en"]) {
    await open(page, `theme=both&lang=${lang}`);
    const text = await page.locator("body").innerText();
    const raw = [...I01_IDS, ...PENDING_IDS].filter((id) => text.includes(id));
    expect(raw, lang).toEqual([]);
  }
});

test("pending IDs are exactly the ones i18n/ lacks (delete them once I-01 has them)", () => {
  const ids = (text: string) => new Set(Array.from(text.matchAll(/^([a-z][a-z0-9-]*) =/gm), (m) => m[1] ?? ""));
  for (const lang of ["de", "en"]) {
    const dir = resolve(here, "../../../i18n", lang);
    const real = ids(readdirSync(dir).map((f) => readFileSync(join(dir, f), "utf8")).join("\n"));
    const pending = ids(readFileSync(resolve(here, `../src/patterns/pending-${lang}.ftl`), "utf8"));
    expect(I01_IDS.filter((id) => !real.has(id)), `${lang}: used I-01 IDs missing in i18n/`).toEqual([]);
    expect([...pending].filter((id) => real.has(id)), `${lang}: pending IDs that i18n/ now has`).toEqual([]);
    expect([...pending].sort(), `${lang}: pending file matches PENDING_IDS`).toEqual([...PENDING_IDS].sort());
  }
});
