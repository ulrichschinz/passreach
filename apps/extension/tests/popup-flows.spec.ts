// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// The popup flows behind the D-01 design critique, round 2: filling an
// entry of another site asks first (docs/08 §6), focus survives locking
// and unlocking (docs/09 §6.2, 07 §4.2), long German words break inside
// the row, the save prompt takes the place of "Hier", and the minors
// (busy state, key targets, greeting, brass chain, slip, stable rows,
// IDN hostnames, Docht number, one seal while unfolding).

import { expect, test, type Locator, type Page } from "@playwright/test";
import { motion } from "../../../design/dist/tokens";

async function open(page: Page, query: string) {
  await page.goto(`/patterns.html?${query}`);
  await expect(page.getByRole("heading", { level: 1, name: "Musterbuch" })).toBeVisible();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
}

/** The popup specimen whose caption contains `caption`. */
function popupBy(page: Page, caption: string): Locator {
  return page.locator(".pb-spec").filter({ has: page.locator(".pb-spec__caption", { hasText: caption }) }).locator(".pr-popup");
}

/** Text without Fluent's bidi isolation marks. */
async function textOf(l: Locator): Promise<string> {
  return (await l.innerText()).replace(/[⁨⁩]/g, "").trim();
}

async function expectText(l: Locator, s: string | RegExp) {
  await expect.poll(() => textOf(l)).toMatch(s);
}

async function focusedClass(page: Page): Promise<string> {
  return page.evaluate(() => (document.activeElement === null ? "none" : `${document.activeElement.tagName} ${document.activeElement.className}`));
}

test.describe("M1: Verwandt and Kein Bezug never fill on one key", () => {
  test("related: confirmation with both hosts, focus on Füllen, Esc goes back", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    const input = popup.getByRole("combobox");
    const slip = popup.locator(".pr-slip-region");
    await input.focus();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    const row = popup.locator(".pr-entry--selected");
    await expect(row).toHaveClass(/pr-entry--related/);
    await expect(row.locator(".pr-entry__hint")).toHaveText(/Prüfen/);

    await page.keyboard.press("Enter");
    const confirm = popup.locator(".pr-confirm");
    await expect(confirm.getByRole("heading", { name: "Auf einer verwandten Seite füllen?" })).toBeVisible();
    await expect(confirm.getByRole("img", { name: "Dein Heimsiegel" })).toBeVisible();
    await expect(confirm.locator("mark")).toHaveText(["login", "shop"]);
    await expect(confirm).toContainText("login.example.com");
    await expect(confirm).toContainText("shop.example.com");
    await expect(confirm.getByRole("button", { name: "Füllen", exact: true })).toBeFocused();
    await expect(confirm.getByRole("button", { name: "Füllen und für diese Seite merken" })).toBeVisible();
    await expect(slip).toHaveText("");

    await page.keyboard.press("Escape");
    await expect(confirm).toHaveCount(0);
    await expect(input).toBeFocused();

    // The answer guard (round 3, N3): the card takes Enter only after the
    // opening key came up and motion.guard has passed.
    await page.keyboard.press("Enter");
    await page.waitForTimeout(motion.guard);
    await page.keyboard.press("Enter");
    await expectText(slip, "Example Shop wird gefüllt.");
    await expect(input).toBeFocused();
  });

  test("unrelated: a warning, focus on Abbrechen, no Merken", async ({ page }) => {
    await open(page, "theme=papier");
    const popup = page.locator(".pr-popup").first();
    const input = popup.getByRole("combobox");
    await input.focus();
    for (let i = 0; i < 3; i++) await page.keyboard.press("ArrowDown");
    const row = popup.locator(".pr-entry--selected");
    await expect(row).toContainText("Bücherstube");
    await expect(row).toHaveClass(/pr-entry--unrelated/);
    await page.keyboard.press("Enter");
    const confirm = popup.locator(".pr-confirm--unrelated");
    await expect(confirm.getByRole("heading", { name: "Diese Seite ist nicht die, für die der Eintrag gespeichert wurde." })).toBeVisible();
    await expect(confirm.getByRole("button", { name: "Abbrechen" })).toBeFocused();
    await expect(confirm.getByRole("button", { name: /merken/ })).toHaveCount(0);
    await expect(confirm.locator("[data-brass-fill]")).toHaveCount(0);
    // Enter answers with the safe default: nothing is filled.
    await page.keyboard.press("Enter");
    await expect(confirm).toHaveCount(0);
    await expect(input).toBeFocused();
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
    await page.keyboard.press("Enter");
    await page.waitForTimeout(motion.guard);
    await popup.getByRole("button", { name: "Trotzdem füllen" }).click();
    await expectText(popup.locator(".pr-slip-region"), "Bücherstube wird gefüllt.");
  });

  test("every Zuletzt benutzt entry that does not match the page carries the warning, as in search", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    const recent = popup.getByRole("group", { name: "Zuletzt benutzt" }).locator(".pr-entry");
    await expect(recent).toHaveCount(4);
    for (const r of await recent.all()) {
      await expect(r).toHaveClass(/pr-entry--unrelated/);
      await expect(r.locator("mark").first()).toBeVisible();
    }
    // The same entry looks the same in search.
    const search = popupBy(page, "Suche mit Treffer ohne Bezug").locator(".pr-entry");
    await expect(search).toHaveClass(/pr-entry--unrelated/);
  });

  test("copying from an entry of another site says whose it is", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").focus();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Alt+KeyP");
    await expectText(popup.locator(".pr-slip-region"), "Kopiert. In 30 Sekunden wieder weg. Der Eintrag gehört zu shop.example.com, nicht zu dieser Seite.");
    await expect(popup.locator(".pr-slip--warning")).toBeVisible();
  });

  test("both confirmations are plates of the book", async ({ page }) => {
    await open(page, "theme=nacht");
    await expect(popupBy(page, "Füllen auf verwandter Seite").locator(".pr-confirm--related")).toBeVisible();
    await expect(popupBy(page, "Füllen ohne Bezug").locator(".pr-confirm--unrelated")).toBeVisible();
  });
});

test.describe("M2: focus after locking and unlocking", () => {
  test("locking from the menu focuses the password field, unlocking the Reichweite line", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("button", { name: "Menü" }).click();
    await popup.getByRole("menuitem", { name: "Sperren" }).click();
    const field = popup.getByLabel("Master-Passwort");
    await expect(field).toBeFocused();
    await expect(popup.getByRole("heading", { name: "Dein Tresor ist zu." })).toBeVisible();
    await expect.poll(() => focusedClass(page)).toContain("pr-input__control");
    await page.keyboard.type("richtig");
    await page.keyboard.press("Enter");
    await expect(popup.getByRole("combobox")).toBeFocused({ timeout: 5000 });
    await expect(popup.getByLabel("Master-Passwort")).toHaveCount(0);
    expect(await focusedClass(page)).toContain("pr-reach__input");
  });

  test("locking with > sperren focuses the password field; a wrong password keeps it there", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await open(page, "theme=papier");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").focus();
    await page.keyboard.type("> sperren");
    await page.keyboard.press("Enter");
    const field = popup.getByLabel("Master-Passwort");
    await expect(field).toBeFocused();
    await page.keyboard.type("falsch");
    await page.keyboard.press("Enter");
    await expect(popup.getByText("Das passt nicht.")).toBeVisible();
    await expect(field).toBeFocused();
    await field.fill("richtig");
    await page.keyboard.press("Enter");
    await expect(popup.getByRole("combobox")).toBeFocused();
  });
});

test.describe("M3: long German words stay inside the row", () => {
  for (const text of ["100", "200"]) {
    test(`at ${text} %: titles break, nothing runs out of the popup or under the hint`, async ({ page }) => {
      await page.setViewportSize({ width: 1400, height: 1000 });
      await open(page, `theme=nacht&text=${text}`);
      const popup = popupBy(page, "lange deutsche Wörter");
      await expect(popup.locator(".pr-entry__title").first()).toContainText("Grundstücksverkehrs");
      const faults = await popup.evaluate((p) => {
        const out: string[] = [];
        const box = p.getBoundingClientRect();
        for (const row of Array.from(p.querySelectorAll<HTMLElement>(".pr-entry"))) {
          const r = row.getBoundingClientRect();
          for (const el of Array.from(row.querySelectorAll<HTMLElement>(".pr-entry__title, .pr-entry__detail, .pr-hostname, .pr-entry__hint"))) {
            const b = el.getBoundingClientRect();
            if (b.right > r.right + 1 || b.right > box.right + 1 || el.scrollWidth > el.clientWidth + 1) out.push(`out: ${el.className} ${el.textContent.slice(0, 20)}`);
          }
          const title = row.querySelector(".pr-entry__title")?.getBoundingClientRect();
          const hint = row.querySelector(".pr-entry__hint")?.getBoundingClientRect();
          if (title !== undefined && hint !== undefined && title.right > hint.left + 1 && title.bottom > hint.top + 1 && title.top < hint.bottom - 1) {
            out.push(`title under the hint: ${row.textContent.slice(0, 20)}`);
          }
        }
        return out;
      });
      expect(faults).toEqual([]);
    });
  }
});

test.describe("M4: the save prompt takes the place of Hier", () => {
  test("no Hier, no chips, Enter saves, the actions are stacked on purpose", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = popupBy(page, "Speichern-Abfrage");
    await expect(popup.getByRole("group", { name: "Hier" })).toHaveCount(0);
    await expect(popup.locator(".pr-reach__chips")).toHaveCount(0);
    await expect(popup.locator("[aria-selected=true]")).toHaveCount(0);
    const save = popup.getByRole("button", { name: "Speichern", exact: true });
    const later = popup.getByRole("button", { name: "Nicht jetzt" });
    const never = popup.getByRole("button", { name: "Nie für diese Seite" });
    const [s, l, n] = await Promise.all([save.boundingBox(), later.boundingBox(), never.boundingBox()]);
    expect(s !== null && l !== null && n !== null).toBe(true);
    if (s === null || l === null || n === null) return;
    // The two still answers share a line below the brass action.
    expect(Math.abs(l.y - n.y)).toBeLessThan(2);
    expect(l.y).toBeGreaterThan(s.y + s.height - 1);
    await popup.getByRole("combobox").focus();
    await page.waitForTimeout(motion.guard);
    await page.keyboard.press("Enter");
    await expectText(popup.locator(".pr-slip-region"), "Eintrag gespeichert.");
    await expect(popup.locator(".pr-prompt")).toHaveCount(0);
    await expect(popup.getByRole("group", { name: "Hier" })).toHaveCount(1);
  });

  test("Esc answers Nicht jetzt; the arrows hand the keys to the list", async ({ page }) => {
    await open(page, "theme=nacht");
    const update = popupBy(page, "Aktualisieren-Abfrage");
    await update.getByRole("combobox").focus();
    await page.keyboard.press("ArrowDown");
    await expect(update.locator(".pr-entry--selected")).toContainText("Example Shop");
    await page.keyboard.press("Escape");
    await expect(update.locator(".pr-prompt")).toHaveCount(1);
    await page.keyboard.press("Escape");
    await expect(update.locator(".pr-prompt")).toHaveCount(0);
  });
});

test.describe("minors", () => {
  test("1: the lock form is busy while it checks; an empty field is not an attempt", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = popupBy(page, "gesperrt");
    const field = popup.getByLabel("Master-Passwort");
    await field.focus();
    await page.keyboard.press("Enter");
    await expect(popup.getByText("Gib zuerst dein Master-Passwort ein.")).toBeVisible();
    await expect(popup.getByText("Das passt nicht.")).toHaveCount(0);
    await page.keyboard.type("falsch");
    await page.keyboard.press("Enter");
    const busy = popup.locator(".pr-button--busy");
    await expect(busy).toHaveText("Wird entsperrt …");
    await expect(busy).toHaveAttribute("aria-busy", "true");
    await expect(busy).toHaveAttribute("aria-disabled", "true");
    await expect(field).toHaveAttribute("readonly", "");
    await expect(popup.getByText("Das passt nicht.")).toBeVisible();
    await expect(popup.getByText(/Bisher ein Versuch\./)).toBeVisible();
    await expect(popup.locator(".pr-button--busy")).toHaveCount(0);
  });

  test("2: the ? key and the menu are targets of at least 24 px with a readable glyph, also at 200 %", async ({ page }) => {
    for (const text of ["100", "200"]) {
      await open(page, `theme=nacht&text=${text}`);
      const popup = page.locator(".pr-popup").first();
      const m = await popup.evaluate((p) => {
        const keys = p.querySelector<HTMLElement>(".pr-thread__keys-button");
        const glyph = p.querySelector<HTMLElement>(".pr-thread__keys-button .pr-key");
        const menu = p.querySelector<HTMLElement>(".pr-menu > button");
        const dots = p.querySelector<SVGElement>(".pr-menu > button .pr-icon");
        const r = (e: Element | null) => e?.getBoundingClientRect() ?? { width: 0, height: 0 };
        return {
          keys: Math.min(r(keys).width, r(keys).height),
          glyph: glyph === null ? 0 : parseFloat(getComputedStyle(glyph).fontSize),
          caps: glyph === null ? "" : getComputedStyle(glyph).fontVariantCaps,
          menu: Math.min(r(menu).width, r(menu).height),
          dots: r(dots).width,
        };
      });
      expect(m.keys).toBeGreaterThanOrEqual(24);
      expect(m.menu).toBeGreaterThanOrEqual(24);
      expect(m.caps).toBe("normal");
      expect(m.glyph).toBeGreaterThanOrEqual(text === "200" ? 28 : 14);
      expect(m.dots).toBeGreaterThanOrEqual(text === "200" ? 40 : 20);
    }
  });

  test("3: command rows say Ausführen and show one chevron", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").fill("> sp");
    const row = popup.locator(".pr-entry--selected");
    await expect(row.locator(".pr-entry__title")).toHaveText("sperren");
    await expect(row.locator(".pr-entry__hint")).toHaveText(/Ausführen/);
    await expect(row.locator(".pr-icon")).toHaveCount(2); // the chevron and the Enter glyph of the hint
  });

  test("4: the greeting stands above the Heimsiegel", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = popupBy(page, "gesperrt");
    const greeting = await popup.locator(".pr-lock__greeting").boundingBox();
    const seal = await popup.locator(".pr-seal").boundingBox();
    expect(greeting !== null && seal !== null && greeting.y + greeting.height <= seal.y + 1).toBe(true);
  });

  test("5: the brass chain runs only while the list shows Hier", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await expect(popup.locator(".pr-popup__head")).toHaveClass(/pr-chain--start/);
    await popup.getByRole("combobox").focus();
    await page.keyboard.press("Shift+Enter");
    await expect(popup.locator(".pr-detail")).toBeVisible();
    await expect(popup.locator(".pr-chain")).toHaveCount(0);
    await page.keyboard.press("Escape");
    await page.keyboard.press("Alt+KeyG");
    await expect(popup.locator(".pr-large")).toBeVisible();
    await expect(popup.locator(".pr-chain")).toHaveCount(0);
  });

  test("6: the slip leaves after its time, resumes its countdown and never covers the view", async ({ page }) => {
    await page.clock.install();
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    const slip = popup.locator(".pr-slip");
    await popup.getByRole("combobox").focus();
    await page.keyboard.press("Alt+KeyG");
    await page.keyboard.press("Alt+KeyP");
    await expect(slip).toBeVisible();
    // The view above the thread ends where the slip begins.
    const area = await popup.locator(".pr-popup__scroll").boundingBox();
    const s = await slip.boundingBox();
    expect(area !== null && s !== null && area.y + area.height <= s.y + 1).toBe(true);
    // Half-way: still there; after the lock and unlock, the Docht resumes.
    await page.clock.runFor(motion.toast / 2);
    await expect(slip).toBeVisible();
    await page.keyboard.press("Escape");
    await page.keyboard.type("> sperren");
    await page.keyboard.press("Enter");
    await page.clock.runFor(motion.unfold + motion.layer + 100);
    await popup.getByLabel("Master-Passwort").fill("richtig");
    await page.keyboard.press("Enter");
    await page.clock.runFor(2000 + motion.unfold + motion.layer);
    await expect(popup.getByRole("combobox")).toBeVisible();
    await expect(slip).toBeVisible();
    await page.clock.runFor(motion.toast / 2 + motion.layer + 500);
    await expect(slip).toHaveCount(0);
    // A quiet hint leaves after motion.hint.
    await popup.getByRole("combobox").fill("zzzz");
    await page.keyboard.press("Enter");
    await expect(slip).toBeVisible();
    await page.clock.runFor(motion.hint + motion.layer + 500);
    await expect(slip).toHaveCount(0);
  });

  test("7: selecting a row of another site does not move its hostnames", async ({ page }) => {
    for (const text of ["100", "200"]) {
      await open(page, `theme=nacht&text=${text}`);
      const popup = page.locator(".pr-popup").first();
      const hosts = popup.locator(".pr-entry", { hasText: "Example Shop" }).locator(".pr-entry__hosts");
      const before = await hosts.evaluate((h) => {
        const r = h.getBoundingClientRect();
        return [r.width, r.height, h.getBoundingClientRect().left];
      });
      await popup.getByRole("combobox").focus();
      await page.keyboard.press("ArrowDown");
      await page.keyboard.press("ArrowDown");
      await expect(popup.locator(".pr-entry--selected")).toContainText("Example Shop");
      const after = await hosts.evaluate((h) => {
        const r = h.getBoundingClientRect();
        return [r.width, r.height, h.getBoundingClientRect().left];
      });
      expect(after, text).toEqual(before);
    }
  });

  test("8: an IDN host shows its readable form and its A-label", async ({ page }) => {
    await open(page, "theme=nacht");
    const row = page.locator(".pr-popup").first().locator(".pr-entry", { hasText: "Bücherstube" });
    await expect(row.locator(".pr-hostname--idn")).toContainText("bücher.example");
    await expect(row.locator(".pr-hostname__alabel")).toHaveText("xn--bcher-kva.example");
  });

  test("8: the Docht's number sits next to what is left of its band", async ({ page }) => {
    await open(page, "theme=papier");
    const totp = page.locator(".pr-totp--warn").first();
    const gap = await totp.evaluate((t) => {
      const n = t.querySelector(".pr-totp__seconds")?.getBoundingClientRect();
      const f = t.querySelector(".pr-totp__flame")?.getBoundingClientRect();
      return n === undefined || f === undefined ? 999 : f.left - n.right;
    });
    expect(gap).toBeGreaterThanOrEqual(0);
    expect(gap).toBeLessThan(16);
  });

  test("8: unlocking redraws the one 96 px seal in place; no second seal, no jump", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").fill("> sperren");
    await page.keyboard.press("Enter");
    const field = popup.getByLabel("Master-Passwort");
    await expect(field).toBeFocused();
    await page.waitForTimeout(motion.unfold + motion.layer + 50);
    const before = await popup.locator(".pr-seal").boundingBox();
    await field.fill("richtig");
    await page.keyboard.press("Enter");
    await expect(popup.locator(".pr-lock-layer--leaving")).toHaveCount(1, { timeout: 5000 });
    const seals = popup.locator(".pr-seal");
    await expect(seals).toHaveCount(1);
    const during = await seals.boundingBox();
    expect(during?.width).toBe(96);
    expect(during?.y).toBeCloseTo(before?.y ?? 0, 0);
    // The list is already in place below the layer.
    await expect(popup.getByRole("listbox")).toHaveCount(1);
  });
});
