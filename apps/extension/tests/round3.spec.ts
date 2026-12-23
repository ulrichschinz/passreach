// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// The popup behind the D-01 design critique, round 3: hostnames that cannot
// lie (N1), long labels that break instead of running out (N2), no answer
// to a confirmation without seeing it (N3), filling with the pointer (N4),
// confirmations that screen readers announce with both hosts (N5), and the
// minors (busy band, copy warning, slip on the lock screen, "Nie für diese
// Seite", menu focus). The decoder itself is tested in punycode.spec.ts.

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
  return (await l.innerText()).replace(/[\u2068\u2069]/g, "").trim();
}

async function expectText(l: Locator, s: string | RegExp) {
  await expect.poll(() => textOf(l)).toMatch(s);
}

/** The first popup with the selection on its related entry ("Example Shop"). */
async function onRelated(page: Page): Promise<Locator> {
  const popup = page.locator(".pr-popup").first();
  await popup.getByRole("combobox").focus();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await expect(popup.locator(".pr-entry--selected")).toHaveClass(/pr-entry--related/);
  return popup;
}

test.describe("N1: a hostname cannot lie", () => {
  test("a mixed-script IDN shows only its A-label, compared and marked in ASCII", async ({ page }) => {
    await open(page, "theme=nacht");
    const row = page.locator(".pb-list .pr-entry", { hasText: "nur das A-Label" }).first();
    const hosts = row.locator(".pr-hostname");
    await expect(hosts).toHaveCount(2);
    await expect(hosts.first()).toHaveText(/xn--pypal-4ve\.com/);
    await expect(row.locator(".pr-hostname--idn")).toHaveCount(0);
    // The differing part is marked on the A-label form of both hosts.
    await expect(hosts.first().locator("mark")).not.toHaveCount(0);
    await expect(hosts.nth(1).locator("mark")).not.toHaveCount(0);
    expect(await row.innerText()).not.toContain("p\u0430ypal");
  });

  test("a readable IDN marks the whole readable label and the A-label by character", async ({ page }) => {
    await open(page, "theme=nacht");
    const row = page.locator(".pr-popup").first().locator(".pr-entry", { hasText: "Bücherstube" });
    const saved = row.locator(".pr-hostname--idn");
    await expect(saved.locator("[aria-hidden=true] > .pr-hostname__label mark").first()).toHaveText("bücher");
    await expect(saved.locator(".pr-hostname__alabel mark").first()).toHaveText(/xn--bcher-kva|bcher-kva/);
  });

  test("hostnames are isolated and left to right", async ({ page }) => {
    await open(page, "theme=nacht");
    const cs = await page
      .locator(".pr-hostname")
      .first()
      .evaluate((e) => [getComputedStyle(e).unicodeBidi, getComputedStyle(e).direction]);
    expect(cs).toEqual(["isolate", "ltr"]);
  });
});

test.describe("N2: long labels break, never clip, never scroll sideways", () => {
  for (const text of ["100", "200"]) {
    test(`at ${text} %: header, rows and confirmation with 33- and 59-character labels`, async ({ page }) => {
      await page.setViewportSize({ width: 1400, height: 1000 });
      await open(page, `theme=nacht&text=${text}`);
      for (const popup of [popupBy(page, "lange deutsche Wörter"), popupBy(page, "Label mit 59 Zeichen")]) {
        await expect(popup.locator(".pr-hostname").first()).toContainText("verbraucherzentrale-niedersachsen");
        const faults = await popup.evaluate((p) => {
          const out: string[] = [];
          const box = p.getBoundingClientRect();
          for (const s of Array.from(p.querySelectorAll<HTMLElement>(".pr-popup__scroll"))) {
            if (s.scrollWidth > s.clientWidth + 1) out.push(`scrolls sideways: ${String(s.scrollWidth)} > ${String(s.clientWidth)}`);
          }
          const menu = p.querySelector(".pr-menu")?.getBoundingClientRect();
          for (const label of Array.from(p.querySelectorAll<HTMLElement>(".pr-hostname__label"))) {
            const r = label.getBoundingClientRect();
            if (r.width === 0) continue;
            const host = label.closest<HTMLElement>(".pr-hostname");
            const line = host?.parentElement?.getBoundingClientRect();
            if (r.right > box.right + 1 || (line !== undefined && r.right > line.right + 1)) out.push(`runs out: ${label.textContent}`);
            if (label.scrollWidth > label.clientWidth + 1) out.push(`clipped: ${label.textContent}`);
            if (menu !== undefined && label.closest(".pr-popup__head") !== null && r.right > menu.left + 1 && r.bottom > menu.top && r.top < menu.bottom) {
              out.push(`under the menu: ${label.textContent}`);
            }
          }
          return out;
        });
        expect(faults).toEqual([]);
      }
      // The 59-character label does not fit a line of its own: it breaks
      // inside and its continuation carries the brass bar.
      const long = popupBy(page, "Label mit 59 Zeichen").locator(".pr-confirm .pr-hostname__label", { hasText: "grundstuecks" }).first();
      const m = await long.evaluate((l) => {
        const cs = getComputedStyle(l);
        const lh = parseFloat(cs.lineHeight);
        const h = l.getBoundingClientRect().height;
        // The bar is all but the first 1.1 lines, anchored at the bottom.
        return { lines: Math.round(h / lh), cue: cs.backgroundImage.includes("gradient") && cs.backgroundPositionY === "100%", bar: h - 1.1 * lh };
      });
      expect(m.lines).toBeGreaterThan(1);
      expect(m.cue).toBe(true);
      expect(m.bar).toBeGreaterThan(0);
      // No line inside a label ends at a hyphen of its own, which would
      // read like hyphenation (round 4, m4).
      const hyphenEnds = await page.evaluate(() => {
        const out: string[] = [];
        for (const label of Array.from(document.querySelectorAll<HTMLElement>(".pr-hostname__label"))) {
          if (label.getBoundingClientRect().width === 0) continue;
          const chars: { ch: string; top: number }[] = [];
          const walker = document.createTreeWalker(label, NodeFilter.SHOW_TEXT);
          for (let n = walker.nextNode(); n !== null; n = walker.nextNode()) {
            const t = n.textContent ?? "";
            for (let i = 0; i < t.length; i++) {
              const r = document.createRange();
              r.setStart(n, i);
              r.setEnd(n, i + 1);
              chars.push({ ch: t[i] ?? "", top: r.getBoundingClientRect().top });
            }
          }
          chars.forEach((c, i) => {
            const next = chars[i + 1];
            if (c.ch === "-" && next !== undefined && next.top > c.top + 2) out.push(label.textContent);
          });
        }
        return out;
      });
      expect(hyphenEnds).toEqual([]);
    });
  }

  test("a label that fits on its own line breaks before its dot, not inside", async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 1000 });
    await open(page, "theme=nacht&text=200");
    const label = page.locator(".pr-popup").first().locator(".pr-popup__head .pr-hostname__label", { hasText: "example" }).first();
    const m = await label.evaluate((l) => {
      const cs = getComputedStyle(l);
      const lh = parseFloat(cs.lineHeight);
      const h = l.getBoundingClientRect().height;
      return { lines: Math.round(h / lh), bar: h - 1.1 * lh };
    });
    expect(m.lines).toBe(1);
    expect(m.bar).toBeLessThanOrEqual(0);
  });
});

test.describe("N3: no answer to a confirmation without seeing it", () => {
  test("a held Enter opens the related confirmation but never fills", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = await onRelated(page);
    await page.keyboard.down("Enter");
    for (let i = 0; i < 10; i++) await page.keyboard.down("Enter"); // auto-repeat
    await page.waitForTimeout(motion.guard + 100);
    for (let i = 0; i < 5; i++) await page.keyboard.down("Enter");
    await page.keyboard.up("Enter");
    await expect(popup.getByRole("dialog")).toBeVisible();
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
  });

  test("two quick Enters open the confirmation but never fill", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = await onRelated(page);
    await page.keyboard.press("Enter");
    await page.keyboard.press("Enter");
    await page.keyboard.press("Enter");
    await expect(popup.getByRole("dialog")).toBeVisible();
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
    // Seen, released and after motion.guard, Enter fills.
    await page.waitForTimeout(motion.guard);
    await page.keyboard.press("Enter");
    await expectText(popup.locator(".pr-slip-region"), "Example Shop wird gefüllt.");
  });

  test("Space on the default is held back like Enter", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = await onRelated(page);
    await page.keyboard.press("Enter");
    await page.keyboard.press("Space");
    await expect(popup.getByRole("dialog")).toBeVisible();
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
  });

  test("the guard does not depend on motion: under reduced motion it holds too", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await open(page, "theme=nacht&motion=reduce");
    const popup = await onRelated(page);
    await page.keyboard.press("Enter");
    await page.keyboard.press("Enter");
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
  });

  test("Kein Bezug: Enter still answers Abbrechen at once; Trotzdem füllen waits for the guard", async ({ page }) => {
    await open(page, "theme=papier");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").focus();
    for (let i = 0; i < 3; i++) await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await page.keyboard.press("Enter");
    await expect(popup.locator(".pr-confirm")).toHaveCount(0);
    await expect(popup.getByRole("combobox")).toBeFocused();
    await page.keyboard.press("Enter");
    await popup.getByRole("button", { name: "Trotzdem füllen" }).focus();
    await page.keyboard.press("Enter");
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
  });

  test("at 200 % both hosts are in view when the focus lands", async ({ page }) => {
    await page.setViewportSize({ width: 1400, height: 1000 });
    await open(page, "theme=nacht&text=200");
    const popup = await onRelated(page);
    await page.keyboard.press("Enter");
    await expect(popup.getByRole("button", { name: "Füllen", exact: true })).toBeFocused();
    const seen = await popup.evaluate((p) => {
      const area = p.querySelector<HTMLElement>(".pr-popup__scroll");
      const reach = p.querySelector<HTMLElement>(".pr-popup__reach");
      if (area === null || reach === null) return ["no scroll area"];
      const a = area.getBoundingClientRect();
      const top = a.top + reach.offsetHeight;
      return Array.from(p.querySelectorAll<HTMLElement>(".pr-confirm__hosts dd")).map((dd) => {
        const r = dd.getBoundingClientRect();
        return r.top >= top - 1 && r.bottom <= a.bottom + 1 ? "in view" : "hidden";
      });
    });
    expect(seen).toEqual(["in view", "in view"]);
  });

  test("the save prompt ignores Enter until its guard has passed", async ({ page }) => {
    await page.clock.install();
    await page.clock.pauseAt(new Date(Date.now() + 60_000));
    await open(page, "theme=nacht");
    const popup = popupBy(page, "Speichern-Abfrage");
    await popup.getByRole("combobox").focus();
    await page.keyboard.press("Enter");
    await expect(popup.locator(".pr-prompt")).toHaveCount(1);
    await popup.getByRole("button", { name: "Speichern", exact: true }).click();
    await expect(popup.locator(".pr-prompt")).toHaveCount(1);
    await page.clock.runFor(motion.guard);
    await popup.getByRole("combobox").focus();
    await page.keyboard.down("Enter");
    await page.keyboard.down("Enter"); // a repeat after the first answer changes nothing
    await page.keyboard.up("Enter");
    await expectText(popup.locator(".pr-slip-region"), "Eintrag gespeichert.");
    await expect(popup.locator(".pr-prompt")).toHaveCount(0);
  });
});

test.describe("N4: the pointer fills in two clicks", () => {
  test("a click on a Treffer row fills and leaves the focus in the line", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").focus();
    await popup.locator(".pr-entry", { hasText: "Example — Arbeit" }).click();
    await expectText(popup.locator(".pr-slip-region"), "Example — Arbeit wird gefüllt.");
    await expect(popup.getByRole("combobox")).toBeFocused();
  });

  test("a click on a Verwandt row opens the confirmation; a double click never fills", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.locator(".pr-entry", { hasText: "Example Shop" }).dblclick();
    await expect(popup.getByRole("dialog")).toBeVisible();
    // Whatever the second click landed on, nothing was filled.
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
    await page.waitForTimeout(motion.guard);
    await popup.getByRole("button", { name: "Füllen", exact: true }).click();
    await expectText(popup.locator(".pr-slip-region"), "Example Shop wird gefüllt.");
  });

  test("a quick click on Füllen right after opening is ignored", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.locator(".pr-entry", { hasText: "Example Shop" }).click();
    await popup.getByRole("button", { name: "Füllen", exact: true }).click();
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
  });

  test("a press begun right after opening and released after the guard is ignored (round 4, m1)", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.locator(".pr-entry", { hasText: "Example Shop" }).click();
    const fill = popup.getByRole("button", { name: "Füllen", exact: true });
    await fill.hover();
    await page.mouse.down();
    await page.waitForTimeout(motion.guard + 100);
    await page.mouse.up();
    await expect(popup.getByRole("dialog")).toBeVisible();
    await expect(popup.locator(".pr-slip-region")).toHaveText("");
    // A press that begins after the guard answers.
    await fill.click();
    await expectText(popup.locator(".pr-slip-region"), "Example Shop wird gefüllt.");
  });

  test("the hint is a click target without focus: ↵ Prüfen opens, ↵ Füllen fills", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = await onRelated(page);
    const hint = popup.locator(".pr-entry--selected .pr-entry__hint");
    await expect(hint).toHaveCSS("cursor", "pointer");
    expect(await hint.evaluate((h) => h.querySelector("[tabindex], button, a") === null && !h.hasAttribute("tabindex"))).toBe(true);
    await hint.click();
    await expect(popup.getByRole("dialog")).toBeVisible();
    await page.keyboard.press("Escape");
    await page.keyboard.press("ArrowUp");
    await popup.locator(".pr-entry--selected .pr-entry__hint").click();
    await expectText(popup.locator(".pr-slip-region"), "Example — Arbeit wird gefüllt.");
  });

  test("a click on a command row runs it", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").fill("> sp");
    await popup.locator(".pr-entry", { hasText: "sperren" }).click();
    await expect(popup.getByLabel("Master-Passwort")).toBeFocused();
  });
});

test.describe("N5: screen readers hear both hosts when a confirmation opens", () => {
  test("Verwandt is a dialog, Kein Bezug an alertdialog, both described by the body and both hosts", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = await onRelated(page);
    await page.keyboard.press("Enter");
    const dialog = popup.getByRole("dialog", { name: "Auf einer verwandten Seite füllen?" });
    await expect(dialog).toBeVisible();
    await expect(dialog).toHaveAccessibleDescription(/Prüf den markierten Teil\..*Diese Seite.*login\.example\.com.*Gespeichert für.*shop\.example\.com/);
    await expect(dialog.getByRole("button", { name: "Füllen", exact: true })).toBeFocused();
    await page.keyboard.press("Escape");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    const alert = popup.getByRole("alertdialog", { name: "Diese Seite ist nicht die, für die der Eintrag gespeichert wurde." });
    await expect(alert).toBeVisible();
    await expect(alert).toHaveAccessibleDescription(/login\.example\.com.*bücher\.example \(xn--bcher-kva\.example\)/);
    await expect(alert.getByRole("button", { name: "Abbrechen" })).toBeFocused();
  });

  test("the hostname is one spoken string, not label by label", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await expect(popup.locator(".pr-entry", { hasText: "Example Shop" })).toHaveAccessibleName(/shop\.example\.com/);
  });
});

test.describe("minors", () => {
  test("m1: the busy band moves a background, never a box out of the button", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = popupBy(page, "gesperrt");
    const field = popup.getByLabel("Master-Passwort");
    await field.fill("falsch");
    await field.press("Enter");
    const busy = popup.locator(".pr-button--busy");
    await expect(busy).toHaveCount(1);
    const samples = await busy.evaluate(async (b) => {
      const out: string[] = [];
      const after = getComputedStyle(b, "::after");
      out.push(`transform=${after.transform}`, `anim=${after.animationName}`);
      for (let i = 0; i < 20; i++) {
        if (b.scrollWidth > b.clientWidth) out.push(`overflow ${String(b.scrollWidth)}>${String(b.clientWidth)}`);
        await new Promise((r) => requestAnimationFrame(r));
      }
      return out;
    });
    expect(samples).toEqual(["transform=none", "anim=pr-busy"]);
  });

  test("m2: copying from an IDN entry of another site names it readable and as A-label, with the clear time", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("combobox").focus();
    for (let i = 0; i < 3; i++) await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Alt+KeyP");
    await expectText(popup.locator(".pr-slip-region"), "Kopiert. In 30 Sekunden wieder weg. Der Eintrag gehört zu bücher.example (xn--bcher-kva.example), nicht zu dieser Seite.");
    await expect(popup.locator(".pr-slip__wick")).toHaveCount(1);
    // The warning slip is a plate of the book.
    await expect(page.locator(".pb-plate", { hasText: "Zettel und Tastenhinweis" }).first().locator(".pr-slip--warning")).toBeVisible();
  });

  test("m5: on the lock screen a copy slip shows only the generic text", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = await onRelated(page);
    await page.keyboard.press("Alt+KeyP");
    await expectText(popup.locator(".pr-slip-region"), /shop\.example\.com/);
    await page.keyboard.press("Control+a");
    await page.keyboard.type("> sperren");
    await page.keyboard.press("Enter");
    await expect(popup.getByLabel("Master-Passwort")).toBeFocused();
    await expectText(popup.locator(".pr-slip-region"), "Kopiert. In 30 Sekunden wieder weg.");
    await expect(popup.locator(".pr-slip--warning")).toHaveCount(0);
  });

  test("m6: Nie für diese Seite answers with its own slip; Nicht jetzt stays quiet", async ({ page }) => {
    await open(page, "theme=nacht");
    const save = popupBy(page, "Speichern-Abfrage");
    await page.waitForTimeout(motion.guard);
    await save.getByRole("button", { name: "Nie für diese Seite" }).click();
    await expectText(save.locator(".pr-slip-region"), "Für login.example.com wird bis zum Neustart des Browsers nicht mehr nach dem Speichern gefragt.");
    await expect(save.locator(".pr-prompt")).toHaveCount(0);
    const update = popupBy(page, "Aktualisieren-Abfrage");
    await update.getByRole("button", { name: "Nicht jetzt" }).click();
    await expect(update.locator(".pr-prompt")).toHaveCount(0);
    await expect(update.locator(".pr-slip-region")).toHaveText("");
  });

  test("m7: opening the menu with a click focuses Sperren at once, in every browser", async ({ page }) => {
    await open(page, "theme=nacht");
    const popup = page.locator(".pr-popup").first();
    await popup.getByRole("button", { name: "Menü" }).click();
    // No polling: the focus is there when the click returns.
    expect(await page.evaluate(() => document.activeElement?.textContent.trim())).toBe("Sperren");
  });
});
