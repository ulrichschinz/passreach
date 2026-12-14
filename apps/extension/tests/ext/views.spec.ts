// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Screenshots of every view of docs/09 §6.1-§6.6 on the fake client, in
// both themes and both languages, in Chromium and Firefox, for the design
// critique (05 §2.2). Each run walks all views in one browser and writes
// target/extension-shots/<browser>/<lang>-<theme>/<nn>-<view>.png (not
// committed, like the pattern book's). Along the way it checks that each
// view shows what it should, so a broken view fails instead of being
// photographed.

import { mkdirSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { click, fill, send, waitFor, waitReady, type ExtDriver, type Locale, type Scheme } from "./driver";
import { expect, test } from "./fixture";

const here = dirname(fileURLToPath(import.meta.url));
const SHOTS = resolve(here, "../../../../target/extension-shots");
const POPUP = { width: 380, height: 560 };
const TAB = { width: 1280, height: 800 };
const PANEL = { width: 400, height: 800 };
const PASSWORD = "correct horse battery staple";

const variants: { locale: Locale; scheme: Scheme }[] = [
  { locale: "de-DE", scheme: "dark" },
  { locale: "de-DE", scheme: "light" },
  { locale: "en-US", scheme: "dark" },
  { locale: "en-US", scheme: "light" },
];

async function shot(d: ExtDriver, dir: string, name: string): Promise<void> {
  // Fonts and the seal's unfolding settle first.
  await d.evaluate(() => document.fonts.ready.then(() => new Promise((ok) => setTimeout(ok, 450))), null);
  // The popup is 380 × 560 even where the window cannot be that small (Firefox).
  const popup = await d.evaluate(() => document.body.dataset["page"] === "popup", null);
  await d.screenshot(join(dir, `${name}.png`), popup ? "body" : undefined);
}

async function reset(d: ExtDriver, scenario: "noAccount" | "locked" | "unlocked"): Promise<void> {
  await d.open("vault.html", TAB);
  expect(await send(d, "demo.reset", { scenario, extraItems: 0 })).toMatchObject({ ok: true });
  expect(await send(d, "demo.page", { url: "https://login.example.com/signin" })).toMatchObject({ ok: true });
}

// Every message id of I-01; one shown as text means a missing translation.
const I18N = resolve(here, "../../../../i18n/en");
const IDS = readdirSync(I18N)
  .filter((f) => f.endsWith(".ftl"))
  .flatMap((f) => Array.from(readFileSync(join(I18N, f), "utf8").matchAll(/^([a-z][a-z0-9-]*) =/gm), (m) => m[1] ?? ""));

const noRawIds = (d: ExtDriver) =>
  d.evaluate((ids) => {
    const words = new Set(document.body.innerText.split(/[^a-z0-9-]+/));
    return ids.find((id) => words.has(id)) ?? "";
  }, IDS);

for (const v of variants) {
  test.describe(`${v.locale} ${v.scheme}`, () => {
    test.use({ extLocale: v.locale, extScheme: v.scheme });

    test("every view", async ({ driver: d }) => {
      test.setTimeout(240_000);
      const lang = v.locale.slice(0, 2);
      const dir = join(SHOTS, d.name, `${lang}-${v.scheme === "dark" ? "nacht" : "papier"}`);
      mkdirSync(dir, { recursive: true });
      const check = async (name: string) => {
        expect(await noRawIds(d), `${name}: raw text id`).toBe("");
        expect(await d.evaluate(() => document.documentElement.lang, null)).toBe(lang);
        // 09 §11: at most one filled brass surface, nothing scrolls sideways,
        // no secret shown before the user asks.
        const facts = await d.evaluate(
          () => ({
            brass: Array.from(document.querySelectorAll("[data-brass-fill]")).filter((e) => (e as HTMLElement).offsetParent !== null).length,
            sideways: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
            revealed: document.body.innerText.includes("correct horse battery staple"),
          }),
          null,
        );
        expect({ sideways: facts.sideways, revealed: facts.revealed }, name).toEqual({ sideways: false, revealed: false });
        expect(facts.brass, `${name}: filled brass surfaces`).toBeLessThanOrEqual(1);
        await shot(d, dir, name);
      };

      // 6.5 Setup, all five steps.
      await reset(d, "noAccount");
      await d.open("setup.html", TAB);
      await waitReady(d);
      await check("01-setup-1-server");
      await click(d, ".pr-demo button");
      await click(d, ".pr-actions .pr-button--filled");
      await waitFor(d, () => document.querySelector(".pr-fingerprint") !== null, null);
      await check("02-setup-1-fingerprint");
      await click(d, ".pr-actions .pr-button--filled");
      await waitFor(d, () => document.querySelectorAll("input[type=password]").length === 2, null);
      await fill(d, "input[type=password]", "ein langes Master-Passwort 2026");
      await d.evaluate(() => {
        const el = document.querySelectorAll<HTMLInputElement>("input[type=password]")[1];
        if (el === undefined) return;
        el.value = "ein langes Master-Passwort 2026";
        el.dispatchEvent(new Event("input", { bubbles: true }));
      }, null);
      await check("03-setup-2-password");
      await click(d, ".pr-actions .pr-button--filled");
      await waitFor(d, () => document.querySelector("input[type=checkbox]") !== null, null);
      await check("04-setup-3-kit");
      await click(d, "input[type=checkbox]");
      await click(d, ".pr-actions .pr-button--filled");
      await waitFor(d, () => document.querySelector(".pr-seal") !== null, null);
      await check("05-setup-4-home-seal");
      await click(d, ".pr-actions .pr-button--filled");
      await check("06-setup-5-quick");
      await click(d, ".pr-actions .pr-button--filled");
      await check("07-setup-done");

      // Popup without account.
      await reset(d, "noAccount");
      await d.open("popup.html", POPUP);
      expect(await waitReady(d)).toBe("setup");
      await check("08-popup-no-account");

      // 6.1 Lock screen in the popup and in the vault tab.
      await reset(d, "locked");
      await d.open("popup.html", POPUP);
      expect(await waitReady(d)).toBe("lock");
      await check("10-popup-lock");
      await fill(d, "input[type=password]", "falsch");
      await d.press("Enter");
      await waitFor(d, () => document.querySelector(".pr-input--error") !== null, null);
      await check("11-popup-lock-wrong");
      await d.open("vault.html", TAB);
      expect(await waitReady(d)).toBe("lock");
      await check("12-vault-lock");

      // 6.2 Popup, unlocked, on a page with a match.
      await fill(d, "input[type=password]", PASSWORD);
      await d.press("Enter");
      await waitFor(d, () => document.body.dataset["ready"] === "items", null);
      await d.open("popup.html", POPUP);
      expect(await waitReady(d)).toBe("list");
      await check("13-popup-list");
      await d.press("ArrowDown", "ArrowDown");
      await d.press("Enter");
      await waitFor(d, () => document.querySelector(".pr-confirm") !== null, null);
      await check("14-popup-confirm-other-site");
      await d.press("Escape");
      await d.press("Shift+Enter");
      await waitFor(d, () => document.querySelector(".pr-detail") !== null, null);
      await check("15-popup-quick-view");
      await d.press("Escape");
      await fill(d, ".pr-reach__input", "> ");
      await check("16-popup-commands");
      await fill(d, ".pr-reach__input", "zzzz-nothing");
      await waitFor(d, () => document.querySelector(".pr-empty--search") !== null, null);
      await check("17-popup-no-results");

      // 6.6 Status thread: offline, pending, untrusted.
      await d.open("vault.html", TAB);
      await send(d, "demo.connection", { connection: "offline" });
      await d.open("popup.html", POPUP);
      await waitReady(d);
      await check("18-popup-offline");
      await d.open("vault.html", TAB);
      await send(d, "demo.connection", { connection: "online" });
      await send(d, "demo.trust", { trust: { kind: "serverIdentityMismatch" } });
      await d.open("popup.html", POPUP);
      await waitReady(d);
      await check("19-popup-untrusted");
      await d.open("vault.html#diagnosis", TAB);
      await waitFor(d, () => document.body.dataset["ready"] === "diagnosis", null);
      await check("20-vault-diagnosis-untrusted");
      await send(d, "demo.trust", { trust: { kind: "ok" } });
      await d.open("vault.html#diagnosis", TAB);
      await waitFor(d, () => document.body.dataset["ready"] === "diagnosis", null);
      await check("21-vault-diagnosis");

      // 6.3 Vault in a tab (two columns) and in the side panel (one).
      await d.open("vault.html", TAB);
      await waitFor(d, () => document.body.dataset["ready"] === "items", null);
      await check("22-vault-tab-list");
      await d.press("ArrowDown", "ArrowDown", "Enter");
      await waitFor(d, () => document.body.dataset["ready"] === "item", null);
      await check("23-vault-tab-item");
      await click(d, ".pr-vault__chips button", lang === "de" ? "Codes" : "Codes");
      await waitFor(d, () => document.body.dataset["ready"] === "items", null);
      await check("24-vault-tab-codes");
      await d.open("vault.html?in=panel", PANEL);
      await waitFor(d, () => document.body.dataset["ready"] === "items", null);
      await check("25-vault-panel-list");
      await d.press("ArrowDown", "Enter");
      await waitFor(d, () => document.body.dataset["ready"] === "item", null);
      await check("26-vault-panel-item");

      // Health, devices, settings.
      await d.open("vault.html#health", TAB);
      await waitFor(d, () => document.body.dataset["ready"] === "health", null);
      await check("27-vault-health");
      await d.open("vault.html#devices", TAB);
      await waitFor(d, () => document.body.dataset["ready"] === "devices", null);
      await check("28-vault-devices");
      await click(d, ".pr-device .pr-button--danger");
      await waitFor(d, () => document.querySelector("dialog[open]") !== null, null);
      await check("29-vault-devices-revoke");
      await d.open("vault.html#settings", TAB);
      await waitFor(d, () => document.body.dataset["ready"] === "settings", null);
      await check("30-vault-settings");
      await d.open("vault.html?in=panel#settings", PANEL);
      await waitFor(d, () => document.body.dataset["ready"] === "settings", null);
      await check("31-vault-panel-settings");
    });
  });
}
