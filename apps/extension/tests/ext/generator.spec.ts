// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The generator (07 §4.4) on the fake client: the gen.* messages, the
// popup's `> generate` command.

import { click, send, waitFor, waitReady } from "./driver";
import { expect, test } from "./fixture";

test("gen.password and gen.passphrase answer popup and vault, check their options", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "locked", extraItems: 0 })).toMatchObject({ ok: true });
  const pw = await send(d, "gen.password", { options: { length: 24, uppercase: true, lowercase: true, digits: true, symbols: false, easyToType: true } });
  expect(pw.ok).toBe(true);
  expect(String(pw.value)).toMatch(/^[A-Za-z0-9]{24}$/);
  const pp = await send(d, "gen.passphrase", { options: { words: 4, separator: ".", capitalize: false, includeNumber: false } });
  expect(pp.ok).toBe(true);
  expect(String(pp.value).split(".")).toHaveLength(4);
  expect((await send(d, "gen.password", { options: { length: 4, uppercase: true, lowercase: true, digits: true, symbols: true, easyToType: false } })).ok).toBe(false);
  expect((await send(d, "gen.password", {})).ok).toBe(false);
});

test("> generate opens the generator in the popup and switches to a passphrase", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  await d.open("popup.html");
  await waitReady(d);
  await waitFor(d, () => document.querySelector(".pr-reach__input") !== null, null);
  // The Generator chip writes the command in the page's language.
  await click(d, "button", "Generator");
  await waitFor(d, () => (document.querySelector<HTMLInputElement>(".pr-reach__input")?.value ?? "").startsWith("> "), null);
  // The command list shows the generate command first; choosing it runs it.
  await waitFor(d, () => document.querySelector("[role=option]") !== null, null);
  await click(d, "[role=option]");
  await waitFor(d, () => (document.querySelector("[data-testid=generator-value]")?.textContent ?? "").length >= 20, null);
  // The second radio is the passphrase.
  await d.evaluate(() => {
    document.querySelectorAll<HTMLInputElement>(".pr-generator input[type=radio]")[1]?.click();
  }, null);
  await waitFor(d, () => (document.querySelector("[data-testid=generator-value]")?.textContent ?? "").split("-").length >= 5, null);
});

test("E-07: user names, the session history (unlocked only) and fill-and-save from the popup only", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  const word = await send(d, "gen.username", { options: { kind: "randomWord" } });
  expect(word.ok).toBe(true);
  expect(String(word.value)).toMatch(/^[a-z]+\d{2}$/);
  const plus = await send(d, "gen.username", { options: { kind: "plusAddress", email: "dana@example.org" } });
  expect(String(plus.value)).toMatch(/^dana\+[a-z]+@example\.org$/);
  expect((await send(d, "gen.username", { options: { kind: "plusAddress", email: "no-at-sign" } })).ok).toBe(false);
  const pw = await send(d, "gen.password", { options: { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, easyToType: false } });
  const history = await send(d, "gen.history", {});
  expect(history.ok).toBe(true);
  expect((history.value as { value: string }[])[0]?.value).toBe(pw.value);
  // The vault page may not fill a tab: only the popup's click does.
  expect((await send(d, "gen.fillAndSave", { options: { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, easyToType: false }, page: { origin: "https://login.shop.test", tabId: null } })).ok).toBe(false);
});

test("E-07: the vault's Generator page lists this session's values", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  await d.open("vault.html#generator");
  await waitFor(d, () => (document.querySelector("[data-testid=generator-value]")?.textContent ?? "").length >= 20, null);
  await d.evaluate(() => {
    const fold = document.querySelector<HTMLDetailsElement>("[data-testid=generator-history]");
    if (fold !== null) fold.open = true;
  }, null);
  await waitFor(d, () => document.querySelector("[data-testid=generator-history-row]") !== null, null);
});
