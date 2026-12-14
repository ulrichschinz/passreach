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
