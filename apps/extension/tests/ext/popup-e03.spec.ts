// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// E-03 popup on the fake client: copy with expiry (the background clears
// the clipboard after the set time), open/edit in the vault from the quick
// view, the sync command's report.

import { click, send, waitFor, waitReady } from "./driver";
import { expect, test } from "./fixture";

test("a copy schedules the clear at the set time; 0 turns clearing off", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  const settings = (await send(d, "settings.get", {})).value as Record<string, unknown>;
  expect((await send(d, "settings.set", { settings: { ...settings, clipboardClearSecs: 5 } })).ok).toBe(true);
  const before = Date.now();
  const r = await send(d, "clipboard.copied", {});
  expect(r.ok).toBe(true);
  const until = (r.value as { until: number | null }).until;
  expect(until).not.toBeNull();
  expect(until as number).toBeGreaterThanOrEqual(before + 4500);
  expect(until as number).toBeLessThanOrEqual(Date.now() + 5500);
  if (d.name === "chromium") {
    // Chromium: an offscreen document holds the timer, clears and closes
    // itself. (Reading the clipboard back would need clipboardRead, which
    // the extension does not ask for.)
    const offscreen = () =>
      d.evaluate(async () => {
        const rt = (globalThis as unknown as { chrome: { runtime: { getContexts(f: { contextTypes: string[] }): Promise<unknown[]> } } }).chrome.runtime;
        return (await rt.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] })).length;
      }, null);
    expect(await offscreen()).toBe(1);
    await new Promise((res) => setTimeout(res, 6000));
    expect(await offscreen()).toBe(0);
  }
  expect((await send(d, "settings.set", { settings: { ...settings, clipboardClearSecs: 0 } })).ok).toBe(true);
  expect(((await send(d, "clipboard.copied", {})).value as { until: number | null }).until).toBeNull();
});

test("the quick view offers Open in vault and Edit; sync reports what moved", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  expect(await send(d, "demo.page", { url: "https://login.example.com/signin" })).toMatchObject({ ok: true });
  await d.open("popup.html");
  await waitReady(d);
  await waitFor(d, () => document.querySelector("[role=option]") !== null, null);
  // Shift+Enter on the first row opens the quick view.
  await d.press("ArrowDown");
  await d.press("Shift+Enter");
  await waitFor(d, () => document.querySelector(".pr-detail__actions") !== null, null);
  const labels = await d.evaluate(() => [...document.querySelectorAll(".pr-detail__actions button")].map((b) => b.textContent.trim()), null);
  expect(labels).toEqual(["Im Tresor öffnen", "Bearbeiten"]);
  // The sync command answers with what was received and sent.
  await d.press("Escape");
  await d.evaluate(() => {
    const input = document.querySelector<HTMLInputElement>(".pr-reach__input");
    if (input === null) return;
    input.value = "> sync";
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, null);
  await waitFor(d, () => document.querySelector("[role=option]") !== null, null);
  await click(d, "[role=option]");
  await waitFor(d, () => /Abgeglichen|Netzwerk|Server|nicht/.test(document.body.textContent), null);
});

test("fill.remember adds the page to a Related item only, and only from the popup", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  expect(await send(d, "demo.page", { url: "https://www.shop.test/account" })).toMatchObject({ ok: true });
  await d.open("popup.html");
  await waitReady(d);
  const data = (await send(d, "popup.open", {})).value as { hits: { id: string }[]; related: { id: string }[] };
  const related = data.related[0];
  expect(related, "the demo vault has a Related item for www.shop.test").toBeDefined();
  if (related === undefined) return;
  const r = await send(d, "fill.remember", { id: related.id });
  expect(r).toMatchObject({ ok: true, value: { host: "www.shop.test" } });
  const after = (await send(d, "popup.open", {})).value as { hits: { id: string }[] };
  expect(after.hits.map((h) => h.id)).toContain(related.id);
  // Now a hit: remembering again is refused; the vault page may not ask at all.
  expect((await send(d, "fill.remember", { id: related.id })).ok).toBe(false);
  await d.open("vault.html");
  expect((await send(d, "fill.remember", { id: related.id })).ok).toBe(false);
});
