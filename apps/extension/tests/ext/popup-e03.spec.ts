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
  // The selected row's pointer shortcuts: username, password, (code,) quick view.
  await waitFor(d, () => document.querySelector(".pr-entry--selected .pr-entry__action") !== null, null);
  const actions = await d.evaluate(() => [...document.querySelectorAll<HTMLElement>(".pr-entry--selected .pr-entry__action")].map((b) => b.dataset["action"]), null);
  expect(actions).toEqual(expect.arrayContaining(["username", "password", "quick"]));
  // The quick-view button opens the quick view.
  await click(d, ".pr-entry--selected [data-action=quick]");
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
  // An answer given for another page changes nothing (ADR 0715).
  expect(await send(d, "fill.remember", { id: related.id, page: { origin: "https://login.shop.test", tabId: null } })).toMatchObject({ ok: false, failure: { code: "pageChanged" } });
  const r = await send(d, "fill.remember", { id: related.id, page: { origin: "https://www.shop.test", tabId: null } });
  expect(r).toMatchObject({ ok: true, value: { host: "www.shop.test" } });
  const after = (await send(d, "popup.open", {})).value as { hits: { id: string }[] };
  expect(after.hits.map((h) => h.id)).toContain(related.id);
  // Now a hit: remembering again is refused; the vault page may not ask at all.
  expect((await send(d, "fill.remember", { id: related.id, page: { origin: "https://www.shop.test", tabId: null } })).ok).toBe(false);
  await d.open("vault.html");
  expect((await send(d, "fill.remember", { id: related.id, page: { origin: "https://www.shop.test", tabId: null } })).ok).toBe(false);
});

test("totp.add stores a checked otpauth URI in the item; a bad one is refused", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  expect(await send(d, "demo.page", { url: "https://login.shop.test/" })).toMatchObject({ ok: true });
  await d.open("popup.html");
  await waitReady(d);
  const data = (await send(d, "popup.open", {})).value as { hits: { id: string; hasTotp: boolean }[] };
  const item = data.hits.find((h) => !h.hasTotp);
  expect(item, "a hit without a code on login.shop.test").toBeDefined();
  if (item === undefined) return;
  expect((await send(d, "totp.add", { id: item.id, uri: "otpauth://totp/Shop:dana?secret=" })).ok).toBe(false);
  expect((await send(d, "totp.add", { id: item.id, uri: "https://evil.test/" })).ok).toBe(false);
  const r = await send(d, "totp.add", { id: item.id, uri: "otpauth://totp/Shop:dana?secret=JBSWY3DPEHPK3PXP&issuer=Shop" });
  expect(r.ok).toBe(true);
  const code = (await send(d, "totp.code", { id: item.id })).value as { code: string };
  expect(code.code).toMatch(/^\d{6}$/);
  // The other fields kept their values.
  const after = (await send(d, "vault.get", { id: item.id })).value as { item: { fields: { kind: string }[] } };
  expect(after.item.fields.map((f) => f.kind)).toEqual(expect.arrayContaining(["username", "password", "totp"]));
});

test("gen.save stores a new login for the active page, only from the popup", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
  expect(await send(d, "demo.page", { url: "https://signup.newsite.test/register" })).toMatchObject({ ok: true });
  expect((await send(d, "gen.save", { password: "Gen-Pass-123456", page: { origin: "https://signup.newsite.test", tabId: null } })).ok).toBe(false);
  await d.open("popup.html");
  await waitReady(d);
  expect(await send(d, "gen.save", { password: "Gen-Pass-123456", page: { origin: "https://signup.other.test", tabId: null } })).toMatchObject({ ok: false, failure: { code: "pageChanged" } });
  const r = await send(d, "gen.save", { password: "Gen-Pass-123456", page: { origin: "https://signup.newsite.test", tabId: null } });
  expect(r.ok).toBe(true);
  const created = (r.value as { item: { summary: { id: string; name: string } } }).item.summary;
  expect(created.name).toBe("signup.newsite.test");
  const data = (await send(d, "popup.open", {})).value as { hits: { id: string }[] };
  expect(data.hits.map((h) => h.id)).toContain(created.id);
});
