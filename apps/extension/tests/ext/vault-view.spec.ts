// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The complete vault view in the built extension (p-vault-w1): archive,
// duplicate and empty trash through the channel, and bulk archive through
// the page itself.

import { fill, send, waitFor, waitReady } from "./driver";
import { expect, test } from "./fixture";

interface Summary { id: string; name: string; archived: boolean; trashedAt?: number }
interface Detail { item: { summary: Summary; revision: number } }

const listOf = async (d: Parameters<typeof send>[0], view: string) =>
  ((await send(d, "vault.list", { filter: { view, sort: "name" } })) as { value: Summary[] }).value;

test("archive, duplicate, empty trash", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const first = (await listOf(d, "all"))[0];
  expect(first).toBeDefined();
  const id = first?.id ?? "";

  expect(await send(d, "vault.archive", { id, archived: true })).toEqual({ ok: true, value: null });
  expect((await listOf(d, "archive")).map((x) => x.id)).toContain(id);
  expect((await listOf(d, "all")).map((x) => x.id)).not.toContain(id);
  expect(await send(d, "vault.archive", { id, archived: false })).toEqual({ ok: true, value: null });
  expect((await listOf(d, "all")).map((x) => x.id)).toContain(id);

  const copy = (await send(d, "vault.duplicate", { id })) as { ok: boolean; value: Detail };
  expect(copy.ok).toBe(true);
  expect(copy.value.item.summary.id).not.toBe(id);

  expect(await send(d, "vault.trash", { id: copy.value.item.summary.id })).toEqual({ ok: true, value: null });
  const emptied = (await send(d, "vault.emptyTrash", {})) as { ok: boolean; value: number };
  expect(emptied.ok).toBe(true);
  expect(emptied.value).toBeGreaterThanOrEqual(1);
  expect(await listOf(d, "trash")).toEqual([]);
});

test("bulk select archives the chosen items from the page", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await d.open("vault.html");
  const before = (await listOf(d, "archive")).length;
  const chosen = await d.evaluate(async () => {
    const until = async (f: () => boolean) => {
      for (let i = 0; i < 100 && !f(); i++) await new Promise((r) => setTimeout(r, 50));
    };
    await until(() => document.body.dataset["ready"] === "items" && document.querySelector('[role="option"]') !== null);
    const bar = () => [...document.querySelectorAll<HTMLButtonElement>(".pr-vault__bulk button")];
    bar()[1]?.click(); // New, Select
    await until(() => bar().length > 2);
    const rows = [...document.querySelectorAll<HTMLElement>('[role="option"]')].slice(0, 2);
    for (const r of rows) r.click();
    await new Promise((r) => setTimeout(r, 100));
    const picked = document.querySelectorAll('[role="option"][aria-selected="true"]').length;
    // Buttons now: select all, archive, add tag, remove tag, trash, done.
    bar()[1]?.click();
    return picked;
  }, null);
  expect(chosen).toBe(2);
  await expect.poll(async () => (await listOf(d, "archive")).length).toBe(before + 2);
});

test("templates list every item type; a card is created from its template", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const res = (await send(d, "vault.templates", {})) as { ok: boolean; value: { id: string; hasUris: boolean; fields: { kind: string; label: string; sensitive: boolean }[] }[] };
  expect(res.ok).toBe(true);
  const ids = res.value.map((x) => x.id);
  for (const id of ["login", "card", "note", "identity"]) expect(ids).toContain(id);
  const card = res.value.find((x) => x.id === "card");
  const draft = {
    template: "card",
    name: "Karte-Test",
    fields: (card?.fields ?? []).map((f) => ({ kind: f.kind, label: f.label, sensitive: f.sensitive, value: { kind: "set", value: f.kind === "card_number" ? "4111111111111111" : "x" } })),
    uris: [],
    tags: ["finance/cards"],
    notes: "",
    favorite: false,
    reprompt: true,
  };
  const made = (await send(d, "vault.create", { draft })) as { ok: boolean; value: { item: { summary: { template: string; tags: string[]; reprompt: boolean } } } };
  expect(made.ok).toBe(true);
  expect(made.value.item.summary).toMatchObject({ template: "card", tags: ["finance/cards"], reprompt: true });
});

test("New opens the editor with a choice of every item type", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await d.open("vault.html");
  const options = await d.evaluate(async () => {
    const until = async (f: () => boolean) => {
      for (let i = 0; i < 100 && !f(); i++) await new Promise((r) => setTimeout(r, 50));
    };
    await until(() => document.body.dataset["ready"] === "items");
    document.querySelector<HTMLButtonElement>(".pr-vault__bulk button")?.click();
    await until(() => document.querySelector(".pr-editor__type select") !== null);
    const select = document.querySelector<HTMLSelectElement>(".pr-editor__type select");
    if (select === null) return [];
    select.value = "card";
    select.dispatchEvent(new Event("change", { bubbles: true }));
    await new Promise((r) => setTimeout(r, 100));
    return [...select.options].map((o) => o.value);
  }, null);
  expect(options).toContain("card");
  expect(options).toContain("login");
  expect(options.length).toBeGreaterThanOrEqual(10);
});

test("the Devices page renames this device", async ({ driver: d }) => {
  interface Dev { name: string; thisDevice: boolean }
  const devices = async () => ((await send(d, "devices.list", {})) as { value: Dev[] }).value;
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const others = (await devices()).filter((x) => !x.thisDevice).map((x) => x.name);
  await d.open("vault.html#devices");
  const shown = await d.evaluate(async () => {
    const until = async (f: () => boolean) => {
      for (let i = 0; i < 100 && !f(); i++) await new Promise((r) => setTimeout(r, 50));
    };
    await until(() => document.body.dataset["ready"] === "devices" && document.querySelector(".pr-device") !== null);
    // Only this device has the button: every other card offers "revoke".
    const buttons = [...document.querySelectorAll<HTMLButtonElement>(".pr-device .pr-button:not(.pr-button--danger)")];
    buttons[0]?.click();
    await until(() => document.querySelector("dialog[open] input") !== null);
    const type = async (name: string) => {
      const input = document.querySelector<HTMLInputElement>("dialog[open] input");
      if (input === null) return;
      input.value = name;
      input.dispatchEvent(new InputEvent("input", { bubbles: true }));
      await new Promise((r) => setTimeout(r, 50));
      document.querySelector<HTMLButtonElement>("dialog[open] .pr-button--ruled")?.click();
    };
    await type("  ");
    await until(() => document.querySelector("dialog[open] .pr-input--error") !== null);
    const refused = document.querySelector("dialog[open] .pr-input--error") !== null;
    await type(" Work laptop ");
    await until(() => document.querySelector("dialog[open]") === null);
    await until(() => [...document.querySelectorAll(".pr-device__name")].some((e) => e.textContent === "Work laptop"));
    return { count: buttons.length, refused, names: [...document.querySelectorAll(".pr-device__name")].map((e) => e.textContent) };
  }, null);
  expect(shown.count).toBe(1);
  expect(shown.refused).toBe(true);
  expect(shown.names).toContain("Work laptop");
  // Listing again keeps the user's name; the other devices keep theirs.
  const after = await devices();
  expect(after.find((x) => x.thisDevice)?.name).toBe("Work laptop");
  expect(after.filter((x) => !x.thisDevice).map((x) => x.name)).toEqual(others);
});

test("a damaged item is marked in the list and in its detail", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const all = (await listOf(d, "all")) as (Summary & { damagedBy?: string | null })[];
  const damaged = all.filter((x) => typeof x.damagedBy === "string");
  expect(damaged).toHaveLength(1);
  const { id, name } = damaged[0] ?? { id: "", name: "" };
  await d.open(`vault.html#item=${id}`);
  const shown = await d.evaluate(async () => {
    for (let i = 0; i < 100 && document.querySelector(".pr-item .pr-note") === null; i++) await new Promise((r) => setTimeout(r, 50));
    // The name of the writer comes from the device list, a moment later.
    await new Promise((r) => setTimeout(r, 300));
    const rows = [...document.querySelectorAll<HTMLElement>('[role="option"]')].map((r) => r.innerText);
    return { rows, note: document.querySelector<HTMLElement>(".pr-item .pr-note")?.innerText ?? "" };
  }, null);
  const marked = shown.rows.filter((r) => /Damaged|Beschädigt/.test(r));
  expect(marked).toHaveLength(1);
  expect(marked[0]).toContain(name);
  expect(shown.note).toMatch(/Damaged|Beschädigt/);
  expect(shown.note).not.toMatch(/unknown device|unbekanntes Gerät/);
});

test("an item nobody can read offers to be deleted for good, and nothing else", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await send(d, "demo.unreadable", {});
  const unread = async () => ((await listOf(d, "all")) as (Summary & { damagedBy?: string | null })[]).filter((x) => x.name === "" && typeof x.damagedBy === "string");
  const [item] = await unread();
  expect(item).toBeDefined();
  await d.open(`vault.html#item=${item?.id ?? ""}`);
  const shown = await d.evaluate(async () => {
    const until = async (done: () => boolean) => {
      for (let i = 0; i < 100 && !done(); i++) await new Promise((r) => setTimeout(r, 50));
    };
    await until(() => document.querySelector(".pr-item .pr-actions button") !== null);
    const buttons = [...document.querySelectorAll<HTMLButtonElement>(".pr-item .pr-actions button")];
    const texts = buttons.map((b) => b.innerText);
    buttons[0]?.click();
    await until(() => document.querySelector("dialog[open] button") !== null);
    document.querySelector<HTMLButtonElement>("dialog[open] .pr-button--danger, dialog[open] [data-tone=danger]")?.click();
    await until(() => document.querySelector(".pr-item") === null);
    return { texts, open: document.querySelector(".pr-item") !== null };
  }, null);
  expect(shown.texts).toHaveLength(1);
  expect(shown.texts[0]).toMatch(/Delete for good|Endgültig löschen/i);
  expect(shown.open).toBe(false);
  expect(await unread()).toHaveLength(0);
});

test("a long list draws only the sigils in sight, in the vault and in the popup's search", async ({ driver: d }) => {
  test.setTimeout(120_000);
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 1800 });
  // An SVG image per entry is a document per entry: 2 000 kept the page busy for many seconds.
  const drawn = () => {
    const rows = [...document.querySelectorAll<HTMLElement>('[role="option"]')];
    const inSight = (r: HTMLElement) => { const b = r.getBoundingClientRect(); return b.height > 0 && b.top >= 0 && b.bottom <= window.innerHeight; };
    const has = (r: HTMLElement) => r.querySelector("img.pr-sigil, .pr-sigil--empty") !== null;
    const seen = rows.filter(inSight);
    return { rows: rows.length, sigils: rows.filter(has).length, complete: seen.length > 0 && seen.every(has) };
  };
  const settled = (min: number) => waitFor(d, (n) => {
    const rows = [...document.querySelectorAll<HTMLElement>('[role="option"]')];
    const seen = rows.filter((r) => { const b = r.getBoundingClientRect(); return b.height > 0 && b.top >= 0 && b.bottom <= window.innerHeight; });
    return rows.length >= n && seen.length > 0 && seen.every((r) => r.querySelector("img.pr-sigil, .pr-sigil--empty") !== null);
  }, min, 60_000);

  await d.open("vault.html");
  await settled(1900);
  const first = await d.evaluate(drawn, null);
  expect(first.complete).toBe(true);
  expect(first.sigils).toBeLessThan(200);
  // At the end of the list its last entries have theirs, and the first ones are gone again.
  await d.evaluate(() => { [...document.querySelectorAll('[role="option"]')].at(-1)?.scrollIntoView(); }, null);
  await settled(1900);
  expect((await d.evaluate(drawn, null)).sigils).toBeLessThan(200);

  await d.open("popup.html", { width: 380, height: 560 });
  await waitReady(d);
  await fill(d, "input", "e");
  await settled(500);
  expect((await d.evaluate(drawn, null)).sigils).toBeLessThan(200);
});
