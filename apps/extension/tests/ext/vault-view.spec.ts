// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The complete vault view in the built extension (p-vault-w1): archive,
// duplicate and empty trash through the channel, and bulk archive through
// the page itself.

import { send } from "./driver";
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
