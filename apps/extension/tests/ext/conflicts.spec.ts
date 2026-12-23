// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Conflicts in the built extension (ADR 0730, 0731): a form saved over a
// newer change overwrites nothing; the item shows both values and the user
// chooses in the page.

import { send } from "./driver";
import { expect, test } from "./fixture";

interface Detail { item: { summary: { id: string; name: string }; revision: number; notes: string; conflicts: { label: string }[] } }

const draft = (name: string, notes: string) => ({ template: "note", name, fields: [], uris: [], tags: [], notes, favorite: false, reprompt: false });

test("a form saved over a newer change ends in a choice, not in an overwrite", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const made = (await send(d, "vault.create", { draft: draft("AA Konflikt", "alt") })) as { value: Detail };
  const id = made.value.item.summary.id;
  const revision = made.value.item.revision;
  await d.open("vault.html");

  // The page's form is open while the item changes behind it.
  await d.evaluate(async (name) => {
    const until = async (f: () => boolean) => {
      for (let i = 0; i < 100 && !f(); i++) await new Promise((r) => setTimeout(r, 50));
    };
    const row = () => [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((x) => x.textContent.includes(name));
    await until(() => row() !== undefined);
    row()?.click();
    await until(() => document.body.dataset["ready"] === "item");
    document.querySelector<HTMLButtonElement>(".pr-item .pr-actions button")?.click(); // Edit
    await until(() => document.querySelector(".pr-editor") !== null);
  }, "AA Konflikt");
  expect(((await send(d, "vault.update", { id, revision, draft: draft("AA Anderswo", "neu") })) as { ok: boolean }).ok).toBe(true);
  await d.evaluate(async () => {
    const type = (el: HTMLInputElement | null | undefined, v: string) => {
      if (el === null || el === undefined) return;
      el.value = v;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    };
    type(document.querySelector<HTMLInputElement>(".pr-editor input"), "AA Formular");
    await new Promise((r) => setTimeout(r, 100));
    document.querySelector<HTMLFormElement>(".pr-editor")?.requestSubmit();
  }, null);

  const get = async () => ((await send(d, "vault.get", { id })) as { value: Detail }).value.item;
  await expect.poll(async () => (await get()).conflicts.map((c) => c.label)).toEqual(["name"]);
  const merged = await get();
  expect(merged.summary.name).toBe("AA Anderswo");
  expect(merged.notes).toBe("neu");

  // Both values stand in the page; the item is named above the list.
  const texts = () => d.evaluate(() => ({ entry: document.querySelector(".pr-conflicts__entry")?.textContent ?? "", items: document.querySelector(".pr-conflicts__items")?.textContent ?? "" }), null);
  await expect.poll(async () => (await texts()).entry).toContain("AA Formular");
  expect((await texts()).entry).toContain("AA Anderswo");
  await expect.poll(async () => (await texts()).items).toContain("AA Anderswo");

  await d.evaluate(() => {
    document.querySelectorAll<HTMLButtonElement>(".pr-conflicts__entry .pr-actions button")[1]?.click(); // Use other value
  }, null);
  await expect.poll(async () => (await get()).summary.name).toBe("AA Formular");
  expect((await get()).conflicts).toEqual([]);
  await expect.poll(async () => (await texts()).entry).toBe("");
});

test("an open item follows a newer value, so a choice is never made on an old one", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const made = (await send(d, "vault.create", { draft: draft("AA Offen", "alt") })) as { value: Detail };
  const id = made.value.item.summary.id;
  const revision = made.value.item.revision;
  await send(d, "vault.update", { id, revision, draft: draft("AA Offen", "von B") });
  await send(d, "vault.update", { id, revision, draft: draft("AA Offen", "von A") });
  const get = async () => ((await send(d, "vault.get", { id })) as { value: Detail }).value.item;
  expect((await get()).conflicts.length).toBe(1);

  await d.open("vault.html");
  await d.evaluate(async (name) => {
    const row = () => [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((x) => x.textContent.includes(name));
    for (let i = 0; i < 100 && row() === undefined; i++) await new Promise((r) => setTimeout(r, 50));
    row()?.click();
  }, "AA Offen");
  const entry = () => d.evaluate(() => document.querySelector(".pr-conflicts__entry")?.textContent ?? "", null);
  await expect.poll(entry).toContain("von B");

  // Another device's change arrives while the item is open.
  await send(d, "vault.update", { id, revision: (await get()).revision, draft: draft("AA Offen", "DRITTER") });
  await expect.poll(entry).toContain("DRITTER");
  expect(await entry()).not.toContain("von B");
});

test("the user is told when something removed in the form is still there", async ({ driver: d }) => {
  const field = (value: string, fieldId?: string) => ({ ...(fieldId === undefined ? {} : { fieldId }), kind: "text", label: "PIN", sensitive: false, value: { kind: "set", value } });
  const withField = (f: object) => ({ ...draft("AA Entfernt", "n"), fields: [f] });
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const made = (await send(d, "vault.create", { draft: withField(field("1")) })) as { value: { item: Detail["item"] & { fields: { fieldId: string }[] } } };
  const { summary, revision, fields } = made.value.item;
  await d.open("vault.html");
  await d.evaluate(async (name) => {
    const until = async (f: () => boolean) => {
      for (let i = 0; i < 100 && !f(); i++) await new Promise((r) => setTimeout(r, 50));
    };
    const row = () => [...document.querySelectorAll<HTMLElement>('[role="option"]')].find((x) => x.textContent.includes(name));
    await until(() => row() !== undefined);
    row()?.click();
    await until(() => document.body.dataset["ready"] === "item");
    document.querySelector<HTMLButtonElement>(".pr-item .pr-actions button")?.click(); // Edit
    await until(() => document.querySelector(".pr-editor") !== null);
  }, "AA Entfernt");
  expect(((await send(d, "vault.update", { id: summary.id, revision, draft: withField(field("2", fields[0]?.fieldId)) })) as { ok: boolean }).ok).toBe(true);
  await d.evaluate(async () => {
    [...document.querySelectorAll<HTMLButtonElement>(".pr-editor__row button")].at(-1)?.click(); // Remove
    await new Promise((r) => setTimeout(r, 100));
    document.querySelector<HTMLFormElement>(".pr-editor")?.requestSubmit();
  }, null);
  await expect.poll(() => d.evaluate(() => document.body.textContent, null)).toMatch(/steht noch im Eintrag|still in the item/);
});
