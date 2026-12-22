// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Findings of the owner's first test round (2026-12-22): a change goes to
// the server on its own and there is a visible sync button (ADR 0700); a
// login without an address says so and offers to add the page's.

import { send, waitFor, waitReady } from "./driver";
import { expect, test } from "./fixture";

const login = (name: string, uris: { uri: string; matchMode: string }[]) => ({
  template: "login",
  name,
  fields: [
    { kind: "username", label: "Benutzername", sensitive: false, value: { kind: "set", value: "mara" } },
    { kind: "password", label: "Passwort", sensitive: true, value: { kind: "set", value: "Pw-1-sehr-lang!" } },
  ],
  uris,
  tags: [],
  notes: "",
  favorite: false,
  reprompt: false,
});

test("a saved change is sent without a sync command; offline it waits and goes out later", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const pending = async () => ((await send(d, "app.state", {})) as { value: { status: { pendingWrites: number } } }).value.status.pendingWrites;
  await expect.poll(pending).toBe(0);
  expect((await send(d, "vault.create", { draft: login("Automatisch", [{ uri: "https://auto.test/", matchMode: "host" }]) })).ok).toBe(true);
  await expect.poll(pending).toBe(0);

  await send(d, "demo.connection", { connection: "offline" });
  expect((await send(d, "vault.create", { draft: login("Wartet", [{ uri: "https://wartet.test/", matchMode: "host" }]) })).ok).toBe(true);
  expect(await pending()).toBe(1);
  await send(d, "demo.connection", { connection: "online" });
  await expect.poll(pending, { timeout: 10_000 }).toBe(0);
});

test("the popup and the vault show a sync button that reports the result", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  for (const page of ["vault.html", "popup.html"]) {
    await d.open(page);
    await waitReady(d);
    await waitFor(d, () => document.querySelector(".pr-thread__sync") !== null, null);
    await d.evaluate(() => {
      (document.querySelector(".pr-thread__sync") as HTMLButtonElement).click();
    }, null);
    await waitFor(d, () => /Abgeglichen|Synced/.test(document.querySelector(".pr-thread")?.textContent ?? ""), null);
  }
});

test("a login without an address: the popup says so and the editor offers the page", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const made = (await send(d, "vault.create", { draft: login("Zzz ohne Adresse", []) })) as { ok: boolean; value: { item: { summary: { id: string } } } };
  expect(made.ok).toBe(true);
  const id = made.value.item.summary.id;

  await send(d, "demo.page", { url: "https://runway.example/login" });
  await d.open("popup.html");
  await waitReady(d);
  await d.evaluate(() => {
    const line = document.querySelector("input") as HTMLInputElement;
    line.value = "Zzz ohne";
    line.dispatchEvent(new Event("input", { bubbles: true }));
  }, null);
  await waitFor(d, () => /Zzz ohne Adresse/.test(document.querySelector("[role=option]")?.textContent ?? ""), null);
  await d.evaluate(() => {
    (document.querySelector("input") as HTMLInputElement).dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
  }, null);
  await waitFor(d, () => /keine Adresse gespeichert|no saved address/.test(document.querySelector(".pr-detail")?.textContent ?? ""), null);
  const buttons = await d.evaluate(() => Array.from(document.querySelectorAll(".pr-detail button"), (b) => b.textContent).join("|"), null);
  expect(buttons).toMatch(/Adresse ergänzen|Add an address/);
  expect(buttons).not.toMatch(/(^|\|)(Ausfüllen|Fill)(\||$)/);

  // The editor: the page is there as an address, but nothing is saved yet.
  await d.open(`vault.html#address=${encodeURIComponent(id)},${encodeURIComponent("https://runway.example")}`);
  await waitFor(d, () => document.querySelector(".pr-editor") !== null, null);
  const uris = async () => ((await send(d, "vault.get", { id })) as { value: { item: { uris: { uri: string }[] } } }).value.item.uris.map((u) => u.uri);
  expect(await d.evaluate(() => Array.from(document.querySelectorAll(".pr-editor input"), (i) => (i as HTMLInputElement).value).includes("https://runway.example"), null)).toBe(true);
  expect(await uris()).toEqual([]);
  await d.evaluate(() => {
    (document.querySelector(".pr-editor button[type=submit]") as HTMLButtonElement).click();
  }, null);
  await expect.poll(uris).toEqual(["https://runway.example"]);
});

test("a new login without an address: the editor shows an empty address and says what is missing", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await d.open("vault.html#new");
  await waitFor(d, () => document.querySelector(".pr-editor") !== null, null);
  await waitFor(d, () => /Ohne Adresse kann|Without an address/.test(document.querySelector(".pr-editor")?.textContent ?? ""), null);
});
