// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Save new logins (E-06 basic) in the built extension: a submitted login
// (here through the demo switch, as the capture content script reports
// it) sets the badge state; the popup offers "Save?" with the username
// prefilled and editable; saving writes a login item through the vault;
// the same login again with another password is an update, and with the
// same password "already saved".

import { send, waitFor } from "./driver";
import { expect, test } from "./fixture";

const URL_ = "https://konto.neu-e06.test/anmelden";

interface Offer { kind: string; id?: string; username?: string; item?: { name: string } }
/** The demo switch answers only the vault page; the popup reads the offer. */
const capture = async (d: Parameters<typeof send>[0], username: string, password: string): Promise<void> => {
  await d.open("vault.html");
  expect(await send(d, "demo.capture", { url: URL_, username, password })).toEqual({ ok: true, value: null });
  await d.open("popup.html");
};
const offer = async (d: Parameters<typeof send>[0]): Promise<Offer | undefined> => {
  const r = (await send(d, "popup.open", {})) as { ok: boolean; value: { save?: Offer } };
  expect(r.ok).toBe(true);
  return r.value.save ?? undefined; // Firefox hands back null for an absent field
};

test("save, edit the username, update, already saved", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await send(d, "demo.page", { url: URL_ });
  expect(await send(d, "demo.capture", { url: URL_, username: "neu.kundin", password: "Erst-Pass-1!" })).toEqual({ ok: true, value: null });
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { saveWaiting: true } });

  // The popup shows the card with the username prefilled in an input.
  await d.open("popup.html");
  await waitFor(d, () => (document.querySelector<HTMLInputElement>(".pr-prompt input")?.value ?? "") === "neu.kundin", null);

  const first = await offer(d);
  expect(first).toMatchObject({ kind: "save", username: "neu.kundin" });
  const id = first?.id ?? "";
  expect(await send(d, "save.edit", { id, username: "neu.kundin@example.test" })).toEqual({ ok: true, value: null });
  expect(await send(d, "save.answer", { id, answer: "save" })).toEqual({ ok: true, value: null });
  expect(await offer(d)).toBeUndefined();
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { saveWaiting: false } });
  const found = (await send(d, "vault.search", { query: "neu-e06", filter: null })) as { value: { id: string; subtitle?: string }[] };
  expect(found.value.length).toBe(1);
  expect(found.value[0]?.subtitle).toBe("neu.kundin@example.test");

  // The same username with a new password: an update of that item.
  await capture(d, "neu.kundin@example.test", "Zweit-Pass-2!");
  const second = await offer(d);
  expect(second).toMatchObject({ kind: "update", username: "neu.kundin@example.test" });
  expect(await send(d, "save.answer", { id: second?.id ?? "", answer: "save" })).toEqual({ ok: true, value: null });
  expect(((await send(d, "vault.search", { query: "neu-e06", filter: null })) as { value: unknown[] }).value.length).toBe(1);

  // And the same values once more: already saved, nothing to answer. That
  // verdict is told once, to the popup.open that took the capture (here the
  // popup page's own), so the test reads the popup's card, not a second
  // popup.open.
  await capture(d, "neu.kundin@example.test", "Zweit-Pass-2!");
  await waitFor(d, () => document.querySelector(".pr-prompt--quiet") !== null, null);
  expect(await offer(d)).toBeUndefined();

  // A popup cannot report a submission; only content scripts may.
  expect(await send(d, "save.capture", { username: "x", password: "y", current: null })).toEqual({ ok: false, failure: { code: "forbidden" } });
});

test("locking drops a waiting offer", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await send(d, "demo.page", { url: URL_ });
  await send(d, "demo.capture", { url: URL_, username: "a", password: "b-pass-123" });
  await d.open("popup.html");
  expect(await offer(d)).toMatchObject({ kind: "save" });
  await send(d, "lock.lock", {});
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { saveWaiting: false } });
});

test("never for this site: no badge for that site any more", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await send(d, "demo.page", { url: URL_ });
  await capture(d, "nie", "nie-pass-123");
  const o = await offer(d);
  expect(o).toMatchObject({ kind: "save" });
  expect(await send(d, "save.answer", { id: o?.id ?? "", answer: "never" })).toEqual({ ok: true, value: null });
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { saveWaiting: false } });
  // The demo switch sets the capture directly; the hashed list is checked
  // where the content script reports (handlers "save.capture"), so here
  // the list itself is checked.
  const kept = await d.evaluate(async () => {
    const g = globalThis as unknown as { chrome: { storage: { session: { get(k: string): Promise<Record<string, unknown>> } } } };
    const list = (await g.chrome.storage.session.get("neverSaveHashes"))["neverSaveHashes"];
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("passreach-never-save\u0000konto.neu-e06.test"));
    const want = Array.from(new Uint8Array(digest), (x) => x.toString(16).padStart(2, "0")).join("");
    return { hashed: Array.isArray(list) && list.includes(want), clear: JSON.stringify(list).includes("neu-e06") };
  }, null);
  expect(kept).toEqual({ hashed: true, clear: false });
});
