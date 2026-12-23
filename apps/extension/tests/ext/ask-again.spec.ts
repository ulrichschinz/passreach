// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Items with "ask again" (ADR 0714) and captured passwords in the built
// extension on the fake client: the pages ask for the master password, the
// core refuses to have the protection edited away, and a captured password
// is never lost to an error.

import { click, fill, send, waitFor, waitReady, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const PASSWORD = "correct horse battery staple";
const DIALOG = ".pr-dialog[open]";

const field = (kind: string, label: string, value: string, sensitive: boolean) => ({ fieldId: undefined, kind, label, section: undefined, sensitive, value: { kind: "set", value } });

interface View {
  revision: number;
  summary: { id: string; name: string; trashedAt?: number };
  uris: unknown[];
  fields: { fieldId: string; kind: string; label: string; section?: string; sensitive: boolean; value: { kind: string; handle?: unknown } }[];
}

async function item(d: ExtDriver, host: string, reprompt: boolean): Promise<View> {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const r = await send(d, "vault.create", {
    draft: {
      template: "login", name: "Ask item",
      fields: [field("username", "Username", "mara", false), field("password", "Password", "SECRET-stored-1", true), field("totp", "Code", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=30", true)],
      uris: [{ uri: `https://${host}`, matchMode: "host" }], tags: [], notes: "", favorite: false, reprompt, sigilOverride: undefined,
    },
  });
  expect(r.ok, JSON.stringify(r)).toBe(true);
  return (r.value as { item: View }).item;
}

const handleOf = (v: View) => v.fields.find((f) => f.kind === "password")?.value.handle;
const dialogOpen = (d: ExtDriver) => waitFor(d, (s) => document.querySelector(s) !== null, DIALOG);
const dialogGone = (d: ExtDriver) => waitFor(d, (s) => document.querySelector(s) === null, DIALOG);
const answer = async (d: ExtDriver, password: string) => {
  await fill(d, `${DIALOG} input`, password);
  await click(d, `${DIALOG} button`, "Bestätigen");
};

test("'ask again' cannot be switched off without the master password", async ({ driver: d }) => {
  const it = await item(d, "bank-ask.test", true);
  const draft = { template: "login", name: it.summary.name, fields: it.fields.map((f) => ({ fieldId: f.fieldId, kind: f.kind, label: f.label, section: f.section, sensitive: f.sensitive, value: { kind: "keep" } })), uris: it.uris, tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined };
  const refused = { ok: false, failure: { code: "RepromptRequired" } };
  expect(await send(d, "vault.reveal", { handle: handleOf(it) })).toMatchObject(refused);
  expect(await send(d, "vault.update", { id: it.summary.id, revision: it.revision, draft })).toMatchObject(refused);
  expect(await send(d, "vault.reveal", { handle: handleOf(it) })).toMatchObject(refused);
  // With it, both work.
  expect(await send(d, "access.confirm", { password: "wrong" })).toMatchObject({ ok: false, failure: { code: "WrongPassword" } });
  expect(await send(d, "access.confirm", { password: PASSWORD })).toEqual({ ok: true, value: null });
  expect((await send(d, "vault.update", { id: it.summary.id, revision: it.revision, draft })).ok).toBe(true);
});

test("the vault asks for the master password before it shows a password or a code", async ({ driver: d }) => {
  const it = await item(d, "bank-ask.test", true);
  await d.open(`vault.html#item=${it.summary.id}`);
  await waitReady(d);
  // No question by itself: the code waits behind a button.
  await waitFor(d, () => [...document.querySelectorAll("button")].some((b) => b.innerText.includes("Code zeigen")), null);
  expect(await d.evaluate((s) => document.querySelector(s) !== null, DIALOG)).toBe(false);

  await click(d, ".pr-field--mono .pr-field__actions button[aria-pressed]");
  await dialogOpen(d);
  await answer(d, "wrong");
  await waitFor(d, (s) => document.querySelector(`${s} .pr-input__error`) !== null, DIALOG);
  await answer(d, PASSWORD);
  await dialogGone(d);
  await waitFor(d, () => document.querySelector(".pr-item")?.textContent.includes("SECRET-stored-1") === true, null);
  // The window is open: the code comes without a second question.
  await click(d, "button", "Code zeigen");
  await waitFor(d, () => document.querySelector(".pr-totp") !== null, null);
  expect(await d.evaluate((s) => document.querySelector(s) !== null, DIALOG)).toBe(false);
});

test("Esc leaves the question and the secret alone; a lock takes the question away", async ({ driver: d }) => {
  const it = await item(d, "bank-ask.test", true);
  await d.open(`vault.html#item=${it.summary.id}`);
  await waitReady(d);
  await click(d, ".pr-field--mono .pr-field__actions button[aria-pressed]");
  await dialogOpen(d);
  await d.press("Escape");
  await dialogGone(d);
  expect(await d.evaluate(() => document.body.innerText.includes("SECRET-stored-1"), null)).toBe(false);
  await click(d, ".pr-field--mono .pr-field__actions button[aria-pressed]");
  await dialogOpen(d);
  await send(d, "lock.lock", {});
  await dialogGone(d);
});

const capture = async (d: ExtDriver, host: string) => {
  await send(d, "demo.page", { url: `https://${host}/` });
  await send(d, "demo.capture", { url: `https://${host}/`, username: "mara", password: "NEW-password-2" });
};
const offer = async (d: ExtDriver) => {
  const r = (await send(d, "popup.open", {})) as { ok: boolean; failure?: unknown; value?: { save?: { id: string; kind: string } } };
  expect(r.ok, JSON.stringify(r.failure)).toBe(true);
  return r.value?.save ?? undefined;
};

test("a hit with 'ask again' does not lose the captured password: it is offered as an update", async ({ driver: d }) => {
  const it = await item(d, "bank-ask.test", true);
  await capture(d, "bank-ask.test");
  await d.open("popup.html");
  await waitReady(d);
  const save = await offer(d);
  expect(save?.kind).toBe("update");
  expect(await send(d, "save.answer", { id: save?.id ?? "", answer: "save" })).toEqual({ ok: true, value: null });
  await send(d, "access.confirm", { password: PASSWORD });
  await d.open("vault.html");
  const now = ((await send(d, "vault.get", { id: it.summary.id })) as { value: { item: View } }).value.item;
  expect(await send(d, "vault.reveal", { handle: handleOf(now) })).toEqual({ ok: true, value: "NEW-password-2" });
});

test("a save that fails keeps the offer; without its item it becomes a new login", async ({ driver: d }) => {
  const it = await item(d, "shop-ask.test", false);
  await capture(d, "shop-ask.test");
  await d.open("popup.html");
  await waitReady(d);
  const first = await offer(d);
  expect(first?.kind).toBe("update");
  // The item goes away meanwhile (deleted on another device).
  await d.open("vault.html");
  await send(d, "vault.trash", { id: it.summary.id });
  expect((await send(d, "vault.deleteForever", { id: it.summary.id })).ok).toBe(true);
  await d.open("popup.html");
  await waitReady(d);
  // The popup page has asked already, so the question is a new login by now.
  const second = await offer(d);
  expect(second).toMatchObject({ id: first?.id, kind: "save" });
  expect(await send(d, "save.answer", { id: second?.id ?? "", answer: "save" })).toEqual({ ok: true, value: null });
  expect(((await send(d, "vault.search", { query: "shop-ask", filter: null })) as { value: unknown[] }).value).toHaveLength(1);
  expect(await offer(d)).toBeUndefined();
});

test("the popup asks before it copies a password, and the line has the focus again", async ({ driver: d }) => {
  await item(d, "bank-ask.test", true);
  await d.open("popup.html");
  await waitReady(d);
  await d.press("A", "s", "k");
  await waitFor(d, () => document.querySelector("[role=option]")?.textContent.includes("Ask item") === true, null);
  await d.press("Alt+p");
  await dialogOpen(d);
  await answer(d, PASSWORD);
  await dialogGone(d);
  await waitFor(d, () => document.body.innerText.toLowerCase().includes("kopiert"), null);
  await waitFor(d, () => document.activeElement instanceof HTMLInputElement, null);
});

test("both values of a conflict and the choice wait for the master password", async ({ driver: d }) => {
  const it = await item(d, "bank-ask.test", true);
  const draft = (password: string) => ({ template: "login", name: it.summary.name, fields: it.fields.map((f) => ({ fieldId: f.fieldId, kind: f.kind, label: f.label, section: f.section, sensitive: f.sensitive, value: f.kind === "password" ? { kind: "set", value: password } : { kind: "keep" } })), uris: it.uris, tags: [], notes: "", favorite: false, reprompt: true, sigilOverride: undefined });
  for (const password of ["SECRET-now-2", "SECRET-other-3"]) expect((await send(d, "vault.update", { id: it.summary.id, revision: it.revision, draft: draft(password) })).ok).toBe(true);
  await d.open(`vault.html#item=${it.summary.id}`);
  await waitReady(d);
  await waitFor(d, () => document.querySelector(".pr-conflicts__entry") !== null, null);
  expect(await d.evaluate(() => document.body.textContent.includes("SECRET-"), null)).toBe(false);

  // Cancelled: nothing is shown and nothing is chosen.
  await click(d, ".pr-conflicts__entry .pr-actions button", "Anderen Wert");
  await dialogOpen(d);
  await d.press("Escape");
  await dialogGone(d);
  expect(await d.evaluate(() => document.querySelector(".pr-conflicts__entry") !== null, null)).toBe(true);

  await click(d, ".pr-conflicts__entry .pr-field__actions button[aria-pressed]");
  await dialogOpen(d);
  await answer(d, PASSWORD);
  await dialogGone(d);
  await waitFor(d, () => document.querySelector(".pr-conflicts__entry")?.textContent.includes("SECRET-now-2") === true, null);
  await click(d, ".pr-conflicts__entry .pr-actions button", "Anderen Wert");
  await waitFor(d, () => document.querySelector(".pr-conflicts__entry") === null, null);
  expect(await send(d, "vault.reveal", { handle: handleOf(it) })).toEqual({ ok: true, value: "SECRET-other-3" });
});
