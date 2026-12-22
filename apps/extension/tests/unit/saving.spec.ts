// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Save new logins (E-06 basic): the decision, the fill record and the
// drafts (background/saving.ts), and the channel entry of the capture
// content script (shared/protocol.ts).

import { expect, test } from "@playwright/test";
import { decide, FillRecords, newLoginDraft, passwordDraft } from "../../src/background/saving";
import type { ItemView } from "../../src/shared/core";
import { allowed, parseRequest } from "../../src/shared/protocol";

const hits = [
  { id: "a", username: "mara", password: "old-pass" },
  { id: "b", username: "jonas", password: "jonas-pass" },
];

test("decide: save, update, already saved", () => {
  expect(decide("neu", "x", hits)).toEqual({ kind: "new" });
  expect(decide("mara", "old-pass", hits)).toEqual({ kind: "already", id: "a" });
  expect(decide(" mara ", "new-pass", hits)).toEqual({ kind: "update", id: "a" });
  expect(decide("mara", "x", [])).toEqual({ kind: "new" });
});

test("decide without a username: by the password; update only by a change form's current password", () => {
  expect(decide(undefined, "jonas-pass", hits)).toEqual({ kind: "already", id: "b" });
  expect(decide(undefined, "brand-new", hits)).toEqual({ kind: "new" });
  expect(decide(undefined, "brand-new", hits, "old-pass")).toEqual({ kind: "update", id: "a" });
  expect(decide(undefined, "brand-new", hits, "wrong")).toEqual({ kind: "new" });
});

test("fill record: exactly the filled values raise no badge", async () => {
  const r = new FillRecords(1000);
  await r.note(7, "https://a.test", "mara", "pw", 0);
  expect(await r.filled(7, "https://a.test", "other", "pw", 10)).toBe(false);
  expect(await r.filled(7, "https://a.test", "mara", "changed", 10)).toBe(false);
  expect(await r.filled(7, "https://b.test", "mara", "pw", 10)).toBe(false);
  expect(await r.filled(8, "https://a.test", "mara", "pw", 10)).toBe(false);
  expect(await r.filled(7, "https://a.test", "mara", "pw", 2000)).toBe(false);
  await r.note(7, "https://a.test", "mara", "pw", 0);
  expect(await r.filled(7, "https://a.test", undefined, "pw", 10)).toBe(true);
});

test("fill record: the first submission it covers uses it up (protocol 13, 2a)", async () => {
  const r = new FillRecords(1000);
  await r.note(7, "https://a.test", "mara", "pw", 0);
  expect(await r.filled(7, "https://a.test", "mara", "other", 10)).toBe(false);
  // Two at once: only one of them is covered.
  const both = await Promise.all([r.filled(7, "https://a.test", "mara", "pw", 10), r.filled(7, "https://a.test", "mara", "pw", 10)]);
  expect(both.sort()).toEqual([false, true]);
  expect(await r.filled(7, "https://a.test", "mara", "pw", 10)).toBe(false);
});

test("drafts: a new login for the origin; an update changes only the password", () => {
  const d = newLoginDraft("https://login.shop.test:47443", "mara", "pw", { username: "Username", password: "Password" });
  expect(d.name).toBe("login.shop.test");
  expect(d.uris).toEqual([{ uri: "https://login.shop.test:47443", matchMode: "host" }]);
  expect(d.fields.map((f) => [f.kind, f.value])).toEqual([
    ["username", { kind: "set", value: "mara" }],
    ["password", { kind: "set", value: "pw" }],
  ]);
  expect(newLoginDraft("https://a.test", undefined, "pw", { username: "U", password: "P" }).fields).toHaveLength(1);
  const item = {
    summary: { template: "login", name: "Shop", tags: ["t"], favorite: true, reprompt: false },
    revision: 3,
    fields: [
      { fieldId: "f1", kind: "username", label: "User", section: undefined, sensitive: false, value: { kind: "plain", value: "mara" } },
      { fieldId: "f2", kind: "password", label: "Pass", section: undefined, sensitive: true, value: { kind: "hidden", handle: "h" } },
    ],
    uris: [{ uri: "https://a.test", matchMode: "host" }],
    notes: "n",
    sigilOverride: undefined,
  } as unknown as ItemView;
  const u = passwordDraft(item, "new", "Password");
  expect(u.fields.map((f) => f.value)).toEqual([{ kind: "keep" }, { kind: "set", value: "new" }]);
  expect(u.name).toBe("Shop");
  expect(u.tags).toEqual(["t"]);
});

test("save.capture: only content scripts may send it, with a strict shape", () => {
  expect(allowed("content", "save.capture")).toBe(true);
  expect(allowed("popup", "save.capture")).toBe(false);
  expect(allowed("content", "save.answer")).toBe(false);
  expect(allowed("content", "save.edit")).toBe(false);
  expect(allowed("popup", "save.edit")).toBe(true);
  const ok = { v: 1, kind: "save.capture", params: { username: "mara", password: "pw", current: null } };
  expect(parseRequest(ok)).toEqual(ok);
  expect(parseRequest({ ...ok, params: { username: null, password: "pw", current: "old" } })).toBeDefined();
  expect(parseRequest({ ...ok, params: { username: "mara", password: "pw" } })).toBeUndefined();
  expect(parseRequest({ ...ok, params: { username: "mara", password: 5, current: null } })).toBeUndefined();
  expect(parseRequest({ ...ok, params: { username: "mara", password: "pw", current: null, origin: "https://x" } })).toBeUndefined();
});
