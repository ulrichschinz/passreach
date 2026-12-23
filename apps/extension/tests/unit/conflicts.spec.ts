// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Conflicts (spec §7.2, ADR 0731): what a conflict refers to, the value the
// item has now, and the parameters of the request that resolves one.

import { expect, test } from "@playwright/test";
import type { ConflictView, ItemDraft, ItemView } from "../../src/shared/core";
import { parseRequest } from "../../src/shared/protocol";
import { currentValue, removalKept, targetOf } from "../../src/vault/conflictValues";

const FIELD = "0202020202020202";
const conflict = (target: ConflictView["target"], other = ""): ConflictView => ({ id: "00", target, label: "", other: { kind: "plain", value: other }, deviceId: "", deviceName: undefined, time: 0 }) as unknown as ConflictView;
const item = {
  summary: { name: "Mail", template: "login", favorite: true, reprompt: false, archived: false },
  notes: "n",
  uris: [{ uri: "https://a.test/x (1)", matchMode: "exact" }],
  fields: [{ fieldId: FIELD, kind: "password", label: "PIN", sensitive: true, value: { kind: "hidden", handle: {} } }],
} as unknown as ItemView;

test("a conflict names a key, a field, or a part of a field", () => {
  expect(targetOf(conflict({ kind: "key", key: "name" }))).toEqual({ of: "key", key: "name" });
  expect(targetOf(conflict({ kind: "field", fieldId: FIELD }))).toEqual({ of: "field", fieldId: FIELD });
  expect(targetOf(conflict({ kind: "key", key: `field-label:${FIELD}` }))).toEqual({ of: "part", part: "label", fieldId: FIELD });
});

test("the current value is the item's, or deleted, or not showable", () => {
  const now = (target: ConflictView["target"], other?: string) => currentValue(item, conflict(target, other));
  expect(now({ kind: "key", key: "name" })).toEqual({ kind: "plain", value: "Mail" });
  expect(now({ kind: "key", key: "favorite" })).toEqual({ kind: "plain", value: "true" });
  expect(now({ kind: "field", fieldId: FIELD })).toMatchObject({ kind: "hidden" });
  expect(now({ kind: "field", fieldId: "00" })).toBe("deleted");
  expect(now({ kind: "key", key: `field-label:${FIELD}` })).toEqual({ kind: "plain", value: "PIN" });
  expect(now({ kind: "key", key: "uris" }, "https://a.test/x (1) (host)")).toEqual({ kind: "plain", value: "https://a.test/x (1) (exact)" });
  expect(now({ kind: "key", key: "uris" }, "https://b.test (host)")).toBe("deleted");
  expect(now({ kind: "key", key: "unknown-500" })).toBeUndefined();
});

test("resolving takes an id, a conflict id and one of two answers", () => {
  const parse = (params: unknown) => parseRequest({ v: 1, kind: "vault.resolveConflict", params });
  const ok = { id: "abc", conflict: "0011223344556677", resolution: "useOther" };
  expect(parse(ok)?.params).toEqual(ok);
  expect(parse({ ...ok, resolution: "both" })).toBeUndefined();
  expect(parse({ ...ok, conflict: "xyz" })).toBeUndefined();
  expect(parse({ id: "abc", conflict: ok.conflict })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "vault.conflicts", params: {} })).toBeDefined();
});

test("a removal that did not apply is noticed, an applied one is not", () => {
  const draft = { fields: [{ fieldId: FIELD }], uris: item.uris, notes: "n" } as unknown as ItemDraft;
  const gone = { ...item, fields: [], uris: [], notes: "" } as ItemView;
  expect(removalKept(item, draft, item)).toBe(false);
  for (const part of [{ fields: [] }, { uris: [] }, { notes: "" }]) {
    expect(removalKept(item, { ...draft, ...part }, item)).toBe(true);
    expect(removalKept(item, { ...draft, ...part }, gone)).toBe(false);
  }
  // Added elsewhere, never shown in the form.
  expect(removalKept(gone, { ...draft, fields: [], uris: [], notes: "" }, item)).toBe(false);
});
