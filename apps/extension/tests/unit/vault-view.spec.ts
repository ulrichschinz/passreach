// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The complete vault view (p-vault-w1): tags as typed in the editor and the
// bulk dialog, adding and removing tags and folders, the empty state per
// view, and the channel entries for archive, duplicate and empty trash.

import { expect, test } from "@playwright/test";
import { allowed, parseRequest } from "../../src/shared/protocol";
import { changeTags, emptyText, openable, parseTags } from "../../src/vault/listing";

test("tags: commas separate, spaces and # go, folders keep their slash, no repeats", () => {
  expect(parseTags("")).toEqual([]);
  expect(parseTags(" work , #private,, work ")).toEqual(["work", "private"]);
  expect(parseTags("work / clients, /edge/")).toEqual(["work/clients", "edge"]);
});

test("adding a tag keeps the others; removing a folder removes its sub-tags", () => {
  expect(changeTags(["a"], "b", true)).toEqual(["a", "b"]);
  expect(changeTags(["a", "b"], "b", true)).toEqual(["a", "b"]);
  expect(changeTags(["work", "work/clients", "workshop", "x"], "work", false)).toEqual(["workshop", "x"]);
});

test("every view has its own empty state; search and tag say what they found", () => {
  const views = ["all", "favorites", "codes", "passkeys", "cards", "notes", "archive", "trash"] as const;
  const texts = new Set(views.map((v) => emptyText(v, false, false)));
  expect(texts.size).toBe(views.length);
  expect(emptyText("archive", true, false)).toBe("health-none");
  expect(emptyText("all", false, true)).toBe("vault-empty-tag");
});

test("archive, duplicate and empty trash: vault page only, parameters checked", () => {
  for (const kind of ["vault.archive", "vault.duplicate", "vault.emptyTrash"] as const) {
    expect(allowed("vault", kind)).toBe(true);
    expect(allowed("popup", kind)).toBe(false);
    expect(allowed("content", kind)).toBe(false);
  }
  expect(parseRequest({ v: 1, kind: "vault.archive", params: { id: "abc", archived: true } })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "vault.archive", params: { id: "abc", archived: "yes" } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "vault.archive", params: { id: "abc" } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "vault.duplicate", params: { id: "abc" } })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "vault.duplicate", params: { id: 1 } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "vault.emptyTrash", params: {} })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "vault.emptyTrash", params: { all: true } })).toBeUndefined();
});

test("Open: only http(s) addresses that are not patterns", () => {
  expect(openable("https://a.test/login", "host")).toBe("https://a.test/login");
  expect(openable("a.test", "domain")).toBe("https://a.test/");
  expect(openable("javascript:alert(1)", "exact")).toBeUndefined();
  expect(openable("https://a.test/.*", "regex")).toBeUndefined();
  expect(openable("https://a.test", "never")).toBeUndefined();
});
