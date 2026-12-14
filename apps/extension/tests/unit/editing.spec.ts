// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Item editing in the vault tab: the simple generator (vault/generate.ts)
// and the channel entries for trash, restore and delete for good.

import { expect, test } from "@playwright/test";
import { GENERATOR_ALPHABET, generatePassword } from "../../src/vault/generate";
import { allowed, parseRequest } from "../../src/shared/protocol";

test("generator: length and alphabet", () => {
  for (let i = 0; i < 50; i++) {
    const p = generatePassword();
    expect(p).toHaveLength(20);
    for (const ch of p) expect(GENERATOR_ALPHABET).toContain(ch);
  }
  expect(generatePassword(32)).toHaveLength(32);
});

test("generator: bytes at or above the rejection limit are skipped (no modulo bias)", () => {
  const n = GENERATOR_ALPHABET.length;
  const limit = 256 - (256 % n);
  let call = 0;
  const p = generatePassword(4, (b) => {
    // First fill: only rejected bytes; second fill: 0,1,2,3,...
    b.fill(call === 0 ? limit : 0);
    if (call > 0) b.forEach((_, i) => (b[i] = i));
    call++;
  });
  expect(call).toBe(2);
  expect(p).toBe(GENERATOR_ALPHABET.slice(0, 4));
});

test("trash, restore, delete for good: vault page only, id checked", () => {
  for (const kind of ["vault.trash", "vault.restore", "vault.deleteForever"] as const) {
    expect(allowed("vault", kind)).toBe(true);
    expect(allowed("popup", kind)).toBe(false);
    expect(allowed("content", kind)).toBe(false);
    expect(parseRequest({ v: 1, kind, params: { id: "abc" } })).toBeDefined();
    expect(parseRequest({ v: 1, kind, params: { id: 7 } })).toBeUndefined();
    expect(parseRequest({ v: 1, kind, params: { id: "abc", extra: 1 } })).toBeUndefined();
  }
});

test("item types for the editor: vault page only, no parameters", () => {
  expect(allowed("vault", "templates.list")).toBe(true);
  expect(allowed("popup", "templates.list")).toBe(false);
  expect(allowed("content", "templates.list")).toBe(false);
  expect(parseRequest({ v: 1, kind: "templates.list", params: {} })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "templates.list", params: { x: 1 } })).toBeUndefined();
});

test("history and restore of an old version: vault page only, parameters checked", () => {
  expect(allowed("vault", "vault.history")).toBe(true);
  expect(allowed("popup", "vault.history")).toBe(false);
  expect(allowed("content", "vault.history")).toBe(false);
  expect(parseRequest({ v: 1, kind: "vault.history", params: { id: "abc" } })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "vault.history", params: {} })).toBeUndefined();
  expect(allowed("vault", "vault.restoreRevision")).toBe(true);
  expect(allowed("content", "vault.restoreRevision")).toBe(false);
  expect(parseRequest({ v: 1, kind: "vault.restoreRevision", params: { id: "abc", revision: 3 } })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "vault.restoreRevision", params: { id: "abc", revision: "3" } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "vault.restoreRevision", params: { id: "abc" } })).toBeUndefined();
});
