// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The generator's entropy estimate matches pr-gen's formulas
// (crates/pr-gen/src/tests.rs uses the same reference values).

import { expect, test } from "@playwright/test";
import { passphraseBits, passwordBits, strengthOf } from "../../src/app/genStrength";
import { allowed, parseRequest } from "../../src/shared/protocol";

const all = { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, easyToType: false };

test("password entropy: one class is length * log2(alphabet)", () => {
  const digits = { ...all, length: 10, uppercase: false, lowercase: false, symbols: false };
  expect(passwordBits(digits)).toBeCloseTo(10 * Math.log2(10), 9);
});

test("password entropy: inclusion-exclusion for two classes", () => {
  const ld = { ...all, length: 8, uppercase: false, symbols: false };
  expect(passwordBits(ld)).toBeCloseTo(Math.log2(36 ** 8 - 26 ** 8 - 10 ** 8), 9);
});

test("password entropy: easy to type shrinks the alphabet", () => {
  const d = passwordBits(all);
  expect(d).toBeLessThan(20 * Math.log2(89));
  expect(d).toBeGreaterThan(20 * Math.log2(89) - 1);
  expect(passwordBits({ ...all, easyToType: true })).toBeLessThan(d);
  expect(passwordBits({ ...all, uppercase: false, lowercase: false, digits: false, symbols: false })).toBe(0);
});

test("passphrase entropy and strength labels", () => {
  const five = passphraseBits({ words: 5, separator: "-", capitalize: false, includeNumber: false });
  expect(five).toBeCloseTo(64.62, 2);
  expect(passphraseBits({ words: 5, separator: "-", capitalize: true, includeNumber: true })).toBeCloseTo(five + Math.log2(50), 9);
  expect(strengthOf(five)).toBe("fair");
  expect(strengthOf(130)).toBe("very-strong");
  expect(strengthOf(10)).toBe("weak");
});

test("E-07 messages: user names and history for popup and vault, fill-and-save only from the popup", () => {
  for (const kind of ["gen.username", "gen.history"] as const) {
    expect(allowed("popup", kind)).toBe(true);
    expect(allowed("vault", kind)).toBe(true);
    expect(allowed("content", kind)).toBe(false);
  }
  expect(allowed("popup", "gen.fillAndSave")).toBe(true);
  expect(allowed("vault", "gen.fillAndSave")).toBe(false);
  expect(allowed("content", "gen.fillAndSave")).toBe(false);
  expect(parseRequest({ v: 1, kind: "gen.history", params: {} })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "gen.history", params: { all: true } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "gen.username", params: { options: { kind: "randomWord" } } })).toBeDefined();
  expect(parseRequest({ v: 1, kind: "gen.fillAndSave", params: {} })).toBeUndefined();
});
