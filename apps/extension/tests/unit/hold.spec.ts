// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Key holding (E-01 sprint): keep-alive while an account exists, idle lock
// only while unlocked, activity postpones it.

import { expect, test } from "@playwright/test";
import { KeyHold } from "../../src/background/hold";
import type { WebExt } from "../../src/shared/webext";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup() {
  const calls = { alive: 0, locks: 0 };
  const api = { runtime: { getPlatformInfo: () => { calls.alive += 1; return Promise.resolve({}); } } } as unknown as WebExt;
  const hold = new KeyHold(api, () => { calls.locks += 1; return Promise.resolve(); }, () => Promise.resolve(0.08), 10);
  return { calls, hold };
}

test("locks after the idle timeout while unlocked, once", async () => {
  const { calls, hold } = setup();
  await hold.follow("unlocked");
  await wait(200);
  expect(calls.locks).toBe(1);
  expect(calls.alive).toBeGreaterThan(0);
  await hold.follow("noAccount");
});

test("activity postpones the lock; locked and no account never lock", async () => {
  const { calls, hold } = setup();
  await hold.follow("unlocked");
  for (let i = 0; i < 6; i++) {
    await wait(30);
    hold.touch();
  }
  expect(calls.locks).toBe(0);
  await hold.follow("locked");
  await wait(150);
  expect(calls.locks).toBe(0);
  await hold.follow("noAccount");
  const alive = calls.alive;
  await wait(60);
  expect(calls.alive).toBe(alive);
});

test("a system lock locks at once while unlocked, and never otherwise", async () => {
  const { calls, hold } = setup();
  expect(await hold.systemLocked()).toBe(false);
  await hold.follow("locked");
  expect(await hold.systemLocked()).toBe(false);
  await hold.follow("unlocked");
  expect(await hold.systemLocked()).toBe(true);
  expect(calls.locks).toBe(1);
  expect(await hold.systemLocked()).toBe(false);
  expect(calls.locks).toBe(1);
  await hold.follow("noAccount");
});

test("the lock callback says why: idle timeout or system lock", async () => {
  const api = { runtime: { getPlatformInfo: () => Promise.resolve({}) } } as unknown as WebExt;
  const why: string[] = [];
  const hold = new KeyHold(api, (by) => { why.push(by); return Promise.resolve(); }, () => Promise.resolve(0.05), 10);
  await hold.follow("unlocked");
  await wait(150);
  await hold.follow("unlocked");
  await hold.systemLocked();
  expect(why).toEqual(["idle", "system"]);
  await hold.follow("noAccount");
});
