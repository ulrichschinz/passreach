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
  return { api, calls, hold };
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

test("a lock that fails is tried again, and nothing is let through until it succeeds", async () => {
  const { api } = setup();
  let tries = 0;
  const hold = new KeyHold(api, () => { tries += 1; return tries < 4 ? Promise.reject(new Error("lock failed")) : Promise.resolve(); }, () => Promise.resolve(0.03), 10);
  await hold.follow("unlocked");
  await expect.poll(() => tries).toBeGreaterThan(0);
  await expect.poll(() => tries, { intervals: [5] }).toBe(4);
  await wait(50);
  expect(tries).toBe(4);
  expect(hold.overdue).toBe(false);
  await hold.follow("noAccount");
});

test("while a due lock fails, checks and activity do not clear it", async () => {
  const { api } = setup();
  const hold = new KeyHold(api, () => Promise.reject(new Error("lock failed")), () => Promise.resolve(900), 10_000);
  await hold.follow("unlocked");
  expect(await hold.systemLocked()).toBe(false);
  hold.touch();
  await hold.follow("unlocked");
  expect(await hold.check()).toBe(false);
  expect(hold.overdue).toBe(true);
  // The user's own lock ends it.
  await hold.follow("locked");
  expect(hold.overdue).toBe(false);
  await hold.follow("noAccount");
});

test("a shorter lock time applies at once, not at the next unlock", async () => {
  const { api } = setup();
  let secs = 900;
  let locks = 0;
  const hold = new KeyHold(api, () => { locks += 1; return Promise.resolve(); }, () => Promise.resolve(secs), 10);
  await hold.follow("unlocked");
  secs = 0.03;
  // What main.ts does on every status change and after settings.set.
  await hold.follow("unlocked");
  await wait(200);
  expect(locks).toBe(1);
  await hold.follow("noAccount");
});

/** Runs `body` with one clock moved ahead, as after a sleep. */
async function slept(clock: "wall" | "mono", ms: number, body: () => Promise<unknown>): Promise<void> {
  const target = clock === "wall" ? Date : performance;
  const real = target.now.bind(target);
  target.now = () => real() + ms;
  try {
    await body();
  } finally {
    if (clock === "wall") Date.now = real;
    else performance.now = real;
  }
}

for (const [name, clock, ms] of [
  ["more than 60 s between two ticks", "wall", 10 * 60_000],
  ["more than 60 s on the monotonic clock", "mono", 61_000],
  ["clocks more than 10 s apart", "wall", 11_000],
  ["a wall clock set back", "wall", -3600_000],
] as const) {
  test(`the guard locks after ${name} (protocol 11.4)`, async () => {
    const { api } = setup();
    let locks = 0;
    const hold = new KeyHold(api, () => { locks += 1; return Promise.resolve(); }, () => Promise.resolve(900), 10);
    await hold.follow("unlocked");
    await wait(30);
    expect(locks).toBe(0);
    await slept(clock, ms, () => wait(50));
    expect(locks).toBe(1);
    await hold.follow("noAccount");
  });
}

test("the first message after a long sleep finds the vault locked, and activity does not revive it", async () => {
  const { api } = setup();
  let locks = 0;
  const hold = new KeyHold(api, () => { locks += 1; return Promise.resolve(); }, () => Promise.resolve(900), 10_000);
  await hold.follow("unlocked");
  expect(await hold.check()).toBe(false);
  await slept("wall", 8 * 3600_000, async () => {
    hold.touch();
    expect(await hold.check()).toBe(true);
  });
  expect(locks).toBe(1);
  await hold.follow("noAccount");
});

test("while a due lock fails, only 'Lock' is let through; after it succeeded everything is", async () => {
  const { api } = setup();
  let broken = true;
  const hold = new KeyHold(api, () => (broken ? Promise.reject(new Error("lock failed")) : Promise.resolve()), () => Promise.resolve(900), 10_000);
  await hold.follow("unlocked");
  expect(await hold.admits("vault.reveal")).toBe(true);
  expect(await hold.systemLocked()).toBe(false);
  expect(await hold.admits("vault.reveal")).toBe(false);
  expect(await hold.admits()).toBe(false);
  expect(await hold.admits("lock.lock")).toBe(true);
  broken = false;
  // The refused request tries the lock again; the vault is locked by it.
  expect(await hold.admits("vault.reveal")).toBe(true);
  expect(hold.overdue).toBe(false);
  await hold.follow("noAccount");
});
