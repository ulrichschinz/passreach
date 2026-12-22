// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Automatic sending (ADR 0700): after a change, again after a failure, at
// once when the connection returns, never while locked and never twice.

import { expect, test } from "@playwright/test";
import { Outbox } from "../../src/background/outbox";
import type { Status } from "../../src/shared/core";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup(retry = 20, retryMax = 80) {
  const s = { pending: 0, lock: "unlocked" as Status["lock"], fail: false, calls: 0, inside: 0, most: 0, shown: 0 };
  const client = {
    status: () => ({ lock: s.lock, pendingWrites: s.pending }) as unknown as Status,
    async syncNow() {
      s.calls += 1;
      s.inside += 1;
      s.most = Math.max(s.most, s.inside);
      const taken = s.pending;
      await wait(5);
      s.inside -= 1;
      if (s.fail) throw new Error("offline");
      s.pending -= taken;
    },
  };
  const outbox = new Outbox({ client: () => client, done: () => { s.shown += 1; }, retry, retryMax });
  return { s, outbox };
}

test("sends a change right away and reports it", async () => {
  const { s, outbox } = setup();
  outbox.kick();
  expect(s.calls).toBe(0);
  s.pending = 1;
  outbox.kick();
  await wait(30);
  expect(s).toMatchObject({ calls: 1, pending: 0, shown: 1 });
});

test("a change made while sending goes out next, one sync at a time", async () => {
  const { s, outbox } = setup();
  s.pending = 1;
  outbox.kick();
  s.pending = 2;
  outbox.kick();
  outbox.kick();
  await wait(60);
  expect(s).toMatchObject({ pending: 0, most: 1 });
});

test("offline: tries again with a growing pause until it works", async () => {
  const { s, outbox } = setup();
  s.fail = true;
  s.pending = 1;
  outbox.kick();
  await wait(200);
  // Pauses 20, 40, 80 ms: not a busy loop.
  expect(s.calls).toBeGreaterThanOrEqual(2);
  expect(s.calls).toBeLessThanOrEqual(5);
  s.fail = false;
  await wait(150);
  expect(s.pending).toBe(0);
});

test("offline: opening the popup does not hammer, a new change and the connection do count", async () => {
  const { s, outbox } = setup(10_000, 10_000);
  s.fail = true;
  s.pending = 1;
  outbox.kick();
  await wait(20);
  for (let i = 0; i < 20; i++) outbox.kick();
  await wait(20);
  expect(s.calls).toBe(1);
  s.pending = 2;
  outbox.kick();
  await wait(20);
  expect(s.calls).toBe(2);
  s.fail = false;
  outbox.online();
  await wait(20);
  expect(s).toMatchObject({ calls: 3, pending: 0 });
});

test("a locked vault sends nothing and stops the retries", async () => {
  const { s, outbox } = setup();
  s.lock = "locked";
  s.pending = 1;
  outbox.kick();
  await wait(20);
  expect(s.calls).toBe(0);
  s.lock = "unlocked";
  s.fail = true;
  outbox.kick();
  await wait(10);
  s.lock = "locked";
  const calls = s.calls;
  await wait(100);
  expect(s.calls).toBe(calls);
});
