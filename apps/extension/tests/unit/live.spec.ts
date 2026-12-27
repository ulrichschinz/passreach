// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Live sync (background/live.ts, ADR 0780): a sync first after every gap of
// the event stream, its report told, and never a busy loop.

import { expect, test } from "@playwright/test";
import { Live } from "../../src/background/live";
import type { Status } from "../../src/shared/core";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup(retry = 10, retryMax = 40) {
  const s = { lock: "unlocked", down: false, current: true, calls: [] as string[], done: [] as unknown[] };
  /** Ends the stream that is open: with a report, without one, or with an error. */
  let end: { ok: (report?: unknown) => void; no: () => void; locked: () => void } | undefined;
  const client = {
    status: () => ({ lock: s.lock }) as Status,
    liveSync: () => true,
    async syncNow() {
      s.calls.push("sync");
      await wait(1);
      if (s.down) throw new Error("offline");
      return "caught up";
    },
    watchOnce() {
      s.calls.push("watch");
      return new Promise<unknown>((ok, no) => {
        end = { ok, no: () => { no(new Error("cut")); }, locked: () => { no(Object.assign(new Error("Locked"), { error: { kind: "locked" } })); } };
      });
    },
  };
  const live = new Live({ client, current: () => s.current, done: (r) => { s.done.push(r); }, retry, retryMax, locked: 5 });
  const run = live.run();
  return {
    s,
    live,
    stream: () => {
      if (end === undefined) throw new Error("no stream");
      return end;
    },
    stop: async () => {
      s.current = false;
      live.online();
      end?.ok();
      await run;
    },
  };
}

test("syncs before it watches, and again after an error, an end of the stream and an unlock", async () => {
  const { s, stream, stop } = setup();
  const calls = (n: number, expected: string[]) => expect.poll(() => s.calls.slice(n)).toEqual(expected);
  await calls(0, ["sync", "watch"]);
  expect(s.done).toEqual(["caught up"]);
  // A hint: the sync it caused is all there is to do.
  stream().ok("hint");
  await calls(2, ["watch"]);
  expect(s.done).toEqual(["caught up", "hint"]);
  stream().no();
  await calls(3, ["sync", "watch"]);
  expect(s.done.slice(2)).toEqual([undefined, "caught up"]);
  stream().ok();
  await calls(5, ["sync", "watch"]);
  s.lock = "locked";
  stream().no();
  await wait(100);
  await calls(7, []);
  s.lock = "unlocked";
  await calls(7, ["sync", "watch"]);
  await stop();
});

test("a lock that ends the stream is no failure: the next unlock syncs at once, however often", async () => {
  const { s, stream, stop } = setup(50, 10_000);
  for (let i = 0; i < 6; i += 1) {
    await expect.poll(() => s.calls.length).toBe(2 * (i + 1));
    if (i % 2 === 0) s.lock = "locked";
    stream().locked();
    // An unlock so soon that the loop never saw the lock counts as well.
    await wait(i % 2 === 0 ? 10 : 0);
    s.lock = "unlocked";
    const since = performance.now();
    await expect.poll(() => s.calls.length, { intervals: [2] }).toBe(2 * (i + 2));
    expect(performance.now() - since).toBeLessThan(45);
  }
  expect(s.done).toEqual(Array<string>(7).fill("caught up"));
  await stop();
});

test("without a server: a growing pause, each failure told, and at once when the connection is back", async () => {
  const { s, live, stop } = setup(20, 10_000);
  s.down = true;
  // Pauses 20, 40, 80, 160, 320, 640 ms.
  await wait(500);
  expect(s.calls.length).toBeLessThanOrEqual(5);
  await expect.poll(() => s.calls.length).toBeGreaterThanOrEqual(7);
  expect(s.calls).not.toContain("watch");
  expect(s.done.every((r) => r === undefined)).toBe(true);
  // The next pause is over a second.
  await expect.poll(() => s.done.length).toBe(s.calls.length);
  s.down = false;
  const before = performance.now();
  live.online();
  await expect.poll(() => s.calls.at(-1), { intervals: [10] }).toBe("watch");
  expect(performance.now() - before).toBeLessThan(1000);
  expect(s.done.at(-1)).toBe("caught up");
  await stop();
});

test("a stream that is cut at once although every sync works is no busy loop", async () => {
  const { s, stream, stop } = setup(20, 10_000);
  const cut = setInterval(() => {
    if (s.calls.at(-1) === "watch") stream().ok();
  }, 1);
  await wait(300);
  clearInterval(cut);
  expect(s.calls.length).toBeLessThanOrEqual(12);
  await stop();
});
