// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Pages and background tell each other about changes without a loop (ADR
// 0780): app/follow.ts on the page's side, background/pushes.ts on the other.

import { expect, test } from "@playwright/test";
import { Runs, StateFollower } from "../../src/app/follow";
import { brought, Pushes, writes } from "../../src/background/pushes";
import type { Status } from "../../src/shared/core";
import { API, type AppState, type Push } from "../../src/shared/protocol";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const status = (more: Partial<Status>) => ({ lock: "unlocked", pendingWrites: 1, ...more }) as Status;
const app = (s: Status) => ({ status: s }) as AppState;

test("the page shows the state although every request is answered by a push first", async () => {
  // The background of the finding: each request makes it push the status.
  let asked = 0;
  const shown: AppState[] = [];
  const f: StateFollower = new StateFollower(
    async () => {
      asked += 1;
      f.pushed(status({}));
      await wait(2);
      f.pushed(status({}));
      return app(status({}));
    },
    (s) => shown.push(s),
    () => undefined,
  );
  f.ask();
  await wait(60);
  expect(shown).toHaveLength(1);
  expect(asked).toBe(1);
  f.stop();
});

test("the page shows an answer even if the status never stops changing", async () => {
  let n = 0;
  const shown: AppState[] = [];
  const f: StateFollower = new StateFollower(
    async () => {
      f.pushed(status({ pendingWrites: ++n }));
      await wait(1);
      f.pushed(status({ pendingWrites: ++n }));
      return app(status({ pendingWrites: 0 }));
    },
    (s) => shown.push(s),
    () => undefined,
  );
  f.ask();
  await wait(40);
  expect(shown.length).toBeGreaterThan(1);
  f.stop();
  const now = n;
  await wait(20);
  expect(n).toBeLessThanOrEqual(now + 2);
});

test("a lock pushed while the state is under way is not lost; other changes need no request", async () => {
  let current = status({});
  let asked = 0;
  const shown: AppState[] = [];
  const f = new StateFollower(
    async () => {
      asked += 1;
      const answer = app(current);
      await wait(5);
      return answer;
    },
    (s) => shown.push(s),
    () => undefined,
  );
  f.ask();
  current = status({ lock: "locked" });
  f.pushed(current);
  await wait(30);
  expect(shown.map((s) => s.status.lock)).toEqual(["unlocked", "locked"]);
  expect(asked).toBe(2);
  f.pushed(status({ lock: "locked", pendingWrites: 7 }));
  expect(shown.at(-1)?.status.pendingWrites).toBe(7);
  expect(asked).toBe(2);
  f.stop();
});

test("a failed first request is told, and the next push asks again", async () => {
  let fail = true;
  let failed = 0;
  const shown: AppState[] = [];
  const f = new StateFollower(() => (fail ? Promise.reject(new Error("no")) : Promise.resolve(app(status({})))), (s) => shown.push(s), () => { failed += 1; });
  f.ask();
  await wait(5);
  expect([failed, shown.length]).toEqual([1, 0]);
  fail = false;
  f.pushed(status({}));
  await wait(5);
  expect(shown).toHaveLength(1);
  f.stop();
});

test("one load at a time; calls meanwhile are one more", async () => {
  const again: boolean[] = [];
  let inside = 0;
  let most = 0;
  const runs = new Runs(async (a) => {
    again.push(a);
    most = Math.max(most, ++inside);
    await wait(5);
    inside -= 1;
    if (again.length === 1) throw new Error("the first fails");
  });
  for (let i = 0; i < 5; i++) runs.ask();
  await wait(40);
  expect(again).toEqual([false, true]);
  expect(most).toBe(1);
});

test("the background tells a status once, not each time somebody asked", () => {
  const got: Push[] = [];
  const port = { postMessage: (m: unknown) => { got.push(m as Push); } };
  const gone = { postMessage: () => { throw new Error("closed"); } };
  const p = new Pushes();
  p.add(gone);
  p.add(port);
  for (let i = 0; i < 3; i++) p.status(status({}));
  p.status(status({ pendingWrites: 0 }));
  p.status(status({}));
  p.items();
  expect(got.map((m) => (m.kind === "status" ? m.status.pendingWrites : m.kind))).toEqual([1, 0, 1, "items"]);
  // A page that connects later gets the status although nothing changed.
  const late: Push[] = [];
  const other = { postMessage: (m: unknown) => { late.push(m as Push); } };
  p.greet(other, status({}));
  expect(late).toHaveLength(0);
  p.add(other);
  p.greet(other, status({}));
  expect(late).toHaveLength(1);
});

test("a request that only reads never counts as a change of the items", () => {
  const reading = Object.keys(API).filter((k) => /\.(get|list|search|tagged|tags|history|reveal|conflicts|templates|state|status|open|code|relation|report|pending)$/.test(k));
  expect(reading.length).toBeGreaterThan(15);
  expect(reading.filter(writes)).toEqual([]);
  // What a page writes is told to the others; a new vault request must be sorted here.
  const known = new Set([...reading, "vault.attachment"]);
  expect(Object.keys(API).filter((k) => k.startsWith("vault.") && !writes(k) && !known.has(k))).toEqual([]);
  expect([brought({ pulled: 0, newConflicts: 0 }), brought({ pulled: 2, newConflicts: 0 }), brought({ pulled: 0, newConflicts: 1 }), brought(undefined), brought(null)]).toEqual([false, true, true, false, false]);
});
