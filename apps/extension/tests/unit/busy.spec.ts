// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// A server that asks for a pause (429) is there: the pages say so instead
// of "offline" (ADR 0823). And the fingerprint in the groups the setup asks
// the user to compare.

import { expect, test } from "@playwright/test";
import { reconcile } from "../../src/app/diag";
import { fingerprintGroups } from "../../src/app/fingerprint";
import { threadState } from "../../src/app/state";
import { Live } from "../../src/background/live";
import { Outbox } from "../../src/background/outbox";
import { Pushes } from "../../src/background/pushes";
import { askedToWait } from "../../src/shared/busy";
import type { ClientError, Status } from "../../src/shared/core";
import type { Push, ShownStatus } from "../../src/shared/protocol";

const status = (s: Partial<Status>): Status => ({ lock: "unlocked", account: undefined, trust: { kind: "ok" }, connection: "offline", pendingWrites: 0, conflicts: 0, ...s });
/** What the real client makes of a 429. */
const LIMITED: ClientError = { kind: "server", code: "RateLimited" };

test("the pages hear why there is no connection, and when that changes", () => {
  const got: ShownStatus[] = [];
  const p = new Pushes();
  p.add({ postMessage: (m) => { if ((m as Push).kind === "status") got.push((m as { status: ShownStatus }).status); } });
  const shown = () => got.splice(0).map((s) => threadState(s));
  p.synced(status({}), undefined, { kind: "offline" });
  expect(shown()).toEqual([{ kind: "offline" }]);
  p.synced(status({}), undefined, LIMITED);
  expect(shown()).toEqual([{ kind: "busy" }]);
  // Every other way a page gets a status says the same.
  expect(threadState(p.shown(status({ pendingWrites: 2 })))).toEqual({ kind: "busy", count: 2 });
  p.answered("sync.now", { ok: false, failure: { code: "Server", error: LIMITED } }, status({}));
  expect(shown()).toEqual([]);
  // A lock that ends a sync says nothing about the server.
  p.synced(status({ lock: "locked" }), undefined, { kind: "locked" });
  p.status(status({}));
  expect(shown().at(-1)).toEqual({ kind: "busy" });
  // The server is gone after all; then it is back.
  p.synced(status({}), undefined, { kind: "offline" });
  expect(shown()).toEqual([{ kind: "offline" }]);
  p.synced(status({}), undefined, LIMITED);
  p.synced(status({ connection: "online" }), { pulled: 0, newConflicts: 0 });
  p.status(status({}));
  expect(shown()).toEqual([{ kind: "busy" }, { kind: "connected" }, { kind: "offline" }]);
});

test("the diagnosis names the pause, and only a 429 is one", () => {
  const steps = [{ step: "diag-step-reachable", outcome: "ok" }] as const;
  const error = (s: ShownStatus) => reconcile(steps, s)[0]?.error;
  expect(askedToWait(error({ ...status({}), serverBusy: true }))).toBe(true);
  expect(error(status({}))).toEqual({ kind: "offline" });
  expect([LIMITED, { kind: "rateLimited", retryAfterSecs: 5 } as const, { kind: "server", code: "Restoring" } as const, { kind: "offline" } as const, undefined].map(askedToWait)).toEqual([true, true, false, false, false]);
});

test("the automatic syncs tell why they failed", async () => {
  const told: unknown[] = [];
  const why = new Error("429");
  const client = { status: () => status({ pendingWrites: 1 }), liveSync: () => true, syncNow: () => Promise.reject(why), watchOnce: () => Promise.reject(why) };
  const done = (_report?: unknown, error?: unknown) => { told.push(error); };
  let current = true;
  const live = new Live({ client, current: () => current, done, retry: 1, retryMax: 1, locked: 1 });
  const run = live.run();
  await expect.poll(() => told[0]).toBe(why);
  current = false;
  live.online();
  await run;
  told.length = 0;
  let waiting = 1;
  const outbox = new Outbox({ client: () => ({ ...client, status: () => status({ pendingWrites: waiting }) }), done, retry: 1, retryMax: 1 });
  outbox.kick();
  await expect.poll(() => told[0]).toBe(why);
  waiting = 0;
});

test("the server fingerprint is shown in four groups and loses nothing", () => {
  const whole = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST";
  const groups = fingerprintGroups([whole]);
  expect(groups.map((g) => g.length)).toEqual([13, 13, 13, 13]);
  expect(groups.join("")).toBe(whole);
  expect(fingerprintGroups(["a b", "c d", "e f", "g h"])).toEqual(["a b", "c d", "e f", "g h"]);
  expect(fingerprintGroups([])).toEqual([]);
  expect(fingerprintGroups([""])).toEqual([]);
});
