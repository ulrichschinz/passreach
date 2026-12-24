// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// An unlock must not get slower with every change ever made (ADR 0828): the
// real client, an account whose changes each came in a commit of their own.
// GROWTH="400,2000" measures more steps (about 0.2 s per change to make them);
// the budget applies to the last. The same with 2000 changes, without a browser:
// `some_thousand_changes_are_checked_once` in pr-client.

import process from "node:process";
import { devHosts, send, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";
import { PW, unlockedVault } from "./daily-world";

const STEPS = (process.env["GROWTH"] ?? "600").split(",").map(Number);
/** What the changes may add to an unlock. Before ADR 0828: about 3.7 ms each. */
const BUDGET_MS_PER_CHANGE = 1.5;

test.use({ extLocale: "en-US" });
test.setTimeout(840_000);
// The real client needs the host permission for its server.
test.skip(({ extBrowser }) => !devHosts(extBrowser), "build with PR_DEV_HOSTS=1 only");

/** The median time of an unlock, in ms. */
async function unlock(d: ExtDriver): Promise<number> {
  const times: number[] = [];
  for (let i = 0; i < 5; i++) {
    expect(await send(d, "lock.lock", {})).toMatchObject({ ok: true });
    const from = Date.now();
    expect(await send(d, "lock.password", { password: PW })).toMatchObject({ ok: true });
    times.push(Date.now() - from);
  }
  return times.sort((a, b) => a - b)[2] ?? 0;
}

const pending = async (d: ExtDriver) => ((await send(d, "app.state", {})).value as { status: { pendingWrites: number } }).status.pendingWrites;

test("an unlock hardly gets slower after many changes", async ({ driver: d }) => {
  const w = await unlockedVault(d);
  test.skip(w === undefined, "the real client only");
  try {
    const none = await unlock(d);
    let made = 0;
    let last = none;
    for (const step of STEPS) {
      for (; made < step; made++) {
        expect(await send(d, "vault.create", { draft: { template: "login", name: `Item ${String(made)}`, fields: [], uris: [], tags: [], notes: "n", favorite: false, reprompt: false, sigilOverride: undefined } })).toMatchObject({ ok: true });
        // Every change in a commit of its own.
        await expect.poll(() => pending(d), { intervals: [5, 10, 20, 50] }).toBe(0);
      }
      // The first unlock after many changes still checks them once.
      last = await unlock(d);
      process.stdout.write(`[${d.name}] ${String(step)} changes: unlock ${String(last)} ms, without changes ${String(none)} ms\n`);
    }
    expect(last - none).toBeLessThan(made * BUDGET_MS_PER_CHANGE);
  } finally {
    await w?.end();
  }
});
