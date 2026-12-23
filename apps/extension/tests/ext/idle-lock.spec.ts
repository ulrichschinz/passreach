// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The idle lock in the built extension (ADR 0712): a page that fetches the
// next one-time code by itself does not keep the vault open, a lock time
// set while unlocked applies at once, and a key press counts as activity.
// About two minutes: the shortest lock time is 60 s.

import { send, waitFor, waitReady, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const lockOf = async (d: ExtDriver) => ((await send(d, "app.state", {})) as { value: { status: { lock: string } } }).value.status.lock;
const wait = (ms: number) => new Promise((ok) => setTimeout(ok, ms));

test("an open item with a code locks when idle; a key press postpones it", async ({ driver: d }) => {
  test.setTimeout(240_000);
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const made = (await send(d, "vault.create", {
    draft: {
      template: "login", name: "Idle item",
      fields: [{ fieldId: undefined, kind: "totp", label: "Code", section: undefined, sensitive: true, value: { kind: "set", value: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=30" } }],
      uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined,
    },
  })) as { value: { item: { summary: { id: string } } } };
  await d.open(`vault.html#item=${made.value.item.summary.id}`);
  await waitReady(d);
  await waitFor(d, () => document.querySelector(".pr-totp") !== null, null);
  // No unlock after this: the new time must hold for the running session.
  const s = (await send(d, "settings.get", {})) as { value: Record<string, unknown> };
  expect((await send(d, "settings.set", { settings: { ...s.value, lockTimeoutSecs: 60 } })).ok).toBe(true);
  await wait(45_000);
  await d.press("Shift");
  // 85 s after the start, 40 s after the key.
  await wait(40_000);
  expect(await lockOf(d)).toBe("unlocked");
  // The page goes on fetching codes; at the latest one tick (20 s) after the minute it is over.
  await wait(45_000);
  expect(await lockOf(d)).toBe("locked");
  expect(await send(d, "app.state", {})).toMatchObject({ value: { lockedBy: "idle" } });
});

/** Moves the wall clock of the running background, as a sleep of the machine does. */
async function jump(d: ExtDriver, ms: number): Promise<void> {
  if (d.page !== undefined) {
    const worker = d.page.context().serviceWorkers().find((w) => w.url().startsWith(d.base));
    if (worker === undefined) throw new Error("no service worker");
    await worker.evaluate((by) => {
      const now = Date.now;
      Date.now = () => now() + by;
    }, ms);
    return;
  }
  await d.evaluate(async (by) => {
    const { runtime } = (globalThis as unknown as { browser: { runtime: { getBackgroundPage(): Promise<{ Date: DateConstructor }> } } }).browser;
    const date = (await runtime.getBackgroundPage()).Date;
    const now = date.now;
    date.now = () => now() + by;
  }, ms);
}

for (const [what, ms] of [["two minutes later", 120_000], ["with the clock set back", -30_000]] as const) {
  test(`after a sleep the first request finds the vault locked (${what})`, async ({ driver: d }) => {
    await d.open("vault.html");
    await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
    const draft = { template: "login", name: "Sleep item", fields: [], uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined };
    const made = (await send(d, "vault.create", { draft })) as { value: { item: { summary: { id: string } } } };
    const id = made.value.item.summary.id;
    expect((await send(d, "vault.get", { id })).ok).toBe(true);
    await jump(d, ms);
    // At once: the next tick of the key hold is up to 20 s away.
    expect(await send(d, "vault.get", { id })).toMatchObject({ ok: false, failure: { code: "Locked" } });
    expect(await lockOf(d)).toBe("locked");
  });
}

test("the settings say that the two lists of web sites last until the browser restarts", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  await d.open("vault.html#settings");
  await waitReady(d);
  await waitFor(d, () => document.body.innerText.split("nur bis zum Neustart des Browsers").length === 3, null);
});
