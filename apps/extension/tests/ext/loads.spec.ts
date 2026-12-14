// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The extension loads, its background starts the WASM core (the fake
// client), a first install opens the setup, and pages reach the core
// through the message channel with the allow-table in force.

import { send, waitReady } from "./driver";
import { expect, test } from "./fixture";

test("a new installation opens the setup on a device without account", async ({ driver }) => {
  await driver.open("setup.html");
  expect(await waitReady(driver)).toBe("setup");
  expect(await send(driver, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "noAccount" }, demo: true } });
});

test("the background answers from the WASM fake client", async ({ driver }) => {
  await driver.open("vault.html");
  expect(await send(driver, "demo.reset", { scenario: "locked", extraItems: 0 })).toMatchObject({ ok: true, value: { lock: "locked" } });
  expect(await send(driver, "lock.password", { password: "correct horse battery staple" })).toMatchObject({ ok: true, value: { lock: "unlocked" } });
  const list = (await send(driver, "vault.list", { filter: { view: "all", sort: "name" } })) as { ok: boolean; value: { sigilSvg: string }[] };
  expect(list.ok).toBe(true);
  expect(list.value.length).toBeGreaterThan(100);
  expect(list.value[0]?.sigilSvg).toMatch(/^<svg /);
});

test("the setup page may not use the vault's requests", async ({ driver }) => {
  await driver.open("setup.html");
  expect(await send(driver, "vault.list", { filter: { view: "all", sort: "name" } })).toEqual({ ok: false, failure: { code: "forbidden" } });
  expect(await send(driver, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toEqual({ ok: false, failure: { code: "forbidden" } });
});

test("the pattern book, a file of the package, gets nothing from the background", async ({ driver }) => {
  await driver.open("patterns.html");
  expect(await send(driver, "app.state", {})).toEqual({ ok: false, failure: { code: "forbidden" } });
});
