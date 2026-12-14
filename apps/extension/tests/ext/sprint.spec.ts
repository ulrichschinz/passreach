// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Smoke tests of the E-01 sprint cut: server address, sign-in with the
// Account Secret Key and the master password (kit login), popup data,
// lock. Run on the fake client (src/wasm.ts CLIENT_KIND = "fake").

import { send } from "./driver";
import { expect, test } from "./fixture";

const KIT = "FAKE-KIT2-ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567-ABCD-EFGH-IJKQ";
const PASSWORD = "correct horse battery staple";

test("sign-in with server address, Account Secret Key and master password", async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "noAccount", extraItems: 0 })).toMatchObject({ ok: true, value: { lock: "noAccount" } });
  await d.open("setup.html");
  expect(await send(d, "server.set", { serverUrl: "ftp://nope" })).toEqual({ ok: false, failure: { code: "invalid" } });
  expect(await send(d, "server.set", { serverUrl: "https://vault.home.test/" })).toEqual({ ok: true, value: "https://vault.home.test" });
  expect(await send(d, "server.get", {})).toEqual({ ok: true, value: "https://vault.home.test" });
  const wrong = await send(d, "account.login", { serverUrl: "https://vault.home.test", secret: KIT, password: "wrong password here" });
  expect(wrong.ok).toBe(false);
  expect(await send(d, "account.login", { serverUrl: "https://vault.home.test", secret: KIT.toLowerCase().replaceAll("-", " "), password: PASSWORD })).toMatchObject({ ok: true, value: { lock: "unlocked" } });

  await d.open("popup.html");
  const data = (await send(d, "popup.open", {})) as { ok: boolean; value: { recent: unknown[] } };
  expect(data.ok).toBe(true);
  expect(data.value.recent.length).toBeGreaterThan(8);
  expect(await send(d, "lock.lock", {})).toMatchObject({ ok: true, value: { lock: "locked" } });
  expect(await send(d, "lock.password", { password: PASSWORD })).toMatchObject({ ok: true, value: { lock: "unlocked" } });
});

test("a popup may not sign in or set the server", async ({ driver: d }) => {
  await d.open("popup.html");
  expect(await send(d, "account.login", { serverUrl: "https://x.test", secret: KIT, password: PASSWORD })).toEqual({ ok: false, failure: { code: "forbidden" } });
  expect(await send(d, "server.set", { serverUrl: "https://x.test" })).toEqual({ ok: false, failure: { code: "forbidden" } });
});
