// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// The first day on the build people get (ADR 0822): the real client WITHOUT
// PR_DEV_HOSTS, whose manifest gives no access to any server. Every way in
// has to ask the browser for it, by the user's own click. All other specs
// with a server run on a build that has the access from the start and could
// not see that one of them forgets to ask.
//
// `just ext-first-day` builds what this needs and sets PR_EXPECT_NORMAL=1:
// then a wrong build or missing programs fail instead of skipping.

import process from "node:process";
import { devHosts, send, userClick, waitFor, waitReady, type ExtDriver } from "./driver";
import { PW, World } from "./daily-world";
import { expect, test } from "./fixture";

test.use({ extAllow: "http://127.0.0.1/*" });
test.setTimeout(180_000);

const strict = process.env["PR_EXPECT_NORMAL"] === "1";
let w: World | undefined;

test.beforeEach(async ({ driver: d }) => {
  await d.open("setup.html");
  await waitReady(d);
  const { demo } = (await send(d, "app.state", {})).value as { demo: boolean };
  const why = demo ? "needs the real client" : devHosts(d.name) ? "needs a build without PR_DEV_HOSTS=1" : World.ready() ? "" : "needs passreachd and passreach (PR_BIN)";
  if (strict && why !== "") throw new Error(why);
  test.skip(why !== "", why);
  // The premise of every test here: nothing may be reached yet.
  expect(await reachable(d)).toBe(false);
});
test.afterEach(async () => {
  await w?.end();
  w = undefined;
});

interface Api { permissions: { contains(p: unknown): Promise<boolean>; remove(p: unknown): Promise<boolean> } }
const origins = ["http://127.0.0.1/*"];
const reachable = (d: ExtDriver) =>
  d.evaluate(async (origins) => {
    const g = globalThis as unknown as { browser?: Api; chrome?: Api };
    return (g.browser ?? g.chrome)?.permissions.contains({ origins });
  }, origins);
const plain = (d: ExtDriver) => d.evaluate(() => document.body.innerText.replace(/[\u2066-\u2069]/g, ""), null);
const says = (d: ExtDriver, text: string, ms = 30_000) => waitFor(d, (x) => document.body.innerText.replace(/[\u2066-\u2069]/g, "").includes(x), text, ms);
/** Types into the nth input of the page. */
const type = (d: ExtDriver, n: number, value: string) =>
  d.evaluate(
    ({ n, value }) => {
      const el = document.querySelectorAll<HTMLInputElement>("main input")[n];
      if (el === undefined) throw new Error(`no input ${String(n)}`);
      el.focus();
      el.value = value;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    },
    { n, value },
  );
const unlocked = async (d: ExtDriver) => {
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "unlocked", connection: "online" } } });
  expect(await reachable(d)).toBe(true);
};
const names = async (d: ExtDriver) => ((await send(d, "vault.list", { filter: { view: "all", sort: "name", tag: undefined, template: undefined } })).value as { name: string }[]).map((x) => x.name);

test("sign up with an invitation", async ({ driver: d }) => {
  w = new World();
  const link = await w.start("--new-invite");
  // An empty field names what is missing, not an expired invitation.
  await userClick(d, "Verbinden");
  await says(d, "Füge zuerst den Einladungslink ein.");
  await type(d, 0, link);
  await userClick(d, "Verbinden");
  await says(d, "Das ist der Fingerabdruck deines Servers.");
  // Four groups, as the text says, together what the link says, inside their box.
  const shown = await d.evaluate(() => {
    const box = document.querySelector(".pr-fingerprint") as HTMLElement;
    return { groups: Array.from(box.children, (x) => x.textContent), fits: box.scrollWidth <= box.clientWidth && box.getBoundingClientRect().right <= document.documentElement.clientWidth };
  }, null);
  expect(shown.groups).toHaveLength(4);
  expect(shown.groups.join("")).toBe(/[?&]f=([A-Z2-7]+)/.exec(link)?.[1]);
  expect(shown.fits).toBe(true);
  await userClick(d, "Stimmt überein");
  await waitFor(d, () => document.querySelectorAll("main input[type=password]").length === 2, null);
  await type(d, 0, PW);
  await type(d, 1, PW);
  await userClick(d, "Weiter");
  await says(d, "Ich habe das Notfallkit sicher aufbewahrt");
  await userClick(d, "sicher aufbewahrt", "label");
  await userClick(d, "Weiter");
  await says(d, "Das ist dein Heimsiegel");
  await unlocked(d);
});

test("pair with a signed-in device", async ({ driver: d }) => {
  w = new World();
  await w.cliAccount();
  w.cli(["add", "Von der CLI", "--note", "--notes", "x"]);
  const offer = w.open(["pair", "start"], `${PW}\n`);
  try {
    await expect.poll(offer.text, { timeout: 30_000 }).toContain("passreach:pair?");
    await userClick(d, "Mit Code koppeln");
    await says(d, "Kopplungslink");
    await userClick(d, "Koppeln");
    await says(d, "Füge zuerst den Kopplungslink ein.");
    await type(d, 0, "passreach:pair?");
    await userClick(d, "Koppeln");
    await says(d, "Kopiere ihn noch einmal vollständig.");
    await type(d, 0, /passreach:pair\?\S+/.exec(offer.text())?.[0] ?? "");
    await userClick(d, "Koppeln");
    await waitFor(d, () => document.querySelector("[data-safety-number], .pr-error-text") !== null, null, 30_000);
    expect(await plain(d)).toContain("Zeigt dein anderes Gerät diese Sicherheitsnummer?");
    await userClick(d, "Stimmt überein, hinzufügen");
    await expect.poll(offer.text, { timeout: 30_000 }).toContain("Safety number:");
    offer.child.stdin.write(`y\n${PW}\n`);
    expect(await offer.done, offer.text()).toBe(0);
    await says(d, "Fertig.");
    await unlocked(d);
    await d.open("vault.html");
    expect(await names(d)).toEqual(["Von der CLI"]);
  } finally {
    offer.child.kill();
  }
});

test("sign in with the kit link", async ({ driver: d }) => {
  w = new World();
  await w.cliAccount();
  await userClick(d, "Ich habe schon ein Konto");
  await type(d, 1, w.kit);
  await type(d, 2, PW);
  await userClick(d, "Anmelden");
  await says(d, "Fertig.");
  await unlocked(d);
});

test("a forgotten master password: recovery code and kit link", async ({ driver: d }) => {
  w = new World();
  await w.cliAccount();
  const code = /RC-[A-Z2-7-]+/.exec(w.cli(["recovery-code", "create", "--yes"], `${PW}\n`))?.[0] ?? "";
  expect(code).not.toBe("");
  await userClick(d, "Ich habe schon ein Konto");
  await userClick(d, "Master-Passwort vergessen?");
  await type(d, 0, w.kit);
  await type(d, 1, code);
  await type(d, 2, "ein ganz neues Passwort 7");
  await type(d, 3, "ein ganz neues Passwort 7");
  await userClick(d, "setzen");
  await says(d, "Fertig.");
  await unlocked(d);
});

test("access taken back later: the diagnosis names it and asks again", async ({ driver: d }) => {
  w = new World();
  await w.cliAccount();
  await userClick(d, "Ich habe schon ein Konto");
  await type(d, 1, w.kit);
  await type(d, 2, PW);
  await userClick(d, "Anmelden");
  await says(d, "Fertig.");
  await d.evaluate(async (origins) => {
    const g = globalThis as unknown as { browser?: Api; chrome?: Api };
    await (g.browser ?? g.chrome)?.permissions.remove({ origins });
  }, origins);
  expect((await send(d, "sync.now", {})).ok).toBe(false);
  await d.open("vault.html#diagnosis");
  await says(d, "PassReach braucht deine Erlaubnis, diesen Server zu erreichen.");
  await userClick(d, "Zugriff erlauben");
  await waitFor(d, () => document.querySelector("[data-server-blocked]") === null, null);
  await says(d, "verbunden");
  await unlocked(d);
});

test("a server that asks for a pause is not called offline", async ({ driver: d }) => {
  w = new World(true);
  await w.cliAccount();
  await userClick(d, "Ich habe schon ein Konto");
  await type(d, 1, w.kit);
  await type(d, 2, PW);
  await userClick(d, "Anmelden");
  await says(d, "Fertig.");
  await d.open("vault.html");
  // Ten logins a minute are the server's limit for one device.
  const thread = () => d.evaluate(() => document.querySelector(".pr-thread")?.textContent ?? "", null);
  await expect(async () => {
    await send(d, "lock.lock", {});
    expect((await send(d, "lock.password", { password: PW })).ok).toBe(true);
    await expect.poll(thread, { timeout: 1500 }).toContain("Server bittet um eine Pause");
  }).toPass({ timeout: 90_000 });
  expect(await thread()).not.toContain("offline");
  await d.open("vault.html#diagnosis");
  await says(d, "Der Server bittet um eine Pause.");
  expect(await plain(d)).not.toContain("Dieses Gerät ist offline");
});
