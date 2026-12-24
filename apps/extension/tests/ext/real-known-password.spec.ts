// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Changing a master password that somebody else may know (ADR 0830): with
// "yes" the renewal of the keys follows at once, with its new kit. If it is
// left out, the app goes on asking for it, also after a restart of the
// background. "No" is the default and changes nothing. Needs the extension on
// the real client (real.spec.ts) and PR_BIN_DIR with passreachd.

import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { createInterface } from "node:readline";
import { click, reloadPage, send, waitFor, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const BIN = process.env["PR_BIN_DIR"] ?? "";
const PASSWORDS = ["the first master password", "the second master password", "the third master password"] as const;
test.skip(BIN === "", "needs PR_BIN_DIR (passreachd) and the extension on the real client");
test.use({ extLocale: "en-US" });

const shows = (d: ExtDriver, text: string) => waitFor(d, (x) => document.body.innerText.includes(x), text, 30_000);
const body = (d: ExtDriver) => d.evaluate(() => document.body.innerText, null);
const DUE = "Your keys are not renewed yet";

/** Types into the password fields of the page, or of the dialog, in order. */
async function type(d: ExtDriver, inside: string, values: readonly string[]): Promise<void> {
  const n = await d.evaluate(({ inside, values }) => {
    const all = [...document.querySelectorAll<HTMLInputElement>(`${inside} input[type=password]`)];
    all.forEach((el, i) => {
      el.value = values[i] ?? "";
      el.dispatchEvent(new Event("input", { bubbles: true }));
    });
    return all.length;
  }, { inside, values });
  expect(n).toBe(values.length);
}

async function change(d: ExtDriver, old: string, next: string, known: boolean): Promise<void> {
  await d.open("vault.html#settings");
  await shows(d, "Change the master password.");
  await click(d, "button", "Change master password");
  await shows(d, "Could somebody else know the old master password?");
  expect(await d.evaluate(() => document.querySelector<HTMLInputElement>("input[name=passwd-known]")?.checked, null), "no is the default").toBe(true);
  await type(d, ".pr-passwd", [old, next, next]);
  if (known) await click(d, ".pr-passwd label", "Yes, or I am not sure");
  await click(d, ".pr-passwd button", "Change master password");
}

test("a known master password: the new keys follow, or stay due", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const dir = mkdtempSync(join(tmpdir(), "pr-kp-"));
  let child: ChildProcess | undefined;
  try {
    const port = await new Promise<number>((ok) => {
      const s = createServer().listen(0, "127.0.0.1", () => {
        const a = s.address();
        s.close(() => { ok(typeof a === "object" && a !== null ? a.port : 0); });
      });
    });
    const server = spawn(join(BIN, "passreachd"), ["--data", join(dir, "data"), "--port", String(port), "--new-invite", "--no-rate-limits"], { stdio: ["ignore", "pipe", "ignore"] });
    child = server;
    let invite = "";
    for await (const line of createInterface({ input: server.stdout })) {
      if (line.startsWith("link")) invite = line.slice(4).trim();
      if (line.startsWith("Ctrl-C")) break;
    }
    await d.open("setup.html");
    const made = await send(d, "setup.create", { link: invite, password: PASSWORDS[0] });
    expect(made.ok, JSON.stringify(made.failure)).toBe(true);
    await send(d, "setup.kitStored", {});
    const due = async () => (await send(d, "account.newKeysDue", {})).value;

    // "No": as before.
    await change(d, PASSWORDS[0], PASSWORDS[1], false);
    await waitFor(d, () => document.querySelector(".pr-passwd input") === null, null, 30_000);
    expect(await d.evaluate(() => document.querySelector("dialog[open]") === null, null)).toBe(true);
    expect(await due()).toBe(false);

    // "Yes": the dialog for the new keys follows. Here the browser ends.
    await change(d, PASSWORDS[1], PASSWORDS[2], true);
    await shows(d, "The master password is changed. Now renew the keys");
    await d.stopBackground();
    await d.open("vault.html");
    expect((await send(d, "lock.password", { password: PASSWORDS[1] })).ok, "the old password").toBe(false);
    expect(await send(d, "lock.password", { password: PASSWORDS[2] })).toMatchObject({ ok: true });
    await reloadPage(d);
    await shows(d, DUE);

    // The keys are renewed from the settings; then the kit is what is missing.
    await d.open("vault.html#settings");
    await shows(d, DUE);
    await click(d, "button", "Rotate keys");
    await shows(d, "These devices stay");
    await type(d, "dialog", [PASSWORDS[2]]);
    await click(d, "dialog button", "Rotate keys");
    await shows(d, "Your keys have changed, so you need a new emergency kit.");
    expect(await due()).toBe(false);
    await click(d, "button", "New kit printed or saved");
    await shows(d, "Replace your account keys");
    expect(await body(d)).not.toContain(DUE);

    // Without an interruption: from the change to the new kit in one go.
    await change(d, PASSWORDS[2], PASSWORDS[0], true);
    await shows(d, "The master password is changed. Now renew the keys");
    await shows(d, "These devices stay");
    await type(d, "dialog", [PASSWORDS[0]]);
    await click(d, "dialog button", "Rotate keys");
    await shows(d, "Your keys have changed, so you need a new emergency kit.");
    expect(await due()).toBe(false);
  } finally {
    child?.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
