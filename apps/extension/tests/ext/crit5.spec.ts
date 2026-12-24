// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// crit-live-5: keys renewed, new kit not saved yet, then a device removed
// with "revoke only". Does the app still say that the old kit is worthless?

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { createInterface } from "node:readline";
import { send, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const BIN = process.env["PR_BIN_DIR"] ?? "";
const PASSWORD = "restored spec master password";
test.skip(BIN === "", "needs PR_BIN_DIR and the extension on the real client");
test.use({ extLocale: "en-US" });

const body = (d: ExtDriver) => d.evaluate(() => document.body.innerText, null);

test("crit5: the reminder of the new kit outlives a removal", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const dir = mkdtempSync(join(tmpdir(), "pr-c5-"));
  let child: ChildProcess | undefined;
  const cli = (device: string, args: string[]) =>
    execFileSync(join(BIN, "passreach"), ["--data-dir", join(dir, device), "--lang", "en", ...args], { input: `${PASSWORD}\n`, encoding: "utf8", stdio: "pipe" });
  try {
    const port = await new Promise<number>((ok) => {
      const s = createServer().listen(0, "127.0.0.1", () => {
        const a = s.address();
        s.close(() => { ok(typeof a === "object" && a !== null ? a.port : 0); });
      });
    });
    child = spawn(join(BIN, "passreachd"), ["--data", join(dir, "data"), "--port", String(port), "--new-invite", "--no-rate-limits"], { stdio: ["ignore", "pipe", "ignore"] });
    let invite = "";
    for await (const line of createInterface({ input: child.stdout! })) {
      if (line.startsWith("link")) invite = line.slice(4).trim();
      if (line.startsWith("Ctrl-C")) break;
    }
    await d.open("setup.html");
    const kit = await send(d, "setup.create", { link: invite, password: PASSWORD });
    expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
    await send(d, "setup.kitStored", {});
    await d.open("vault.html");
    writeFileSync(join(dir, "kit"), (kit.value as { link: string }).link);
    cli("phone", ["login", "--kit-file", join(dir, "kit"), "--device-name", "phone"]);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    type Preview = { headSeq: number; devices: { device: { id: string; name: string } }[] };
    const preview = async (removing: string | null) => (await send(d, "devices.stayPreview", { removing })).value as Preview;
    let p = await preview(null);
    const r = await send(d, "account.rotate", { stay: { headSeq: p.headSeq, remaining: p.devices.map((x) => x.device.id) }, password: PASSWORD });
    expect(r.ok, JSON.stringify(r.failure)).toBe(true);
    await d.open("vault.html");
    await expect.poll(() => body(d), { timeout: 15_000 }).toContain("The key change is not finished");
    const phone = p.devices.find((x) => x.device.name === "phone")?.device.id ?? "";
    p = await preview(phone);
    const gone = await send(d, "devices.revoke", { id: phone, wasUnlocked: "no", stay: { headSeq: p.headSeq, remaining: p.devices.map((x) => x.device.id) }, password: PASSWORD });
    expect(gone.ok, JSON.stringify(gone.failure)).toBe(true);
    // The kit the user has printed opens nothing.
    let old = "";
    try {
      cli("new", ["login", "--kit-file", join(dir, "kit"), "--device-name", "new"]);
    } catch (e) {
      old = String((e as { stderr?: string }).stderr ?? e);
    }
    console.log(`old kit: ${old}`);
    expect(old).not.toBe("");
    await d.open("vault.html");
    await new Promise((ok) => setTimeout(ok, 3000));
    const items = await body(d);
    await d.open("vault.html#settings");
    await new Promise((ok) => setTimeout(ok, 3000));
    const settings = await body(d);
    console.log(`items page: ${items}\n---- settings: ${settings}`);
    expect(items + settings).toContain("The key change is not finished");
  } finally {
    child?.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
