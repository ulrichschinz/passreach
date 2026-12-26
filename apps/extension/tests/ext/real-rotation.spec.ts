// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The reminder of the new emergency kit (ADR 0817): keys renewed, the new kit
// not confirmed, then a device removed with "revoke only". The old kit opens
// nothing, so the app goes on saying so, and offers new keys until a kit is
// confirmed. Needs the extension built on the real client (real.spec.ts) and
// PR_BIN_DIR with passreach and passreachd.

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
const PASSWORD = "rotation spec master password";
test.skip(BIN === "", "needs PR_BIN_DIR (passreach, passreachd) and the extension on the real client");
test.use({ extLocale: "en-US" });

const body = (d: ExtDriver) => d.evaluate(() => document.body.innerText, null);

test("the reminder of the new kit outlives a removal", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const dir = mkdtempSync(join(tmpdir(), "pr-rr-"));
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
    const server = spawn(join(BIN, "passreachd"), ["--data", join(dir, "data"), "--port", String(port), "--new-invite", "--no-rate-limits"], { stdio: ["ignore", "pipe", "ignore"] });
    child = server;
    let invite = "";
    for await (const line of createInterface({ input: server.stdout })) {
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
    const confirmIt = "confirm that you printed or saved the new emergency kit";
    expect(await body(d)).toContain(confirmIt);
    const phone = p.devices.find((x) => x.device.name === "phone")?.device.id ?? "";
    p = await preview(phone);
    const gone = await send(d, "devices.revoke", { id: phone, wasUnlocked: "no", stay: { headSeq: p.headSeq, remaining: p.devices.map((x) => x.device.id) }, password: PASSWORD });
    expect(gone.ok, JSON.stringify(gone.failure)).toBe(true);
    // The kit the user has printed opens nothing.
    expect(() => cli("new", ["login", "--kit-file", join(dir, "kit"), "--device-name", "new"])).toThrow(/WrongPassword/);

    const again = "a device was removed after it began";
    const rotate = () => d.evaluate(() => [...document.querySelectorAll("button")].some((b) => b.textContent === "Rotate keys"), null);
    await d.open("vault.html");
    await expect.poll(() => body(d), { timeout: 15_000 }).toContain(again);
    await d.open("vault.html#settings");
    await expect.poll(() => body(d), { timeout: 15_000 }).toContain(again);
    expect(await rotate()).toBe(true);

    // New keys once more: now the kit can be confirmed, and that ends it.
    p = await preview(null);
    const second = await send(d, "account.rotate", { stay: { headSeq: p.headSeq, remaining: p.devices.map((x) => x.device.id) }, password: PASSWORD });
    expect(second.ok, JSON.stringify(second.failure)).toBe(true);
    await d.open("vault.html");
    await expect.poll(() => body(d), { timeout: 15_000 }).toContain(confirmIt);
    expect((await send(d, "account.confirmRotationKit", {})).ok).toBe(true);
    await d.open("vault.html#settings");
    await expect.poll(rotate, { timeout: 15_000 }).toBe(true);
    expect(await body(d)).not.toContain("The key change is not finished");

    // A kit is said to work only while the server confirms it (ADR 0836).
    const shown = async () => (await send(d, "account.kit", { password: PASSWORD })).value as { checked: boolean };
    expect((await shown()).checked).toBe(true);
    server.kill();
    expect((await shown()).checked).toBe(false);
    const press = (label: string) =>
      d.evaluate((l: string) => {
        const b = [...document.querySelectorAll("button")].filter((x) => x.textContent === l).pop();
        b?.click();
        return b !== undefined;
      }, label);
    expect(await press("Show emergency kit")).toBe(true);
    const typed = () =>
      d.evaluate((pw: string) => {
        const box = document.querySelector<HTMLInputElement>("dialog input[type=password]");
        if (box === null) return false;
        box.value = pw;
        box.dispatchEvent(new Event("input", { bubbles: true }));
        return true;
      }, PASSWORD);
    await expect.poll(typed).toBe(true);
    // The one in the dialog comes last.
    expect(await press("Show emergency kit")).toBe(true);
    await expect.poll(() => body(d), { timeout: 30_000 }).toContain("The server has not confirmed that this emergency kit opens your account now");
  } finally {
    child?.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
