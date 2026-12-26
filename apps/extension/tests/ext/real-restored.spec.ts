// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// SCR-20 in the app, against a passreachd that was restored from a backup:
// a person sees who is missing and confirms, and a device the others went on
// without brings its changes over. Needs the extension built on the real
// client (real.spec.ts) and PR_BIN_DIR with passreach and passreachd.

import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { createInterface } from "node:readline";
import { click, fill, send, waitFor, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const BIN = process.env["PR_BIN_DIR"] ?? "";
const PASSWORD = "restored spec master password";
test.skip(BIN === "", "needs PR_BIN_DIR (passreach, passreachd) and the extension on the real client");
test.use({ extLocale: "en-US" });

class World {
  readonly dir = mkdtempSync(join(tmpdir(), "pr-rs-"));
  private child: ChildProcess | undefined;
  private port = 0;
  invite = "";

  async up(): Promise<void> {
    if (this.port === 0) {
      this.port = await new Promise((ok) => {
        const s = createServer().listen(0, "127.0.0.1", () => {
          const a = s.address();
          s.close(() => {
            ok(typeof a === "object" && a !== null ? a.port : 0);
          });
        });
      });
    }
    const child = spawn(join(BIN, "passreachd"), ["--data", join(this.dir, "data"), "--port", String(this.port), "--new-invite", "--no-rate-limits"], { stdio: ["ignore", "pipe", "ignore"] });
    this.child = child;
    for await (const line of createInterface({ input: child.stdout })) {
      if (line.startsWith("link")) this.invite = line.slice(4).trim();
      if (line.startsWith("Ctrl-C")) return;
    }
    throw new Error("passreachd did not start");
  }

  async down(): Promise<void> {
    const c = this.child;
    this.child = undefined;
    if (c === undefined) return;
    const gone = new Promise((ok) => c.once("exit", ok));
    c.kill();
    await gone;
  }

  private tool(...args: string[]): void {
    execFileSync(join(BIN, "passreachd"), args, { stdio: "pipe" });
  }

  backup(): void {
    this.tool("backup-key", "--out", join(this.dir, "key"));
    this.tool("backup", "--data", join(this.dir, "data"), "--key", join(this.dir, "key"), "--out", join(this.dir, "bak"));
  }

  async restore(): Promise<void> {
    await this.down();
    rmSync(join(this.dir, "data"), { recursive: true });
    this.tool("restore", "--from", join(this.dir, "bak"), "--key", join(this.dir, "key"), "--data", join(this.dir, "data"));
    await this.up();
  }

  /** The CLI as another device; `input` after the master password. */
  cli(device: string, args: string[], input = "", password = PASSWORD): string {
    return execFileSync(join(BIN, "passreach"), ["--data-dir", join(this.dir, device), "--lang", "en", ...args], { input: `${password}\n${input}`, encoding: "utf8", stdio: "pipe" });
  }

  async close(): Promise<void> {
    await this.down();
    rmSync(this.dir, { recursive: true, force: true });
  }
}

const draft = (name: string) => ({
  template: "login", name, fields: [], uris: [], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined,
});

const names = async (d: ExtDriver) => ((await send(d, "vault.list", { filter: { view: "all", sort: "name" } })).value as { name: string }[]).map((x) => x.name);

const panel = (d: ExtDriver, kind: string) => waitFor(d, (k) => document.querySelector(`[data-restored="${k}"]`) !== null, kind, 30_000);

const text = (d: ExtDriver, kind: string) => d.evaluate((k) => document.querySelector<HTMLElement>(`[data-restored="${k}"]`)?.innerText ?? "", kind);

const finishOff = (d: ExtDriver) => d.evaluate(() => document.querySelector<HTMLButtonElement>('[data-restored="finish"] button')?.disabled, null);

test("a person sees who is missing and confirms without the lost device", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const w = new World();
  try {
    await w.up();
    await d.open("setup.html");
    const kit = await send(d, "setup.create", { link: w.invite, password: PASSWORD });
    expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
    await send(d, "setup.kitStored", {});
    await d.open("vault.html");
    writeFileSync(join(w.dir, "kit"), (kit.value as { link: string }).link);
    w.cli("lost", ["login", "--kit-file", join(w.dir, "kit"), "--device-name", "old laptop"]);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    w.backup();
    await w.restore();

    await d.open("vault.html");
    await send(d, "sync.now", {});
    await d.open("vault.html#diagnosis");
    await panel(d, "phase");
    // Reading and saving go on; the change waits.
    expect((await send(d, "vault.create", { draft: draft("Waiting") })).ok).toBe(true);
    expect(await names(d)).toContain("Waiting");
    const shown = await text(d, "phase");
    expect(shown).toMatch(/The backup was made on .*\d{4}/);
    expect(shown).toContain("old laptop: not complete yet");
    expect(shown).toContain("Did you add another device after the backup was made?");

    // Neither answer alone is enough.
    expect(await finishOff(d)).toBe(true);
    await click(d, '[data-restored="sure"] input');
    expect(await finishOff(d)).toBe(true);
    await click(d, '[data-restored="lost"] input');
    await waitFor(d, () => document.querySelector<HTMLButtonElement>('[data-restored="finish"] button')?.disabled === false, null);
    await click(d, '[data-restored="finish"] button');
    await panel(d, "note");
    expect(await text(d, "note")).toContain("After that you can only export them there.");
    await expect.poll(async () => ((await send(d, "app.state", {})).value as { status: { trust: { kind: string }; pendingWrites: number } }).status, { timeout: 20_000 }).toMatchObject({ trust: { kind: "ok" }, pendingWrites: 0 });
  } finally {
    await w.close();
  }
});

test("a device the others went on without brings its changes over", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const w = new World();
  try {
    await w.up();
    const out = w.cli("first", ["init", w.invite, "--yes", "--device-name", "first"], "saved\n");
    const kit = /passreach:kit\?\S+/.exec(out)?.[0] ?? "";
    w.cli("first", ["add", "One", "--username", "u"], "pw\n");
    w.cli("first", ["sync"]);
    w.backup();

    // Added after the backup: the restored server does not know it.
    await d.open("setup.html");
    const s = await send(d, "account.login", { serverUrl: new URL(decodeURIComponent(/u=([^&]+)/.exec(kit)?.[1] ?? "")).origin, secret: kit, password: PASSWORD });
    expect(s.ok, JSON.stringify(s.failure)).toBe(true);
    await d.open("vault.html");
    expect((await send(d, "vault.create", { draft: draft("Only here") })).ok).toBe(true);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    expect((await send(d, "lock.lock", {})).ok).toBe(true);
    await w.restore();
    w.cli("first", ["after-restore", "confirm", "--yes"]);
    w.cli("first", ["add", "Two", "--username", "u"], "pw\n");
    w.cli("first", ["sync"]);

    await d.open("vault.html");
    expect((await send(d, "lock.password", { password: PASSWORD })).ok).toBe(true);
    await send(d, "sync.now", {});
    expect(await names(d)).toContain("Only here");
    await d.open("vault.html#diagnosis");
    await panel(d, "late");
    expect(await text(d, "late")).toContain("Bring your changes over");
    await click(d, '[data-restored="late"] button');
    await waitFor(d, () => document.querySelector('dialog[open] input[type="password"]') !== null, null);
    await fill(d, 'dialog[open] input[type="password"]', PASSWORD);
    await click(d, "dialog[open] button", "Bring changes over");
    await panel(d, "note");
    expect(await text(d, "note")).toContain("The changes to 1 item were brought over.");
    expect(await names(d)).toEqual(expect.arrayContaining(["One", "Two", "Only here"]));
    await send(d, "sync.now", {});
    w.cli("first", ["sync"]);
    expect(w.cli("first", ["ls"])).toContain("Only here");
  } finally {
    await w.close();
  }
});

/** The account of a CLI device "first" with the item "One"; the kit link. */
async function firstDevice(w: World): Promise<string> {
  await w.up();
  const out = w.cli("first", ["init", w.invite, "--yes", "--device-name", "first"], "saved\n");
  w.cli("first", ["add", "One", "--username", "u"], "pw\n");
  w.cli("first", ["sync"]);
  return /passreach:kit\?\S+/.exec(out)?.[0] ?? "";
}

async function signIn(d: ExtDriver, kit: string, password: string): Promise<void> {
  await d.open("setup.html");
  const s = await send(d, "account.login", { serverUrl: new URL(decodeURIComponent(/u=([^&]+)/.exec(kit)?.[1] ?? "")).origin, secret: kit, password });
  expect(s.ok, JSON.stringify(s.failure)).toBe(true);
}

/** The extension joins the account of {@link firstDevice} with the kit. */
async function joinFirst(w: World, d: ExtDriver): Promise<void> {
  await signIn(d, await firstDevice(w), PASSWORD);
  await d.open("vault.html");
  expect((await send(d, "sync.now", {})).ok).toBe(true);
}

const page = (d: ExtDriver) => d.evaluate(() => document.body.innerText, null);

test("a device that holds changes back says so, and goes on without the others (ADR 0838)", async ({ driver: d }) => {
  test.setTimeout(240_000);
  const w = new World();
  try {
    const kit = await firstDevice(w);
    writeFileSync(join(w.dir, "kit"), kit);
    w.cli("old", ["login", "--kit-file", join(w.dir, "kit"), "--device-name", "old laptop"]);
    await signIn(d, kit, PASSWORD);
    await d.open("vault.html");
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    const own = ((await send(d, "devices.list", {})).value as { id: string; thisDevice: boolean }[]).find((x) => x.thisDevice)?.id ?? "";
    w.cli("first", ["sync"]);
    w.backup();
    expect((await send(d, "vault.create", { draft: draft("Only here") })).ok).toBe(true);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    // The others go on without this device, which is locked, and remove another one; the same backup comes back again.
    expect((await send(d, "lock.lock", {})).ok).toBe(true);
    await w.restore();
    w.cli("first", ["after-restore", "confirm", "--yes", "--lost", own.slice(0, 8), "--lost", "old laptop"]);
    w.cli("first", ["add", "Two", "--username", "u"], "pw\n");
    w.cli("first", ["sync"]);
    w.cli("first", ["devices", "revoke", "old laptop", "--keep", own.slice(0, 8), "--revoke-only", "--yes"], `${PASSWORD}\n`);
    await d.open("vault.html");
    expect((await send(d, "lock.password", { password: PASSWORD })).ok).toBe(true);
    const refused = await send(d, "sync.now", {});
    expect(refused.failure?.code, JSON.stringify(refused)).toBe("ServerUntrusted");
    await w.restore();

    await send(d, "sync.now", {});
    await d.open("vault.html#diagnosis");
    await panel(d, "keeps");
    expect(await text(d, "keeps")).toContain("This device is holding back something the server lacks");
    expect(await text(d, "phase")).toContain("first: not complete yet");
    await click(d, '[data-restored="sure"] input');
    // Both boxes, one after the other.
    for (let n = 1; n <= 2; n++) {
      await click(d, '[data-restored="lost"] input:not(:checked)');
      await waitFor(d, (k) => document.querySelectorAll('[data-restored="lost"] input:checked').length === k, n);
    }
    await waitFor(d, () => document.querySelector<HTMLButtonElement>('[data-restored="finish"] button')?.disabled === false, null);
    await click(d, '[data-restored="finish"] button');
    await panel(d, "note");
    expect(await text(d, "note")).toContain("leave it in the list and unlock it");
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    expect(await names(d)).toEqual(expect.arrayContaining(["One", "Only here"]));
  } finally {
    await w.close();
  }
});

test("a late device that was removed without any restore opens, says why and exports", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const w = new World();
  try {
    await joinFirst(w, d);
    const own = ((await send(d, "devices.list", {})).value as { id: string; thisDevice: boolean }[]).find((x) => x.thisDevice)?.id ?? "";
    expect((await send(d, "lock.lock", {})).ok).toBe(true);
    // The others go on, then remove it.
    w.cli("first", ["add", "Two", "--username", "u"], "pw\n");
    w.cli("first", ["sync"]);
    w.cli("first", ["devices", "revoke", own.slice(0, 8), "--revoke-only", "--yes"], `${PASSWORD}\n`);

    await d.open("vault.html");
    const opened = await send(d, "lock.password", { password: PASSWORD });
    expect(opened.ok, JSON.stringify(opened.failure)).toBe(true);
    expect(await names(d)).toEqual(["One"]);
    await waitFor(d, () => document.querySelector('.pr-thread--removed') !== null, null, 30_000);
    const vault = await page(d);
    expect(vault).toContain("This device was removed from your account");
    expect(vault).toContain("removed from the account");
    await d.open("vault.html#diagnosis");
    await panel(d, "removed");
    expect(await text(d, "removed")).toContain("What it has can still be read here");
    await waitFor(d, () => document.body.dataset["ready"] === "diagnosis", null, 30_000);
    // Nobody restored the server, and it is not at fault.
    const shown = await page(d);
    expect(shown).not.toMatch(/backup|not trusted|not yours|rejected|warning sign/i);

    await d.open("popup.html");
    await waitFor(d, () => document.querySelector('.pr-thread--removed') !== null, null, 30_000);
    expect(await page(d)).toContain("This device was removed from your account");

    await d.open("vault.html#settings");
    const PW = ".pr-transfer input[type=password]";
    await waitFor(d, (s) => document.querySelectorAll(s).length >= 3, PW);
    const file = await send(d, "transfer.export", { master: PASSWORD, password: "export password 1" });
    expect(file.ok, JSON.stringify(file.failure)).toBe(true);
    const out = file.value as { file: string; items: number };
    expect(out.items).toBe(1);
    writeFileSync(join(w.dir, "late.prx"), Buffer.from(out.file, "base64"));
    // The others can read it.
    w.cli("first", ["import", "--passreach", join(w.dir, "late.prx"), "--include-duplicates"], `${PASSWORD}\n`, "export password 1");
    expect(w.cli("first", ["ls"]).match(/\bOne\b/g)).toHaveLength(2);
  } finally {
    await w.close();
  }
});

test("the only device left, which the restored server does not know, brings everything back", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const w = new World();
  const newer = `${PASSWORD} two`;
  try {
    const kit = await firstDevice(w);
    w.backup();
    w.cli("first", ["passwd"], `${PASSWORD}\n${newer}\n${newer}\n`);
    await signIn(d, kit, newer);
    await d.open("vault.html");
    expect((await send(d, "vault.create", { draft: draft("Only here") })).ok).toBe(true);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    expect((await send(d, "lock.lock", {})).ok).toBe(true);
    await w.restore();

    await d.open("vault.html");
    expect((await send(d, "lock.password", { password: newer })).ok).toBe(true);
    await send(d, "sync.now", {});
    await d.open("vault.html#diagnosis");
    await panel(d, "late");
    expect(await text(d, "late")).toContain("The restored server does not know this device");
    await click(d, '[data-restored="late"] button');
    await waitFor(d, () => document.querySelector('dialog[open] input[type="password"]') !== null, null);
    expect(await d.evaluate(() => document.querySelector<HTMLElement>("dialog[open]")?.innerText ?? "", null)).toContain("valid when the backup was made");
    await fill(d, 'dialog[open] input[type="password"]', PASSWORD);
    await click(d, "dialog[open] button", "Bring everything back from this device");
    await panel(d, "note");
    expect(await text(d, "note")).toContain("The server has everything from this device again.");
    // The phase is still to be confirmed, without the old device.
    await panel(d, "phase");
    expect(await text(d, "phase")).toContain("first: not complete yet");
    expect(await names(d)).toEqual(expect.arrayContaining(["One", "Only here"]));
  } finally {
    await w.close();
  }
});

test("a password changed on another device is shown until the new one is entered here", async ({ driver: d }) => {
  test.setTimeout(180_000);
  const w = new World();
  const next = "restored spec another password";
  const notice = () => document.querySelector<HTMLElement>('[data-concern="password"]')?.innerText;
  try {
    await joinFirst(w, d);
    w.cli("first", ["change-password"], `${PASSWORD}\n${next}\n${next}\n`);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    await d.open("vault.html");
    await waitFor(d, () => document.querySelector('[data-concern="password"]') !== null, null, 30_000);
    // Without the marks that isolate the direction of names.
    const shown = ((await d.evaluate(notice, null)) ?? "").replace(/[\u2066-\u2069]/g, "");
    expect(shown).toContain("on the device “first”");
    expect(shown).toContain("Then revoke “first”.");
    // Not the user's doing: the password used until now sets it again.
    const wrong = await send(d, "account.changePassword", { old: "not the password", new: PASSWORD });
    expect(wrong.failure?.code).toBe("WrongPassword");
    const again = await send(d, "account.changePassword", { old: PASSWORD, new: PASSWORD });
    expect(again.ok, JSON.stringify(again.failure)).toBe(true);
    await d.open("vault.html");
    expect((await send(d, "app.concerns", {})).value).toEqual({ passwordBy: null });

    // The user's doing: the new one ends it. The other side names this device.
    expect(w.cli("first", ["sync"], "", next)).toContain("The master password was changed on");
    w.cli("first", ["change-password"], `${PASSWORD}\n${next}\n${next}\n`);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    expect((await send(d, "lock.lock", {})).ok).toBe(true);
    expect((await send(d, "lock.password", { password: next })).ok).toBe(true);
    expect((await send(d, "app.concerns", {})).value).toEqual({ passwordBy: null });

    // New keys may bring another password as well (ADR 0808): the next unlock tells.
    w.cli("first", ["rotate", "--yes"], `${next}\n`, next);
    expect((await send(d, "sync.now", {})).ok).toBe(true);
    await d.open("vault.html");
    await waitFor(d, () => document.querySelector('[data-concern="password"]') !== null, null, 30_000);
    expect(await d.evaluate(notice, null)).toContain("The keys of your account were renewed on");
    expect((await send(d, "lock.lock", {})).ok).toBe(true);
    expect((await send(d, "lock.password", { password: next })).ok).toBe(true);
    expect((await send(d, "app.concerns", {})).value).toEqual({ passwordBy: null });
  } finally {
    await w.close();
  }
});
