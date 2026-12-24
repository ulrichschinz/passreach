// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// What a password change with new keys leaves in the files of the browser
// profile (ADR 0830). PassReach's store has only the new envelope and keys,
// but the browser does not clear the replaced ones from its files. With them
// the old password opens the present data of a later copy of the profile:
// crates/pr-client/tests/real_old_password.rs opens it that way. The threat
// model (§7 no. 20), the handbook and passwd-intro say so; if this test finds
// nothing left one day, they can promise more. Needs the extension built on
// the real client (real.spec.ts) and PR_BIN_DIR with passreachd.

import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { createInterface } from "node:readline";
import { launch, send, type ExtDriver } from "./driver";
import { expect, extPort, test } from "./fixture";

const BIN = process.env["PR_BIN_DIR"] ?? "";
const OLD = "the old master password one";
const NEW = "the new master password two";
test.skip(BIN === "", "needs PR_BIN_DIR (passreachd) and the extension on the real client");

/** What the old password needs besides itself, as PassReach stores it now: the envelope, the device keys and the Account Secret Key. */
async function keyRows(d: ExtDriver): Promise<Record<string, Buffer>> {
  const rows = await d.evaluate(async () => {
    const done = <T>(r: IDBRequest<T>) => new Promise<T>((ok, no) => {
      r.onsuccess = () => { ok(r.result); };
      r.onerror = () => { no(new Error("IndexedDB")); };
    });
    const db = await done(indexedDB.open("passreach-client"));
    const store = db.transaction("meta").objectStore("meta");
    const [keys, values] = await Promise.all([done(store.getAllKeys()), done(store.getAll())]);
    db.close();
    const g = globalThis as unknown as Record<"browser" | "chrome", { storage: { local: { get(): Promise<Record<string, unknown>> } } } | undefined>;
    const slots = Object.entries((await (g.browser ?? g.chrome)?.storage.local.get()) ?? {});
    return [
      ...keys.map((k, i) => [new TextDecoder("latin1").decode(k as BufferSource), [...(values[i] as Uint8Array)]] as const),
      ...slots.filter(([k]) => k.startsWith("slot:passreach-ask-")).map(([, v]) => ["ask", [...new TextEncoder().encode(String(v))]] as const),
    ];
  }, null);
  return Object.fromEntries(rows.filter(([k]) => ["device-keys", "local-pw-envelope", "ask"].includes(k)).map(([k, v]) => [k, Buffer.from(v)]));
}

const files = (dir: string): string[] => readdirSync(dir, { withFileTypes: true, recursive: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));

/** How much of `row` lies in the files, in percent (the browsers may cut and pack what they write). */
function found(profile: string, row: Buffer): number {
  const pieces: Buffer[] = [];
  for (let i = 0; i + 16 <= row.length; i += 16) pieces.push(row.subarray(i, i + 16));
  const all = files(profile).map((f) => { try { return readFileSync(f); } catch { return Buffer.alloc(0); } });
  return Math.round((100 * pieces.filter((p) => all.some((f) => f.includes(p))).length) / pieces.length);
}

test("a password change with new keys: the store is clean, the profile files are not", async ({ extBrowser }, info) => {
  test.setTimeout(180_000);
  const dir = mkdtempSync(join(tmpdir(), "pr-op-"));
  const profile = join(dir, "profile");
  mkdirSync(profile);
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
    const opt = { locale: "en-US" as const, scheme: "dark" as const, port: extPort(info.parallelIndex), profile };
    let before: Record<string, Buffer> = {};
    let d = await launch(extBrowser, opt);
    try {
      await d.open("setup.html");
      const made = await send(d, "setup.create", { link: invite, password: OLD });
      expect(made.ok, JSON.stringify(made.failure)).toBe(true);
      await send(d, "setup.kitStored", {});
      await d.open("vault.html");
      before = await keyRows(d);
      expect(Object.keys(before)).toHaveLength(3);
      expect(await send(d, "account.changePassword", { old: OLD, new: NEW })).toMatchObject({ ok: true });
      const p = (await send(d, "devices.stayPreview", { removing: null })).value as { headSeq: number; devices: { device: { id: string } }[] };
      expect(await send(d, "account.rotate", { stay: { headSeq: p.headSeq, remaining: p.devices.map((x) => x.device.id) }, password: NEW })).toMatchObject({ ok: true });
      expect(await send(d, "account.confirmRotationKit", {})).toMatchObject({ ok: true });
      await send(d, "lock.lock", {});
      expect(await send(d, "lock.password", { password: NEW })).toMatchObject({ ok: true });
    } finally {
      await d.close();
    }
    d = await launch(extBrowser, opt);
    try {
      await d.open("vault.html");
      expect((await send(d, "lock.password", { password: OLD })).ok, "the old password is refused").toBe(false);
      expect(await send(d, "lock.password", { password: NEW })).toMatchObject({ ok: true });
      expect(await send(d, "sync.now", {})).toMatchObject({ ok: true });
      const now = await keyRows(d);
      for (const [name, row] of Object.entries(before)) expect(now[name]?.equals(row), name).toBe(false);
    } finally {
      await d.close();
    }
    // The limit as it is, not as it should be: see the head of this file.
    const left = Object.fromEntries(Object.entries(before).map(([name, row]) => [name, found(profile, row)]));
    info.annotations.push({ type: "left in the files, percent", description: JSON.stringify(left) });
    for (const [name, percent] of Object.entries(left)) {
      // Firefox wrote over the old Account Secret Key in all runs. The old emergency kit has it too, so nothing is promised.
      if (name === "ask" && extBrowser === "firefox") continue;
      expect(percent, name).toBeGreaterThan(70);
    }
  } finally {
    child?.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});
