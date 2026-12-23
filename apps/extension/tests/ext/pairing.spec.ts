// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Pairing through the dialogs of the extension, against the real programs,
// in both directions (handbook chapter 7). Needs an extension built with the
// real client and PR_DEV_HOSTS=1, and PR_BIN: the absolute directory with
// `passreachd` and `passreach` (cargo build -p pr-server -p pr-cli).

import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import type { Page } from "@playwright/test";
import { launch, send, type ExtDriver } from "./driver";
import { expect, extPort, test } from "./fixture";

const BIN = process.env["PR_BIN"] ?? "";
const PW = "pairing test master password";

test.use({ extLocale: "en-US" });
test.skip(BIN === "", "needs PR_BIN (passreachd and passreach)");
test.skip(({ extBrowser }) => extBrowser !== "chromium", "uses the Playwright page of the extension");
test.setTimeout(180_000);

interface Run { child: ChildProcessWithoutNullStreams; text: string; done: Promise<number> }

function start(program: string, args: string[]): Run {
  const child = spawn(join(BIN, program), args, { stdio: "pipe" });
  const run: Run = { child, text: "", done: new Promise((ok) => child.once("exit", (code) => { ok(code ?? -1); })) };
  const add = (b: Buffer): void => { run.text += b.toString(); };
  child.stdout.on("data", add);
  child.stderr.on("data", add);
  return run;
}

function freePort(): Promise<number> {
  return new Promise((ok, no) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const a = s.address();
      s.close(() => { if (typeof a === "object" && a !== null) ok(a.port); else no(new Error("no port")); });
    });
  });
}

function page(d: ExtDriver): Page {
  if (d.page === undefined) throw new Error("no Playwright page");
  return d.page;
}

test("pairing through the dialogs: the extension adds a CLI device, the CLI adds a browser", async ({ driver: d }, info) => {
  const dir = mkdtempSync(join(tmpdir(), "pr-pair-"));
  const cli = (device: string, ...args: string[]): string[] => ["--data-dir", join(dir, device), "--lang", "en", ...args];
  const port = await freePort();
  const url = `http://127.0.0.1:${String(port)}`;
  const server = start("passreachd", ["--data", join(dir, "srv"), "--port", String(port), "--no-rate-limits", "--new-invite"]);
  const runs: Run[] = [server];
  try {
    await expect.poll(() => server.text).toContain("Ctrl-C");
    const invite = /^link\s+(\S+)/m.exec(server.text)?.[1] ?? "";
    const made = spawnSync(join(BIN, "passreach"), cli("a", "init", invite, "--yes"), { input: `${PW}\nsaved\n`, encoding: "utf8", timeout: 60_000 });
    const kit = /passreach:kit\?\S+/.exec(made.stdout)?.[0] ?? "";
    expect(kit, made.stderr).not.toBe("");

    // The extension is signed in and adds a CLI device.
    await d.open("setup.html");
    const signedIn = await send(d, "account.login", { serverUrl: url, secret: kit, password: PW });
    expect(signedIn.ok, JSON.stringify(signedIn.failure)).toBe(true);
    await d.open("vault.html#devices");
    const p = page(d);
    await p.getByRole("button", { name: "Add a device" }).click();
    const link = (await p.locator("[data-pair-link]").innerText()).trim();
    expect(link).toMatch(/^passreach:pair\?/);
    writeFileSync(join(dir, "link"), link, { mode: 0o600 });
    const joining = start("passreach", cli("phone", "pair", "join", "--device-name", "phone", "--link-file", join(dir, "link")));
    runs.push(joining);
    await expect.poll(() => joining.text, { timeout: 30_000 }).toContain("Safety number:");
    const words = /Safety number:\s*(.+)/.exec(joining.text)?.[1]?.trim().split(/\s+/) ?? [];
    expect(words.length).toBeGreaterThan(1);
    await expect(p.getByText("show the same safety number?")).toBeVisible({ timeout: 20_000 });
    const dialog = p.locator("dialog, [role=dialog]").first();
    for (const word of words) await expect(dialog).toContainText(word);
    joining.child.stdin.write("y\n");
    await dialog.locator("input[type=password]").first().fill(PW);
    await p.getByRole("button", { name: "They match, add it" }).click();
    expect(await joining.done, joining.text).toBe(0);
    await d.open("vault.html#devices");
    await expect(page(d).getByText("phone").first()).toBeVisible();

    // The CLI adds a new browser.
    const offering = start("passreach", cli("a", "pair", "start"));
    runs.push(offering);
    offering.child.stdin.write(`${PW}\n`);
    await expect.poll(() => offering.text, { timeout: 30_000 }).toContain("passreach:pair?");
    const second = /passreach:pair\?\S+/.exec(offering.text)?.[0] ?? "";
    const other = await launch("chromium", { locale: "en-US", scheme: "dark", port: extPort(info.parallelIndex) + 20 });
    try {
      await other.open("setup.html");
      const q = page(other);
      await q.getByText("Join with a pairing code").first().click();
      await q.locator("input").last().fill(second);
      await q.getByRole("button", { name: /Join|Next|Connect/ }).last().click();
      await expect.poll(() => offering.text, { timeout: 30_000 }).toContain("Safety number:");
      await expect(q.getByText("Does your other device show this safety number?")).toBeVisible({ timeout: 20_000 });
      await q.getByRole("button", { name: "They match, add it" }).click();
      offering.child.stdin.write(`y\n${PW}\n`);
      expect(await offering.done, offering.text).toBe(0);
      await expect(async () => {
        await other.open("vault.html");
        expect(await send(other, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "unlocked" } } });
      }).toPass({ timeout: 20_000 });
    } finally {
      await other.close();
    }
  } finally {
    for (const r of runs.reverse()) {
      if (r.child.exitCode === null) r.child.kill("SIGTERM");
      await r.done;
    }
    rmSync(dir, { recursive: true, force: true });
  }
});
