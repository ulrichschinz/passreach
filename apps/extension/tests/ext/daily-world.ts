// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// An unlocked vault for tests that run on either client. On a build with the
// fake one it is the demo vault. On a build with the real one it is an
// account on a passreachd of this test, with a second device (the CLI); the
// programs come from target/debug or PR_BIN (`cargo build -p pr-server
// -p pr-cli`).

import { spawn, spawnSync, type ChildProcess, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync, mkdtempSync, renameSync, rmSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { test } from "@playwright/test";
import { send, type ExtDriver } from "./driver";

const BIN = process.env["PR_BIN"] ?? resolve(dirname(fileURLToPath(import.meta.url)), "../../../../target/debug");
export const PW = "correct horse battery staple";

export class World {
  readonly #dir = mkdtempSync(join(tmpdir(), "pr-daily-"));
  #port = 0;
  #server: ChildProcess | undefined;
  #kit = "";
  readonly #limits: boolean;

  /** @param limits keeps the server's rate limits, as in real use */
  constructor(limits = false) {
    this.#limits = limits;
  }

  /** Whether the programs are there. */
  static ready(): boolean {
    return ["passreachd", "passreach"].every((p) => existsSync(join(BIN, p)));
  }

  /** The kit link of the CLI's account. */
  get kit(): string {
    return this.#kit;
  }

  get url(): string {
    return `http://127.0.0.1:${String(this.#port)}`;
  }

  #data(): string {
    return join(this.#dir, "server");
  }

  async start(...more: string[]): Promise<string> {
    if (this.#port === 0) {
      const probe = createServer();
      await new Promise<void>((ok) => probe.listen(0, "127.0.0.1", ok));
      this.#port = (probe.address() as AddressInfo).port;
      await new Promise((ok) => probe.close(ok));
    }
    const child = spawn(join(BIN, "passreachd"), ["--data", this.#data(), "--port", String(this.#port), ...(this.#limits ? [] : ["--no-rate-limits"]), ...more], { stdio: ["ignore", "pipe", "ignore"] });
    this.#server = child;
    return new Promise((ok, no) => {
      let text = "";
      child.stdout.on("data", (b: Buffer) => {
        text += b.toString();
        if (text.includes("Ctrl-C")) ok(/^link\s+(\S+)/m.exec(text)?.[1] ?? "");
      });
      child.once("exit", () => {
        no(new Error("passreachd ended"));
      });
    });
  }

  async stop(): Promise<void> {
    const child = this.#server;
    this.#server = undefined;
    if (child === undefined || child.exitCode !== null) return;
    await new Promise<void>((ok) => {
      child.once("exit", () => {
        ok();
      });
      child.kill("SIGTERM");
    });
  }

  async end(): Promise<void> {
    await this.stop();
    rmSync(this.#dir, { recursive: true, force: true });
  }

  #run(program: string, args: string[], input: string): string {
    const r = spawnSync(join(BIN, program), args, { input, encoding: "utf8", timeout: 120_000 });
    if (r.status !== 0) throw new Error(`${program} ${args.join(" ")}: ${r.stderr}`);
    return r.stdout;
  }

  /** Runs the CLI device; it asks for the master password first. */
  cli(args: string[], more = ""): string {
    return this.#run("passreach", ["--data-dir", join(this.#dir, "cli"), "--lang", "en", ...args], `${PW}\n${more}`);
  }

  /** The names of the items the CLI device has. */
  names(): string[] {
    return (JSON.parse(this.cli(["ls", "--json"])) as { name: string }[]).map((x) => x.name).sort();
  }

  /** Starts the CLI device on `args` and keeps it running; `input` answers its first questions. */
  open(args: string[], input: string): { child: ChildProcessWithoutNullStreams; text: () => string; done: Promise<number> } {
    const child = spawn(join(BIN, "passreach"), ["--data-dir", join(this.#dir, "cli"), "--lang", "en", ...args], { stdio: "pipe" });
    let text = "";
    const add = (b: Buffer) => {
      text += b.toString();
    };
    child.stdout.on("data", add);
    child.stderr.on("data", add);
    child.stdin.write(input);
    return { child, text: () => text, done: new Promise((ok) => child.once("exit", (code) => { ok(code ?? -1); })) };
  }

  /** A server with an account whose first device is the CLI. */
  async cliAccount(): Promise<void> {
    const link = await this.start("--new-invite");
    this.#kit = /passreach:kit\?\S+/.exec(this.cli(["init", link, "--yes", "--device-name", "laptop"], "saved\n"))?.[0] ?? "";
  }

  /** The same, and the extension signed in to it. */
  async account(d: ExtDriver): Promise<void> {
    await this.cliAccount();
    await d.open("setup.html");
    const r = await send(d, "account.login", { serverUrl: this.url, secret: this.#kit, password: PW });
    if (!r.ok) throw new Error(JSON.stringify(r.failure));
  }

  /** Backs the server up now; the returned function replaces it by that backup. */
  backup(): () => Promise<void> {
    const f = (n: string) => join(this.#dir, n);
    this.#run("passreachd", ["backup-key", "--out", f("key")], "");
    this.#run("passreachd", ["backup", "--data", this.#data(), "--key", f("key"), "--out", f("backup")], "");
    return async () => {
      await this.stop();
      renameSync(this.#data(), f("lost"));
      this.#run("passreachd", ["restore", "--from", f("backup"), "--key", f("key"), "--data", this.#data()], "");
      await this.start();
    };
  }
}

/** Opens the vault page on an unlocked vault; the World behind it, or undefined on the fake client. */
export async function unlockedVault(d: ExtDriver): Promise<World | undefined> {
  await d.open("vault.html");
  const state = await send(d, "app.state", {});
  if (!state.ok) throw new Error(`app.state: ${JSON.stringify(state.failure)}`);
  const { demo } = state.value as { demo: boolean };
  if (demo) {
    const r = await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
    if (!r.ok) throw new Error(JSON.stringify(r.failure));
    return undefined;
  }
  test.skip(!existsSync(join(BIN, "passreachd")) || !existsSync(join(BIN, "passreach")), `needs passreachd and passreach in ${BIN}`);
  const w = new World();
  try {
    await w.account(d);
  } catch (e) {
    await w.end();
    throw e;
  }
  await d.open("vault.html");
  return w;
}
