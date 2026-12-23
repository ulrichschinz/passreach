// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// A minimal client of Firefox's Marionette protocol (length-prefixed JSON
// over TCP, WebDriver commands), enough to install the add-on temporarily,
// switch tabs, run scripts, press keys, size the window and take
// screenshots (ADR 0604). Playwright's Firefox (Juggler) loses a tab as
// soon as it loads a moz-extension:// page, so the extension tests drive
// Firefox through Marionette instead; the browser binary is Playwright's.

import { connect, type Socket } from "node:net";

type Packet = unknown[];

export class Marionette {
  #socket: Socket;
  #buffer = Buffer.alloc(0);
  #waiters: ((p: Packet | Record<string, unknown>) => void)[] = [];
  #queue: (Packet | Record<string, unknown>)[] = [];
  #id = 0;

  private constructor(socket: Socket) {
    this.#socket = socket;
    socket.on("data", (chunk: Buffer) => {
      this.#buffer = Buffer.concat([this.#buffer, chunk]);
      for (;;) {
        const colon = this.#buffer.indexOf(0x3a);
        if (colon < 0) return;
        const length = Number(this.#buffer.subarray(0, colon).toString("ascii"));
        if (this.#buffer.length < colon + 1 + length) return;
        const packet = JSON.parse(this.#buffer.subarray(colon + 1, colon + 1 + length).toString("utf8")) as Packet | Record<string, unknown>;
        this.#buffer = this.#buffer.subarray(colon + 1 + length);
        const waiter = this.#waiters.shift();
        if (waiter === undefined) this.#queue.push(packet);
        else waiter(packet);
      }
    });
  }

  /**
   * Connects (retrying while Firefox starts) and opens a WebDriver session.
   * Insecure certificates are accepted: the passkey tests serve an https
   * demo site from this machine with a certificate made for the run.
   * Marionette takes the capabilities flat, not in WebDriver's alwaysMatch.
   */
  static async connect(port: number, deadline: number): Promise<Marionette> {
    for (;;) {
      try {
        const socket = await new Promise<Socket>((ok, fail) => {
          const s = connect(port, "127.0.0.1", () => {
            ok(s);
          });
          s.once("error", fail);
        });
        const m = new Marionette(socket);
        await m.#next(); // greeting: { applicationType, marionetteProtocol }
        await m.command("WebDriver:NewSession", { pageLoadStrategy: "normal", acceptInsecureCerts: true });
        return m;
      } catch (e) {
        if (Date.now() > deadline) throw e;
        await new Promise((ok) => setTimeout(ok, 100));
      }
    }
  }

  #next(): Promise<Packet | Record<string, unknown>> {
    const queued = this.#queue.shift();
    if (queued !== undefined) return Promise.resolve(queued);
    return new Promise((ok) => this.#waiters.push(ok));
  }

  /** Sends one command; resolves with its result or rejects with Firefox's error. */
  async command(name: string, params: Record<string, unknown> = {}): Promise<unknown> {
    this.#id += 1;
    const id = this.#id;
    const body = Buffer.from(JSON.stringify([0, id, name, params]), "utf8");
    this.#socket.write(`${String(body.length)}:`);
    this.#socket.write(body);
    for (;;) {
      const reply = await this.#next();
      if (!Array.isArray(reply) || reply[1] !== id) continue;
      const error = reply[2] as { error: string; message: string } | null;
      if (error !== null) throw new Error(`${name}: ${error.error}: ${error.message}`);
      const result = reply[3] as { value?: unknown } | null;
      return result !== null && typeof result === "object" && "value" in result ? result.value : result;
    }
  }

  /** Runs an async function body in the current tab; `done(value)` is the last argument. */
  async run<T>(body: string, args: unknown[] = []): Promise<T> {
    return (await this.command("WebDriver:ExecuteAsyncScript", { script: body, args, scriptTimeout: 30000 })) as T;
  }

  /**
   * Accepts the throw-away certificates of the test's own loopback sites
   * (sites.ts); this browser and its profile exist only for one test. The
   * capability `acceptInsecureCerts` has no effect in Playwright's Firefox.
   */
  async acceptTestCertificates(): Promise<void> {
    await this.command("Marionette:SetContext", { value: "chrome" });
    await this.run("Cc['@mozilla.org/security/certoverride;1'].getService(Ci.nsICertOverrideService).setDisableAllSecurityChecksAndLetAttackersInterceptMyData(true); arguments[arguments.length - 1](null);");
    await this.command("Marionette:SetContext", { value: "content" });
  }

  close(): void {
    this.#socket.destroy();
  }
}
