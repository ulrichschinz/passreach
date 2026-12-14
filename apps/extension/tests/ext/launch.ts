// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Firefox's remote debugging protocol (the one about:debugging and
// `web-ext run` use), for the one thing Marionette cannot do: terminate the
// add-on's event page, as about:debugging's "Terminate background script"
// does, to measure a popup that wakes a stopped background (ADR 0604).

import { connect, type Socket } from "node:net";

const GECKO_ID = "passreach@passreach";

// --- Firefox remote debugging protocol (length-prefixed JSON packets) ---------

class Rdp {
  #buffer = Buffer.alloc(0);
  #waiters: ((packet: Record<string, unknown>) => void)[] = [];
  #queue: Record<string, unknown>[] = [];
  constructor(private readonly socket: Socket) {
    socket.on("data", (chunk: Buffer) => {
      this.#buffer = Buffer.concat([this.#buffer, chunk]);
      for (;;) {
        const colon = this.#buffer.indexOf(0x3a);
        if (colon < 0) return;
        const length = Number(this.#buffer.subarray(0, colon).toString("ascii"));
        if (this.#buffer.length < colon + 1 + length) return;
        const packet = JSON.parse(this.#buffer.subarray(colon + 1, colon + 1 + length).toString("utf8")) as Record<string, unknown>;
        this.#buffer = this.#buffer.subarray(colon + 1 + length);
        const waiter = this.#waiters.shift();
        if (waiter === undefined) this.#queue.push(packet);
        else waiter(packet);
      }
    });
  }
  next(): Promise<Record<string, unknown>> {
    const queued = this.#queue.shift();
    if (queued !== undefined) return Promise.resolve(queued);
    return new Promise((ok) => this.#waiters.push(ok));
  }
  async request(packet: Record<string, unknown>): Promise<Record<string, unknown>> {
    const body = Buffer.from(JSON.stringify(packet), "utf8");
    this.socket.write(`${String(body.length)}:`);
    this.socket.write(body);
    for (;;) {
      const reply = await this.next();
      if (reply["from"] === packet["to"]) return reply;
    }
  }
}

async function connectRdp(port: number): Promise<{ rdp: Rdp; socket: Socket }> {
  // The debugger server starts with the browser; retry until it listens.
  for (let attempt = 0; ; attempt++) {
    try {
      const socket = await new Promise<Socket>((ok, fail) => {
        const s = connect(port, "127.0.0.1", () => {
          ok(s);
        });
        s.once("error", fail);
      });
      const rdp = new Rdp(socket);
      await rdp.next(); // the root actor's greeting
      return { rdp, socket };
    } catch (e) {
      if (attempt > 50) throw e;
      await new Promise((ok) => setImmediate(ok));
      await new Promise((ok) => setTimeout(ok, attempt * 20));
    }
  }
}

/** Firefox only: terminates the event page as about:debugging's button does. */
export async function terminateFirefoxBackground(port: number): Promise<void> {
  const { rdp, socket } = await connectRdp(port);
  try {
    const root = await rdp.request({ to: "root", type: "listAddons" });
    const list = (root["addons"] ?? []) as { id: string; actor: string }[];
    const addon = list.find((a) => a.id === GECKO_ID);
    if (addon === undefined) throw new Error("add-on not found");
    const reply = await rdp.request({ to: addon.actor, type: "terminateBackgroundScript" });
    if (reply["error"] !== undefined) throw new Error(`terminateBackgroundScript: ${JSON.stringify(reply)}`);
  } finally {
    socket.destroy();
  }
}
