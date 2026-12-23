// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Web sites of the test itself, over https, in both browsers: a loopback
// server with a throw-away certificate; the browser resolves the names to
// 127.0.0.1 (driver.ts, `sites`). Every site shares the server's port, so
// items are saved with it. The web tab is opened and read through the
// extension's own API, as Marionette and Playwright drive only one tab.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect } from "@playwright/test";
import { send, type ExtDriver } from "./driver";

export interface SitePage {
  body: string;
  headers?: Record<string, string>;
}

/** What each `host/path` answers; `host` alone stands for all its paths. */
export type Pages = Record<string, SitePage>;

export interface Sites {
  port: number;
  /** `https://<host>:<port>` */
  origin(host: string): string;
  close(): void;
}

export async function serve(pages: Pages, tls = true): Promise<Sites> {
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const host = (req.headers.host ?? "").replace(/:\d+$/, "");
    const page = pages[`${host}${(req.url ?? "/").replace(/\?.*$/, "")}`] ?? pages[host];
    res.writeHead(page === undefined ? 404 : 200, { "content-type": "text/html; charset=utf-8", ...page?.headers });
    res.end(page?.body ?? "");
  };
  let server;
  if (tls) {
    const dir = mkdtempSync(join(tmpdir(), "pr-sites-"));
    try {
      const key = join(dir, "key.pem");
      const cert = join(dir, "cert.pem");
      execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=test", "-addext", `subjectAltName=${Object.keys(pages).map((p) => `DNS:${p.replace(/\/.*$/, "")}`).join(",")}`, "-keyout", key, "-out", cert], { stdio: "ignore" });
      server = createTlsServer({ key: readFileSync(key), cert: readFileSync(cert) }, handler);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  } else server = createServer(handler);
  const s = server;
  await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok));
  const port = (s.address() as AddressInfo).port;
  return { port, origin: (host) => `${tls ? "https" : "http"}://${host}:${String(port)}`, close: () => { s.closeAllConnections(); s.close(); } };
}

interface Api {
  tabs: { create(p: unknown): Promise<{ id: number }>; update(id: number, p: unknown): Promise<unknown>; get(id: number): Promise<{ status?: string; url?: string }> };
  scripting: { executeScript(p: unknown): Promise<{ result?: unknown }[]> };
}

/** Opens `url` in a new active tab (or in `tab`) and waits until it is loaded; returns the tab. */
export async function openTab(d: ExtDriver, url: string, tab?: number): Promise<number> {
  return d.evaluate(
    async ({ url, tab }) => {
      const g = globalThis as unknown as { browser?: Api; chrome?: Api };
      const api = (g.browser ?? g.chrome) as Api;
      const id = tab ?? (await api.tabs.create({ url, active: true })).id;
      if (tab !== undefined) await api.tabs.update(tab, { url, active: true });
      // Firefox reports the initial about:blank as "complete" first: wait for the page itself.
      for (let i = 0; i < 300; i++) {
        const now = await api.tabs.get(id);
        if (now.status === "complete" && now.url === url) return id;
        await new Promise((ok) => setTimeout(ok, 50));
      }
      throw new Error(`not loaded: ${url}`);
    },
    { url, tab },
  );
}

/** The value of `selector` in the top frame of `tab`, or in every frame that has it. */
export async function valuesIn(d: ExtDriver, tab: number, selector: string): Promise<string[]> {
  return d.evaluate(
    async ({ tab, selector }) => {
      const g = globalThis as unknown as { browser?: Api; chrome?: Api };
      const api = (g.browser ?? g.chrome) as Api;
      const all = await api.scripting.executeScript({ target: { tabId: tab, allFrames: true }, func: (s: string) => document.querySelector<HTMLInputElement>(s)?.value ?? null, args: [selector] });
      return all.map((r) => r.result).filter((v): v is string => typeof v === "string");
    },
    { tab, selector },
  );
}

export const LOGIN = `<!doctype html><title>Login</title><form action="/s"><label>E-Mail <input id="u" name="email" type="email"></label><label>Passwort <input id="p" name="pw" type="password"></label><button>Anmelden</button></form>`;

export const STORED = "SECRET-stored-1";

/** A login in the unlocked vault. */
export async function addLogin(d: ExtDriver, name: string, uri: string, matchMode = "host"): Promise<string> {
  const field = (kind: string, label: string, value: string, sensitive: boolean) => ({ fieldId: undefined, kind, label, section: undefined, sensitive, value: { kind: "set", value } });
  const r = await send(d, "vault.create", {
    draft: { template: "login", name, fields: [field("username", "Username", "mara", false), field("password", "Password", STORED, true)], uris: [{ uri, matchMode }], tags: [], notes: "", favorite: false, reprompt: false, sigilOverride: undefined },
  });
  expect(r.ok, JSON.stringify(r)).toBe(true);
  return (r.value as { item: { summary: { id: string } } }).item.summary.id;
}
