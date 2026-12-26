// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Host permission patterns for the user's server (Tailscale: https://<machine>.<tailnet>.ts.net).

import { expect, test } from "@playwright/test";
import { linkOrigins, normaliseServerUrl, originPattern, serverOrigins } from "../../src/shared/origins";

test("https servers anywhere, plain http only on loopback", () => {
  expect(originPattern("https://box.tail1234.ts.net")).toBe("https://box.tail1234.ts.net/*");
  expect(originPattern(" https://box.tail1234.ts.net:8443/ ")).toBe("https://box.tail1234.ts.net/*");
  expect(originPattern("http://127.0.0.1:8787")).toBe("http://127.0.0.1/*");
  expect(originPattern("http://localhost:8787")).toBe("http://localhost/*");
  expect(originPattern("http://box.tail1234.ts.net")).toBeUndefined();
  expect(originPattern("http://100.64.0.1:8787")).toBeUndefined();
  expect(originPattern("box.ts.net")).toBeUndefined();
  expect(originPattern("ftp://127.0.0.1")).toBeUndefined();
});

test("the u= list of invite and kit links gives one pattern per server", () => {
  const invite = "passreach:invite?u=https%3A%2F%2Fbox.tail1234.ts.net,https%3A%2F%2Fstandby.home.test%3A8443&f=AAAA&t=BBBB";
  expect(linkOrigins(invite)).toEqual(["https://box.tail1234.ts.net/*", "https://standby.home.test/*"]);
  const kit = "passreach:kit?u=https%3A%2F%2Fbox.tail1234.ts.net&f=AAAA&a=CCCC&g=DDDD&k=EEEE";
  expect(linkOrigins(kit)).toEqual(["https://box.tail1234.ts.net/*"]);
  expect(linkOrigins("passreach:kit?u=http%3A%2F%2Fevil.example&f=A")).toEqual([]);
  expect(linkOrigins("passreach:kit?u=%E0%A4%A&f=A")).toEqual([]);
  expect(linkOrigins("https://box.tail1234.ts.net")).toEqual([]);
});

// "*" is a legal character of a host in a URL, and "every host" in a permission (ADR 0837).
const EVERYWHERE = ["https://*/", "https://*", "https://*.ts.net", "https://box.*", "https://a*b.test:8443", "https://%2A/", "https://\uFF0A/", "https://x@*/"];
/** What stands before the "@" looks like the server and is not. */
const USER_INFO = ["https://box.tail1234.ts.net@evil.test", "https://box.tail1234.ts.net:x@evil.test", "https://:x@evil.test", "http://x@localhost"];

test("no address asks for more than one server", () => {
  for (const url of [...EVERYWHERE, ...USER_INFO]) {
    expect(originPattern(url), url).toBeUndefined();
    expect(serverOrigins([url, "https://box.test"]), url).toEqual(["https://box.test/*"]);
    expect(normaliseServerUrl(url), url).toBeUndefined();
  }
});

// The way in of each link: sign-up (invite), pairing (pair), kit sign-in and recovery (kit).
for (const kind of ["invite", "pair", "kit"]) {
  test(`a ${kind} link asks for no more than its servers`, () => {
    for (const url of [...EVERYWHERE, ...USER_INFO]) {
      expect(linkOrigins(`passreach:${kind}?u=${encodeURIComponent(url)}&f=A`), url).toEqual([]);
      expect(linkOrigins(`passreach:${kind}?u=${encodeURIComponent(url)},https%3A%2F%2Fbox.test&f=A`), url).toEqual(["https://box.test/*"]);
    }
  });
}

test("other odd hosts are asked for as the browser reads them", () => {
  const read: Record<string, string | undefined> = {
    "https://": undefined,
    "https://:8443": undefined,
    "https:///box.test": "https://box.test/*", // no empty host: the browser skips the slash
    "https://box.test:8443": "https://box.test/*", // a permission knows no port
    "https://box.test./": "https://box.test./*", // its own host for the browser
    "https://BOX.test": "https://box.test/*",
    "https://b\u00fccher.test": "https://xn--bcher-kva.test/*",
    "https://xn--bcher-kva.test": "https://xn--bcher-kva.test/*",
    "https://[2001:DB8::1]:8443": "https://[2001:db8::1]/*",
    "https://[::1": undefined,
    "https://1": "https://0.0.0.1/*",
    "https://box test": undefined,
    "http://localhost.": undefined,
  };
  for (const [url, pattern] of Object.entries(read)) expect(originPattern(url), url).toBe(pattern);
});
