// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Host permission patterns for the user's server (Tailscale: https://<machine>.<tailnet>.ts.net).

import { expect, test } from "@playwright/test";
import { linkOrigins, originPattern } from "../../src/shared/origins";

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
