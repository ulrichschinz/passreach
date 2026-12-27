// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The submitted logins that wait for an answer (background/held.ts, ADR
// 0781): which ones replace each other, how many, how long, and the lock.

import { expect, test } from "@playwright/test";
import { HeldLogins } from "../../src/background/held";
import { CAPTURE_MS, HELD_MAX, HELD_PER_SITE } from "../../src/shared/limits";

const site = (host: string) => host.split(".").slice(-2).join(".");
const make = () => new HeldLogins(site, () => undefined);
const login = (origin: string, username: string | undefined, password: string, current?: string) => ({ origin, username, password, ...(current === undefined ? {} : { current }) });
const what = (h: HeldLogins) => h.all().map((x) => `${x.origin} ${x.username ?? "-"} ${x.password}`);

test("logins of two sites and of two accounts wait side by side, newest first", () => {
  const h = make();
  h.add(login("https://a.test", "mara", "1"));
  h.add(login("https://b.test", "mara", "2"));
  h.add(login("https://a.test", "jonas", "3"));
  expect(what(h)).toEqual(["https://a.test jonas 3", "https://b.test mara 2", "https://a.test mara 1"]);
  h.clear();
});

test("the same login typed again replaces the earlier one, only on its own origin", () => {
  const h = make();
  h.add(login("https://a.test", "mara", "wrong"));
  h.add(login("https://login.a.test", "mara", "right"));
  h.add(login("https://a.test", "mara", "right"));
  expect(what(h)).toEqual(["https://a.test mara right", "https://login.a.test mara right"]);
  // The password again without a user name: the name is kept.
  h.add(login("https://a.test", undefined, "right"));
  expect(what(h)[0]).toBe("https://a.test mara right");
  h.clear();
});

test("changed passwords of two accounts without a user name do not replace each other", () => {
  const h = make();
  h.add(login("https://a.test", undefined, "new1", "old1"));
  h.add(login("https://a.test", undefined, "new2", "old2"));
  expect(h.size).toBe(2);
  // Refused by the site and chosen again: the later one counts.
  h.add(login("https://a.test", undefined, "new3", "old2"));
  expect(what(h)).toEqual(["https://a.test - new3", "https://a.test - new1"]);
  h.clear();
});

test("limited in number: a page that submits by script pushes out only its own", () => {
  const h = make();
  h.add(login("https://bank.test", "mara", "keep"));
  for (let i = 0; i < 100; i++) h.add(login(`https://h${String(i)}.evil.test`, `u${String(i)}`, `p${String(i)}`));
  expect(h.size).toBe(1 + HELD_PER_SITE);
  expect(what(h)).toContain("https://bank.test mara keep");
  for (let i = 0; i < 100; i++) h.add(login(`https://x${String(i)}.test`, "u", "p"));
  expect(h.size).toBe(HELD_MAX);
  h.clear();
});

test("limited in time: each goes after five minutes, also when nobody looks", async () => {
  let expired = 0;
  const h = new HeldLogins(site, () => { expired += 1; });
  const now = Date.now();
  h.add(login("https://a.test", "mara", "1"), now - CAPTURE_MS + 60);
  h.add(login("https://b.test", "mara", "2"), now);
  expect(h.all(now + CAPTURE_MS)).toHaveLength(1);
  h.add(login("https://a.test", "mara", "1"), now - CAPTURE_MS + 60);
  await expect.poll(() => expired).toBe(1);
  expect(what(h)).toEqual(["https://b.test mara 2"]);
  h.clear();
});

test("a timer that fires before the clock is there tells nothing", async () => {
  let expired = 0;
  const h = new HeldLogins(site, () => { expired += 1; });
  const real = Date.now;
  const now = real();
  try {
    Date.now = () => now;
    h.add(login("https://a.test", "mara", "1"), now - CAPTURE_MS + 1);
    await new Promise((r) => setTimeout(r, 40));
    expect(expired).toBe(0);
  } finally {
    Date.now = real;
  }
  await expect.poll(() => expired).toBe(1);
  expect(h.size).toBe(0);
});

test("an answer takes one out; a failure brings it back, but not after a lock or a newer submission", () => {
  const h = make();
  h.add(login("https://a.test", "mara", "1"));
  const id = h.all()[0]?.id ?? "";
  const taken = h.take(id);
  expect(taken?.held.password).toBe("1");
  expect(h.take(id)).toBeUndefined();
  taken?.back();
  expect(what(h)).toEqual(["https://a.test mara 1"]);

  const again = h.take(id);
  h.add(login("https://a.test", "mara", "2"));
  again?.back();
  expect(what(h)).toEqual(["https://a.test mara 2"]);

  const last = h.take(h.all()[0]?.id ?? "");
  h.clear();
  last?.back();
  expect(h.size).toBe(0);
});

test("never for a host drops what waits of it", () => {
  const h = make();
  h.add(login("https://a.test", "mara", "1"));
  h.add(login("https://a.test:8443", "mara", "2"));
  h.add(login("https://login.a.test", "mara", "3"));
  h.dropHost("a.test");
  expect(what(h)).toEqual(["https://login.a.test mara 3"]);
  h.clear();
});

test("two accounts that share a password both wait, by user name or by current password", () => {
  const h = make();
  h.add(login("https://a.test", "mara", "same"));
  h.add(login("https://a.test", "jonas", "same"));
  expect(what(h)).toEqual(["https://a.test jonas same", "https://a.test mara same"]);
  // Again without a name: it is the latest one, and the other stays.
  h.add(login("https://a.test", undefined, "same"));
  expect(what(h)).toEqual(["https://a.test jonas same", "https://a.test mara same"]);
  h.clear();
  h.add(login("https://a.test", undefined, "new", "old1"));
  h.add(login("https://a.test", undefined, "new", "old2"));
  expect(h.all().map((x) => x.current)).toEqual(["old2", "old1"]);
  // The sign-in afterwards names the account; the current password stays with it.
  h.add(login("https://a.test", "mara", "new"));
  expect(h.all().map((x) => [x.username, x.current])).toEqual([["mara", "old2"], [undefined, "old1"]]);
  h.clear();
});

test("a lock or a newer submission during the comparison wins", async () => {
  const h = make();
  const first = () => {
    const [held] = h.all();
    if (held === undefined) throw new Error("nothing is held");
    return held;
  };
  h.add(login("https://a.test", "mara", "1"));
  expect(await h.judge(first(), () => { h.clear(); return Promise.resolve({ kind: "new" }); })).toBeUndefined();
  expect(h.size).toBe(0);

  h.add(login("https://a.test", "mara", "1"));
  const older = first();
  // "Already saved" is about the older one; the newer one is still to be asked about.
  expect(await h.judge(older, () => { h.add(login("https://a.test", "mara", "2")); return Promise.resolve({ kind: "already", id: "x" }); })).toBeUndefined();
  expect(older.verdict).toBeUndefined();
  expect(what(h)).toEqual(["https://a.test mara 2"]);

  expect(await h.judge(first(), () => Promise.resolve({ kind: "update", id: "x" }))).toEqual({ kind: "update", id: "x" });
  expect(first().verdict).toEqual({ kind: "update", itemId: "x" });
  await h.judge(first(), () => Promise.resolve({ kind: "already", id: "x" }));
  expect(h.size).toBe(0);
});
