// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Unit tests of the message channel (ADR 0601): sender classification,
// the allow-table and the parameter checks, and the router that combines
// them. No browser: the rules are pure functions.

import { expect, test } from "@playwright/test";
import { classify, originOf, type Self } from "../../src/background/senders";
import { createRouter } from "../../src/background/router";
import type { Handlers } from "../../src/background/handlers";
import { API, PROTOCOL_VERSION, allowed, isKind, parseRequest, type Kind, type SenderKind } from "../../src/shared/protocol";

const CHROME: Self = { id: "abcdefghijklmnopabcdefghijklmnop", origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop" };
const FIREFOX: Self = { id: "passreach@passreach", origin: "moz-extension://5e3a1c2b-0d4f-4b6e-9a7c-2f1e8d3c4b5a" };

test.describe("originOf", () => {
  test("gives scheme://host[:port] for web and extension URLs", () => {
    expect(originOf("https://login.example.com/a?b#c")).toBe("https://login.example.com");
    expect(originOf("http://127.0.0.1:8443/")).toBe("http://127.0.0.1:8443");
    expect(originOf(`${CHROME.origin}/popup.html`)).toBe(CHROME.origin);
    expect(originOf(`${FIREFOX.origin}/vault.html?in=panel`)).toBe(FIREFOX.origin);
  });

  test("refuses opaque, local and credential-bearing URLs", () => {
    for (const url of ["about:blank", "data:text/html,x", "blob:https://a.test/1", "file:///etc/passwd", "javascript:alert(1)", "https://user:pw@a.test/", "not a url"]) {
      expect(originOf(url), url).toBeUndefined();
    }
  });
});

test.describe("classify", () => {
  for (const [name, self] of [["Chromium", CHROME], ["Firefox", FIREFOX]] as const) {
    test(`${name}: the three pages, in a view or at the top of a tab`, () => {
      expect(classify({ id: self.id, url: `${self.origin}/popup.html` }, self)).toEqual({ ok: true, sender: { kind: "popup", inTab: false } });
      expect(classify({ id: self.id, url: `${self.origin}/vault.html?in=panel`, frameId: 0 }, self)).toEqual({ ok: true, sender: { kind: "vault", inTab: false } });
      expect(classify({ id: self.id, url: `${self.origin}/vault.html#devices`, frameId: 0, tab: { id: 3 } }, self)).toEqual({ ok: true, sender: { kind: "vault", inTab: true } });
      expect(classify({ id: self.id, url: `${self.origin}/setup.html`, frameId: 0, tab: { id: 4 } }, self)).toEqual({ ok: true, sender: { kind: "setup", inTab: true } });
    });

    test(`${name}: another extension is refused`, () => {
      expect(classify({ id: "other@extension", url: `${self.origin}/popup.html` }, self)).toEqual({ ok: false, refusal: "foreign-extension" });
      expect(classify({ url: `${self.origin}/popup.html` }, self)).toEqual({ ok: false, refusal: "foreign-extension" });
    });

    test(`${name}: a page of ours inside a frame is refused`, () => {
      expect(classify({ id: self.id, url: `${self.origin}/vault.html`, frameId: 7, tab: { id: 3 } }, self)).toEqual({ ok: false, refusal: "framed-page" });
      expect(classify({ id: self.id, url: `${self.origin}/popup.html`, frameId: 2 }, self)).toEqual({ ok: false, refusal: "framed-page" });
    });

    test(`${name}: other files of the package are no pages`, () => {
      for (const path of ["/patterns.html", "/background.js", "/__proto__", "/toString", "/popup.html/x", "/Popup.html"]) {
        expect(classify({ id: self.id, url: `${self.origin}${path}` }, self), path).toEqual({ ok: false, refusal: "unknown-page" });
      }
    });

    test(`${name}: a web frame with tab and frame id is a content script`, () => {
      expect(classify({ id: self.id, url: "https://login.example.com/signin", frameId: 0, tab: { id: 9 } }, self)).toEqual({
        ok: true,
        sender: { kind: "content", tabId: 9, frameId: 0, origin: "https://login.example.com" },
      });
      expect(classify({ id: self.id, url: "https://sso.example.net/x", frameId: 12, tab: { id: 9 } }, self)).toEqual({
        ok: true,
        sender: { kind: "content", tabId: 9, frameId: 12, origin: "https://sso.example.net" },
      });
    });

    test(`${name}: a content script without tab or frame id, or in an opaque frame, is refused`, () => {
      expect(classify({ id: self.id, url: "https://a.test/", tab: { id: 9 } }, self)).toEqual({ ok: false, refusal: "no-tab" });
      expect(classify({ id: self.id, url: "https://a.test/", frameId: 0 }, self)).toEqual({ ok: false, refusal: "no-tab" });
      expect(classify({ id: self.id, url: "about:blank", frameId: 3, tab: { id: 9 } }, self)).toEqual({ ok: false, refusal: "not-a-web-page" });
      expect(classify({ id: self.id, url: "data:text/html,<form>", frameId: 3, tab: { id: 9 } }, self)).toEqual({ ok: false, refusal: "not-a-web-page" });
    });
  }

  test("sender.origin, where reported, must agree with sender.url", () => {
    expect(classify({ id: CHROME.id, url: "https://a.test/", origin: "https://evil.test", frameId: 0, tab: { id: 1 } }, CHROME)).toEqual({ ok: false, refusal: "origin-mismatch" });
    expect(classify({ id: CHROME.id, url: `${CHROME.origin}/popup.html`, origin: "https://evil.test" }, CHROME)).toEqual({ ok: false, refusal: "origin-mismatch" });
    expect(classify({ id: CHROME.id, url: `${CHROME.origin}/popup.html`, origin: CHROME.origin }, CHROME)).toEqual({ ok: true, sender: { kind: "popup", inTab: false } });
  });

  test("a web page cannot pose as an extension page through its path", () => {
    expect(classify({ id: CHROME.id, url: "https://evil.test/popup.html", frameId: 0, tab: { id: 1 } }, CHROME)).toEqual({
      ok: true,
      sender: { kind: "content", tabId: 1, frameId: 0, origin: "https://evil.test" },
    });
  });
});

test.describe("allow-table", () => {
  const kinds = Object.keys(API) as Kind[];

  test("content scripts may send only the capture report (E-06) and the passkey bridge (E-09)", () => {
    expect(kinds.filter((k) => allowed("content", k))).toEqual(["save.capture", "passkey.request", "passkey.abort"]);
  });

  test("demo switches only from the vault page", () => {
    for (const k of kinds.filter((x) => x.startsWith("demo."))) {
      expect((["popup", "setup", "content"] as SenderKind[]).filter((s) => allowed(s, k)), k).toEqual([]);
      expect(allowed("vault", k), k).toBe(true);
    }
  });

  test("setup requests only from the setup page; the setup page reaches nothing of the vault", () => {
    for (const k of kinds) {
      if (k.startsWith("setup.")) expect(API[k].from, k).toEqual(["setup"]);
      // Shared with the vault's settings: mode, server address and sign-in (E-01 sprint), recovery sign-in (R-01).
      // Every page reports the user's activity (ADR 0712).
      else if (!["activity", "app.state", "mode.set", "server.get", "server.set", "account.login", "recovery.login"].includes(k)) expect(allowed("setup", k), k).toBe(false);
    }
  });

  test("key rotation (R-02) only from the vault page, the start with the master password", () => {
    for (const k of ["account.rotate", "account.confirmRotationKit", "devices.rotation"] as Kind[]) {
      expect(API[k].from, k).toEqual(["vault"]);
    }
    const req = (kind: string, params: unknown) => ({ v: PROTOCOL_VERSION, kind, params });
    expect(parseRequest(req("account.rotate", { stay: { headSeq: 4, remaining: ["a", "b"] }, password: "pw" }))).toMatchObject({ kind: "account.rotate", params: { stay: { headSeq: 4, remaining: ["a", "b"] }, password: "pw" } });
    expect(parseRequest(req("account.rotate", {}))).toBeUndefined();
    expect(parseRequest(req("account.rotate", { password: "pw" }))).toBeUndefined();
    expect(parseRequest(req("account.rotate", { stay: { headSeq: 4, remaining: [] }, password: "pw", extra: 1 }))).toBeUndefined();
    expect(parseRequest(req("account.confirmRotationKit", {}))).toMatchObject({ kind: "account.confirmRotationKit" });
  });

  test("a revocation names every device that stays (SCR-15)", () => {
    for (const k of ["devices.stayPreview", "devices.revoke"] as Kind[]) expect(API[k].from, k).toEqual(["vault"]);
    const req = (kind: string, params: unknown) => ({ v: PROTOCOL_VERSION, kind, params });
    expect(parseRequest(req("devices.stayPreview", { removing: null }))?.params).toEqual({ removing: null });
    expect(parseRequest(req("devices.stayPreview", { removing: "a" }))?.params).toEqual({ removing: "a" });
    for (const params of [{}, { removing: "" }, { removing: 1 }]) expect(parseRequest(req("devices.stayPreview", params))).toBeUndefined();
    const revoke = (stay: unknown) => parseRequest(req("devices.revoke", { id: "a", wasUnlocked: "unsure", stay, password: "p" }));
    expect(revoke({ headSeq: 0, remaining: ["b"] })?.params).toEqual({ id: "a", wasUnlocked: "unsure", stay: { headSeq: 0, remaining: ["b"] }, password: "p" });
    for (const stay of [
      undefined,
      null,
      ["b"],
      { remaining: ["b"] },
      { headSeq: -1, remaining: ["b"] },
      { headSeq: 1.5, remaining: ["b"] },
      { headSeq: "1", remaining: ["b"] },
      { headSeq: 1, remaining: "b" },
      { headSeq: 1, remaining: ["b", ""] },
      { headSeq: 1, remaining: ["b", 2] },
      { headSeq: 1, remaining: Array.from({ length: 65 }, () => "b") },
      { headSeq: 1, remaining: ["b"], all: true },
    ]) {
      expect(revoke(stay), JSON.stringify(stay)).toBeUndefined();
    }
  });

  test("the end of the restore phase carries what the user saw (SCR-20)", () => {
    for (const k of ["restored.look", "restored.finish", "restored.bringOver"] as Kind[]) expect(API[k].from, k).toEqual(["vault"]);
    const finish = (params: unknown) => parseRequest({ v: PROTOCOL_VERSION, kind: "restored.finish", params });
    expect(finish({ headSeq: 3, lost: [] })?.params).toEqual({ headSeq: 3, lost: [] });
    expect(finish({ headSeq: 3, lost: ["b"] })?.params).toEqual({ headSeq: 3, lost: ["b"] });
    for (const params of [{}, { headSeq: 3 }, { lost: [] }, { headSeq: -1, lost: [] }, { headSeq: 3, lost: [""] }, { headSeq: 3, lost: "b" }, { headSeq: 3, lost: [], yes: true }]) {
      expect(finish(params), JSON.stringify(params)).toBeUndefined();
    }
  });

  test("every request names at least one sender kind", () => {
    for (const k of kinds) expect(API[k].from.length, k).toBeGreaterThan(0);
  });

  test("isKind only knows own keys", () => {
    expect(isKind("app.state")).toBe(true);
    for (const k of ["toString", "__proto__", "constructor", "hasOwnProperty", "", "APP.STATE"]) expect(isKind(k), k).toBe(false);
  });
});

test.describe("parseRequest", () => {
  const req = (kind: string, params: unknown, extra: Record<string, unknown> = {}) => ({ v: PROTOCOL_VERSION, kind, params, ...extra });

  test("accepts exactly the expected parameters", () => {
    expect(parseRequest(req("app.state", {}))).toEqual({ v: 1, kind: "app.state", params: {} });
    expect(parseRequest(req("lock.password", { password: "x" }))).toEqual({ v: 1, kind: "lock.password", params: { password: "x" } });
    expect(parseRequest(req("vault.favorite", { id: "abc", favorite: true }))?.params).toEqual({ id: "abc", favorite: true });
    expect(parseRequest(req("demo.page", { url: null }))?.params).toEqual({ url: null });
  });

  test("refuses wrong envelopes", () => {
    for (const m of [null, "app.state", [], { kind: "app.state", params: {} }, req("app.state", {}, { extra: 1 }), { v: 2, kind: "app.state", params: {} }, req("app.state", []), req("app.state", null), req("nope", {})]) {
      expect(parseRequest(m), JSON.stringify(m)).toBeUndefined();
    }
  });

  test("refuses missing, extra and mistyped parameters", () => {
    for (const [kind, params] of [
      ["app.state", { x: 1 }],
      ["lock.password", {}],
      ["lock.password", { password: 5 }],
      ["lock.password", { password: "a", pin: "b" }],
      ["lock.password", { password: "x".repeat(5000) }],
      ["vault.get", { id: "" }],
      ["vault.get", { id: ["a"] }],
      ["vault.favorite", { id: "a", favorite: "yes" }],
      ["devices.revoke", { id: "a", wasUnlocked: "maybe", stay: { headSeq: 1, remaining: ["b"] }, password: "p" }],
      ["devices.rename", { name: "  " }],
      ["devices.rename", { name: "x".repeat(65) }],
      ["devices.rename", { name: "ä".repeat(33) }],
      ["devices.rename", { name: "a\nb" }],
      ["devices.rename", { name: "a\u001b[2K" }],
      ["devices.rename", { name: "a\u202eb" }],
      ["devices.rename", { name: "x", id: "a" }],
      ["demo.reset", { scenario: "unlocked", extraItems: -1 }],
      ["demo.reset", { scenario: "unlocked", extraItems: 1.5 }],
      ["demo.reset", { scenario: "admin", extraItems: 0 }],
      ["vault.list", { filter: "all" }],
      ["vault.list", { filter: null }],
      ["vault.list", { filter: [] }],
    ] as const) {
      expect(parseRequest(req(kind, params)), `${kind} ${JSON.stringify(params)}`).toBeUndefined();
    }
  });

  test("refuses objects with another prototype", () => {
    class Params {
      password = "x";
    }
    expect(parseRequest(req("lock.password", new Params()))).toBeUndefined();
  });
});

test.describe("router", () => {
  const calls: string[] = [];
  const handlers = new Proxy({} as Handlers, {
    get: (_t, kind: string) => async (params: unknown) => {
      await Promise.resolve();
      calls.push(kind);
      if (kind === "lock.password") {
        const error = Object.assign(new Error("Wrong password"), {
          name: "PassReachError",
          errorCode: "WrongPassword",
          error: { kind: "wrongPassword", attempts: 1 },
          userMessage: { id: "lock-wrong", args: [] },
        });
        throw error;
      }
      if (kind === "vault.get") throw new Error("boom with a secret in it");
      return { echo: params };
    },
  });
  const route = createRouter(handlers, CHROME);
  const popup = { id: CHROME.id, url: `${CHROME.origin}/popup.html` };
  const content = { id: CHROME.id, url: "https://evil.test/", frameId: 0, tab: { id: 2 } };

  test.beforeEach(() => {
    calls.length = 0;
  });

  test("runs an allowed request", async () => {
    expect(await route({ v: 1, kind: "app.state", params: {} }, popup)).toEqual({ ok: true, value: { echo: {} } });
    expect(calls).toEqual(["app.state"]);
  });

  test("refuses a request the sender kind may not send, without looking at its parameters", async () => {
    expect(await route({ v: 1, kind: "demo.reset", params: { scenario: "unlocked", extraItems: 0 } }, popup)).toEqual({ ok: false, failure: { code: "forbidden" } });
    expect(await route({ v: 1, kind: "demo.reset", params: "garbage" }, popup)).toEqual({ ok: false, failure: { code: "forbidden" } });
    expect(calls).toEqual([]);
  });

  test("a content script gets the same answer for every request, existing or not", async () => {
    for (const kind of ["app.state", "vault.reveal", "lock.password", "no.such", "toString"]) {
      expect(await route({ v: 1, kind, params: {} }, content), kind).toEqual({ ok: false, failure: { code: "forbidden" } });
    }
    expect(calls).toEqual([]);
  });

  test("an unknown sender is refused before anything else", async () => {
    expect(await route({ v: 1, kind: "app.state", params: {} }, { id: "other", url: popup.url })).toEqual({ ok: false, failure: { code: "forbidden" } });
    expect(calls).toEqual([]);
  });

  test("bad parameters of an allowed request are invalid", async () => {
    expect(await route({ v: 1, kind: "lock.password", params: {} }, popup)).toEqual({ ok: false, failure: { code: "invalid" } });
    expect(calls).toEqual([]);
  });

  test("client errors keep code, data and I-01 message; other errors say only internal", async () => {
    expect(await route({ v: 1, kind: "lock.password", params: { password: "x" } }, popup)).toEqual({
      ok: false,
      failure: { code: "WrongPassword", error: { kind: "wrongPassword", attempts: 1 }, message: { id: "lock-wrong", args: [] } },
    });
    expect(await route({ v: 1, kind: "vault.get", params: { id: "a" } }, popup)).toEqual({ ok: false, failure: { code: "internal" } });
  });
});

test.describe("transfer (f-export)", () => {
  test("import and export only from the vault page, with checked parameters", () => {
    expect(allowed("vault", "transfer.import")).toBe(true);
    expect(allowed("popup", "transfer.import")).toBe(false);
    expect(allowed("vault", "transfer.export")).toBe(true);
    expect(allowed("popup", "transfer.export")).toBe(false);
    const ok = { v: PROTOCOL_VERSION, kind: "transfer.import", params: { kind: "passreach", data: "UFJYMQ==", password: "" } };
    expect(parseRequest(ok)?.params).toEqual(ok.params);
    expect(parseRequest({ ...ok, params: { ...ok.params, kind: "lastpass" } })).toBeUndefined();
    expect(parseRequest({ ...ok, params: { ...ok.params, data: 7 } })).toBeUndefined();
    const out = { v: PROTOCOL_VERSION, kind: "transfer.export", params: { master: "my master", password: "long enough" } };
    expect(parseRequest(out)?.params).toEqual(out.params);
    // Without the master password there is no export.
    expect(parseRequest({ ...out, params: { password: "long enough" } })).toBeUndefined();
  });
});

test.describe("attachment requests (C-12)", () => {
  const req = (kind: string, params: unknown) => ({ v: PROTOCOL_VERSION, kind, params });
  const att = "0123456789abcdef0123456789abcdef";

  test("take an item id, a name and base64 content, or an attachment id", () => {
    expect(parseRequest(req("vault.addAttachment", { id: "abc", name: "scan.pdf", data: "aGk=" }))?.params).toEqual({ id: "abc", name: "scan.pdf", data: "aGk=" });
    expect(parseRequest(req("vault.attachment", { id: "abc", attachment: att }))?.params).toEqual({ id: "abc", attachment: att });
    expect(parseRequest(req("vault.removeAttachment", { id: "abc", attachment: att }))?.params).toEqual({ id: "abc", attachment: att });
  });

  test("refuse empty names, malformed attachment ids and senders other than the vault page", () => {
    expect(parseRequest(req("vault.addAttachment", { id: "abc", name: " ", data: "aGk=" }))).toBeUndefined();
    expect(parseRequest(req("vault.attachment", { id: "abc", attachment: "XYZ" }))).toBeUndefined();
    expect(parseRequest(req("vault.attachment", { id: "abc", attachment: att.toUpperCase() }))).toBeUndefined();
    for (const k of ["vault.addAttachment", "vault.attachment", "vault.removeAttachment"] as const) {
      expect(API[k].from, k).toEqual(["vault"]);
    }
  });
});
