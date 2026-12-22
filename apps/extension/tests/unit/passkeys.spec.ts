// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The passkey bridge (E-09): client data bytes, attestation object, COSE
// to SPKI, the rpId rule, and the message checks of passkey.request.

import { createHash } from "node:crypto";
import { expect, test } from "@playwright/test";
import { attestationNone, b64u, clientDataJson, coseAlg, coseToSpki, rpIdAllowed, unb64u } from "../../src/passkeys/codec";
import { agreed, replacedIn } from "../../src/passkeys/replace";
import { allowed, parseRequest } from "../../src/shared/protocol";

// A toy registrable-domain function standing in for the PSL in the WASM core.
const SUFFIXES = new Set(["com", "test", "co.uk", "github.io"]);
function registrable(host: string): string | undefined {
  const labels = host.split(".");
  for (let i = 0; i < labels.length; i++) {
    const rest = labels.slice(i + 1).join(".");
    if (SUFFIXES.has(rest)) return labels.slice(i).join(".");
  }
  return undefined;
}

test("base64url round trip without padding", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  expect(b64u(bytes)).toBe("AAEC-vv8_f7_");
  expect(unb64u("AAEC-vv8_f7_")).toEqual(bytes);
  expect(unb64u("a")).toBeUndefined();
  expect(unb64u("a+b/")).toBeUndefined();
});

test("client data JSON is the serialisation the client signs", () => {
  const cdj = clientDataJson(true, new Uint8Array([1, 2, 3]), "https://login.example.com");
  expect(new TextDecoder().decode(cdj)).toBe('{"type":"webauthn.create","challenge":"AQID","origin":"https://login.example.com","crossOrigin":false}');
  const get = clientDataJson(false, new Uint8Array([255]), "https://a.test:8443");
  expect(new TextDecoder().decode(get)).toBe('{"type":"webauthn.get","challenge":"_w","origin":"https://a.test:8443","crossOrigin":false}');
  expect(clientDataJson(true, new Uint8Array([1]), 'https://x.test","a":"')).toBeUndefined();
});

test("attestation object: fmt none with the authenticator data", () => {
  const auth = new Uint8Array(37).fill(7);
  const att = attestationNone(auth);
  // a3 63 "fmt" 64 "none" 67 "attStmt" a0 68 "authData" 58 25 …
  expect(Array.from(att.slice(0, 2))).toEqual([0xa3, 0x63]);
  expect(Array.from(att.slice(att.length - 39, att.length - 37))).toEqual([0x58, 37]);
  expect(att.slice(att.length - 37)).toEqual(auth);
});

test("COSE ES256 key to SPKI DER", () => {
  const x = new Uint8Array(32).fill(1);
  const y = new Uint8Array(32).fill(2);
  // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
  const cose = Uint8Array.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20, ...x, 0x22, 0x58, 0x20, ...y]);
  expect(coseAlg(cose)).toBe(-7);
  const spki = coseToSpki(cose);
  expect(spki?.length).toBe(91);
  expect(spki?.[0]).toBe(0x30);
  expect(spki?.slice(27, 59)).toEqual(x);
  expect(createHash("sha256").update(spki ?? new Uint8Array()).digest("hex")).toHaveLength(64);
  expect(coseToSpki(new Uint8Array([0xa0]))).toBeUndefined();
});

test("rpId: https only, own host or a parent, never a public suffix", () => {
  expect(rpIdAllowed("https://login.example.com", "login.example.com", registrable)).toBe(true);
  expect(rpIdAllowed("https://login.example.com", "example.com", registrable)).toBe(true);
  expect(rpIdAllowed("https://login.example.com", "com", registrable)).toBe(false);
  expect(rpIdAllowed("https://user.github.io", "github.io", registrable)).toBe(false);
  expect(rpIdAllowed("https://shop.example.co.uk", "co.uk", registrable)).toBe(false);
  expect(rpIdAllowed("https://shop.example.co.uk", "example.co.uk", registrable)).toBe(true);
  expect(rpIdAllowed("https://login.example.com", "other.com", registrable)).toBe(false);
  expect(rpIdAllowed("https://login.example.com", "xample.com", registrable)).toBe(false);
  expect(rpIdAllowed("http://login.example.com", "login.example.com", registrable)).toBe(false);
  expect(rpIdAllowed("https://login.example.com", "Login.Example.com", registrable)).toBe(false);
  expect(rpIdAllowed("https://127.0.0.1", "127.0.0.1", registrable)).toBe(false);
});

test("passkey.request: content scripts only, every field checked", () => {
  const params = { op: "create", rpId: null, rpName: "Demo", userName: "ada", userHandle: "AQID", challenge: "AAAA", uv: "preferred", credentials: [], algs: [-7, -257] };
  expect(parseRequest({ v: 1, kind: "passkey.request", params })).toBeDefined();
  expect(allowed("content", "passkey.request")).toBe(true);
  expect(allowed("popup", "passkey.request")).toBe(false);
  expect(allowed("content", "passkey.decide")).toBe(false);
  expect(allowed("content", "passkey.pending")).toBe(false);
  expect(allowed("passkey", "passkey.decide")).toBe(true);
  // An origin smuggled into the message is refused, not ignored.
  expect(parseRequest({ v: 1, kind: "passkey.request", params: { ...params, origin: "https://bank.test" } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "passkey.request", params: { ...params, challenge: "not base64!" } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "passkey.request", params: { ...params, uv: "always" } })).toBeUndefined();
  expect(parseRequest({ v: 1, kind: "passkey.request", params: { ...params, credentials: [1] } })).toBeUndefined();
});

test("which passkeys a registration replaces: same login, same user handle", () => {
  const held = (item: string, credentialId: string, handle: number[]) => ({ item: { id: item }, credentialId, userName: `user ${credentialId}`, userHandle: new Uint8Array(handle) });
  const all = [held("a", "c1", [1, 2, 3]), held("a", "c2", [9]), held("b", "c3", [1, 2, 3])];
  expect(replacedIn(all, "a", "AQID")).toEqual([{ credentialId: "c1", userName: "user c1" }]);
  expect(replacedIn(all, "b", "AQID")).toEqual([{ credentialId: "c3", userName: "user c3" }]);
  expect(replacedIn(all, "a", "AQI")).toEqual([]);
  expect(replacedIn(all, "c", "AQID")).toEqual([]);
  expect(replacedIn(all, "a", "not base64!")).toEqual([]);
  expect(agreed([], [])).toBe(true);
  expect(agreed([{ credentialId: "c1", userName: "" }], [])).toBe(false);
  expect(agreed([{ credentialId: "c1", userName: "" }], ["c2"])).toBe(false);
  expect(agreed([{ credentialId: "c1", userName: "" }], ["c2", "c1"])).toBe(true);
});

test("passkey.decide: the passkeys to replace are listed and checked", () => {
  const params = { id: "x", choice: "passreach", credentialId: null, itemId: "i", replace: ["AQID"], password: null };
  expect(parseRequest({ v: 1, kind: "passkey.decide", params })).toMatchObject({ params: { replace: ["AQID"] } });
  const without: Record<string, unknown> = { ...params };
  delete without["replace"];
  for (const bad of [without, { ...params, replace: true }, { ...params, replace: ["no base64!"] }, { ...params, replace: [1] }, { ...params, replace: Array.from({ length: 65 }, () => "AQID") }]) {
    expect(parseRequest({ v: 1, kind: "passkey.decide", params: bad })).toBeUndefined();
  }
});
