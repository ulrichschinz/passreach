// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The background side of the passkey bridge (E-09, 04 §6): registers the
// page script (MAIN world) and the bridge (isolated world) for all https
// sites when the user granted that permission, holds each ceremony a page
// started until the user chose in the dialog (passkey.html), and runs the
// chosen ceremony on the client with the origin the browser reported.
//
// Rules (E-09): origin only from the browser (sender), HTTPS only, top
// frame only (a framed page falls back to the browser, which applies the
// Permissions-Policy), opaque origins refused (senders.ts), rpId checked
// against the Public Suffix List, and the user confirms every ceremony.

import type { PasskeyAsk, PasskeyOutcome, PasskeyPending } from "../shared/protocol";
import type { WebExt } from "../shared/webext";
import { CEREMONY_MS } from "../shared/limits";
import { parseOrigin, registrableDomain, type Core } from "../background/core";
import { attestationNone, b64u, clientDataJson, coseAlg, rpIdAllowed, unb64u } from "./codec";
import { replacedIn } from "./replace";

export const PASSKEY_PAGE_ID = "passreach-passkey-page";
export const PASSKEY_BRIDGE_ID = "passreach-passkey-bridge";
export const HTTPS_SITES = ["https://*/*"];
/** storage.local: true when the user turned the passkey offer off (default on). */
export const PASSKEYS_OFF_KEY = "passkeysOff";

interface Ceremony {
  ask: PasskeyAsk;
  origin: string;
  rpId: string;
  tabId: number;
  windowId: number | undefined;
  /** The logins the dialog offered (create); only these may receive the passkey. */
  logins: Set<string>;
  done: (outcome: PasskeyOutcome) => void;
}

/** `scheme://host[:port]` exactly as the client's Origin::to_url, which it signs. */
function originUrl(o: { scheme: string; host: string; port: number | undefined }): string {
  return o.port === undefined ? `${o.scheme}://${o.host}` : `${o.scheme}://${o.host}:${String(o.port)}`;
}

function invalid(field: string): Error {
  const e = new Error(`invalid ${field}`) as Error & { code: string };
  e.code = "invalid";
  return e;
}

/** The setting and the permission: { on, granted }. */
export async function passkeyOffer(api: WebExt): Promise<{ on: boolean; granted: boolean }> {
  const off = (await api.storage.local.get(PASSKEYS_OFF_KEY))[PASSKEYS_OFF_KEY] === true;
  const granted = api.permissions !== undefined && (await api.permissions.contains({ origins: HTTPS_SITES }).catch(() => false));
  return { on: !off, granted };
}

/** Registers or removes the two scripts: with the permission for all https sites, unless turned off. */
export async function syncPasskeyScripts(api: WebExt): Promise<boolean> {
  const s = api.scripting;
  if (s?.registerContentScripts === undefined || s.unregisterContentScripts === undefined || s.getRegisteredContentScripts === undefined) return false;
  const offer = await passkeyOffer(api);
  const granted = offer.on && offer.granted;
  const present = (await s.getRegisteredContentScripts({ ids: [PASSKEY_PAGE_ID, PASSKEY_BRIDGE_ID] }).catch(() => [])).length;
  if (granted && present < 2) {
    if (present > 0) await s.unregisterContentScripts({ ids: [PASSKEY_PAGE_ID, PASSKEY_BRIDGE_ID] }).catch(() => undefined);
    await s.registerContentScripts([
      { id: PASSKEY_BRIDGE_ID, matches: HTTPS_SITES, js: ["passkey-bridge.js"], allFrames: false, runAt: "document_start", persistAcrossSessions: true, world: "ISOLATED" },
      { id: PASSKEY_PAGE_ID, matches: HTTPS_SITES, js: ["passkey-page.js"], allFrames: false, runAt: "document_start", persistAcrossSessions: true, world: "MAIN" },
    ]);
  } else if (!granted && present > 0) {
    await s.unregisterContentScripts({ ids: [PASSKEY_PAGE_ID, PASSKEY_BRIDGE_ID] });
  }
  return granted;
}

export class Ceremonies {
  private readonly open = new Map<string, Ceremony>();
  constructor(
    private readonly api: WebExt,
    private readonly core: () => Core,
  ) {
    api.windows?.onRemoved.addListener((windowId) => {
      for (const [id, c] of this.open) {
        if (c.windowId === windowId) this.finish(id, { use: "cancel" });
      }
    });
  }

  private finish(id: string, outcome: PasskeyOutcome): void {
    const c = this.open.get(id);
    if (c === undefined) return;
    this.open.delete(id);
    c.done(outcome);
    if (c.windowId !== undefined) void this.api.windows?.remove(c.windowId).catch(() => undefined);
  }

  /** A page's call. Anything PassReach cannot serve goes to the browser. */
  async request(ask: PasskeyAsk, sender: { tabId: number; frameId: number; origin: string }): Promise<PasskeyOutcome> {
    if (sender.frameId !== 0 || this.api.windows === undefined) return { use: "browser" };
    const rpId = ask.rpId ?? new URL(sender.origin).hostname;
    if (!rpIdAllowed(sender.origin, rpId, registrableDomain)) return { use: "browser" };
    if ((unb64u(ask.challenge)?.length ?? 0) === 0 || (ask.op === "create" && (unb64u(ask.userHandle)?.length ?? 0) === 0)) return { use: "browser" };
    // ES256 is what the authenticator makes; an RP that refuses it gets the browser.
    if (ask.op === "create" && ask.algs.length > 0 && !ask.algs.includes(-7)) return { use: "browser" };
    const client = this.core().client;
    const lock = client.status().lock;
    if (lock === "noAccount") return { use: "browser" };
    // Sign-in while unlocked: no PassReach passkey for this site (or none the
    // site allows) means no dialog at all, straight to the browser's own.
    if (ask.op === "get" && lock === "unlocked") {
      const held = await client.passkeysList(rpId, parseOrigin(sender.origin)).catch(() => []);
      const allow = new Set(ask.credentials);
      if (!held.some((p) => allow.size === 0 || allow.has(p.credentialId))) return { use: "browser" };
    }
    // One ceremony per tab: a new call replaces an older one (like the browser's own dialog).
    for (const [id, c] of this.open) {
      if (c.tabId === sender.tabId) this.finish(id, { use: "cancel" });
    }
    const id = b64u(crypto.getRandomValues(new Uint8Array(16)));
    return new Promise<PasskeyOutcome>((resolve) => {
      const c: Ceremony = { ask, origin: sender.origin, rpId, tabId: sender.tabId, windowId: undefined, logins: new Set(), done: resolve };
      this.open.set(id, c);
      setTimeout(() => {
        this.finish(id, { use: "cancel" });
      }, CEREMONY_MS);
      const url = this.api.runtime.getURL(`passkey.html?id=${encodeURIComponent(id)}`);
      this.api.windows
        ?.create({ url, type: "popup", width: 420, height: 600, focused: true })
        .then((w) => {
          if (this.open.has(id)) c.windowId = w.id;
          else if (w.id !== undefined) void this.api.windows?.remove(w.id).catch(() => undefined);
        })
        .catch(() => {
          this.finish(id, { use: "browser" });
        });
    });
  }

  /** The page aborted: end the ceremony of that tab (top frame only). */
  abort(sender: { tabId: number; frameId: number }): null {
    if (sender.frameId !== 0) return null;
    for (const [id, c] of this.open) {
      if (c.tabId === sender.tabId) this.finish(id, { use: "cancel" });
    }
    return null;
  }

  async pending(id: string): Promise<PasskeyPending> {
    const c = this.open.get(id);
    if (c === undefined) throw invalid("id");
    const client = this.core().client;
    let candidates: PasskeyPending["candidates"] = [];
    let logins: PasskeyPending["logins"] = [];
    if (client.status().lock === "unlocked") {
      const all = await client.passkeysList(c.rpId, parseOrigin(c.origin));
      if (c.ask.op === "create") {
        const found = await client.autofillCandidates({ kind: "web", origin: parseOrigin(c.origin), url: undefined }).catch(() => undefined);
        logins = (found?.hits ?? []).filter((h) => h.item.template === "login").map((h) => ({ itemId: h.item.id, name: h.item.name, subtitle: h.item.subtitle ?? "", replaces: replacedIn(all, h.item.id, c.ask.userHandle) }));
        c.logins = new Set(logins.map((l) => l.itemId));
      }
      const allow = new Set(c.ask.credentials);
      // get: only the credentials the RP allows (all if it named none); create: the excluded ones (shown as "already saved").
      candidates = all
        .filter((p) => (c.ask.op === "get" ? allow.size === 0 || allow.has(p.credentialId) : allow.has(p.credentialId)))
        .map((p) => ({ itemId: p.item.id, name: p.item.name, credentialId: p.credentialId, userName: p.userName }));
    }
    return { op: c.ask.op, origin: c.origin, rpId: c.rpId, rpName: c.ask.rpName, userName: c.ask.userName, uv: c.ask.uv, candidates, logins };
  }

  async decide(id: string, choice: "passreach" | "browser" | "cancel", credentialId: string | null, itemId: string | null, replace: string[], password: string | null): Promise<null> {
    const c = this.open.get(id);
    if (c === undefined) throw invalid("id");
    if (choice !== "passreach") {
      this.finish(id, { use: choice });
      return null;
    }
    const client = this.core().client;
    const origin = parseOrigin(c.origin);
    const challenge = unb64u(c.ask.challenge);
    if (challenge === undefined) throw invalid("challenge");
    const proof = password === null ? undefined : { kind: "password" as const, value: password };
    if (c.ask.op === "create") {
      if (c.ask.credentials.length > 0) {
        const held = await client.passkeysList(c.rpId, origin);
        if (held.some((p) => c.ask.credentials.includes(p.credentialId))) throw invalid("excluded");
      }
      if (itemId !== null && !c.logins.has(itemId)) throw invalid("itemId");
      const userHandle = unb64u(c.ask.userHandle);
      if (userHandle === undefined) throw invalid("userHandle");
      // Without the user's word in `replace` the client refuses to replace a
      // stored passkey (SCR-17); the dialog then shows the warning.
      const created = await client.passkeysCreate(
        { rpId: c.rpId, rpName: c.ask.rpName, userName: c.ask.userName, userHandle, challenge, itemId: itemId ?? undefined, userVerification: c.ask.uv, proof, replace },
        origin,
      );
      const cdj = clientDataJson(true, challenge, originUrl(origin));
      if (cdj === undefined) throw invalid("origin");
      this.finish(id, {
        use: "created",
        id: created.credentialId,
        clientDataJSON: b64u(cdj),
        attestationObject: b64u(attestationNone(created.authenticatorData)),
        authenticatorData: b64u(created.authenticatorData),
        publicKey: b64u(created.publicKey),
        alg: coseAlg(created.publicKey) ?? -7,
      });
      return null;
    }
    if (credentialId === null) throw invalid("credentialId");
    if (c.ask.credentials.length > 0 && !c.ask.credentials.includes(credentialId)) throw invalid("credentialId");
    const a = await client.passkeysGet({ rpId: c.rpId, challenge, credentialId, userVerification: c.ask.uv, proof }, origin);
    const cdj = clientDataJson(false, challenge, originUrl(origin));
    if (cdj === undefined) throw invalid("origin");
    this.finish(id, { use: "asserted", id: a.credentialId, clientDataJSON: b64u(cdj), authenticatorData: b64u(a.authenticatorData), signature: b64u(a.signature), userHandle: b64u(a.userHandle) });
    return null;
  }
}
