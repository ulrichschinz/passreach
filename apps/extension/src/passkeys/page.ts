// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The page script of the passkey bridge (E-09, passkey-page.js): runs in
// the page's own world at document_start and wraps
// navigator.credentials.create/get. It holds no secret and no extension
// API: it turns the call into plain text, hands it to the bridge (the
// isolated content script) through a DOM event on this document, and
// builds the PublicKeyCredential from the answer. Whatever PassReach does
// not serve (conditional mediation, non-public-key calls, framed pages,
// the user's choice "browser or device", a missing bridge) goes to the
// browser's own implementation unchanged.

import { b64u, coseToSpki, unb64u } from "./codec";
import { timer } from "../../../../design/dist/tokens";

const REQ = "passreach-webauthn-request";
const RES = "passreach-webauthn-response";

type Outcome =
  | { use: "browser" }
  | { use: "cancel" }
  | { use: "created"; id: string; clientDataJSON: string; attestationObject: string; authenticatorData: string; publicKey: string; alg: number }
  | { use: "asserted"; id: string; clientDataJSON: string; authenticatorData: string; signature: string; userHandle: string };

const creds = (globalThis.navigator as Navigator | undefined)?.credentials;
const marker = globalThis as { __passreachPasskeys?: boolean };

function bytes(v: BufferSource | undefined): Uint8Array {
  if (v === undefined) return new Uint8Array();
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
}

function buf(text: string): ArrayBuffer {
  const b = unb64u(text) ?? new Uint8Array();
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
}

let seq = 0;
/**
 * Hands one call to the bridge. An abort of the page's signal closes the
 * dialog (the bridge reports it) and rejects with the signal's reason.
 */
function ask(message: Record<string, unknown>, signal: AbortSignal | undefined): Promise<Outcome> {
  return new Promise((resolve, reject) => {
    seq += 1;
    const nonce = `${String(Date.now())}-${String(seq)}-${String(Math.random())}`;
    const onAnswer = (e: Event) => {
      const detail = (e as CustomEvent<unknown>).detail;
      if (typeof detail !== "string") return;
      let parsed: { nonce?: unknown; ack?: unknown; outcome?: Outcome };
      try {
        parsed = JSON.parse(detail) as typeof parsed;
      } catch {
        return;
      }
      if (parsed.nonce !== nonce) return;
      if (parsed.ack === true) {
        clearTimeout(noBridge);
        return;
      }
      if (parsed.outcome === undefined) return;
      document.removeEventListener(RES, onAnswer);
      resolve(parsed.outcome);
    };
    // No bridge (extension reloaded or removed): the browser's own dialog.
    const noBridge = setTimeout(() => {
      document.removeEventListener(RES, onAnswer);
      resolve({ use: "browser" });
    }, timer.bridge);
    document.addEventListener(RES, onAnswer);
    signal?.addEventListener("abort", () => {
      document.removeEventListener(RES, onAnswer);
      clearTimeout(noBridge);
      document.dispatchEvent(new CustomEvent(REQ, { detail: JSON.stringify({ nonce, abort: true }) }));
      reject(signal.reason instanceof Error || signal.reason instanceof DOMException ? signal.reason : new DOMException("The operation was aborted.", "AbortError"));
    }, { once: true });
    document.dispatchEvent(new CustomEvent(REQ, { detail: JSON.stringify({ nonce, message }) }));
  });
}

function credential(o: Exclude<Outcome, { use: "browser" } | { use: "cancel" }>): PublicKeyCredential {
  const rawId = buf(o.id);
  const clientDataJSON = buf(o.clientDataJSON);
  const authData = buf(o.authenticatorData);
  let response: object;
  let json: Record<string, unknown>;
  if (o.use === "created") {
    const spki = coseToSpki(unb64u(o.publicKey) ?? new Uint8Array());
    const attestationObject = buf(o.attestationObject);
    response = {
      clientDataJSON,
      attestationObject,
      getAuthenticatorData: () => authData,
      getPublicKey: () => (spki === undefined ? null : spki.buffer.slice(0) as ArrayBuffer),
      getPublicKeyAlgorithm: () => o.alg,
      getTransports: () => ["internal", "hybrid"],
    };
    if (typeof AuthenticatorAttestationResponse !== "undefined") Object.setPrototypeOf(response, AuthenticatorAttestationResponse.prototype);
    json = {
      clientDataJSON: o.clientDataJSON,
      attestationObject: o.attestationObject,
      authenticatorData: o.authenticatorData,
      transports: ["internal", "hybrid"],
      publicKeyAlgorithm: o.alg,
      ...(spki === undefined ? {} : { publicKey: b64u(spki) }),
    };
  } else {
    response = { clientDataJSON, authenticatorData: authData, signature: buf(o.signature), userHandle: o.userHandle === "" ? null : buf(o.userHandle) };
    if (typeof AuthenticatorAssertionResponse !== "undefined") Object.setPrototypeOf(response, AuthenticatorAssertionResponse.prototype);
    json = { clientDataJSON: o.clientDataJSON, authenticatorData: o.authenticatorData, signature: o.signature, userHandle: o.userHandle };
  }
  const cred = {
    id: o.id,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    getClientExtensionResults: () => ({}),
    toJSON: () => ({ id: o.id, rawId: o.id, type: "public-key", authenticatorAttachment: "platform", response: json, clientExtensionResults: {} }),
  };
  if (typeof PublicKeyCredential !== "undefined") Object.setPrototypeOf(cred, PublicKeyCredential.prototype);
  return cred as unknown as PublicKeyCredential;
}

/** A page may pass anything: only strings count. */
function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function refused(): DOMException {
  return new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");
}

/**
 * Whether the page's Permissions-Policy allows the feature in this
 * document (Cure53 BWN-14-003): where the browser exposes the policy, a
 * disallowed feature goes to the browser, which refuses it. Without the
 * API (Firefox) the browser's own call applies the policy the same way
 * for frames; PassReach serves top frames only.
 */
function policyAllows(feature: string): boolean {
  const d = document as Document & { featurePolicy?: { allowsFeature(f: string): boolean }; permissionsPolicy?: { allowsFeature(f: string): boolean } };
  const policy = d.permissionsPolicy ?? d.featurePolicy;
  try {
    return policy === undefined || policy.allowsFeature(feature);
  } catch {
    return true;
  }
}

// Top frame, HTTPS, a real (not opaque) origin in a secure context only
// (Cure53 BWN-14-005: a sandboxed document has the origin "null").
if (creds !== undefined && marker.__passreachPasskeys !== true && window.top === window && location.protocol === "https:" && window.origin !== "null" && window.isSecureContext) {
  marker.__passreachPasskeys = true;
  const nativeCreate = creds.create.bind(creds);
  const nativeGet = creds.get.bind(creds);

  const create = async (options?: CredentialCreationOptions): Promise<Credential | null> => {
    const pk = options?.publicKey;
    if (pk === undefined || options?.signal?.aborted === true || !policyAllows("publickey-credentials-create")) return nativeCreate(options);
    const outcome = await ask({
      op: "create",
      rpId: pk.rp.id ?? null,
      rpName: str(pk.rp.name),
      userName: str(pk.user.name),
      userHandle: b64u(bytes(pk.user.id)),
      challenge: b64u(bytes(pk.challenge)),
      uv: pk.authenticatorSelection?.userVerification ?? "preferred",
      credentials: (pk.excludeCredentials ?? []).map((c) => b64u(bytes(c.id))),
      algs: pk.pubKeyCredParams.map((p) => p.alg),
    }, options?.signal ?? undefined);
    if (outcome.use === "browser") return nativeCreate(options);
    if (outcome.use === "cancel" || outcome.use !== "created") throw refused();
    return credential(outcome);
  };

  const get = async (options?: CredentialRequestOptions): Promise<Credential | null> => {
    const pk = options?.publicKey;
    // Conditional UI (autofill of passkeys) stays the browser's in this version.
    if (pk === undefined || options?.mediation === "conditional" || options?.signal?.aborted === true || !policyAllows("publickey-credentials-get")) return nativeGet(options);
    const outcome = await ask({
      op: "get",
      rpId: pk.rpId ?? null,
      rpName: "",
      userName: "",
      userHandle: "",
      challenge: b64u(bytes(pk.challenge)),
      uv: pk.userVerification ?? "preferred",
      credentials: (pk.allowCredentials ?? []).map((c) => b64u(bytes(c.id))),
      algs: [],
    }, options?.signal ?? undefined);
    if (outcome.use === "browser") return nativeGet(options);
    if (outcome.use === "cancel" || outcome.use !== "asserted") throw refused();
    return credential(outcome);
  };

  // Look native: same name and length as the originals.
  Object.defineProperty(create, "name", { value: "create" });
  Object.defineProperty(get, "name", { value: "get" });
  Object.defineProperty(CredentialsContainer.prototype, "create", { value: create, writable: true, configurable: true });
  Object.defineProperty(CredentialsContainer.prototype, "get", { value: get, writable: true, configurable: true });
}
