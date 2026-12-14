// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Pure helpers of the passkey bridge (E-09): base64url, the client data
// JSON PassReach signs (the same bytes as pr_vault::passkey::client_data_json),
// the "none" attestation object, COSE to SPKI for getPublicKey(), and the
// rpId rule. No secrets pass through here: everything is what the page
// gets anyway.

/** Base64url without padding (RFC 4648 §5). */
export function b64u(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Decodes base64url (padding optional); undefined if malformed. */
export function unb64u(text: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return undefined;
  const pad = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
  try {
    const bin = atob(pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return undefined;
  }
}

/**
 * The client data JSON of a ceremony in the WebAuthn §5.8.1.1 order
 * (`type`, `challenge`, `origin`, `crossOrigin`), byte for byte what the
 * client signs. `origin` comes from the browser (sender), never the page.
 */
export function clientDataJson(create: boolean, challenge: Uint8Array, origin: string): Uint8Array | undefined {
  for (const ch of origin) if (ch === '"' || ch === "\\" || ch.charCodeAt(0) < 0x20) return undefined;
  const type = create ? "webauthn.create" : "webauthn.get";
  return new TextEncoder().encode(`{"type":"${type}","challenge":"${b64u(challenge)}","origin":"${origin}","crossOrigin":false}`);
}

function bstrHeader(len: number): number[] {
  if (len < 24) return [0x40 | len];
  if (len < 0x100) return [0x58, len];
  if (len < 0x10000) return [0x59, len >> 8, len & 0xff];
  return [0x5a, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff];
}

/** `{"fmt": "none", "attStmt": {}, "authData": h'…'}` in CBOR (as pr_vault does). */
export function attestationNone(authData: Uint8Array): Uint8Array {
  const head = [0xa3, 0x63, ...new TextEncoder().encode("fmt"), 0x64, ...new TextEncoder().encode("none"), 0x67, ...new TextEncoder().encode("attStmt"), 0xa0, 0x68, ...new TextEncoder().encode("authData"), ...bstrHeader(authData.length)];
  const out = new Uint8Array(head.length + authData.length);
  out.set(head, 0);
  out.set(authData, head.length);
  return out;
}

/** Reads one CBOR byte string or negative/positive int key from a tiny COSE map. */
function coseMap(cose: Uint8Array): Map<number, Uint8Array | number> | undefined {
  let i = 0;
  const byte = (): number => {
    const b = cose[i++];
    if (b === undefined) throw new Error("short");
    return b;
  };
  const uint = (info: number): number => {
    if (info < 24) return info;
    if (info === 24) return byte();
    if (info === 25) return (byte() << 8) | byte();
    throw new Error("big");
  };
  try {
    const first = byte();
    if (first >> 5 !== 5) return undefined;
    const n = uint(first & 0x1f);
    const out = new Map<number, Uint8Array | number>();
    for (let k = 0; k < n; k++) {
      const kb = byte();
      const key = kb >> 5 === 0 ? uint(kb & 0x1f) : kb >> 5 === 1 ? -1 - uint(kb & 0x1f) : NaN;
      const vb = byte();
      const major = vb >> 5;
      if (major === 0) out.set(key, uint(vb & 0x1f));
      else if (major === 1) out.set(key, -1 - uint(vb & 0x1f));
      else if (major === 2) {
        const len = uint(vb & 0x1f);
        out.set(key, cose.slice(i, i + len));
        i += len;
      } else return undefined;
    }
    return out;
  } catch {
    return undefined;
  }
}

/** The COSE algorithm of a public key (-7 ES256, -8 EdDSA), or undefined. */
export function coseAlg(cose: Uint8Array): number | undefined {
  const v = coseMap(cose)?.get(3);
  return typeof v === "number" ? v : undefined;
}

const SPKI_P256 = [0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04];
const SPKI_ED25519 = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/** SubjectPublicKeyInfo DER of a COSE ES256 or Ed25519 key (getPublicKey()), or undefined. */
export function coseToSpki(cose: Uint8Array): Uint8Array | undefined {
  const m = coseMap(cose);
  if (m === undefined) return undefined;
  const x = m.get(-2);
  if (m.get(3) === -7) {
    const y = m.get(-3);
    if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) return undefined;
    return Uint8Array.from([...SPKI_P256, ...x, ...y]);
  }
  if (m.get(3) === -8) {
    if (!(x instanceof Uint8Array) || x.length !== 32) return undefined;
    return Uint8Array.from([...SPKI_ED25519, ...x]);
  }
  return undefined;
}

/**
 * The rpId rule (WebAuthn §5.1.3, E-09): the origin is HTTPS, the rpId is
 * the origin's host or a parent of it at a label boundary, and the rpId is
 * not a public suffix: it must lie at or below the host's registrable
 * domain (from the Public Suffix List, `registrable`). IP literals and
 * single-label hosts are refused.
 */
export function rpIdAllowed(origin: string, rpId: string, registrable: (host: string) => string | undefined): boolean {
  let u: URL;
  try {
    u = new URL(origin);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" || u.origin !== origin) return false;
  const host = u.hostname;
  const rp = rpId.toLowerCase();
  if (rp === "" || rp !== rpId || !rp.includes(".") || /^[0-9.]+$/.test(rp) || host.startsWith("[")) return false;
  if (host !== rp && !host.endsWith(`.${rp}`)) return false;
  const base = registrable(host);
  if (base === undefined) return false;
  return rp === base || rp.endsWith(`.${base}`);
}
