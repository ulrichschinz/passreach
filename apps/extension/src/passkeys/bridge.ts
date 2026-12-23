// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The bridge of the passkey support (E-09, passkey-bridge.js): an isolated
// content script that passes the page script's WebAuthn calls to the
// background and the answers back. It adds no origin and no secret: the
// background takes the origin from the browser (sender), and an answer is
// what this page gets anyway. Malformed requests are not forwarded; the
// background checks every field once more (shared/protocol.ts).

const REQ = "passreach-webauthn-request";
const RES = "passreach-webauthn-response";

interface RuntimeLike {
  sendMessage(message: unknown): Promise<unknown> | undefined;
}

const g = globalThis as { browser?: { runtime?: RuntimeLike }; chrome?: { runtime?: RuntimeLike }; __passreachPasskeyBridge?: boolean };
const runtime = g.browser?.runtime ?? g.chrome?.runtime;

function answer(nonce: string, body: Record<string, unknown>): void {
  // A string detail crosses the world boundary in both browsers.
  document.dispatchEvent(new CustomEvent(RES, { detail: JSON.stringify({ nonce, ...body }) }));
}

async function forward(nonce: string, message: unknown): Promise<void> {
  let outcome: unknown = { use: "browser" };
  try {
    const reply = (await runtime?.sendMessage({ v: 1, kind: "passkey.request", params: message })) as { ok?: unknown; value?: unknown } | undefined;
    if (reply?.ok === true && typeof reply.value === "object" && reply.value !== null) outcome = reply.value;
  } catch {
    // The extension was reloaded: the browser's own dialog.
  }
  answer(nonce, { outcome });
}

// The page script's checks run in the page's world, which the page
// controls; these are ours: top frame, a real origin, a secure context.
// The background checks the sender again (origin from the browser).
const eligible = window.top === window && window.origin !== "null" && window.isSecureContext && location.protocol === "https:";

if (runtime !== undefined && eligible && g.__passreachPasskeyBridge !== true) {
  g.__passreachPasskeyBridge = true;
  document.addEventListener(REQ, (e) => {
    const detail = (e as CustomEvent<unknown>).detail;
    if (typeof detail !== "string" || detail.length > 64 * 1024) return;
    let parsed: { nonce?: unknown; message?: unknown; abort?: unknown };
    try {
      parsed = JSON.parse(detail) as typeof parsed;
    } catch {
      return;
    }
    if (typeof parsed.nonce !== "string" || parsed.nonce.length > 128) return;
    if (parsed.abort === true) {
      // The page gave up (its AbortSignal): close this tab's dialog.
      try {
        void runtime.sendMessage({ v: 1, kind: "passkey.abort", params: {} })?.catch(() => undefined);
      } catch {
        // The extension was reloaded.
      }
      return;
    }
    if (typeof parsed.message !== "object" || parsed.message === null) return;
    // Without a click or key press in the page just now, always the same
    // answer: the browser's own dialog. Otherwise a page could ask on load,
    // unseen, and learn from the answer whether the vault holds a passkey
    // for it, or that the vault is locked (ADR 0718). Read in this isolated
    // world, where the page cannot fake it.
    if (!navigator.userActivation.isActive) {
      answer(parsed.nonce, { ack: true });
      answer(parsed.nonce, { outcome: { use: "browser" } });
      return;
    }
    answer(parsed.nonce, { ack: true });
    void forward(parsed.nonce, parsed.message);
  });
}
