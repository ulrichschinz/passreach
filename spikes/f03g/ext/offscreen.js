// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g offscreen document (Chrome only). Holds either share B of the URK
// (variant split-offscreen) or a non-extractable AES-GCM key (variant
// wrap-offscreen). It answers only the extension's own service worker.

const INSTANCE = crypto.randomUUID();
const BOOT_AT = Date.now();
const AAD = new TextEncoder().encode("passreach/f03g/session-slot");
const WORKER_URL = chrome.runtime.getURL("background.js");

let share = null; // hex string of share B
let key = null; // CryptoKey, extractable = false

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (s) => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));

async function handle(msg) {
  switch (msg.op) {
    case "ping":
      return {
        instance: INSTANCE,
        bootAt: BOOT_AT,
        uptimeMs: Date.now() - BOOT_AT,
        hasShare: share !== null,
        hasKey: key !== null,
        usedJSHeapSize: performance.memory?.usedJSHeapSize ?? null,
        totalJSHeapSize: performance.memory?.totalJSHeapSize ?? null,
      };
    case "putShare":
      share = msg.share;
      return { ok: true };
    case "getShare":
      return { share };
    case "wrap": {
      key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: AAD }, key, unhex(msg.urk));
      return { iv: hex(iv), ct: hex(new Uint8Array(ct)) };
    }
    case "unwrap": {
      if (!key) return { error: "no key" };
      const pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unhex(msg.iv), additionalData: AAD },
        key,
        unhex(msg.ct),
      );
      return { urk: hex(new Uint8Array(pt)) };
    }
    case "wipe":
      share = null;
      key = null;
      return { ok: true };
    default:
      return { error: `unknown op ${msg.op}` };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.target !== "offscreen") return false;
  if (sender.id !== chrome.runtime.id || sender.url !== WORKER_URL) {
    sendResponse({ error: `sender not allowed: ${sender.url}` });
    return false;
  }
  handle(msg).then(sendResponse, (e) => sendResponse({ error: String(e) }));
  return true;
});
