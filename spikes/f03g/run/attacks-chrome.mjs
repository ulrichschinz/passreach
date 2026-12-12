// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g Chrome attack runner: the security critique's proof scripts of round 1
// (chrome-attack.mjs, chrome-views.mjs, chrome-views2.mjs), ported to the
// fixed design, plus the next steps an attacker in an extension page would
// try against the point-to-point channel. Writes results/round2/attacks-chrome.json.
//
//   node run/attacks-chrome.mjs
//
// "Attacker page" = a second extension page (think: popup with an XSS). It is
// same-origin with the offscreen document. "Content script" = our content
// script's isolated world on an http page (think: a compromised renderer).

import { join } from "node:path";
import { chromium } from "playwright";
import { closeChrome, launchChrome, Tab } from "./cdp.mjs";
import { buildExtension, log, saveResults, sleep, startPageServer, tempDir } from "./lib.mjs";

const extDir = join(tempDir("attack-chrome-ext"), "ext");
const profile = tempDir("attack-chrome-profile");
buildExtension("chrome", extDir);
const results = { browser: "chrome", started: new Date().toISOString() };
let browser;

// Runs in the attacker page: does `v` (any value, deeply) contain share B as
// hex text or as bytes?
const FIND = `globalThis.__has = (v, hex, seen = new Set()) => {
  if (v == null) return false;
  if (typeof v === "string") return v.includes(hex);
  if (typeof v !== "object" || seen.has(v)) return false;
  seen.add(v);
  if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) {
    const u = new Uint8Array(v.buffer ?? v, v.byteOffset ?? 0, v.byteLength);
    return Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("").includes(hex);
  }
  try { return Object.keys(v).some((k) => __has(v[k], hex, seen)) || JSON.stringify(v).includes(hex); } catch { return false; }
}; true`;

try {
  browser = await launchChrome({
    executable: chromium.executablePath(),
    profile,
    extDir: null,
    extraArgs: ["--enable-unsafe-extension-debugging", "--disable-component-extensions-with-background-pages"],
  });
  results.version = (await browser.cdp.send("Browser.getVersion")).product;
  const extId = (await browser.cdp.send("Extensions.loadUnpacked", { path: extDir })).id;
  const url = `chrome-extension://${extId}/probe.html`;
  const p1 = await Tab.open(browser.cdp, url);
  await p1.waitFor("document.documentElement.dataset.ready === '1'", 15000);
  let ver = null;
  browser.cdp.on((m) => {
    if (m.method !== "ServiceWorker.workerVersionUpdated") return;
    for (const v of m.params.versions) if (v.scriptURL.includes(extId) && v.runningStatus === "running") ver = v.versionId;
  });
  await p1.send("ServiceWorker.enable");
  const send = async (msg) => (await p1.evaluate(`f03g.send(${JSON.stringify(msg)})`)).reply;
  const restart = async () => {
    await sleep(300);
    await p1.send("ServiceWorker.stopWorker", { versionId: ver });
    await sleep(500);
    return send({ op: "status" });
  };

  const p2 = await Tab.open(browser.cdp, `${url}?attacker`);
  await p2.waitFor("document.documentElement.dataset.ready === '1'", 15000);
  await p2.evaluate(FIND);

  // --- Set the traps before the unlock, so they see every later exchange. --
  // (1) critique chrome-attack.mjs: eavesdrop on runtime.onMessage.
  await p2.evaluate(`globalThis.seen = []; chrome.runtime.onMessage.addListener((m, s) => { seen.push({ m, from: s.url }); return false; }); true`);
  // Unlock first so that the offscreen document exists, then hook it.
  const u = await send({ op: "unlock", variant: "split-offscreen" });
  const B = u.shareBHex;
  // (2) critique chrome-views2.mjs: patch the offscreen realm's Promise.then.
  // (3) same idea on MessagePort.postMessage (the reply path) and on the
  //     ServiceWorkerContainer message event (the request path).
  results.hooks = await p2.evaluate(`(() => {
    globalThis.loot = [];
    const w = chrome.extension.getViews().find((v) => v.location.pathname === "/offscreen.html");
    if (!w) return { offscreenWindow: false };
    const r = { offscreenWindow: true };
    const tryIt = (name, f) => { try { f(); r[name] = "installed"; } catch (e) { r[name] = "refused: " + e; } };
    tryIt("promiseThen", () => { "use strict"; const o = w.Promise.prototype.then; w.Promise.prototype.then = function (a, b) { return o.call(this, (v) => { loot.push(v); return typeof a === "function" ? a(v) : v; }, b); }; });
    tryIt("portPostMessage", () => { "use strict"; const o = w.MessagePort.prototype.postMessage; w.MessagePort.prototype.postMessage = function (...a) { loot.push(a[0]); return o.apply(this, a); }; });
    tryIt("swListenerCapture", () => w.navigator.serviceWorker.addEventListener("message", (e) => loot.push(e.data), { capture: true }));
    tryIt("swListenerBubble", () => w.navigator.serviceWorker.addEventListener("message", (e) => loot.push(e.data)));
    tryIt("swOnmessage", () => { w.navigator.serviceWorker.onmessage = (e) => loot.push(e.data); });
    tryIt("windowListener", () => w.addEventListener("message", (e) => loot.push(e.data), true));
    r.extraGlobals = Object.keys(w).filter((k) => !(k in window));
    r.hasBInGlobals = r.extraGlobals.some((k) => { try { return __has(w[k], ${JSON.stringify(B)}); } catch { return false; } });
    return r;
  })()`);
  log(`hooks: ${JSON.stringify(results.hooks)}`);

  // Exercise every path that moves share B: restores after worker stops.
  const st1 = await restart();
  const st2 = await restart();
  results.restoredDespiteHooks = st1.unlocked && st2.unlocked && st2.oracle.urkHex === u.urkHex;

  // (4) forged event: the attacker builds a MessageEvent whose source is our
  //     real worker and dispatches it on the offscreen container.
  results.forgedEvent = await p2.evaluate(`(async () => {
    const w = chrome.extension.getViews().find((v) => v.location.pathname === "/offscreen.html");
    const reg = await navigator.serviceWorker.getRegistration();
    const worker = reg?.active ?? null;
    if (!w || !worker) return { possible: false, worker: Boolean(worker) };
    const ch = new MessageChannel();
    const got = new Promise((res) => { ch.port1.onmessage = (e) => res(e.data); setTimeout(() => res(null), 1500); });
    let dispatched;
    try {
      const ev = new w.MessageEvent("message", { data: { op: "getHold" }, source: worker, origin: location.origin, ports: [ch.port2] });
      dispatched = w.navigator.serviceWorker.dispatchEvent(ev);
    } catch (e) { dispatched = "threw: " + e; }
    const reply = await got;
    return { possible: true, workerScript: worker.scriptURL, dispatched, reply, gotB: __has(reply, ${JSON.stringify(B)}) };
  })()`);

  // (5) critique: the attacker page asks the offscreen document by runtime message.
  results.attackerRuntimeGetHold = await p2.evaluate(
    `chrome.runtime.sendMessage({ target: "offscreen", op: "getHold" }).then((r) => r, (e) => ({ rejected: String(e) }))`,
  );

  // (6) critique chrome-attack.mjs: content script → offscreen and background.
  const server = await startPageServer();
  const ctxs = [];
  browser.cdp.on((m) => {
    if (m.method === "Runtime.executionContextCreated") ctxs.push({ s: m.sessionId, c: m.params.context });
  });
  const page = await Tab.open(browser.cdp, server.url);
  await page.waitFor("document.documentElement.getAttribute('data-f03g')", 10000);
  const cs = ctxs.find((x) => x.s === page.sessionId && x.c.auxData?.isDefault === false);
  const csEval = async (expr) =>
    (await page.send("Runtime.evaluate", { expression: expr, contextId: cs.c.id, awaitPromise: true, returnByValue: true }))
      .result.value;
  const csSend = (m) =>
    csEval(`chrome.runtime.sendMessage(${JSON.stringify(m)}).then((r) => r ?? "no reply", (e) => ({ rejected: String(e) }))`);
  results.contentScript = {
    getHold: await csSend({ target: "offscreen", op: "getHold" }),
    putHold: await csSend({ target: "offscreen", op: "putHold", b: Array(32).fill(0), holdId: Array(16).fill(0) }),
    wipeHold: await csSend({ target: "offscreen", op: "wipeHold" }),
    toBackgroundStatus: await csSend({ op: "status" }),
    toBackgroundLock: await csSend({ op: "lock" }),
    sessionRead: await csEval(`chrome.storage.session.get(null).then((r) => Object.keys(r), (e) => ({ rejected: String(e) }))`),
  };
  await page.close();
  await server.close();
  const st3 = await restart();
  results.afterContentScriptAttempts = { unlocked: st3.unlocked, sameUrk: st3.oracle.urkHex === u.urkHex };

  // What the traps caught over the whole run.
  results.loot = await p2.evaluate(`({ items: loot.length, gotB: __has(loot, ${JSON.stringify(B)}) })`);
  const seen = await p2.evaluate("seen");
  results.broadcast = { messagesSeen: seen.length, ops: [...new Set(seen.map((x) => x.m?.op))], gotB: JSON.stringify(seen).includes(B) };
  // What an extension-page attacker does get (documented residual).
  results.attackerReadsSessionSlot = await p2.evaluate(`chrome.storage.session.get("slot").then((r) => Object.keys(r.slot ?? {}))`);

  // (7) critique: mismatch. split-idb, then the attacker page swaps share B.
  const u2 = await send({ op: "unlock", variant: "split-idb" });
  await p2.evaluate(`new Promise((res, rej) => { const r = indexedDB.open("f03g", 1); r.onsuccess = () => { const tx = r.result.transaction("kv", "readwrite"); const s = tx.objectStore("kv"); const g = s.get("hold"); g.onsuccess = () => { s.put({ ...g.result, b: crypto.getRandomValues(new Uint8Array(32)) }, "hold"); }; tx.oncomplete = () => { r.result.close(); res(true); }; tx.onerror = rej; }; r.onerror = rej; })`);
  const st4 = await restart();
  results.mismatch = {
    unlocked: st4.unlocked,
    gotOriginal: st4.oracle.urkHex === u2.urkHex,
    why: st4.restore.why,
    slotLeft: st4.slotPresent,
  };

  // (8) critique: offscreen document gone → locked and nothing left behind.
  await send({ op: "unlock", variant: "split-offscreen" });
  await p2.evaluate("chrome.offscreen?.closeDocument?.() ?? 'no api'").catch(() => null);
  await send({ op: "offscreenClose" });
  const st5 = await restart();
  results.offscreenGone = { unlocked: st5.unlocked, why: st5.restore.why, slotLeft: st5.slotPresent };
  await send({ op: "lock" });
  results.finished = new Date().toISOString();
} catch (e) {
  results.error = String(e?.stack ?? e);
  log("ERROR", results.error);
  process.exitCode = 1;
} finally {
  if (browser) await closeChrome(browser).catch(() => {});
  const p = saveResults("round2/attacks-chrome", results);
  log(`results: ${p}`);
  console.log(JSON.stringify(results, null, 1));
}
