// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g Chrome runner: drives Chrome for Testing (Playwright's Chromium
// build, headless=new) over raw CDP. See RESULTS.md for what each step shows.
//
//   node run/chrome.mjs            all experiments (about 6 minutes)
//   node run/chrome.mjs --quick    skip the long waits (idle, long tasks, offscreen reasons)
//   F03G_RESTARTS=20 ...           restarts per variant for the timing table

import { join } from "node:path";
import { chromium } from "playwright";
import { closeChrome, launchChrome, Tab } from "./cdp.mjs";
import {
  buildExtension,
  log,
  newMarker,
  processTree,
  saveResults,
  searchTree,
  sleep,
  startPageServer,
  stats,
  tempDir,
} from "./lib.mjs";

const QUICK = process.argv.includes("--quick");
const RESTARTS = Number(process.env.F03G_RESTARTS ?? 10);
const executable = chromium.executablePath();
const extDir = join(tempDir("chrome-ext"), "ext");
const profile = tempDir("chrome-profile");
buildExtension("chrome", extDir);
let extId = null;
const results = { browser: "chrome", executable, started: new Date().toISOString(), profile, quick: QUICK };

let browser = null;
let tab = null;
const sw = { status: null, versionId: null, transitions: [] };

// The extension is installed with CDP Extensions.loadUnpacked (it stays in
// the profile across browser restarts, and loading the same path again is a
// reload or, with a higher version, an update). With --load-extension,
// runtime.reload() removed the extension in this build instead.
// Component extensions are disabled so that the only extension process is ours.
async function start() {
  browser = await launchChrome({
    executable,
    profile,
    extDir: null,
    extraArgs: ["--enable-unsafe-extension-debugging", "--disable-component-extensions-with-background-pages"],
  });
  results.version ??= (await browser.cdp.send("Browser.getVersion")).product;
  if (!extId) {
    extId = (await browser.cdp.send("Extensions.loadUnpacked", { path: extDir })).id;
    results.extId = extId;
  } else {
    // After a browser restart: is the extension still there?
    await sleep(1500);
    const { targetInfos } = await browser.cdp.send("Target.getTargets");
    const present = targetInfos.some((t) => t.url.startsWith(`chrome-extension://${extId}/`));
    results.extensionPresentAfterRestart = present;
    if (!present) await browser.cdp.send("Extensions.loadUnpacked", { path: extDir });
  }
  await openProbe();
}

async function openProbe() {
  // Wait for the worker of a (re)loaded extension before opening the page.
  tab = await Tab.open(browser.cdp, `chrome-extension://${extId}/probe.html`);
  await tab.waitFor("document.documentElement.dataset.ready === '1'", 15000);
  const sid = tab.sessionId;
  browser.cdp.on((m) => {
    if (m.sessionId !== sid || m.method !== "ServiceWorker.workerVersionUpdated") return;
    for (const v of m.params.versions) {
      if (!v.scriptURL.startsWith(`chrome-extension://${extId}/`)) continue;
      if (v.runningStatus !== sw.status || v.versionId !== sw.versionId) {
        sw.transitions.push({ at: Date.now(), status: v.runningStatus, versionId: v.versionId });
      }
      sw.status = v.runningStatus;
      sw.versionId = v.versionId;
    }
  });
  await tab.send("ServiceWorker.enable");
}

const send = (msg) => tab.evaluate(`f03g.send(${JSON.stringify(msg)})`);
const session = (keys = null) => tab.evaluate(`f03g.session(${JSON.stringify(keys)})`);
const contexts = async () => (await tab.evaluate("f03g.contexts()")).types;

async function waitStatus(want, timeoutMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    if (sw.status === want) return Date.now();
    await sleep(25);
  }
  throw new Error(`worker did not reach ${want} within ${timeoutMs} ms (is ${sw.status})`);
}

async function stopWorker() {
  if (sw.status !== "running") await waitStatus("running", 5000);
  await tab.send("ServiceWorker.stopWorker", { versionId: sw.versionId });
  await waitStatus("stopped", 5000);
}

function lastEvent(status) {
  return [...sw.transitions].reverse().find((t) => t.status === status)?.at ?? null;
}

// --- Experiments --------------------------------------------------------------

async function quota() {
  log("quota");
  results.quota = (await send({ op: "quota" })).reply;
}

async function contentScriptAccess() {
  log("content-script access");
  await send({ op: "unlock", variant: "split-offscreen" });
  const server = await startPageServer();
  const out = {};
  try {
    for (const level of [null, "TRUSTED_AND_UNTRUSTED_CONTEXTS", "TRUSTED_CONTEXTS"]) {
      if (level) out[`setAccessLevel(${level})`] = (await send({ op: "setAccessLevel", level })).reply;
      const page = await Tab.open(browser.cdp, server.url);
      const raw = await page.waitFor("document.documentElement.getAttribute('data-f03g')", 10000);
      out[level ?? "default"] = JSON.parse(raw);
      await page.close();
    }
  } finally {
    await server.close();
  }
  results.contentScript = out;
}

async function variants() {
  log(`variants: ${RESTARTS} forced restarts each`);
  const names = ["plain-session", "split-offscreen", "wrap-offscreen", "wrap-idb", "split-idb", "wrap-memory", "split-memory"];
  const out = {};
  // Baseline: restart cost with no slot at all.
  await send({ op: "lock" });
  const base = [];
  for (let i = 0; i < RESTARTS; i++) {
    await stopWorker();
    base.push((await send({ op: "status" })).ms);
  }
  out.baseline = { note: "status after forced stop, no slot", e2eMs: stats(base) };
  for (const v of names) {
    const u = (await send({ op: "unlock", variant: v })).reply;
    if (u.error) throw new Error(u.error);
    const stored = await session("slot");
    const storedJson = JSON.stringify(stored);
    const r = {
      sessionHolds: stored.slot,
      urkInSessionInPlain: storedJson.includes(u.urkHex),
      runs: [],
    };
    for (let i = 0; i < RESTARTS; i++) {
      await stopWorker();
      const before = await contexts();
      const s = await send({ op: "status" });
      r.runs.push({
        contextsWhileStopped: before,
        e2eMs: s.ms,
        unlocked: s.reply.unlocked,
        sameUrk: s.reply.urkHex === u.urkHex,
        restoreMs: s.reply.restore.restoreMs,
        sinceScriptStartMs: s.reply.restore.sinceScriptStartMs,
        why: s.reply.restore.why,
      });
      if (!s.reply.unlocked) break; // a locked vault stays locked
    }
    r.allRestored = r.runs.length === RESTARTS && r.runs.every((x) => x.unlocked && x.sameUrk);
    r.e2eMs = stats(r.runs.map((x) => x.e2eMs));
    r.restoreMs = stats(r.runs.map((x) => x.restoreMs));
    r.sinceScriptStartMs = stats(r.runs.map((x) => x.sinceScriptStartMs));
    r.firstFailure = r.runs.find((x) => !x.unlocked)?.why ?? null;
    out[v] = r;
    log(`  ${v}: restored=${r.allRestored} e2e median=${r.e2eMs.median} ms ${r.firstFailure ?? ""}`);
  }
  await send({ op: "lock" });
  results.variants = out;
}

// Idle termination and what survives it. `withPort`: the probe holds an idle
// runtime.Port to the worker.
async function idle(withPort) {
  const label = withPort ? "idleWithOpenPort" : "idle";
  log(label);
  const u = (await send({ op: "unlock", variant: "split-offscreen" })).reply;
  await send({ op: "bump" });
  await send({ op: "alarm", name: `wake-${label}`, delayInMinutes: 0.75 });
  if (withPort) {
    await tab.evaluate("f03g.connect()");
    await tab.evaluate("f03g.portPost('hello')");
  }
  const lastMsg = Date.now();
  const t = sw.transitions.length;
  let stoppedAt = null;
  while (Date.now() - lastMsg < 75000) {
    await sleep(250);
    const s = sw.transitions.slice(t).find((x) => x.status === "stopped");
    if (s) {
      stoppedAt = s.at;
      break;
    }
  }
  const out = { idleUntilStopMs: stoppedAt ? stoppedAt - lastMsg : null };
  out.contextsAfterStop = await contexts();
  if (withPort) out.port = await tab.evaluate("f03g.portState()");
  if (withPort && out.port?.disconnectedAt) out.portDisconnectAfterMs = out.port.disconnectedAt - lastMsg;
  // The alarm (45 s after it was set) must start a new instance by itself.
  const alarmDeadline = lastMsg + 75000;
  let alarm = null;
  while (Date.now() < alarmDeadline) {
    const { alarm_log = [] } = await session("alarm_log");
    alarm = alarm_log.find((a) => a.name === `wake-${label}`);
    if (alarm) break;
    await sleep(500);
  }
  out.alarm = alarm ? { firedAfterMs: alarm.at - lastMsg, newInstance: alarm.instance !== u.instance } : "did not fire";
  const s = await send({ op: "status" });
  out.afterRestart = {
    sameInstance: false,
    globalCounter: s.reply.counter,
    unlocked: s.reply.unlocked,
    sameUrk: s.reply.urkHex === u.urkHex,
    restore: s.reply.restore,
  };
  out.offscreen = (await send({ op: "offscreenPing" })).reply;
  results[label] = out;
  log(`  stopped after ${out.idleUntilStopMs} ms idle; alarm ${JSON.stringify(out.alarm)}`);
}

async function longTasks() {
  const out = {};
  for (const [id, apiEveryMs] of [
    ["timersOnly", 0],
    ["apiEvery10s", 10000],
  ]) {
    log(`long task ${id} (60 s)`);
    const t0 = Date.now();
    const tr = sw.transitions.length;
    await send({ op: "longTask", id, ms: 60000, apiEveryMs });
    await sleep(68000);
    const rec = (await session(`long_${id}`))[`long_${id}`];
    const stop = sw.transitions.slice(tr).find((x) => x.status === "stopped");
    out[id] = {
      completed: Boolean(rec?.done),
      record: rec,
      workerStoppedAfterMs: stop ? stop.at - t0 : null,
    };
    log(`  completed=${out[id].completed} stoppedAfter=${out[id].workerStoppedAfterMs}`);
  }
  results.longTasks = out;
}

async function offscreenReasons() {
  log("offscreen reasons");
  const out = {};
  await send({ op: "lock" });
  for (const reason of ["AUDIO_PLAYBACK", "WORKERS", "CLIPBOARD"]) {
    await send({ op: "offscreenClose" });
    await send({ op: "offscreenCreate", reason });
    const t0 = Date.now();
    const seen = [];
    while (Date.now() - t0 < 40000) {
      await sleep(5000);
      seen.push({ afterMs: Date.now() - t0, offscreen: (await contexts()).includes("OFFSCREEN_DOCUMENT") });
    }
    out[reason] = seen;
    log(`  ${reason}: ${seen.map((s) => (s.offscreen ? "+" : "-")).join("")}`);
  }
  results.offscreenReasons = out;
}

function extensionProcesses() {
  return processTree(profile)
    .filter((p) => p.command.includes("--extension-process"))
    .map(({ pid, rssKiB }) => ({ pid, rssKiB }));
}

async function memory() {
  log("memory");
  const out = {};
  await send({ op: "lock" });
  await send({ op: "offscreenClose" });
  await sleep(2000);
  out.withoutOffscreen = { extensionProcesses: extensionProcesses(), totalRssKiB: sum(processTree(profile)) };
  await send({ op: "unlock", variant: "split-offscreen" });
  await sleep(2000);
  out.withOffscreen = {
    extensionProcesses: extensionProcesses(),
    totalRssKiB: sum(processTree(profile)),
    offscreenHeap: (await send({ op: "offscreenPing" })).reply,
  };
  out.processCount = { without: out.withoutOffscreen.extensionProcesses.length, with: out.withOffscreen.extensionProcesses.length };
  results.memory = out;
}
const sum = (procs) => procs.reduce((a, p) => a + p.rssKiB, 0);

// Writes markers, then searches the profile directory while the browser runs
// and again after it has exited.
async function diskCheckAndBrowserRestart() {
  log("disk check");
  const m = { session: newMarker("SESS"), local: newMarker("LOCAL"), idb: newMarker("IDB") };
  const plain = (await send({ op: "unlock", variant: "plain-session" })).reply;
  await send({ op: "markers", ...m });
  // The plain-session URK is copied to a second storage.session key so that
  // it stays there while the slot is replaced below.
  const plainKeep = newMarker("PLAINURK");
  await tab.evaluate(`chrome.storage.session.set({ plain_urk_copy: ${JSON.stringify(plain.urkHex)}, plain_marker: ${JSON.stringify(plainKeep)} })`);
  // wrap-idb puts a wrapping key into IndexedDB; the next unlock (split-idb)
  // deletes it again and stores share B there instead.
  const wrap = (await send({ op: "unlock", variant: "wrap-idb" })).reply;
  await sleep(5000);
  // Is the "non-extractable" CryptoKey stored in IndexedDB on disk?
  const wrapIdb = searchTree(profile, {
    wrapKeyRaw: Buffer.from(wrap.wrapKeyHex, "hex"),
    wrapKeyHex: wrap.wrapKeyHex,
    wrapUrkRaw: Buffer.from(wrap.urkHex, "hex"),
    wrapUrkHex: wrap.urkHex,
    wrapSlotCt: wrap.slot.ct,
  });
  log(`  wrap-idb unlocked: ${fmtHits(wrapIdb.hits)}`);
  const split = (await send({ op: "unlock", variant: "split-idb" })).reply;
  await sleep(5000);
  const needles = {
    sessionMarker: m.session,
    sessionPlainUrkHex: plain.urkHex,
    sessionMarker2: plainKeep,
    localMarker: m.local,
    idbMarker: m.idb,
    deletedWrapKeyRaw: Buffer.from(wrap.wrapKeyHex, "hex"),
    wrapUrkRaw: Buffer.from(wrap.urkHex, "hex"),
    wrapUrkHex: wrap.urkHex,
    wrapSlotCt: wrap.slot.ct,
    splitShareBRaw: Buffer.from(split.shareB, "hex"),
    splitShareAHex: split.shareA,
    splitUrkRaw: Buffer.from(split.urkHex, "hex"),
    splitUrkHex: split.urkHex,
  };
  const out = { what: "every regular file below the --user-data-dir, needles as UTF-8 and UTF-16LE (strings) or raw bytes" };
  out.wrapIdbUnlocked = wrapIdb;
  out.whileRunning = searchTree(profile, needles);
  await send({ op: "lock" });
  await sleep(5000);
  out.afterLock = searchTree(profile, needles);
  // Unlocked again before exit, so that the restart below finds an orphaned
  // share B in IndexedDB without its storage.session half.
  await send({ op: "unlock", variant: "split-idb" });
  const offscreenBefore = (await contexts()).includes("OFFSCREEN_DOCUMENT");
  await closeChrome(browser);
  out.afterExit = searchTree(profile, needles);
  for (const k of ["whileRunning", "afterLock", "afterExit"]) log(`  ${k}: ${fmtHits(out[k].hits)}`);
  results.disk = out;

  log("browser restart");
  await start();
  const sess = await session();
  results.browserRestart = {
    note: "same profile; a CDP-loaded unpacked extension does not survive a browser restart, so it was loaded again from the same path (same ID, same storage directories): this step cannot separate 'browser restart' from 'extension loaded again'",
    installedRecord: sess.installed ?? null,
    offscreenBefore,
    sessionKeysAfter: Object.keys(sess),
    localAfter: Object.keys(await tab.evaluate("f03g.local()")),
    idbShareOrKeyStillThere: (await send({ op: "idbHasKey" })).reply.hasKey,
    status: (await send({ op: "status" })).reply.restore,
    contexts: await contexts(),
  };
  await send({ op: "lock" });
}
const fmtHits = (h) =>
  Object.entries(h)
    .map(([k, v]) => `${k}=${v.length ? v.join("|") : "-"}`)
    .join(" ");

async function reloadAndUpdate() {
  const out = {};
  for (const [label, version] of [
    ["reload", null],
    ["update", "1.0.1"],
  ]) {
    log(label);
    const u = (await send({ op: "unlock", variant: "split-offscreen" })).reply;
    await tab.evaluate("chrome.storage.session.set({ survivor: 'x' })");
    if (version) buildExtension("chrome", extDir, { version });
    await browser.cdp.send("Extensions.loadUnpacked", { path: extDir });
    await sleep(1500);
    await openProbe();
    const sess = await session();
    const s = await send({ op: "status" });
    out[label] = {
      sessionKeysAfter: Object.keys(sess),
      installed: (await tab.evaluate("f03g.local('installed')")).installed,
      unlocked: s.reply.unlocked,
      sameUrk: s.reply.urkHex === u.urkHex,
      restore: s.reply.restore,
      contexts: await contexts(),
      idbShareOrKeyStillThere: (await send({ op: "idbHasKey" })).reply.hasKey,
    };
  }
  results.reloadAndUpdate = out;
}

// --- Main -----------------------------------------------------------------------

try {
  await start();
  results.workerContexts = await contexts();
  await quota();
  await contentScriptAccess();
  await variants();
  await memory();
  if (!QUICK) {
    await idle(false);
    await idle(true);
    await longTasks();
    await offscreenReasons();
  }
  await diskCheckAndBrowserRestart();
  await reloadAndUpdate();
  results.workerTransitions = sw.transitions.length;
  results.finished = new Date().toISOString();
} catch (e) {
  results.error = String(e?.stack ?? e);
  log("ERROR", results.error);
  process.exitCode = 1;
} finally {
  if (browser) await closeChrome(browser).catch(() => {});
  const p = saveResults(QUICK ? "chrome-quick" : "chrome", results);
  log(`results: ${p}`);
}
