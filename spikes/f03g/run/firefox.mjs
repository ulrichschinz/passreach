// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g Firefox runner. Playwright only starts Firefox (its pinned build,
// headless) with the Remote Debugging Protocol enabled; the probe add-on is
// installed as a temporary add-on over RDP, and the probe page is driven over
// RDP as well (Playwright's Firefox cannot open moz-extension:// pages).
//
//   node run/firefox.mjs            all experiments (about 7 minutes)
//   node run/firefox.mjs --quick    skip the long waits
//   F03G_RESTARTS=20 ...            restarts per variant for the timing table

import { existsSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { firefox } from "playwright";
import {
  buildExtension,
  log,
  newMarker,
  processTree,
  repoDir,
  saveResults,
  searchTree,
  sleep,
  startPageServer,
  stats,
  tempDir,
} from "./lib.mjs";
import { freePort, Rdp } from "./rdp.mjs";

const QUICK = process.argv.includes("--quick");
const RESTARTS = Number(process.env.F03G_RESTARTS ?? 10);
const ADDON_ID = "f03g@passreach";
const UUID = "0f03a000-0000-4000-8000-00000000f03a"; // fixed via extensions.webextensions.uuids
const ORIGIN = `moz-extension://${UUID}/`;
const extDir = join(realpathSync(tempDir("firefox-ext")), "ext");
const profile = realpathSync(tempDir("firefox-profile"));
buildExtension("firefox", extDir);

// On macOS use the wrapper from ADR 0008 when it has been built.
const macWrapper = join(repoDir, "target/playwright-firefox-macos/firefox");
const executablePath = process.platform === "darwin" && existsSync(macWrapper) ? macWrapper : undefined;
const results = {
  browser: "firefox",
  executable: executablePath ?? firefox.executablePath(),
  started: new Date().toISOString(),
  profile,
  quick: QUICK,
};

let ctx = null;
let rdp = null;
let probe = null; // { console } of the probe tab
let webPage = null; // Playwright page that becomes the probe tab

async function start({ install = true } = {}) {
  const port = await freePort();
  ctx = await firefox.launchPersistentContext(profile, {
    headless: true,
    executablePath,
    args: ["-start-debugger-server", String(port)],
    firefoxUserPrefs: {
      "devtools.debugger.remote-enabled": true,
      "devtools.chrome.enabled": true,
      "devtools.debugger.prompt-connection": false,
      "extensions.webextensions.uuids": JSON.stringify({ [ADDON_ID]: UUID }),
    },
  });
  results.version ??= ctx.browser()?.version() ?? null;
  rdp = await Rdp.connect(port);
  results.rdpTraits ??= Object.keys(rdp.greeting.traits ?? {}).length;
  if (install) {
    await rdp.installTemporaryAddon(extDir);
    await openProbe();
  }
}

async function openProbe() {
  // Firefox closes extension tabs when the add-on reloads, so use a new tab.
  webPage = await ctx.newPage();
  await webPage.goto("about:blank");
  let t = await rdp.tabTarget("about:blank");
  await rdp.request(t.target, "navigateTo", { url: `${ORIGIN}probe.html` });
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    t = await rdp.tabTarget(`${ORIGIN}probe.html`);
    if (t) {
      try {
        if ((await rdp.evalRaw(t.console, "document.documentElement.dataset.ready")) === "1") break;
      } catch {
        // not ready
      }
    }
  }
  if (!t) throw new Error("probe tab did not open");
  probe = t;
}

async function stop() {
  rdp?.close();
  rdp = null;
  if (ctx) await ctx.close();
  ctx = null;
}

const ev = (expr, timeoutMs) => rdp.evaluate(probe.console, expr, timeoutMs);
const send = (msg) => ev(`f03g.send(${JSON.stringify(msg)})`);
const session = (keys = null) => ev(`f03g.session(${JSON.stringify(keys)})`);
const contexts = async () => (await ev("f03g.contexts()")).types ?? null;
const bgStatus = async () => (await rdp.addonDescriptor(ADDON_ID))?.backgroundScriptStatus ?? null;

async function waitBg(want, timeoutMs) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    if ((await bgStatus()) === want) return Date.now();
    await sleep(50);
  }
  throw new Error(`background did not reach ${want} within ${timeoutMs} ms`);
}

// What about:debugging's "Terminate background script" does.
async function stopBackground() {
  await rdp.terminateBackgroundScript(ADDON_ID);
  await waitBg("STOPPED", 5000);
}

// --- Experiments --------------------------------------------------------------

async function quota() {
  log("quota");
  results.quota = (await send({ op: "quota" })).reply;
}

async function contentScriptAccess() {
  log("content-script access");
  await send({ op: "unlock", variant: "split-idb" });
  const server = await startPageServer();
  const out = {};
  try {
    out["setAccessLevel(TRUSTED_AND_UNTRUSTED_CONTEXTS)"] = (
      await send({ op: "setAccessLevel", level: "TRUSTED_AND_UNTRUSTED_CONTEXTS" })
    ).reply;
    const page = await ctx.newPage();
    await page.goto(server.url);
    await page.waitForFunction(() => document.documentElement.hasAttribute("data-f03g"), null, { timeout: 10000 });
    out.default = JSON.parse(await page.evaluate(() => document.documentElement.getAttribute("data-f03g")));
    await page.close();
  } catch (e) {
    out.error = String(e?.message ?? e).split("\n")[0];
  } finally {
    await server.close();
  }
  results.contentScript = out;
}

async function variants() {
  log(`variants: ${RESTARTS} forced restarts each`);
  const names = ["plain-session", "wrap-idb", "split-idb", "wrap-memory", "split-memory"];
  const out = {};
  await send({ op: "lock" });
  const base = [];
  for (let i = 0; i < RESTARTS; i++) {
    await stopBackground();
    base.push((await send({ op: "status" })).ms);
  }
  out.baseline = { note: "status after forced stop, no slot", e2eMs: stats(base) };
  for (const v of names) {
    const u = (await send({ op: "unlock", variant: v })).reply;
    if (u.error) throw new Error(u.error);
    const stored = await session("slot");
    const r = { sessionHolds: stored.slot, urkInSessionInPlain: JSON.stringify(stored).includes(u.urkHex), runs: [] };
    for (let i = 0; i < RESTARTS; i++) {
      await stopBackground();
      const s = await send({ op: "status" });
      r.runs.push({
        e2eMs: s.ms,
        unlocked: s.reply.unlocked,
        sameUrk: s.reply.urkHex === u.urkHex,
        restoreMs: s.reply.restore.restoreMs,
        sinceScriptStartMs: s.reply.restore.sinceScriptStartMs,
        why: s.reply.restore.why,
      });
      if (!s.reply.unlocked) break;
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

// Polls the background status over RDP (does not wake the event page).
async function waitUntilStopped(sinceMs, limitMs) {
  while (Date.now() - sinceMs < limitMs) {
    if ((await bgStatus()) === "STOPPED") return Date.now();
    await sleep(250);
  }
  return null;
}

async function idle(withPort) {
  const label = withPort ? "idleWithOpenPort" : "idle";
  log(label);
  const u = (await send({ op: "unlock", variant: "split-idb" })).reply;
  await send({ op: "bump" });
  await send({ op: "alarm", name: `wake-${label}`, delayInMinutes: 0.75 });
  if (withPort) {
    await ev("f03g.connect()");
    await ev("f03g.portPost('hello')");
  }
  const lastMsg = Date.now();
  const stoppedAt = await waitUntilStopped(lastMsg, 75000);
  const out = { idleUntilStopMs: stoppedAt ? stoppedAt - lastMsg : null, pollIntervalMs: 250 };
  out.contextsAfterStop = await contexts();
  if (withPort) {
    out.port = await ev("f03g.portState()");
    if (out.port?.disconnectedAt) out.portDisconnectAfterMs = out.port.disconnectedAt - lastMsg;
  }
  let alarm = null;
  while (Date.now() < lastMsg + 75000) {
    const { alarm_log = [] } = await session("alarm_log");
    alarm = alarm_log.find((a) => a.name === `wake-${label}`);
    if (alarm) break;
    await sleep(500);
  }
  out.alarm = alarm ? { firedAfterMs: alarm.at - lastMsg, newInstance: alarm.instance !== u.instance } : "did not fire";
  out.lastSuspend = (await session("last_suspend")).last_suspend ?? null;
  const s = await send({ op: "status" });
  out.afterRestart = {
    globalCounter: s.reply.counter,
    unlocked: s.reply.unlocked,
    sameUrk: s.reply.urkHex === u.urkHex,
    restore: s.reply.restore,
  };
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
    await send({ op: "longTask", id, ms: 60000, apiEveryMs });
    const stoppedAt = await waitUntilStopped(t0, 68000);
    if (Date.now() - t0 < 68000) await sleep(68000 - (Date.now() - t0));
    const rec = (await session(`long_${id}`))[`long_${id}`];
    out[id] = { completed: Boolean(rec?.done), record: rec, backgroundStoppedAfterMs: stoppedAt ? stoppedAt - t0 : null };
    log(`  completed=${out[id].completed} stoppedAfter=${out[id].backgroundStoppedAfterMs}`);
  }
  results.longTasks = out;
}

async function memory() {
  log("memory");
  const tree = processTree(profile);
  results.memory = {
    note: "Firefox has no offscreen document; the variants differ only in what lies in storage.session and IndexedDB",
    processes: tree.map(({ pid, rssKiB, command }) => ({ pid, rssKiB, kind: command.split(" ").pop() })),
    totalRssKiB: tree.reduce((a, p) => a + p.rssKiB, 0),
  };
}

async function diskCheckAndBrowserRestart() {
  log("disk check");
  const m = { session: newMarker("SESS"), local: newMarker("LOCAL"), idb: newMarker("IDB") };
  const plain = (await send({ op: "unlock", variant: "plain-session" })).reply;
  await send({ op: "markers", ...m });
  // The plain-session URK is copied to a second storage.session key so that
  // it stays there while the slot is replaced below.
  const plainKeep = newMarker("PLAINURK");
  await ev(`browser.storage.session.set({ plain_urk_copy: ${JSON.stringify(plain.urkHex)}, plain_marker: ${JSON.stringify(plainKeep)} })`);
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
  const out = { what: "every regular file below the profile directory, mozLz4 files also decompressed; needles as UTF-8 and UTF-16LE (strings) or raw bytes" };
  out.wrapIdbUnlocked = wrapIdb;
  out.whileRunning = searchTree(profile, needles);
  await send({ op: "lock" });
  await sleep(5000);
  out.afterLock = searchTree(profile, needles);
  // Unlocked again before exit, so that the restart below finds an orphaned
  // share B in IndexedDB without its storage.session half.
  await send({ op: "unlock", variant: "split-idb" });
  await stop();
  out.afterExit = searchTree(profile, needles);
  for (const k of ["whileRunning", "afterLock", "afterExit"]) log(`  ${k}: ${fmtHits(out[k].hits)}`);
  results.disk = out;

  log("browser restart");
  await start({ install: false });
  const present = Boolean(await rdp.addonDescriptor(ADDON_ID));
  if (!present) await rdp.installTemporaryAddon(extDir);
  await openProbe();
  const sess = await session();
  results.browserRestart = {
    note: "a temporary add-on is removed when Firefox exits; it was installed again from the same path with the same ID and UUID, so this step cannot separate 'browser restart' from 'add-on installed again'",
    addonPresentAfterRestart: present,
    installedRecord: sess.installed ?? null,
    sessionKeysAfter: Object.keys(sess),
    localAfter: Object.keys(await ev("f03g.local()")),
    idbShareOrKeyStillThere: (await send({ op: "idbHasKey" })).reply.hasKey,
    status: (await send({ op: "status" })).reply.restore,
  };
  await send({ op: "lock" });
}
const fmtHits = (h) =>
  Object.entries(h)
    .map(([k, v]) => `${k}=${v.length ? v.join("|") : "-"}`)
    .join(" ");

async function reloadAndUpdate() {
  const out = {};
  for (const [label, patch] of [
    ["reload", null],
    ["update", { version: "1.0.1" }],
  ]) {
    log(label);
    const u = (await send({ op: "unlock", variant: "split-idb" })).reply;
    await ev("browser.storage.session.set({ survivor: 'x' })");
    if (patch) buildExtension("firefox", extDir, patch);
    await rdp.installTemporaryAddon(extDir);
    await sleep(1000);
    await openProbe();
    const sess = await session();
    const s = await send({ op: "status" });
    out[label] = {
      sessionKeysAfter: Object.keys(sess),
      installed: (await ev("f03g.local('installed')")).installed,
      unlocked: s.reply.unlocked,
      sameUrk: s.reply.urkHex === u.urkHex,
      restore: s.reply.restore,
      idbShareOrKeyStillThere: (await send({ op: "idbHasKey" })).reply.hasKey,
    };
  }
  results.reloadAndUpdate = out;
}

// Firefox MV3 has no persistent background; check what "persistent": true does.
async function persistentFlag() {
  log("background.persistent = true (60 s)");
  buildExtension("firefox", extDir, {
    version: "1.0.2",
    background: { scripts: ["background.js"], persistent: true },
  });
  const addon = await rdp.installTemporaryAddon(extDir);
  await sleep(1000);
  await openProbe();
  const d = await rdp.addonDescriptor(ADDON_ID);
  await send({ op: "ping" });
  const t0 = Date.now();
  const stoppedAt = await waitUntilStopped(t0, 60000);
  results.persistentFlag = {
    installReply: addon,
    descriptorPersistent: d?.persistentBackgroundScript ?? null,
    warnings: d?.warnings ?? null,
    stoppedAfterMs: stoppedAt ? stoppedAt - t0 : null,
  };
  log(`  stoppedAfter=${results.persistentFlag.stoppedAfterMs} warnings=${JSON.stringify(d?.warnings)}`);
}

// --- Main -----------------------------------------------------------------------

try {
  await start();
  results.contextsAtStart = await contexts();
  await quota();
  await contentScriptAccess();
  await variants();
  await memory();
  if (!QUICK) {
    await idle(false);
    await idle(true);
    await longTasks();
  }
  await diskCheckAndBrowserRestart();
  await reloadAndUpdate();
  if (!QUICK) await persistentFlag();
  results.finished = new Date().toISOString();
} catch (e) {
  results.error = String(e?.stack ?? e);
  log("ERROR", results.error);
  process.exitCode = 1;
} finally {
  await stop().catch(() => {});
  const p = saveResults(QUICK ? "firefox-quick" : "firefox", results);
  log(`results: ${p}`);
}
