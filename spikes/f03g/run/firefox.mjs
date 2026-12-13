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
  firefoxExecutable,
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
    // macOS: the ADR 0008 wrapper (critique round 3, MIN-7).
    executablePath: firefoxExecutable(firefox),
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
const rpc = (msg) => ev(`f03g.rpc(${JSON.stringify(msg)})`);
const holdState = async () => (await send({ op: "holdState" })).reply;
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
  await send({ op: "unlock", variant: "memory-keepalive" });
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
  // memory-keepalive (the Firefox choice) and split-memory are expected to
  // lock on a forced stop: the URK / share B lives only in the event page.
  const names = ["plain-session", "memory-keepalive", "split-idb", "split-memory"];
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
    const r = {
      sessionHolds: Object.keys(stored.slot ?? {}),
      urkInSessionInPlain: JSON.stringify(stored).includes(JSON.stringify(Array.from(Buffer.from(u.urkHex, "hex")))),
      runs: [],
    };
    for (let i = 0; i < RESTARTS; i++) {
      await stopBackground();
      const s = await send({ op: "status" });
      r.runs.push({
        e2eMs: s.ms,
        unlocked: s.reply.unlocked,
        sameUrk: s.reply.oracle.urkHex === u.urkHex,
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
    sameUrk: s.reply.oracle.urkHex === u.urkHex,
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
  // Control: storage.session content must never be found on disk.
  await ev(`browser.storage.session.set({ plain_urk_copy: ${JSON.stringify(plain.urkHex)} })`);
  // split-idb (rejected): share B in IndexedDB, found on disk (positive control).
  const idbU = (await send({ op: "unlock", variant: "split-idb" })).reply;
  await sleep(5000);
  const idbControl = searchTree(profile, { idbShareBRaw: Buffer.from(idbU.shareBHex, "hex") });
  // The chosen design: URK only in event-page memory, PIN slot in storage.session.
  const mk = (await send({ op: "unlock", variant: "memory-keepalive" })).reply;
  const pin = (await rpc({ op: "pinSet", pin: "482916" })).reply;
  await sleep(5000);
  const needles = {
    sessionMarker: m.session,
    sessionPlainUrkHex: plain.urkHex,
    localMarker: m.local,
    idbMarker: m.idb,
    urkRaw: Buffer.from(mk.urkHex, "hex"),
    urkHex: mk.urkHex,
    pinCtRaw: Buffer.from(pin.oracle.pinCtHex, "hex"),
    deletedIdbShareBRaw: Buffer.from(idbU.shareBHex, "hex"),
  };
  const out = { what: "every regular file below the profile directory, mozLz4 files also decompressed; needles as UTF-8 and UTF-16LE (strings) or raw bytes" };
  out.splitIdbControl = idbControl;
  out.whileRunning = searchTree(profile, needles);
  await send({ op: "lock" });
  await sleep(5000);
  out.afterLock = searchTree(profile, needles);
  // Unlocked again before exit (split-idb), so that the restart below finds an
  // orphaned share B in IndexedDB without its storage.session half.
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
    idbShareStillThere: (await holdState()).idbHold,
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
      sameUrk: s.reply.oracle.urkHex === u.urkHex,
      restore: s.reply.restore,
      idbShareStillThere: (await holdState()).idbHold,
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

// Firefox 162: when does a woken event page stop? (Found while building the
// endurance test: the waking event did not arm the idle timer.)
async function wakeIdle() {
  log("wake/idle timing");
  const out = {};
  const poll = async (ms) => {
    const t = Date.now();
    while (Date.now() - t < ms) {
      if ((await bgStatus()) === "STOPPED") return Date.now() - t;
      await sleep(250);
    }
    return null;
  };
  await send({ op: "ping" });
  out.runningPageStopsAfterMs = await poll(45000);
  await send({ op: "ping" }); // wakes the page
  out.wokenPageStopsAfterMs = await poll(45000);
  await send({ op: "ping" }); // next event to the woken page
  out.afterNextEventStopsAfterMs = await poll(45000);
  results.wakeIdle = out;
  log(`  ${JSON.stringify(out)}`);
}

// The chosen design over a few minutes (the 2-hour run is endurance-firefox.mjs).
async function keepalive(minutes) {
  log(`keepalive (memory-keepalive, ${minutes} min, no messages)`);
  const u = (await send({ op: "unlock", variant: "memory-keepalive" })).reply;
  const st0 = (await send({ op: "status" })).reply;
  const t0 = Date.now();
  const states = [];
  while (Date.now() - t0 < minutes * 60000) {
    await sleep(2000);
    const s = await bgStatus();
    if (states.at(-1)?.s !== s) states.push({ s, atMs: Date.now() - t0 });
  }
  const { ka } = await session("ka");
  const st1 = (await send({ op: "status" })).reply;
  results.keepalive = {
    minutes,
    backgroundStates: states,
    heartbeat: ka ? { n: ka.n, ageMs: Date.now() - ka.at, sameInstance: ka.instance === st0.instance } : null,
    after: { sameInstance: st1.instance === st0.instance, unlocked: st1.unlocked, sameUrk: st1.oracle.urkHex === u.urkHex },
  };
  await send({ op: "idleLock" });
  log(`  ${JSON.stringify(results.keepalive.after)} states=${JSON.stringify(states)}`);
}

// Page death means lock; the PIN slot (storage.session, no pepper) re-unlocks.
async function pinPath() {
  log("PIN path");
  const out = {};
  const u = (await send({ op: "unlock", variant: "memory-keepalive" })).reply;
  out.set = (await rpc({ op: "pinSet", pin: "482916" })).reply;
  out.pinSlotKeys = Object.keys((await session("pin_slot")).pin_slot ?? {});
  await stopBackground();
  const s = (await send({ op: "status" })).reply;
  out.afterPageDeath = { unlocked: s.unlocked, why: s.restore.why, pinSlotPresent: s.pinSlotPresent };
  await stopBackground();
  out.wrongAfterRestart = (await rpc({ op: "pinUnlock", pin: "000000" })).reply.why;
  await stopBackground();
  const ok = (await rpc({ op: "pinUnlock", pin: "482916" })).reply;
  const st = (await send({ op: "status" })).reply;
  out.reunlock = { ok: ok.ok, sameUrk: ok.oracle?.urkHex === u.urkHex, keepaliveRunning: st.keepalive, ms: ok.ms };
  await send({ op: "idleLock" });
  const tries = [];
  for (let i = 0; i < 6; i++) tries.push((await rpc({ op: "pinUnlock", pin: `00000${i}` })).reply.why);
  out.wrongSix = tries;
  out.afterSix = (await rpc({ op: "pinUnlock", pin: "482916" })).reply.why;
  await send({ op: "lock" });
  results.pin = out;
  log(`  ${JSON.stringify(out.afterPageDeath)} ${JSON.stringify(out.reunlock)} six=${out.afterSix}`);
}

// Content scripts and other extension pages against the chosen design.
async function attacks() {
  log("attacks");
  const out = {};
  const u = (await send({ op: "unlock", variant: "memory-keepalive" })).reply;
  // An extension page (XSS) can reach the event page's window: documented
  // residual, same as asking the background for vault data.
  out.extensionPageGetBackgroundPage = await ev(
    `(() => { const w = browser.extension.getBackgroundPage(); return w ? { reachable: true, urkGlobal: typeof w.urk } : { reachable: false }; })()`,
  );
  const server = await startPageServer();
  try {
    const page = await ctx.newPage();
    await page.goto(server.url);
    await page.waitForFunction(() => document.documentElement.hasAttribute("data-f03g"), null, { timeout: 10000 });
    out.contentScript = JSON.parse(await page.evaluate(() => document.documentElement.getAttribute("data-f03g")));
    await page.close();
  } catch (e) {
    out.contentScriptError = String(e?.message ?? e).split("\n")[0];
  } finally {
    await server.close();
  }
  const st = (await send({ op: "status" })).reply;
  out.stillUnlocked = st.unlocked && st.oracle.urkHex === u.urkHex;
  await send({ op: "lock" });
  results.attacks = out;
}

// Crash while unlocked (critique ff-critic.mjs "linger"): SIGKILL the browser
// and search the profile for the URK and the PIN slot.
async function crashWhileUnlocked() {
  log("crash while unlocked");
  const u = (await send({ op: "unlock", variant: "memory-keepalive" })).reply;
  const pin = (await rpc({ op: "pinSet", pin: "482916" })).reply;
  await sleep(3000);
  const { execFileSync } = await import("node:child_process");
  const pids = execFileSync("pgrep", ["-f", profile], { encoding: "utf8" }).trim().split("\n").filter(Boolean);
  for (const pid of pids) {
    try {
      process.kill(Number(pid), "SIGKILL");
    } catch {
      // gone
    }
  }
  await sleep(2000);
  rdp = null;
  ctx = null;
  results.crash = {
    killed: pids.length,
    disk: searchTree(profile, {
      urkRaw: Buffer.from(u.urkHex, "hex"),
      urkHex: u.urkHex,
      pinCtRaw: Buffer.from(pin.oracle.pinCtHex, "hex"),
    }),
  };
  log(`  ${fmtHits(results.crash.disk.hits)}`);
}

// --- Main -----------------------------------------------------------------------

try {
  await start();
  results.contextsAtStart = await contexts();
  // Screen-lock signal: Firefox's idle API has no "locked" state on any
  // platform we can test; record what it offers.
  results.idleApi = (await send({ op: "idleApi" })).reply;
  await quota();
  await contentScriptAccess();
  await variants();
  await pinPath();
  await attacks();
  await memory();
  if (!QUICK) {
    await idle(false);
    await idle(true);
    await longTasks();
    await wakeIdle();
    await keepalive(3);
  }
  await diskCheckAndBrowserRestart();
  await reloadAndUpdate();
  if (!QUICK) await persistentFlag();
  await crashWhileUnlocked();
  results.finished = new Date().toISOString();
} catch (e) {
  results.error = String(e?.stack ?? e);
  log("ERROR", results.error);
  process.exitCode = 1;
} finally {
  await stop().catch(() => {});
  const p = saveResults(QUICK ? "round3/firefox-quick" : "round3/firefox", results);
  log(`results: ${p}`);
}
