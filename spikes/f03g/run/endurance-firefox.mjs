// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03g Firefox endurance test for the chosen design (memory-keepalive):
// the URK lives only in event-page memory, and while the vault is unlocked a
// keepalive makes an extension API call every 20 s. Shows that the page stays
// alive (same instance, still unlocked) for the whole run without any message
// from outside, then that the idle lock stops the keepalive, the page unloads
// about 30 s later, and the PIN re-unlocks it.
//
//   caffeinate -i node run/endurance-firefox.mjs            120 minutes
//   F03G_ENDURANCE_MIN=20 node run/endurance-firefox.mjs    round-3 run (20 min)
//   F03G_ENDURANCE_MIN=3 node run/endurance-firefox.mjs     short check
//
// The runner never messages the background during the hold phase. It polls
// the background state over RDP (`listAddons`, does not wake the page) every
// 5 s, and once a minute reads the keepalive heartbeat from storage.session
// through the probe page. Correction (critique round 2, m2): that read DOES
// wake a stopped Firefox event page (the critic's control run without a
// keepalive showed STOPPED at 30 s and RUNNING again at 60 s). It does not
// affect the endurance result, which requires the SAME instance throughout
// (`hold.after.sameInstance`, one heartbeat instance, `stoppedEver` false): a
// woken page is a new instance without the URK.

import { existsSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { firefox } from "playwright";
import { buildExtension, firefoxExecutable, log, repoDir, saveResults, searchTree, sleep, tempDir } from "./lib.mjs";
import { freePort, Rdp } from "./rdp.mjs";

const MINUTES = Number(process.env.F03G_ENDURANCE_MIN ?? 120);
const ADDON_ID = "f03g@passreach";
const UUID = "0f03a000-0000-4000-8000-0000000e0d00";
const ORIGIN = `moz-extension://${UUID}/`;
const extDir = join(realpathSync(tempDir("ff-endurance-ext")), "ext");
const profile = realpathSync(tempDir("ff-endurance-profile"));
buildExtension("firefox", extDir);
const macWrapper = join(repoDir, "target/playwright-firefox-macos/firefox");
const executablePath = process.platform === "darwin" && existsSync(macWrapper) ? macWrapper : undefined;
const results = { browser: "firefox", test: "endurance memory-keepalive", minutes: MINUTES, started: new Date().toISOString() };

let ctx = null;
let rdp = null;
let probe = null;

async function start() {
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
  results.version = ctx.browser()?.version() ?? null;
  rdp = await Rdp.connect(port);
  await rdp.installTemporaryAddon(extDir);
  const page = await ctx.newPage();
  await page.goto("about:blank");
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

const ev = (expr, ms) => rdp.evaluate(probe.console, expr, ms);
const send = async (msg) => (await ev(`f03g.send(${JSON.stringify(msg)})`)).reply;
const rpc = async (msg) => (await ev(`f03g.rpc(${JSON.stringify(msg)})`)).reply;
const session = (keys) => ev(`f03g.session(${JSON.stringify(keys)})`);
const bg = async () => (await rdp.addonDescriptor(ADDON_ID))?.backgroundScriptStatus ?? null;

try {
  await start();
  const u = await send({ op: "unlock", variant: "memory-keepalive" });
  const pin = await rpc({ op: "pinSet", pin: "482916" });
  await ev("f03g.rpcClose()");
  const st0 = await send({ op: "status" });
  results.unlock = { instance: st0.instance, pinSet: pin.ok, pepperHolder: pin.pepperHolder };
  log(`unlocked, instance ${st0.instance}; holding for ${MINUTES} min`);

  // --- Hold phase: no message to the background. -------------------------
  const t0 = Date.now();
  const end = t0 + MINUTES * 60000;
  const states = [];
  const beats = [];
  let polls = 0;
  let nextBeat = t0 + 60000;
  while (Date.now() < end) {
    await sleep(5000);
    const s = await bg();
    polls += 1;
    if (states.at(-1)?.s !== s) {
      states.push({ s, atMs: Date.now() - t0 });
      log(`background ${s} at ${Math.round((Date.now() - t0) / 1000)} s`);
    }
    if (Date.now() >= nextBeat) {
      nextBeat += 60000;
      const { ka } = await session("ka");
      beats.push({ atMs: Date.now() - t0, n: ka?.n ?? null, ageMs: ka ? Date.now() - ka.at : null, instance: ka?.instance ?? null });
      if (beats.length % 10 === 0) log(`  ${beats.length} min, heartbeat n=${ka?.n} age=${ka ? Date.now() - ka.at : "-"} ms`);
    }
  }
  const st1 = await send({ op: "status" });
  const ages = beats.map((b) => b.ageMs).filter((x) => x !== null);
  results.hold = {
    durationMs: Date.now() - t0,
    rdpPolls: polls,
    backgroundStates: states,
    stoppedEver: states.some((x) => x.s !== "RUNNING"),
    heartbeatSamples: beats.length,
    heartbeatInstances: [...new Set(beats.map((b) => b.instance))],
    heartbeatMaxAgeMs: ages.length ? Math.max(...ages) : null,
    lastHeartbeatN: beats.at(-1)?.n ?? null,
    heartbeats: beats,
    after: {
      sameInstance: st1.instance === st0.instance,
      unlocked: st1.unlocked,
      sameUrk: st1.oracle.urkHex === u.urkHex,
      keepalive: st1.keepalive,
    },
  };
  log(`hold done: ${JSON.stringify(results.hold.after)} stoppedEver=${results.hold.stoppedEver}`);
  results.diskWhileUnlocked = searchTree(profile, {
    urkRaw: Buffer.from(u.urkHex, "hex"),
    urkHex: u.urkHex,
    pinCtRaw: Buffer.from(pin.oracle.pinCtHex, "hex"),
  });

  // --- Idle lock: keepalive stops, page unloads, PIN re-unlocks. ---------
  await send({ op: "idleLock" });
  const tl = Date.now();
  let stoppedAt = null;
  while (Date.now() - tl < 90000) {
    if ((await bg()) === "STOPPED") {
      stoppedAt = Date.now();
      break;
    }
    await sleep(250);
  }
  // Firefox 162 quirk (measured, RESULTS.md §3): an event page does not always
  // arm its idle timer on the event it handles; it stopped 30 s after the
  // next one. So if it is still running, send one ping and wait again.
  let stoppedAfterPingMs = null;
  if (!stoppedAt) {
    const { ka: kaBefore } = await session("ka");
    await send({ op: "ping" });
    const tp = Date.now();
    while (Date.now() - tp < 75000) {
      if ((await bg()) === "STOPPED") {
        stoppedAfterPingMs = Date.now() - tp;
        break;
      }
      await sleep(250);
    }
    const { ka: kaAfter } = await session("ka");
    results.idleLockKeepaliveStopped = (kaBefore?.n ?? null) === (kaAfter?.n ?? null);
  }
  const sess = await session(["slot", "pin_slot", "ka"]);
  results.idleLock = {
    backgroundStoppedAfterMs: stoppedAt ? stoppedAt - tl : null,
    stoppedAfterFollowUpPingMs: stoppedAfterPingMs,
    slotLeft: Boolean(sess.slot),
    pinSlotLeft: Boolean(sess.pin_slot),
  };
  const wrong = await rpc({ op: "pinUnlock", pin: "000000" });
  const right = await rpc({ op: "pinUnlock", pin: "482916" });
  const st2 = await send({ op: "status" });
  results.idleLock.wrongPin = wrong.why;
  results.idleLock.pinReunlock = {
    ok: right.ok,
    sameUrk: right.oracle?.urkHex === u.urkHex,
    newInstance: st2.instance !== st0.instance,
    keepaliveRunning: st2.keepalive,
    ms: right.ms,
  };
  log(`idle lock: ${JSON.stringify(results.idleLock)}`);

  // --- Page death while unlocked: lock, then PIN re-unlock. --------------
  await rdp.terminateBackgroundScript(ADDON_ID);
  for (let i = 0; i < 100 && (await bg()) !== "STOPPED"; i++) await sleep(50);
  const st3 = await send({ op: "status" });
  const again = await rpc({ op: "pinUnlock", pin: "482916" });
  results.pageDeath = {
    unlockedAfterRestart: st3.unlocked,
    why: st3.restore.why,
    pinSlotSurvived: st3.pinSlotPresent,
    pinReunlock: { ok: again.ok, sameUrk: again.oracle?.urkHex === u.urkHex },
  };
  log(`page death: ${JSON.stringify(results.pageDeath)}`);
  await send({ op: "lock" });
  results.finished = new Date().toISOString();
} catch (e) {
  results.error = String(e?.stack ?? e);
  log("ERROR", results.error);
  process.exitCode = 1;
} finally {
  try {
    rdp?.close();
  } catch {
    // closed
  }
  if (ctx) await ctx.close().catch(() => {});
  const p = saveResults(`round3/firefox-endurance-${MINUTES}min`, results);
  log(`results: ${p}`);
}
