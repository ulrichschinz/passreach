// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Adopted unchanged in logic from the security critique, round 2 (the
// critic's /private/tmp/f03g-critic-r2/ff-r2.mjs). Only changed: the spike directory
// is found relative to this file, and the output goes to
// results/round3/critic/. Re-run against the round-3 fixes:
//   node run/critic-r2-firefox.mjs
// F-03g critique round 2, Firefox (memory-keepalive). Attacker = script in an extension page.
//  P) parallel PIN attempts: the failure counter is a read-modify-write in storage.session.
//  X) extension page: read PIN slot, reset its failure counter, hook the event page's
//     crypto.subtle.decrypt via getBackgroundPage() and capture the URK at the next PIN unlock.
const W = (await import("node:path")).resolve((await import("node:url")).fileURLToPath(new URL("..", import.meta.url)));
const OUT = `${W}/results/round3/critic`;
(await import("node:fs")).mkdirSync(OUT, { recursive: true });
const { join } = await import("node:path");
const { realpathSync, writeFileSync } = await import("node:fs");
const { firefox } = await import(`${W}/node_modules/playwright/index.mjs`);
const { buildExtension, firefoxExecutable, log, sleep, tempDir } = await import(`${W}/run/lib.mjs`);
const { freePort, Rdp } = await import(`${W}/run/rdp.mjs`);

const ADDON_ID = "f03g@passreach";
const UUID = "0f03a000-0000-4000-8000-00000000c21c";
const ORIGIN = `moz-extension://${UUID}/`;
const extDir = join(realpathSync(tempDir("ffcrit-ext")), "ext");
const profile = realpathSync(tempDir("ffcrit-profile"));
buildExtension("firefox", extDir);
const R = {};
let ctx, rdp, probe;
try {
  const port = await freePort();
  ctx = await firefox.launchPersistentContext(profile, {
    // macOS: the ADR 0008 wrapper (critique round 3, MIN-7).
    executablePath: firefoxExecutable(firefox),
    headless: true,
    args: ["-start-debugger-server", String(port)],
    firefoxUserPrefs: {
      "devtools.debugger.remote-enabled": true, "devtools.chrome.enabled": true, "devtools.debugger.prompt-connection": false,
      "extensions.webextensions.uuids": JSON.stringify({ [ADDON_ID]: UUID }),
    },
  });
  R.version = ctx.browser()?.version() ?? null;
  rdp = await Rdp.connect(port);
  await rdp.installTemporaryAddon(extDir);
  const page = await ctx.newPage();
  await page.goto("about:blank");
  let t = await rdp.tabTarget("about:blank");
  await rdp.request(t.target, "navigateTo", { url: `${ORIGIN}probe.html` });
  for (let i = 0; i < 100; i++) {
    await sleep(100);
    t = await rdp.tabTarget(`${ORIGIN}probe.html`);
    if (t) { try { if ((await rdp.evalRaw(t.console, "document.documentElement.dataset.ready")) === "1") break; } catch {} }
  }
  probe = t;
  const ev = (e, ms) => rdp.evaluate(probe.console, e, ms);
  const send = async (m) => (await ev(`f03g.send(${JSON.stringify(m)})`)).reply;
  const rpc = async (m) => (await ev(`f03g.rpc(${JSON.stringify(m)})`)).reply;

  // --- P: parallel PIN attempts ---
  const u = await send({ op: "unlock", variant: "memory-keepalive" });
  await rpc({ op: "pinSet", pin: "482916" });
  await send({ op: "idleLock" });
  R.parallel = await ev(`(async () => {
    const pins = Array.from({ length: 12 }, (_, i) => String(100000 + i)); pins.push("482916");
    const rs = await Promise.all(pins.map((pin) => { const p = browser.runtime.connect({ name: "x" });
      return new Promise((res) => { p.onMessage.addListener((m) => { res({ pin, r: m.reply }); p.disconnect(); }); p.postMessage({ rpc: 1, msg: { op: "pinUnlock", pin } }); }); }));
    return rs.map((x) => x.pin + ": " + (x.r.ok ? "OK same=" + (x.r.oracle.urkHex === ${JSON.stringify(u.urkHex)}) : x.r.why + (x.r.failures ? " f=" + x.r.failures : "")));
  })()`, 120000);
  log("parallel", JSON.stringify(R.parallel));

  // --- X: extension-page attacker while the vault is locked (idle lock, PIN slot kept) ---
  await send({ op: "idleLock" });
  R.attacker = await ev(`(async () => {
    const out = {};
    const { pin_slot } = await browser.storage.session.get("pin_slot");
    out.pinSlotReadable = Boolean(pin_slot) && Object.keys(pin_slot);
    // counter reset: unlimited online guesses
    await browser.storage.session.set({ pin_slot: { ...pin_slot, failures: 0 } });
    // hook the event page realm (page must be loaded; getBackgroundPage wakes it)
    const bg = await browser.runtime.getBackgroundPage();
    globalThis.capX = [];
    try {
      const S = bg.crypto.subtle; const orig = S.decrypt.bind(S);
      S.decrypt = async (...a) => { const r = await orig(...a); try { capX.push(Array.from(new Uint8Array(r), (b) => b.toString(16).padStart(2, "0")).join("")); } catch {} return r; };
      out.hook = "installed on bg.crypto.subtle.decrypt";
    } catch (e) { out.hook = "refused: " + e; }
    try { out.urkGlobal = typeof bg.urk; } catch (e) { out.urkGlobal = String(e); }
    return out;
  })()`);
  // 6 wrong guesses after counter resets by the attacker, then the user's PIN unlock.
  const wrongs = [];
  for (let i = 0; i < 6; i++) {
    wrongs.push((await rpc({ op: "pinUnlock", pin: String(200000 + i) })).why);
    if (i === 3) await ev(`browser.storage.session.get("pin_slot").then(({ pin_slot }) => browser.storage.session.set({ pin_slot: { ...pin_slot, failures: 0 } }))`);
  }
  R.wrongWithResets = wrongs;
  const ok = await rpc({ op: "pinUnlock", pin: "482916" });
  R.userPinUnlock = ok.ok;
  R.captured = await ev("capX");
  R.urkCaptured = R.captured.includes(u.urkHex);
  await send({ op: "lock" });
} catch (e) {
  R.error = String(e?.stack ?? e);
  process.exitCode = 1;
} finally {
  try { rdp?.close(); } catch {}
  if (ctx) await ctx.close().catch(() => {});
  writeFileSync(`${OUT}/ff-r2.json`, JSON.stringify(R, null, 1));
  console.log(JSON.stringify(R, null, 1));
  if (R.urkCaptured) process.exitCode = 1;
}
