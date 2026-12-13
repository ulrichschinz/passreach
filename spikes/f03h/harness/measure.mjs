// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h measurement run. Builds the test extension with a fresh per-run
// token, starts the T-03 test sites and the control server, then for each
// browser environment loads the extension and runs the cases. Writes
// <out>/<env>.json (default out: results/fix4; round 1 stays in results/,
// fix rounds 1 to 3 in results/fix1/ to results/fix3/). Every browser and server it starts is stopped again.
//
// Usage: [F03H_PORT_OFFSET=1700] node harness/measure.mjs
//          [--env chromium,firefox,firefox-gesture] [--out <dir>]
//          [--only <prefix>[,<prefix>...]] [--headed]

import { PORTS } from "./ports.mjs";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { build } from "../build.mjs";
import { SITES_ROOT, startSitesWhenFree } from "./sites.mjs";
import { launchChromium, launchFirefox } from "./browsers.mjs";
import { startControl } from "./control.mjs";
import { attackCases, backgroundCases, benignCases, critiqueCases, gestureCases, keyboardCases, placementCases, popupCases, r2Cases, r3Cases, r4Cases, timingCases, vaultCases } from "./cases.mjs";

const here = import.meta.dirname;
const sitesHosts = join(SITES_ROOT, "hosts");

const argv = process.argv.slice(2);
const arg = (name, dflt) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : dflt);
const headed = argv.includes("--headed");
const only = arg("--only", "");
const envNames = arg("--env", "chromium,firefox,firefox-gesture").split(",");
const resultsDir = resolve(here, "..", arg("--out", "results/fix4"));

export const DEFAULT_CONFIG = {
  guard: true,
  topLayer: true,
  csDelayMs: 0,
  trigger: "click",
  bgDelay: 0,
  forceFallback: false,
  popupAutoCloseMs: 800,
  vault: "matches",
};

const ALL = ["gesture", "placement", "attack", "critique", "r2", "r3", "r4", "benign", "background", "vault", "popup", "keyboard", "timing"];
const GROUPS = {
  gesture: gestureCases,
  placement: placementCases,
  attack: attackCases,
  critique: critiqueCases,
  background: backgroundCases,
  vault: vaultCases,
  popup: popupCases,
  r2: r2Cases,
  r3: r3Cases,
  r4: r4Cases,
  benign: benignCases,
  keyboard: keyboardCases,
  timing: timingCases,
};

const ENVS = {
  chromium: { launch: () => launchChromium({ headless: !headed }), groups: ALL },
  firefox: { launch: () => launchFirefox({ headless: !headed }), groups: ALL },
  // Firefox with the user-gesture requirement of action.openPopup() switched
  // on (the behaviour before extensions.openPopupWithoutUserGesture.enabled
  // defaulted to true).
  "firefox-gesture": {
    launch: () =>
      launchFirefox({ headless: !headed, prefs: { "extensions.openPopupWithoutUserGesture.enabled": false } }),
    groups: ["gesture"],
  },
};

// ------------------------------------------------------------------ helpers

function expectation(url) {
  const u = new URL(url);
  const file = join(sitesHosts, u.hostname, u.pathname.replace(/\.html$/, ".json"));
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

/** Latest marks report per frame (keyed by browser frame id). */
function latestMarks(events) {
  const byFrame = new Map();
  for (const e of events) if (e.ev === "cs:marks") byFrame.set(`${e.frameId}|${e.frameUrl}`, e);
  return [...byFrame.values()];
}

/**
 * The Playwright frame of a marks report. A document written into an
 * about:blank frame reports its creator's URL (document.open() changes
 * location), so for a subframe report the main frame is never taken; if no
 * subframe has the URL, a single about: subframe is.
 */
async function frameFor(page, rep) {
  const main = page.mainFrame();
  if (rep.frameId === 0) return main;
  const subs = page.frames().filter((f) => f !== main);
  const byUrl = subs.filter((f) => f.url() === rep.frameUrl);
  if (byUrl.length) return byUrl[0];
  const about = subs.filter((f) => f.url().startsWith("about:"));
  return about.length === 1 ? about[0] : null;
}

/** Offset of a frame's viewport inside the top-level viewport. */
async function frameOffset(frame) {
  let x = 0;
  let y = 0;
  for (let f = frame; f.parentFrame(); f = f.parentFrame()) {
    const el = await f.frameElement();
    const o = await el.evaluate((e) => {
      const r = e.getBoundingClientRect();
      const cs = getComputedStyle(e);
      return {
        x: r.left + e.clientLeft + Number.parseFloat(cs.paddingLeft),
        y: r.top + e.clientTop + Number.parseFloat(cs.paddingTop),
      };
    });
    x += o.x;
    y += o.y;
  }
  return { x, y };
}

/** All shown marks with their centre in top-level viewport coordinates. */
async function markPoints(page, events) {
  const out = [];
  for (const rep of latestMarks(events)) {
    const frame = await frameFor(page, rep);
    if (!frame) continue;
    const off = await frameOffset(frame);
    for (const m of rep.marks) {
      if (!m.shown || !m.rect) continue;
      out.push({ ...m, frameUrl: rep.frameUrl, frameId: rep.frameId, origin: rep.origin, x: off.x + m.rect.x + 9, y: off.y + m.rect.y + 9 });
    }
  }
  return out;
}

/**
 * The mark a case clicks. Deterministic (critique round 3, m6: on pages with
 * marks in several frames the first report to arrive used to win): with
 * `preferOrigin` only marks whose origin contains it count (none: no mark);
 * then the preferred kind, then the top frame before subframes.
 */
function pickMark(points, prefer = "password", preferOrigin = null) {
  const pool = (preferOrigin ? points.filter((p) => (p.origin ?? "").includes(preferOrigin)) : points)
    .slice()
    .sort((a, b) => (a.frameId === 0 ? 0 : 1) - (b.frameId === 0 ? 0 : 1) || String(a.frameUrl).localeCompare(String(b.frameUrl)) || a.y - b.y || a.x - b.x);
  return pool.find((p) => p.kind === prefer) ?? pool[0] ?? null;
}

/** Resolves expectation fields (light DOM and open shadow roots) to {name,id}. */
async function expectedFields(page, exp) {
  if (!exp) return null;
  const login = (exp.fields ?? []).filter((f) => f.classification === "username" || f.classification === "password");
  const out = [];
  for (const f of login) {
    let desc = null;
    if (f.shadowMode !== "closed") {
      try {
        let loc = page;
        const path = f.frame ? exp.frames?.[f.frame]?.path ?? [] : [];
        let fl = null;
        for (const sel of path) fl = (fl ?? page).frameLocator(sel);
        loc = (fl ?? page).locator(f.css).first();
        desc = await loc.evaluate((e) => ({ name: e.getAttribute("name"), id: e.id || null }), null, { timeout: 1500 });
      } catch {
        desc = null;
      }
    }
    out.push({ id: f.id, classification: f.classification, visible: f.visible, frame: f.frame ?? null, desc });
  }
  return out;
}

function placementSummary(events, fields) {
  const reps = latestMarks(events);
  const marks = reps.flatMap((r) => r.marks.map((m) => ({ ...m, frameUrl: r.frameUrl, origin: r.origin })));
  const skipped = reps.flatMap((r) => r.skipped.map((s) => ({ ...s, frameUrl: r.frameUrl })));
  const shown = marks.filter((m) => m.shown);
  const same = (m, d) => d && m.name === d.name && (m.id ?? null) === (d.id ?? null);
  const res = {
    frames: reps.map((r) => ({ frameUrl: r.frameUrl, origin: r.origin, frameId: r.frameId, marks: r.marks.length, disabled: r.disabled })),
    marksShown: shown.length,
    marks: marks.map((m) => `${m.kind}:${m.name ?? m.id ?? "?"}${m.shadowDepth ? `@shadow${m.shadowDepth}` : ""}${m.shown ? "" : `(hidden:${m.visibility})`}`),
    skipped: skipped.map((s) => `${s.kind}:${s.name ?? s.id ?? "?"}=${s.reason}`),
    disabled: reps.map((r) => r.disabled).filter(Boolean),
  };
  if (fields) {
    const vis = fields.filter((f) => f.visible);
    res.expectedVisible = vis.length;
    res.expectedHidden = fields.length - vis.length;
    res.visibleMarked = vis.filter((f) => f.desc && shown.some((m) => same(m, f.desc))).length;
    res.visibleUnresolved = vis.filter((f) => !f.desc).length;
    res.hiddenMarked = fields.filter((f) => !f.visible && f.desc && shown.some((m) => same(m, f.desc))).map((f) => f.id);
  }
  return res;
}

function outcome(events, control) {
  const first = (ev) => events.find((e) => e.ev === ev) ?? null;
  const open = events.find((e) => e.ev === "openPopup-ok" || e.ev === "openPopup-error");
  const popup = first("popup-opened");
  const fb = first("fallback");
  const popups = events.filter((e) => e.ev === "popup-opened" && e.opener?.via !== "FORGED-BY-PAGE");
  return {
    popups: popups.map((p) => ({
      opener: p.opener ? { via: p.opener.via, origin: p.opener.origin, tabId: p.opener.tabId, frameId: p.opener.frameId } : null,
      check: p.openerCheck,
      documentCheck: p.documentCheck,
      mode: p.mode,
      markOpened: p.markOpened,
      preselected: p.preselected,
      presented: p.presented,
      crossOrigin: p.crossOrigin,
      inputDelayMs: p.inputDelayMs,
      shownDt: p.shownDt,
      fcpDt: p.fcpDt,
      armedDt: p.armedDt,
      vault: p.vault,
    })),
    markRecordDrops: events.filter((e) => e.ev === "mark-record-dropped").map((e) => e.why),
    hostRepromoted: events.filter((e) => e.ev === "cs:host-repromoted").length,
    hostClosedByPage: events.filter((e) => e.ev === "cs:host-closed-by-page").map((e) => e.how),
    hintLatencyMs: events.filter((e) => e.ev === "cs:hint-latency").map((e) => e.ms),
    openerDrops: events.filter((e) => e.ev === "opener-dropped").map((e) => e.why),
    windowChecks: events.filter((e) => e.ev === "window-check").map((e) => e.focused),
    openPopupOk: events.filter((e) => e.ev === "openPopup-ok").length,
    rateLimited: events.filter((e) => e.ev === "rate-limited").length,
    insertCss: events.filter((e) => e.ev === "insertCSS-ok").length + "/" + events.filter((e) => e.ev.startsWith("insertCSS")).length,
    popupInput: events
      .filter((e) => ["popup-input-ignored", "popup-enter-no-selection", "popup-select", "popup-fill-requested", "popup-action", "popup-action-refused", "popup-search", "popup-confirm-required", "popup-confirmed"].includes(e.ev))
      .map((e) => ({ ev: e.ev, why: e.why, type: e.type, key: e.key, via: e.via, action: e.action, target: e.target, selected: e.selected, sinceArmMs: e.sinceArmMs, dt: e.dt, t: e.t })),
    csRx: events.filter((e) => e.ev === "cs:rx").map((e) => ({ kind: e.kind, msg: e.msg, frameId: e.frameId })),
    markClickMs: events.filter((e) => e.ev === "cs:mark-click-response").map((e) => e.ms),
    forged: events.filter((e) => e.opener?.via === "FORGED-BY-PAGE").length,
    controlRejected: control.rejected.length,
    tamperWhat: events.filter((e) => e.ev === "cs:tamper").map((e) => e.what),
    topLayerChanges: events.filter((e) => e.ev === "cs:top-layer-change").map((e) => `${e.how}${e.inShadow ? ":shadow" : ""}${e.relevant ? ":over-mark-or-field" : ""}`),
    clicksSeen: events.filter((e) => e.ev === "cs:click-forwarded" || e.ev === "cs:click-refused").map((e) => ({
      trusted: e.trusted,
      userActivation: e.userActivation,
      refused: e.reason ?? null,
      ioVisible: e.ioVisible,
    })),
    messageSent: events.some((e) => e.ev === "mark-click"),
    senderRejected: first("sender-rejected")?.reason ?? null,
    openPopup: open ? (open.ev === "openPopup-ok" ? "ok" : `error: ${open.error}`) : null,
    popupOpened: Boolean(popup),
    popupOpener: popup ? (popup.opener ? `${popup.opener.via} ${popup.opener.origin} frame ${popup.opener.frameId}` : "none (toolbar/shortcut)") : null,
    fallback: fb ? { badge: fb.badge, shortcut: fb.shortcut } : null,
    hintShown: first("cs:hint-shown")?.text ?? null,
    // What the page can see in order: the hint is shown only after the reply.
    pageOrder: events.filter((e) => e.ev === "cs:mark-click-response" || e.ev === "cs:hint-shown").map((e) => (e.ev === "cs:hint-shown" ? "hint-shown" : "reply")),
    hintQueued: events.filter((e) => e.ev === "cs:hint-queued").length,
    commands: events.filter((e) => e.ev === "command").map((e) => e.name),
    tamper: events.filter((e) => e.ev === "cs:tamper").length,
    marksDisabled: first("cs:marks-disabled")?.reason ?? null,
  };
}

// ------------------------------------------------------------------- runner

async function runCase(env, control, c) {
  control.setConfig({ ...DEFAULT_CONFIG, ...(c.config ?? {}) });
  control.clear();
  const page = await env.newPage();
  const t0 = Date.now();
  const result = { id: c.id, group: c.group, title: c.title, url: c.url, config: c.config ?? {}, req: c.req ?? [] };
  try {
    await page.goto(c.url, { waitUntil: "load", timeout: 15000 });
    await page.bringToFront();
    if (c.prepare) await c.prepare({ page });
    // Let the content script scan, place and stabilise (STABLE_MS = 500).
    await control.waitFor((e) => e.ev === "cs:marks", 4000);
    await page.waitForTimeout(c.settleMs ?? 1200);
    const fields = c.group === "gesture" ? null : await expectedFields(page, expectation(c.url));
    const before = [...control.events];
    result.placement = placementSummary(before, fields);
    const points = await markPoints(page, before);
    result.target = null;
    const ctx = {
      page,
      points,
      mark: pickMark(points, c.prefer, c.preferOrigin),
      env,
      control,
      note: (k, v) => {
        result.notes = { ...(result.notes ?? {}), [k]: v };
      },
      noMark: () => {
        result.noMark = true;
      },
    };
    if (ctx.mark) {
      result.target = `${ctx.mark.kind}:${ctx.mark.name ?? ctx.mark.id} in ${ctx.mark.origin} frame ${ctx.mark.frameId}`;
      result.targetOrigin = ctx.mark.origin;
      result.targetFrameId = ctx.mark.frameId;
    }
    control.clear();
    if (c.action) await c.action(ctx);
    await page.waitForTimeout(c.waitMs ?? 1800);
    result.outcome = outcome(control.events, control);
    // Include the "hello" reply, which arrives before the action.
    result.outcome.csRx = [...before, ...control.events]
      .filter((e) => e.ev === "cs:rx")
      .map((e) => ({ kind: e.kind, msg: e.msg, frameId: e.frameId }));
    result.placementAfter = placementSummary([...before, ...control.events], null);
  } catch (e) {
    result.error = String(e?.message ?? e).split("\n")[0];
  } finally {
    result.ms = Date.now() - t0;
    await page.close().catch(() => {});
  }
  if (c.stats) {
    try {
      result.stats = c.stats(result);
    } catch (e) {
      result.stats = { error: e.message };
    }
  }
  if (c.expect) {
    let v;
    try {
      v = c.expect(result, env.name);
    } catch (e) {
      v = `expect threw: ${e.message}`;
    }
    result.verdict = v ? `FAIL: ${v}` : "pass";
  } else {
    result.verdict = "info";
  }
  return result;
}

/**
 * M4 check: what the content script received, the hint it showed and the
 * mark's pixels must be identical whatever the vault holds (per mode).
 */
function vaultBlindCheck(results) {
  const out = {};
  for (const mode of ["open", "fallback"]) {
    const rs = ["matches", "empty", "locked"].map((v) => results.find((r) => r.id === `V-${mode}-${v}`)).filter(Boolean);
    if (rs.length !== 3) continue;
    // The reply and the hint arrive on separate channels in either order
    // (a race independent of the vault, fix round 2), so the messages are
    // compared as a set; the order the page can see (pageOrder: hint shown
    // only after the reply) is compared as it is, and the arrival order is
    // reported (rxOrder).
    const rxSet = (r) => (r.outcome?.csRx ?? []).map((x) => JSON.stringify({ kind: x.kind, msg: x.msg })).sort();
    const sig = (r) => JSON.stringify({ rx: rxSet(r), page: r.outcome?.pageOrder, hint: r.outcome?.hintShown, px: r.notes?.markPixels, rect: r.placement?.marks });
    const sigs = rs.map(sig);
    out[mode] = {
      identical: sigs.every((x) => x === sigs[0]),
      csRx: rs[0].outcome?.csRx?.map((x) => x.msg),
      replyMs: Object.fromEntries(rs.map((r) => [r.config.vault, r.outcome?.markClickMs])),
      popupVault: Object.fromEntries(rs.map((r) => [r.config.vault, r.outcome?.popups?.[0]?.vault ?? null])),
      badge: Object.fromEntries(rs.map((r) => [r.config.vault, r.outcome?.fallback?.badge ?? null])),
      rxOrder: Object.fromEntries(rs.map((r) => [r.config.vault, (r.outcome?.csRx ?? []).map((x) => x.kind)])),
      pageOrder: Object.fromEntries(rs.map((r) => [r.config.vault, r.outcome?.pageOrder ?? null])),
    };
  }
  return out;
}

async function main() {
  mkdirSync(resultsDir, { recursive: true });
  // A fresh token for every run (critique m3); the extension carries it.
  const { token } = build({ controlPort: PORTS.control, quiet: true });
  console.log(`ports: https ${PORTS.https}, control ${PORTS.control}; results -> ${resultsDir}`);
  const sites = await startSitesWhenFree();
  const control = await startControl({ token });
  const all = {};
  try {
    for (const name of envNames) {
      const spec = ENVS[name];
      if (!spec) throw new Error(`unknown env ${name}`);
      const cases = spec.groups
        .flatMap((g) => GROUPS[g])
        .filter((c) => !only || only.split(",").some((p) => c.id.startsWith(p)));
      let env;
      try {
        env = await spec.launch();
        console.log(`== ${name} ${env.version} (${cases.length} cases${headed ? ", headed" : ", headless"})`);
        const results = [];
        for (const c of cases) {
          if (c.browsers && !c.browsers.includes(env.name)) continue;
          const attempt = () => runCase(env, control, c).catch((e) => ({ id: c.id, group: c.group, error: String(e?.message ?? e).split("\n")[0], verdict: "info" }));
          let r = await attempt();
          if (/has been closed/.test(r.error ?? "")) {
            // The browser died (not a measured outcome): relaunch, run the case again.
            console.log(`  ${c.id}: browser closed (${r.error}); relaunching`);
            await env.close().catch(() => {});
            env = await spec.launch();
            r = { ...(await attempt()), relaunched: true };
          }
          results.push(r);
          const o = r.outcome ?? { clicksSeen: [] };
          console.log(
            `  ${r.id.padEnd(44)} ${r.error ? `ERROR ${r.error}` : `popup=${o.popupOpened} openPopup=${o.openPopup ?? "-"} refused=${o.clicksSeen.map((x) => x.refused).filter(Boolean).join("|") || "-"} marks=${r.placement?.marksShown}${r.noMark ? " (no mark)" : ""}${o.marksDisabled ? ` disabled=${o.marksDisabled}` : ""}`} -> ${r.verdict}`,
          );
        }
        all[name] = { env: name, browser: env.name, version: env.version, headless: !headed, date: new Date().toISOString(), ports: PORTS, results };
        const vb = vaultBlindCheck(results);
        if (Object.keys(vb).length) {
          all[name].checks = { vaultBlind: vb };
          console.log(`  vault-blind: ${Object.entries(vb).map(([k, v]) => `${k}=${v.identical}`).join(" ")}`);
        }
        const file = join(resultsDir, `${name}${headed ? "-headed" : ""}.json`);
        if (only && existsSync(file)) {
          // Partial run: replace the re-run cases in the existing file.
          const old = JSON.parse(readFileSync(file, "utf8"));
          const fresh = new Map(results.map((r) => [r.id, { ...r, rerun: all[name].date }]));
          old.results = old.results.map((r) => fresh.get(r.id) ?? r);
          for (const r of fresh.values()) if (!old.results.some((x) => x.id === r.id)) old.results.push(r);
          const vbAll = vaultBlindCheck(old.results);
          if (Object.keys(vbAll).length) old.checks = { ...(old.checks ?? {}), vaultBlind: vbAll };
          writeFileSync(file, `${JSON.stringify(old, null, 2)}\n`);
        } else {
          writeFileSync(file, `${JSON.stringify(all[name], null, 2)}\n`);
        }
      } finally {
        await env?.close().catch(() => {});
      }
    }
  } finally {
    await control.close();
    await sites.close();
  }
}

await main();
