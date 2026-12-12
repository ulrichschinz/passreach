// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h measurement run. Starts the T-03 test sites and the control server,
// then for each browser environment loads the test extension and runs the
// gesture, placement and attack cases. Writes results/<env>.json and
// results/summary.md. Every browser and server it starts is stopped again.
//
// Usage: node harness/measure.mjs [--env chromium,firefox,firefox-gesture]
//                                 [--only <prefix>[,<prefix>...]] [--headed]

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { startSitesWhenFree } from "./sites.mjs";
import { launchChromium, launchFirefox } from "./browsers.mjs";
import { startControl } from "./control.mjs";
import { attackCases, gestureCases, placementCases } from "./cases.mjs";

const here = import.meta.dirname;
const sitesHosts = resolve(here, "../../../tests/sites/hosts");
const resultsDir = resolve(here, "../results");

const argv = process.argv.slice(2);
const arg = (name, dflt) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : dflt);
const headed = argv.includes("--headed");
const only = arg("--only", "");
const envNames = arg("--env", "chromium,firefox,firefox-gesture").split(",");

export const DEFAULT_CONFIG = {
  guard: true,
  topLayer: true,
  csDelayMs: 0,
  trigger: "click",
  bgDelay: 0,
  forceFallback: false,
  popupAutoCloseMs: 800,
};

const ENVS = {
  chromium: { launch: () => launchChromium({ headless: !headed }), groups: ["gesture", "placement", "attack"] },
  firefox: { launch: () => launchFirefox({ headless: !headed }), groups: ["gesture", "placement", "attack"] },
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

async function frameFor(page, frameUrl, frameIdx = 0) {
  const frames = page.frames().filter((f) => f.url() === frameUrl);
  return frames[frameIdx] ?? null;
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
    const frame = await frameFor(page, rep.frameUrl);
    if (!frame) continue;
    const off = await frameOffset(frame);
    for (const m of rep.marks) {
      if (!m.shown || !m.rect) continue;
      out.push({ ...m, frameUrl: rep.frameUrl, frameId: rep.frameId, origin: rep.origin, x: off.x + m.rect.x + 9, y: off.y + m.rect.y + 9 });
    }
  }
  return out;
}

function pickMark(points, prefer = "password") {
  return points.find((p) => p.kind === prefer) ?? points[0] ?? null;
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

function outcome(events) {
  const first = (ev) => events.find((e) => e.ev === ev) ?? null;
  const open = events.find((e) => e.ev === "openPopup-ok" || e.ev === "openPopup-error");
  const popup = first("popup-opened");
  const fb = first("fallback");
  return {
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
  const result = { id: c.id, group: c.group, title: c.title, url: c.url, config: c.config ?? {} };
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
      mark: pickMark(points, c.prefer),
      env,
      control,
      note: (k, v) => {
        result.notes = { ...(result.notes ?? {}), [k]: v };
      },
    };
    if (ctx.mark) result.target = `${ctx.mark.kind}:${ctx.mark.name ?? ctx.mark.id} in ${ctx.mark.origin} frame ${ctx.mark.frameId}`;
    control.clear();
    if (c.action) await c.action(ctx);
    await page.waitForTimeout(c.waitMs ?? 1800);
    result.outcome = outcome(control.events);
    result.placementAfter = placementSummary([...before, ...control.events], null);
  } catch (e) {
    result.error = String(e?.message ?? e).split("\n")[0];
  } finally {
    result.ms = Date.now() - t0;
    await page.close().catch(() => {});
  }
  return result;
}

async function main() {
  mkdirSync(resultsDir, { recursive: true });
  const sites = await startSitesWhenFree();
  const control = await startControl();
  const all = {};
  try {
    for (const name of envNames) {
      const spec = ENVS[name];
      if (!spec) throw new Error(`unknown env ${name}`);
      const cases = [
        ...(spec.groups.includes("gesture") ? gestureCases : []),
        ...(spec.groups.includes("placement") ? placementCases : []),
        ...(spec.groups.includes("attack") ? attackCases : []),
      ].filter((c) => !only || only.split(",").some((p) => c.id.startsWith(p)));
      let env;
      try {
        env = await spec.launch();
        console.log(`== ${name} ${env.version} (${cases.length} cases${headed ? ", headed" : ", headless"})`);
        const results = [];
        for (const c of cases) {
          const r = await runCase(env, control, c);
          results.push(r);
          const o = r.outcome;
          console.log(
            `  ${r.id.padEnd(34)} ${r.error ? `ERROR ${r.error}` : `popup=${o.popupOpened} openPopup=${o.openPopup ?? "-"} refused=${o.clicksSeen.map((x) => x.refused).filter(Boolean).join("|") || "-"} marks=${r.placement.marksShown}`}`,
          );
        }
        all[name] = { env: name, browser: env.name, version: env.version, headless: !headed, date: new Date().toISOString(), results };
        const file = join(resultsDir, `${name}${headed ? "-headed" : ""}.json`);
        if (only && existsSync(file)) {
          // Partial run: replace the re-run cases in the existing file.
          const old = JSON.parse(readFileSync(file, "utf8"));
          const fresh = new Map(results.map((r) => [r.id, { ...r, rerun: all[name].date }]));
          old.results = old.results.map((r) => fresh.get(r.id) ?? r);
          for (const r of fresh.values()) if (!old.results.some((x) => x.id === r.id)) old.results.push(r);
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
