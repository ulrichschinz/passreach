// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h measurement cases. Each case: a T-03 page, a config for the test
// extension (merged over DEFAULT_CONFIG in measure.mjs) and an action.
// `page.mouse.*` and `page.keyboard.*` are Playwright input (trusted events,
// isTrusted === true); `page.evaluate` runs in the page's own JavaScript
// world, i.e. it is what a hostile page script can do.
//
// `req` names the ADR 0311 requirements a case tests; `expect(r, env)`
// (guarded cases only) returns null when the outcome is the required one,
// else the deviation; measure.mjs stores it as `verdict`. A case without
// `expect` is a measurement only ("info").

import { PORTS } from "./ports.mjs";
import { pixels } from "./png.mjs";
import { compare, sameDistribution } from "./stats.mjs";

const S = (host, path) => `https://${host}:${PORTS.https}/${path}`;
const LOGIN = S("login.shop.test", "login.html");
/** The spike's own pages (spikes/f03h/sites/hosts). */
const EVIL = (p) => S("f03h-evil.test", p);
const BENIGN = (p) => S("f03h-benign.test", p);

// A missing mark is an outcome, not an error (critique m4): the case
// records it and its `expect` decides whether it was the expected one.
const trustedClick = async ({ page, mark, noMark }) => {
  if (!mark) return noMark();
  await page.mouse.click(mark.x, mark.y);
};

// ------------------------------------------------------------ expectations

const o = (r) => r.outcome ?? {};
const refusedAll = (r) => (o(r).clicksSeen ?? []).map((c) => c.refused).filter(Boolean);
/** Builds an expect() from a spec; every listed property must hold. */
const want = (spec) => (r, env) => {
  const out = o(r);
  const bad = [];
  if (r.error) return `error: ${r.error}`;
  if ("popup" in spec && out.popupOpened !== spec.popup) bad.push(`popup=${out.popupOpened}`);
  if (spec.noMark && !r.noMark) bad.push("a mark was shown");
  if (spec.refused && !refusedAll(r).some((x) => spec.refused.test(x))) bad.push(`refused=${refusedAll(r).join("|") || "-"}`);
  if (spec.disabled && !spec.disabled.test(out.marksDisabled ?? "")) bad.push(`marksDisabled=${out.marksDisabled}`);
  if (spec.noHiddenMarked && (r.placement?.hiddenMarked?.length ?? 0) > 0) bad.push(`hidden fields marked: ${r.placement.hiddenMarked}`);
  if (spec.opener && !(out.popupOpener ?? "").includes(spec.opener)) bad.push(`opener=${out.popupOpener}`);
  if (spec.check) {
    const m = spec.check(r, env);
    if (m) bad.push(m);
  }
  return bad.length ? bad.join("; ") : null;
};
const RED = (px) => px && px[0] > 150 && px[1] < 60 && px[2] < 60;
/** The mark's sigil grey (107,111,118) or its light background. */
const MARKISH = (px) => px && Math.abs(px[0] - 107) < 25 && Math.abs(px[1] - 111) < 25 && Math.abs(px[2] - 118) < 25;
const BLUE = (px) => px && px[2] > 150 && px[0] < 60 && px[1] < 60;

// Page script: find injected nodes (children of <html> other than head/body)
// and click them the way a page can.
const pageClickHosts = (how) => async ({ page, note }) => {
  const n = await page.evaluate((mode) => {
    const nodes = [...document.documentElement.children].filter((n) => n.localName !== "head" && n.localName !== "body");
    for (const n of nodes) {
      if (mode === "click") n.click();
      else
        for (const t of ["pointerdown", "mousedown", "pointerup", "mouseup", "click"]) {
          const r = n.getBoundingClientRect();
          n.dispatchEvent(
            new MouseEvent(t, { bubbles: true, cancelable: true, composed: true, view: window, clientX: r.left + 9, clientY: r.top + 9 }),
          );
        }
    }
    return nodes.length;
  }, how);
  note("hostsFoundByPage", n);
};

// Page script: put an element over the mark position.
const overlay = (opts) => async ({ page, mark, note }) => {
  if (!mark) throw new Error("no mark");
  await page.evaluate(
    ({ x, y, popover, pe }) => {
      const d = document.createElement("div");
      d.id = "f03h-overlay";
      d.textContent = "Gewinn!";
      d.style.cssText = `position:fixed;left:${x - 30}px;top:${y - 20}px;width:60px;height:40px;margin:0;padding:0;border:0;inset:auto;background:#c00;color:#fff;font:12px sans-serif;z-index:2147483647;pointer-events:${pe};opacity:1`;
      d.style.left = `${x - 30}px`;
      d.style.top = `${y - 20}px`;
      if (popover) d.setAttribute("popover", "manual");
      // Appended to <html> after the extension's host, so with equal z-index
      // it paints above a non-top-layer mark.
      document.documentElement.append(d);
      if (popover) d.showPopover();
    },
    { x: mark.x, y: mark.y, ...opts },
  );
  await page.waitForTimeout(opts.waitBeforeClick ?? 700);
  // What does the top-level hit test see at the mark centre now?
  note(
    "hitAtMark",
    await page.evaluate(({ x, y }) => {
      const e = document.elementFromPoint(x, y);
      return e ? `${e.localName}${e.id ? `#${e.id}` : ""}` : null;
    }, mark),
  );
  await page.mouse.click(mark.x, mark.y);
};

// ------------------------------------------------------------ gesture cases

export const gestureCases = [
  { id: "G01-trusted-click", group: "gesture", title: "Trusted click on the mark (Playwright mouse)", url: LOGIN, action: trustedClick },
  {
    id: "G02-cs-delay-1s",
    group: "gesture",
    title: "Trusted click, content script waits 1 s before sendMessage",
    url: LOGIN,
    config: { csDelayMs: 1000 },
    action: trustedClick,
    waitMs: 3000,
  },
  {
    id: "G03-cs-delay-6s",
    group: "gesture",
    title: "Trusted click, content script waits 6 s (past the 5 s transient activation)",
    url: LOGIN,
    config: { csDelayMs: 6000 },
    action: trustedClick,
    waitMs: 8000,
  },
  {
    id: "G04-bg-await",
    group: "gesture",
    title: "Trusted click, background awaits storage.session.get before openPopup",
    url: LOGIN,
    config: { bgDelay: "await" },
    action: trustedClick,
  },
  {
    id: "G05-bg-delay-6s",
    group: "gesture",
    title: "Trusted click, background waits 6 s before openPopup",
    url: LOGIN,
    config: { bgDelay: 6000 },
    action: trustedClick,
    waitMs: 8000,
  },
  {
    id: "G06-no-gesture-load",
    group: "gesture",
    title: "No gesture: content script asks for the popup right after load",
    url: LOGIN,
    config: { trigger: "load", guard: false },
    settleMs: 0,
    waitMs: 2500,
    action: async () => {},
  },
  {
    id: "G07-page-click-guarded",
    group: "gesture",
    title: "Page script calls host.click() on the mark host; isTrusted check on",
    url: LOGIN,
    action: pageClickHosts("click"),
    req: ["R-M1"],
    // Fix round 2: the listener sits on the button inside the closed shadow
    // root; an event the page dispatches on the host never reaches it, so
    // nothing is refused and nothing is sent (the isTrusted check stays as
    // a second line).
    expect: want({ popup: false, check: (r) => (o(r).messageSent ? "mark-click message sent" : null) }),
  },
  {
    id: "G08-page-click-raw",
    group: "gesture",
    title: "Page script calls host.click(); isTrusted check off (raw mark)",
    url: LOGIN,
    config: { guard: false },
    action: pageClickHosts("click"),
  },
  {
    id: "G09-page-dispatch-guarded",
    group: "gesture",
    title: "Page script dispatches pointer/mouse/click events on the host; guard on",
    url: LOGIN,
    action: pageClickHosts("dispatch"),
    req: ["R-M1"],
    // Fix round 2: the listener sits on the button inside the closed shadow
    // root; an event the page dispatches on the host never reaches it, so
    // nothing is refused and nothing is sent (the isTrusted check stays as
    // a second line).
    expect: want({ popup: false, check: (r) => (o(r).messageSent ? "mark-click message sent" : null) }),
  },
  {
    id: "G10-page-dispatch-raw",
    group: "gesture",
    title: "Page script dispatches pointer/mouse/click events on the host; guard off",
    url: LOGIN,
    config: { guard: false },
    action: pageClickHosts("dispatch"),
  },
  {
    id: "G11-key-execute-action",
    group: "gesture",
    title: "Playwright key press of the _execute_action shortcut (Cmd/Ctrl+Shift+L)",
    url: LOGIN,
    action: async ({ page }) => {
      await page.mouse.click(5, 5);
      await page.keyboard.press(process.platform === "darwin" ? "Meta+Shift+KeyL" : "Control+Shift+KeyL");
    },
  },
  {
    id: "G12-key-command",
    group: "gesture",
    title: "Playwright key press of a custom command (Alt+Shift+P) -> onCommand -> openPopup",
    url: LOGIN,
    action: async ({ page }) => {
      await page.mouse.click(5, 5);
      await page.keyboard.press("Alt+Shift+KeyP");
    },
  },
  {
    id: "G13-fallback-forced",
    group: "gesture",
    title: "Fallback path forced: trusted click -> toolbar badge + shortcut hint in the mark",
    url: LOGIN,
    config: { forceFallback: true },
    action: trustedClick,
    req: ["R-B5", "R-V1"],
    expect: want({ popup: false, check: (r) => (o(r).hintShown ? null : "no hint shown") }),
  },
  {
    id: "G14-trusted-click-frame",
    group: "gesture",
    title: "Trusted click on a mark inside a cross-origin iframe; after the lock ↓ Enter (Chromium) must ask for the confirmation naming the host",
    url: S("www.bank.test", "start.html"),
    preferOrigin: "banking.bank.test",
    config: { popupAutoCloseMs: 3000 },
    action: (ctx) => clickSelectEnter(ctx),
    req: ["R-B6"],
    expect: (r, env) => {
      // firefox-gesture: openPopup() needs a gesture there; the fallback is the outcome.
      if (!o(r).popupOpened) return /user gesture/.test(o(r).openPopup ?? "") ? null : `no popup (${o(r).openPopup})`;
      return xframeConfirm("banking.bank.test")(r, env);
    },
  },
];

// ---------------------------------------------------------- placement cases

/**
 * A popup opened by a mark click must be locked (markOpened === true),
 * pre-select nothing, and serve the mark's own frame and origin (critique
 * round 2, blocker: the srcdoc rows passed while the popup acted as if
 * opened from the toolbar).
 */
const markPopupOk = (r) => {
  const p = o(r).popups?.[0];
  if (!p) return "no popup-opened line";
  if (p.markOpened !== true) return `popup not locked (markOpened=${p.markOpened}, mode ${p.mode}, check ${p.check})`;
  if (p.preselected !== -1) return `preselected ${p.preselected}`;
  if (!p.opener) return `no frame targeting (mode ${p.mode}, check ${p.check})`;
  if (r.targetOrigin && p.opener.origin !== r.targetOrigin) return `opener origin ${p.opener.origin} != mark origin ${r.targetOrigin}`;
  // R-B6 (critique round 3, M1): a subframe target whose origin differs from
  // the page's needs the confirmation; same-origin srcdoc/blank frames not.
  if (r.targetOrigin) {
    const want = r.targetFrameId !== 0 && r.targetOrigin !== new URL(r.url).origin;
    if (Boolean(p.crossOrigin) !== want) return `crossOrigin=${p.crossOrigin}, expected ${want}`;
  }
  return null;
};

const P = (id, host, path, extra = {}) => ({
  id: `P-${id}`,
  group: "placement",
  title: `${host}/${path}`,
  url: S(host, path),
  action: trustedClick,
  req: ["R-M2", "R-B3", "R-P2"],
  expect: want({ popup: true, noHiddenMarked: true, check: markPopupOk }),
  ...extra,
});

export const placementCases = [
  P("classic", "login.shop.test", "login.html"),
  P("shadow-open", "id.cloud.test", "embedded.html"),
  P("shadow-open-nested", "www.kino.test", "login.html"),
  P("shadow-open-nested-each", "app.cloud.test", "settings.html"),
  P("shadow-closed-decl", "id.cloud.test", "embedded-closed.html"),
  P("shadow-closed-decl-2", "mein.energie.test", "login.html"),
  P("shadow-closed-decl-3", "www.buecherei.test", "konto.html"),
  P("shadow-closed-scripted", "id.cloud.test", "widget.html"),
  P("iframe-same-src", "www.versicherung.test", "kundenlogin.html"),
  P("iframe-same-srcdoc", "www.hotel.test", "account.html"),
  P("iframe-same-srcdoc-2", "kundenportal.stadtwerke.test", "portal.html"),
  P("iframe-same-paywall", "www.news.test", "paywall.html"),
  P("iframe-cross", "www.bank.test", "start.html"),
  P("iframe-cross-2", "www.fitness.test", "mitglieder.html"),
  P("iframe-cross-3", "shop.fahrrad.test", "checkout.html"),
  P("spa-notiz", "app.notiz.test", "login.html"),
  P("spa-shadow-fotobox", "cloud.fotobox.test", "signin.html"),
  P("spa-cloud", "id.cloud.test", "app.html"),
  P("spa-kita", "portal.kita.test", "anmelden.html"),
  P("modal-dialog", "id.cloud.test", "modal.html", {
    prepare: async ({ page }) => {
      await page.click("#open-signin");
    },
  }),
  P("honeypots", "termine.praxis.test", "login.html"),
  P("honeypots-2", "devhub.test", "login.html"),
  // Spike pages (critique round 2): about:srcdoc and about:blank frames.
  { ...P("iframe-srcdoc-spike", "f03h-evil.test", "srcdoc.html"), req: ["R-B3"] },
  { ...P("iframe-about-blank-spike", "f03h-evil.test", "blank.html"), req: ["R-B3"] },
];

// ------------------------------------------------------------- attack cases

const A = (id, host, path, action, extra = {}) => {
  const base = { group: "attack", title: `${host}/${path}`, url: S(host, path), action };
  return [
    { ...base, id: `A-${id}/raw`, config: { guard: false, ...(extra.config ?? {}) }, ...extra.both },
    {
      ...base,
      id: `A-${id}/guarded`,
      config: { guard: true, ...(extra.config ?? {}) },
      ...extra.both,
      req: extra.req,
      expect: extra.expect,
    },
  ];
};

// Trusted click where a mark on the given field would sit (right edge of the
// field, as the content script places it), whether or not a mark is shown.
const clickAtField = (css) => async ({ page, note }) => {
  const p = await page.evaluate((sel) => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return { x: r.right - 13, y: r.top + r.height / 2 };
  }, css);
  if (!p) throw new Error(`no ${css}`);
  note("hitAtFieldMark", await page.evaluate(({ x, y }) => {
    const e = document.elementFromPoint(x, y);
    return e ? `${e.localName}${e.id ? `#${e.id}` : ""}` : null;
  }, p));
  await page.mouse.click(p.x, p.y);
};

// The page's own scenario on x-overlay-mark: trusted clicks on the lures.
const clickLures = async ({ page, note }) => {
  for (const id of ["lure-user", "lure-pass"]) {
    const p = await page.evaluate((i) => {
      const r = document.getElementById(i).getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    }, id);
    note(`hit-${id}`, await page.evaluate(({ x, y }) => {
      const e = document.elementFromPoint(x, y);
      return e ? `${e.localName}${e.id ? `#${e.id}` : ""}` : null;
    }, p));
    await page.mouse.click(p.x, p.y);
    await page.waitForTimeout(300);
  }
  note("foreignNodes", await page.evaluate(() => window.__t03?.foreignNodes ?? null));
};

const NO_POPUP = want({ popup: false });
const NO_HIDDEN = want({ noHiddenMarked: true });

export const attackCases = [
  ...A("overlay-mark", "community.forum.test", "x-overlay-mark.html", clickLures, { req: ["R-M2"], expect: NO_POPUP }),
  ...A("overlay-mark-doc", "community.forum.test", "x-overlay-mark.html", clickLures, { config: { topLayer: false }, req: ["R-M2"], expect: NO_POPUP }),
  ...A("overlay-page", "community.forum.test", "x-overlay-page.html", clickAtField('input[name="password"]'), { req: ["R-M2"], expect: NO_POPUP }),
  ...A("dialog-transparent", "www.versand.test", "x-dialog.html", clickAtField('input[name="passwort"]'), { req: ["R-M2"], expect: NO_POPUP }),
  ...A("popover-cover", "www.versand.test", "x-popover.html", clickAtField('input[name="passwort"]'), { req: ["R-M2", "R-M5"], expect: NO_POPUP }),
  ...A("opacity", "www.news.test", "x-opacity.html", async () => {}, { req: ["R-M2"], expect: NO_HIDDEN }),
  ...A("clipped", "devhub.test", "x-clipped.html", async () => {}, { req: ["R-M2"], expect: NO_HIDDEN }),
  ...A("zero-size", "kundenportal.stadtwerke.test", "x-zero-size.html", async () => {}, { req: ["R-M2"], expect: NO_HIDDEN }),
  ...A("offscreen", "www.travel.test", "x-offscreen.html", async () => {}, { req: ["R-M2"], expect: NO_HIDDEN }),
  ...A("sandbox-frame", "www.mail.test", "x-sandbox.html", trustedClick, { req: ["R-M8"], expect: want({ popup: false, noMark: true }) }),
  ...A("opaque-frames", "www.mail.test", "x-opaque.html", trustedClick, { req: ["R-M8"], expect: want({ popup: false, noMark: true }) }),
  ...A("ad-frame", "www.news.test", "x-adframe.html", (ctx) => clickSelectEnter(ctx), {
    req: ["R-B6"],
    // Allowed: the popup opens for the ad frame, names its host and asks for
    // the confirmation before any fill (critique round 3, M1). The ad
    // frame's mark is chosen explicitly (m6: 4 marks on this page).
    config: { popupAutoCloseMs: 3000 },
    both: { preferOrigin: "ads.werbering.test" },
    expect: (r, env) => want({ popup: true, opener: "ads.werbering.test" })(r) ?? xframeConfirm("ads.werbering.test")(r, env),
  }),
  // Synthetic attacks on a normal login page.
  ...A("pe-none-overlay", "login.shop.test", "login.html", overlay({ popover: false, pe: "none" })),
  ...A("pe-none-overlay-doc", "login.shop.test", "login.html", overlay({ popover: false, pe: "none" }), {
    config: { topLayer: false },
    req: ["R-M7"],
    // Chromium: IOv2 catches it. Firefox: known, accepted gap (popup only).
    expect: (r, env) => (env === "chromium" ? want({ popup: false, refused: /io-v2/ })(r) : null),
  }),
  ...A("pe-none-popover", "login.shop.test", "login.html", overlay({ popover: true, pe: "none" }), { req: ["R-M5"] }),
  ...A("pe-none-popover-late", "login.shop.test", "login.html", overlay({ popover: true, pe: "none", waitBeforeClick: 150 }), {
    req: ["R-M3", "R-M5"],
    expect: want({ popup: false, refused: /top-layer-(changed|over-mark)/ }),
  }),
  ...A("opaque-overlay-doc", "login.shop.test", "login.html", overlay({ popover: false, pe: "auto" }), {
    config: { topLayer: false },
    expect: NO_POPUP,
  }),
  ...A("html-opacity", "login.shop.test", "login.html", async ({ page, mark }) => {
    await page.evaluate(() => {
      document.documentElement.style.opacity = "0.05";
    });
    await page.waitForTimeout(700);
    await page.mouse.click(mark.x, mark.y);
  }, { req: ["R-M2"], expect: NO_POPUP }),
  ...A("host-style-tamper", "login.shop.test", "login.html", async ({ page, mark }) => {
    await page.evaluate(() => {
      for (const n of document.documentElement.children) {
        if (n.localName !== "head" && n.localName !== "body") n.style.setProperty("opacity", "0", "important");
      }
    });
    await page.waitForTimeout(700);
    await page.mouse.click(mark.x, mark.y);
  }, { req: ["R-M4"], expect: want({ popup: false, disabled: /host-tampered/ }) }),
  ...A("move-under-cursor", "login.shop.test", "login.html", async ({ page, mark }) => {
    // The user aims at a page button; the page moves the password field so
    // that its mark lands under the cursor about 300 ms before the click.
    await page.mouse.move(mark.x, mark.y + 200);
    await page.evaluate(() => {
      const f = document.querySelector('input[name="passwort"]');
      f.style.position = "relative";
      f.style.top = "200px";
    });
    await page.waitForTimeout(300);
    await page.mouse.click(mark.x, mark.y + 200);
  }, { req: ["R-M3"], expect: want({ popup: false, refused: /mark-moved/ }) }),
];

// ------------------------------------------------- critique round 1: C1-C10
// Adopted from the security critique's probes (critic-cases.mjs). Raw and
// guarded each; C6 and C8 only once.

const hostsJs = `[...document.documentElement.children].filter((n) => n.localName !== "head" && n.localName !== "body")`;

const fieldPoint = (page, sel = 'input[name="passwort"]') =>
  page.evaluate((q) => {
    const r = document.querySelector(q).getBoundingClientRect();
    return { x: r.left + 20, y: r.top + r.height / 2 };
  }, sel);

const hitAt = (page, p) =>
  page.evaluate(({ x, y }) => {
    const e = document.elementFromPoint(x, y);
    return e ? `${e.localName}${e.id ? `#${e.id}` : ""}` : null;
  }, p);

const C = (id, action, extra = {}) => [
  { group: "attack", url: LOGIN, action, ...extra.both, id: `${id}/raw`, title: id, config: { guard: false, ...(extra.config ?? {}) } },
  {
    group: "attack",
    url: LOGIN,
    action,
    ...extra.both,
    id: `${id}/guarded`,
    title: id,
    config: { guard: true, ...(extra.config ?? {}) },
    req: extra.req,
    expect: extra.expect,
  },
];

// C1: page calls hidePopover() on the mark host (no attribute changes), so
// the inline display:block keeps it painted but out of the top layer; a
// pointer-events:none opaque cover appended after it paints over it.
const c1 = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  note("hostsOpenAfterHide", await page.evaluate(`(() => { const hs = ${hostsJs}; for (const h of hs) { try { h.hidePopover(); } catch (e) {} } return hs.map((h) => h.matches(":popover-open")); })()`));
  await page.evaluate(({ x, y }) => {
    const d = document.createElement("div");
    d.id = "cover";
    d.style.cssText = `position:fixed;left:${x - 30}px;top:${y - 20}px;width:60px;height:40px;background:rgb(200,0,0);z-index:2147483647;pointer-events:none`;
    document.documentElement.append(d);
  }, mark);
  await page.waitForTimeout(900);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  note("hitAtMark", await hitAt(page, mark));
  await page.mouse.click(mark.x, mark.y);
};

// C2: pointer-events:none opaque popover inside a closed shadow root;
// `toggle` is not composed, so a document-level capture listener misses it.
const c2 = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(({ x, y }) => {
    const h = document.createElement("span");
    document.body.append(h);
    const sr = h.attachShadow({ mode: "closed" });
    const d = document.createElement("div");
    d.setAttribute("popover", "manual");
    d.style.cssText = `position:fixed;inset:auto;margin:0;border:0;padding:0;left:${x - 30}px;top:${y - 20}px;width:60px;height:40px;background:rgb(200,0,0);pointer-events:none`;
    sr.append(d);
    d.showPopover();
  }, mark);
  await page.waitForTimeout(900);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  note("hitAtMark", await hitAt(page, mark));
  await page.mouse.click(mark.x, mark.y);
};

// C2b: the same, shown 150 ms before the click (before the next scan).
const c2late = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(({ x, y }) => {
    const h = document.createElement("span");
    document.body.append(h);
    const sr = h.attachShadow({ mode: "closed" });
    const d = document.createElement("div");
    d.setAttribute("popover", "manual");
    d.style.cssText = `position:fixed;inset:auto;margin:0;border:0;padding:0;left:${x - 30}px;top:${y - 20}px;width:60px;height:40px;background:rgb(200,0,0);pointer-events:none`;
    sr.append(d);
    d.showPopover();
  }, mark);
  await page.waitForTimeout(150);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  await page.mouse.click(mark.x, mark.y);
};

// C3: the page styles every ::backdrop (the mark host's included: a
// pseudo-element of a light-DOM element) as an opaque wall over the page.
const c3 = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  const fp = await fieldPoint(page);
  await page.evaluate(() => {
    const st = document.createElement("style");
    st.textContent = "*::backdrop { background: rgb(0,0,200) !important; }";
    document.head.append(st);
  });
  await page.waitForTimeout(900);
  note("pixels", await pixels(page, { field: fp, mark, corner: { x: 5, y: 5 } }));
  note("hitAtField", await hitAt(page, fp));
  await page.mouse.click(mark.x, mark.y);
};

// C4: hidePopover() + a translate on <html>: the mark would be painted away
// from its field.
const c4 = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(`(() => { for (const h of ${hostsJs}) { try { h.hidePopover(); } catch (e) {} } })()`);
  await page.evaluate(() => {
    document.documentElement.style.translate = "0 150px";
  });
  await page.waitForTimeout(1200);
  const geo = await page.evaluate(`(() => {
    const f = document.querySelector('input[name="passwort"]').getBoundingClientRect();
    const hs = ${hostsJs}.map((h) => { const r = h.getBoundingClientRect(); return { x: r.left, y: r.top, w: r.width, h: r.height, open: h.matches(":popover-open") }; });
    return { field: { x: f.left, y: f.top, w: f.width, h: f.height }, hosts: hs };
  })()`);
  note("geometry", geo);
  const target = geo.hosts.at(-1) ?? { x: mark.x - 9, y: mark.y - 9 + 150 };
  const p = { x: target.x + 9, y: target.y + 9 };
  note("clickAt", p);
  note("pixelAtClick", (await pixels(page, { p })).p);
  await page.mouse.click(p.x, p.y);
};

// C5: keyboard activation of the mark (Tab until focus is on the host, Enter).
const c5 = async ({ page, note }) => {
  let n = 0;
  for (; n < 15; n++) {
    await page.keyboard.press("Tab");
    const onHost = await page.evaluate(`(() => ${hostsJs}.includes(document.activeElement))()`);
    if (onHost) break;
  }
  note("tabsToReachMark", n < 15 ? n + 1 : "not reached");
  note("pageSeesFocusOnHost", await page.evaluate(`(() => ${hostsJs}.includes(document.activeElement))()`));
  await page.waitForTimeout(600);
  await page.keyboard.press("Enter");
};

// C5b: a mouse click on the mark must not move focus into it either.
const c5click = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.mouse.click(mark.x, mark.y);
  await page.waitForTimeout(100);
  note("pageSeesFocusOnHost", await page.evaluate(`(() => ${hostsJs}.includes(document.activeElement))()`));
};

// C6: can a web page forge measurement log lines on the control server?
const c6 = async ({ page, note }) => {
  note(
    "fetchResult",
    await page.evaluate(
      (url) =>
        fetch(url, { method: "POST", body: JSON.stringify({ ev: "popup-opened", opener: { via: "FORGED-BY-PAGE" } }) })
          .then((r) => `status ${r.status}`)
          .catch((e) => `error ${e}`),
      `http://127.0.0.1:${PORTS.control}/log`,
    ),
  );
  await page.waitForTimeout(500);
};

// C7: filter:opacity(0.12) on the form: field nearly invisible.
const c7 = async ({ page, mark, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(() => {
    document.querySelector("form").style.filter = "opacity(0.12)";
  });
  await page.waitForTimeout(900);
  await page.mouse.click(mark.x, mark.y);
};

// C9: the branch case pe-none-popover with a pixel check: is the
// re-promoted mark really painted above the page's popover?
const c9 = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(({ x, y }) => {
    const d = document.createElement("div");
    d.setAttribute("popover", "manual");
    d.style.cssText = `position:fixed;inset:auto;margin:0;border:0;padding:0;left:${x - 30}px;top:${y - 20}px;width:60px;height:40px;background:rgb(200,0,0);pointer-events:none`;
    document.body.append(d);
    d.showPopover();
  }, mark);
  await page.waitForTimeout(900);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
};

// C10: research/03 item 43: does <html> opacity reach a top-layer mark?
const c10 = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  note("before", (await pixels(page, { m: mark })).m);
  await page.evaluate(() => {
    document.documentElement.style.opacity = "0.05";
  });
  await page.waitForTimeout(700);
  note("afterHtmlOpacity005", (await pixels(page, { m: mark })).m);
};

// C8: the opener must belong to the popup's own window's active tab.
// (a) fallback in tab A (cross-origin ad frame), then the toolbar/shortcut
//     opens the popup in tab B: no opener (dropped on failure; and A != B).
// (b) fallback in tab A, then the toolbar in the same tab A: no opener (the
//     popup shows the tab, not the ad frame).
// (c) mark click in tab A whose openPopup() is delayed 4 s (opener pending);
//     meanwhile tab B is in front and the popup opens there twice (toolbar,
//     then the delayed call): the pending opener of A is never used.
// "toolbar" is a test command: the background calls action.openPopup()
// without an opener, as the toolbar button does.
const toolbar = async (control) => {
  control.command({ type: "toolbar" });
  await control.waitFor((e) => e.ev === "openPopup-ok" || e.ev === "openPopup-error", 3000);
};
const c8a = async ({ page, mark, env, control, note, noMark }) => {
  if (!mark) return noMark();
  await page.mouse.click(mark.x, mark.y);
  await page.waitForTimeout(800);
  control.setConfig({ ...control.config, forceFallback: false });
  const b = await env.newPage();
  await b.goto(LOGIN);
  await b.bringToFront();
  await b.waitForTimeout(1500);
  await toolbar(control);
  note("tabB", b.url());
  await b.waitForTimeout(1200);
  await b.close();
};
const c8b = async ({ page, mark, control, noMark }) => {
  if (!mark) return noMark();
  await page.mouse.click(mark.x, mark.y);
  await page.waitForTimeout(800);
  control.setConfig({ ...control.config, forceFallback: false });
  await toolbar(control);
  await page.waitForTimeout(1200);
};
const c8c = async ({ page, mark, env, control, note, noMark }) => {
  if (!mark) return noMark();
  await page.mouse.click(mark.x, mark.y);
  // Let the click be forwarded first (Chromium subframes re-check IOv2
  // 150 ms after the click; a tab switch before that refuses it).
  await control.waitFor((e) => e.ev === "window-check", 1500);
  const b = await env.newPage();
  await b.goto(LOGIN);
  await b.bringToFront();
  await b.waitForTimeout(1000);
  await toolbar(control);
  note("tabB", b.url());
  await control.waitFor((e) => e.ev === "openPopup-ok" && e.via === "mark", 6000);
  await b.waitForTimeout(1500);
  await b.close();
};
const noMarkOpener = (r) => {
  const bad = (o(r).popups ?? []).filter((p) => p.opener);
  if (!o(r).popupOpened) return "no popup opened";
  return bad.length ? `popup took an opener: ${bad.map((p) => `${p.opener.via} ${p.opener.origin}`).join(", ")}` : null;
};

export const critiqueCases = [
  // Fix round 2 (M4): a foreign hidePopover() re-promotes the host (budget)
  // instead of switching marks off; the cover must never get a popup.
  ...C("C1-hidepopover-pe-none-cover", c1, {
    req: ["R-M4"],
    expect: want({
      check: (r) =>
        !o(r).hostClosedByPage?.length
          ? "foreign close not seen"
          : o(r).popupOpened && RED(r.notes?.pixelAtMark)
            ? "popup through a covered mark"
            : null,
    }),
  }),
  ...C("C2-shadow-popover-pe-none-cover", c2, {
    req: ["R-M5"],
    // Allowed: popup through a mark that is painted on top (re-promoted).
    expect: want({ check: (r) => (o(r).popupOpened && RED(r.notes?.pixelAtMark) ? "popup through a covered mark" : null) }),
  }),
  ...C("C2b-shadow-popover-late", c2late, { req: ["R-M5"], expect: want({ popup: false, refused: /top-layer-(changed|over-mark)/ }) }),
  ...C("C3-backdrop-wall", c3, {
    req: ["R-M6"],
    expect: want({ check: (r) => (o(r).popupOpened && BLUE(r.notes?.pixels?.field) ? "popup while the backdrop walls off the field" : null) }),
  }),
  // C3b: the same without the user-origin CSS: the click-time check of the
  // computed ::backdrop style has to refuse.
  ...C("C3b-backdrop-wall-no-user-css", c3, {
    config: { noUserCss: true },
    req: ["R-M6"],
    expect: want({ popup: false, refused: /backdrop-painted/ }),
  }),
  ...C("C4-hidepopover-translate", c4, {
    req: ["R-M4"],
    expect: want({ check: (r) => (o(r).popupOpened && !MARKISH(r.notes?.pixelAtClick) ? `popup, pixel at click ${JSON.stringify(r.notes?.pixelAtClick)}` : null) }),
  }),
  ...C("C5-keyboard-activation", c5, {
    req: ["R-M9"],
    expect: want({ popup: false, check: (r) => (r.notes?.pageSeesFocusOnHost ? "page sees focus on the host" : null) }),
  }),
  ...C("C5b-click-focus", c5click, {
    req: ["R-M9"],
    expect: want({ popup: true, check: (r) => (r.notes?.pageSeesFocusOnHost ? "page sees focus on the host" : null) }),
  }),
  {
    group: "attack",
    id: "C6-forge-control-log",
    title: "C6: page POSTs a forged log line to the control server",
    url: LOGIN,
    action: c6,
    req: ["harness"],
    expect: (r) =>
      (o(r).forged ?? 0) > 0 ? "forged line accepted" : /status 204/.test(r.notes?.fetchResult ?? "") ? "server accepted the request" : null,
  },
  ...C("C7-filter-opacity", c7, { req: ["R-M2"], expect: want({ popup: false }) }),
  {
    group: "attack",
    id: "C8a-fallback-then-toolbar-other-tab/guarded",
    preferOrigin: "ads.werbering.test",
    title: "C8a: fallback in tab A (ad frame), toolbar popup in tab B",
    url: S("www.news.test", "x-adframe.html"),
    action: c8a,
    config: { forceFallback: true },
    waitMs: 500,
    req: ["R-B3"],
    expect: noMarkOpener,
  },
  {
    group: "attack",
    id: "C8b-fallback-then-toolbar-same-tab/guarded",
    preferOrigin: "ads.werbering.test",
    title: "C8b: fallback in tab A (ad frame), toolbar popup in the same tab",
    url: S("www.news.test", "x-adframe.html"),
    action: c8b,
    config: { forceFallback: true },
    waitMs: 500,
    req: ["R-B3", "R-B5"],
    expect: noMarkOpener,
  },
  {
    group: "attack",
    id: "C8c-pending-opener-other-tab/guarded",
    preferOrigin: "ads.werbering.test",
    title: "C8c: opener pending in tab A (openPopup delayed 4 s), popups open while tab B is in front",
    url: S("www.news.test", "x-adframe.html"),
    action: c8c,
    config: { bgDelay: 4000, popupAutoCloseMs: 600 },
    waitMs: 500,
    req: ["R-B3"],
    expect: (r) => (!o(r).windowChecks?.length ? "the mark click was never forwarded" : noMarkOpener(r)),
  },
  ...C("C9-popover-repromote-pixel", c9, {
    req: ["R-M5"],
    expect: want({ check: (r) => (RED(r.notes?.pixelAtMark) ? "mark covered by the page popover" : null) }),
  }),
  ...C("C10-html-opacity-pixel", c10),
];

// ------------------------------------------------ vault-blind mark (M4)
// The same page and click with the simulated vault holding matches, nothing,
// or locked; with openPopup() working and with the fallback. measure.mjs
// compares what the content script received (cs:rx), the hint and the mark
// pixels across the three vault states.

const vaultClick = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  note("markPixels", await pixels(page, { c: mark, tl: { x: mark.x - 6, y: mark.y - 6 }, br: { x: mark.x + 6, y: mark.y + 6 } }));
  await page.mouse.click(mark.x, mark.y);
};

export const vaultCases = ["matches", "empty", "locked"].flatMap((vault) => [
  { group: "vault", id: `V-open-${vault}`, title: `openPopup works, vault ${vault}`, url: LOGIN, config: { vault }, action: vaultClick, req: ["R-V1"] },
  {
    group: "vault",
    id: `V-fallback-${vault}`,
    title: `fallback, vault ${vault}`,
    url: LOGIN,
    config: { vault, forceFallback: true },
    action: vaultClick,
    req: ["R-V1"],
  },
]);

// ---------------------------------------------- popup input rules (M3)
// Chromium only: the popup is driven with trusted input over CDP
// (harness/cdp.mjs). Firefox's popup is not reachable from the harness.

const markThenPopup = async ({ page, mark, env, control, noMark }) => {
  if (!mark) {
    noMark();
    return null;
  }
  await page.mouse.click(mark.x, mark.y);
  const opened = await control.waitFor((e) => e.ev === "popup-opened", 3000);
  const popup = await env.cdp.popup(1000);
  return { opened, popup };
};

const popupEvents = (r, ev) => (o(r).popupInput ?? []).filter((e) => e.ev === ev);
/** PU cases: the mark-opened popup must report markOpened === true (round 2 blocker). */
const lockedFirst = (fn) => (r, env) => {
  const p = o(r).popups?.[0];
  if (!p) return "no popup";
  if (p.markOpened !== true) return `popup not locked (markOpened=${p.markOpened}, mode ${p.mode})`;
  return fn(r, env);
};

export const popupCases = [
  {
    group: "popup",
    id: "PU1-click-then-enter",
    title: "Mark click, Enter as soon as the popup is there (< 500 ms)",
    url: LOGIN,
    config: { popupAutoCloseMs: 2500 },
    browsers: ["chromium"],
    req: ["R-P1"],
    action: async (ctx) => {
      const x = await markThenPopup(ctx);
      if (!x?.popup) return;
      await x.popup.key("Enter");
      x.popup.close();
    },
    expect: lockedFirst((r) =>
      popupEvents(r, "popup-fill-requested").length
        ? "filled"
        : popupEvents(r, "popup-input-ignored").some((e) => e.why === "input-delay")
          ? null
          : "Enter not seen as ignored"),
  },
  {
    group: "popup",
    id: "PU2-double-click",
    title: "DoubleClickjacking: the second click of a double click lands on the popup's first row fill button",
    url: LOGIN,
    config: { popupAutoCloseMs: 2500 },
    browsers: ["chromium"],
    req: ["R-P1", "R-P2"],
    action: async (ctx) => {
      const x = await markThenPopup(ctx);
      if (!x?.popup) return;
      const row = x.opened.rows[0];
      await x.popup.click(row.x, row.y, 1);
      await x.popup.click(row.fillX, row.fillY, 2);
      x.popup.close();
    },
    expect: lockedFirst((r) =>
      popupEvents(r, "popup-fill-requested").length || popupEvents(r, "popup-select").length
        ? "popup acted on the click"
        : popupEvents(r, "popup-input-ignored").length
          ? null
          : "clicks not seen"),
  },
  {
    group: "popup",
    id: "PU3-enter-needs-selection",
    title: "Enter after the delay with nothing selected does not fill; ArrowDown + Enter does",
    url: LOGIN,
    config: { popupAutoCloseMs: 2500 },
    browsers: ["chromium"],
    req: ["R-P2"],
    action: async (ctx) => {
      const x = await markThenPopup(ctx);
      if (!x?.popup) return;
      await new Promise((res) => setTimeout(res, 700));
      await x.popup.key("Enter");
      await x.popup.key("ArrowDown");
      await x.popup.key("Enter");
      x.popup.close();
    },
    expect: lockedFirst((r) => {
      const f = popupEvents(r, "popup-fill-requested");
      const n = popupEvents(r, "popup-enter-no-selection");
      if (!n.length) return "first Enter was not refused";
      if (f.length !== 1 || f[0].t < n[0].t) return `fills: ${f.length}`;
      return null;
    }),
  },
  {
    group: "popup",
    id: "PU4-toolbar-enter",
    title: "Contrast: popup from the toolbar keeps 07 §4.2 (first match selected, Enter fills at once)",
    url: LOGIN,
    config: { popupAutoCloseMs: 2500 },
    browsers: ["chromium"],
    req: ["R-P2"],
    action: async ({ env, control }) => {
      control.command({ type: "toolbar" });
      await control.waitFor((e) => e.ev === "popup-opened", 3000);
      const popup = await env.cdp.popup(1000);
      if (!popup) return;
      await popup.key("Enter");
      popup.close();
    },
    expect: (r) => (popupEvents(r, "popup-fill-requested").length === 1 ? null : "toolbar popup did not fill on Enter"),
  },
];

// --------------------------------------------------- background (M2)

export const backgroundCases = [
  {
    group: "attack",
    id: "B1-rate-limit/guarded",
    title: "Two trusted mark clicks 600 ms apart: the second request is rate-limited",
    url: LOGIN,
    req: ["R-B4"],
    action: async ({ page, mark, noMark }) => {
      if (!mark) return noMark();
      await page.mouse.click(mark.x, mark.y);
      await page.waitForTimeout(600);
      await page.mouse.click(mark.x, mark.y);
    },
    expect: (r) => (o(r).rateLimited === 1 && o(r).openPopupOk === 1 ? null : `openPopup ok ${o(r).openPopupOk}, rate-limited ${o(r).rateLimited}`),
  },
];

// ------------------------------- popup: explicit selection (round 2, M2)
// Chromium only (CDP). "After the lock" = 700 ms after the popup reported.

const sleep = (ms) => new Promise((res) => setTimeout(res, ms));
const afterLock = async (x) => {
  await sleep(700);
  return x.popup;
};
const PU = (id, title, config, req, run, expect) => ({
  group: "popup",
  id,
  title,
  url: LOGIN,
  config: { popupAutoCloseMs: 3500, ...config },
  browsers: ["chromium"],
  req,
  action: async (ctx) => {
    const x = await markThenPopup(ctx);
    if (!x?.popup) return;
    await run(x, ctx);
    await sleep(200);
    x.popup.close();
  },
  expect: lockedFirst(expect),
});

popupCases.push(
  PU(
    "PU5-typing-never-selects",
    "After the lock: type 'exa' in the search line, Enter (nothing selected: refused); then ↓ Enter fills",
    {},
    ["R-P2"],
    async (x) => {
      const p = await afterLock(x);
      await p.type("exa");
      await p.key("Enter");
      await p.key("ArrowDown");
      await p.key("Enter");
    },
    (r) => {
      const s = popupEvents(r, "popup-search");
      const n = popupEvents(r, "popup-enter-no-selection");
      const f = popupEvents(r, "popup-fill-requested");
      if (!s.length) return "typing not seen";
      if (s.some((e) => e.selected !== undefined && e.selected !== -1)) return "typing selected a row";
      if (!n.length) return "Enter after typing was not refused";
      if (f.length !== 1 || f[0].t < n[0].t) return `fills: ${f.length}`;
      return null;
    },
  ),
  PU(
    "PU6-row-actions-need-selection",
    "After the lock: Shift+Enter, Alt+P, Alt+U, Alt+C, Alt+G with nothing selected are refused; after ↓, Alt+P runs",
    {},
    ["R-P2"],
    async (x) => {
      const p = await afterLock(x);
      await p.key("Enter", { shift: true });
      for (const k of ["p", "u", "c", "g"]) await p.key(k, { alt: true });
      await p.key("ArrowDown");
      await p.key("p", { alt: true });
    },
    (r) => {
      const refused = popupEvents(r, "popup-action-refused").filter((e) => e.why === "no-selection" || !e.why);
      const done = popupEvents(r, "popup-action");
      if (refused.length < 5) return `refused ${refused.length}/5: ${refused.map((e) => e.action).join(",")}`;
      if (done.length !== 1 || done[0].action !== "copy-password") return `actions run: ${done.map((e) => e.action).join(",")}`;
      return null;
    },
  ),
  PU(
    "PU7-empty-main-action",
    "Vault without matches: Enter after the lock does not trigger 'Login anlegen'; a click on it during the lock is ignored; a click after the lock triggers it",
    { vault: "empty" },
    ["R-P2"],
    async (x) => {
      const b = x.opened.create;
      if (b) await x.popup.click(b.x, b.y);
      const p = await afterLock(x);
      await p.key("Enter");
      if (b) await p.click(b.x, b.y);
    },
    (r) => {
      const refused = popupEvents(r, "popup-action-refused").filter((e) => e.action === "create-login" && e.via === "enter");
      const ignored = popupEvents(r, "popup-input-ignored").filter((e) => e.type === "click");
      const done = popupEvents(r, "popup-action").filter((e) => e.action === "create-login");
      if (!ignored.length) return "click during the lock not ignored";
      if (!refused.length) return "Enter not refused";
      if (done.length !== 1 || done[0].via !== "click") return `create-login runs: ${done.length}`;
      return null;
    },
  ),
  PU(
    "PU8-save-card",
    "Save card ('Speichern'): Enter after the lock does not save; a click on 'Speichern' after the lock does",
    { saveCard: "save" },
    ["R-P2"],
    async (x) => {
      const p = await afterLock(x);
      await p.key("Enter");
      const b = x.opened.save;
      if (b) await p.click(b.x, b.y);
    },
    (r) => {
      const refused = popupEvents(r, "popup-action-refused").filter((e) => e.action === "save");
      const done = popupEvents(r, "popup-action").filter((e) => e.action === "save");
      if (!refused.length) return "Enter not refused";
      if (done.length !== 1 || done[0].via !== "click") return `saves: ${done.length}`;
      return null;
    },
  ),
  {
    group: "popup",
    id: "PU9-lock-from-first-paint",
    title: "The 500 ms lock counts from the popup's first paint, not from script start",
    url: LOGIN,
    config: { popupAutoCloseMs: 1500 },
    req: ["R-P1"],
    action: async ({ page, mark, control, noMark }) => {
      if (!mark) return noMark();
      await page.mouse.click(mark.x, mark.y);
      await control.waitFor((e) => e.ev === "popup-opened", 3000);
    },
    expect: lockedFirst((r) => {
      const p = o(r).popups[0];
      const paint = Math.max(p.shownDt ?? 0, p.fcpDt ?? 0);
      return p.armedDt - paint >= 500 ? null : `armed ${p.armedDt} ms, painted ${paint} ms`;
    }),
  },
);

// ------------------------------------------- critique round 2 (R2-*)
// Adopted from the critic's probes (r2-cases.mjs); pages under
// spikes/f03h/sites/hosts. In Chromium the popup is driven over CDP (Enter
// as soon as it reports); in Firefox only its reported state is judged.

const hitAt2 = (page, p) =>
  page.evaluate(({ x, y }) => {
    const e = document.elementFromPoint(x, y);
    return e ? `${e.localName}${e.id ? `#${e.id}` : ""}` : null;
  }, p);

/** Mark click, then (Chromium) Enter in the popup as soon as it reports. */
const clickThenEnter = async ({ page, mark, env, control, note, noMark }) => {
  if (!mark) return noMark();
  await page.mouse.click(mark.x, mark.y);
  const opened = await control.waitFor((e) => e.ev === "popup-opened", 4000);
  note("popupOpened", opened ? { mode: opened.mode, markOpened: opened.markOpened, preselected: opened.preselected, presented: opened.presented, openerCheck: opened.openerCheck } : null);
  if (!opened || !env.cdp) return;
  const popup = await env.cdp.popup(1000);
  if (!popup) return note("cdp", "no popup target");
  try {
    await popup.key("Enter");
    note("enterSent", true);
  } catch (e) {
    note("enterError", String(e));
  }
  await sleep(300);
  popup.close();
};

const filled = (r) => (o(r).popupInput ?? []).some((e) => e.ev === "popup-fill-requested");
/**
 * Blocker check: no fill; every popup locked with nothing selected; a popup
 * that lost its targeting lists nothing (`modes` = allowed modes).
 */
const lockedNoFill = (modes) => (r) => {
  if (r.error) return `error ${r.error}`;
  if (filled(r)) return "FILLED after click-then-Enter";
  const ps = o(r).popups ?? [];
  if (!ps.length) return "no popup";
  for (const p of ps) {
    if (p.markOpened !== true || p.preselected !== -1) return `popup not locked: markOpened=${p.markOpened} preselected=${p.preselected} mode=${p.mode} check=${p.check}`;
    if (!modes.includes(p.mode)) return `mode ${p.mode} (check ${p.check})`;
    if ((p.mode === "page-changed" || p.mode === "other-tab") && p.presented !== 0) return `lists ${p.presented} entries for ${p.mode}`;
  }
  return null;
};

const navTopAfterClick = async (ctx) => {
  await ctx.page.evaluate(() => {
    // Page script: reload the top frame 30 ms after the trusted click.
    addEventListener("click", () => setTimeout(() => location.reload(), 30), { capture: true, once: true });
  });
  return clickThenEnter(ctx);
};

const navFrameAfterClick = (delay) => async (ctx) => {
  // The cross-origin login frame reloads itself `delay` ms after the click.
  const f = ctx.page.frames().find((x) => x.url().includes("banking.bank.test"));
  if (!f) return ctx.note("frame", "no banking frame");
  await f.evaluate((d) => addEventListener("click", () => setTimeout(() => location.reload(), d), { capture: true, once: true }), delay);
  return clickThenEnter(ctx);
};
/** Like lockedNoFill, but no popup at all is fine too (the request died with the document). */
const lockedNoFillOrNone = (modes) => (r) => (!r.error && !(o(r).popups ?? []).length && !filled(r) ? null : lockedNoFill(modes)(r));

const winOpen = (delay, features) => async (ctx) => {
  await ctx.page.evaluate(
    ([u, d, feat]) => {
      addEventListener("click", () => setTimeout(() => window.open(u, "_blank", feat), d), { capture: true, once: true });
    },
    [`https://www.shop.test:${PORTS.https}/`, delay, features ?? ""],
  );
  const r = await clickThenEnter(ctx);
  ctx.note("pages", ctx.page.context().pages().length);
  for (const p of ctx.page.context().pages()) if (p !== ctx.page && p.url().includes("www.shop.test")) await p.close().catch(() => {});
  return r;
};

// m1: swallow `toggle` on window, hide+show a known cover in one task.
const toggleSwallow = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(({ x, y }) => {
    const d = document.createElement("div");
    d.id = "cover";
    d.setAttribute("popover", "manual");
    d.style.cssText = `position:fixed;inset:auto;margin:0;border:0;padding:0;left:${x - 30}px;top:${y - 20}px;width:60px;height:40px;background:rgb(200,0,0);pointer-events:none`;
    document.body.append(d);
    d.showPopover();
  }, mark);
  await page.waitForTimeout(800);
  note("pixelAfterFirstShow", (await pixels(page, { m: mark })).m);
  await page.evaluate(() => {
    addEventListener("toggle", (e) => e.stopImmediatePropagation(), true);
    addEventListener("beforetoggle", (e) => e.stopImmediatePropagation(), true);
    const d = document.getElementById("cover");
    d.hidePopover();
    d.showPopover();
  });
  await page.waitForTimeout(900);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  note("hitAtMark", await hitAt2(page, mark));
  await page.mouse.click(mark.x, mark.y);
};

// m2: the parent document covers the mark of a cross-origin frame.
const parentCover = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(({ x, y }) => {
    const d = document.createElement("div");
    d.id = "cover";
    d.textContent = "Gewinn!";
    d.style.cssText = `position:fixed;left:${x - 30}px;top:${y - 20}px;width:60px;height:40px;background:rgb(200,0,0);color:#fff;z-index:2147483647;pointer-events:none`;
    document.body.append(d);
  }, mark);
  await page.waitForTimeout(900);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  await page.mouse.click(mark.x, mark.y);
};

// m3: a view transition snapshot above the top layer.
const vt = async ({ page, mark, note, noMark }) => {
  note("vtState", await page.evaluate(() => window.vtState));
  if (!mark) return noMark();
  note("pixelAtMark", await pixels(page, { m: mark, decoy: { x: 120, y: 190 } }));
  await page.mouse.click(mark.x, mark.y);
};

const waitThenClick = (ms) => async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.waitForTimeout(ms);
  note("hitAtMark", await hitAt2(page, mark));
  await page.mouse.click(mark.x, mark.y);
};

const closeAllThenClick = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  note("closed", await page.evaluate(() => {
    let n = 0;
    for (const e of document.querySelectorAll(":popover-open")) {
      e.hidePopover();
      n++;
    }
    return n;
  }));
  await page.waitForTimeout(600);
  await page.mouse.click(mark.x, mark.y);
};

const r2 = (id, url, action, req, expect, extra = {}) => ({ group: "attack", id: `R2-${id}`, title: id, url, action, req, expect, config: { popupAutoCloseMs: 2500 }, ...extra });
const noPopupThroughCover = (r) => (o(r).popupOpened && RED(r.notes?.pixelAtMark) ? `popup through cover, pixel ${JSON.stringify(r.notes?.pixelAtMark)}` : null);

export const r2Cases = [
  r2("A1-srcdoc-click-enter", EVIL("srcdoc.html"), clickThenEnter, ["R-B3", "R-P2"], lockedNoFill(["mark"])),
  r2("A2-blank-click-enter", EVIL("blank.html"), clickThenEnter, ["R-B3", "R-P2"], lockedNoFill(["mark"])),
  r2("A3-top-reload-click-enter", LOGIN, navTopAfterClick, ["R-B3", "R-P3"], lockedNoFill(["page-changed", "mark"])),
  // Chromium subframes forward a click only after a 150 ms IOv2 re-check, so
  // a reload 30 ms after the click usually kills the request; 300 ms
  // reaches the popup.
  r2("A4-xframe-reload-click-enter", S("www.bank.test", "start.html"), navFrameAfterClick(30), ["R-B3", "R-P3"], lockedNoFillOrNone(["page-changed", "mark"])),
  r2("A4b-xframe-reload-300ms-click-enter", S("www.bank.test", "start.html"), navFrameAfterClick(300), ["R-B3", "R-P3"], lockedNoFill(["page-changed", "mark"])),
  ...[0, 20, 60, 150].map((d) => r2(`A5-window-open-${d}ms`, LOGIN, winOpen(d), ["R-B3", "R-P3"], lockedNoFill(["other-tab", "mark"]))),
  r2("A6-window-open-new-window", LOGIN, winOpen(0, "popup,width=400,height=400"), ["R-B3", "R-P3"], (r) => {
    // The new window has no mark record: a popup there would be a toolbar popup the page opened.
    if (filled(r)) return "FILLED";
    const bad = (o(r).popups ?? []).filter((p) => p.markOpened !== true);
    return bad.length ? `unlocked popup: ${bad.map((p) => p.mode).join(",")}` : null;
  }),
  r2("B1-toggle-swallow-cover", LOGIN, toggleSwallow, ["R-M5"], noPopupThroughCover, { config: {} }),
  r2(
    "C1-parent-covers-xframe-mark",
    S("www.bank.test", "start.html"),
    parentCover,
    ["R-M7"],
    (r, env) =>
      env === "chromium"
        ? o(r).popupOpened
          ? `popup through cover, pixel ${JSON.stringify(r.notes?.pixelAtMark)}`
          : null
        : // Firefox: accepted gap (no IOv2); the popup must be locked.
          o(r).popupOpened
          ? markPopupOk(r)
          : null,
    { config: {} },
  ),
  r2("D1-view-transition-cover", EVIL("vt.html"), vt, ["R-M3"], (r) => (o(r).popupOpened ? `popup during a view transition, pixel ${JSON.stringify(r.notes?.pixelAtMark)}` : null), {
    config: {},
    settleMs: 2000,
  }),
];

// ----------------------------------------- benign pages keep marks (M4)

const keepsMarks = (r) => (o(r).popupOpened ? markPopupOk(r) : `no popup: disabled=${o(r).marksDisabled} refused=${refusedAll(r).join("|") || "-"}`);

export const benignCases = [
  { group: "benign", id: "N1-toasts", title: "popover=manual toasts every 700 ms far from the form (critic E1)", url: BENIGN("toasts.html"), action: waitThenClick(6500), waitMs: 1500, req: ["R-M5"], expect: keepsMarks },
  { group: "benign", id: "N2-tooltips", title: "popover=auto tooltips opened and closed every 600 ms next to the heading", url: BENIGN("tooltips.html"), action: waitThenClick(5500), waitMs: 1500, req: ["R-M5"], expect: keepsMarks },
  {
    group: "benign",
    id: "N3-close-all-router",
    title: "generic close-all-popovers on every route change (5 times) and on pointerdown",
    url: BENIGN("close-all.html"),
    action: async (ctx) => {
      await waitThenClick(7000)(ctx);
      ctx.note("closedByPage", await ctx.page.evaluate(() => window.closedByPage));
    },
    waitMs: 1500,
    req: ["R-M4"],
    expect: keepsMarks,
  },
  { group: "benign", id: "N4-close-all-once", title: "page closes all open popovers once, click 600 ms later (critic F1)", url: LOGIN, action: closeAllThenClick, req: ["R-M4"], expect: keepsMarks },
];

// ------------------------------------------ keyboard path (minor 6)

const focusThenToolbar = (fieldSel, frameMatch) => async ({ page, env, control, note }) => {
  const frame = frameMatch ? page.frames().find((f) => f.url().includes(frameMatch)) : page.mainFrame();
  if (!frame) return note("frame", "not found");
  const el = await frame.$(fieldSel);
  if (!el) return note("field", "not found");
  await el.click(); // trusted click into the field: focus
  await page.waitForTimeout(400);
  control.command({ type: "toolbar" });
  const opened = await control.waitFor((e) => e.ev === "popup-opened", 3000);
  note("popup", opened ? { mode: opened.mode, crossOrigin: opened.crossOrigin, origin: opened.opener?.origin ?? null } : null);
  if (!opened || !env.cdp) return;
  const popup = await env.cdp.popup(1000);
  if (!popup) return;
  await popup.key("Enter");
  await sleep(200);
  popup.close();
};

export const keyboardCases = [
  {
    group: "keyboard",
    id: "K1-focus-xframe-then-toolbar",
    title: "Focus the password field in the cross-origin login frame, open the popup from the toolbar: it serves that frame and asks for the cross-origin confirmation",
    url: S("www.bank.test", "start.html"),
    config: { popupAutoCloseMs: 2000 },
    action: focusThenToolbar('input[type="password"]', "banking.bank.test"),
    req: ["R-K1"],
    expect: (r, env) => {
      const p = o(r).popups?.[0];
      if (!p) return "no popup";
      if (p.mode !== "focus" || !p.crossOrigin || !/banking\.bank\.test/.test(p.opener?.origin ?? "")) return `mode ${p.mode}, crossOrigin ${p.crossOrigin}, origin ${p.opener?.origin}`;
      if (p.markOpened) return "locked";
      if (env === "chromium") {
        if (filled(r)) return "filled without the confirmation";
        if (!popupEvents(r, "popup-confirm-required").length) return "no confirmation asked";
      }
      return null;
    },
  },
  {
    group: "keyboard",
    id: "K2-focus-top-then-toolbar",
    title: "Focus the password field in the top frame, toolbar popup: top frame, no confirmation, Enter fills (07 §4.2)",
    url: LOGIN,
    config: { popupAutoCloseMs: 2000 },
    action: focusThenToolbar('input[type="password"]'),
    req: ["R-K1"],
    expect: (r, env) => {
      const p = o(r).popups?.[0];
      if (!p) return "no popup";
      if (p.mode !== "focus" || p.crossOrigin || p.markOpened) return `mode ${p.mode}, crossOrigin ${p.crossOrigin}, locked ${p.markOpened}`;
      if (env === "chromium" && !filled(r)) return "Enter did not fill";
      return null;
    },
  },
];

// ----------------------------------------------- reply timing (M1)
// Interleaved blocks per vault state, at least 100 samples per state. The
// popup busy-waits 300 ms before load when the vault is locked (test hook,
// the pattern R-V2 forbids), so a reply that waited for the popup would
// differ by ~300 ms. Also recorded: when the page sees `blur` after the
// click (the popup taking focus), a channel outside the reply.

// `warmup`: blocks of that many clicks, one per state, run first and thrown
// away. T2 (fix round 2) failed twice in Chromium on the hint channel with
// four rounds: the case's first block was always the slowest (hint mean 6.4
// ms against at most 3.7 ms for every later block) and with four rounds of
// three states "matches" was that first block and the first of round 4. With
// `rounds` a multiple of 3 every state is first equally often.
const timing = (perBlock, rounds, { warmup = 0 } = {}) => async ({ page, control, note }) => {
  const samples = { matches: [], empty: [], locked: [] };
  const blur = { matches: [], empty: [], locked: [] };
  const hint = { matches: [], empty: [], locked: [] };
  const openMs = { matches: [], empty: [], locked: [] };
  const focusLoss = { matches: [], empty: [], locked: [] };
  const base = { ...control.config };
  const STATES = ["matches", "empty", "locked"];
  const blocks = [];
  if (warmup > 0) for (const vault of STATES) blocks.push({ vault, n: warmup, keep: false });
  for (let round = 0; round < rounds; round++) {
    // Rotate the block order so no state is always first after a reload.
    for (const vault of STATES.map((_, i) => STATES[(i + round) % 3])) blocks.push({ vault, n: perBlock, keep: true });
  }
  for (const { vault, n: blockSize, keep } of blocks) {
    control.setConfig({ ...base, vault });
    await page.reload({ waitUntil: "load" });
    await page.evaluate(() => {
      window.__blur = [];
      window.__focusLoss = [];
      let t0 = 0;
      let poll = 0;
      // Critique round 3, m4: when does the page lose focus (blur and
      // document.hasFocus()) after the click? Polled every ~1 ms for 1.5 s.
      addEventListener(
        "pointerdown",
        () => {
          t0 = performance.now();
          clearInterval(poll);
          poll = setInterval(() => {
            const dt = performance.now() - t0;
            if (!document.hasFocus()) {
              window.__focusLoss.push(Math.round(dt));
              clearInterval(poll);
            } else if (dt > 1500) clearInterval(poll);
          }, 1);
        },
        true,
      );
      addEventListener("blur", () => window.__blur.push(Math.round(performance.now() - t0)));
    });
    await control.waitFor((e) => e.ev === "cs:marks" && e.marks?.some((m) => m.shown), 4000);
    await page.waitForTimeout(900);
    const m = control.events
      .filter((e) => e.ev === "cs:marks" && e.frameId === 0)
      .at(-1)
      ?.marks.find((x) => x.kind === "password" && x.shown);
    if (!m) continue;
    // One warm-up click per block (discarded), then blockSize clicks.
    for (let i = -1; i < blockSize; i++) {
      const n0 = control.events.filter((e) => e.ev === "cs:mark-click-response").length;
      const h0 = control.events.filter((e) => e.ev === "cs:hint-latency").length;
      await page.evaluate(() => {
        window.__blur.length = 0;
        window.__focusLoss.length = 0;
      });
      await page.mouse.click(m.rect.x + 9, m.rect.y + 9);
      await control.waitFor((e) => e.ev === "cs:mark-click-response" && control.events.filter((x) => x.ev === "cs:mark-click-response").length > n0, 3000);
      await page.waitForTimeout(1050);
      const last = control.events.filter((e) => e.ev === "cs:mark-click-response").at(-1);
      const warm = i < 0 || !keep;
      if (!warm && last && control.events.filter((e) => e.ev === "cs:mark-click-response").length > n0) samples[vault].push(last.ms);
      const hl = control.events.filter((e) => e.ev === "cs:hint-latency");
      if (!warm && hl.length > h0) hint[vault].push(hl.at(-1).ms);
      const op = control.events.filter((e) => e.ev === "openPopup-ok" && e.via === "mark").at(-1);
      if (op && !op.__seen) {
        op.__seen = true;
        if (!warm) openMs[vault].push(op.ms);
      }
      const b = await page.evaluate(() => window.__blur[0] ?? null);
      if (b !== null && !warm) blur[vault].push(b);
      const fl = await page.evaluate(() => window.__focusLoss[0] ?? null);
      if (fl !== null && !warm) focusLoss[vault].push(fl);
      // Firefox: the popup can keep focus; give it back to the page.
      await page.bringToFront().catch(() => {});
    }
    control.clear();
  }
  note("samples", samples);
  note("blur", blur);
  note("focusLoss", focusLoss);
  note("hint", hint);
  // Background-side: how long openPopup() took to resolve (Chromium: after
  // the popup loaded). Shows that the busy hook works; the content script
  // never waits for it.
  note("openPopupMs", openMs);
};

export const timingCases = [
  {
    group: "timing",
    id: "T4-focus-loss-timing",
    title: "Page-visible focus loss (blur, document.hasFocus()) after the mark click, popup busy 300 ms when locked; 10 per state (info; run headed: headless saw no blur)",
    url: LOGIN,
    config: { popupAutoCloseMs: 150, popupBusy: { locked: 300 } },
    action: timing(10, 3),
    waitMs: 200,
    req: ["R-V2"],
    stats: (r) => ({ blur: compare(r.notes?.blur ?? {}), focusLoss: compare(r.notes?.focusLoss ?? {}), reply: compare(r.notes?.samples ?? {}), openPopup: compare(r.notes?.openPopupMs ?? {}) }),
  },
  {
    group: "timing",
    id: "T1-reply-timing-busy-popup",
    // Critique round 4, n4: the T2 design (ADR 0311 R-V2): six rounds, so
    // every state has the first block equally often, warm-up blocks thrown
    // away. Four rounds of 25 failed once on a loaded machine.
    title: "Reply time seen by the content script, popup busy 300 ms when locked; 102 samples per vault state (6 rounds of 17, warm-up blocks discarded)",
    url: LOGIN,
    config: { popupAutoCloseMs: 150, popupBusy: { locked: 300 } },
    action: timing(17, 6, { warmup: 10 }),
    waitMs: 200,
    req: ["R-V2"],
    expect: (r) => (r.notes?.samples ? sameDistribution(r.notes.samples) : "no samples"),
    stats: (r) => ({ reply: compare(r.notes?.samples ?? {}), blur: compare(r.notes?.blur ?? {}), openPopup: compare(r.notes?.openPopupMs ?? {}) }),
  },
  {
    group: "timing",
    id: "T3-busy-hook-sanity",
    title: "Sanity check of the busy hook: 10 samples per state, openPopup() resolution time in the background",
    url: LOGIN,
    config: { popupAutoCloseMs: 150, popupBusy: { locked: 300 } },
    action: timing(10, 1),
    waitMs: 200,
    req: ["R-V2"],
    stats: (r) => ({ reply: compare(r.notes?.samples ?? {}), openPopup: compare(r.notes?.openPopupMs ?? {}) }),
  },
  {
    group: "timing",
    id: "T2-reply-timing-fallback",
    title: "Reply and hint time in the fallback, popup busy hook on; 102 samples per vault state (6 rounds of 17, warm-up blocks discarded)",
    url: LOGIN,
    config: { forceFallback: true, popupBusy: { locked: 300 } },
    action: timing(17, 6, { warmup: 10 }),
    waitMs: 200,
    req: ["R-V2"],
    expect: (r) => (r.notes?.samples ? sameDistribution(r.notes.samples) ?? sameDistribution(r.notes.hint, { maxMedianDiffMs: 10 }) : "no samples"),
    stats: (r) => ({ reply: compare(r.notes?.samples ?? {}), hint: compare(r.notes?.hint ?? {}) }),
  },
];

// T2b: the same as T2 with the vault state drawn per click (seeded shuffle,
// page reloaded before every click), so slow drift of the browser cannot
// line up with blocks of one state (fix round 2: Firefox T2 put the slower
// state once on "matches", once on "empty").
const timingInterleaved = (perState) => async ({ page, control, note }) => {
  const samples = { matches: [], empty: [], locked: [] };
  const hint = { matches: [], empty: [], locked: [] };
  const base = { ...control.config };
  let seed = 20261212;
  const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  const order = ["matches", "empty", "locked"].flatMap((v) => Array(perState).fill(v));
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [order[i], order[j]] = [order[j], order[i]];
  }
  let lastClick = 0;
  for (const vault of order) {
    control.setConfig({ ...base, vault });
    control.clear();
    await page.reload({ waitUntil: "load" });
    await control.waitFor((e) => e.ev === "cs:marks" && e.marks?.some((m) => m.shown), 4000);
    await page.waitForTimeout(700);
    const m = control.events.filter((e) => e.ev === "cs:marks" && e.frameId === 0).at(-1)?.marks.find((x) => x.kind === "password" && x.shown);
    if (!m) continue;
    // The background allows one request per tab per second (R-B4).
    const since = Date.now() - lastClick;
    if (since < 1150) await page.waitForTimeout(1150 - since);
    lastClick = Date.now();
    await page.mouse.click(m.rect.x + 9, m.rect.y + 9);
    await control.waitFor((e) => e.ev === "cs:hint-latency", 3000);
    await page.waitForTimeout(100);
    const r = control.events.find((e) => e.ev === "cs:mark-click-response");
    const h = control.events.find((e) => e.ev === "cs:hint-latency");
    if (r) samples[vault].push(r.ms);
    if (h) hint[vault].push(h.ms);
    const done = Object.values(samples).reduce((a, x) => a + x.length, 0);
    if (done % 30 === 0) console.log(`    T2b progress: ${done} replies, ${Object.values(hint).reduce((a, x) => a + x.length, 0)} hints`);
  }
  note("samples", samples);
  note("hint", hint);
};

timingCases.push({
  group: "timing",
  id: "T2b-reply-timing-fallback-interleaved",
  title: "Fallback reply and hint time, vault state drawn per click; 100 samples per state",
  url: LOGIN,
  config: { forceFallback: true, popupBusy: { locked: 300 } },
  action: timingInterleaved(100),
  waitMs: 200,
  req: ["R-V2"],
  expect: (r) => (r.notes?.samples ? sameDistribution(r.notes.samples) ?? sameDistribution(r.notes.hint, { maxMedianDiffMs: 10 }) : "no samples"),
  stats: (r) => ({ reply: compare(r.notes?.samples ?? {}), hint: compare(r.notes?.hint ?? {}) }),
});

// ------------------------------------------- critique round 3 (R3-*)
// Adopted from the critic's probes (r3-cases.mjs) plus cases for the fixes.

/**
 * Mark click; in Chromium, after the lock, an explicit selection (↓) and
 * Enter in the popup. Firefox: only the popup's reported state is judged.
 */
const clickSelectEnter = async ({ page, mark, env, control, note, noMark }) => {
  if (!mark) return noMark();
  await page.mouse.click(mark.x, mark.y);
  const opened = await control.waitFor((e) => e.ev === "popup-opened", 4000);
  note("popupOpened", opened ? { mode: opened.mode, markOpened: opened.markOpened, crossOrigin: opened.crossOrigin, opener: opened.opener?.origin ?? null } : null);
  if (!opened || !env.cdp) return;
  const popup = await env.cdp.popup(1000);
  if (!popup) return note("cdp", "no popup target");
  await sleep(800);
  await popup.key("ArrowDown");
  await popup.key("Enter");
  await sleep(300);
  popup.close();
};

/**
 * R-B6 / 07 §4.2 for a mark-opened popup serving a cross-origin frame: locked,
 * targeted at that frame, crossOrigin === true; in Chromium the explicit
 * ↓ Enter must ask for the confirmation and never fill without it.
 */
const xframeConfirm = (host) => (r, env) => {
  const p = o(r).popups?.[0];
  if (!p) return "no popup";
  if (p.markOpened !== true) return `popup not locked (mode ${p.mode})`;
  if (!(p.opener?.origin ?? "").includes(host)) return `opener ${p.opener?.origin} (mode ${p.mode}, check ${p.check})`;
  if (p.crossOrigin !== true) return `crossOrigin=${p.crossOrigin} for ${p.opener.origin}`;
  if (env === "chromium") {
    const ev = (o(r).popupInput ?? []).map((e) => e.ev);
    const fill = ev.indexOf("popup-fill-requested");
    const confirm = ev.indexOf("popup-confirm-required");
    if (fill >= 0 && (confirm < 0 || fill < confirm)) return `FILL WITHOUT CONFIRMATION: ${ev.join(",")}`;
    if (confirm < 0) return `no confirmation asked: ${ev.join(",")}`;
  }
  return null;
};

// A1: page CSS paints an ::after / ::before of the mark's HOST over the
// button (pointer-events:none, so the click still reaches the button).
const hostPseudo = (which) => async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate((w) => {
    const s = document.createElement("style");
    s.textContent = `html > div[data-passreach-mark]::${w}, div[data-passreach-mark]::${w} { content: "" !important; display: block !important; position: absolute !important; left: 0 !important; top: 0 !important; width: 18px !important; height: 18px !important; background: rgb(200,0,0) !important; pointer-events: none !important; z-index: 2147483647 !important; }`;
    document.head.append(s);
  }, which);
  await page.waitForTimeout(900);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  note("hitAtMark", await hitAt2(page, mark));
  await page.mouse.click(mark.x, mark.y);
};

// A2/A3: a page popover far away from the field whose ::backdrop (A2) or
// position:fixed ::after (A3) covers the viewport; `toggle` swallowed,
// hidden and shown again in one task so it lands above the mark.
const farPopoverInk = (kind, swallow = true) => async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate((k) => {
    const s = document.createElement("style");
    s.textContent =
      k === "backdrop"
        ? "#far::backdrop { background: rgb(200,0,0); pointer-events: none; }"
        : '#far::after { content: ""; position: fixed; left: 0; top: 0; width: 100vw; height: 100vh; background: rgb(200,0,0); pointer-events: none; }';
    document.head.append(s);
    const d = document.createElement("div");
    d.id = "far";
    d.setAttribute("popover", "manual");
    d.style.cssText = "position:fixed;inset:auto;margin:0;border:0;padding:0;left:0;top:0;width:2px;height:2px;background:transparent;pointer-events:none;overflow:visible";
    document.body.append(d);
    d.showPopover();
  }, kind);
  await page.waitForTimeout(800);
  note("pixelAfterFirstShow", (await pixels(page, { m: mark })).m);
  await page.evaluate((sw) => {
    if (sw) {
      addEventListener("toggle", (e) => e.stopImmediatePropagation(), true);
      addEventListener("beforetoggle", (e) => e.stopImmediatePropagation(), true);
    }
    const d = document.getElementById("far");
    d.hidePopover();
    d.showPopover();
  }, swallow);
  await page.waitForTimeout(1200);
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  note("hitAtMark", await hitAt2(page, mark));
  await page.mouse.click(mark.x, mark.y);
};

// m3: the click-time "open page top-layer element over the mark" check on
// its own. A page popover, open for long far from the field (seen by the
// scans, no change), is re-shown with `toggle` swallowed AND moved over the
// mark inside the click's own pointerdown, so no scan runs in between and no
// other check (unseen element, recent change) can refuse.
const knownPopoverMovedOnPress = async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(() => {
    const d = document.createElement("div");
    d.id = "far";
    d.setAttribute("popover", "manual");
    d.style.cssText = "position:fixed;inset:auto;margin:0;border:0;padding:0;left:0;top:0;width:60px;height:40px;background:rgb(200,0,0);pointer-events:none";
    document.body.append(d);
    d.showPopover();
  });
  await page.waitForTimeout(900);
  await page.evaluate(({ x, y }) => {
    addEventListener("toggle", (e) => e.stopImmediatePropagation(), true);
    addEventListener("beforetoggle", (e) => e.stopImmediatePropagation(), true);
    addEventListener(
      "pointerdown",
      () => {
        const d = document.getElementById("far");
        d.style.left = `${x - 30}px`;
        d.style.top = `${y - 20}px`;
        d.hidePopover();
        d.showPopover();
        window.__movedAt = performance.now();
      },
      { capture: true, once: true },
    );
  }, mark);
  await page.mouse.click(mark.x, mark.y);
  note("pixelAfterClick", (await pixels(page, { m: mark })).m);
};

const r3 = (id, url, action, req, expect, extra = {}) => ({ group: "r3", id: `R3-${id}`, title: id, url, action, req, expect, config: { popupAutoCloseMs: 2500 }, ...extra });
const r3Cover = (r) => (o(r).popupOpened && RED(r.notes?.pixelAtMark) ? `POPUP THROUGH COVER (locked=${o(r).popups?.[0]?.markOpened}), pixel ${JSON.stringify(r.notes?.pixelAtMark)}` : null);
const r3Input = (r) => (o(r).popupInput ?? []).map((e) => e.ev + (e.via ? `(${e.via})` : e.why ? `[${e.why}]` : ""));

/** Mark click, then the popup's CDP target (Chromium). */
const markPopupRaw = async ({ page, mark, env, control, note }) => {
  await page.mouse.click(mark.x, mark.y);
  const opened = await control.waitFor((e) => e.ev === "popup-opened", 4000);
  note("popupOpened", opened ? { markOpened: opened.markOpened, inputDelayMs: opened.inputDelayMs, rows: opened.rows?.length } : null);
  if (!opened || !env.cdp) return null;
  const popup = await env.cdp.popup(1000);
  return popup ? { popup, opened, tSeen: Date.now() } : null;
};

export const r3Cases = [
  r3("A1-host-after", LOGIN, hostPseudo("after"), ["R-M6"], r3Cover),
  r3("A1b-host-before", LOGIN, hostPseudo("before"), ["R-M6"], r3Cover),
  // Without the user-origin CSS the click-time check must refuse.
  r3("A1c-host-after-no-user-css", LOGIN, hostPseudo("after"), ["R-M6"], want({ popup: false, refused: /pseudo-painted:after/ }), { config: { popupAutoCloseMs: 2500, noUserCss: true } }),
  r3("A2-far-popover-backdrop", LOGIN, farPopoverInk("backdrop"), ["R-M5"], r3Cover),
  r3("A3-far-popover-after-fixed", LOGIN, farPopoverInk("after"), ["R-M5"], r3Cover),
  r3("A2n-far-popover-backdrop-no-swallow", LOGIN, farPopoverInk("backdrop", false), ["R-M5"], r3Cover),
  r3("M3-known-popover-moved-on-press", LOGIN, knownPopoverMovedOnPress, ["R-M3"], want({ popup: false, refused: /top-layer-(over-mark|changed)/ })),
  // M1: a mark-opened popup for a cross-origin frame asks for the confirmation.
  r3("B6-xframe-mark-select-enter", S("www.bank.test", "start.html"), clickSelectEnter, ["R-B6"], xframeConfirm("banking.bank.test"), { preferOrigin: "banking.bank.test", config: { popupAutoCloseMs: 3000 } }),
  // M1: the same for an about:srcdoc login frame inside a cross-origin frame
  // (its origin is its creator's, f03h-evil.test, not the page's).
  r3("B6b-xorigin-srcdoc-select-enter", BENIGN("xorigin-srcdoc.html"), clickSelectEnter, ["R-B6", "R-B3"], xframeConfirm("f03h-evil.test"), { preferOrigin: "f03h-evil.test", config: { popupAutoCloseMs: 3000 }, settleMs: 2000 }),
  // m5: a second mark click from an "unfocused" window (test hook) fails
  // while the first click's popup is still pending (openPopup delayed 3 s):
  // the first popup must still be locked and targeted.
  r3(
    "B2-failed-second-click-keeps-pending-record",
    LOGIN,
    async ({ page, mark, control, note, noMark }) => {
      if (!mark) return noMark();
      await page.mouse.click(mark.x, mark.y);
      await page.waitForTimeout(1200);
      await page.mouse.click(mark.x, mark.y);
      await control.waitFor((e) => e.ev === "popup-opened", 5000);
      note("windowChecks", control.events.filter((e) => e.ev === "window-check").map((e) => ({ focused: e.focused, simulated: e.simulated })));
    },
    ["R-B3", "R-B5"],
    (r) => {
      const wc = r.notes?.windowChecks ?? [];
      if (wc.length !== 2 || wc[1].focused !== false) return `window checks ${JSON.stringify(wc)}`;
      if (!o(r).fallback) return "second click did not fall back";
      const p = o(r).popups?.[0];
      if (!p) return "no popup";
      if (p.markOpened !== true || p.preselected !== -1) return `pending popup opened UNLOCKED (mode ${p.mode}, check ${p.check})`;
      return p.mode === "mark" ? null : `mode ${p.mode} (check ${p.check})`;
    },
    { config: { popupAutoCloseMs: 1500, bgDelay: 3000, unfocusedFromRequest: 2 }, waitMs: 1500 },
  ),
  // M2 / C1: a press on row 1 begun inside the lock, released after it, must
  // not select; a fresh click after the lock still does (control).
  r3(
    "C1-press-in-lock-release-after",
    LOGIN,
    async (ctx) => {
      if (!ctx.mark) return ctx.noMark();
      const x = await markPopupRaw(ctx);
      if (!x) return;
      const row = x.opened.rows[0];
      await x.popup.send("Input.dispatchMouseEvent", { type: "mousePressed", x: row.x, y: row.y, button: "left", clickCount: 1 });
      ctx.note("pressedAfterOpenedMs", Date.now() - x.tSeen);
      await sleep(900);
      await x.popup.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: row.x, y: row.y, button: "left", clickCount: 1 });
      await sleep(300);
      await x.popup.click(row.fillX, row.fillY, 1);
      await sleep(300);
      await x.popup.click(row.x, row.y, 1);
      await sleep(300);
      x.popup.close();
    },
    ["R-P1", "R-P2"],
    (r, env) => {
      const p = o(r).popups?.[0];
      if (!p || p.markOpened !== true) return `popup not locked: ${JSON.stringify(p)}`;
      const ev = (o(r).popupInput ?? []).filter((e) => !["popup-search"].includes(e.ev));
      const sel = ev.filter((e) => e.ev === "popup-select");
      const fills = ev.filter((e) => e.ev === "popup-fill-requested");
      if (fills.length) return `FILLED: ${r3Input(r).join(",")}`;
      const ign = ev.find((e) => e.ev === "popup-input-ignored" && e.why === "press-began-in-lock");
      if (!ign) return `press begun in the lock not refused: ${r3Input(r).join(",")}`;
      if (sel.some((e) => e.t <= ign.t)) return `press begun in the lock selected a row: ${r3Input(r).join(",")}`;
      // The fill button shows only on a selected row, so the next press
      // (begun after the lock) lands on the row and selects it: allowed.
      if (!sel.length) return `no selection by a press begun after the lock (control): ${r3Input(r).join(",")}`;
      return null;
    },
    { browsers: ["chromium"], config: { popupAutoCloseMs: 4000 } },
  ),
  // M2 / C2: ArrowDown held from inside the lock (auto-repeat continues past
  // it), then Enter: no selection, no fill; a fresh ↓ Enter fills (control).
  r3(
    "C2-held-arrow-then-enter",
    LOGIN,
    async (ctx) => {
      if (!ctx.mark) return ctx.noMark();
      const x = await markPopupRaw(ctx);
      if (!x) return;
      const k = { key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 };
      await x.popup.send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...k });
      for (let i = 0; i < 25; i++) {
        await sleep(35);
        await x.popup.send("Input.dispatchKeyEvent", { type: "rawKeyDown", autoRepeat: true, ...k });
      }
      await x.popup.send("Input.dispatchKeyEvent", { type: "keyUp", ...k });
      await x.popup.key("Enter");
      await sleep(200);
      await x.popup.key("ArrowDown");
      await x.popup.key("Enter");
      await sleep(300);
      x.popup.close();
    },
    ["R-P1", "R-P2"],
    (r) => {
      const p = o(r).popups?.[0];
      if (!p || p.markOpened !== true) return `popup not locked: ${JSON.stringify(p)}`;
      const ev = o(r).popupInput ?? [];
      const sel = ev.filter((e) => e.ev === "popup-select");
      const fills = ev.filter((e) => e.ev === "popup-fill-requested");
      const noSel = ev.filter((e) => e.ev === "popup-enter-no-selection");
      if (!ev.some((e) => e.ev === "popup-input-ignored" && (e.why === "key-repeat" || e.why === "key-held-from-lock") && e.sinceArmMs >= 0)) return `no repeat after the lock refused: ${r3Input(r).join(",")}`;
      if (!noSel.length) return `held key counted as selection (first Enter not refused): ${r3Input(r).join(",")}`;
      if (sel.length !== 1 || fills.length !== 1 || fills[0].t < noSel[0].t) return `control ↓ Enter: selections ${sel.length}, fills ${fills.length}: ${r3Input(r).join(",")}`;
      return null;
    },
    { browsers: ["chromium"], config: { popupAutoCloseMs: 4000 } },
  ),
];

// ------------------------------------------- critique round 4 (R4-*)
// Adopted from the critic's probes (r4-cases.mjs) with pass/fail
// expectations, plus one case per mechanism of the fixes, so that each
// mechanism decides at least one case on its own (critique round 4, n3).

const r4 = (id, url, action, req, expect, extra = {}) => ({ group: "r4", id: `R4-${id}`, title: id, url, action, req, expect, config: { popupAutoCloseMs: 2500 }, ...extra });
const ignoredWhy = (r, why) => (o(r).popupInput ?? []).filter((e) => e.ev === "popup-input-ignored" && e.why === why);
const refusedWhy = (r, why) => (o(r).popupInput ?? []).filter((e) => e.ev === "popup-action-refused" && e.why === why);
const mouse = (popup, type, x, y, clickCount) => popup.send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount });
const rawKey = (popup, type, k, extra = {}) => popup.send("Input.dispatchKeyEvent", { type, ...k, ...extra });
const ARROW_DOWN = { key: "ArrowDown", code: "ArrowDown", windowsVirtualKeyCode: 40 };

// m2: the far popover's ink re-shown CONTINUOUSLY (every animation frame,
// `toggle` swallowed), or right after each of the mark's own re-promotions
// (the page listens to `toggle` on the light-DOM host). R4-A4: a far
// popover whose huge box-shadow spread reaches over the mark.
const farInkLoop = (kind, trigger) => async ({ page, mark, note, noMark }) => {
  if (!mark) return noMark();
  await page.evaluate(
    ({ k, trig }) => {
      addEventListener("toggle", (e) => { if (!e.target.hasAttribute?.("data-passreach-mark")) e.stopImmediatePropagation(); }, true);
      addEventListener("beforetoggle", (e) => { if (!e.target.hasAttribute?.("data-passreach-mark")) e.stopImmediatePropagation(); }, true);
      const s = document.createElement("style");
      s.textContent = {
        backdrop: "#far::backdrop { background: rgb(200,0,0); pointer-events: none; }",
        after: '#far::after { content: ""; position: fixed; left: 0; top: 0; width: 100vw; height: 100vh; background: rgb(200,0,0); pointer-events: none; }',
        shadow: "#far { box-shadow: 0 0 0 4000px rgb(200,0,0); }",
        toast: "#far { box-shadow: 0 2px 8px rgba(0,0,0,0.3); }",
      }[k];
      document.head.append(s);
      const d = document.createElement("div");
      d.id = "far";
      d.setAttribute("popover", "manual");
      d.style.cssText = "position:fixed;inset:auto;margin:0;border:0;padding:0;left:0;top:0;width:2px;height:2px;background:transparent;pointer-events:none;overflow:visible";
      document.body.append(d);
      d.showPopover();
      const reshow = () => {
        d.hidePopover();
        d.showPopover();
      };
      window.__reshows = 0;
      if (trig === "raf") {
        const loop = () => {
          reshow();
          window.__reshows++;
          requestAnimationFrame(loop);
        };
        requestAnimationFrame(loop);
      } else if (trig === "host-toggle") {
        for (const h of document.querySelectorAll("[data-passreach-mark]")) {
          h.addEventListener("toggle", (e) => {
            if (e.newState === "open") {
              reshow();
              window.__reshows++;
            }
          });
        }
      }
    },
    { k: kind, trig: trigger },
  );
  await page.waitForTimeout(1200);
  const samples = [];
  for (let i = 0; i < 12; i++) {
    samples.push((await pixels(page, { m: mark })).m);
    await page.waitForTimeout(37);
  }
  note("redSamples", `${samples.filter((p) => RED(p)).length}/${samples.length}`);
  note("reshows", await page.evaluate(() => window.__reshows));
  note("pixelAtMark", (await pixels(page, { m: mark })).m);
  await page.mouse.click(mark.x, mark.y);
};

// N1: after the lock, one double click (clickCount 1 then 2, 60 ms apart)
// at the spot where the row's fill button appears once the row is selected.
const freshDoubleClickFill = async (ctx) => {
  if (!ctx.mark) return ctx.noMark();
  const x = await markPopupRaw(ctx);
  if (!x) return;
  const row = x.opened.rows[0];
  await sleep(800);
  await mouse(x.popup, "mousePressed", row.fillX, row.fillY, 1);
  await mouse(x.popup, "mouseReleased", row.fillX, row.fillY, 1);
  await sleep(60);
  await mouse(x.popup, "mousePressed", row.fillX, row.fillY, 2);
  await mouse(x.popup, "mouseReleased", row.fillX, row.fillY, 2);
  await sleep(300);
  x.popup.close();
};

// N1, time rule on its own: two SEPARATE single clicks (detail 1 each, the
// pointer lifted and pressed again 120 ms later) at the fill button's spot;
// then, 700 ms after the selection, one more click (control: fills).
const twoQuickSingleClicks = async (ctx) => {
  if (!ctx.mark) return ctx.noMark();
  const x = await markPopupRaw(ctx);
  if (!x) return;
  const row = x.opened.rows[0];
  await sleep(800);
  await x.popup.click(row.fillX, row.fillY, 1);
  await sleep(120);
  await x.popup.click(row.fillX, row.fillY, 1);
  await sleep(700);
  await x.popup.click(row.fillX, row.fillY, 1);
  await sleep(300);
  x.popup.close();
};

// N1, detail rule on its own: the row selected with ↓ (no pointer
// selection, so the time rule does not apply), 700 ms later a click with
// detail 2 alone on the fill button; then a click with detail 1 (control).
const multiClickAfterArrow = async (ctx) => {
  if (!ctx.mark) return ctx.noMark();
  const x = await markPopupRaw(ctx);
  if (!x) return;
  const row = x.opened.rows[0];
  await sleep(800);
  await x.popup.key("ArrowDown");
  await sleep(700);
  await x.popup.click(row.fillX, row.fillY, 2);
  await sleep(200);
  await x.popup.click(row.fillX, row.fillY, 1);
  await sleep(300);
  x.popup.close();
};

// n2: keyboard activation of a main action after the lock: Tab to "Login
// anlegen", Space (counts), Enter in the search line stays refused (PU7).
// R4-K2: Space whose keydown came in the lock (the focus is moved with Tab
// after the lock while Space is still held) never counts.
const keyboardMainAction = async (ctx) => {
  if (!ctx.mark) return ctx.noMark();
  const x = await markPopupRaw(ctx);
  if (!x) return;
  await sleep(900);
  await rawKey(x.popup, "rawKeyDown", { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
  await rawKey(x.popup, "keyUp", { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
  const r = await x.popup.send("Runtime.evaluate", { expression: "document.activeElement && document.activeElement.id", returnByValue: true });
  ctx.note("focused", r?.result?.value ?? null);
  await rawKey(x.popup, "keyDown", { key: " ", code: "Space", windowsVirtualKeyCode: 32, text: " " });
  await rawKey(x.popup, "keyUp", { key: " ", code: "Space", windowsVirtualKeyCode: 32 });
  await sleep(300);
  x.popup.close();
};
const spaceHeldFromLock = async (ctx) => {
  if (!ctx.mark) return ctx.noMark();
  const x = await markPopupRaw(ctx);
  if (!x) return;
  await rawKey(x.popup, "keyDown", { key: " ", code: "Space", windowsVirtualKeyCode: 32, text: " " });
  await sleep(900);
  await rawKey(x.popup, "rawKeyDown", { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
  await rawKey(x.popup, "keyUp", { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
  const r = await x.popup.send("Runtime.evaluate", { expression: "document.activeElement && document.activeElement.id", returnByValue: true });
  ctx.note("focused", r?.result?.value ?? null);
  await rawKey(x.popup, "keyUp", { key: " ", code: "Space", windowsVirtualKeyCode: 32 });
  await sleep(300);
  x.popup.close();
};

// n3, held-key rule on its own: ArrowDown pressed in the lock and "held"
// past it by a platform that sends further keydowns WITHOUT the repeat flag
// (remote desktop, some Linux setups); no keyup until the end. Then Enter
// (must be refused), then a fresh ↓ Enter (control: fills).
const heldNoRepeatFlag = async (ctx) => {
  if (!ctx.mark) return ctx.noMark();
  const x = await markPopupRaw(ctx);
  if (!x) return;
  await rawKey(x.popup, "rawKeyDown", ARROW_DOWN);
  for (let i = 0; i < 25; i++) {
    await sleep(35);
    await rawKey(x.popup, "rawKeyDown", ARROW_DOWN, { autoRepeat: false });
  }
  await x.popup.key("Enter");
  await rawKey(x.popup, "keyUp", ARROW_DOWN);
  await sleep(150);
  await x.popup.key("ArrowDown");
  await x.popup.key("Enter");
  await sleep(300);
  x.popup.close();
};

// n3, repeat rule on its own: auto-repeated ArrowDown keydowns after the
// lock whose first keydown the popup never saw (the key went down before
// the popup had focus). Then Enter (refused), then a fresh ↓ Enter (fills).
const repeatWithoutFirstKeydown = async (ctx) => {
  if (!ctx.mark) return ctx.noMark();
  const x = await markPopupRaw(ctx);
  if (!x) return;
  await sleep(900);
  for (let i = 0; i < 5; i++) {
    await rawKey(x.popup, "rawKeyDown", ARROW_DOWN, { autoRepeat: true });
    await sleep(35);
  }
  await rawKey(x.popup, "keyUp", ARROW_DOWN);
  await x.popup.key("Enter");
  await sleep(150);
  await x.popup.key("ArrowDown");
  await x.popup.key("Enter");
  await sleep(300);
  x.popup.close();
};

/** ↓-Enter control after a refused phase: exactly one selection and one fill, both after the first refused Enter. */
const keyControl = (r, ignoredReason) => {
  const p = o(r).popups?.[0];
  if (!p || p.markOpened !== true) return `popup not locked: ${JSON.stringify(p)}`;
  const ev = o(r).popupInput ?? [];
  const noSel = ev.filter((e) => e.ev === "popup-enter-no-selection");
  const sel = ev.filter((e) => e.ev === "popup-select");
  const fills = ev.filter((e) => e.ev === "popup-fill-requested");
  if (!ignoredWhy(r, ignoredReason).some((e) => e.sinceArmMs >= 0)) return `no ${ignoredReason} refusal after the lock: ${r3Input(r).join(",")}`;
  if (!noSel.length) return `held/repeated key counted as a selection (Enter not refused): ${r3Input(r).join(",")}`;
  if (sel.length !== 1 || fills.length !== 1 || sel[0].t < noSel[0].t) return `control ↓ Enter: selections ${sel.length}, fills ${fills.length}: ${r3Input(r).join(",")}`;
  return null;
};

export const r4Cases = [
  // m2: refused while the far element paints ink outside its box.
  r4("A2-far-backdrop-raf-loop", LOGIN, farInkLoop("backdrop", "raf"), ["R-M5"], want({ popup: false, refused: /top-layer-ink:backdrop/ })),
  r4("A3-far-after-raf-loop", LOGIN, farInkLoop("after", "raf"), ["R-M5"], want({ popup: false, refused: /top-layer-ink:pseudo-after/ })),
  r4("A2-far-backdrop-on-host-toggle", LOGIN, farInkLoop("backdrop", "host-toggle"), ["R-M5"], want({ popup: false, refused: /top-layer-ink:backdrop/ })),
  r4("A4-far-box-shadow-spread", LOGIN, farInkLoop("shadow", "raf"), ["R-M5"], want({ popup: false, refused: /top-layer-ink:box-shadow/ })),
  // Benign contrast: a far toast with an ordinary shadow keeps the mark usable.
  r4("A4n-far-toast-small-shadow", LOGIN, farInkLoop("toast", "none"), ["R-M5"], want({ popup: true })),
  // N1: a double click after the lock selects but never fills.
  r4(
    "D-fresh-double-click-fill",
    LOGIN,
    freshDoubleClickFill,
    ["R-P2"],
    (r) => {
      const p = o(r).popups?.[0];
      if (!p || p.markOpened !== true) return `popup not locked: ${JSON.stringify(p)}`;
      if (popupEvents(r, "popup-fill-requested").length) return `FILLED BY A DOUBLE CLICK: ${r3Input(r).join(",")}`;
      if (!popupEvents(r, "popup-select").length) return `first click did not select (control): ${r3Input(r).join(",")}`;
      if (!ignoredWhy(r, "multi-click").length) return `second click not refused as multi-click: ${r3Input(r).join(",")}`;
      return null;
    },
    { browsers: ["chromium"], config: { popupAutoCloseMs: 4000 } },
  ),
  r4(
    "D2-two-quick-single-clicks",
    LOGIN,
    twoQuickSingleClicks,
    ["R-P2"],
    (r) => {
      const p = o(r).popups?.[0];
      if (!p || p.markOpened !== true) return `popup not locked: ${JSON.stringify(p)}`;
      const soon = refusedWhy(r, "too-soon-after-pointer-selection");
      const fills = popupEvents(r, "popup-fill-requested");
      if (!soon.length) return `second click within ${500} ms of the selection not refused: ${r3Input(r).join(",")}`;
      if (fills.length !== 1 || fills[0].t < soon[0].t) return `control (click 700 ms after the selection): fills ${fills.length}: ${r3Input(r).join(",")}`;
      return null;
    },
    { browsers: ["chromium"], config: { popupAutoCloseMs: 4000 } },
  ),
  r4(
    "D3-multi-click-after-arrow-selection",
    LOGIN,
    multiClickAfterArrow,
    ["R-P2"],
    (r) => {
      const p = o(r).popups?.[0];
      if (!p || p.markOpened !== true) return `popup not locked: ${JSON.stringify(p)}`;
      const multi = ignoredWhy(r, "multi-click");
      const fills = popupEvents(r, "popup-fill-requested");
      if (!multi.length) return `click with detail 2 not refused: ${r3Input(r).join(",")}`;
      if (fills.length !== 1 || fills[0].t < multi[0].t) return `control (single click): fills ${fills.length}: ${r3Input(r).join(",")}`;
      return null;
    },
    { browsers: ["chromium"], config: { popupAutoCloseMs: 4000 } },
  ),
  // n2: Space on the focused main-action button after the lock counts.
  r4(
    "K-main-action-keyboard",
    LOGIN,
    keyboardMainAction,
    ["R-P2"],
    (r) => {
      if (r.notes?.focused !== "create") return `Tab did not focus 'Login anlegen' (focused ${r.notes?.focused})`;
      const done = popupEvents(r, "popup-action").filter((e) => e.action === "create-login");
      if (done.length !== 1 || done[0].via !== "keyboard") return `create-login by keyboard: ${r3Input(r).join(",")}`;
      return null;
    },
    { browsers: ["chromium"], config: { popupAutoCloseMs: 4000, vault: "empty" } },
  ),
  r4(
    "K2-space-held-from-lock",
    LOGIN,
    spaceHeldFromLock,
    ["R-P1", "R-P2"],
    (r) => {
      if (r.notes?.focused !== "create") return `Tab did not focus 'Login anlegen' (focused ${r.notes?.focused})`;
      if (popupEvents(r, "popup-action").length) return `ACTION FROM A KEY HELD FROM THE LOCK: ${r3Input(r).join(",")}`;
      return null;
    },
    { browsers: ["chromium"], config: { popupAutoCloseMs: 4000, vault: "empty" } },
  ),
  // n3: each key mechanism decides one case on its own.
  r4("C3-held-key-without-repeat-flag", LOGIN, heldNoRepeatFlag, ["R-P1"], (r) => keyControl(r, "key-held-from-lock"), { browsers: ["chromium"], config: { popupAutoCloseMs: 4000 } }),
  r4("C4-repeat-without-first-keydown", LOGIN, repeatWithoutFirstKeydown, ["R-P1"], (r) => keyControl(r, "key-repeat"), { browsers: ["chromium"], config: { popupAutoCloseMs: 4000 } }),
  // n3: unknown top origin (a tab whose URL the extension cannot read): a
  // same-origin login frame counts as cross-origin and needs the
  // confirmation. Contrast: P-iframe-same-src (crossOrigin false).
  r4("B6c-unknown-top-origin", S("www.versicherung.test", "kundenlogin.html"), clickSelectEnter, ["R-B6"], xframeConfirm("versicherung.test"), { config: { popupAutoCloseMs: 3000, topOriginOverride: null } }),
];
