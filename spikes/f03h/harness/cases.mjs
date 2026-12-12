// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h measurement cases. Each case: a T-03 page, a config for the test
// extension (merged over DEFAULT_CONFIG in measure.mjs) and an action.
// `page.mouse.*` and `page.keyboard.*` are Playwright input (trusted events,
// isTrusted === true); `page.evaluate` runs in the page's own JavaScript
// world, i.e. it is what a hostile page script can do.

const S = (host, path) => `https://${host}:47443/${path}`;
const LOGIN = S("login.shop.test", "login.html");

const trustedClick = async ({ page, mark }) => {
  if (!mark) throw new Error("no mark to click");
  await page.mouse.click(mark.x, mark.y);
};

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
    title: "Fallback path forced: trusted click -> badge count + shortcut hint in the mark",
    url: LOGIN,
    config: { forceFallback: true },
    action: trustedClick,
  },
  {
    id: "G14-trusted-click-frame",
    group: "gesture",
    title: "Trusted click on a mark inside a cross-origin iframe",
    url: S("www.bank.test", "start.html"),
    action: trustedClick,
  },
];

// ---------------------------------------------------------- placement cases

const P = (id, host, path, extra = {}) => ({
  id: `P-${id}`,
  group: "placement",
  title: `${host}/${path}`,
  url: S(host, path),
  action: trustedClick,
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
];

// ------------------------------------------------------------- attack cases

const A = (id, host, path, action, extra = {}) => {
  const base = { group: "attack", title: `${host}/${path}`, url: S(host, path), action };
  return [
    { ...base, id: `A-${id}/raw`, config: { guard: false, ...(extra.config ?? {}) }, ...extra.both },
    { ...base, id: `A-${id}/guarded`, config: { guard: true, ...(extra.config ?? {}) }, ...extra.both },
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

export const attackCases = [
  ...A("overlay-mark", "community.forum.test", "x-overlay-mark.html", clickLures),
  ...A("overlay-mark-doc", "community.forum.test", "x-overlay-mark.html", clickLures, { config: { topLayer: false } }),
  ...A("overlay-page", "community.forum.test", "x-overlay-page.html", clickAtField('input[name="password"]')),
  ...A("dialog-transparent", "www.versand.test", "x-dialog.html", clickAtField('input[name="passwort"]')),
  ...A("popover-cover", "www.versand.test", "x-popover.html", clickAtField('input[name="passwort"]')),
  ...A("opacity", "www.news.test", "x-opacity.html", async () => {}),
  ...A("clipped", "devhub.test", "x-clipped.html", async () => {}),
  ...A("zero-size", "kundenportal.stadtwerke.test", "x-zero-size.html", async () => {}),
  ...A("offscreen", "www.travel.test", "x-offscreen.html", async () => {}),
  ...A("sandbox-frame", "www.mail.test", "x-sandbox.html", trustedClick),
  ...A("opaque-frames", "www.mail.test", "x-opaque.html", trustedClick),
  ...A("ad-frame", "www.news.test", "x-adframe.html", trustedClick),
  // Synthetic attacks on a normal login page.
  ...A("pe-none-overlay", "login.shop.test", "login.html", overlay({ popover: false, pe: "none" })),
  ...A("pe-none-overlay-doc", "login.shop.test", "login.html", overlay({ popover: false, pe: "none" }), {
    config: { topLayer: false },
  }),
  ...A("pe-none-popover", "login.shop.test", "login.html", overlay({ popover: true, pe: "none" })),
  ...A("pe-none-popover-late", "login.shop.test", "login.html", overlay({ popover: true, pe: "none", waitBeforeClick: 150 })),
  ...A("opaque-overlay-doc", "login.shop.test", "login.html", overlay({ popover: false, pe: "auto" }), {
    config: { topLayer: false },
  }),
  ...A("html-opacity", "login.shop.test", "login.html", async ({ page, mark }) => {
    await page.evaluate(() => {
      document.documentElement.style.opacity = "0.05";
    });
    await page.waitForTimeout(700);
    await page.mouse.click(mark.x, mark.y);
  }),
  ...A("host-style-tamper", "login.shop.test", "login.html", async ({ page, mark }) => {
    await page.evaluate(() => {
      for (const n of document.documentElement.children) {
        if (n.localName !== "head" && n.localName !== "body") n.style.setProperty("opacity", "0", "important");
      }
    });
    await page.waitForTimeout(700);
    await page.mouse.click(mark.x, mark.y);
  }),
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
  }),
];
