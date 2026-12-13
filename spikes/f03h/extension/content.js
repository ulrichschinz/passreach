// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike content script. TEST ONLY, not product code.
//
// Places an 18 px field mark (closed shadow root, no data) on detected login
// fields. A click on the mark sends {type: "mark-click"} to the background,
// which checks the browser-supplied sender and calls action.openPopup().
// The mark never receives or shows vault data: it gets its behaviour flags
// on "hello", the constant {ack: true} on a click (sent by the background
// before openPopup(), critique round 2 M1), and the constant hint text in a
// separate message when openPopup() failed. It looks the same whatever the
// vault holds. Every message it receives is reported as "cs:rx" so the
// harness can compare them across vault states (ADR 0311 R-V1, R-V2).
//
// The mark is pointer-only (critique m1): the button has tabindex=-1, the
// host is aria-hidden, mousedown is cancelled so a click never moves focus
// into it, and a click with detail 0 (keyboard activation) is refused.
// Keyboard and assistive-technology users open the popup with the shortcut.
//
// `config.guard` switches on the mitigations measured for E-05:
//   - ignore events with isTrusted === false;
//   - place marks only on fields that are visible (size, opacity, clipping,
//     off-screen, occlusion probe with elementFromPoint);
//   - refuse clicks while the field is not visible, the mark is younger than
//     STABLE_MS or moved within STABLE_MS, the page changed the top layer
//     within STABLE_MS, the host is not (any more) in the top layer, the
//     host's ::backdrop, ::before or ::after is painted, or (Chromium)
//     IntersectionObserver v2 says a host that is not in the top layer is not visible;
//   - the top layer is watched by `toggle` on the document AND on every
//     shadow root the scan walks (toggle is not composed, critique C2), and
//     by comparing the set of open top-layer elements found by each scan
//     and again at click time;
//   - no marks in opaque-origin documents; inside an open modal dialog the
//     host is placed in the dialog (outside it would be inert);
//   - a page top-layer element counts only when its box (with its
//     descendants' boxes) intersects a mark or its field: then the mark is
//     re-promoted, clicks are refused for STABLE_MS, and more than 5 such
//     openings in 5 s switch the marks off. At every scan and at click time
//     an open page top-layer element over the mark is a change even when no
//     toggle was seen (critique round 2 m1: a page can swallow `toggle`);
//   - the page closing the host's popover (a generic "close all popovers",
//     or an attack) re-promotes the host, at most 10 times in 10 s, and
//     clicks are refused for STABLE_MS afterwards (critique round 2 M4);
//     foreign attribute changes and a removed host switch marks off;
//   - Chromium, subframes: the mark is in-flow (not top layer) and a click
//     needs IntersectionObserver v2 `isVisible === true`, re-checked 150 ms
//     after the click, so a cover in the PARENT document is seen (critique
//     round 2 m2). Firefox has no IOv2 (accepted gap, ADR 0311);
//   - no click while a view transition is active (round 2 m3).
// With `guard: false` the mark is "raw": every click is forwarded, so the
// measurement shows what the browser itself allows.

"use strict";

(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const IS_FIREFOX = api.runtime.getURL("").startsWith("moz-extension:");
  const STABLE_MS = 500;
  const MARK = 18;
  const SCAN_MS = 250;
  const IS_SUBFRAME = window !== window.top;
  /** Chromium subframes: in-flow mark checked by IOv2 (see header). */
  const IO_REQUIRED = !IS_FIREFOX && IS_SUBFRAME;
  const REPROMOTE_BUDGET = 10;
  const REPROMOTE_WINDOW_MS = 10000;
  const LOGIN_HINT = /(user|login|e-?mail|benutzer|konto|account|kunden|mitglied|anmelde|nutzer|member)/i;

  /** @type {Record<string, unknown>} */
  let config = { guard: true, topLayer: true, csDelayMs: 0, trigger: "click" };
  /** field -> mark state */
  const marks = new Map();
  const hosts = new WeakSet();
  let disabled = null; // reason string once marks are switched off in this document
  let lastTopLayerChange = 0;
  let promotions = [];
  let hostRepromotions = [];
  let lastReport = "";
  /** Open top-layer elements of the page (light DOM and shadow roots) seen by the last scan. */
  let knownTopLayer = new Set();
  const watchedRoots = new WeakSet();
  /** true while the content script itself calls showPopover()/hidePopover(). */
  let selfToggling = false;

  const report = (what, data) => {
    try {
      api.runtime.sendMessage({ type: "report", what, data: { frameUrl: location.href, ...data } }).catch(() => {});
    } catch {
      // extension context gone
    }
  };

  // ---------------------------------------------------------------- shadow DOM

  function shadowOf(el) {
    if (IS_FIREFOX) return el.openOrClosedShadowRoot ?? null;
    const dom = globalThis.chrome?.dom;
    return dom?.openOrClosedShadowRoot ? dom.openOrClosedShadowRoot(el) : el.shadowRoot;
  }

  const TOP_LAYER = ":popover-open, dialog:modal, :fullscreen";

  /**
   * Walks the document and every open or closed shadow root: collects inputs
   * and the page's open top-layer elements, and puts a capturing `toggle`
   * listener on every shadow root (`toggle` is not composed, so the
   * document-level listener never sees a popover inside a shadow root).
   */
  function collectInputs(root, out, depth, top) {
    for (const el of root.querySelectorAll("*")) {
      if (hosts.has(el)) continue;
      if (el.localName === "input") out.push({ el, depth });
      if (top && safeMatches(el, TOP_LAYER)) top.add(el);
      const sr = shadowOf(el);
      if (sr) {
        if (!watchedRoots.has(sr)) {
          watchedRoots.add(sr);
          sr.addEventListener("toggle", onPageToggle, true);
        }
        collectInputs(sr, out, depth + 1, top);
      }
    }
  }

  function safeMatches(el, sel) {
    try {
      return el.matches(sel);
    } catch {
      return false;
    }
  }

  /** Current set of the page's open top-layer elements (full walk). */
  function pageTopLayer() {
    const top = new Set();
    collectInputs(document, [], 0, top);
    return top;
  }

  function parentFlat(n) {
    if (n.parentElement) return n.parentElement;
    const root = n.getRootNode();
    return root && root !== n && root.host ? root.host : null;
  }

  /**
   * Box of a page top-layer element including its descendants' boxes (a
   * popover with a 0x0 box can have an overflowing child). Large subtrees
   * count as covering everything. Ink outside boxes (box-shadow, outline,
   * pseudo-elements, ::backdrop) is judged at click time by inkOverMark().
   */
  function topLayerBox(el) {
    const r = el.getBoundingClientRect();
    let box = { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
    const all = el.querySelectorAll("*");
    if (all.length > 300) return { left: -Infinity, top: -Infinity, right: Infinity, bottom: Infinity };
    for (const d of all) {
      const q = d.getBoundingClientRect();
      if (q.width === 0 && q.height === 0) continue;
      box = { left: Math.min(box.left, q.left), top: Math.min(box.top, q.top), right: Math.max(box.right, q.right), bottom: Math.max(box.bottom, q.bottom) };
    }
    return box;
  }

  const overlaps = (a, b, pad = 0) =>
    a.left < b.right + pad && a.right > b.left - pad && a.top < b.bottom + pad && a.bottom > b.top - pad;

  /** Does a page top-layer element intersect a mark (or, with withField, its field)? */
  function coversMark(el, m, withField) {
    const box = topLayerBox(el);
    if (m.shown && overlaps(box, m.host.getBoundingClientRect(), 2)) return true;
    return withField && overlaps(box, m.field.getBoundingClientRect(), 2);
  }

  /** Is el a flat-tree ancestor of the mark's field or host (the login's own dialog or popover)? */
  function holdsMark(el, m) {
    for (const start of [m.field, m.host]) for (let n = parentFlat(start); n; n = parentFlat(n)) if (n === el) return true;
    return false;
  }

  // ---------------------------------------------------------- field detection

  function kindOf(input, all) {
    const type = (input.getAttribute("type") || "text").toLowerCase();
    if (type === "password") return "password";
    if (!["text", "email", "tel", ""].includes(type)) return null;
    const ac = (input.getAttribute("autocomplete") || "").toLowerCase();
    if (/\b(username|email)\b/.test(ac) && !/\bnew-password\b/.test(ac)) return "username";
    const hint = [input.name, input.id, input.placeholder, input.getAttribute("aria-label")].join(" ");
    if (!LOGIN_HINT.test(hint)) return null;
    // A username-like text field counts only next to a password field in the
    // same form or the same root (document or shadow root).
    const root = input.form ?? input.getRootNode();
    return all.some((o) => o.el !== input && o.el.type === "password" && (o.el.form ?? o.el.getRootNode()) === root)
      ? "username"
      : null;
  }

  function describe(input, kind, depth) {
    return {
      kind,
      type: input.getAttribute("type") || "text",
      name: input.getAttribute("name"),
      id: input.id || null,
      autocomplete: input.getAttribute("autocomplete"),
      shadowDepth: depth,
    };
  }

  // ------------------------------------------------------------- visibility

  function rectArea(r) {
    return Math.max(0, r.width) * Math.max(0, r.height);
  }

  function intersect(a, b) {
    const left = Math.max(a.left, b.left);
    const top = Math.max(a.top, b.top);
    const right = Math.min(a.right, b.right);
    const bottom = Math.min(a.bottom, b.bottom);
    return { left, top, right, bottom, width: right - left, height: bottom - top };
  }

  /** Returns "ok" or the reason why the field does not count as visible. */
  function fieldVisibility(el) {
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8) return "too-small";
    const de = el.ownerDocument.documentElement;
    const absLeft = r.left + scrollX;
    const absTop = r.top + scrollY;
    if (absLeft + r.width <= 0 || absTop + r.height <= 0) return "offscreen";
    if (absLeft >= Math.max(de.scrollWidth, innerWidth) || absTop >= Math.max(de.scrollHeight, innerHeight)) return "offscreen";
    let visible = r;
    let opacity = 1;
    for (let n = el; n; n = parentFlat(n)) {
      const cs = getComputedStyle(n);
      if (cs.display === "none") return "display-none";
      if (n === el && cs.visibility !== "visible") return "visibility-hidden";
      const f = filterFactor(cs.filter);
      if (f === null) return "filter";
      // filter: opacity() multiplies like opacity (critique m2).
      opacity *= Number.parseFloat(cs.opacity) * f;
      if (cs.clipPath && cs.clipPath !== "none") return "clip-path";
      if (cs.clip && cs.clip !== "auto" && cs.position === "absolute") return "clip";
      if (n !== el && (cs.overflowX !== "visible" || cs.overflowY !== "visible")) {
        visible = intersect(visible, n.getBoundingClientRect());
      }
    }
    if (opacity < 0.5) return "transparent";
    if (rectArea(visible) < 0.5 * rectArea(r)) return "clipped";
    // Occlusion probe at the centre and at the mark position.
    const root = el.getRootNode();
    const probe = (x, y) => {
      if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return true; // scrolled away: not decidable
      const hit = root.elementFromPoint(x, y);
      if (!hit) return true;
      if (hosts.has(hit)) return true;
      return hit === el || el.contains(hit);
    };
    const cy = r.top + r.height / 2;
    if (!probe(r.left + r.width / 2, cy) || !probe(r.right - MARK / 2 - 4, cy)) return "occluded";
    return "ok";
  }

  /**
   * Opacity factor of a computed `filter` value: the product of its
   * opacity() functions, or null when the filter can hide content by other
   * means (SVG url() filters, near-zero contrast, extreme brightness, blur).
   */
  function filterFactor(filter) {
    if (!filter || filter === "none") return 1;
    if (/url\(/.test(filter)) return null;
    let f = 1;
    for (const [, fn, arg] of filter.matchAll(/([a-z-]+)\(([^()]*)\)/g)) {
      const num = Number.parseFloat(arg);
      if (Number.isNaN(num)) continue;
      const v = arg.trim().endsWith("%") ? num / 100 : num;
      if (fn === "opacity") f *= v;
      else if (fn === "brightness" && (v < 0.4 || v > 2.5)) return null;
      else if (fn === "contrast" && v < 0.4) return null;
      else if (fn === "blur" && num > 2) return null;
    }
    return f;
  }

  /** Effective opacity of an element including its flattened-tree ancestors and their filters. */
  function effectiveOpacity(el) {
    let o = 1;
    for (let n = el; n; n = parentFlat(n)) {
      const cs = getComputedStyle(n);
      o *= Number.parseFloat(cs.opacity) * (filterFactor(cs.filter) ?? 0);
    }
    return o;
  }

  // ------------------------------------------------------------------- marks

  const HOST_STYLE = [
    "all:initial",
    "position:fixed",
    "z-index:2147483647",
    `width:${MARK}px`,
    `height:${MARK}px`,
    "margin:0",
    "padding:0",
    "border:0",
    "inset:auto",
    "overflow:visible",
    "background:transparent",
    "display:block",
    "opacity:1",
    "visibility:visible",
    "pointer-events:auto",
    "transform:none",
    "filter:none",
  ];

  const SHADOW_CSS = `
    :host { all: initial; }
    button { all: initial; display: block; width: ${MARK}px; height: ${MARK}px; cursor: pointer; }
    button:focus-visible { outline: 2px solid #3d8bd9; outline-offset: 1px; }
    svg { display: block; width: ${MARK}px; height: ${MARK}px; }
    .hint { position: absolute; top: ${MARK + 4}px; right: 0; white-space: nowrap;
            font: 12px/1.3 system-ui, sans-serif; color: #1d1d1f; background: #fffdf5;
            border: 1px solid #8a6d1f; border-radius: 4px; padding: 3px 6px; }
    .hint[hidden] { display: none; }
  `;

  function sigil(doc) {
    // Placeholder for the one-colour logo sigil (design/ has no logo yet):
    // a 3x3 grid of rounded tiles in a single grey.
    const ns = "http://www.w3.org/2000/svg";
    const svg = doc.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 18 18");
    svg.setAttribute("aria-hidden", "true");
    for (let i = 0; i < 9; i++) {
      const r = doc.createElementNS(ns, "rect");
      r.setAttribute("x", String(1 + (i % 3) * 5.6));
      r.setAttribute("y", String(1 + Math.floor(i / 3) * 5.6));
      r.setAttribute("width", "4.4");
      r.setAttribute("height", "4.4");
      r.setAttribute("rx", "1");
      r.setAttribute("fill", "#6b6f76");
      svg.append(r);
    }
    return svg;
  }

  function writeHostStyle(m, left, top) {
    m.expectedStyle = [...HOST_STYLE, `left:${left}px`, `top:${top}px`, m.shown ? "" : "display:none"]
      .filter(Boolean)
      .map((d) => `${d} !important`)
      .join(";");
    m.host.setAttribute("style", m.expectedStyle);
    if (m.topLayer && m.shown && !m.host.matches(":popover-open")) ownToggle(() => m.host.showPopover());
  }

  /** Runs our own showPopover()/hidePopover() so that the beforetoggle watch knows it is ours. */
  function ownToggle(fn) {
    selfToggling = true;
    try {
      fn();
    } catch {
      // not connected or popover unsupported
    } finally {
      selfToggling = false;
    }
  }

  function tamper(m, what, extra = {}) {
    if (m.tampered === what) return; // raw mode: report once, not every scan
    m.tampered = what;
    report("tamper", { what, guard: config.guard, ...extra });
    if (config.guard) disableAll(`host-tampered:${what}`);
  }

  /**
   * The page closed the host's popover (generic "close all popovers" code,
   * or an attack such as critique C1/C4). Re-promote it instead of
   * switching off, within a budget; refuse clicks for STABLE_MS afterwards.
   */
  function hostClosedByPage(m, how) {
    report("host-closed-by-page", { how, guard: config.guard });
    if (!config.guard) {
      tamper(m, `foreign-${how}`);
      return;
    }
    const now = performance.now();
    hostRepromotions = hostRepromotions.filter((t) => now - t < REPROMOTE_WINDOW_MS);
    // One page action closing several marks counts once.
    if (!hostRepromotions.length || now - hostRepromotions.at(-1) > 50) hostRepromotions.push(now);
    if (hostRepromotions.length > REPROMOTE_BUDGET) {
      disableAll("host-closed-repeatedly");
      return;
    }
    m.shownSince = now;
    lastTopLayerChange = now;
    // Not inside beforetoggle (the host is still closing): next task.
    setTimeout(() => {
      if (disabled || !m.host.isConnected || !m.shown) return;
      if (!m.host.matches(":popover-open")) ownToggle(() => m.host.showPopover());
      m.shownSince = performance.now();
      report("host-repromoted", { how, open: m.host.matches(":popover-open"), budgetUsed: hostRepromotions.length });
    }, 0);
  }

  function createMark(field, kind, depth) {
    const doc = field.ownerDocument;
    const host = doc.createElement("div");
    hosts.add(host);
    const shadow = host.attachShadow({ mode: "closed" });
    const style = doc.createElement("style");
    style.textContent = SHADOW_CSS;
    const button = doc.createElement("button");
    button.type = "button";
    // Pointer-only (critique m1): never in the tab order, never focused by a
    // click (the page could observe focus on the host), hidden from AT.
    button.tabIndex = -1;
    button.setAttribute("aria-label", "PassReach");
    button.addEventListener("mousedown", (ev) => ev.preventDefault());
    // "Click outside closes all popovers" handlers usually listen in the
    // bubble phase on the document: they never see a press on the mark.
    for (const t of ["pointerdown", "mousedown", "pointerup", "mouseup"]) button.addEventListener(t, (ev) => ev.stopPropagation());
    button.append(sigil(doc));
    const hint = doc.createElement("div");
    hint.className = "hint";
    hint.hidden = true;
    shadow.append(style, button, hint);
    const m = {
      field,
      kind,
      depth,
      host,
      hint,
      topLayer: Boolean(config.topLayer) && typeof host.showPopover === "function" && !(config.guard && IO_REQUIRED),
      shown: false,
      shownSince: 0,
      movedAt: 0,
      pos: null,
      expectedStyle: "",
      ioVisible: null,
      visibility: "new",
    };
    if (m.topLayer) host.setAttribute("popover", "manual");
    host.setAttribute("aria-hidden", "true");
    // Selector for the background's user-origin CSS (::backdrop never painted).
    host.setAttribute("data-passreach-mark", "");
    writeHostStyle(m, -100, -100);
    containerFor(field).append(host);
    m.placed = true;

    // R-M1: the click listener sits inside the closed shadow root, on the
    // button (the page cannot add listeners there; it can only stop the
    // event before it arrives, which is denial of service).
    button.addEventListener("click", (ev) => onMarkClick(m, ev));
    // A popover toggle of the host that the content script did not start
    // (critique C1: page calls host.hidePopover(); round 2 M4: generic
    // "close all popovers" code does the same). beforetoggle is dispatched
    // synchronously inside show/hidePopover(). A page can swallow it with a
    // capturing listener on window, so scan() and the click check also test
    // the live :popover-open state.
    host.addEventListener("beforetoggle", (ev) => {
      if (!selfToggling && ev.newState === "closed") hostClosedByPage(m, "toggle");
    });

    // MutationObserver callbacks run later than our own writes, so a change
    // counts as foreign when the attribute differs from what we last wrote.
    new MutationObserver((records) => {
      const foreign = records.filter((r) => {
        const value = host.getAttribute(r.attributeName);
        if (r.attributeName === "style") return value !== m.expectedStyle;
        if (r.attributeName === "popover") return value !== (m.topLayer ? "manual" : null);
        if (r.attributeName === "aria-hidden") return value !== "true";
        if (r.attributeName === "data-passreach-mark") return value !== "";
        return true;
      });
      if (foreign.length === 0) return;
      tamper(m, "attributes", { attributes: foreign.map((r) => r.attributeName) });
    }).observe(host, { attributes: true });

    if (config.guard && "IntersectionObserver" in globalThis) {
      try {
        const io = new IntersectionObserver(
          (entries) => {
            for (const e of entries) m.ioVisible = "isVisible" in e ? e.isVisible : null;
          },
          { trackVisibility: true, delay: 100 },
        );
        io.observe(host);
        m.io = io;
      } catch {
        m.ioVisible = null;
      }
    }
    return m;
  }

  // Inside an open modal <dialog> everything outside the dialog is inert, a
  // top-layer popover included, so the host goes into the dialog itself.
  function containerFor(field) {
    for (let n = parentFlat(field); n; n = parentFlat(n)) {
      if (n.localName === "dialog" && n.matches(":modal")) return n;
    }
    return field.ownerDocument.documentElement;
  }

  function removeMark(m) {
    m.io?.disconnect();
    m.host.remove();
  }

  function disableAll(reason) {
    if (disabled) return;
    disabled = reason;
    for (const m of marks.values()) removeMark(m);
    marks.clear();
    report("marks-disabled", { reason });
  }

  function placeMark(m) {
    // The page removed the host from the document, or closed its popover:
    // tampering (fail closed), not something to repair silently.
    if (m.placed && !m.host.isConnected) {
      tamper(m, "host-removed");
      return;
    }
    if (m.topLayer && m.shown && !m.host.matches(":popover-open")) {
      hostClosedByPage(m, "scan");
      if (disabled) return;
    }
    const r = m.field.getBoundingClientRect();
    const vis = config.guard ? fieldVisibility(m.field) : r.width > 0 && r.height > 0 ? "ok" : "too-small";
    m.visibility = vis;
    const shouldShow = vis === "ok" && m.field.isConnected;
    const left = Math.round(r.right - MARK - 4);
    const top = Math.round(r.top + (r.height - MARK) / 2);
    const now = performance.now();
    if (shouldShow && !m.shown) m.shownSince = now;
    if (!m.pos || Math.abs(m.pos.left - left) > 2 || Math.abs(m.pos.top - top) > 2) m.movedAt = now;
    const container = containerFor(m.field);
    const moved = m.host.parentNode !== container;
    if (moved) container.append(m.host);
    const changed = moved || !m.pos || m.pos.left !== left || m.pos.top !== top || m.shown !== shouldShow;
    m.shown = shouldShow;
    m.pos = { left, top };
    if (changed) writeHostStyle(m, left, top);
  }

  function scan() {
    if (disabled) return;
    const all = [];
    const top = new Set();
    collectInputs(document, all, 0, top);
    watchTopLayer(top);
    if (disabled) return;
    const skipped = [];
    for (const { el, depth } of all) {
      if (marks.has(el)) continue;
      const kind = kindOf(el, all);
      if (!kind) continue;
      if (config.guard) {
        const vis = fieldVisibility(el);
        if (vis !== "ok") {
          skipped.push({ ...describe(el, kind, depth), reason: vis });
          continue;
        }
      }
      marks.set(el, createMark(el, kind, depth));
    }
    for (const [el, m] of marks) {
      if (!el.isConnected) {
        removeMark(m);
        marks.delete(el);
        continue;
      }
      placeMark(m);
      if (disabled) return;
    }
    const state = {
      marks: [...marks.values()].map((m) => ({
        ...describe(m.field, m.kind, m.depth),
        shown: m.shown,
        visibility: m.visibility,
        topLayer: m.topLayer,
        rect: m.pos ? { x: m.pos.left, y: m.pos.top, w: MARK, h: MARK } : null,
      })),
      skipped,
      disabled,
    };
    const key = JSON.stringify(state);
    if (key !== lastReport) {
      lastReport = key;
      report("marks", state);
    }
  }

  // ------------------------------------------------------- top-layer watch

  // `toggle` (popover, and dialog in current engines) does not bubble, but a
  // capturing listener on the document sees it for light-DOM elements, and
  // one on each shadow root (added by collectInputs) for elements inside it.
  function onPageToggle(ev) {
    const t = ev.target;
    if (hosts.has(t) || ev.newState !== "open") return;
    pageTopLayerOpened(t, "toggle");
  }
  document.addEventListener("toggle", onPageToggle, true);

  /**
   * Diff of the scan's top-layer set against the last one: new elements are
   * openings. Then, independent of any event (round 2 m1: a page can
   * swallow `toggle` and hide+show a known element in one task), every open
   * page top-layer element over a mark re-promotes it and counts as a
   * change (clicks refused for STABLE_MS), without spending the budget.
   */
  function watchTopLayer(top) {
    const fresh = [...top].filter((el) => !knownTopLayer.has(el));
    knownTopLayer = top;
    for (const el of fresh) pageTopLayerOpened(el, "scan");
    if (!config.guard || disabled || !top.size) return;
    for (const el of top) {
      const over = [...marks.values()].filter((m) => m.topLayer && m.shown && coversMark(el, m, false));
      // The login's own dialog or popover is re-promoted over, but is no change.
      if (over.some((m) => !holdsMark(el, m))) lastTopLayerChange = performance.now();
    }
    // Critique round 3, m2: ink outside a box (a far popover's ::backdrop, a
    // position:fixed ::after, box-shadow) is not measured, and a page that
    // swallows `toggle` can re-show such an element above the mark without
    // any event. So while ANY page top-layer element is open, every scan
    // re-promotes the marks (no change counted, no budget spent): such a
    // cover lasts at most one scan interval after each silent re-show.
    for (const m of marks.values()) if (m.topLayer && m.shown) repromote(m);
  }

  function repromote(m) {
    ownToggle(() => {
      m.host.hidePopover();
      m.host.showPopover();
    });
  }

  function pageTopLayerOpened(t, how) {
    knownTopLayer.add(t);
    if (!config.guard) return;
    // Every opening re-promotes our marks (cheap, harmless); only openings
    // over a mark or its field count as a change and against the budget
    // (round 2 M4: benign toasts far from the field keep the marks).
    for (const m of marks.values()) if (m.topLayer && m.shown) repromote(m);
    const relevant = [...marks.values()].some((m) => coversMark(t, m, true));
    report("top-layer-change", { tag: t.localName, id: t.id || null, how, inShadow: t.getRootNode() !== document, relevant });
    if (!relevant) return;
    const now = performance.now();
    lastTopLayerChange = now;
    promotions = promotions.filter((p) => now - p < 5000);
    promotions.push(now);
    if (promotions.length > 5) disableAll("top-layer-fight");
  }

  // ------------------------------------------------------------------ click

  function refuseReason(m, ev) {
    if (!ev.isTrusted) return "untrusted-event";
    if (disabled) return `disabled:${disabled}`;
    const now = performance.now();
    const vis = fieldVisibility(m.field);
    if (vis !== "ok") return `field-${vis}`;
    if (!m.shown) return "mark-hidden";
    if (now - m.shownSince < STABLE_MS) return "mark-too-new";
    if (now - m.movedAt < STABLE_MS) return "mark-moved";
    if (ev.detail === 0) return "keyboard-activation";
    // Live state, not the config flag (critique C1).
    const inTopLayer = m.host.matches(":popover-open");
    if (m.topLayer && !inTopLayer) {
      hostClosedByPage(m, "click");
      return "host-left-top-layer";
    }
    if (viewTransitionActive()) return "view-transition-active";
    // A top-layer element the scans have not seen yet (shown < SCAN_MS ago,
    // e.g. inside a closed shadow root whose toggle we could not hear).
    const top = pageTopLayer();
    const unseen = [...top].filter((el) => !knownTopLayer.has(el));
    // Any open page top-layer element over the mark, seen before or not
    // (round 2 m1): the mark may no longer be the last one shown.
    // The login's own container (a modal dialog or popover holding the
    // field) is not a cover: the scans keep the mark above it.
    const over = [...top].some((el) => !holdsMark(el, m) && coversMark(el, m, false));
    if (unseen.length || over) {
      watchTopLayer(top);
      return over ? "top-layer-over-mark" : "top-layer-changed";
    }
    if (now - lastTopLayerChange < STABLE_MS) return "top-layer-changed";
    // Critique round 4, m2: ink outside the boxes of an open page top-layer
    // element can sit above the mark permanently (the page re-shows it on
    // every frame or right after each re-promotion, `toggle` swallowed), so
    // the per-scan re-promotion does not bound it. Refuse while any open page
    // top-layer element that does not hold the login paints such ink.
    for (const el of top) {
      if (holdsMark(el, m)) continue;
      const ink = inkOverMark(el, m);
      if (ink) return `top-layer-ink:${ink}`;
    }
    if (effectiveOpacity(m.host) < 0.99) return "mark-transparent";
    const bd = backdropPainted(m.host);
    if (bd) return `backdrop-painted:${bd}`;
    const ps = pseudoPainted(m.host);
    if (ps) return `pseudo-painted:${ps}`;
    const hr = m.host.getBoundingClientRect();
    if (ev.clientX < hr.left - 1 || ev.clientX > hr.right + 1 || ev.clientY < hr.top - 1 || ev.clientY > hr.bottom + 1) {
      return "click-outside-mark";
    }
    // Chromium 160 reports isVisible=false for top-layer hosts other than the
    // most recently shown one (F-03h RESULTS), so IOv2 is skipped only while
    // the host really is in the top layer.
    if (m.ioVisible === false && !inTopLayer) return "io-v2-not-visible";
    if (IO_REQUIRED && !inTopLayer && m.ioVisible !== true) return `io-v2-not-confirmed:${m.ioVisible}`;
    return null;
  }

  /** Sum of the absolute px lengths in a computed value (conservative ink extent). */
  function pxSum(value) {
    let sum = 0;
    for (const x of String(value).matchAll(/(-?[\d.]+)px/g)) sum += Math.abs(Number.parseFloat(x[1]) || 0);
    return sum;
  }

  /**
   * Critique round 4, m2: ink of an open page top-layer element outside the
   * boxes topLayerBox() measures. Unbounded (refused wherever the element
   * is): a painted ::backdrop of the element, a painted ::before/::after of
   * the element or any descendant (their boxes are not measurable). Bounded:
   * box-shadow, outline and filter, whose extent is estimated from their px
   * lengths and added to the box. More than 300 descendants count as
   * covering (as in topLayerBox). Returns the kind of ink or null.
   */
  function inkOverMark(el, m) {
    const bd = backdropPainted(el, true);
    if (bd) return `backdrop-${bd}`;
    const all = el.querySelectorAll("*");
    if (all.length > 300) return "subtree-too-large";
    const hr = m.host.getBoundingClientRect();
    for (const n of [el, ...all]) {
      const ps = pseudoPainted(n);
      if (ps) return `pseudo-${ps}`;
      let cs;
      try {
        cs = getComputedStyle(n);
      } catch {
        continue;
      }
      let extent = 0;
      if (cs.boxShadow && cs.boxShadow !== "none") extent = Math.max(extent, pxSum(cs.boxShadow));
      if (cs.outlineStyle && cs.outlineStyle !== "none") extent = Math.max(extent, pxSum(cs.outlineWidth) + pxSum(cs.outlineOffset));
      if (cs.filter && cs.filter !== "none") extent = Math.max(extent, 3 * pxSum(cs.filter));
      if (!extent) continue;
      const r = n.getBoundingClientRect();
      const inflated = { left: r.left - extent, top: r.top - extent, right: r.right + extent, bottom: r.bottom + extent };
      if (overlaps(inflated, hr, 2)) return cs.boxShadow !== "none" ? "box-shadow" : cs.outlineStyle !== "none" ? "outline" : "filter";
    }
    return null;
  }

  /** round 2 m3: a view transition paints snapshots above the top layer. */
  function viewTransitionActive() {
    try {
      if (document.documentElement.matches(":active-view-transition")) return true;
    } catch {
      // selector not supported
    }
    return Boolean(document.activeViewTransition);
  }

  /**
   * The host's ::backdrop is a pseudo-element of a light-DOM element, so page
   * CSS (`*::backdrop {...}`) reaches it (critique C3). The background
   * inserts user-origin CSS that hides it; this re-checks the computed style.
   */
  function backdropPainted(host, anyTopLayer = false) {
    if (!anyTopLayer && !host.matches(":popover-open")) return null;
    let cs;
    try {
      cs = getComputedStyle(host, "::backdrop");
    } catch {
      return null;
    }
    if (cs.display === "none") return null;
    const bg = cs.backgroundColor;
    const transparent = bg === "transparent" || /rgba\(.*,\s*0\)$/.test(bg);
    if (!transparent && Number.parseFloat(cs.opacity) > 0) return "background";
    if (cs.backdropFilter && cs.backdropFilter !== "none") return "backdrop-filter";
    if (cs.backgroundImage && cs.backgroundImage !== "none" && Number.parseFloat(cs.opacity) > 0) return "background-image";
    return null;
  }

  /**
   * The host's ::before and ::after are pseudo-elements of a light-DOM
   * element too (critique round 3, m1): page CSS can give them a box that
   * paints over the button while pointer-events:none lets the click through.
   * The user-origin CSS sets content:none; this re-checks the computed style.
   */
  function pseudoPainted(host) {
    for (const which of ["::before", "::after"]) {
      let cs;
      try {
        cs = getComputedStyle(host, which);
      } catch {
        continue;
      }
      if (cs.display === "none") continue;
      if (cs.content && cs.content !== "none" && cs.content !== "normal") return which.slice(2);
    }
    return null;
  }

  function showHint(m, text) {
    m.hint.textContent = text;
    m.hint.hidden = false;
    report("hint-shown", { text });
    setTimeout(() => {
      m.hint.hidden = true;
    }, 6000);
  }

  let lastClicked = null;
  let lastSendAt = 0;
  // The hint and the reply travel on separate channels and can arrive in
  // either order (seen once in Chromium, V-fallback-locked, fix round 2).
  // What the page can see is made deterministic: a hint that arrives while
  // the reply is still pending is shown only once the reply is in.
  let replyPending = false;
  let queuedHint = null;

  function send(m, trusted, via) {
    const t0 = performance.now();
    lastClicked = m;
    lastSendAt = t0;
    replyPending = true;
    const settle = () => {
      replyPending = false;
      const q = queuedHint;
      queuedHint = null;
      if (q) q();
    };
    return api.runtime
      .sendMessage({ type: "mark-click", trusted, via })
      .then((resp) => {
        // Always the constant {ack: true}: nothing to act on.
        report("rx", { kind: "mark-click", msg: resp ?? null });
        report("mark-click-response", { resp, ms: Math.round(performance.now() - t0) });
      })
      .catch((e) => report("mark-click-error", { error: String(e) }))
      .finally(settle);
  }

  // The fallback hint arrives as its own message, only when openPopup()
  // failed (that path never loads the popup or reads the vault first).
  api.runtime.onMessage.addListener((msg, sender) => {
    if (sender.id !== api.runtime.id || !msg || msg.type !== "hint") return;
    report("rx", { kind: "hint", msg });
    report("hint-latency", { ms: Math.round(performance.now() - lastSendAt) });
    const m = lastClicked ?? marks.values().next().value;
    if (!m || typeof msg.hint !== "string") return;
    if (replyPending) {
      report("hint-queued", {});
      queuedHint = () => showHint(m, msg.hint);
    } else showHint(m, msg.hint);
  });

  function onMarkClick(m, ev) {
    ev.preventDefault();
    ev.stopPropagation();
    const info = {
      trusted: ev.isTrusted,
      guard: config.guard,
      field: describe(m.field, m.kind, m.depth),
      ioVisible: m.ioVisible,
      userActivation: navigator.userActivation ? navigator.userActivation.isActive : null,
    };
    if (config.guard) {
      const reason = refuseReason(m, ev);
      if (reason) {
        report("click-refused", { ...info, reason });
        return;
      }
    }
    const delay = Number(config.csDelayMs) || 0;
    const forward = () => {
      report("click-forwarded", info);
      if (delay > 0) setTimeout(() => send(m, ev.isTrusted, "mark-delayed"), delay);
      else send(m, ev.isTrusted, "mark");
    };
    if (config.guard && IO_REQUIRED) {
      // IOv2 reports asynchronously (delay 100 ms): a cover laid down just
      // before the click shows up only later. Re-check after 150 ms.
      setTimeout(() => {
        const reason = m.ioVisible === true ? null : `io-v2-late:${m.ioVisible}`;
        if (reason) report("click-refused", { ...info, reason });
        else forward();
      }, 150);
      return;
    }
    forward();
  }

  // ---------------------------------------------- keyboard path (minor 6)
  // Which frame holds the focused login field: reported to the background so
  // a shortcut- or toolbar-opened popup can serve that frame. Focus can be
  // set by a page script too; the popup's cross-origin confirmation (07
  // §4.2) names the host before anything is filled there.
  function loginFieldOf(ev) {
    const t = ev.composedPath?.()[0] ?? ev.target;
    return t && t.localName === "input" && marks.has(t) ? t : null;
  }
  let focusReported = false;
  document.addEventListener(
    "focusin",
    (ev) => {
      if (!ev.isTrusted) return;
      const f = loginFieldOf(ev);
      if (f) {
        focusReported = true;
        api.runtime.sendMessage({ type: "login-focus", focused: true }).catch(() => {});
      } else if (focusReported) {
        focusReported = false;
        api.runtime.sendMessage({ type: "login-focus", focused: false }).catch(() => {});
      }
    },
    true,
  );
  document.addEventListener(
    "focusout",
    (ev) => {
      if (!ev.isTrusted || !loginFieldOf(ev) || ev.relatedTarget) return;
      // Focus left the window (popup, another frame): keep. Focus went to the
      // body of this document: clear.
      setTimeout(() => {
        if (document.hasFocus() && focusReported && !loginFieldOf({ target: document.activeElement })) {
          focusReported = false;
          api.runtime.sendMessage({ type: "login-focus", focused: false }).catch(() => {});
        }
      }, 0);
    },
    true,
  );

  // ------------------------------------------------------------------ start

  api.runtime
    .sendMessage({ type: "hello" })
    .then((resp) => {
      report("rx", { kind: "hello", msg: resp ?? null });
      if (resp && resp.config) config = resp.config;
      report("frame", { isTop: !IS_SUBFRAME, ioRequired: Boolean(config.guard && IO_REQUIRED) });
      // Opaque origins (sandboxed frames, data: URLs) never get a mark; the
      // background rejects their messages as well.
      if (config.guard && self.origin === "null") disabled = "opaque-origin";
      scan();
      if (disabled) report("marks", { marks: [], skipped: [], disabled });
      setInterval(scan, SCAN_MS);
      addEventListener("scroll", scan, { capture: true, passive: true });
      addEventListener("resize", scan, { passive: true });
      if (config.trigger === "load") {
        // No user gesture at all: ask for the popup right after load.
        setTimeout(() => {
          const m = marks.values().next().value;
          if (m) send(m, false, "load");
        }, 300);
      }
    })
    .catch((e) => report("hello-error", { error: String(e) }));
})();
