// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike content script. TEST ONLY, not product code.
//
// Places an 18 px field mark (closed shadow root, no data) on detected login
// fields. A click on the mark sends {type: "mark-click"} to the background,
// which checks the browser-supplied sender and calls action.openPopup().
// The mark never receives or shows vault data: it gets its behaviour flags
// on "hello" and {opened, hint} on a click, both independent of the vault
// (no match count, no lock state). It looks the same whatever the vault
// holds. Every message it receives is reported as "cs:rx" so the harness can
// compare them across vault states (ADR 0311, critique M4).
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
//     host's ::backdrop is painted, or (Chromium) IntersectionObserver v2
//     says a host that is not in the top layer is not visible;
//   - the top layer is watched by `toggle` on the document AND on every
//     shadow root the scan walks (toggle is not composed, critique C2), and
//     by comparing the set of open top-layer elements found by each scan
//     and again at click time;
//   - no marks in opaque-origin documents; inside an open modal dialog the
//     host is placed in the dialog (outside it would be inert);
//   - any foreign change to the mark's host element disables marks in this
//     document (fail closed): attribute changes, a popover toggle the
//     content script did not start (critique C1: page calls hidePopover()),
//     a host that left the top layer or the document.
// With `guard: false` the mark is "raw": every click is forwarded, so the
// measurement shows what the browser itself allows.

"use strict";

(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  const IS_FIREFOX = api.runtime.getURL("").startsWith("moz-extension:");
  const STABLE_MS = 500;
  const MARK = 18;
  const SCAN_MS = 250;
  const LOGIN_HINT = /(user|login|e-?mail|benutzer|konto|account|kunden|mitglied|anmelde|nutzer|member)/i;

  /** @type {Record<string, unknown>} */
  let config = { guard: true, topLayer: true, csDelayMs: 0, trigger: "click" };
  /** field -> mark state */
  const marks = new Map();
  const hosts = new WeakSet();
  let disabled = null; // reason string once marks are switched off in this document
  let lastTopLayerChange = 0;
  let promotions = [];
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
      topLayer: Boolean(config.topLayer) && typeof host.showPopover === "function",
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

    host.addEventListener("click", (ev) => onMarkClick(m, ev), true);
    // A popover toggle of the host that the content script did not start
    // (critique C1: page calls host.hidePopover(); no attribute changes).
    // beforetoggle is dispatched synchronously inside show/hidePopover().
    // A page can swallow it with a capturing listener on window, so scan()
    // and the click check also test the live :popover-open state.
    host.addEventListener("beforetoggle", (ev) => {
      if (!selfToggling) tamper(m, "foreign-toggle", { newState: ev.newState });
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
      tamper(m, "host-left-top-layer");
      return;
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

  /** Diff of the scan's top-layer set against the last one: new elements count as a change. */
  function watchTopLayer(top) {
    const fresh = [...top].filter((el) => !knownTopLayer.has(el));
    knownTopLayer = top;
    for (const el of fresh) pageTopLayerOpened(el, "scan");
  }

  function pageTopLayerOpened(t, how) {
    lastTopLayerChange = performance.now();
    knownTopLayer.add(t);
    if (!config.guard) return;
    // Re-promote our marks above the page's top-layer element, with a
    // back-off: more than 5 promotions in 5 s disables the marks.
    const now = performance.now();
    promotions = promotions.filter((p) => now - p < 5000);
    promotions.push(now);
    if (promotions.length > 5) {
      disableAll("top-layer-fight");
      return;
    }
    for (const m of marks.values()) {
      if (!m.topLayer || !m.shown) continue;
      ownToggle(() => {
        m.host.hidePopover();
        m.host.showPopover();
      });
    }
    report("top-layer-change", { tag: t.localName, id: t.id || null, how, inShadow: t.getRootNode() !== document });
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
      tamper(m, "host-left-top-layer");
      return "host-left-top-layer";
    }
    // A top-layer element the scans have not seen yet (shown < SCAN_MS ago,
    // e.g. inside a closed shadow root whose toggle we could not hear).
    const top = pageTopLayer();
    if ([...top].some((el) => !knownTopLayer.has(el))) {
      watchTopLayer(top);
      return "top-layer-changed";
    }
    if (now - lastTopLayerChange < STABLE_MS) return "top-layer-changed";
    if (effectiveOpacity(m.host) < 0.99) return "mark-transparent";
    const bd = backdropPainted(m.host);
    if (bd) return `backdrop-painted:${bd}`;
    const hr = m.host.getBoundingClientRect();
    if (ev.clientX < hr.left - 1 || ev.clientX > hr.right + 1 || ev.clientY < hr.top - 1 || ev.clientY > hr.bottom + 1) {
      return "click-outside-mark";
    }
    // Chromium 160 reports isVisible=false for top-layer hosts other than the
    // most recently shown one (F-03h RESULTS), so IOv2 is skipped only while
    // the host really is in the top layer.
    if (m.ioVisible === false && !inTopLayer) return "io-v2-not-visible";
    return null;
  }

  /**
   * The host's ::backdrop is a pseudo-element of a light-DOM element, so page
   * CSS (`*::backdrop {...}`) reaches it (critique C3). The background
   * inserts user-origin CSS that hides it; this re-checks the computed style.
   */
  function backdropPainted(host) {
    if (!host.matches(":popover-open")) return null;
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

  function showHint(m, text) {
    m.hint.textContent = text;
    m.hint.hidden = false;
    report("hint-shown", { text });
    setTimeout(() => {
      m.hint.hidden = true;
    }, 6000);
  }

  function send(m, trusted, via) {
    const t0 = performance.now();
    return api.runtime
      .sendMessage({ type: "mark-click", trusted, via })
      .then((resp) => {
        report("rx", { kind: "mark-click", msg: resp ?? null });
        if (resp && resp.opened === false && resp.hint) showHint(m, resp.hint);
        report("mark-click-response", { resp, ms: Math.round(performance.now() - t0) });
      })
      .catch((e) => report("mark-click-error", { error: String(e) }));
  }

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
    report("click-forwarded", info);
    const delay = Number(config.csDelayMs) || 0;
    if (delay > 0) setTimeout(() => send(m, ev.isTrusted, "mark-delayed"), delay);
    else send(m, ev.isTrusted, "mark");
  }

  // ------------------------------------------------------------------ start

  api.runtime
    .sendMessage({ type: "hello" })
    .then((resp) => {
      report("rx", { kind: "hello", msg: resp ?? null });
      if (resp && resp.config) config = resp.config;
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
