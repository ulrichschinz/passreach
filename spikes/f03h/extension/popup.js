// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike popup. TEST ONLY. Shows which tab, frame and origin it serves
// (as validated by the background) and the simulated vault, and
// demonstrates the input rules for a popup opened by the field mark
// (ADR 0311 R-P1 to R-P4; docs/scr/SCR-04):
//
//   lock  The background tells the popup whether a mark click asked for a
//         popup in this window (per-window mark record). If so the popup is
//         LOCKED, whatever the frame validation says:
//   R-P1  all input (keys, pointer, clicks) is ignored for inputDelayMs
//         (500 ms) counted from the first paint that shows the popup's
//         content (not from script start); an input counts only if it
//         BEGAN after the lock: a click whose press began in the lock, a
//         key held down from inside the lock (until its keyup) and every
//         auto-repeated keydown are ignored;
//   R-P2  nothing is pre-selected. An explicit selection is an arrow key or
//         a click on a row after the lock; typing in the search line never
//         selects. Every row action (Enter fill, Shift+Enter quick view,
//         Alt+P/U/C/G) needs an explicit selection; every main action
//         ("Login anlegen", "Speichern"/"Aktualisieren") needs its own
//         activation after the lock: a click, or Space/Enter on the focused
//         button (Enter in the search line never triggers it). Two clicks
//         are two choices only if they are not one double click: a click
//         with detail > 1 never counts, and no row action runs within
//         DOUBLE_CLICK_MS of the click that made the selection
//         (critique round 4, N1);
//   R-P3  if the frame targeting did not validate ("page-changed") or the
//         active tab is not the tab of the mark click ("other-tab"), the
//         popup lists nothing: it says so and offers only the search; an
//         entry the user picks explicitly from the search is filled into
//         the active tab's top frame only.
//
// A popup without a mark record (toolbar, shortcut, context menu) keeps the
// `07` §4.2 behaviour (first match selected, Enter fills). With the
// keyboard path (minor 6) it serves the frame holding the focused login
// field; a cross-origin frame needs a confirmation naming its host.
// Nothing is really filled: "fill" is a log line.

"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const RUN = globalThis.F03H_RUN;
const T0 = performance.now();

// TEST HOOK (critique round 2, M1): simulates vault-dependent synchronous
// work before the popup is shown, e.g. an unlock screen that loads more
// code. config.popupBusy = {locked: 300} busy-waits 300 ms when the
// simulated vault is locked. It exists to show that the content script's
// reply no longer carries the popup's load time; it is the pattern ADR 0311
// R-V2 forbids for the real popup.
try {
  const x = new XMLHttpRequest();
  x.open("GET", `${RUN.control}/config?t=${encodeURIComponent(RUN.token)}`, false);
  x.send();
  const cfg = JSON.parse(x.responseText);
  const busy = cfg.popupBusy?.[cfg.vault ?? "matches"] ?? 0;
  const s = performance.now();
  while (performance.now() - s < busy) {
    // busy-wait
  }
} catch {
  // no control server
}

let ready = false;
let locked = false;
let mode = "toolbar";
let armedAt = Number.POSITIVE_INFINITY;
let vaultItems = [];
let items = [];
let selected = -1;
let browserName = null;
let crossOrigin = false;
let confirmed = false;
let saveCard = null;
let target = null;
/** How and when the current selection was made (R-P2, critique round 4 N1). */
let selectedVia = null;
let selectedAt = 0;

/**
 * R-P2 (critique round 4, N1): the row's fill button sits where the
 * selecting click landed, so a double click there would select and fill.
 * In a locked popup a row action never runs within this time of the click
 * that made the selection, and a click with detail > 1 never counts. 500 ms
 * is the Windows default double-click time and covers the macOS default; a
 * slower OS setting is still caught by `detail`, which follows the OS.
 */
const DOUBLE_CLICK_MS = 500;

function log(ev, data = {}) {
  return fetch(`${RUN.control}/log?t=${encodeURIComponent(RUN.token)}`, {
    method: "POST",
    body: JSON.stringify({ ev, browser: browserName, t: Date.now(), dt: Math.round(performance.now() - T0), ...data }),
  }).catch(() => {});
}

const $ = (id) => document.getElementById(id);
const msg = (t) => {
  $("msg").textContent = t;
};

// ------------------------------------------------------------ input gate

// R-P1/R-P2 (critique round 3, M2): in a locked popup an input counts only
// if it BEGAN after the lock. A press begun inside the lock and released
// after it, a key held down from inside the lock (until its keyup) and every
// auto-repeated keydown are ignored, so "press and hold" lures cannot
// outlast the lock.
/** Did the current pointer press begin after the lock (pointerId -> bool)? */
const pressBeganArmed = new Map();
/** Keys (ev.code) whose keydown came while the popup was not armed; cleared on their keyup. */
const keysHeldFromLock = new Set();
/**
 * n2 (critique round 4): the button a fresh Space/Enter keydown after the
 * lock was pressed on. Its keyboard activation (a click with detail 0 and
 * no pointer press) counts as that button's own activation.
 */
let keyActivation = null;
const POINTER_REST = new Set(["pointerup", "mouseup", "click", "dblclick", "auxclick", "contextmenu"]);

function gate(ev) {
  const now = performance.now();
  const armed = ready && !(locked && now < armedAt);
  let why = null;
  if (!ev.isTrusted) why = "untrusted";
  else if (!ready) why = "not-ready";
  else if (locked && now < armedAt) why = "input-delay";
  if (locked) {
    const pid = ev.pointerId ?? "mouse";
    if (ev.type === "pointerdown") pressBeganArmed.set(pid, armed && ev.isTrusted);
    if (ev.type === "mousedown") pressBeganArmed.set("mouse", armed && ev.isTrusted);
    const keyboardClick = ev.type === "click" && ev.detail === 0 && keyActivation !== null && keyActivation === ev.target;
    if (ev.type === "click") keyActivation = null;
    if (!why && POINTER_REST.has(ev.type) && !keyboardClick) {
      // click is a PointerEvent with the press's pointerId; mouseup is not
      // (then the mousedown entry). No recorded press: fail closed.
      const began = pressBeganArmed.get(ev.pointerId ?? "mouse") ?? false;
      if (!began) why = "press-began-in-lock";
    }
    // N1: the second (third ...) click of a multi-click is never a choice.
    if (!why && (ev.type === "click" || ev.type === "dblclick") && ev.detail > 1) why = "multi-click";
    if (ev.type === "keydown") {
      if (!armed) keysHeldFromLock.add(ev.code);
      if (!why && ev.repeat) why = "key-repeat";
      else if (!why && keysHeldFromLock.has(ev.code)) why = "key-held-from-lock";
      keyActivation = !why && (ev.key === " " || ev.key === "Enter") && ev.target instanceof HTMLButtonElement ? ev.target : null;
    }
    if (ev.type === "keyup" && keysHeldFromLock.has(ev.code)) {
      keysHeldFromLock.delete(ev.code);
      if (!why) why = "key-held-from-lock";
    }
  }
  if (!why) return;
  ev.preventDefault();
  ev.stopImmediatePropagation();
  // One line per key/click, not per pointer sub-event.
  if (ev.type === "keydown" || ev.type === "click" || ev.type === "dblclick") {
    log("popup-input-ignored", { why, type: ev.type, key: ev.key ?? null, sinceArmMs: Number.isFinite(armedAt) ? Math.round(now - armedAt) : null });
  }
}
for (const t of ["keydown", "keypress", "keyup", "beforeinput", "input", "pointerdown", "mousedown", "pointerup", "mouseup", "click", "dblclick", "auxclick", "contextmenu"]) {
  window.addEventListener(t, gate, true);
}

// ------------------------------------------------------------------- list

/** What the "Hier" list shows: nothing in a locked popup without a validated target unless the user searched. */
function visibleItems() {
  const q = $("q").value.trim().toLowerCase();
  const base = mode === "page-changed" || mode === "other-tab" ? (q ? vaultItems : []) : vaultItems;
  return q ? base.filter((it) => it.name.toLowerCase().includes(q)) : base;
}

function render() {
  items = visibleItems();
  if (selected >= items.length) selected = -1;
  const ul = $("list");
  ul.replaceChildren();
  items.forEach((it, i) => {
    const li = document.createElement("li");
    li.dataset.i = String(i);
    li.className = i === selected ? "sel" : "";
    const name = document.createElement("span");
    name.textContent = it.name;
    const fill = document.createElement("button");
    fill.type = "button";
    fill.textContent = "↵ Füllen";
    fill.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (i === selected) rowAction("fill", ev.detail === 0 ? "button-keyboard" : "button");
    });
    li.append(name, fill);
    li.addEventListener("click", () => select(i, "click"));
    ul.append(li);
  });
  const empty = !vaultItems.length && !saveCard;
  $("create").hidden = !empty;
  $("card").hidden = !saveCard;
  if (saveCard) $("save").textContent = saveCard === "update" ? "Aktualisieren" : "Speichern";
}

function select(i, via) {
  selected = i;
  selectedVia = via;
  selectedAt = performance.now();
  render();
  log("popup-select", { index: i, via });
}

/** Row actions need a selected row; in a locked popup that selection was necessarily made after the lock. */
function rowAction(action, via) {
  if (selected < 0) {
    msg("Erst einen Eintrag wählen (↓ oder Klick).");
    log(action === "fill" ? "popup-enter-no-selection" : "popup-action-refused", { action, via, why: "no-selection" });
    return;
  }
  // N1: a row action right after a pointer selection is the second half of
  // a double click (or a lured "click, click"), not a second choice.
  const sinceSelect = performance.now() - selectedAt;
  if (locked && selectedVia === "click" && sinceSelect < DOUBLE_CLICK_MS) {
    log("popup-action-refused", { action, via, why: "too-soon-after-pointer-selection", sinceSelectMs: Math.round(sinceSelect) });
    return;
  }
  if (action === "fill" && crossOrigin && !confirmed) {
    $("confirm").hidden = false;
    msg(`Ausfüllen in eingebettetem Rahmen von ${new URL(target.origin).host}?`);
    log("popup-confirm-required", { frameOrigin: target.origin, via });
    return;
  }
  const where = target ? { origin: target.origin, frameId: target.frameId } : { origin: "active tab top frame", frameId: 0 };
  if (action === "fill") log("popup-fill-requested", { item: items[selected].name, via, locked, mode, target: where });
  else log("popup-action", { action, item: items[selected].name, via, locked, mode });
}

/**
 * Main actions: in a locked popup only their own activation after the lock
 * triggers them: a click, or Space/Enter on the focused button (n2). The gate
 * has already refused presses and keys that began in the lock.
 */
function mainAction(action, via) {
  if (locked && via !== "click" && via !== "keyboard") {
    log("popup-action-refused", { action, via, why: "main-action-needs-own-click" });
    return;
  }
  log("popup-action", { action, via, locked, mode });
}

$("q").addEventListener("input", () => {
  // Typing filters; it never selects in a locked popup.
  selected = locked ? -1 : visibleItems().length ? 0 : -1;
  selectedVia = locked ? null : "search";
  render();
  log("popup-search", { q: $("q").value, rows: items.length, selected });
});

$("q").addEventListener("keydown", (ev) => {
  const k = ev.key;
  if (k === "ArrowDown" && items.length) {
    ev.preventDefault();
    select(Math.min(selected + 1, items.length - 1), "arrow");
  } else if (k === "ArrowUp" && items.length) {
    ev.preventDefault();
    select(Math.max(selected - 1, 0), "arrow");
  } else if (k === "Enter") {
    ev.preventDefault();
    if (ev.shiftKey) rowAction("quickview", "shift+enter");
    else if (selected < 0 && !locked && saveCard) mainAction("save", "enter");
    else if (selected < 0 && !locked && !vaultItems.length) mainAction("create-login", "enter");
    else if (selected < 0 && locked && (saveCard || !vaultItems.length)) mainAction(saveCard ? "save" : "create-login", "enter");
    else rowAction("fill", "enter");
  } else if (ev.altKey && ["KeyP", "KeyU", "KeyC", "KeyG"].includes(ev.code)) {
    ev.preventDefault();
    rowAction({ KeyP: "copy-password", KeyU: "copy-username", KeyC: "copy-code", KeyG: "large-view" }[ev.code], `alt+${ev.code.slice(3).toLowerCase()}`);
  }
});

const activation = (ev) => (ev.detail === 0 ? "keyboard" : "click");
$("create").addEventListener("click", (ev) => mainAction("create-login", activation(ev)));
$("save").addEventListener("click", (ev) => mainAction("save", activation(ev)));
$("confirm").addEventListener("click", () => {
  confirmed = true;
  $("confirm").hidden = true;
  log("popup-confirmed", { frameOrigin: target?.origin });
  rowAction("fill", "confirm");
});

function info(rows) {
  const dl = $("info");
  dl.replaceChildren();
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v == null ? "-" : String(v);
    dl.append(dt, dd);
  }
}

/** Resolves after the next frame has been painted (rAF runs before paint; the task after it runs after). */
const afterPaint = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));

// ------------------------------------------------------------------ start

(async () => {
  const win = await api.windows.getCurrent();
  const resp = await api.runtime.sendMessage({ type: "popup-hello", windowId: win.id });
  browserName = resp?.browser ?? null;
  const o = resp?.opener ?? null;
  // Fail closed: no answer means locked.
  locked = resp ? Boolean(resp.lock) : true;
  mode = resp?.mode ?? "error";
  target = o ? { origin: o.origin, frameId: o.frameId } : null;
  crossOrigin = Boolean(resp?.crossOrigin);
  saveCard = resp?.popup?.saveCard ?? null;
  const vault = resp?.vault ?? { locked: true, items: [] };
  vaultItems = vault.locked ? [] : vault.items;
  if (vault.locked) msg("Gesperrt.");
  else if (mode === "page-changed") msg("Die Seite hat sich seit dem Klick geändert. Eintrag über die Suche wählen.");
  else if (mode === "other-tab") msg("Ein anderer Tab ist jetzt vorn. Eintrag über die Suche wählen.");
  else if (!vaultItems.length && !saveCard) msg("Für diese Seite ist nichts gespeichert.");
  render();
  selected = locked ? -1 : items.length ? 0 : -1;
  render();
  info([
    ["mode", mode],
    ["opened via", o ? o.via : `toolbar or shortcut (${resp?.openerCheck})`],
    ["origin", o?.origin],
    ["frame id", o?.frameId],
    ["tab id", o?.tabId],
    ["url", o?.url],
  ]);
  // R-P1: the lock counts from the paint that shows the content.
  await afterPaint();
  const shownAt = performance.now();
  const fcp = performance.getEntriesByName("first-contentful-paint")[0]?.startTime ?? null;
  armedAt = locked ? Math.max(shownAt, fcp ?? 0) + Number(resp?.popup?.inputDelayMs ?? 500) : shownAt;
  ready = true;
  // Rows' positions in the popup's viewport, for the harness's click tests.
  const box = (el) => {
    const r = el.getBoundingClientRect();
    return { x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) };
  };
  const rows = [...document.querySelectorAll("#list li")].map((li) => {
    const r = li.getBoundingClientRect();
    const b = li.querySelector("button").getBoundingClientRect();
    return { x: Math.round(r.left + r.width / 3), y: Math.round(r.top + r.height / 2), fillX: Math.round(b.left + b.width / 2), fillY: Math.round(b.top + b.height / 2) };
  });
  await log("popup-opened", {
    opener: o,
    openerCheck: resp?.openerCheck ?? null,
    documentCheck: resp?.documentCheck ?? null,
    mode,
    windowId: win.id,
    vault: vault.locked ? "locked" : vaultItems.length ? "matches" : "empty",
    markOpened: locked,
    preselected: selected,
    presented: items.length,
    crossOrigin,
    inputDelayMs: Number.isFinite(armedAt) ? Math.round(armedAt - shownAt) : null,
    shownDt: Math.round(shownAt - T0),
    fcpDt: fcp === null ? null : Math.round(fcp - T0),
    armedDt: Math.round(armedAt - T0),
    rows,
    create: $("create").hidden ? null : box($("create")),
    save: $("card").hidden ? null : box($("save")),
    size: [innerWidth, innerHeight],
    visibility: document.visibilityState,
  });
  const close = Number(resp?.popup?.autoCloseMs ?? 800);
  if (close > 0) setTimeout(() => window.close(), close);
})();
