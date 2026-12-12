// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// F-03h spike popup. TEST ONLY. Shows which tab, frame and origin asked for
// the popup (as validated by the background: active tab of this popup's own
// window, same document, fresh, one-shot) and the simulated vault, and
// demonstrates the input rules for a popup opened by the field mark
// (ADR 0311 R-P1, R-P2; docs/scr/SCR-04):
//
//   R-P1  All input (keys, pointer, clicks) is ignored for inputDelayMs
//         (500 ms) after the popup opened, so a click or key press aimed at
//         the page (double click, click-then-Enter) cannot act in the popup.
//   R-P2  Nothing is pre-selected: Enter fills only after an explicit
//         selection (arrow keys or a click on a row); a click on a row only
//         selects it, the row's "Füllen" button fills.
//
// A popup opened from the toolbar or the shortcut keeps the `07` §4.2
// behaviour (first match selected, Enter fills). Nothing is really filled:
// "fill" is a log line.

"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const RUN = globalThis.F03H_RUN;
const T0 = performance.now();

let ready = false;
let markOpened = false;
let armedAt = Number.POSITIVE_INFINITY;
let items = [];
let selected = -1;
let browserName = null;

function log(ev, data = {}) {
  return fetch(`${RUN.control}/log?t=${encodeURIComponent(RUN.token)}`, {
    method: "POST",
    body: JSON.stringify({ ev, browser: browserName, t: Date.now(), dt: Math.round(performance.now() - T0), ...data }),
  }).catch(() => {});
}

// ------------------------------------------------------------ input gate

function gate(ev) {
  const dt = performance.now() - T0;
  let why = null;
  if (!ev.isTrusted) why = "untrusted";
  else if (!ready) why = "not-ready";
  else if (markOpened && performance.now() < armedAt) why = "input-delay";
  if (!why) return;
  ev.preventDefault();
  ev.stopImmediatePropagation();
  // One line per key/click, not per pointer sub-event.
  if (ev.type === "keydown" || ev.type === "click" || ev.type === "dblclick") {
    log("popup-input-ignored", { why, type: ev.type, key: ev.key ?? null, dt: Math.round(dt) });
  }
}
for (const t of ["keydown", "keypress", "keyup", "beforeinput", "pointerdown", "mousedown", "pointerup", "mouseup", "click", "dblclick", "auxclick", "contextmenu"]) {
  window.addEventListener(t, gate, true);
}

// ------------------------------------------------------------------- list

function render() {
  const ul = document.getElementById("list");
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
      if (i === selected) requestFill("button");
    });
    li.append(name, fill);
    li.addEventListener("click", () => select(i, "click"));
    ul.append(li);
  });
}

function select(i, via) {
  selected = i;
  document.getElementById("msg").textContent = "";
  render();
  log("popup-select", { index: i, via });
}

function requestFill(via) {
  if (selected < 0) {
    document.getElementById("msg").textContent = "Erst einen Eintrag wählen (↓ oder Klick).";
    log("popup-enter-no-selection", { via });
    return;
  }
  log("popup-fill-requested", { item: items[selected].name, via, markOpened });
}

document.getElementById("q").addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown" && items.length) {
    ev.preventDefault();
    select(Math.min(selected + 1, items.length - 1), "arrow");
  } else if (ev.key === "ArrowUp" && items.length) {
    ev.preventDefault();
    select(Math.max(selected - 1, 0), "arrow");
  } else if (ev.key === "Enter") {
    ev.preventDefault();
    requestFill("enter");
  }
});

function info(rows) {
  const dl = document.getElementById("info");
  dl.replaceChildren();
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v == null ? "-" : String(v);
    dl.append(dt, dd);
  }
}

// ------------------------------------------------------------------ start

(async () => {
  const win = await api.windows.getCurrent();
  const resp = await api.runtime.sendMessage({ type: "popup-hello", windowId: win.id });
  browserName = resp?.browser ?? null;
  const o = resp?.opener ?? null;
  markOpened = Boolean(o && o.via !== "context-menu");
  const vault = resp?.vault ?? { locked: true, items: [] };
  items = vault.locked ? [] : vault.items;
  selected = markOpened ? -1 : items.length ? 0 : -1;
  armedAt = T0 + (markOpened ? Number(resp?.popup?.inputDelayMs ?? 500) : 0);
  if (vault.locked) document.getElementById("msg").textContent = "Gesperrt.";
  else if (!items.length) document.getElementById("msg").textContent = "Für diese Seite ist nichts gespeichert.";
  render();
  info([
    ["opened via", o ? o.via : `toolbar or shortcut (${resp?.openerCheck})`],
    ["origin", o?.origin],
    ["frame id", o?.frameId],
    ["tab id", o?.tabId],
    ["url", o?.url],
  ]);
  ready = true;
  // Rows' positions in the popup's viewport, for the harness's click tests.
  const rows = [...document.querySelectorAll("#list li")].map((li) => {
    const r = li.getBoundingClientRect();
    const b = li.querySelector("button").getBoundingClientRect();
    return { x: Math.round(r.left + r.width / 3), y: Math.round(r.top + r.height / 2), fillX: Math.round(b.left + b.width / 2), fillY: Math.round(b.top + b.height / 2) };
  });
  await log("popup-opened", {
    opener: o,
    openerCheck: resp?.openerCheck ?? null,
    windowId: win.id,
    vault: vault.locked ? "locked" : items.length ? "matches" : "empty",
    markOpened,
    preselected: selected,
    inputDelayMs: Math.round(armedAt - T0),
    readyDt: Math.round(performance.now() - T0),
    rows,
    size: [innerWidth, innerHeight],
    visibility: document.visibilityState,
  });
  const close = Number(resp?.popup?.autoCloseMs ?? 800);
  if (close > 0) setTimeout(() => window.close(), close);
})();
