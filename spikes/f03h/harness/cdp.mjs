// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Minimal Chrome DevTools Protocol client for the extension popup, which
// Playwright does not expose as a page. Chromium is started with
// --remote-debugging-port (browsers.mjs); this finds the popup target and
// sends trusted input to it with Input.dispatch*Event (isTrusted === true in
// the popup, like a real key press or click). Chromium only: Firefox's
// popup is not reachable from the harness.

export class Cdp {
  constructor(port) {
    this.port = port;
  }

  async targets() {
    const r = await fetch(`http://127.0.0.1:${this.port}/json/list`);
    return r.json();
  }

  /** Waits for the popup target (url ends in /popup.html) and connects to it. */
  async popup(timeoutMs = 3000) {
    const until = Date.now() + timeoutMs;
    for (;;) {
      const t = (await this.targets()).find((x) => /^chrome-extension:\/\/[^/]+\/popup\.html/.test(x.url));
      if (t?.webSocketDebuggerUrl) return new CdpTarget(await openWs(t.webSocketDebuggerUrl));
      if (Date.now() > until) return null;
      await new Promise((r) => setTimeout(r, 20));
    }
  }
}

function openWs(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.onopen = () => resolve(ws);
    ws.onerror = (e) => reject(new Error(`CDP websocket: ${e.message ?? e}`));
  });
}

class CdpTarget {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    ws.onmessage = (m) => {
      const msg = JSON.parse(m.data);
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message));
      else p.resolve(msg.result);
    };
  }

  send(method, params = {}) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(`CDP ${method} timed out`));
      }, 3000);
    });
  }

  /** A key press; mods: {shift, alt}. Letters are sent by code (KeyP etc.). */
  async key(key, mods = {}) {
    const codes = { Enter: { code: "Enter", keyCode: 13, text: "\r" }, ArrowDown: { code: "ArrowDown", keyCode: 40 }, ArrowUp: { code: "ArrowUp", keyCode: 38 } };
    const c = codes[key] ?? { code: `Key${key.toUpperCase()}`, keyCode: key.toUpperCase().charCodeAt(0), text: mods.alt ? undefined : key };
    const modifiers = (mods.alt ? 1 : 0) | (mods.shift ? 8 : 0);
    await this.send("Input.dispatchKeyEvent", { type: c.text ? "keyDown" : "rawKeyDown", key, code: c.code, windowsVirtualKeyCode: c.keyCode, text: c.text, modifiers });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", key, code: c.code, windowsVirtualKeyCode: c.keyCode, modifiers });
  }

  /** Types text into the focused element, one key press per character. */
  async type(text) {
    for (const ch of text) await this.key(ch);
  }

  /** A click (clickCount 1) or the second half of a double click (clickCount 2). */
  async click(x, y, clickCount = 1) {
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount });
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // already closed
    }
  }
}
