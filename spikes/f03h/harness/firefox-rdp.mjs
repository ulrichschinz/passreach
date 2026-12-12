// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Minimal Firefox Remote Debugging Protocol client: installs an unpacked
// extension as a temporary add-on (what web-ext does). Playwright's Firefox
// cannot load extensions itself; it is started with -start-debugger-server.
// Wire format: "<byte length>:<JSON>".

import net from "node:net";

function connect(port) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1");
    sock.once("connect", () => resolve(sock));
    sock.once("error", reject);
  });
}

export async function installTemporaryAddon(port, addonPath, { timeoutMs = 15000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let sock;
  for (;;) {
    try {
      sock = await connect(port);
      break;
    } catch (e) {
      if (Date.now() > deadline) throw new Error(`RDP connect to :${port} failed: ${e.message}`);
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  let buf = Buffer.alloc(0);
  const queue = [];
  let wake = null;
  sock.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      const colon = buf.indexOf(0x3a);
      if (colon < 0) return;
      const len = Number(buf.subarray(0, colon).toString("ascii"));
      if (buf.length < colon + 1 + len) return;
      queue.push(JSON.parse(buf.subarray(colon + 1, colon + 1 + len).toString("utf8")));
      buf = buf.subarray(colon + 1 + len);
      wake?.();
    }
  });
  const next = async () => {
    while (queue.length === 0) {
      if (Date.now() > deadline) throw new Error("RDP timeout");
      await new Promise((r) => {
        wake = r;
        setTimeout(r, 250);
      });
    }
    return queue.shift();
  };
  const request = async (packet) => {
    const s = JSON.stringify(packet);
    sock.write(`${Buffer.byteLength(s)}:${s}`);
    for (;;) {
      const m = await next();
      if (m.from === packet.to) return m;
    }
  };
  try {
    await next(); // greeting from root
    const root = await request({ to: "root", type: "getRoot" });
    if (!root.addonsActor) throw new Error(`no addonsActor in ${JSON.stringify(root)}`);
    const res = await request({ to: root.addonsActor, type: "installTemporaryAddon", addonPath, openDevTools: false });
    if (res.error) throw new Error(`installTemporaryAddon: ${res.error} ${res.message ?? ""}`);
    return res.addon;
  } finally {
    sock.destroy();
  }
}
