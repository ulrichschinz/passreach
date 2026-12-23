// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The transport of WasmClient.real() (fetch) against a server that never
// ends its answer. Needs no other server: `just wasm-real-endless`.

import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import assert from "node:assert/strict";

const pkg = resolve(process.argv[2] ?? "target/wasm-pkg-real");
const mod = await import(pathToFileURL(resolve(pkg, "pr_wasm.js")).href);
mod.initSync({ module: await readFile(resolve(pkg, "pr_wasm_bg.wasm")) });
const { WasmClient } = mod;
const PW = "correct horse battery staple";

// A server that never ends its answer is cut off at the length the request
// allows, whatever the status.
const FLOOD = 256 * 1024 * 1024;
for (const status of [200, 500]) {
  let taken = 0;
  let closed;
  const over = new Promise((ok) => (closed = ok));
  const endless = createServer((_, res) => {
    const part = Buffer.alloc(64 * 1024);
    res.on("close", closed);
    res.writeHead(status);
    const more = () => {
      while (taken < FLOOD && !res.destroyed) {
        taken += part.length;
        if (!res.write(part)) return void res.once("drain", more);
      }
      res.end();
    };
    more();
  });
  await new Promise((ok) => endless.listen(0, "127.0.0.1", ok));
  const at = `http://127.0.0.1:${endless.address().port}`;
  const c = WasmClient.real();
  await assert.rejects(c.createAccount(WasmClient.inviteLink(at, "00".repeat(32), "00".repeat(32)), PW, { name: "node-c", platform: "cli" }));
  await over;
  assert.ok(taken < FLOOD / 4, `the client took ${taken} bytes`);
  endless.close();
}
console.log("real-endless ok: an endless answer is cut off");
