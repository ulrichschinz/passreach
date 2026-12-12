// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Loads target/wasm-pkg-fake (built by `just wasm-fake`) and lists the fake
// vault.
// Only textContent and data: URLs are used; no HTML is parsed from values.

import init, { WasmClient } from "../../../target/wasm-pkg-fake/pr_wasm.js";

await init();
const client = WasmClient.fake("locked");
await client.unlockWithPassword(WasmClient.fakePassword());
const items = await client.vaultList({ view: "all", sort: "name" });

const list = document.getElementById("items");
for (const item of items) {
  const li = document.createElement("li");
  const img = document.createElement("img");
  img.alt = "";
  img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(client.sigil(item.sigil.kind, item.sigil.key, 24));
  const name = document.createElement("span");
  name.textContent = item.name;
  const sub = document.createElement("span");
  sub.className = "sub";
  sub.textContent = item.subtitle ?? item.host ?? item.template;
  li.append(img, name, sub);
  list.append(li);
}
const status = client.status();
document.getElementById("status").textContent =
  `${items.length} items, ${status.pendingWrites} pending, ${status.conflicts} with conflicts`;
document.body.dataset.ready = String(items.length);
