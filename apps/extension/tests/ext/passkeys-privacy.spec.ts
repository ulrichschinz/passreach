// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// What a page may learn from its own WebAuthn calls (ADR 0718), in both
// browsers: without a click or key press nothing, whatever the vault holds.
// Needs the build with PR_DEV_HOSTS=1 (host permission for the test site).

import { devHosts, send } from "./driver";
import { expect, test } from "./fixture";
import { openTab, serve } from "./sites";

const HOST = "passkey-privacy.test";
test.use({ extSites: HOST });

/** The page asks by itself after `wait` ms and writes down what the bridge answers within a second. */
const PAGE = `<!doctype html><title>waiting</title><input id="out"><script>
const out = document.getElementById("out");
const answers = [];
document.addEventListener("passreach-webauthn-response", (e) => { const m = JSON.parse(e.detail); if (m.outcome) answers.push(m.outcome.use); });
addEventListener("load", () => {
  out.value = navigator.credentials.get.toString().includes("[native code]") ? "no bridge" : "";
  const ac = new AbortController();
  navigator.credentials.get({ publicKey: { challenge: new Uint8Array([1, 2, 3]) }, signal: ac.signal }).catch(() => undefined);
  setTimeout(() => { ac.abort(); out.value += "done:" + answers.join(","); }, 1000);
});
</script>`;

test.skip(({ extBrowser }) => !devHosts(extBrowser), "build with PR_DEV_HOSTS=1 only");
test("a page learns nothing about stored passkeys or the lock without a click", async ({ driver: d }) => {
  const sites = await serve({ [HOST]: { body: PAGE } });
  try {
    await d.open("vault.html");
    await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
    const probe = async () => {
      const tab = await openTab(d, `${sites.origin(HOST)}/`);
      return d.evaluate(async (tab) => {
        const g = globalThis as unknown as { browser?: unknown; chrome?: unknown };
        const api = (g.browser ?? g.chrome) as { tabs: { remove(id: number): Promise<void>; query(q: unknown): Promise<{ url?: string }[]> }; scripting: { executeScript(p: unknown): Promise<{ result?: string }[]> } };
        for (let i = 0; i < 100; i++) {
          const [r] = await api.scripting.executeScript({ target: { tabId: tab }, func: () => (document.getElementById("out") as HTMLInputElement).value });
          if (r?.result?.includes("done:") === true) {
            const dialogs = (await api.tabs.query({})).filter((t) => t.url?.includes("/passkey.html") === true).length;
            await api.tabs.remove(tab);
            return { answer: r.result, dialogs };
          }
          await new Promise((ok) => setTimeout(ok, 100));
        }
        throw new Error("the page did not finish");
      }, tab);
    };
    const silent = { answer: "done:browser", dialogs: 0 };
    // The background registers the bridge at start; give it a moment.
    await expect.poll(probe, { timeout: 20000 }).toEqual(silent);
    // Locked: the bridge would otherwise wait for the unlock dialog.
    await send(d, "lock.lock", {});
    expect(await probe()).toEqual(silent);
  } finally {
    sites.close();
  }
});
