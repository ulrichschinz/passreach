// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// The printed sheet of the emergency kit (src/vault/kit.ts) in a real
// window: it says so if the server has not confirmed the kit (ADR 0836).
// The text file is checked in unit/kit.spec.ts.

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import { build } from "vite";

const EXT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const KIT = { accountId: "ACCOUNTID", serverUrls: ["https://a.example"], serverFingerprint: ["FPRINT"], genesisHash: "GENESIS", secretKey: "ABCD-EFGH", link: "passreach:kit?u=x", createdAt: 0 };

test("the printed sheet says whether the server has confirmed the kit", async ({ page }) => {
  const out = await build({ root: EXT, configFile: false, logLevel: "error", publicDir: false, build: { write: false, target: "es2022", lib: { entry: "src/vault/kit.ts", formats: ["iife"], name: "passreachKit", fileName: () => "x.js" } } });
  const chunk = (Array.isArray(out) ? out[0] : out) as { output: { code?: string }[] };
  await page.route("**/*", (r) => r.fulfill({ contentType: "text/html", body: "<!doctype html><title>t</title>" }));
  await page.goto("https://kit.test/");
  await page.addScriptTag({ content: chunk.output[0]?.code ?? "" });
  for (const checked of [undefined, true, false]) {
    const [sheet] = await Promise.all([
      page.waitForEvent("popup"),
      page.evaluate((kit) => {
        const open = window.open.bind(window);
        window.open = (...args) => {
          const w = open(...args);
          if (w !== null) w.print = () => undefined; // no dialog
          window.open = open;
          return w;
        };
        (window as unknown as { passreachKit: { printKit(kit: unknown, t: (id: string) => string): boolean } }).passreachKit.printKit(kit, (id) => `<${id}>`);
      }, checked === undefined ? KIT : { ...KIT, checked }),
    ]);
    await expect(sheet.locator("dd").nth(3)).toHaveText("ABCD-EFGH");
    await expect(sheet.locator(".warn")).toHaveText(checked === false ? "<kit-page-warning> <kit-unchecked>" : "<kit-page-warning>");
    await sheet.close();
  }
});
