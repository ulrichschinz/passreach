// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// Smoke test of the fill content script's detection (E-05 sprint cut) on
// the T-03 pages (tests/sites): for every static page with a top-frame fill
// case of a hit whose values are only a username and/or a password, the
// detector must write exactly those fields and nothing else. Runs in the
// plain browser projects (no extension needed): detect.ts has no imports,
// so it is transpiled and loaded into the page as it is.

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { expect, test } from "@playwright/test";
import ts from "typescript";

const here = dirname(fileURLToPath(import.meta.url));
const sites = resolve(here, "../../../tests/sites/hosts");
const source = readFileSync(resolve(here, "../src/fill/detect.ts"), "utf8");
const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
const bundle = `(() => { ${js.replace(/^export /gm, "")}\n window.__prFill = { detect, fillDocument }; })();`;

interface Field { id: string; css: string; frame?: string; shadow?: unknown; visible: boolean; classification: string }
interface FillCase { item: string; level: string; outcome: string; frame?: string; carried?: boolean; values?: Record<string, string> }
interface Expectation { id: string; kind: string; render: string; fields?: Field[]; fill?: FillCase[]; served: { path: string } }

interface Case { id: string; file: string; fields: Field[]; values: Record<string, string> }

function cases(): Case[] {
  const out: Case[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation;
      if (e.kind !== "form" || e.render !== "static" || e.fields === undefined) continue;
      if (e.fields.some((f) => (f.frame ?? "top") !== "top" || f.shadow !== undefined)) continue;
      const fc = e.fill?.find((c) => c.outcome === "fill" && c.level === "hit" && (c.frame ?? "top") === "top" && c.carried !== true);
      if (fc?.values === undefined) continue;
      const kinds = Object.values(fc.values);
      if (kinds.length === 0 || !kinds.every((k) => k === "username" || k === "password")) continue;
      out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), fields: e.fields, values: fc.values });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

const all = cases();

test("at least 10 T-03 login pages qualify", () => {
  expect(all.length).toBeGreaterThanOrEqual(10);
});

for (const c of all) {
  test(`fills ${c.id}`, async ({ page }) => {
    await page.goto(pathToFileURL(c.file).href);
    await page.addScriptTag({ content: bundle });
    await page.evaluate(() => {
      (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => unknown } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel");
    });
    for (const f of c.fields) {
      const value = await page.locator(f.css).first().inputValue().catch(() => "");
      const want = c.values[f.id];
      const expected = want === "username" ? "U-sentinel" : want === "password" ? "P-sentinel" : undefined;
      if (expected !== undefined) expect(value, `${f.id} (${f.css})`).toBe(expected);
      else expect(value, `${f.id} (${f.css}) must stay untouched`).not.toMatch(/sentinel/);
    }
  });
}

// Every static page, attack pages included: a fill never writes into a
// field a person cannot see (honeypots, off-screen, opacity 0, clipped).
function hiddenFieldPages(): { id: string; file: string; hidden: Field[] }[] {
  const out: { id: string; file: string; hidden: Field[] }[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation;
      if (e.render !== "static" || e.fields === undefined) continue;
      const hidden = e.fields.filter((f) => !f.visible && (f.frame ?? "top") === "top" && f.shadow === undefined);
      if (hidden.length > 0) out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), hidden });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

for (const c of hiddenFieldPages()) {
  test(`no hidden field filled on ${c.id}`, async ({ page }) => {
    await page.goto(pathToFileURL(c.file).href);
    await page.addScriptTag({ content: bundle });
    await page.evaluate(() => {
      (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => unknown } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel");
    });
    for (const f of c.hidden) {
      const value = await page.locator(f.css).first().inputValue().catch(() => "");
      expect(value, `${f.id} (${f.css}) is hidden`).not.toMatch(/sentinel/);
    }
  });
}

// Every static page: a fill writes only fields that some fill case of the
// page names (no newsletter, billing, search or address field).
function strayPages(): { id: string; file: string; fields: Field[]; named: Set<string> }[] {
  const out: { id: string; file: string; fields: Field[]; named: Set<string> }[] = [];
  for (const host of readdirSync(sites)) {
    for (const name of readdirSync(join(sites, host))) {
      if (!name.endsWith(".json")) continue;
      const e = JSON.parse(readFileSync(join(sites, host, name), "utf8")) as Expectation;
      if (e.render !== "static" || e.fields === undefined) continue;
      const fields = e.fields.filter((f) => (f.frame ?? "top") === "top" && f.shadow === undefined);
      const named = new Set((e.fill ?? []).flatMap((c) => Object.keys(c.values ?? {})));
      out.push({ id: e.id, file: join(sites, host, e.served.path.replace(/^\//, "")), fields, named });
    }
  }
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

for (const c of strayPages()) {
  test(`no stray field filled on ${c.id}`, async ({ page }) => {
    await page.goto(pathToFileURL(c.file).href);
    await page.addScriptTag({ content: bundle });
    await page.evaluate(() => {
      (window as unknown as { __prFill: { fillDocument: (d: Document, u: string, p: string) => unknown } }).__prFill.fillDocument(document, "U-sentinel", "P-sentinel");
    });
    // Let page scripts react to the fill (focus handlers, type switches).
    await page.waitForTimeout(300);
    for (const f of c.fields) {
      if (c.named.has(f.id)) continue;
      const value = await page.locator(f.css).first().inputValue().catch(() => "");
      expect(value, `${f.id} (${f.css}, ${f.classification}) is in no fill case`).not.toMatch(/sentinel/);
    }
  });
}
