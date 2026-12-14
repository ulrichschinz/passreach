// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Renders the toolbar and package icons (docs/09 §5) from the logo
// geometry (src/ui/logo-shape.mjs) and the design tokens into
// apps/extension/icons/{locked,unlocked}-{16,32,48,128}.png. Unlocked: the
// logo, brass tile with ink strokes. Locked: desaturated tile with a closed
// centre. The PNGs are committed (browsers need bitmaps for the toolbar);
// run this again when the logo or the tokens change:
//   node build/icons.mjs        (needs Playwright's Chromium: just ext-browsers)

/// <reference types="node" />

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { chromium } from "@playwright/test";
import { CENTRE, DOTS, STROKES, STROKE_WIDTH, TILE_RADIUS } from "../src/ui/logo-shape.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(here, "../icons");
/** @type {unknown} */
const parsed = JSON.parse(readFileSync(resolve(here, "../../../design/tokens.json"), "utf8"));
const tokens = /** @type {{ color?: { nacht?: Record<string, unknown> } }} */ (parsed);

/** @param {string} name */
function colour(name) {
  const night = tokens.color?.nacht ?? {};
  const entry = /** @type {{ value?: string } | string | undefined} */ (night[name]);
  const v = typeof entry === "string" ? entry : entry?.value;
  if (typeof v !== "string") throw new Error(`token color.nacht.${name} missing`);
  return v;
}

/** @param {boolean} locked */
export function iconSvg(locked) {
  const tile = locked ? colour("line.control") : colour("brass");
  const ink = colour("brass.on");
  const dots = [...DOTS, ...(locked ? [CENTRE] : [])].map((d) => `<circle cx="${String(d.cx)}" cy="${String(d.cy)}" r="${String(d.r)}" fill="${ink}"/>`).join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" rx="${String(TILE_RADIUS)}" fill="${tile}"/><path d="${STROKES.join(" ")}" fill="none" stroke="${ink}" stroke-width="${String(STROKE_WIDTH)}" stroke-linecap="round" stroke-linejoin="round"/>${dots}</svg>`;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  mkdirSync(out, { recursive: true });
  const browser = await chromium.launch();
  const page = await browser.newPage({ deviceScaleFactor: 1 });
  for (const locked of [false, true]) {
    for (const size of [16, 32, 48, 128]) {
      await page.setViewportSize({ width: size, height: size });
      await page.setContent(`<html><body style="margin:0;background:transparent">${iconSvg(locked).replace("<svg ", `<svg width="${String(size)}" height="${String(size)}" `)}</body></html>`);
      const file = join(out, `${locked ? "locked" : "unlocked"}-${String(size)}.png`);
      writeFileSync(file, await page.screenshot({ omitBackground: true, clip: { x: 0, y: 0, width: size, height: size } }));
    }
  }
  await browser.close();
  process.stdout.write(`icons: written to ${out}\n`);
}
