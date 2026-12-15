// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Generates design/dist from design/tokens.json (docs/09 §2–§4, ADR 0440):
//   dist/tokens.css     CSS custom properties, both themes: system default via
//                       prefers-color-scheme, manual override with
//                       data-theme="nacht" | "papier" on any element, reduced
//                       motion via the media query or data-motion="reduce".
//   dist/tokens.ts      typed constants for TypeScript (pattern book, sigil
//                       stand-in); no styling code reads hex values from it.
//   dist/terminal.json  colour map for the CLI: truecolour, nearest xterm-256
//                       index, semantic ANSI-16 index, per theme.
// It also checks every contrast pair listed in tokens.json and fails below
// 4.5:1 (text) or 3:1 (control borders, graphics, sigil strokes).
//
// Usage: node design/build.mjs           write dist/
//        node design/build.mjs --check   fail if dist/ is not up to date
// No dependencies: Node's standard library only.

import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const tokens = JSON.parse(readFileSync(join(here, "tokens.json"), "utf8"));
const check = process.argv.includes("--check");
const errors = [];

// --- Colour maths -------------------------------------------------------------

const HEX = /^#[0-9A-F]{6}$/;

function rgb(hex) {
  if (!HEX.test(hex)) throw new Error(`not an upper-case #RRGGBB colour: ${hex}`);
  return [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
}

function linear(c) {
  const s = c / 255;
  return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

function luminance(hex) {
  const [r, g, b] = rgb(hex).map(linear);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrast(a, b) {
  const [l1, l2] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (l1 + 0.05) / (l2 + 0.05);
}

function lab([r, g, b]) {
  const [lr, lg, lb] = [r, g, b].map(linear);
  const x = (lr * 0.4124 + lg * 0.3576 + lb * 0.1805) / 0.95047;
  const y = lr * 0.2126 + lg * 0.7152 + lb * 0.0722;
  const z = (lr * 0.0193 + lg * 0.1192 + lb * 0.9505) / 1.08883;
  const f = (t) => (t > 216 / 24389 ? Math.cbrt(t) : (24389 / 27 * t + 16) / 116);
  return [116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z))];
}

// xterm-256 colours 16–255 (0–15 are defined by the terminal theme).
const xterm = [];
const levels = [0, 95, 135, 175, 215, 255];
for (let i = 0; i < 216; i++) {
  xterm.push({ index: 16 + i, rgb: [levels[Math.floor(i / 36)], levels[Math.floor(i / 6) % 6], levels[i % 6]] });
}
for (let i = 0; i < 24; i++) {
  const v = 8 + 10 * i;
  xterm.push({ index: 232 + i, rgb: [v, v, v] });
}

function nearest256(hex) {
  const target = lab(rgb(hex));
  let best = xterm[0];
  let bestD = Infinity;
  for (const c of xterm) {
    const l = lab(c.rgb);
    const d = (l[0] - target[0]) ** 2 + (l[1] - target[1]) ** 2 + (l[2] - target[2]) ** 2;
    if (d < bestD) {
      bestD = d;
      best = c;
    }
  }
  return best.index;
}

// --- Validation ------------------------------------------------------------------

const themes = Object.fromEntries(
  Object.entries(tokens.color).map(([name, t]) => [
    name,
    Object.fromEntries(Object.entries(t).filter(([k]) => !k.startsWith("$"))),
  ]),
);
const themeNames = Object.keys(themes);
const colourKeys = Object.keys(themes[themeNames[0]]);
for (const name of themeNames) {
  const keys = Object.keys(themes[name]);
  if (keys.join() !== colourKeys.join()) errors.push(`theme ${name} does not have the same tokens in the same order`);
  for (const [k, v] of Object.entries(themes[name])) {
    if (k === "scrim") continue;
    try {
      rgb(v);
    } catch (e) {
      errors.push(`${name}.${k}: ${e.message}`);
    }
  }
}

const measured = {};
for (const name of themeNames) {
  measured[name] = [];
  for (const [kind, min] of [
    ["text", 4.5],
    ["graphic", 3],
  ]) {
    for (const [fg, bg] of tokens.contrast[kind]) {
      const ratio = contrast(themes[name][fg], themes[name][bg]);
      measured[name].push({ fg, bg, kind, ratio: Math.round(ratio * 100) / 100 });
      if (ratio < min) errors.push(`${name}: ${fg} on ${bg} is ${ratio.toFixed(2)}:1, needs ${min}:1`);
    }
  }
}

const tiles = tokens.sigil.tiles;
if (tiles.length !== 12) errors.push(`sigil.tiles must have 12 colours, has ${tiles.length}`);
const strokes = tiles.map((t) =>
  tokens.sigil.lightStrokeOn.includes(t) ? tokens.sigil.stroke.light : tokens.sigil.stroke.default,
);
tiles.forEach((t, i) => {
  const ratio = contrast(strokes[i], t);
  if (ratio < tokens.sigil.minContrast) errors.push(`sigil tile ${t}: stroke contrast ${ratio.toFixed(2)}:1`);
});

for (const [k, v] of Object.entries(tokens.space)) {
  if (!k.startsWith("$") && v % 4 !== 0) errors.push(`space.${k} = ${v} is not on the 4 px grid`);
}

// --- CSS --------------------------------------------------------------------------

const cssName = (k) => k.replace(/\./g, "-");
const rem = (px) => `${+(px / 16).toFixed(4)}rem`;
const px = (v) => (typeof v === "number" ? `${v}px` : v);
const plain = (obj) => Object.entries(obj).filter(([k]) => !k.startsWith("$"));

function colourBlock(name) {
  const t = themes[name];
  const lines = [`  color-scheme: ${name === "papier" ? "light" : "dark"};`];
  for (const [k, v] of Object.entries(t)) lines.push(`  --pr-${cssName(k)}: ${v};`);
  return lines.join("\n");
}

const base = [];
base.push(`  --pr-font-ui: ${tokens.font.family.ui};`);
base.push(`  --pr-font-mono: ${tokens.font.family.mono};`);
base.push(`  --pr-font-display: ${tokens.font.family.display};`);
for (const [k, v] of plain(tokens.font.size)) base.push(`  --pr-font-size-${k}: ${rem(v)};`);
for (const [k, v] of plain(tokens.font.lineHeight)) base.push(`  --pr-line-height-${k}: ${v};`);
for (const [k, v] of plain(tokens.font.weight)) base.push(`  --pr-font-weight-${k}: ${v};`);
base.push(`  --pr-display-soft: ${tokens.font.display.soft};`);
base.push(`  --pr-display-weight: ${tokens.font.display.weight};`);
for (const [k, v] of plain(tokens.space)) base.push(`  --pr-space-${k}: ${px(v)};`);
for (const [k, v] of plain(tokens.radius)) base.push(`  --pr-radius-${k}: ${px(v)};`);
for (const [k, v] of plain(tokens.line)) base.push(`  --pr-line-${k}: ${px(v)};`);
base.push(`  --pr-shadow-float: ${tokens.shadow.float};`);
base.push(`  --pr-focus-width: ${px(tokens.focus.width)};`);
base.push(`  --pr-focus-offset: ${px(tokens.focus.offset)};`);
base.push(`  --pr-focus-color: var(--pr-${cssName(tokens.focus.color)});`);
for (const [k, v] of plain(tokens.size)) base.push(`  --pr-size-${k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())}: ${px(v)};`);
for (const [k, v] of plain(tokens.measure)) base.push(`  --pr-measure-${k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())}: ${rem(v)};`);
for (const [k, v] of plain(tokens.sigil.sizes)) base.push(`  --pr-sigil-size-${k}: ${px(v)};`);
base.push(`  --pr-sigil-radius: ${tokens.sigil.radius};`);
tiles.forEach((t, i) => {
  base.push(`  --pr-sigil-tile-${i}: ${t};`);
  base.push(`  --pr-sigil-stroke-${i}: ${strokes[i]};`);
});
const motion = plain(tokens.motion).filter(([k]) => k !== "curve");
for (const [k, v] of motion) base.push(`  --pr-motion-${k}: ${v}ms;`);
base.push(`  --pr-motion-curve: ${tokens.motion.curve};`);
// Holding times are not motion: a slip or a confirmation must stay readable,
// and the guard of a confirmation is a safety rule, not an animation.
const holds = new Set(["toast", "hint", "feedback", "guard"]);
const reduced = motion.filter(([k]) => !holds.has(k)).map(([k]) => `  --pr-motion-${k}: 0ms;`).join("\n");

// REUSE-IgnoreStart
const header = (comment) =>
  `${comment} SPDX-FileCopyrightText: PassReach contributors\n${comment} SPDX-License-Identifier: MPL-2.0\n`;

const css = `/*
 * SPDX-FileCopyrightText: PassReach contributors
 * SPDX-License-Identifier: MPL-2.0
 *
 * Generated by design/build.mjs from design/tokens.json; do not edit.
 * Theme: follows the system unless an element carries data-theme="nacht"
 * or data-theme="papier". Motion: every duration except the holding
 * times (toast, hint, feedback, guard) is 0 under prefers-reduced-motion or
 * below data-motion="reduce".
 */

:root {
${base.join("\n")}
}

:root,
[data-theme="nacht"] {
${colourBlock("nacht")}
}

@media (prefers-color-scheme: light) {
  :root:not([data-theme="nacht"]) {
${colourBlock("papier").replace(/^/gm, "  ")}
  }
}

[data-theme="papier"] {
${colourBlock("papier")}
}

@media (prefers-reduced-motion: reduce) {
  :root {
${reduced.replace(/^/gm, "  ")}
  }
}

[data-motion="reduce"] {
${reduced}
}
`;

// REUSE-IgnoreEnd

// --- TypeScript -------------------------------------------------------------------

const ts = `${header("//")}
// Generated by design/build.mjs from design/tokens.json; do not edit.

export const themes = ${JSON.stringify(themes, null, 2)} as const;

export type ThemeName = keyof typeof themes;
export type ColourToken = keyof (typeof themes)["nacht"];

/** Contrast ratios the generator measured (WCAG 2.x), per theme. */
export const contrastPairs = ${JSON.stringify(measured, null, 2)} as const;

export const sigilTiles = ${JSON.stringify(tiles)} as const;
export const sigilStrokes = ${JSON.stringify(strokes)} as const;

export const fontSizes = ${JSON.stringify(Object.fromEntries(plain(tokens.font.size)))} as const;
export const space = ${JSON.stringify(Object.fromEntries(plain(tokens.space)))} as const;
export const radius = ${JSON.stringify(Object.fromEntries(plain(tokens.radius)))} as const;
/** The printed Emergency Kit sheet. */
export const print = ${JSON.stringify(Object.fromEntries(plain(tokens.print)))} as const;
export const line = ${JSON.stringify(Object.fromEntries(plain(tokens.line)))} as const;
export const motion = ${JSON.stringify(Object.fromEntries(plain(tokens.motion)))} as const;
/** Waits and polls in ms that are not motion (never zeroed under reduced motion); security limits are not tokens. */
export const timer = ${JSON.stringify(Object.fromEntries(plain(tokens.timer)))} as const;
`;

// --- Terminal ---------------------------------------------------------------------

const terminal = { $generated: "design/build.mjs from design/tokens.json; do not edit", themes: {}, sigil: [] };
for (const name of themeNames) {
  terminal.themes[name] = {};
  for (const [k, v] of Object.entries(themes[name])) {
    if (k.startsWith("bg.") || k === "scrim") continue;
    terminal.themes[name][k] = {
      hex: v,
      rgb: rgb(v),
      ansi256: nearest256(v),
      ansi16: tokens.terminal.ansi16[name][k] ?? null,
    };
  }
  terminal.themes[name]["bg.canvas"] = { hex: themes[name]["bg.canvas"], rgb: rgb(themes[name]["bg.canvas"]), ansi256: nearest256(themes[name]["bg.canvas"]), ansi16: null };
}
terminal.sigil = tiles.map((t, i) => ({ tile: t, rgb: rgb(t), ansi256: nearest256(t), stroke: strokes[i] }));
for (const name of themeNames) {
  for (const [k, v] of Object.entries(terminal.themes[name])) {
    if (v.ansi16 === null && k !== "bg.canvas") errors.push(`terminal.ansi16.${name} lacks ${k}`);
  }
}
const terminalJson = JSON.stringify(terminal, null, 2) + "\n";

// --- Output -----------------------------------------------------------------------

if (errors.length > 0) {
  for (const e of errors) console.error(`design: ${e}`);
  process.exit(1);
}

const dist = join(here, "dist");
const outputs = { "tokens.css": css, "tokens.ts": ts, "terminal.json": terminalJson };
let stale = 0;
for (const [file, content] of Object.entries(outputs)) {
  const path = join(dist, file);
  if (check) {
    if (!existsSync(path) || readFileSync(path, "utf8") !== content) {
      console.error(`design: dist/${file} is out of date; run 'just design'`);
      stale += 1;
    }
  } else {
    mkdirSync(dist, { recursive: true });
    writeFileSync(path, content);
  }
}
if (stale > 0) process.exit(1);

const count =
  themeNames.reduce((n, t) => n + Object.keys(themes[t]).length, 0) +
  tiles.length * 2 +
  base.length -
  tiles.length * 2;
const minText = Math.min(...themeNames.flatMap((t) => measured[t].filter((m) => m.kind === "text").map((m) => m.ratio)));
const minGraphic = Math.min(...themeNames.flatMap((t) => measured[t].filter((m) => m.kind === "graphic").map((m) => m.ratio)));
console.log(
  `design: ${count} tokens (${themeNames.length} themes × ${colourKeys.length} colours, ${tiles.length} sigil tiles + strokes, ${base.length - tiles.length * 2} others); ` +
    `lowest text contrast ${minText}:1, lowest graphic contrast ${minGraphic}:1; ${check ? "dist/ is up to date" : "dist/ written"}.`,
);
