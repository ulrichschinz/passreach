// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The PassReach logo (docs/09 §5): the sigil of kind `brand`, key
// `passreach`, from pr-sigil, as geometry only (viewBox 0 0 100 100). The
// colours come from the tokens where it is drawn: a brass tile with ink
// strokes, or desaturated with a closed centre while locked. A unit test
// renders the sigil with the WASM client and checks that this copy is
// still the same (tests/unit/logo.spec.ts). Plain JavaScript, so that
// build/icons.mjs (Node) and the pages (TypeScript) share one copy.

/** Corner radius of the tile (28 % of the edge). */
export const TILE_RADIUS = 28;
/** Stroke width (9 % of the edge). */
export const STROKE_WIDTH = 9;
/** The nine grid points (22 % margin). */
export const GRID = [22, 50, 78].flatMap((y) => [22, 50, 78].map((x) => ({ x, y })));
/** The strokes, in the order pr-sigil draws them. */
export const STROKES = [
  "M22 22L50 22",
  "M78 22L50 22",
  "M22 50L50 50",
  "M78 50L50 50",
  "M22 78L50 78",
  "M78 78L50 78",
  "M50 22L50 50",
  "M22 50L50 22",
  "M78 50L50 22",
];
/** The filled dots at line ends. */
export const DOTS = [
  { cx: 22, cy: 22, r: 8 },
  { cx: 78, cy: 22, r: 8 },
  { cx: 22, cy: 78, r: 8 },
  { cx: 78, cy: 78, r: 8 },
];
/** The centre that is closed while locked (09 §5). */
export const CENTRE = { cx: 50, cy: 50, r: 8 };
