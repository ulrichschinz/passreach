// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Demo data for the pattern book. The sigil SVGs here are hand-made
// examples in the grammar of docs/09 §5 (3×3 grid, mirrored, round strokes
// of 9 %), NOT computed by pr-sigil; work package D-02 supplies the real
// ones through the same `{ kind: "svg" }` interface (ADR 0445). Colours come
// from the generated tokens, never from literals.

import { sigilStrokes, sigilTiles, themes } from "../../../../design/dist/tokens";
import type { SigilSource } from "../ui";

const P = [22, 50, 78];
/** Grid point n (0–8, row-major) as "x,y". */
const pt = (n: number): [number, number] => [P[n % 3] ?? 50, P[Math.floor(n / 3)] ?? 50];
/** Mirror across the middle column. */
const mirror = (n: number) => n - (n % 3) + (2 - (n % 3));

interface Demo {
  tile: number;
  /** Edges on the left half and middle column, as pairs of grid points. */
  edges: readonly (readonly [number, number])[];
  dots?: "ends" | "ring" | "none";
}

function svgFor(fill: string, stroke: string, demo: Demo): string {
  const all = new Set<string>();
  const segs: [number, number][] = [];
  for (const [a, b] of demo.edges) {
    for (const [x, y] of [
      [a, b],
      [mirror(a), mirror(b)],
    ] as const) {
      const key = [x, y].sort().join("-");
      if (!all.has(key)) {
        all.add(key);
        segs.push([x, y]);
      }
    }
  }
  const lines = segs
    .map(([a, b]) => {
      const [x1, y1] = pt(a);
      const [x2, y2] = pt(b);
      return `<line x1="${String(x1)}" y1="${String(y1)}" x2="${String(x2)}" y2="${String(y2)}"/>`;
    })
    .join("");
  let dots = "";
  if (demo.dots === "ends") {
    const ends = new Set(segs.flat());
    dots = [...ends].map((n) => `<circle cx="${String(pt(n)[0])}" cy="${String(pt(n)[1])}" r="7" fill="${stroke}" stroke="none"/>`).join("");
  } else if (demo.dots === "ring") {
    dots = `<circle cx="50" cy="50" r="13" fill="none"/>`;
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">` +
    `<rect width="100" height="100" rx="28" fill="${fill}"/>` +
    `<g fill="none" stroke="${stroke}" stroke-width="9" stroke-linecap="round" stroke-linejoin="round">${lines}${dots}</g></svg>`
  );
}

export function demoSigil(demo: Demo): SigilSource {
  const t = ((demo.tile % 12) + 12) % 12;
  return { kind: "svg", svg: svgFor(sigilTiles[t] ?? sigilTiles[0], sigilStrokes[t] ?? sigilStrokes[0], demo) };
}

/** The logo: sigil of "passreach" on a brass tile with ink stroke (docs/09 §5). */
export const brandSigil: SigilSource = {
  kind: "svg",
  svg: svgFor(themes.nacht.brass, themes.nacht["brass.on"], {
    tile: 0,
    edges: [
      [0, 1],
      [1, 4],
      [3, 4],
      [4, 7],
      [6, 4],
    ],
    dots: "ring",
  }),
};

export const sigils = {
  example: demoSigil({ tile: 3, edges: [[0, 1], [0, 3], [3, 4], [4, 7]], dots: "ends" }),
  shop: demoSigil({ tile: 6, edges: [[3, 4], [1, 4], [6, 7], [0, 4]] }),
  library: demoSigil({ tile: 1, edges: [[0, 1], [1, 4], [4, 7], [6, 7], [0, 3]], dots: "ring" }),
  garden: demoSigil({ tile: 9, edges: [[0, 4], [4, 7], [3, 6]] }),
  bank: demoSigil({ tile: 10, edges: [[0, 1], [3, 4], [6, 7], [1, 4]], dots: "ends" }),
  mail: demoSigil({ tile: 4, edges: [[0, 4], [4, 1], [6, 7]] }),
  forge: demoSigil({ tile: 0, edges: [[1, 4], [3, 4], [3, 6], [6, 7]], dots: "ends" }),
};

export const commands = ["generieren", "sperren", "neu login", "sync", "gerät hinzufügen"] as const;

export const demoPassword = "vK7#q2Lm-9wR$4tz";
export const demoCodes = ["482913", "107356", "559204", "731068"] as const;
