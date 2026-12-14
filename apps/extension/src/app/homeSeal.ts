// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The home seal arrives from the client as SVG text in Nacht colours
// (`homeSeal(size, true)`); the HomeSeal component draws strokes and marks
// itself, so it can unfold them and colour them from the theme tokens
// (ADR 0445). This reads the geometry and the tone of each part, the same
// way design/demo-sigils.mjs does for the pattern book. Nothing of the SVG
// is ever inserted as markup.

import { themes } from "../../../../design/dist/tokens";
import type { HomeSealShape } from "../ui";

type Tone = "brass" | "patina";

const night = themes.nacht;

function tone(colour: string): Tone | undefined {
  const c = colour.toUpperCase();
  return c === night.brass ? "brass" : c === night.patina ? "patina" : undefined;
}

/** Strokes and marks of a pr-sigil home seal SVG; undefined if it does not have that shape. */
export function homeSealShape(svg: string): HomeSealShape | undefined {
  const strokes: { d: string; tone: Tone }[] = [];
  let paths = 0;
  for (const m of svg.matchAll(/<path d="([^"]+)" fill="none" stroke="(#[0-9A-Fa-f]{6})"/g)) {
    const t = tone(m[2] ?? "");
    const d = m[1] ?? "";
    if (t === undefined || !/^[MLAQCZ0-9 .,-]+$/i.test(d)) return undefined;
    paths += 1;
    for (const part of d.split(/ (?=M)/)) strokes.push({ d: part.trim(), tone: t });
  }
  // Every path and circle must have been read, or the seal would be drawn in part.
  if (paths !== (svg.match(/<path\b/g) ?? []).length) return undefined;
  const marks: HomeSealShape["marks"][number][] = [];
  for (const m of svg.matchAll(/<circle cx="([\d.]+)" cy="([\d.]+)" r="([\d.]+)" fill="(#[0-9A-Fa-f]{6})"(?: stroke="(#[0-9A-Fa-f]{6})")?/g)) {
    const ring = m[5] !== undefined;
    const t = tone((ring ? m[5] : m[4]) ?? "");
    if (t === undefined) return undefined;
    marks.push({ cx: Number(m[1]), cy: Number(m[2]), r: Number(m[3]), tone: t, ring });
  }
  if (marks.length !== (svg.match(/<circle\b/g) ?? []).length || strokes.length === 0) return undefined;
  const width = Number(/stroke-width="([\d.]+)"/.exec(svg)?.[1] ?? "6");
  return { strokeWidth: Number.isFinite(width) ? width : 6, strokes, marks };
}
