// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The logo (docs/09 §5) next to the wordmark, and the setup's progress
// (09 §6.5): the logo's grid points, joined stroke by stroke as the steps
// are done, until the whole logo stands on its brass tile.

import { CENTRE, DOTS, GRID, STROKES, STROKE_WIDTH, TILE_RADIUS } from "./logo-shape.mjs";

interface LogoProps {
  /** 0…1: the share of strokes drawn; 1 (default) is the finished logo. */
  progress?: number;
  /** Desaturated with a closed centre (the locked toolbar icon). */
  locked?: boolean;
  /** "sm" 20 px next to the wordmark, "lg" 56 px in the setup. */
  size?: "sm" | "lg";
  /** Accessible name; without one the logo is decoration. */
  label?: string;
}

export function Logo({ progress = 1, locked = false, size = "sm", label }: LogoProps) {
  const done = progress >= 1;
  const drawn = Math.round(Math.max(0, Math.min(1, progress)) * STROKES.length);
  const classes = ["pr-logo", `pr-logo--${size}`];
  if (done) classes.push("pr-logo--done");
  if (locked) classes.push("pr-logo--locked");
  return (
    <svg class={classes.join(" ")} viewBox="0 0 100 100" {...(label === undefined ? { "aria-hidden": "true" } : { role: "img", "aria-label": label })} focusable="false">
      <rect class="pr-logo__tile" width="100" height="100" rx={TILE_RADIUS} />
      {GRID.map((p) => (
        <circle key={`${String(p.x)}-${String(p.y)}`} class="pr-logo__point" cx={p.x} cy={p.y} r={STROKE_WIDTH / 2} />
      ))}
      <path class="pr-logo__strokes" d={STROKES.slice(0, drawn).join(" ")} stroke-width={STROKE_WIDTH} />
      {done ? DOTS.map((d) => <circle key={`${String(d.cx)}-${String(d.cy)}`} class="pr-logo__dot" cx={d.cx} cy={d.cy} r={d.r} />) : null}
      {locked ? <circle class="pr-logo__dot" cx={CENTRE.cx} cy={CENTRE.cy} r={CENTRE.r} /> : null}
    </svg>
  );
}
