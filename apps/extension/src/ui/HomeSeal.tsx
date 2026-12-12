// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The Heimsiegel (docs/09 §5): a 5×5 pattern in brass and patina on
// bg.surface with a soft radial glow, drawn from pr-sigil's HomeSeal
// strokes and marks. "Entfalten" (§4): the strokes draw themselves in over
// 320 ms; folding runs the same motion backwards. Colours come from the
// theme tokens, so one shape serves Nacht and Papier. Under reduced motion
// the durations are 0 and the seal simply is drawn or folded.

import { useEffect, useId, useState } from "preact/hooks";
import type { SigilSize } from "./Sigil";

export interface HomeSealShape {
  strokeWidth: number;
  strokes: readonly { d: string; tone: "brass" | "patina" }[];
  marks: readonly { cx: number; cy: number; r: number; tone: "brass" | "patina"; ring: boolean }[];
}

interface HomeSealProps {
  shape: HomeSealShape;
  size: SigilSize;
  /** true: strokes drawn (unfolded); false: folded away. */
  drawn: boolean;
  /** Draw in from folded when first shown. */
  unfoldOnMount?: boolean;
  label?: string;
}

export function HomeSeal({ shape, size, drawn, unfoldOnMount = false, label }: HomeSealProps) {
  const glow = useId();
  const [shown, setShown] = useState(unfoldOnMount ? false : drawn);
  useEffect(() => {
    // Two frames: the folded state must be painted before the transition.
    let inner = 0;
    const outer = requestAnimationFrame(() => {
      inner = requestAnimationFrame(() => {
        setShown(drawn);
      });
    });
    return () => {
      cancelAnimationFrame(outer);
      cancelAnimationFrame(inner);
    };
  }, [drawn]);
  const n = Math.max(1, shape.strokes.length);
  return (
    <span
      class={`pr-sigil pr-sigil--${size} pr-seal`}
      data-drawn={shown ? "true" : "false"}
      role={label === undefined ? undefined : "img"}
      aria-label={label}
      aria-hidden={label === undefined ? "true" : undefined}
    >
      <svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">
        <defs>
          <radialGradient id={glow} cx="50%" cy="50%" r="50%">
            <stop offset="0" class="pr-seal__glow-in" />
            <stop offset="1" class="pr-seal__glow-out" />
          </radialGradient>
        </defs>
        <rect class="pr-seal__tile" width="100" height="100" />
        <rect width="100" height="100" fill={`url(#${glow})`} />
        <g class="pr-seal__strokes" style={{ strokeWidth: String(shape.strokeWidth) }}>
          {shape.strokes.map((s, i) => (
            <path
              key={i}
              d={s.d}
              pathLength={1}
              class={`pr-seal__stroke pr-seal__stroke--${s.tone}`}
              style={{ "--pr-seal-i": String(i / n) }}
            />
          ))}
        </g>
        {shape.marks.map((m, i) => (
          <circle
            key={i}
            cx={m.cx}
            cy={m.cy}
            r={m.r}
            class={`pr-seal__mark pr-seal__mark--${m.tone}${m.ring ? " pr-seal__mark--ring" : ""}`}
            style={{ strokeWidth: String(shape.strokeWidth) }}
          />
        ))}
      </svg>
    </span>
  );
}
