// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Sigil slot. The real sigils come from pr-sigil (work package D-02) as a
// finished SVG string; until then, or for entries without one, a
// placeholder tile with the empty 3×3 grid (and optional letters, the
// user's sigil_override of docs/09 §5) stands in (ADR 0445).

export type SigilSource =
  | { kind: "svg"; svg: string }
  | { kind: "placeholder"; tile: number; letters?: string };

/** docs/09 §5: 20 (compact list), 32 (popup row), 56 (detail), 96 (lock screen). */
export type SigilSize = "list" | "row" | "detail" | "hero";

interface SigilProps {
  source: SigilSource;
  size: SigilSize;
  /** Accessible name; sigils next to a written hostname are decorative. */
  label?: string;
}

const GRID = [22, 50, 78];

export function Sigil({ source, size, label }: SigilProps) {
  if (source.kind === "svg") {
    // An <img> with a data: URL never runs script and needs no innerHTML.
    const src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(source.svg)}`;
    return <img class={`pr-sigil pr-sigil--${size}`} src={src} alt={label ?? ""} />;
  }
  const tile = ((source.tile % 12) + 12) % 12;
  return (
    <span
      class={`pr-sigil pr-sigil--${size} pr-sigil--placeholder`}
      data-tile={String(tile)}
      role={label === undefined ? undefined : "img"}
      aria-label={label}
      aria-hidden={label === undefined ? "true" : undefined}
    >
      <svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">
        {source.letters === undefined
          ? GRID.flatMap((y) => GRID.map((x) => <circle key={`${String(x)}-${String(y)}`} cx={x} cy={y} r={4.5} />))
          : null}
      </svg>
      {source.letters === undefined ? null : <span class="pr-sigil__letters">{source.letters.slice(0, 2)}</span>}
    </span>
  );
}
