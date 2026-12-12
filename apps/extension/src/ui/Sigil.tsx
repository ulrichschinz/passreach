// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Sigil slot. Sigils come from pr-sigil (work package D-02) as a finished
// SVG string (`Sigil::to_svg`, `SigilOverride::to_svg`). Where none exists
// yet (an entry still loading, a page without a registrable domain) an
// engraved empty grid stands in: no colour, no dots, nothing that could be
// read as a sigil (ADR 0445).

export type SigilSource = { kind: "svg"; svg: string } | { kind: "empty" };

/** docs/09 §5: 20 (compact list), 32 (popup row), 56 (detail), 96 (lock screen). */
export type SigilSize = "list" | "row" | "detail" | "hero";

interface SigilProps {
  source: SigilSource;
  size: SigilSize;
  /** Accessible name; sigils next to a written hostname are decorative. */
  label?: string;
}

const LINES = [22, 50, 78];

export function Sigil({ source, size, label }: SigilProps) {
  if (source.kind === "svg") {
    // An <img> with a data: URL never runs script and needs no innerHTML.
    const src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(source.svg)}`;
    return <img class={`pr-sigil pr-sigil--${size}`} src={src} alt={label ?? ""} />;
  }
  return (
    <span
      class={`pr-sigil pr-sigil--${size} pr-sigil--empty`}
      role={label === undefined ? undefined : "img"}
      aria-label={label}
      aria-hidden={label === undefined ? "true" : undefined}
    >
      <svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">
        {LINES.map((p) => (
          <g key={p}>
            <line x1={p} y1={14} x2={p} y2={86} />
            <line x1={14} y1={p} x2={86} y2={p} />
          </g>
        ))}
      </svg>
    </span>
  );
}
