// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { ComponentChildren } from "preact";
import { Icon } from "./Icon";
import { useT } from "./strings";

interface Related {
  /** Hostname of the current page. */
  page: string;
  /** Hostname the entry was saved for. */
  entry: string;
}

interface EntryRowProps {
  id: string;
  /** A Sigil, or an Icon for command rows. */
  leading: ComponentChildren;
  title: string;
  detail?: string;
  selected?: boolean;
  /** Shown on the right of the selected row, usually a KeyHint. */
  hint?: ComponentChildren;
  /**
   * "Verwandte Seiten" / "Kein Bezug" (docs/09 §5): both hostnames in full,
   * the differing part marked, with a warning symbol. No sigil comparison.
   */
  related?: Related;
  /** Part of the brass thread from the page sigil to real matches. */
  linked?: "middle" | "end";
  onPointerSelect?: () => void;
  onActivate?: () => void;
}

/** Splits a hostname into the labels that differ from `other` and the common suffix. */
export function splitHost(host: string, other: string): [string, string] {
  const a = host.split(".");
  const b = other.split(".");
  let common = 0;
  while (common < a.length && common < b.length && a[a.length - 1 - common] === b[b.length - 1 - common]) common++;
  if (common === a.length) return ["", host];
  const head = a.slice(0, a.length - common).join(".");
  const tail = a.slice(a.length - common).join(".");
  return [head, tail === "" ? "" : `.${tail}`];
}

function Host({ host, other }: { host: string; other: string }) {
  const [diff, same] = splitHost(host, other);
  return (
    <span class="pr-host">
      {diff === "" ? null : <mark class="pr-host__diff">{diff}</mark>}
      <span>{same}</span>
    </span>
  );
}

/** One entry in the popup or vault list; role="option" of the Reichweite listbox. */
export function EntryRow({ id, leading, title, detail, selected = false, hint, related, linked, onPointerSelect, onActivate }: EntryRowProps) {
  const t = useT();
  const classes = ["pr-entry"];
  if (selected) classes.push("pr-entry--selected");
  if (related !== undefined) classes.push("pr-entry--related");
  if (linked !== undefined) classes.push("pr-chain", `pr-chain--${linked}`);
  return (
    <div
      id={id}
      role="option"
      aria-selected={selected ? "true" : "false"}
      class={classes.join(" ")}
      onPointerMove={onPointerSelect}
      onClick={onActivate}
    >
      <span class="pr-entry__leading">{leading}</span>
      <span class="pr-entry__text">
        <span class="pr-entry__title">{title}</span>
        {related === undefined ? (
          detail === undefined ? null : <span class="pr-entry__detail">{detail}</span>
        ) : (
          <span class="pr-entry__hosts">
            <span class="pr-entry__warning">
              <Icon name="warning" size="sm" />
              <span class="pr-visually-hidden">{t("site-mismatch")}</span>
            </span>
            <span class="pr-entry__hostrow">
              <span class="pr-entry__hostlabel">{t("related-this-page")}</span>
              <Host host={related.page} other={related.entry} />
            </span>
            <span class="pr-entry__hostrow">
              <span class="pr-entry__hostlabel">{t("related-entry")}</span>
              <Host host={related.entry} other={related.page} />
            </span>
          </span>
        )}
      </span>
      {selected && hint !== undefined ? <span class="pr-entry__hint">{hint}</span> : null}
    </div>
  );
}

interface SectionProps {
  title: string;
  children: ComponentChildren;
  linked?: boolean;
}

/** A labelled group of rows ("Hier", "Verwandte Seiten", "Zuletzt benutzt"). */
export function EntrySection({ title, children, linked = false }: SectionProps) {
  return (
    <div role="group" aria-label={title} class="pr-entry-section">
      <div class={linked ? "pr-entry-section__title pr-chain pr-chain--middle pr-chain--plain" : "pr-entry-section__title"} aria-hidden="true">
        <span>{title}</span>
      </div>
      {children}
    </div>
  );
}
