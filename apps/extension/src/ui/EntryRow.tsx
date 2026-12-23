// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { ComponentChildren } from "preact";
import { SiteCompared } from "./HostName";
import { Icon, type IconName } from "./Icon";
import { useText } from "./text";

/**
 * How an entry relates to the current page (docs/09 §5):
 * related: "Verwandte Seiten"; unrelated: "Kein Bezug". In both cases no
 * sigil comparison: both hostnames in full, the differing part marked,
 * with a warning symbol.
 */
export interface Relation {
  kind: "related" | "unrelated";
  /** Hostname of the current page; with port or scheme where only these differ (SiteCompared). */
  page: string;
  /** Hostname the entry was saved for. */
  saved: string;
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
  relation?: Relation;
  /** Part of the brass thread from the page sigil to real matches. */
  linked?: "middle" | "end";
  onPointerSelect?: () => void;
  /**
   * A click on the row or on its hint: the row's action (fill a Treffer,
   * open the confirmation for any other entry, run a command). The row
   * takes no focus, so the Reichweite line keeps it.
   */
  onActivate?: () => void;
  /**
   * Pointer shortcuts on the selected row (E-03: copy and quick view for
   * mouse users; the keys have Alt+P/U/C and Shift+Enter). Buttons without
   * focus, so the Reichweite line keeps it.
   */
  actions?: readonly { id: string; icon: IconName; label: string; onClick: () => void }[];
}

/** One entry in the popup or vault list; role="option" of the Reichweite listbox. */
export function EntryRow({ id, leading, title, detail, selected = false, hint, relation, linked, onPointerSelect, onActivate, actions }: EntryRowProps) {
  const t = useText();
  const classes = ["pr-entry"];
  if (selected) classes.push("pr-entry--selected");
  if (relation !== undefined) classes.push(`pr-entry--${relation.kind}`);
  if (linked !== undefined) classes.push("pr-chain", `pr-chain--${linked}`);
  return (
    <div
      id={id}
      role="option"
      aria-selected={selected ? "true" : "false"}
      class={classes.join(" ")}
      onPointerMove={onPointerSelect}
      onMouseDown={(e) => {
        // Keep the focus in the Reichweite line.
        if (onActivate !== undefined) e.preventDefault();
      }}
      onClick={onActivate}
    >
      <span class="pr-entry__leading">{leading}</span>
      <span class="pr-entry__text">
        <span class="pr-entry__title">{title}</span>
        {relation === undefined ? (
          detail === undefined ? null : <span class="pr-entry__detail">{detail}</span>
        ) : (
          <span class="pr-entry__hosts">
            <span class="pr-entry__warning">
              <Icon name="warning" size="sm" />
              <span class="pr-visually-hidden">{t(relation.kind === "related" ? "popup-related-note" : "popup-wrong-site")}</span>
            </span>
            <span class="pr-entry__hostrow">
              <span class="pr-entry__hostlabel">{t("popup-host-page")}</span>
              <SiteCompared site={relation.page} other={relation.saved} />
            </span>
            <span class="pr-entry__hostrow">
              <span class="pr-entry__hostlabel">{t("popup-host-saved")}</span>
              <SiteCompared site={relation.saved} other={relation.page} />
            </span>
          </span>
        )}
      </span>
      {selected && hint !== undefined ? (
        // A click target without focus: the keys reach the action through
        // the Reichweite line, the pointer here or anywhere on the row.
        <span
          class={`pr-entry__hint${onActivate === undefined ? "" : " pr-entry__hint--action"}`}
          onClick={(e) => {
            e.stopPropagation();
            onActivate?.();
          }}
        >
          {actions === undefined || actions.length === 0 ? null : (
            // Pointer-only duplicates of the keys (Alt+U/P/C, Shift+Enter),
            // so hidden from assistive technology: no controls nested in the
            // option (axe nested-interactive), and the hints name the keys.
            <span class="pr-entry__actions" aria-hidden="true">
              {actions.map((a) => (
                <span
                  key={a.id}
                  class="pr-entry__action"
                  title={a.label}
                  data-action={a.id}
                  onMouseDown={(e) => {
                    e.preventDefault();
                  }}
                  onClick={(e) => {
                    e.stopPropagation();
                    a.onClick();
                  }}
                >
                  <Icon name={a.icon} size="sm" />
                </span>
              ))}
            </span>
          )}
          {hint}
        </span>
      ) : null}
    </div>
  );
}

interface SectionProps {
  title: string;
  children: ComponentChildren;
  linked?: boolean;
}

/**
 * A labelled group of rows ("Hier", "Verwandte Seiten", "Zuletzt benutzt"):
 * a letter-spaced small-caps heading with a brass tick at the thread.
 */
export function EntrySection({ title, children, linked = false }: SectionProps) {
  return (
    <div role="group" aria-label={title} class="pr-entry-section">
      <div class={linked ? "pr-entry-section__title pr-chain pr-chain--middle" : "pr-entry-section__title"} aria-hidden="true">
        <span>{title}</span>
      </div>
      {children}
    </div>
  );
}
