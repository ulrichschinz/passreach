// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { useEffect, useId, useLayoutEffect, useRef, useState } from "preact/hooks";
import { Icon, type IconName } from "./Icon";
import { useText } from "./text";

export interface MenuItem {
  id: string;
  label: string;
  icon: IconName;
  onSelect?: () => void;
}

interface MenuProps {
  items: readonly MenuItem[];
  /** Start open (pattern book). */
  initiallyOpen?: boolean;
}

/**
 * The "⋯" menu of the popup head (Sperren, Einstellungen, Tresor öffnen),
 * menu-button pattern: items are reached with the arrows, Home and End
 * (they are not in the Tab order); Esc closes and returns focus; Tab moves
 * on and closes it, as does a click outside. Floating menus are the only
 * place with a shadow (docs/09 §4).
 */
export function Menu({ items, initiallyOpen = false }: MenuProps) {
  const t = useText();
  const id = useId();
  const [open, setOpen] = useState(initiallyOpen);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const opened = useRef(false);
  const itemEls = () => Array.from(list.current?.querySelectorAll<HTMLButtonElement>("[role=menuitem]") ?? []);
  const focusItem = (index: number) => {
    const els = itemEls();
    if (els.length === 0) return;
    const i = ((index % els.length) + els.length) % els.length;
    els[i]?.focus();
  };
  // Opening by click or key focuses the first item in the same commit, so
  // every browser has it there before the next event (critique round 3,
  // m7: Chromium ran a passive effect late and kept the focus on "Menü").
  useLayoutEffect(() => {
    if (open && opened.current) focusItem(0);
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const outside = (e: PointerEvent) => {
      if (root.current !== null && !root.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", outside);
    return () => {
      document.removeEventListener("pointerdown", outside);
    };
  }, [open]);
  const close = (refocus: boolean) => {
    setOpen(false);
    if (refocus) button.current?.focus();
  };
  return (
    <div
      class="pr-menu"
      ref={root}
      onKeyDown={(e) => {
        if (!open) return;
        const at = itemEls().indexOf(document.activeElement as HTMLButtonElement);
        if (e.key === "ArrowDown") {
          e.preventDefault();
          focusItem(at + 1);
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          focusItem(at < 0 ? -1 : at - 1);
        } else if (e.key === "Home") {
          e.preventDefault();
          focusItem(0);
        } else if (e.key === "End") {
          e.preventDefault();
          focusItem(-1);
        } else if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          close(true);
        }
      }}
      onFocusOut={(e) => {
        // Focus leaving the menu (Tab, a click elsewhere) closes it.
        const next = e.relatedTarget as Node | null;
        if (open && (next === null || root.current?.contains(next) !== true)) setOpen(false);
      }}
    >
      <button
        ref={button}
        type="button"
        class="pr-button pr-button--quiet pr-button--icon-only"
        aria-haspopup="menu"
        aria-expanded={open ? "true" : "false"}
        aria-controls={id}
        title={t("popup-menu")}
        onClick={() => {
          opened.current = true;
          setOpen(!open);
        }}
      >
        <Icon name="dots-three" />
        <span class="pr-visually-hidden">{t("popup-menu")}</span>
      </button>
      {open ? (
        <div
          ref={list}
          id={id}
          role="menu"
          aria-label={t("popup-menu")}
          class="pr-menu__list"
        >
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              role="menuitem"
              tabIndex={-1}
              class="pr-menu__item"
              onClick={() => {
                close(true);
                item.onSelect?.();
              }}
            >
              <Icon name={item.icon} />
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}
