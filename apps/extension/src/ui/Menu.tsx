// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import { useEffect, useId, useRef, useState } from "preact/hooks";
import { Icon, type IconName } from "./Icon";
import { useT } from "./strings";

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
 * The "⋯" menu of the popup head (Sperren, Einstellungen, Tresor öffnen).
 * Floating menus are the only place with a shadow (docs/09 §4).
 */
export function Menu({ items, initiallyOpen = false }: MenuProps) {
  const t = useT();
  const id = useId();
  const [open, setOpen] = useState(initiallyOpen);
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const focusItem = (index: number) => {
    const els = list.current?.querySelectorAll<HTMLButtonElement>("[role=menuitem]");
    if (els === undefined || els.length === 0) return;
    const i = ((index % els.length) + els.length) % els.length;
    els[i]?.focus();
  };
  useEffect(() => {
    if (open && !initiallyOpen) focusItem(0);
  }, [open, initiallyOpen]);
  const close = () => {
    setOpen(false);
    button.current?.focus();
  };
  return (
    <div class="pr-menu">
      <button
        ref={button}
        type="button"
        class="pr-button pr-button--quiet pr-button--icon-only"
        aria-haspopup="menu"
        aria-expanded={open ? "true" : "false"}
        aria-controls={id}
        title={t("menu-label")}
        onClick={() => {
          setOpen(!open);
        }}
      >
        <Icon name="dots-three" />
        <span class="pr-visually-hidden">{t("menu-label")}</span>
      </button>
      {open ? (
        <div
          ref={list}
          id={id}
          role="menu"
          aria-label={t("menu-label")}
          class="pr-menu__list"
          onKeyDown={(e) => {
            const items = Array.from(list.current?.querySelectorAll("[role=menuitem]") ?? []);
            const at = items.indexOf(document.activeElement as Element);
            if (e.key === "ArrowDown") {
              e.preventDefault();
              focusItem(at + 1);
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              focusItem(at - 1);
            } else if (e.key === "Escape") {
              e.preventDefault();
              close();
            }
          }}
        >
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              role="menuitem"
              class="pr-menu__item"
              onClick={() => {
                item.onSelect?.();
                close();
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
