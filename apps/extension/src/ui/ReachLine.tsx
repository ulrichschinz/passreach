// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

import type { Ref, TargetedKeyboardEvent } from "preact";
import { Chip } from "./Chip";
import { Icon, type IconName } from "./Icon";
import { useText } from "./text";

export type ReachMode = "search" | "tag" | "command";

/** docs/09 §6.2: `#tag` filters, `>` runs a command, `+` is short for "neu". */
export function reachMode(value: string): ReachMode {
  const v = value.trimStart();
  if (v.startsWith(">") || v.startsWith("+")) return "command";
  if (v.startsWith("#")) return "tag";
  return "search";
}

const modeIcon: Record<ReachMode, IconName> = {
  search: "magnifying-glass",
  tag: "hash",
  command: "caret-right",
};

interface ReachLineProps {
  value: string;
  onInput: (value: string) => void;
  onKeyDown?: (e: TargetedKeyboardEvent<HTMLInputElement>) => void;
  /** id of the listbox the line controls (the entry list below it); none while another view shows. */
  listId?: string | undefined;
  /** id of the selected option; focus stays in the line (combobox pattern). */
  activeId?: string | undefined;
  expanded?: boolean;
  /** Called by the discovery chips under the empty line. */
  onChip?: (chip: "new" | "generator" | "codes") => void;
  /** The "Codes" chip is on: the list shows entries with a code. */
  codesOn?: boolean;
  inputRef?: Ref<HTMLInputElement> | undefined;
  autoFocus?: boolean;
}

/**
 * The "Reichweite" line: the single input the popup and the vault are built
 * around. It keeps focus; list keys are handled by the owner via onKeyDown.
 * The discovery chips show only while the line is empty, and not at large
 * text sizes, where they would push the list out of the popup.
 */
export function ReachLine({ value, onInput, onKeyDown, listId, activeId, expanded = true, onChip, codesOn = false, inputRef, autoFocus }: ReachLineProps) {
  const t = useText();
  const mode = reachMode(value);
  return (
    <div class="pr-reach" data-mode={mode}>
      <div class="pr-reach__line">
        <span class="pr-reach__glyph">
          <Icon name={modeIcon[mode]} />
        </span>
        <input
          {...(inputRef === undefined ? {} : { ref: inputRef })}
          class="pr-reach__input"
          type="text"
          role="combobox"
          aria-label={t("popup-search-label")}
          aria-autocomplete="list"
          aria-controls={listId}
          aria-expanded={expanded ? "true" : "false"}
          aria-activedescendant={activeId}
          placeholder={t("popup-search-placeholder")}
          autoComplete="off"
          spellcheck={false}
          autoFocus={autoFocus}
          value={value}
          onInput={(e) => {
            onInput(e.currentTarget.value);
          }}
          onKeyDown={onKeyDown}
        />
        {mode === "search" ? null : <span class="pr-reach__mode">{t(mode === "tag" ? "popup-mode-tag" : "popup-mode-command")}</span>}
      </div>
      {value === "" && onChip !== undefined ? (
        <div class="pr-reach__chips">
          <Chip variant="quiet" icon="plus" onClick={() => { onChip("new"); }}>
            {t("popup-chip-new")}
          </Chip>
          <Chip variant="quiet" icon="asterisk" onClick={() => { onChip("generator"); }}>
            {t("popup-chip-generator")}
          </Chip>
          <Chip variant="quiet" icon="clock-countdown" pressed={codesOn} onClick={() => { onChip("codes"); }}>
            {t("popup-chip-codes")}
          </Chip>
        </div>
      ) : null}
    </div>
  );
}
