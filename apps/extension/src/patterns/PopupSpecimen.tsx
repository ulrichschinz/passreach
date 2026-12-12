// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The popup of docs/09 §6.2 assembled from the building blocks, with demo
// data and working keys: arrows move the selection, Enter "fills",
// Alt+P / Alt+U / Alt+C copy, Esc clears. Not the real popup (E-00).

import type { TargetedKeyboardEvent } from "preact";
import { useId, useState } from "preact/hooks";
import {
  Button,
  EntryRow,
  EntrySection,
  Icon,
  KeyHint,
  Menu,
  ReachLine,
  reachMode,
  Sigil,
  StatusThread,
  Toast,
  useT,
  type SigilSource,
  type SyncState,
} from "../ui";
import { commands, sigils } from "./fixtures";

interface Row {
  key: string;
  section: "here" | "related" | "recent" | "command";
  title: string;
  detail?: string;
  sigil?: SigilSource;
  related?: { page: string; entry: string };
}

const PAGE = "login.example.com";

const ROWS: readonly Row[] = [
  { key: "ex-privat", section: "here", title: "Example — Privat", detail: "anna.berg@example.com", sigil: sigils.example },
  { key: "ex-arbeit", section: "here", title: "Example — Arbeit", detail: "a.berg@firma.example", sigil: sigils.example },
  { key: "shop", section: "related", title: "Example Shop", sigil: sigils.shop, related: { page: PAGE, entry: "shop.example.com" } },
  { key: "lib", section: "recent", title: "Stadtbibliothek", detail: "Ausweis 2210 4471", sigil: sigils.library },
  { key: "garden", section: "recent", title: "Gartenfreunde Forum", detail: "anna_b", sigil: sigils.garden },
  { key: "bank", section: "recent", title: "Sparkasse am Fluss", detail: "Online-Banking", sigil: sigils.bank },
];

interface Props {
  /** Freeze into a state for screenshots. */
  initialValue?: string;
  state?: SyncState;
  empty?: boolean;
}

export function PopupSpecimen({ initialValue = "", state = { kind: "connected" }, empty = false }: Props) {
  const t = useT();
  const listId = useId();
  const [value, setValue] = useState(initialValue);
  const [index, setIndex] = useState(0);
  const [toast, setToast] = useState<string | null>(null);

  const mode = reachMode(value);
  const q = value.replace(/^[>#+]\s*/, "").toLowerCase();
  const rows: Row[] = empty
    ? []
    : mode === "command"
      ? commands.filter((c) => c.includes(q)).map((c) => ({ key: c, section: "command" as const, title: `> ${c}` }))
      : ROWS.filter((r) => q === "" || `${r.title} ${r.detail ?? ""}`.toLowerCase().includes(q));
  const selected = Math.min(index, Math.max(0, rows.length - 1));
  const rowId = (i: number) => `${listId}-o${String(i)}`;

  const flash = (message: string) => {
    setToast(message);
    window.setTimeout(() => {
      setToast(null);
    }, 2600);
  };

  const onKeyDown = (e: TargetedKeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setIndex((selected + 1) % Math.max(1, rows.length));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setIndex((selected - 1 + rows.length) % Math.max(1, rows.length));
    } else if (e.key === "Escape") {
      setValue("");
      setIndex(0);
    } else if (e.altKey && ["p", "u", "c"].includes(e.code.replace("Key", "").toLowerCase())) {
      e.preventDefault();
      flash(t("copied-toast"));
    }
  };

  const render = (section: Row["section"]) =>
    rows.map((r, i) =>
      r.section !== section ? null : (
        <EntryRow
          key={r.key}
          id={rowId(i)}
          leading={r.sigil === undefined ? <Icon name="caret-right" /> : <Sigil source={r.sigil} size="row" />}
          title={r.title}
          {...(r.detail === undefined ? {} : { detail: r.detail })}
          {...(r.related === undefined ? {} : { related: r.related })}
          {...(section === "here" ? { linked: rows.filter((x) => x.section === "here").at(-1) === r ? ("end" as const) : ("middle" as const) } : {})}
          selected={i === selected}
          hint={<KeyHint keys={["enter"]} label={t("action-fill")} />}
          onPointerSelect={() => {
            setIndex(i);
          }}
        />
      ),
    );
  const has = (s: Row["section"]) => rows.some((r) => r.section === s);
  const linked = has("here") && mode === "search";

  return (
    <div class="pb-popup">
      <header class={`pb-popup__head${linked ? " pr-chain pr-chain--start" : ""}`}>
        <span class="pr-sigil-anchor">
          <Sigil source={sigils.example} size="row" />
        </span>
        <span class="pb-popup__host">
          {PAGE.split(".").map((label, i) => (
            <span key={i}>
              {i > 0 ? "." : null}
              {label}
              <wbr />
            </span>
          ))}
        </span>
        <Menu
          items={[
            { id: "lock", label: t("menu-lock"), icon: "lock-simple" },
            { id: "settings", label: t("menu-settings"), icon: "gear-six" },
            { id: "vault", label: t("menu-open-vault"), icon: "vault" },
          ]}
        />
      </header>
      <div class={`pb-popup__reach${linked ? " pr-chain pr-chain--plain" : ""}`}>
        <ReachLine
          value={value}
          onInput={(v) => {
            setValue(v);
            setIndex(0);
          }}
          onKeyDown={onKeyDown}
          listId={listId}
          activeId={rows.length > 0 ? rowId(selected) : undefined}
          expanded={rows.length > 0}
          onChip={(c) => {
            if (c === "new") setValue("+ ");
            else if (c === "generator") setValue("> generieren");
            else setValue("#codes");
          }}
        />
      </div>
      <div class="pb-popup__scroll" tabIndex={0} role="region" aria-label={t("reach-results")}>
        {rows.length === 0 ? (
          <div class="pb-empty">
            <span class="pb-empty__seal">
              <Sigil source={sigils.example} size="detail" />
            </span>
            <p>{t("empty-here")}</p>
            <Button variant="filled" icon="plus">
              {t("create-login")}
            </Button>
          </div>
        ) : null}
        <div class="pb-popup__list" id={listId} role="listbox" aria-label={t("reach-results")}>
        {has("here") ? (
          <EntrySection title={t("section-here")} linked={linked}>
            {render("here")}
          </EntrySection>
        ) : null}
        {has("related") ? <EntrySection title={t("section-related")}>{render("related")}</EntrySection> : null}
        {has("recent") ? <EntrySection title={t("section-recent")}>{render("recent")}</EntrySection> : null}
        {has("command") ? <EntrySection title={t("reach-mode-command")}>{render("command")}</EntrySection> : null}
        </div>
      </div>
      <Toast message={toast} />
      <StatusThread state={state}>
        <KeyHint keys={["alt", "P"]} label={t("hint-password")} />
        <KeyHint keys={["alt", "C"]} label={t("hint-code")} />
      </StatusThread>
    </div>
  );
}
