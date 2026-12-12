// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The popup of docs/09 §6.1–§6.2 assembled from the building blocks, with
// demo data and the keys of §6.2: arrows move the selection, Enter fills,
// Shift+Enter opens the quick view, Alt+P / Alt+U / Alt+C copy, Alt+G shows
// the large display, Esc goes back. Not the real popup (E-00).
//
// Layout at any text size: only the Reichweite line stays fixed; the head
// scrolls away with the list, the discovery chips fold away at large text,
// the key hints sit behind one "?" key in the status thread.

import type { TargetedKeyboardEvent } from "preact";
import { useEffect, useId, useRef, useState } from "preact/hooks";
import { motion as motionTokens } from "../../../../design/dist/tokens";
import {
  Button,
  EntryRow,
  EntrySection,
  Field,
  HomeSeal,
  HostName,
  Icon,
  InputField,
  KeyHint,
  LargeDisplay,
  Menu,
  ReachLine,
  reachMode,
  Sigil,
  StatusThread,
  TotpCode,
  UntrustedBanner,
  useReducedMotion,
  useText,
  type Hint,
  type Notice,
  type Relation,
  type SigilSource,
  type SyncState,
} from "../ui";
import { commands, demoPassword, homeSeals, sigils } from "./fixtures";

interface Entry {
  key: string;
  section: "here" | "related" | "recent";
  title: string;
  username: string;
  host: string;
  sigil: SigilSource;
  code?: string;
}

const PAGE = "login.example.com";
const PAGE_DOMAIN = "example.com";

const ENTRIES: readonly Entry[] = [
  { key: "ex-privat", section: "here", title: "Example — Privat", username: "anna.berg@example.com", host: "login.example.com", sigil: sigils.example, code: "482913" },
  { key: "ex-arbeit", section: "here", title: "Example — Arbeit", username: "a.berg@firma.example", host: "login.example.com", sigil: sigils.example },
  { key: "shop", section: "related", title: "Example Shop", username: "anna.berg", host: "shop.example.com", sigil: sigils.example },
  { key: "buecher", section: "recent", title: "Bücherstube", username: "Ausweis 2210 4471", host: "xn--bcher-kva.example", sigil: sigils.buecher },
  { key: "wiki", section: "recent", title: "Wikipedia", username: "AnnaB", host: "de.wikipedia.org", sigil: sigils.wikipedia },
  { key: "bank", section: "recent", title: "Sparkasse", username: "Online-Banking", host: "banking.sparkasse.de", sigil: sigils.sparkasse, code: "107356" },
  { key: "paypal", section: "recent", title: "PayPal", username: "anna.berg@example.com", host: "www.paypal.com", sigil: sigils.paypal },
];

export type PopupMode = "list" | "empty" | "save" | "update" | "locked";

interface Row {
  key: string;
  title: string;
  detail?: string;
  leading: "sigil" | "command";
  entry?: Entry;
  relation?: Relation;
  group: "here" | "related" | "recent" | "results" | "commands";
}

interface Props {
  mode?: PopupMode;
  initialValue?: string;
  state?: SyncState;
}

function useUnfoldMs(): number {
  return useReducedMotion() ? 0 : motionTokens.unfold;
}

export function PopupSpecimen({ mode = "list", initialValue = "", state = { kind: "connected" } }: Props) {
  const t = useText();
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [value, setValue] = useState(initialValue);
  const [index, setIndex] = useState(0);
  const [view, setView] = useState<"list" | "quick" | "large">("list");
  const [notice, setNotice] = useState<Notice | null>(null);
  const noticeId = useRef(0);
  const [lock, setLock] = useState<"open" | "locked" | "unfolding" | "folding">(mode === "locked" ? "locked" : "open");
  const [prompt, setPrompt] = useState<"none" | "save" | "update">(mode === "save" || mode === "update" ? mode : "none");
  const [password, setPassword] = useState("");
  const [attempts, setAttempts] = useState(0);
  const unfoldMs = useUnfoldMs();

  // Lock and unlock run the seal's fold and unfold before the view changes.
  useEffect(() => {
    if (lock !== "unfolding" && lock !== "folding") return;
    const timer = window.setTimeout(() => {
      setLock(lock === "unfolding" ? "open" : "locked");
    }, unfoldMs + motionTokens.layer);
    return () => {
      window.clearTimeout(timer);
    };
  }, [lock, unfoldMs]);

  const say = (text: string, kind: Notice["kind"]) => {
    noticeId.current += 1;
    setNotice({ text, kind, id: noticeId.current });
  };

  const m = reachMode(value);
  const q = value.replace(/^[>#+]\s*/, "").trim().toLowerCase();
  const base = mode === "empty" ? [] : ENTRIES;
  let rows: Row[];
  if (m === "command") {
    rows = commands.filter((c) => c.includes(q)).map((c) => ({ key: c, title: `> ${c}`, leading: "command" as const, group: "commands" as const }));
  } else if (q !== "") {
    rows = base
      .filter((e) => `${e.title} ${e.username} ${e.host}`.toLowerCase().includes(q))
      .map((e) => ({
        key: e.key,
        title: e.title,
        detail: e.username,
        leading: "sigil" as const,
        entry: e,
        group: "results" as const,
        ...(e.section === "here" ? {} : { relation: { kind: e.section === "related" ? ("related" as const) : ("unrelated" as const), page: PAGE, saved: e.host } }),
      }));
  } else {
    rows = base.map((e) => ({
      key: e.key,
      title: e.title,
      detail: e.username,
      leading: "sigil" as const,
      entry: e,
      group: e.section,
      ...(e.section === "related" ? { relation: { kind: "related" as const, page: PAGE, saved: e.host } } : {}),
    }));
  }
  const selected = rows.length === 0 ? -1 : Math.min(index, rows.length - 1);
  const current = selected < 0 ? undefined : rows[selected];
  const rowId = (i: number) => `${listId}-o${String(i)}`;

  // Keep the selected row visible below the sticky line; scroll only the
  // popup's own list, never the page around it.
  const scrollRef = useRef<HTMLDivElement>(null);
  const moved = useRef(false);
  useEffect(() => {
    const area = scrollRef.current;
    const row = selected < 0 ? null : document.getElementById(rowId(selected));
    if (!moved.current || area === null || row === null) return;
    const reach = area.querySelector<HTMLElement>(".pb-popup__reach");
    const top = reach === null ? 0 : reach.offsetHeight;
    const a = area.getBoundingClientRect();
    const r = row.getBoundingClientRect();
    if (r.top < a.top + top) area.scrollTop -= a.top + top - r.top;
    else if (r.bottom > a.bottom) area.scrollTop += r.bottom - a.bottom;
  }, [selected]);

  const doLock = () => {
    setView("list");
    setValue("");
    setLock(unfoldMs === 0 ? "locked" : "folding");
  };

  const onKeyDown = (e: TargetedKeyboardEvent<HTMLInputElement>) => {
    const entry = current?.entry;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (rows.length === 0) return;
      const step = e.key === "ArrowDown" ? 1 : -1;
      moved.current = true;
      setIndex((selected + step + rows.length) % rows.length);
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      if (view !== "list") setView("list");
      else {
        setValue("");
        setIndex(0);
      }
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      if (current?.group === "commands") {
        if (current.key === "sperren") doLock();
        return;
      }
      if (entry === undefined) {
        say(t("popup-select-first"), "hint");
        return;
      }
      if (e.shiftKey) setView("quick");
      else say(t("popup-filled", { name: entry.title }), "hint");
      return;
    }
    if (e.altKey) {
      const k = e.code.replace(/^Key/, "").toLowerCase();
      if (!["p", "u", "c", "g"].includes(k)) return;
      e.preventDefault();
      if (entry === undefined) {
        say(t("popup-select-first"), "hint");
        return;
      }
      if (k === "g") setView("large");
      else if (k === "c" && entry.code === undefined) say(t("popup-no-code"), "hint");
      else say(t("popup-copied"), "copied");
    }
  };

  const hints: readonly Hint[] = [
    { keys: ["enter"], label: t("popup-hint-fill") },
    { keys: ["shift", "enter"], label: t("popup-hint-quick-view") },
    { keys: ["alt", "P"], label: t("popup-hint-password") },
    { keys: ["alt", "U"], label: t("popup-hint-username") },
    { keys: ["alt", "C"], label: t("popup-hint-code") },
    { keys: ["alt", "G"], label: t("popup-hint-large") },
    { keys: ["esc"], label: t("popup-hint-back") },
  ];

  const threadState: SyncState = lock === "open" || lock === "unfolding" ? state : { kind: "locked" };

  // --- Locked: the lock screen of docs/09 §6.1 inside the popup. -------------
  if (lock === "locked" || lock === "folding") {
    const wrong = attempts > 0;
    return (
      <div class="pb-popup">
        <div class="pb-popup__scroll pb-popup__scroll--lock">
          <div class="pb-lock">
            <HomeSeal shape={homeSeals[0] ?? { strokeWidth: 6, strokes: [], marks: [] }} size="hero" drawn={lock === "locked"} label={t("lock-home-seal-label")} />
            {lock === "locked" ? (
              <>
                <p class="pb-lock__greeting pr-display">{t("lock-greeting-evening")}</p>
                <h2 class="pb-lock__title">{t("lock-title")}</h2>
                <div class="pb-lock__form">
                  <InputField
                    label={t("lock-password-label")}
                    value={password}
                    onInput={setPassword}
                    type="password"
                    error={wrong ? t("lock-wrong") : undefined}
                    note={wrong ? t("lock-attempts", { count: attempts }) : undefined}
                    onEnter={() => {
                      if (password === "" || password === "falsch") setAttempts(attempts + 1);
                      else {
                        setAttempts(0);
                        setPassword("");
                        setLock(unfoldMs === 0 ? "open" : "unfolding");
                      }
                    }}
                  />
                  <Button
                    variant="filled"
                    onClick={() => {
                      if (password === "" || password === "falsch") setAttempts(attempts + 1);
                      else {
                        setAttempts(0);
                        setPassword("");
                        setLock(unfoldMs === 0 ? "open" : "unfolding");
                      }
                    }}
                  >
                    {t("lock-unlock")}
                  </Button>
                  <div class="pb-lock__alt">
                    <Button variant="quiet">{t("lock-alt-pin")}</Button>
                    <span aria-hidden="true">·</span>
                    <Button variant="quiet">{t("lock-alt-passkey")}</Button>
                  </div>
                </div>
              </>
            ) : null}
          </div>
        </div>
        <StatusThread state={threadState} />
      </div>
    );
  }

  const render = (group: Row["group"]) =>
    rows.map((r, i) =>
      r.group !== group ? null : (
        <EntryRow
          key={r.key}
          id={rowId(i)}
          leading={r.leading === "command" ? <Icon name="caret-right" /> : <Sigil source={r.entry?.sigil ?? { kind: "empty" }} size="row" />}
          title={r.title}
          {...(r.detail === undefined ? {} : { detail: r.detail })}
          {...(r.relation === undefined ? {} : { relation: r.relation })}
          {...(group === "here" && m === "search" ? { linked: rows.filter((x) => x.group === "here").at(-1) === r ? ("end" as const) : ("middle" as const) } : {})}
          selected={i === selected}
          hint={<KeyHint keys={["enter"]} label={t("popup-hint-fill")} />}
          onPointerSelect={() => {
            setIndex(i);
          }}
          onActivate={() => {
            setIndex(i);
            inputRef.current?.focus();
          }}
        />
      ),
    );
  const has = (g: Row["group"]) => rows.some((r) => r.group === g);
  const linked = has("here") && m === "search" && q === "" && prompt === "none";
  const entry = current?.entry;

  const promptCard =
    prompt === "none" ? null : (
      <section class="pb-prompt" aria-labelledby={`${listId}-prompt`}>
        <div class="pb-prompt__head">
          <Sigil source={sigils.example} size="row" />
          <h2 class="pb-prompt__title" id={`${listId}-prompt`}>
            {prompt === "save" ? t("popup-save-question") : t("popup-update-question", { name: "Example — Privat" })}
          </h2>
        </div>
        <Field label={t("field-username")} value="anna.berg@example.com" />
        <Field label={t("field-password")} value={demoPassword} secret />
        <div class="pb-prompt__actions">
          <Button
            variant="quiet"
            onClick={() => {
              setPrompt("none");
            }}
          >
            {t("popup-never-for-site")}
          </Button>
          <Button
            variant="ruled"
            onClick={() => {
              setPrompt("none");
            }}
          >
            {t("popup-not-now")}
          </Button>
          <Button
            variant="filled"
            onClick={() => {
              setPrompt("none");
            }}
          >
            {prompt === "save" ? t("popup-save") : t("popup-update")}
          </Button>
        </div>
      </section>
    );

  let body;
  if (view !== "list" && entry !== undefined) {
    body = (
      <section class="pb-detail" aria-labelledby={`${listId}-detail`}>
        <div class="pb-detail__head">
          <Sigil source={entry.sigil} size="detail" />
          <div>
            <h2 class="pb-detail__title" id={`${listId}-detail`}>
              {entry.title}
            </h2>
            <HostName host={entry.host} registrable={entry.host.split(".").slice(-2).join(".")} />
          </div>
        </div>
        {view === "large" ? (
          <LargeDisplay value={demoPassword} />
        ) : (
          <>
            <Field label={t("field-username")} value={entry.username} onCopy={() => { say(t("popup-copied"), "copied"); }} actionsVisible />
            <Field label={t("field-password")} value={demoPassword} secret onCopy={() => { say(t("popup-copied"), "copied"); }} actionsVisible />
            {entry.code === undefined ? null : <TotpCode code={entry.code} remaining={21} onCopy={() => { say(t("popup-copied"), "copied"); }} />}
          </>
        )}
        <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
      </section>
    );
  } else {
    body = (
      <>
        {lock === "unfolding" ? (
          <div class="pb-unfold">
            <HomeSeal shape={homeSeals[0] ?? { strokeWidth: 6, strokes: [], marks: [] }} size="detail" drawn unfoldOnMount />
          </div>
        ) : null}
        {promptCard}
        {rows.length === 0 ? (
          q === "" ? (
            <div class="pb-empty">
              <Sigil source={{ kind: "empty" }} size="detail" />
              <p>{t("popup-empty")}</p>
              <Button variant="filled" icon="plus">
                {t("popup-empty-action")}
              </Button>
            </div>
          ) : (
            <div class="pb-empty pb-empty--search">
              <Icon name="magnifying-glass" />
              <p>{t("popup-no-results", { query: value.trim() })}</p>
              <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
            </div>
          )
        ) : null}
        <div class={`pb-popup__list${lock === "unfolding" ? " pb-popup__list--arriving" : ""}`} id={listId} role="listbox" aria-label={t("popup-result-count", { count: rows.length })}>
          {has("here") ? (
            <EntrySection title={t("popup-section-here")} linked={linked}>
              {render("here")}
            </EntrySection>
          ) : null}
          {has("related") ? <EntrySection title={t("popup-section-related")}>{render("related")}</EntrySection> : null}
          {has("recent") ? <EntrySection title={t("popup-section-recent")}>{render("recent")}</EntrySection> : null}
          {has("results") ? <EntrySection title={t("popup-result-count", { count: rows.length })}>{render("results")}</EntrySection> : null}
          {has("commands") ? <EntrySection title={t("popup-mode-command")}>{render("commands")}</EntrySection> : null}
        </div>
      </>
    );
  }

  return (
    <div class="pb-popup">
      <div class="pb-popup__scroll" ref={scrollRef}>
        <header class={`pb-popup__head${linked ? " pr-chain pr-chain--start" : ""}`}>
          <span class="pr-sigil-anchor">
            <Sigil source={sigils.example} size="row" label={t("popup-seal-label", { host: PAGE })} />
          </span>
          <span class="pb-popup__host">
            <HostName host={PAGE} registrable={PAGE_DOMAIN} />
          </span>
          <Menu
            items={[
              { id: "lock", label: t("popup-menu-lock"), icon: "lock-simple", onSelect: doLock },
              { id: "settings", label: t("popup-menu-settings"), icon: "gear-six" },
              { id: "vault", label: t("popup-menu-open-vault"), icon: "vault" },
            ]}
          />
        </header>
        <div class={`pb-popup__reach${linked ? " pr-chain" : ""}`}>
          <ReachLine
            inputRef={inputRef}
            value={value}
            onInput={(v) => {
              setValue(v);
              setIndex(0);
              setView("list");
            }}
            onKeyDown={onKeyDown}
            listId={listId}
            activeId={selected < 0 ? undefined : rowId(selected)}
            expanded={rows.length > 0}
            onChip={(c) => {
              if (c === "new") setValue("+ ");
              else if (c === "generator") setValue("> generieren");
              else setValue("#codes");
              inputRef.current?.focus();
            }}
          />
        </div>
        {threadState.kind === "untrusted" ? <UntrustedBanner /> : null}
        {body}
      </div>
      <StatusThread state={threadState} hints={hints} notice={notice} banner={false} />
    </div>
  );
}
