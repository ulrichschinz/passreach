// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The popup of docs/09 §6.1–§6.2 assembled from the building blocks, with
// demo data and the keys of §6.2: arrows move the selection, Enter fills,
// Shift+Enter opens the quick view, Alt+P / Alt+U / Alt+C copy, Alt+G shows
// the large display, Esc goes back. Not the real popup (E-00).
//
// Filling follows docs/08 §6: a match ("Hier") fills at once; an entry of
// a related site ("Verwandt") or of no relation ("Kein Bezug", which is
// every "Zuletzt benutzt" entry that does not match the page) opens a
// confirmation with both hostnames in full and the differing part marked.
// Kein Bezug is a warning: its safe answer has the focus and there is no
// "Merken" in it.
//
// Focus (docs/09 §6.2, 07 §4.2): the Reichweite line has it whenever the
// list shows; locking moves it to the password field, unlocking back to
// the line, a confirmation to its default answer, with the card scrolled
// so both hostnames are in view.
//
// No answer blind (critique round 3, N3): every confirmation and the save
// prompt take their answer only through an answer guard (ui/guard.ts): no
// key repeat, a keyup after opening and motion.guard (500 ms) first; a
// click only after motion.guard. So a held Enter, two quick Enters or a
// double click on a row never fill an entry of another site.
//
// The pointer (07 §3, "2 Klicks"): a click on a Treffer row fills, on a
// Verwandt or Kein Bezug row it opens the confirmation; the row's hint
// ("↵ Füllen", "↵ Prüfen") is a click target of its own without focus.
//
// Layout at any text size: only the Reichweite line stays fixed; the head
// scrolls away with the list, the discovery chips fold away at large text,
// the key hints sit behind one "?" key in the status thread.

import type { TargetedKeyboardEvent } from "preact";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "preact/hooks";
import { motion as motionTokens } from "../../../../design/dist/tokens";
import {
  Button,
  EntryRow,
  EntrySection,
  Field,
  HomeSeal,
  HostCompared,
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
  timedNotice,
  TotpCode,
  UntrustedBanner,
  hostForText,
  useAnswerGuard,
  useReducedMotion,
  useText,
  type Hint,
  type Notice,
  type OpenedBy,
  type Relation,
  type SigilSource,
  type SyncState,
} from "../ui";
import { commands, demoPassword, demoUnlockMs, homeSeals, sigils } from "./fixtures";

interface Entry {
  key: string;
  section: "here" | "related" | "recent";
  title: string;
  username: string;
  /** A-label form, as the browser reports it. */
  host: string;
  sigil: SigilSource;
  code?: string;
}

/** The page the popup was opened on, in A-label form. */
interface Page {
  host: string;
  registrable: string;
}

const EXAMPLE: Page = { host: "login.example.com", registrable: "example.com" };

/**
 * Long labels (critique round 3, N2): a 33-character label as real German
 * hosts have it, and a 59-character one, near the DNS limit of 63.
 */
const LONG_PAGE: Page = { host: "login.verbraucherzentrale-niedersachsen.de", registrable: "verbraucherzentrale-niedersachsen.de" };
const LABEL_59 = "grundstuecksverkehrsgenehmigungszustaendigkeitsuebertragung";

const DEMO: readonly Entry[] = [
  { key: "ex-privat", section: "here", title: "Example — Privat", username: "anna.berg@example.com", host: "login.example.com", sigil: sigils.example, code: "482913" },
  { key: "ex-arbeit", section: "here", title: "Example — Arbeit", username: "a.berg@firma.example", host: "login.example.com", sigil: sigils.example },
  { key: "shop", section: "related", title: "Example Shop", username: "anna.berg", host: "shop.example.com", sigil: sigils.example },
  { key: "buecher", section: "recent", title: "Bücherstube", username: "Ausweis 2210 4471", host: "xn--bcher-kva.example", sigil: sigils.buecher },
  { key: "wiki", section: "recent", title: "Wikipedia", username: "AnnaB", host: "de.wikipedia.org", sigil: sigils.wikipedia },
  { key: "bank", section: "recent", title: "Sparkasse", username: "Online-Banking", host: "banking.sparkasse.de", sigil: sigils.sparkasse, code: "107356" },
  { key: "paypal", section: "recent", title: "PayPal", username: "anna.berg@example.com", host: "www.paypal.com", sigil: sigils.paypal },
];

/** Long German strings: titles and names that must break, never run out (critique round 2, M3). */
const LONG: readonly Entry[] = [
  {
    key: "amt",
    section: "here",
    title: "Grundstücksverkehrsgenehmigungszuständigkeitsübertragungsverordnung — Privat",
    username: "anna.berg-mueller.sehr-lange-adresse@verwaltungsgemeinschaft-musterstadt.example",
    host: LONG_PAGE.host,
    sigil: sigils.example,
  },
  {
    key: "kfz",
    section: "related",
    title: "Kraftfahrzeughaftpflichtversicherungsbeitragsrückerstattung",
    username: "Versicherungsnehmernummer 0042",
    host: "beratung.verbraucherzentrale-niedersachsen.de",
    sigil: sigils.example,
  },
  {
    key: "amt59",
    section: "recent",
    title: "Grundbuchamt",
    username: "Aktenzeichen 17 III 4711",
    host: `${LABEL_59}.amt.example`,
    sigil: sigils.item,
  },
  { key: "buecher", section: "recent", title: "Bücherstube Rinderkennzeichnungsfleischetikettierung", username: "Ausweis 2210 4471", host: "xn--bcher-kva.example", sigil: sigils.buecher },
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
  /** Demo data: the usual vault or one with long German strings. */
  entries?: "demo" | "long";
  /** Start in the fill confirmation for this entry (pattern book). */
  initialConfirm?: string;
}

// "folding": the lock layer rises over the list; the seal stays drawn (ADR 0445).
type Lock = "open" | "locked" | "checking" | "unfolding" | "folding";
type View = "list" | "quick" | "large" | "confirm";

function relationOf(e: Entry, page: Page): Relation | undefined {
  if (e.section === "here") return undefined;
  return { kind: e.section === "related" ? "related" : "unrelated", page: page.host, saved: e.host };
}

function buildRows(value: string, base: readonly Entry[], hideHere: boolean, page: Page): Row[] {
  const m = reachMode(value);
  const q = value.replace(/^[>#+]\s*/, "").trim().toLowerCase();
  const asRow = (e: Entry, group: Row["group"]): Row => {
    const relation = relationOf(e, page);
    return { key: e.key, title: e.title, detail: e.username, leading: "sigil", entry: e, group, ...(relation === undefined ? {} : { relation }) };
  };
  if (m === "command") return commands.filter((c) => c.includes(q)).map((c) => ({ key: c, title: c, leading: "command", group: "commands" }));
  if (q !== "") return base.filter((e) => `${e.title} ${e.username} ${e.host}`.toLowerCase().includes(q)).map((e) => asRow(e, "results"));
  // The save prompt takes the place of "Hier" (docs/09 §6.2).
  return base.filter((e) => !(hideHere && e.section === "here")).map((e) => asRow(e, e.section));
}

function useUnfoldMs(): number {
  return useReducedMotion() ? 0 : motionTokens.unfold;
}

export function PopupSpecimen({ mode = "list", initialValue = "", state = { kind: "connected" }, entries = "demo", initialConfirm }: Props) {
  const t = useText();
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  /** Where focus goes after the next render; set only by the user's actions. */
  const focusNext = useRef<"reach" | "password" | "confirm" | null>(null);
  const base = mode === "empty" ? [] : entries === "long" ? LONG : DEMO;
  const page = entries === "long" ? LONG_PAGE : EXAMPLE;
  const initialPrompt = mode === "save" || mode === "update" ? mode : "none";

  const [value, setValue] = useState(initialValue);
  const [index, setIndex] = useState(() => {
    if (initialConfirm === undefined) return 0;
    return Math.max(0, buildRows(initialValue, base, initialPrompt !== "none", page).findIndex((r) => r.key === initialConfirm));
  });
  const [view, setView] = useState<View>(initialConfirm === undefined ? "list" : "confirm");
  /** Counts the openings of the confirmation and says what opened it last. */
  const [opening, setOpening] = useState<{ n: number; by: OpenedBy }>({ n: 0, by: "none" });
  const confirmGuard = useAnswerGuard(opening.n, opening.by);
  const [notice, setNotice] = useState<Notice | null>(null);
  const noticeId = useRef(0);
  const [lock, setLock] = useState<Lock>(mode === "locked" ? "locked" : "open");
  const [prompt, setPrompt] = useState<"none" | "save" | "update">(initialPrompt);
  const promptGuard = useAnswerGuard(prompt, "none");
  /** While the prompt shows, Enter and Esc answer it until the arrows pick a row. */
  const [promptHasKeys, setPromptHasKeys] = useState(true);
  const [password, setPassword] = useState("");
  const [attempts, setAttempts] = useState(0);
  const [emptyTry, setEmptyTry] = useState(false);
  const unfoldMs = useUnfoldMs();

  // Lock and unlock run the seal's motion before the view settles.
  useEffect(() => {
    if (lock !== "unfolding" && lock !== "folding") return;
    const timer = window.setTimeout(() => {
      setLock(lock === "unfolding" ? "open" : "locked");
    }, unfoldMs + motionTokens.layer);
    return () => {
      window.clearTimeout(timer);
    };
  }, [lock, unfoldMs]);

  // Unlocking takes time by design (Argon2id, 07 §3); the demo waits too.
  useEffect(() => {
    if (lock !== "checking") return;
    const timer = window.setTimeout(() => {
      if (password === "falsch") {
        setAttempts((a) => a + 1);
        setLock("locked");
        focusNext.current = "password";
      } else {
        setAttempts(0);
        setPassword("");
        setLock(unfoldMs === 0 ? "open" : "unfolding");
        focusNext.current = "reach";
      }
    }, demoUnlockMs);
    return () => {
      window.clearTimeout(timer);
    };
  }, [lock, password, unfoldMs]);

  // Move focus where the last action wants it, once its target exists;
  // before the paint, so a key pressed right after lands there too.
  useLayoutEffect(() => {
    const want = focusNext.current;
    if (want === null) return;
    const target =
      want === "reach" ? inputRef.current : want === "password" ? passwordRef.current : (confirmRef.current?.querySelector<HTMLElement>("[data-autofocus]") ?? null);
    if (target === null) return;
    focusNext.current = null;
    if (want !== "confirm") {
      target.focus();
      return;
    }
    // The confirmation: its top goes right under the sticky line, so both
    // hostnames are in view (also at 200 %); the focused answer is scrolled
    // to only as far as the hostnames stay in view.
    target.focus({ preventScroll: true });
    const area = scrollRef.current;
    const card = confirmRef.current;
    const hosts = card?.querySelector<HTMLElement>(".pb-confirm__hosts") ?? null;
    if (area === null || card === null || hosts === null) return;
    const reach = area.querySelector<HTMLElement>(".pb-popup__reach");
    const top = area.getBoundingClientRect().top + (reach === null ? 0 : reach.offsetHeight);
    area.scrollTop += card.getBoundingClientRect().top - top;
    const below = target.getBoundingClientRect().bottom - area.getBoundingClientRect().bottom;
    if (below > 0) area.scrollTop += Math.min(below, Math.max(0, hosts.getBoundingClientRect().top - top));
  });

  const say = (text: string, kind: Notice["kind"], tone: Notice["tone"] = "default") => {
    noticeId.current += 1;
    setNotice(timedNotice(text, kind, noticeId.current, tone));
  };

  const m = reachMode(value);
  const q = value.replace(/^[>#+]\s*/, "").trim().toLowerCase();
  const rows = buildRows(value, base, prompt !== "none", page);
  const promptKeys = prompt !== "none" && value === "" && promptHasKeys;
  const selected = rows.length === 0 || promptKeys ? -1 : Math.min(index, rows.length - 1);
  const current = selected < 0 ? undefined : rows[selected];
  const rowId = (i: number) => `${listId}-o${String(i)}`;

  // Keep the selected row visible below the sticky line; scroll only the
  // popup's own list, never the page around it.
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
    setEmptyTry(false);
    focusNext.current = "password";
    setLock(unfoldMs === 0 ? "locked" : "folding");
  };

  const submitPassword = () => {
    // Typing may start while the lock screen still rises.
    if (lock !== "locked" && lock !== "folding") return;
    // An empty field is not an attempt: nothing was checked.
    if (password === "") {
      setEmptyTry(true);
      return;
    }
    setEmptyTry(false);
    setLock("checking");
  };

  const backToList = () => {
    setView("list");
    focusNext.current = "reach";
  };

  const openConfirm = (by: OpenedBy) => {
    setView("confirm");
    setOpening((o) => ({ n: o.n + 1, by }));
    focusNext.current = "confirm";
  };

  /** A click on a row (or its hint): fill a Treffer, ask for any other entry. */
  const activate = (i: number) => {
    const r = rows[i];
    if (promptKeys) setPromptHasKeys(false);
    setIndex(i);
    if (r === undefined) return;
    if (r.group === "commands") {
      if (r.key === "sperren") doLock();
      else inputRef.current?.focus();
      return;
    }
    if (r.entry === undefined) return;
    if (r.relation !== undefined) openConfirm("pointer");
    else fill(r.entry, false);
  };

  const fill = (entry: Entry, remember: boolean) => {
    say(remember ? t("popup-filled-remembered", { name: entry.title, host: hostForText(page.host) }) : t("popup-filled", { name: entry.title }), "hint");
    backToList();
  };

  const answerPrompt = (answer: "save" | "later" | "never") => {
    if (answer === "save") say(prompt === "update" ? t("popup-updated") : t("popup-saved"), "hint");
    if (answer === "never") say(t("popup-never-confirmed", { host: hostForText(page.host) }), "hint");
    setPrompt("none");
    focusNext.current = "reach";
  };

  const onKeyDown = (e: TargetedKeyboardEvent<HTMLInputElement>) => {
    const entry = current?.entry;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (rows.length === 0) return;
      const step = e.key === "ArrowDown" ? 1 : -1;
      moved.current = true;
      if (promptKeys) {
        setPromptHasKeys(false);
        setIndex(step === 1 ? 0 : rows.length - 1);
        return;
      }
      setIndex((selected + step + rows.length) % rows.length);
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      if (view !== "list") setView("list");
      else if (promptKeys) answerPrompt("later");
      else {
        setValue("");
        setIndex(0);
        if (prompt !== "none") setPromptHasKeys(true);
      }
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      if (promptKeys) {
        if (promptGuard.keyReady(e.repeat)) answerPrompt("save");
        return;
      }
      if (current?.group === "commands") {
        if (current.key === "sperren") doLock();
        return;
      }
      if (entry === undefined) {
        say(t("popup-select-first"), "hint");
        return;
      }
      if (e.repeat) return;
      if (e.shiftKey) setView("quick");
      // Verwandt and Kein Bezug never fill on one key (docs/08 §6).
      else if (current?.relation !== undefined) openConfirm("key");
      else fill(entry, false);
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
      else if (current?.relation !== undefined) say(t("popup-copied-other-site", { saved: hostForText(entry.host) }), "copied", "warning");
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

  const unlocked = lock === "open" || lock === "unfolding";
  // While locked a slip names no entry and no host (critique round 3, m5):
  // a copy keeps its Docht with the generic text, anything else goes.
  const lockedNotice = (n: Notice | null): Notice | null =>
    n === null || n.kind !== "copied" ? null : { ...n, text: t("popup-copied"), tone: "default" };
  const threadState: SyncState = unlocked ? state : { kind: "locked" };
  const showMain = lock === "open" || lock === "unfolding" || lock === "folding";
  const showLock = lock !== "open";
  const checking = lock === "checking";

  // --- The lock screen of docs/09 §6.1: greeting above the seal. ------------
  // While locking it rises over the list; while unlocking the seal's
  // strokes draw themselves in again in place, then the layer clears and
  // the list, already in place below, arrives. One seal, no jump.
  const lockClasses = ["pb-popup__scroll", "pb-popup__scroll--lock"];
  if (lock === "folding") lockClasses.push("pb-lock-layer--arriving");
  if (lock === "unfolding") lockClasses.push("pb-lock-layer--leaving");
  const lockLayer = (
    <div key="lock" class={lockClasses.join(" ")} inert={lock === "unfolding"}>
      <div class="pb-lock">
        <p class="pb-lock__greeting pr-display">{t("lock-greeting-evening")}</p>
        <HomeSeal
          key={lock === "unfolding" ? "unfold" : "rest"}
          shape={homeSeals[0] ?? { strokeWidth: 6, strokes: [], marks: [] }}
          size="hero"
          drawn
          unfoldOnMount={lock === "unfolding"}
          label={t("lock-home-seal-label")}
        />
        <h2 class="pb-lock__title">{t("lock-title")}</h2>
        <div class="pb-lock__form" aria-busy={checking ? "true" : "false"}>
          <InputField
            inputRef={passwordRef}
            label={t("lock-password-label")}
            value={password}
            onInput={(v) => {
              setPassword(v);
              setEmptyTry(false);
            }}
            type="password"
            readOnly={checking}
            error={attempts > 0 && !checking ? t("lock-wrong") : undefined}
            note={emptyTry ? t("lock-empty") : attempts > 0 && !checking ? t("lock-attempts", { count: attempts }) : undefined}
            onEnter={submitPassword}
          />
          <Button variant="filled" busy={checking} onClick={submitPassword}>
            {checking ? t("lock-unlocking") : t("lock-unlock")}
          </Button>
          <div class="pb-lock__alt">
            <Button variant="quiet">{t("lock-alt-pin")}</Button>
            <span aria-hidden="true">·</span>
            <Button variant="quiet">{t("lock-alt-passkey")}</Button>
          </div>
        </div>
      </div>
    </div>
  );

  const hintFor = (r: Row) =>
    r.group === "commands" ? t("popup-hint-run") : r.relation !== undefined ? t("popup-hint-check") : t("popup-hint-fill");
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
          hint={<KeyHint keys={["enter"]} label={hintFor(r)} />}
          onPointerSelect={() => {
            if (promptKeys) setPromptHasKeys(false);
            setIndex(i);
          }}
          onActivate={() => {
            activate(i);
          }}
        />
      ),
    );
  const has = (g: Row["group"]) => rows.some((r) => r.group === g);
  // The brass thread runs from the page sigil to "Hier" only while the list shows it.
  const linked = has("here") && m === "search" && q === "" && prompt === "none" && view === "list";
  const entry = current?.entry;
  const confirmRow = view === "confirm" ? current : undefined;

  const promptCard =
    prompt === "none" ? null : (
      <section class="pb-prompt" aria-labelledby={`${listId}-prompt`} onKeyDownCapture={promptGuard.onKeyDownCapture}>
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
            variant="filled"
            data-guard=""
            onClick={promptGuard.guarded(() => {
              answerPrompt("save");
            })}
          >
            {prompt === "save" ? t("popup-save") : t("popup-update")}
          </Button>
          <div class="pb-prompt__quiet">
            <Button
              variant="quiet"
              onClick={() => {
                answerPrompt("later");
              }}
            >
              {t("popup-not-now")}
            </Button>
            <span aria-hidden="true">·</span>
            <Button
              variant="quiet"
              data-guard=""
              onClick={promptGuard.guarded(() => {
                answerPrompt("never");
              })}
            >
              {t("popup-never-for-site")}
            </Button>
          </div>
        </div>
        {promptKeys ? (
          <p class="pb-prompt__keys">
            <KeyHint keys={["enter"]} label={prompt === "save" ? t("popup-save") : t("popup-update")} />
            <KeyHint keys={["esc"]} label={t("popup-not-now")} />
          </p>
        ) : null}
      </section>
    );

  let body;
  if (confirmRow?.entry !== undefined && confirmRow.relation !== undefined) {
    const e = confirmRow.entry;
    const rel = confirmRow.relation;
    const warn = rel.kind === "unrelated";
    body = (
      <section
        ref={confirmRef}
        class={`pb-confirm pb-confirm--${rel.kind}`}
        role={warn ? "alertdialog" : "dialog"}
        aria-labelledby={`${listId}-confirm`}
        aria-describedby={`${listId}-confirm-body ${listId}-confirm-hosts`}
        onKeyDownCapture={confirmGuard.onKeyDownCapture}
        onKeyDown={(ev) => {
          if (ev.key === "Escape") {
            ev.preventDefault();
            backToList();
          }
        }}
      >
        <div class="pb-confirm__head">
          {/* A confirmation shows the Heimsiegel (ADR 0447), not the entry's
              sigil: for another site the hostnames speak, not the sigils. */}
          <HomeSeal shape={homeSeals[0] ?? { strokeWidth: 6, strokes: [], marks: [] }} size="row" drawn label={t("lock-home-seal-label")} />
          <h2 class="pb-confirm__title" id={`${listId}-confirm`}>
            <span class="pb-confirm__mark">
              <Icon name="warning" size="sm" />
            </span>
            <span>{warn ? t("popup-wrong-site") : t("popup-confirm-related-title")}</span>
          </h2>
        </div>
        <p class="pb-confirm__body" id={`${listId}-confirm-body`}>
          {warn ? t("popup-confirm-unrelated-body") : t("popup-confirm-related-body")}
        </p>
        <dl class="pb-confirm__hosts" id={`${listId}-confirm-hosts`}>
          <dt>{t("popup-host-page")}</dt>
          <dd>
            <HostCompared host={rel.page} other={rel.saved} />
          </dd>
          <dt>{t("popup-host-saved")}</dt>
          <dd>
            <HostCompared host={rel.saved} other={rel.page} />
          </dd>
        </dl>
        <div class="pb-confirm__actions">
          {warn ? (
            <>
              <Button
                variant="ruled"
                tone="danger"
                data-guard=""
                onClick={confirmGuard.guarded(() => {
                  fill(e, false);
                })}
              >
                {t("popup-fill-anyway")}
              </Button>
              <Button variant="quiet" data-autofocus="" onClick={backToList}>
                {t("common-cancel")}
              </Button>
            </>
          ) : (
            <>
              <Button
                variant="filled"
                data-autofocus=""
                data-guard=""
                onClick={confirmGuard.guarded(() => {
                  fill(e, false);
                })}
              >
                {t("popup-fill")}
              </Button>
              <Button
                variant="ruled"
                data-guard=""
                onClick={confirmGuard.guarded(() => {
                  fill(e, true);
                })}
              >
                {t("popup-fill-remember")}
              </Button>
              <Button variant="quiet" onClick={backToList}>
                {t("common-cancel")}
              </Button>
            </>
          )}
        </div>
        <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
      </section>
    );
  } else if ((view === "quick" || view === "large") && entry !== undefined) {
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

  // The prompt replaces the discovery chips as well as "Hier" (no onChip).
  const mainView = (
    <div key="main" class="pb-popup__scroll" ref={scrollRef} inert={lock === "folding"}>
      <header class={`pb-popup__head${linked ? " pr-chain pr-chain--start" : ""}`}>
        <span class="pr-sigil-anchor">
          <Sigil source={sigils.example} size="row" label={t("popup-seal-label", { host: hostForText(page.host) })} />
        </span>
        <span class="pb-popup__host">
          <HostName host={page.host} registrable={page.registrable} />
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
          {...(view === "list" ? { listId } : {})}
          activeId={selected < 0 || view !== "list" ? undefined : rowId(selected)}
          expanded={view === "list" && rows.length > 0}
          {...(prompt === "none"
            ? {
                onChip: (c: "new" | "generator" | "codes") => {
                  if (c === "new") setValue("+ ");
                  else if (c === "generator") setValue("> generieren");
                  else setValue("#codes");
                  inputRef.current?.focus();
                },
              }
            : {})}
        />
      </div>
      {threadState.kind === "untrusted" ? <UntrustedBanner /> : null}
      {body}
    </div>
  );

  return (
    <div class="pb-popup">
      <div class="pb-popup__body">
        {showMain ? mainView : null}
        {showLock ? lockLayer : null}
      </div>
      <StatusThread state={threadState} {...(lock === "open" ? { hints } : {})} notice={unlocked ? notice : lockedNotice(notice)} banner={false} />
    </div>
  );
}
