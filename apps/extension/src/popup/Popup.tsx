// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The popup of docs/09 §6.2 on the client's data (E-00). Composition, keys
// and the fill confirmation follow the pattern book's specimen
// (src/patterns/PopupSpecimen.tsx, accepted in D-01):
//   - the Reichweite line keeps the focus; arrows move the selection,
//     Enter fills, Shift+Enter opens the quick view, Alt+P/U/C copy,
//     Alt+G shows the large display, Esc goes back;
//   - "Hier" (hits) fills at once; "Verwandte Seiten" and every recent
//     entry of another site open a confirmation with both hostnames
//     (08 §6), whose answers pass an answer guard (no held Enter, no
//     double click); on a plain-http page every entry does;
//   - every answer names the page it was given for, and the background
//     refuses it when the tab has gone elsewhere (ADR 0715);
//   - the page's sigil heads the popup, a brass thread links it to "Hier".

import { Fragment, type TargetedKeyboardEvent } from "preact";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "preact/hooks";
import { request, RequestFailed } from "../shared/channel";
import type { ItemView, PasswordOptions, Status } from "../shared/core";
import { rowText } from "../shared/damaged";
import type { AppState, PageInfo, PageRef, PageRelation, PopupData, SaveOffer, ShownItem } from "../shared/protocol";
import { webext } from "../shared/webext";
import {
  Button,
  EntryRow,
  EntrySection,
  Field,
  HomeSeal,
  HostName,
  InputField,
  Icon,
  KeyHint,
  LargeDisplay,
  MASK,
  Menu,
  ReachLine,
  reachMode,
  ListSigil,
  Sigil,
  SiteCompared,
  StatusThread,
  TotpCode,
  UntrustedBanner,
  hostForText,
  timedNotice,
  useAnswerGuard,
  type Hint,
  type Notice,
  type OpenedBy,
  type Relation,
  type SigilSource,
} from "../ui";
import { l10n } from "../app/boot";
import { homeSealShape } from "../app/homeSeal";
import { LockScreen } from "../app/LockScreen";
import { asksAgain, confirmed } from "../app/PasswordDialog";
import { copiedText, copyText, fieldLabel, fieldOf, fieldValue } from "../app/secrets";
import { failureText, threadState, useAppState } from "../app/state";
import { useConcerns } from "../app/concerns";
import { PasswordNotice } from "../app/PasswordNotice";
import { useAppText } from "../app/texts";
import { Generator } from "../app/Generator";
import { timer } from "../../../../design/dist/tokens";

/** Commands of the Reichweite line (09 §6.2), in the page's language. */
const COMMANDS = {
  de: ["generieren", "sperren", "neu login", "sync", "gerät hinzufügen"],
  en: ["generate", "lock", "new login", "sync", "add device"],
} as const;

/** Commands that `+` (short for "neu", 09 §6.2) offers, by their English name. */
const NEW_COMMANDS: ReadonlySet<string> = new Set(["new login"]);

type Group = "here" | "related" | "recent" | "results" | "commands";
/** Recent entries in the first frame: more than the popup's height shows (the rest follows after it). */
const FIRST_RECENT = 40;

interface Row {
  key: string;
  title: string;
  detail?: string;
  group: Group;
  item?: ShownItem;
  relation?: Relation;
  command?: number;
  /** An entry without a web address (Wi-Fi, card, note): nothing to fill or compare, Enter shows it. */
  view?: true;
}

type View = "list" | "quick" | "large" | "confirm";

const svg = (s: string): SigilSource => ({ kind: "svg", svg: s });

function openPage(path: string): void {
  const api = webext();
  if (api === undefined) return;
  void api.tabs.create({ url: api.runtime.getURL(path) }).then(() => {
    window.close();
  });
}

async function openPanel(): Promise<void> {
  const api = webext();
  if (api === undefined) return;
  if (api.sidebarAction !== undefined) await api.sidebarAction.open();
  else if (api.sidePanel !== undefined) {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    if (tab?.windowId !== undefined) await api.sidePanel.open({ windowId: tab.windowId });
  }
  window.close();
}

/**
 * How an entry relates to the page (08 §6). Only entries with a web
 * address are compared: an entry without one (Wi-Fi, card, note) is no
 * site, so it gets no host comparison and no warning (critique 1, M3).
 */
export function relationOf(item: Pick<ShownItem, "id" | "host">, group: Group, data: Pick<PopupData, "page" | "hits" | "related">): Relation | undefined {
  const page = data.page;
  if (page === undefined || item.host === undefined || group === "here" || group === "commands") return undefined;
  if (group === "related") return { kind: "related", page: page.host, saved: item.host };
  // A search result or a recent entry is a hit only if it is one of the page's hits.
  if (data.hits.some((h) => h.id === item.id)) return undefined;
  if (data.related.some((h) => h.id === item.id)) return { kind: "related", page: page.host, saved: item.host };
  return { kind: "unrelated", page: page.host, saved: item.host };
}

/** Only a card about this page's site takes the place of "Hier"; one of another site must not hide what fills here. */
function insteadOfHere(offer: SaveOffer | undefined): boolean {
  return offer?.from.here === true;
}

/** The command rows for a line in command mode: `>` lists all, `+` only "neu" (09 §6.2). */
export function commandRows(value: string, locale: "de" | "en"): number[] {
  const plus = value.trimStart().startsWith("+");
  const query = value.replace(/^[>+]\s*/, "").trim().toLowerCase();
  const names = COMMANDS[locale];
  const out: number[] = [];
  names.forEach((name, i) => {
    if (plus && !NEW_COMMANDS.has(COMMANDS.en[i] ?? "")) return;
    if (name.includes(query)) out.push(i);
  });
  return out;
}

export function Popup() {
  const { state, failed, refresh } = useAppState(l10n);
  const t = useAppText();
  if (state === undefined) {
    return (
      <div class="pr-popup">
        <div class="pr-popup__body">
          <p class="pr-empty" role="status">
            {failed ?? t("common-loading")}
          </p>
        </div>
      </div>
    );
  }
  if (state.status.lock === "noAccount") return <NoAccount />;
  if (state.status.lock === "locked") {
    return (
      <div class="pr-popup">
        <div class="pr-popup__body">
          <div class="pr-popup__scroll pr-popup__scroll--lock">
            {/* 09 §6.2 "Erst entsperren": a submitted login waits. */}
            <LockScreen state={state} onUnlocked={refresh} {...(state.saveWaiting ? { reason: t("popup-save-unlock") } : {})} />
          </div>
        </div>
        <StatusThread state={threadState(state.status)} />
      </div>
    );
  }
  return <Unlocked state={state} />;
}

function NoAccount() {
  const t = useAppText();
  useEffect(() => {
    performance.mark("pr-ready");
    document.body.dataset["ready"] = "setup";
  }, []);
  return (
    <div class="pr-popup">
      <div class="pr-popup__body">
        <div class="pr-popup__scroll pr-popup__scroll--lock">
          <div class="pr-lock">
            <Sigil source={{ kind: "empty" }} size="hero" />
            <h1 class="pr-lock__title">{t("popup-setup-needed")}</h1>
            <Button variant="filled" autoFocus onClick={() => { openPage("setup.html"); }}>
              {t("popup-setup-action")}
            </Button>
          </div>
        </div>
      </div>
      <StatusThread state={{ kind: "noAccount" }} />
    </div>
  );
}

/** Opens the vault with a new login for this page (09 §6.2 "Login anlegen"). */
function newLogin(page: PageInfo | undefined): void {
  openPage(page === undefined ? "vault.html#new" : `vault.html#new=${encodeURIComponent(page.origin)}`);
}

function Unlocked({ state }: { state: AppState }) {
  const t = useAppText();
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const focusNext = useRef<"reach" | "confirm" | null>(null);
  const moved = useRef(false);

  const [status, setStatus] = useState<Status>(state.status);
  const concerns = useConcerns(status);
  const [data, setData] = useState<PopupData | undefined>(undefined);
  const [value, setValue] = useState("");
  /** The generator panel (07 §4.4), opened by the "generate" command. */
  const [genOpen, setGenOpen] = useState(false);
  const [results, setResults] = useState<ShownItem[] | undefined>(undefined);
  const [codesList, setCodesList] = useState<ShownItem[] | undefined>(undefined);
  /** The "Codes" chip: the list shows the entries with a code (09 §6.2). */
  const [codes, setCodes] = useState(false);
  /** -1: nothing selected. A page without hits preselects nothing (critique 1, M2). */
  const [index, setIndex] = useState(-1);
  const [save, setSave] = useState<SaveOffer | undefined>(undefined);
  /** Logins that wait for an answer after the card shown. */
  const [saveMore, setSaveMore] = useState(0);
  /** The first frame draws only the first screens of recent entries; the rest follows right after it (07 §3). */
  const [allRecent, setAllRecent] = useState(false);
  const [view, setView] = useState<View>("list");
  const [detail, setDetail] = useState<{ item: ItemView; password?: string; code?: { code: string; remaining: number; period: number }; codeAsks?: true } | undefined>(undefined);
  const [opening, setOpening] = useState<{ n: number; by: OpenedBy }>({ n: 0, by: "none" });
  const confirmGuard = useAnswerGuard(opening.n, opening.by);
  const [notice, setNotice] = useState<Notice | null>(null);
  /** E-05: a cross-origin login frame waits for the user's confirmation naming its host. */
  const [frameAsk, setFrameAsk] = useState<{ row: Row; origin: string; relation: PageRelation } | undefined>(undefined);
  /** A form that may want a new password waits for the user's word that it is a login. */
  const [formAsk, setFormAsk] = useState<{ row: Row; confirm: PageRelation["confirm"]; frameOrigin?: string } | undefined>(undefined);
  /** The entry the open confirmation is about. */
  const [asked, setAsked] = useState<Row | undefined>(undefined);
  /** How entries relate to this page, from the client's matching: what a question must name (scheme and port too). */
  const [relations, setRelations] = useState<ReadonlyMap<string, PageRelation>>(new Map());
  const noticeId = useRef(0);

  useEffect(() => {
    setStatus(state.status);
  }, [state.status]);

  // One request for everything the first view needs (07 §3 popup budget).
  const [loads, setLoads] = useState(0);
  useEffect(() => {
    let live = true;
    request("popup.open", {}).then(
      (d) => {
        if (!live) return;
        setRelations(new Map());
        setData(d);
        setStatus(d.status);
        setSave(d.save);
        setSaveMore(d.saveMore);
        // Enter fills only a hit of this page; without one nothing is preselected.
        setIndex(d.hits.length > 0 && !insteadOfHere(d.save) ? 0 : -1);
      },
      (e: unknown) => {
        if (live) say(failureText(l10n, e), "hint");
      },
    );
    return () => {
      live = false;
    };
  }, [loads]);

  // Ready to use: the first screens of the list are drawn and the line has
  // the focus (07 §3). Up to 500 recent rows would double the time to that
  // point on a slower machine; the rest is drawn after the first frame.
  useEffect(() => {
    if (data === undefined) return;
    inputRef.current?.focus();
    performance.mark("pr-ready");
    let later: ReturnType<typeof setTimeout> | undefined;
    const frame = requestAnimationFrame(() => {
      later = setTimeout(() => {
        setAllRecent(true);
      }, timer.restOfList);
    });
    return () => {
      cancelAnimationFrame(frame);
      if (later !== undefined) clearTimeout(later);
    };
  }, [data]);
  // Tests wait for the whole list.
  useEffect(() => {
    if (data !== undefined && allRecent) document.body.dataset["ready"] = "list";
  }, [data, allRecent]);

  // The quick view's code follows the clock (Docht, 09 §4): when its time is
  // up the next code is fetched, so the view never shows a stale code.
  const codeFor = detail?.code === undefined ? undefined : detail.item.summary.id;
  const codeLeft = detail?.code?.remaining;
  useEffect(() => {
    if (codeFor === undefined || codeLeft === undefined) return;
    let live = true;
    const timer = window.setTimeout(() => {
      request("totp.code", { id: codeFor }).then(
        (code) => {
          if (live) setDetail((d) => (d === undefined || d.item.summary.id !== codeFor ? d : { ...d, code }));
        },
        (e: unknown) => {
          // The time after the master password is over: the code goes, a button asks again.
          if (live && asksAgain(e)) setDetail((d) => (d === undefined || d.item.summary.id !== codeFor ? d : { item: d.item, codeAsks: true }));
        },
      );
    }, Math.max(1, codeLeft) * 1000 + 50);
    return () => {
      live = false;
      window.clearTimeout(timer);
    };
  }, [codeFor, codeLeft, detail?.code?.code]);

  const mode = reachMode(value);
  const query = value.replace(/^[>#+]\s*/, "").trim();

  // Search runs in the background's index (C-13 makes it fast for 10 000);
  // `#tag` lists every entry with a matching tag, not only the loaded ones.
  useEffect(() => {
    if (mode === "command" || query === "") {
      setResults(undefined);
      return;
    }
    let live = true;
    (mode === "tag" ? request("vault.tagged", { prefix: query }) : request("vault.search", { query, filter: null })).then(
      (r) => {
        if (live) setResults(r);
      },
      () => {
        if (live) setResults([]);
      },
    );
    return () => {
      live = false;
    };
  }, [mode, query]);

  useEffect(() => {
    if (!codes || codesList !== undefined) return;
    request("vault.list", { filter: { view: "codes", sort: "lastUsed", tag: undefined, template: undefined } }).then(setCodesList, (e: unknown) => {
      say(failureText(l10n, e), "hint");
    });
  }, [codes]);

  useLayoutEffect(() => {
    const want = focusNext.current;
    if (want === null) return;
    const target = want === "reach" ? inputRef.current : (confirmRef.current?.querySelector<HTMLElement>("[data-autofocus]") ?? null);
    if (target === null) return;
    focusNext.current = null;
    target.focus({ preventScroll: want === "confirm" });
    if (want === "confirm") confirmRef.current?.scrollIntoView({ block: "start" });
  });

  function say(text: string, kind: Notice["kind"], tone: Notice["tone"] = "default", until?: number | null) {
    noticeId.current += 1;
    const n = timedNotice(text, kind, noticeId.current, tone);
    // A copy's slip and its Docht run until the clipboard is really cleared.
    setNotice(typeof until === "number" ? { ...n, until } : n);
  }

  /** Copies and confirms with the real clear time (E-03: copy with expiry). */
  const copyAndSay = (text: string, tone: Notice["tone"] = "default") =>
    copyText(text).then(
      (until) => {
        say(copiedText(t, until), "copied", tone, until);
      },
      (e: unknown) => {
        say(failureText(l10n, e), "hint");
      },
    );

  const commands = COMMANDS[l10n.locale];
  const rows: Row[] = [];
  if (data !== undefined) {
    const asRow = (item: ShownItem, group: Group): Row => {
      const relation = relationOf(item, group, data);
      return {
        key: item.id,
        ...rowText(item, t("item-damaged")),
        group,
        item,
        ...(relation === undefined ? {} : { relation }),
        ...(item.host === undefined ? { view: true as const } : {}),
      };
    };
    if (mode === "command") {
      for (const i of commandRows(value, l10n.locale)) rows.push({ key: commands[i] ?? String(i), title: commands[i] ?? "", group: "commands", command: i });
    } else if (query !== "") {
      const q = query.toLowerCase();
      const found = codes ? (codesList ?? []).filter((x) => mode === "tag" ? x.tags.some((g) => g.toLowerCase().startsWith(q)) : x.name.toLowerCase().includes(q)) : (results ?? []);
      for (const item of found) rows.push(asRow(item, "results"));
    } else if (codes) {
      for (const item of codesList ?? []) rows.push(asRow(item, "results"));
    } else if (mode === "search") {
      // A save card for this page takes the place of "Hier" (09 §6.2).
      if (!insteadOfHere(save)) for (const item of data.hits) rows.push(asRow(item, "here"));
      for (const item of data.related) rows.push(asRow(item, "related"));
      for (const item of allRecent ? data.recent : data.recent.slice(0, FIRST_RECENT)) rows.push(asRow(item, "recent"));
    }
  }
  const selected = rows.length === 0 || index < 0 ? -1 : Math.min(index, rows.length - 1);
  const current = selected < 0 ? undefined : rows[selected];
  const rowId = (i: number) => `${listId}-o${String(i)}`;

  useEffect(() => {
    const area = scrollRef.current;
    const row = selected < 0 ? null : document.getElementById(rowId(selected));
    if (!moved.current || area === null || row === null) return;
    const top = area.querySelector<HTMLElement>(".pr-popup__top")?.offsetHeight ?? 0;
    const a = area.getBoundingClientRect();
    const r = row.getBoundingClientRect();
    if (r.top < a.top + top) area.scrollTop -= a.top + top - r.top;
    else if (r.bottom > a.bottom) area.scrollTop += r.bottom - a.bottom;
  }, [selected]);

  /** The page as this popup shows it; every answer about it carries it. */
  const seen = (): PageRef => ({ origin: data?.page?.origin ?? "", tabId: data?.page?.tabId ?? null });
  const insecure = data?.page?.origin.startsWith("http:") === true;

  /** The client's own word on an entry and this page, asked once per entry. */
  const loadRelation = (row: Row) => {
    const id = row.item?.id;
    if (id === undefined || data?.page === undefined || relations.has(id)) return;
    request("fill.relation", { id, page: seen() }).then((r) => {
      setRelations((m) => new Map(m).set(id, r));
    }, failed);
  };
  // Same host on both sides: only the port or the scheme differs, which the
  // row must show (it would name the same address twice).
  const plain = current?.relation !== undefined && current.relation.page === current.relation.saved ? current : undefined;
  useEffect(() => {
    if (plain !== undefined) loadRelation(plain);
  }, [plain?.key, data]);

  /** The tab shows another page now: say so and start over with that page. */
  const pageChanged = () => {
    say(t("popup-page-changed"), "hint", "warning");
    setFrameAsk(undefined);
    setFormAsk(undefined);
    setGenOpen(false);
    backToList();
    setLoads((n) => n + 1);
  };
  /** A failed request about the page. */
  function failed(e: unknown) {
    if (e instanceof RequestFailed && e.failure.code === "pageChanged") pageChanged();
    else say(failureText(l10n, e), "hint");
  }

  const backToList = () => {
    setView("list");
    setAsked(undefined);
    setDetail(undefined);
    focusNext.current = "reach";
  };

  const lock = async () => {
    try {
      const s = await request("lock.lock", {});
      setStatus(s);
    } catch (e) {
      say(failureText(l10n, e), "hint");
    }
  };

  const sync = async () => {
    try {
      const r = await request("sync.now", {});
      say(r.newConflicts > 0 ? t("popup-synced-conflicts", { count: r.newConflicts }) : t("popup-synced", { pulled: r.pulled, pushed: r.pushed }), "hint", r.newConflicts > 0 ? "warning" : "default");
    } catch (e) {
      say(failureText(l10n, e), "hint");
    }
  };

  const runCommand = async (i: number) => {
    const name = COMMANDS.en[i];
    if (name === "lock") await lock();
    else if (name === "sync") await sync();
    else if (name === "new login") newLogin(data?.page);
    else if (name === "generate") setGenOpen(true);
    else if (name === "add device") openPage("vault.html#devices");
    else say(t("common-not-yet"), "hint");
  };

  /** The selection the list starts with: the first hit, else none. */
  const firstIndex = (v: string) => (v.trim() !== "" ? 0 : data !== undefined && data.hits.length > 0 && !insteadOfHere(save) ? 0 : -1);

  // The background checks page and level again and fills the active tab
  // (background/fill.ts). The popup only says what the user confirmed:
  // nothing for a hit, else the confirmation shown.
  const fillRow = async (row: Row | undefined, confirm: PageRelation["confirm"], more: { frameOrigin?: string; anyForm?: boolean; remembered?: string } = {}) => {
    if (row?.item === undefined) return;
    const { remembered, ...ask } = more;
    try {
      const { id } = row.item;
      const page = seen();
      const r = await confirmed(() => request("fill.item", { id, confirm, page, ...ask }));
      if (r.outcome === "needsFrame" && r.frameOrigin !== undefined) {
        // The login form is in a frame of another site: ask, naming it and
        // what the entry is saved for.
        const relation = await request("fill.relation", { id: row.item.id, page: seen(), frameOrigin: r.frameOrigin });
        setFrameAsk({ row, origin: r.frameOrigin, relation });
      } else if (r.outcome === "filled") {
        say(remembered === undefined ? t("popup-filled", { name: row.item.name }) : t("popup-filled-remembered", { name: row.item.name, host: hostForText(remembered) }), "hint");
        window.setTimeout(() => {
          window.close();
        }, timer.popupClose);
      } else if (r.outcome === "needsForm") setFormAsk({ row, confirm, ...(ask.frameOrigin === undefined ? {} : { frameOrigin: ask.frameOrigin }) });
      else if (r.outcome === "needsConfirm") openConfirm(row, "none");
      else if (r.outcome === "pageChanged") pageChanged();
      else if (r.outcome === "refused") say(t("popup-fill-blocked"), "hint", "warning");
      else if (r.outcome === "destructive") say(t("popup-fill-destructive"), "hint", "warning");
      else say(t("popup-fill-no-form"), "hint");
    } catch (e) {
      failed(e);
    }
  };
  // "Generate and save" (07 §4.4): the background fills a new password into
  // the page's sign-up or change-password form and saves the login at once.
  const generateAndSave = async (options: PasswordOptions) => {
    if (data?.page === undefined) {
      say(t("generator.no-page"), "hint");
      return;
    }
    try {
      const r = await request("gen.fillAndSave", { options, page: seen() });
      const host = r.host ?? "";
      if (r.outcome === "saved") {
        say(t("generator.saved", { host }), "hint");
        setGenOpen(false);
      } else if (r.outcome === "pageChanged") pageChanged();
      else if (r.outcome === "notSaved") say(t("generator.not-saved"), "hint", "warning");
      else if (r.outcome === "blocked") say(t("generator.blocked", { host }), "hint", "warning");
      else if (r.outcome === "noPage") say(t("generator.no-page"), "hint");
      else say(t("generator.no-form"), "hint");
    } catch (e) {
      failed(e);
    }
  };
  /** The entry the user is asked about, or the selected one. */
  const askedRelation = asked?.item === undefined ? undefined : relations.get(asked.item.id);
  /** "Fill" in the confirmation: with what it showed. */
  const fillAsked = () => {
    if (asked === undefined || askedRelation === undefined) return;
    void fillRow(asked, askedRelation.confirm);
    backToList();
  };
  /** "Fill and remember for this site" (Related only): the page's host becomes an address of the item, then it fills. */
  const fillRemember = () => {
    const row = asked;
    if (row?.item === undefined || askedRelation === undefined) return;
    backToList();
    request("fill.remember", { id: row.item.id, page: seen() }).then((r) => void fillRow(row, askedRelation.confirm, { remembered: r.host }), failed);
  };

  const openConfirm = (row: Row, by: OpenedBy) => {
    setAsked(row);
    loadRelation(row);
    setView("confirm");
    setOpening((o) => ({ n: o.n + 1, by }));
    focusNext.current = "confirm";
  };
  /** Fills a hit at once; anything else, and every entry on a plain-http page, asks first. */
  const fill = (row: Row, by: OpenedBy) => {
    if (row.relation !== undefined || insecure) {
      openConfirm(row, by);
      return;
    }
    void fillRow(row, "none");
    backToList();
  };

  const loadItem = async (row: Row): Promise<ItemView | undefined> => {
    if (row.item === undefined) return undefined;
    try {
      return (await request("vault.get", { id: row.item.id })).item;
    } catch (e) {
      say(failureText(l10n, e), "hint");
      return undefined;
    }
  };

  const copyField = async (row: Row, kind: "password" | "username") => {
    const item = await loadItem(row);
    if (item === undefined) return;
    const field = fieldOf(item, kind);
    let text: string | undefined;
    try {
      text = field === undefined ? undefined : await fieldValue(field);
    } catch (e) {
      say(failureText(l10n, e), "hint");
      return;
    }
    if (text === undefined || text === "") {
      // The entry has no such field; that is no missing feature (critique 1, m1).
      say(t(kind === "password" ? "popup-no-field.password" : "popup-no-field.username"), "hint");
      return;
    }
    await copyAndSay(text, row.relation === undefined ? "default" : "warning");
  };

  const copyCode = async (row: Row) => {
    if (row.item === undefined) return;
    if (!row.item.hasTotp) {
      say(t("popup-no-code"), "hint");
      return;
    }
    try {
      const { id } = row.item;
      const code = await confirmed(() => request("totp.code", { id }));
      await copyAndSay(code.code, row.relation === undefined ? "default" : "warning");
    } catch (e) {
      say(failureText(l10n, e), "hint");
    }
  };

  /** Opens the item in the vault tab, to read everything or to edit it (09 §6.2 "Öffnen"). */
  const openItem = (row: Row | undefined, edit: boolean) => {
    if (row?.item === undefined) {
      say(t("popup-select-first"), "hint");
      return;
    }
    openPage(`vault.html#${edit ? "edit" : "item"}=${encodeURIComponent(row.item.id)}`);
  };

  /** Opens the editor with this page as a new address; nothing is stored until the user saves there. */
  const addAddress = (id: string) => {
    openPage(page === undefined ? `vault.html#edit=${encodeURIComponent(id)}` : `vault.html#address=${encodeURIComponent(id)},${encodeURIComponent(page.origin)}`);
  };

  /**
   * TOTP setup from the visible page (E-03): the background captures the
   * active tab (activeTab), the popup reads QR codes with the browser's
   * BarcodeDetector, and only an `otpauth://` URI that the client accepts
   * is stored in the item.
   */
  const scanTotp = async (row: Row) => {
    if (row.item === undefined) return;
    const Detector = (globalThis as unknown as { BarcodeDetector?: new (o: { formats: string[] }) => { detect(i: ImageBitmapSource): Promise<{ rawValue: string }[]> } }).BarcodeDetector;
    if (Detector === undefined) {
      say(t("popup-totp-scan-unsupported"), "hint");
      return;
    }
    try {
      const url = await request("totp.capture", {});
      const bytes = Uint8Array.from(atob(url.slice(url.indexOf(",") + 1)), (ch) => ch.charCodeAt(0));
      const bitmap = await createImageBitmap(new Blob([bytes], { type: "image/png" }));
      const found = await new Detector({ formats: ["qr_code"] }).detect(bitmap);
      bitmap.close();
      const uri = found.map((f) => f.rawValue).find((v) => v.startsWith("otpauth://"));
      if (uri === undefined) {
        say(t("popup-totp-scan-none"), "hint");
        return;
      }
      const { id } = row.item;
      await request("totp.add", { id, uri });
      const code = await confirmed(() => request("totp.code", { id }));
      setDetail((d) => (d === undefined ? d : { ...d, code }));
      say(t("popup-totp-added"), "hint");
    } catch (e) {
      say(failureText(l10n, e), "hint");
    }
  };

  const showDetail = async (row: Row, large: boolean) => {
    const item = await loadItem(row);
    if (item === undefined) return;
    const pw = fieldOf(item, "password");
    let password: string | undefined;
    try {
      password = large && pw !== undefined ? await fieldValue(pw) : undefined;
    } catch (e) {
      say(failureText(l10n, e), "hint");
      return;
    }
    let code: { code: string; remaining: number; period: number } | undefined;
    let codeAsks = false;
    if (row.item?.hasTotp === true) {
      try {
        code = await request("totp.code", { id: item.summary.id });
      } catch (e) {
        codeAsks = asksAgain(e);
      }
    }
    setDetail({ item, ...(codeAsks ? { codeAsks: true as const } : {}), ...(password === undefined ? {} : { password }), ...(code === undefined ? {} : { code }) });
    setView(large ? "large" : "quick");
  };

  const activate = (i: number, by: OpenedBy) => {
    const r = rows[i];
    setIndex(i);
    if (r === undefined) return;
    if (r.command !== undefined) {
      void runCommand(r.command);
      return;
    }
    if (r.view === true) void showDetail(r, false);
    else fill(r, by);
  };

  const onKeyDown = (e: TargetedKeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (rows.length === 0) return;
      moved.current = true;
      if (selected < 0) setIndex(e.key === "ArrowDown" ? 0 : rows.length - 1);
      else setIndex((selected + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length);
      return;
    }
    if ((e.key === "Home" || e.key === "End") && e.ctrlKey && rows.length > 0) {
      // Ctrl+Home/End: first or last row (plain Home/End move the caret in the line).
      e.preventDefault();
      moved.current = true;
      setIndex(e.key === "Home" ? 0 : rows.length - 1);
      return;
    }
    if ((e.key === "PageDown" || e.key === "PageUp") && rows.length > 0) {
      e.preventDefault();
      moved.current = true;
      const step = e.key === "PageDown" ? 5 : -5;
      setIndex(Math.min(rows.length - 1, Math.max(0, (selected < 0 ? 0 : selected) + step)));
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      if (view !== "list") backToList();
      else if (value !== "" || codes) {
        setValue("");
        setCodes(false);
        setIndex(firstIndex(""));
      } else window.close();
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      if (e.repeat) return;
      if (current === undefined) {
        say(t("popup-select-first"), "hint");
        return;
      }
      if (current.command !== undefined) void runCommand(current.command);
      else if (e.shiftKey) void showDetail(current, false);
      else activate(selected, "key");
      return;
    }
    if (e.altKey) {
      const k = e.code.replace(/^Key/, "").toLowerCase();
      if (!["p", "u", "c", "g", "o", "e"].includes(k)) return;
      e.preventDefault();
      if (k === "o" || k === "e") {
        openItem(current, k === "e");
        return;
      }
      if (current?.item === undefined) {
        say(t("popup-select-first"), "hint");
        return;
      }
      if (k === "p") void copyField(current, "password");
      else if (k === "u") void copyField(current, "username");
      else if (k === "c") void copyCode(current);
      else void showDetail(current, true);
    }
  };

  const hints: readonly Hint[] = [
    { keys: ["enter"], label: t("popup-hint-fill") },
    { keys: ["shift", "enter"], label: t("popup-hint-quick-view") },
    { keys: ["alt", "P"], label: t("popup-hint-password") },
    { keys: ["alt", "U"], label: t("popup-hint-username") },
    { keys: ["alt", "C"], label: t("popup-hint-code") },
    { keys: ["alt", "G"], label: t("popup-hint-large") },
    { keys: ["alt", "O"], label: t("popup-hint-open") },
    { keys: ["alt", "E"], label: t("popup-hint-edit") },
    { keys: ["esc"], label: t("popup-hint-back") },
  ];

  const page = data?.page;
  const has = (g: Group) => rows.some((r) => r.group === g);
  const linked = has("here") && mode === "search" && query === "" && view === "list";
  const hintFor = (r: Row) => (r.command !== undefined ? t("popup-hint-run") : r.view === true ? t("popup-hint-quick-view") : r.relation !== undefined || insecure ? t("popup-hint-check") : t("popup-hint-fill"));
  // "Verwandte Seiten" always compare both hostnames (09 §5); any other
  // entry of another site only when it is selected, so a calm list stays
  // calm and the comparison stands where the user is about to act.
  const shownRelation = (r: Row, i: number): Relation | undefined => {
    if (r.relation === undefined || !(r.group === "related" || i === selected)) return undefined;
    const known = r.item === undefined ? undefined : relations.get(r.item.id);
    return known?.saved === undefined ? r.relation : { ...r.relation, page: known.current, saved: known.saved };
  };
  /** Pointer shortcuts on the selected entry (E-03): the same as Alt+U/P/C and Shift+Enter. */
  const rowActions = (r: Row) => [
    ...(r.view === true
      ? []
      : [
          { id: "username", icon: "copy" as const, label: t("popup-hint-username"), onClick: () => void copyField(r, "username") },
          { id: "password", icon: "asterisk" as const, label: t("popup-hint-password"), onClick: () => void copyField(r, "password") },
        ]),
    ...(r.item?.hasTotp === true ? [{ id: "code", icon: "clock-countdown" as const, label: t("popup-hint-code"), onClick: () => void copyCode(r) }] : []),
    { id: "quick", icon: "dots-three" as const, label: t("popup-hint-quick-view"), onClick: () => void showDetail(r, false) },
  ];
  const renderGroup = (group: Group) => {
    // Only a search can find the whole vault; the other groups are short.
    const RowSigil = group === "results" ? ListSigil : Sigil;
    return rows.map((r, i) =>
      r.group !== group ? null : (
        <EntryRow
          key={r.key}
          id={rowId(i)}
          leading={r.command !== undefined ? <Icon name="caret-right" /> : <RowSigil source={r.item === undefined ? { kind: "empty" } : svg(r.item.sigilSvg)} size="row" />}
          title={r.title}
          {...(r.detail === undefined ? {} : { detail: r.detail })}
          {...(shownRelation(r, i) === undefined ? {} : { relation: shownRelation(r, i) as Relation })}
          {...(group === "here" && linked ? { linked: rows.filter((x) => x.group === "here").at(-1) === r ? ("end" as const) : ("middle" as const) } : {})}
          selected={i === selected}
          hint={<KeyHint keys={["enter"]} label={hintFor(r)} />}
          {...(r.item === undefined || i !== selected ? {} : { actions: rowActions(r) })}
          onPointerSelect={() => {
            setIndex(i);
          }}
          onActivate={() => {
            activate(i, "pointer");
          }}
        />
      ),
    );
  };

  const seal = state.homeSeal === undefined ? undefined : homeSealShape(state.homeSeal);
  let body;
  if (frameAsk !== undefined) {
    const host = new URL(frameAsk.origin).host;
    const ask = frameAsk;
    const foreign = ask.relation.confirm !== "none";
    body = (
      <section
        class="pr-confirm pr-confirm--unrelated"
        role="alertdialog"
        aria-labelledby={`${listId}-frame`}
        aria-describedby={`${listId}-frame-body`}
        onKeyDown={(ev) => {
          if (ev.key === "Escape") {
            ev.preventDefault();
            setFrameAsk(undefined);
          }
        }}
      >
        <div class="pr-confirm__head">
          <h2 class="pr-confirm__title" id={`${listId}-frame`}>
            <span class="pr-confirm__mark">
              <Icon name="warning" size="sm" />
            </span>
            <span>{t("popup-frame-title")}</span>
          </h2>
        </div>
        <p class="pr-confirm__body" id={`${listId}-frame-body`}>
          {t("popup-frame-body", { host })}
          {ask.relation.match ? null : ` ${t("popup-wrong-site")} ${t("popup-confirm-unrelated-body")}`}
          {ask.relation.insecure ? ` ${t("popup-insecure-title")} ${t("popup-insecure-body")}` : null}
        </p>
        <dl class="pr-confirm__hosts">
          <dt>{t("popup-frame-host")}</dt>
          <dd>
            <SiteCompared site={ask.relation.current} other={ask.relation.saved ?? ask.relation.current} />
          </dd>
          {ask.relation.saved === undefined ? null : (
            <>
              <dt>{t("popup-host-saved")}</dt>
              <dd>
                <SiteCompared site={ask.relation.saved} other={ask.relation.current} />
              </dd>
            </>
          )}
        </dl>
        <div class="pr-confirm__actions">
          <Button
            variant="ruled"
            tone="danger"
            onClick={() => {
              setFrameAsk(undefined);
              void fillRow(ask.row, ask.relation.confirm, { frameOrigin: ask.origin });
            }}
          >
            {foreign ? t("popup-fill-anyway") : t("popup-frame-fill", { host })}
          </Button>
          <Button variant="quiet" data-autofocus="" autoFocus onClick={() => { setFrameAsk(undefined); }}>
            {t("common-cancel")}
          </Button>
        </div>
        <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
      </section>
    );
  } else if (formAsk !== undefined) {
    const ask = formAsk;
    body = (
      <section
        class="pr-confirm pr-confirm--unrelated"
        role="alertdialog"
        aria-labelledby={`${listId}-form`}
        aria-describedby={`${listId}-form-body`}
        onKeyDown={(ev) => {
          if (ev.key === "Escape") {
            ev.preventDefault();
            setFormAsk(undefined);
          }
        }}
      >
        <div class="pr-confirm__head">
          <h2 class="pr-confirm__title" id={`${listId}-form`}>
            <span class="pr-confirm__mark">
              <Icon name="warning" size="sm" />
            </span>
            <span>{t("popup-newform-title")}</span>
          </h2>
        </div>
        <p class="pr-confirm__body" id={`${listId}-form-body`}>
          {t("popup-newform-body")}
        </p>
        <div class="pr-confirm__actions">
          <Button
            variant="ruled"
            onClick={() => {
              setFormAsk(undefined);
              void fillRow(ask.row, ask.confirm, { anyForm: true, ...(ask.frameOrigin === undefined ? {} : { frameOrigin: ask.frameOrigin }) });
            }}
          >
            {t("popup-newform-fill")}
          </Button>
          <Button variant="quiet" data-autofocus="" autoFocus onClick={() => { setFormAsk(undefined); }}>
            {t("common-cancel")}
          </Button>
        </div>
        <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
      </section>
    );
  } else if (view === "confirm" && asked?.item !== undefined && page !== undefined) {
    // Until the client's answer is there (milliseconds), the hosts stand in;
    // "Fill" waits for the answer.
    const rel = askedRelation ?? { confirm: insecure ? "unrelated" : (asked.relation?.kind ?? "none"), match: asked.relation === undefined, insecure, current: page.host, ...(asked.item.host === undefined ? {} : { saved: asked.item.host }) };
    const warn = rel.confirm === "unrelated";
    const kind = warn ? "unrelated" : "related";
    body = (
      <section
        ref={confirmRef}
        class={`pr-confirm pr-confirm--${kind}`}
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
        <div class="pr-confirm__head">
          {seal === undefined ? null : <HomeSeal shape={seal} size="row" drawn label={t("lock-home-seal-label")} />}
          <h2 class="pr-confirm__title" id={`${listId}-confirm`}>
            <span class="pr-confirm__mark">
              <Icon name="warning" size="sm" />
            </span>
            <span>{rel.insecure && rel.match ? t("popup-insecure-title") : warn ? t("popup-wrong-site") : t("popup-confirm-related-title")}</span>
          </h2>
        </div>
        <p class="pr-confirm__body" id={`${listId}-confirm-body`}>
          {rel.match ? null : warn ? t("popup-confirm-unrelated-body") : t("popup-confirm-related-body")}
          {!rel.insecure ? null : rel.match ? t("popup-insecure-body") : ` ${t("popup-insecure-title")} ${t("popup-insecure-body")}`}
        </p>
        <dl class="pr-confirm__hosts" id={`${listId}-confirm-hosts`}>
          <dt>{t("popup-host-page")}</dt>
          <dd>
            <SiteCompared site={rel.current} other={rel.saved ?? rel.current} />
          </dd>
          {rel.saved === undefined ? null : (
            <>
              <dt>{t("popup-host-saved")}</dt>
              <dd>
                <SiteCompared site={rel.saved} other={rel.current} />
              </dd>
            </>
          )}
        </dl>
        <div class="pr-confirm__actions">
          {warn ? (
            <>
              <Button variant="ruled" tone="danger" data-guard="" onClick={confirmGuard.guarded(fillAsked)}>
                {t("popup-fill-anyway")}
              </Button>
              <Button variant="quiet" data-autofocus="" onClick={backToList}>
                {t("common-cancel")}
              </Button>
            </>
          ) : (
            <>
              <Button variant="filled" data-autofocus="" data-guard="" onClick={confirmGuard.guarded(fillAsked)}>
                {t("popup-fill")}
              </Button>
              <Button variant="ruled" data-guard="" onClick={confirmGuard.guarded(fillRemember)}>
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
  } else if ((view === "quick" || view === "large") && detail !== undefined) {
    const item = detail.item;
    const user = fieldOf(item, "username");
    const pw = fieldOf(item, "password");
    body = (
      <section class="pr-detail" aria-labelledby={`${listId}-detail`}>
        <div class="pr-detail__head">
          <Sigil source={current?.item === undefined ? { kind: "empty" } : svg(current.item.sigilSvg)} size="detail" />
          <div>
            <h2 class="pr-detail__title" id={`${listId}-detail`}>
              {rowText(item.summary, t("item-damaged")).title}
            </h2>
            {item.summary.host === undefined ? null : <HostName host={item.summary.host} registrable={item.summary.sigil.kind === "web" ? item.summary.sigil.key : item.summary.host} />}
          </div>
        </div>
        {view === "large" && detail.password !== undefined ? (
          <LargeDisplay value={detail.password} />
        ) : (
          <>
            {item.summary.host === undefined
              ? item.fields
                  .filter((f) => f.kind !== "totp" && f.value.kind !== "linked")
                  .map((f) =>
                    f.value.kind === "hidden" ? (
                      <Field key={f.fieldId} label={fieldLabel(t, f)} value="" secret load={() => fieldValue(f)} onCopy={(v) => void copyAndSay(v)} actionsVisible />
                    ) : f.value.kind === "plain" ? (
                      <Field key={f.fieldId} label={fieldLabel(t, f)} value={f.value.value} onCopy={(v) => void copyAndSay(v)} actionsVisible />
                    ) : null,
                  )
              : null}
            {item.summary.host !== undefined && user?.value.kind === "plain" ? (
              <Field label={t("field-username")} value={user.value.value} onCopy={(v) => void copyAndSay(v)} actionsVisible />
            ) : null}
            {item.summary.host === undefined || pw === undefined ? null : (
              <Field label={t("field-password")} value="" secret load={() => fieldValue(pw)} onCopy={(v) => void copyAndSay(v)} actionsVisible />
            )}
            {detail.code === undefined ? null : (
              <TotpCode code={detail.code.code} period={detail.code.period} onCopy={(c) => void copyAndSay(c)} />
            )}
            {detail.codeAsks !== true ? null : (
              <Button
                variant="ruled"
                onClick={() => {
                  confirmed(() => request("totp.code", { id: item.summary.id })).then(
                    (code) => { setDetail((d) => (d?.item.summary.id !== item.summary.id ? d : { item: d.item, code })); },
                    (e: unknown) => { say(failureText(l10n, e), "hint"); },
                  );
                }}
              >
                {t("confirm-access.show-code")}
              </Button>
            )}
            {/* A login without an address fits no page: say so instead of offering a fill that is refused. */}
            {current?.item !== undefined && item.summary.host === undefined && item.summary.template === "login" ? (
              <>
                <p class="pr-note">{t("popup-no-address")}</p>
                <Button variant="filled" icon="plus" onClick={() => { addAddress(item.summary.id); }}>
                  {t("health-no-url.next")}
                </Button>
              </>
            ) : null}
            {current?.item === undefined || item.summary.host === undefined ? null : (
              <Button
                variant="filled"
                onClick={() => {
                  // A Related/Unrelated row goes through the confirmation first.
                  fill(current, "pointer");
                }}
              >
                {t("popup-fill-action")}
              </Button>
            )}
            {current?.item === undefined || item.summary.host === undefined || detail.code !== undefined || detail.codeAsks === true ? null : (
              <Button variant="quiet" onClick={() => void scanTotp(current)}>
                {t("popup-totp-scan")}
              </Button>
            )}
            {current?.item === undefined ? null : (
              <div class="pr-detail__actions">
                <Button variant="ruled" icon="vault" onClick={() => { openItem(current, false); }}>
                  {t("popup-open-item")}
                </Button>
                <Button variant="quiet" onClick={() => { openItem(current, true); }}>
                  {t("popup-edit-item")}
                </Button>
              </div>
            )}
          </>
        )}
        <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
      </section>
    );
  } else {
    body = (
      <>
        {save === undefined ? null : <SaveCard key={save.kind === "already" ? `already-${save.item.id}` : save.id} offer={save} more={saveMore} onDone={(text) => {
          setSave(undefined);
          setIndex(-1);
          if (text !== "") say(text, "hint");
          focusNext.current = "reach";
          // The next login that waits gets its own card.
          if (saveMore > 0) setLoads((n) => n + 1);
        }} onFail={(e) => {
          say(failureText(l10n, e), "hint");
          // The offer is still held; it may have changed (its item is gone).
          request("popup.open", {}).then((d) => { setSave(d.save); setSaveMore(d.saveMore); }, () => undefined);
        }} />}
        {/* 09 §6.2 "Ohne Treffer": on a page without hits, the empty state
            and "Login anlegen" come first; recent entries stay below. */}
        {data !== undefined && page !== undefined && !insteadOfHere(save) && !codes && mode === "search" && query === "" && data.hits.length === 0 && data.related.length === 0 ? (
          <div class="pr-empty pr-empty--page">
            <p>{t("popup-empty")}</p>
            <Button variant="filled" icon="plus" onClick={() => { newLogin(page); }}>
              {t("popup-empty-action")}
            </Button>
          </div>
        ) : null}
        {data !== undefined && rows.length === 0 && !(mode === "search" && query === "" && !codes) ? (
          (
            <div class="pr-empty pr-empty--search">
              <Icon name="magnifying-glass" />
              <p>{t("popup-no-results", { query: value.trim() })}</p>
              <KeyHint keys={["esc"]} label={t("popup-hint-back")} />
            </div>
          )
        ) : null}
        <div class="pr-popup__list" id={listId} role="listbox" aria-label={t("popup-result-count", { count: rows.length })}>
          {has("here") ? (
            <EntrySection title={t("popup-section-here")} linked={linked}>
              {renderGroup("here")}
            </EntrySection>
          ) : null}
          {has("related") ? <EntrySection title={t("popup-section-related")}>{renderGroup("related")}</EntrySection> : null}
          {has("recent") ? <EntrySection title={t("popup-section-recent")}>{renderGroup("recent")}</EntrySection> : null}
          {has("results") ? <EntrySection title={t("popup-result-count", { count: rows.filter((r) => r.group === "results").length })}>{renderGroup("results")}</EntrySection> : null}
          {has("commands") ? <EntrySection title={t("popup-mode-command")}>{renderGroup("commands")}</EntrySection> : null}
        </div>
      </>
    );
  }

  const thread = threadState(status);
  // Locked from the menu, a command or elsewhere: the page's app state
  // follows the background's push and shows the lock screen.
  if (status.lock !== "unlocked") return null;
  return (
    <div class="pr-popup">
      <div class="pr-popup__body">
        <div class="pr-popup__scroll" ref={scrollRef}>
          {/* Page and line stay in view while the list scrolls (critique 1, m6). */}
          <div class="pr-popup__top">
          <header class={`pr-popup__head${linked ? " pr-chain pr-chain--start" : ""}`}>
            {page === undefined ? (
              <p class="pr-popup__host pr-popup__nopage">{t("popup-no-page")}</p>
            ) : (
              <>
                <span class="pr-sigil-anchor">
                  <Sigil source={svg(page.sigilSvg)} size="row" label={t("popup-seal-label", { host: hostForText(page.host) })} />
                </span>
                <span class="pr-popup__host">
                  <HostName host={page.host} registrable={page.registrable} />
                </span>
              </>
            )}
            <Menu
              items={[
                { id: "lock", label: t("popup-menu-lock"), icon: "lock-simple", onSelect: () => void lock() },
                { id: "settings", label: t("popup-menu-settings"), icon: "gear-six", onSelect: () => { openPage("vault.html#settings"); } },
                { id: "vault", label: t("popup-menu-open-vault"), icon: "vault", onSelect: () => { openPage("vault.html"); } },
                { id: "panel", label: t("popup-menu-open-panel"), icon: "arrows-out-simple", onSelect: () => void openPanel() },
              ]}
            />
          </header>
          <div class={`pr-popup__reach${linked ? " pr-chain" : ""}`}>
            <ReachLine
              inputRef={inputRef}
              value={value}
              autoFocus
              onInput={(v) => {
                setValue(v);
                setIndex(firstIndex(v));
                if (view !== "list") backToList();
              }}
              onKeyDown={onKeyDown}
              {...(view === "list" ? { listId } : {})}
              activeId={selected < 0 || view !== "list" ? undefined : rowId(selected)}
              expanded={view === "list" && rows.length > 0}
              codesOn={codes}
              onChip={(c) => {
                if (c === "new") setValue("+ ");
                else if (c === "generator") setValue(`> ${commands[0]}`);
                else {
                  setCodes(!codes);
                  setIndex(-1);
                }
                inputRef.current?.focus();
              }}
            />
          </div>
          </div>
          <UntrustedBanner state={thread.kind} onHelp={() => { openPage("vault.html#diagnosis"); }} />
          {concerns.passwordBy === null ? null : <PasswordNotice by={concerns.passwordBy} onOpen={() => { openPage("vault.html#settings"); }} />}
          {genOpen ? (
            <div
              class="pr-popup__generator"
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  e.stopPropagation();
                  setGenOpen(false);
                  inputRef.current?.focus();
                }
              }}
            >
              <Generator
                onCopied={() => {
                  say(t("generator.copied"), "hint");
                  setGenOpen(false);
                }}
                onFillAndSave={(options) => {
                  void generateAndSave(options);
                }}
                {...(page === undefined
                  ? {}
                  : {
                      onSave: (pw: string) => {
                        // Saved first, so nothing is lost if the sign-up fails; then filled.
                        request("gen.save", { password: pw, page: seen() }).then(
                          (d) => {
                            setGenOpen(false);
                            say(t("generator.saved", { host: hostForText(page.host) }), "hint");
                            void fillRow({ key: d.item.summary.id, title: d.item.summary.name, group: "here", item: { ...d.item.summary, sigilSvg: d.sigilSvg } }, "none");
                          },
                          failed,
                        );
                      },
                    })}
              />
            </div>
          ) : null}
          {body}
        </div>
      </div>
      <StatusThread state={thread} hints={hints} notice={notice} banner={false} onSync={sync} onOpen={() => { openPage("vault.html#diagnosis"); }} />
    </div>
  );
}

/**
 * The save card (09 §6.2, 07 §4.3): "Speichern" for a new login,
 * "Aktualisieren" for a hit of its site, or the quiet "schon gespeichert".
 * It always names the site the login was submitted on, which need not be
 * the open page (ADR 0781). The client decided which when the popup opened. Enter in
 * the Reichweite line never answers it: saving takes a click, or Tab and
 * Space on the button (ADR 0607). The card's buttons pass the answer guard
 * (no held key, no double click).
 */
function SaveCard({ offer, more, onDone, onFail }: { offer: SaveOffer; more: number; onDone: (text: string) => void; onFail: (e: unknown) => void }) {
  const t = useAppText();
  const id = useId();
  const guard = useAnswerGuard(offer, "none");
  // Prefilled and editable (E-06): the user may correct the username before saving.
  const [username, setUsername] = useState(offer.kind === "already" ? "" : (offer.username ?? ""));
  const answer = async (a: "save" | "notNow" | "never") => {
    if (offer.kind === "already") return;
    try {
      if (a === "save" && username.trim() !== (offer.username ?? "")) await request("save.edit", { id: offer.id, username: username.trim() === "" ? null : username.trim() });
      await request("save.answer", { id: offer.id, answer: a });
      if (a === "save") onDone(offer.kind === "update" ? t("popup-updated") : t("popup-saved"));
      else if (a === "never") onDone(t("popup-never-confirmed", { host: hostForText(offer.from.host) }));
      else onDone("");
    } catch (e) {
      onFail(e);
    }
  };
  const { from } = offer;
  // Port and scheme only where they matter: `https://` on its own port is the usual case.
  const address = from.origin.replace(/^https:\/\//, "");
  const site = (
    <>
      {from.here ? null : <p class="pr-note">{t("popup-save-elsewhere")}</p>}
      <dl class="pr-confirm__hosts" data-offer-site={from.origin}>
        <dt>{t("popup-save-site")}</dt>
        <dd>{address === from.host ? <HostName host={from.host} registrable={from.registrable} /> : <SiteCompared site={address} other={address} />}</dd>
      </dl>
    </>
  );
  const waiting = more === 0 ? null : <p class="pr-note">{t("popup-save-more", { count: more })}</p>;
  if (offer.kind === "already") {
    return (
      <section class="pr-prompt pr-prompt--quiet" aria-labelledby={id}>
        <div class="pr-prompt__head">
          <Sigil source={svg(offer.item.sigilSvg)} size="row" />
          <h2 class="pr-prompt__title" id={id}>
            {t("popup-already-saved")}
          </h2>
        </div>
        <p class="pr-note">{offer.item.name}</p>
        {site}
        {waiting}
        <div class="pr-prompt__actions">
          <Button variant="quiet" onClick={() => { onDone(""); }}>
            {t("dialog-close")}
          </Button>
        </div>
      </section>
    );
  }
  const update = offer.kind === "update";
  // The password belongs to another site's item: the page may be a copy of
  // that site (spec/protocol.md §13). Then no answer is the main one.
  const reused = offer.reused ?? [];
  return (
    <section class="pr-prompt" aria-labelledby={id} onKeyDownCapture={guard.onKeyDownCapture}>
      <div class="pr-prompt__head">
        <Sigil source={svg(update ? offer.item.sigilSvg : from.sigilSvg)} size="row" />
        <h2 class="pr-prompt__title" id={id}>
          {update ? t("popup-update-question", { name: offer.item.name }) : t("popup-save-question")}
        </h2>
      </div>
      {site}
      {reused.length === 0 ? null : (
        <div class="pr-prompt__reuse" role="alert">
          <h3 class="pr-confirm__title">
            <span class="pr-confirm__mark">
              <Icon name="warning" size="sm" />
            </span>
            <span>{t("popup-reuse-title")}</span>
          </h3>
          <p class="pr-confirm__body">{t("popup-reuse-body")}</p>
          <dl class="pr-confirm__hosts">
            {reused.slice(0, 3).map((r) => (
              <Fragment key={r.item.id}>
                <dt>{t("popup-reuse-item", { name: r.item.name })}</dt>
                <dd>{r.saved === undefined ? "–" : <SiteCompared site={r.saved} other={r.current} />}</dd>
              </Fragment>
            ))}
            <dt>{t(from.here ? "popup-host-page" : "popup-save-site")}</dt>
            <dd>
              <SiteCompared site={reused[0]?.current ?? ""} other={reused[0]?.saved ?? reused[0]?.current ?? ""} />
            </dd>
          </dl>
        </div>
      )}
      <InputField label={t("field-username")} value={username} onInput={setUsername} />
      <Field label={t("field-password")} value={MASK} />
      <div class="pr-prompt__actions">
        <Button variant={reused.length === 0 ? "filled" : "ruled"} data-guard="" onClick={guard.guarded(() => void answer("save"))}>
          {update ? t("popup-update") : t("popup-save")}
        </Button>
        <div class="pr-prompt__quiet">
          <Button variant="quiet" data-guard="" onClick={guard.guarded(() => void answer("notNow"))}>
            {t("popup-not-now")}
          </Button>
          <span aria-hidden="true">·</span>
          <Button variant="quiet" data-guard="" onClick={guard.guarded(() => void answer("never"))}>
            {t("popup-never-for-site")}
          </Button>
        </div>
      </div>
      {waiting}
    </section>
  );
}
