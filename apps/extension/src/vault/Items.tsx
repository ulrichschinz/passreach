// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Vault items (docs/09 §6.3): left the Reichweite line, the view chips and
// the user's tags, a quiet sort switch and the list grouped by initial
// letter with sticky letters; right the item. Two columns from 720 px
// (45 em), else one, with the item replacing the list. Keys as in the
// popup: arrows move, Enter opens, Alt+P / Alt+U / Alt+C copy, Esc goes
// back. Editing happens in place (Editor.tsx).
//
// What the list shows and what the detail shows always agree (critique 1,
// M5): the search keeps to the chosen view and tag, an open item that
// leaves the list closes, and in two columns the selection is the open
// item.

import type { TargetedKeyboardEvent } from "preact";
import { useEffect, useId, useRef, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { FieldView, ListView, Revision, SortOrder, TagCount } from "../shared/core";
import { neverRead, rowText } from "../shared/damaged";
import type { ItemDetail, ShownItem } from "../shared/protocol";
import { Button, Chip, Dialog, EntryRow, Field, HostName, Icon, InputField, ListSigil, ReachLine, reachMode, Sigil, TotpCode, useLocale, type SigilSource } from "../ui";
import { l10n } from "../app/boot";
import { asksAgain, confirmed } from "../app/PasswordDialog";
import { copiedText, copyText, fieldLabel, fieldOf, fieldValue } from "../app/secrets";
import { useItemsLoad } from "../app/follow";
import { failureText, formatDate } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import { Attachments } from "./Attachments";
import { ConflictItems, Conflicts } from "./Conflicts";
import { draftOf, Editor, formOf, type SaveMet } from "./Editor";
import { changeTags, emptyText, openable, parseTags } from "./listing";
import type { Say } from "./Shell";

const VIEWS: readonly { view: ListView; text: AppTextId | "popup-chip-codes" }[] = [
  { view: "all", text: "vault-view-all" },
  { view: "favorites", text: "vault-view-favorites" },
  { view: "codes", text: "popup-chip-codes" },
  { view: "cards", text: "vault-view-cards" },
  { view: "passkeys", text: "vault-view-passkeys" },
  { view: "notes", text: "vault-view-notes" },
  { view: "archive", text: "vault-view-archive" },
  { view: "trash", text: "vault-view-trash" },
];
const SORTS: readonly { sort: SortOrder; text: AppTextId }[] = [
  { sort: "name", text: "vault-sort-name" },
  { sort: "lastUsed", text: "vault-sort-last-used" },
  { sort: "modified", text: "vault-sort-modified" },
];
/** Tags shown as chips; the rest stays reachable with `#tag` in the line. */
const TAG_CHIPS = 6;
/** Field kinds whose values are keys, codes or addresses: the mono face (09 §3). */
const MONO_KINDS: ReadonlySet<string> = new Set(["url", "card_number", "iban", "secret", "ssh_private", "ssh_public", "cvv", "pin"]);
/** Templates whose user-name field holds a key id (09 §3: keys in mono). */
const KEY_TEMPLATES: ReadonlySet<string> = new Set(["api", "api-access"]);

const svg = (s: string): SigilSource => ({ kind: "svg", svg: s });

function initial(name: string, locale: string): string {
  const c = name.trim().charAt(0).toLocaleUpperCase(locale);
  return /\p{L}/u.test(c) ? c : "#";
}

/** Name order as people read it: "API 2" before "API 10" (critique 1, m7). */
export function byName(items: readonly ShownItem[], locale: string): ShownItem[] {
  const collator = new Intl.Collator(locale, { numeric: true, sensitivity: "base" });
  return [...items].sort((a, b) => collator.compare(a.name, b.name));
}

/** Whether a field's value is shown in the mono face. */
export function isMono(field: Pick<FieldView, "kind">, template: string): boolean {
  return MONO_KINDS.has(field.kind) || (KEY_TEMPLATES.has(template) && field.kind === "username");
}

/** What the vault page opens with, from its address (#item=, #edit=, #address=, #new=). */
export type Route = { open: string; edit: boolean; address?: string } | { create: string | null } | null;

function useWide(): boolean {
  const query = "(min-width: 45em)";
  const [wide, setWide] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const m = window.matchMedia(query);
    const on = () => {
      setWide(m.matches);
    };
    m.addEventListener("change", on);
    return () => {
      m.removeEventListener("change", on);
    };
  }, []);
  return wide;
}

export function Items({ say, route }: { say: Say; route: Route }) {
  const t = useAppText();
  const locale = useLocale();
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const wide = useWide();
  const [value, setValue] = useState("");
  const [view, setView] = useState<ListView>("all");
  const [tag, setTag] = useState<string | undefined>(undefined);
  const [sort, setSort] = useState<SortOrder>("name");
  const [tags, setTags] = useState<TagCount[]>([]);
  const [items, setItems] = useState<ShownItem[] | undefined>(undefined);
  /** The keyboard selection; -1 is none (critique 1, m7). */
  const [index, setIndex] = useState(-1);
  const [openId, setOpenId] = useState<string | undefined>(route !== null && "open" in route ? route.open : undefined);
  const [editing, setEditing] = useState<boolean>(route !== null && ("create" in route || route.edit));
  const [creating, setCreating] = useState<string | null | undefined>(route !== null && "create" in route ? route.create : undefined);
  const [reload, setReload] = useState(0);
  /** Bulk mode: the chosen item ids, or undefined when not selecting. */
  const [chosen, setChosen] = useState<ReadonlySet<string> | undefined>(undefined);
  const [bulkTag, setBulkTag] = useState<"tag" | "untag" | undefined>(undefined);
  const [bulkTagText, setBulkTagText] = useState("");
  const [bulkConfirm, setBulkConfirm] = useState<"trash" | "empty" | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [allTags, setAllTags] = useState(false);

  const mode = reachMode(value);
  const query = value.replace(/^[>#+]\s*/, "").trim();
  const lineTag = mode === "tag" && query !== "" ? query : undefined;
  const filter = { view, sort, tag: tag, template: undefined };

  useItemsLoad(async (live) => {
    const r = await request("vault.tags", {}).catch(() => []);
    if (live()) setTags(r);
  }, [reload]);

  /** The item the keyboard selection is on, for a list that changes under it. */
  const selectedId = useRef<string | undefined>(undefined);
  useItemsLoad(
    async (live, again) => {
      const searching = mode === "search" && query !== "";
      try {
        // The search keeps to the chosen view and tag (critique 1, M5).
        const r = await (searching ? request("vault.search", { query, filter }) : lineTag !== undefined ? request("vault.tagged", { prefix: lineTag }) : request("vault.list", { filter }));
        if (!live()) return;
        const next = sort === "name" && !searching ? byName(r, locale) : r;
        if (again) {
          // A change from elsewhere: selection and choice stay on the items
          // they were on, never on whatever took their place.
          const id = selectedId.current;
          setIndex(id === undefined ? -1 : next.findIndex((x) => x.id === id));
          setChosen((was) => (was === undefined ? was : new Set(next.map((x) => x.id).filter((x) => was.has(x)))));
        }
        setItems(next);
        document.body.dataset["ready"] = "items";
      } catch (e) {
        if (live()) say(failureText(l10n, e));
      }
    },
    [mode, query, view, sort, tag, lineTag, reload],
  );

  const list = items ?? [];

  // A new view or tag starts a new selection.
  useEffect(() => {
    if (chosen !== undefined) setChosen(new Set());
  }, [view, tag]);
  const openIndex = openId === undefined ? -1 : list.findIndex((x) => x.id === openId);

  // An open item that is not in the list any more closes, so the detail
  // never shows what the list does not (critique 1, M5). Not while editing
  // or creating: unsaved work is not thrown away by a filter.
  useEffect(() => {
    if (items === undefined || openId === undefined || editing) return;
    if (openIndex < 0) {
      setOpenId(undefined);
      setIndex(-1);
    }
  }, [items]);

  // In two columns the selection is the open item.
  const selected = wide && openIndex >= 0 ? openIndex : list.length === 0 || index < 0 ? -1 : Math.min(index, list.length - 1);
  selectedId.current = list[selected]?.id;
  const rowId = (i: number) => `${listId}-o${String(i)}`;

  useEffect(() => {
    const row = selected < 0 ? null : document.getElementById(rowId(selected));
    row?.scrollIntoView({ block: "nearest" });
  }, [selected]);

  const open = (i: number) => {
    const item = list[i];
    setIndex(i);
    if (item === undefined || editing) return;
    if (chosen !== undefined) {
      // From the latest set: two quick clicks both count.
      setChosen((was) => {
        const next = new Set(was);
        if (next.has(item.id)) next.delete(item.id);
        else next.add(item.id);
        return next;
      });
      return;
    }
    setOpenId(item.id);
  };

  /** Runs one change per chosen item; reports how many worked and the first failure. */
  const bulk = async (change: (id: string) => Promise<unknown>) => {
    if (chosen === undefined || chosen.size === 0 || busy) return;
    setBusy(true);
    let done = 0;
    let failure: unknown;
    for (const id of chosen) {
      try {
        await change(id);
        done += 1;
      } catch (e) {
        failure ??= e;
      }
    }
    setBusy(false);
    setBulkConfirm(undefined);
    setBulkTag(undefined);
    setChosen(new Set());
    setReload((r) => r + 1);
    if (failure !== undefined) say(failureText(l10n, failure));
    else say(t("vault-bulk.changed", { count: done }));
  };

  const retag = async (id: string, tag: string, add: boolean) => {
    const detail = await request("vault.get", { id });
    const form = formOf(detail);
    const draft = draftOf({ ...form, tags: changeTags(detail.item.summary.tags, tag, add).join(", ") }, detail);
    await request("vault.update", { id, revision: detail.item.revision, draft });
  };

  const emptyTrash = async () => {
    setBulkConfirm(undefined);
    try {
      const count = await request("vault.emptyTrash", {});
      say(t("vault-trash-empty.done", { count }));
      setOpenId(undefined);
      setReload((r) => r + 1);
    } catch (e) {
      say(failureText(l10n, e));
    }
  };

  const copy = async (item: ShownItem, kind: "password" | "username" | "code") => {
    try {
      let text: string | undefined;
      if (kind === "code") {
        if (!item.hasTotp) {
          say(t("popup-no-code"));
          return;
        }
        text = (await confirmed(() => request("totp.code", { id: item.id }))).code;
      } else {
        const detail = await request("vault.get", { id: item.id });
        const field = fieldOf(detail.item, kind);
        text = field === undefined ? undefined : await fieldValue(field);
      }
      if (text === undefined || text === "") {
        // No such field in this entry; that is no missing feature (critique 1, m1).
        say(t(kind === "password" ? "popup-no-field.password" : "popup-no-field.username"));
        return;
      }
      say(copiedText(t, await copyText(text)), "copied");
    } catch (e) {
      say(failureText(l10n, e));
    }
  };

  const onKeyDown = (e: TargetedKeyboardEvent<HTMLInputElement>) => {
    const current = selected < 0 ? undefined : list[selected];
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (list.length === 0) return;
      const next = selected < 0 ? (e.key === "ArrowDown" ? 0 : list.length - 1) : (selected + (e.key === "ArrowDown" ? 1 : -1) + list.length) % list.length;
      // Two columns: the detail follows the selection.
      if (wide) open(next);
      else setIndex(next);
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (current === undefined) say(t("popup-select-first"));
      else open(selected);
    } else if (e.key === "Escape") {
      e.preventDefault();
      if (openId !== undefined && !editing) setOpenId(undefined);
      else if (chosen !== undefined && value === "") setChosen(undefined);
      else setValue("");
    } else if (e.altKey) {
      const k = e.code.replace(/^Key/, "").toLowerCase();
      if (!["p", "u", "c"].includes(k)) return;
      e.preventDefault();
      if (current === undefined) say(t("popup-select-first"));
      else void copy(current, k === "p" ? "password" : k === "u" ? "username" : "code");
    }
  };

  const groups: { letter: string; rows: { item: ShownItem; i: number }[] }[] = [];
  list.forEach((item, i) => {
    const letter = sort === "name" && mode === "search" && query === "" ? initial(item.name, locale) : "";
    const last = groups.at(-1);
    if (last?.letter === letter) last.rows.push({ item, i });
    else groups.push({ letter, rows: [{ item, i }] });
  });

  const closeEditor = (saved: ItemDetail | undefined, met: SaveMet) => {
    setEditing(false);
    setCreating(undefined);
    if (saved !== undefined) {
      setOpenId(saved.item.summary.id);
      setReload((r) => r + 1);
      // Another change came in while the form was open and stays (ADR 0730).
      const text = t(met.conflict ? "vault-conflict-saved" : "settings-saved");
      say(met.kept ? `${text} ${t("vault-conflict-kept")}` : text);
    }
    if (window.location.hash !== "") history.replaceState(null, "", window.location.pathname + window.location.search);
    inputRef.current?.focus();
  };

  const showing = openId !== undefined || creating !== undefined ? "detail" : "list";
  return (
    <div class="pr-vault" data-showing={showing}>
      <section class="pr-vault__list" aria-label={t("vault-title")}>
        <div class="pr-vault__top">
          <div class="pr-vault__reach">
            <ReachLine
              inputRef={inputRef}
              value={value}
              autoFocus={creating === undefined && !editing}
              onInput={(v) => {
                setValue(v);
                setIndex(v.trim() === "" ? -1 : 0);
              }}
              onKeyDown={onKeyDown}
              listId={listId}
              activeId={selected < 0 ? undefined : rowId(selected)}
              expanded={list.length > 0}
            />
          </div>
          {/* One line each, scrolling sideways when narrow (critique 1, M12). */}
          <div class="pr-vault__chips" role="group" aria-label={t("vault-title")}>
            {VIEWS.map((v) => (
              <Chip
                key={v.view}
                pressed={view === v.view && tag === undefined}
                onClick={() => {
                  setView(v.view);
                  setTag(undefined);
                  setIndex(-1);
                }}
              >
                {t(v.text)}
              </Chip>
            ))}
            {(allTags ? tags : tags.slice(0, TAG_CHIPS)).map((x) => (
              <Chip
                key={x.tag}
                icon="hash"
                count={x.count}
                pressed={tag === x.tag}
                onClick={() => {
                  setTag(tag === x.tag ? undefined : x.tag);
                  setView("all");
                  setIndex(-1);
                }}
              >
                {x.tag}
              </Chip>
            ))}
            {tags.length > TAG_CHIPS ? (
              <Button variant="quiet" onClick={() => { setAllTags((a) => !a); }}>
                {allTags ? t("vault-tags-less") : t("vault-tags-more", { count: tags.length })}
              </Button>
            ) : null}
          </div>
          <div class="pr-vault__sort" role="group" aria-label={t("vault-sort")}>
            <span class="pr-vault__sort-label">{t("vault-sort")}</span>
            {SORTS.map((s) => (
              <Button
                key={s.sort}
                variant="quiet"
                aria-pressed={sort === s.sort ? "true" : "false"}
                onClick={() => {
                  setSort(s.sort);
                  setIndex(-1);
                }}
              >
                {t(s.text)}
              </Button>
            ))}
          </div>
        </div>
        <ConflictItems
          reload={reload}
          onOpen={(item) => {
            if (editing) return;
            setValue("");
            setTag(undefined);
            setView(item.archived ? "archive" : "all");
            setChosen(undefined);
            setOpenId(item.id);
          }}
        />
        <div class="pr-vault__bulk" role="toolbar" aria-label={t("vault-bulk")}>
          {chosen === undefined ? (
            <>
              <Button
                variant="ruled"
                icon="plus"
                disabled={editing || creating !== undefined}
                onClick={() => {
                  setOpenId(undefined);
                  setCreating(null);
                  setEditing(true);
                }}
              >
                {t("vault-new")}
              </Button>
              <Button variant="quiet" icon="check" disabled={list.length === 0} onClick={() => { setChosen(new Set()); setOpenId(undefined); }}>
                {t("vault-bulk")}
              </Button>
              {view === "trash" && tag === undefined && list.length > 0 ? (
                <Button variant="quiet" tone="danger" onClick={() => { setBulkConfirm("empty"); }}>
                  {t("vault-trash-empty")}
                </Button>
              ) : null}
            </>
          ) : (
            <>
              <span class="pr-vault__bulk-count" aria-live="polite">{t("vault-bulk.count", { count: chosen.size })}</span>
              <Button variant="quiet" onClick={() => { setChosen(chosen.size === list.length ? new Set() : new Set(list.map((x) => x.id))); }}>
                {chosen.size === list.length && list.length > 0 ? t("vault-bulk.none") : t("vault-bulk.all")}
              </Button>
              {view === "trash" ? (
                <>
                  <Button variant="ruled" disabled={chosen.size === 0 || busy} onClick={() => void bulk((id) => request("vault.restore", { id }))}>
                    {t("vault-edit.restore")}
                  </Button>
                </>
              ) : (
                <>
                  <Button variant="quiet" disabled={chosen.size === 0 || busy} onClick={() => void bulk((id) => request("vault.archive", { id, archived: view !== "archive" }))}>
                    {view === "archive" ? t("vault-archive-remove") : t("vault-archive-add")}
                  </Button>
                  <Button variant="quiet" icon="hash" disabled={chosen.size === 0 || busy} onClick={() => { setBulkTag("tag"); setBulkTagText(tag ?? ""); }}>
                    {t("vault-bulk.tag")}
                  </Button>
                  <Button variant="quiet" disabled={chosen.size === 0 || busy} onClick={() => { setBulkTag("untag"); setBulkTagText(tag ?? ""); }}>
                    {t("vault-bulk.untag")}
                  </Button>
                  <Button variant="quiet" tone="danger" disabled={chosen.size === 0 || busy} onClick={() => { setBulkConfirm("trash"); }}>
                    {t("vault-bulk.trash")}
                  </Button>
                </>
              )}
              <Button variant="ruled" onClick={() => { setChosen(undefined); }}>
                {t("vault-bulk.done")}
              </Button>
            </>
          )}
        </div>
        {bulkTag === undefined ? null : (
          <Dialog
            open
            title={t(bulkTag === "tag" ? "vault-bulk.tag" : "vault-bulk.untag")}
            onClose={() => { setBulkTag(undefined); }}
            actions={
              <>
                <Button
                  variant="ruled"
                  disabled={busy || parseTags(bulkTagText).length === 0}
                  onClick={() => {
                    const wanted = parseTags(bulkTagText);
                    void bulk(async (id) => {
                      for (const x of wanted) await retag(id, x, bulkTag === "tag");
                    });
                  }}
                >
                  {t("vault-bulk.apply")}
                </Button>
                <Button variant="quiet" onClick={() => { setBulkTag(undefined); }}>
                  {t("common-cancel")}
                </Button>
              </>
            }
          >
            <InputField label={t("vault-bulk.tag-label")} note={t("vault-edit-tags.note")} value={bulkTagText} autoFocus onInput={setBulkTagText} />
            {tags.length === 0 ? null : (
              <div class="pr-vault__chips" role="group" aria-label={t("vault-section-tags")}>
                {tags.map((x) => (
                  <Chip key={x.tag} icon="hash" pressed={parseTags(bulkTagText).includes(x.tag)} onClick={() => { setBulkTagText(x.tag); }}>
                    {x.tag}
                  </Chip>
                ))}
              </div>
            )}
          </Dialog>
        )}
        {bulkConfirm === undefined ? null : (
          <Dialog
            open
            title={bulkConfirm === "trash" ? t("vault-bulk.trash-title", { count: chosen?.size ?? 0 }) : t("vault-trash-empty.title")}
            onClose={() => { setBulkConfirm(undefined); }}
            actions={
              <>
                <Button
                  variant="ruled"
                  tone="danger"
                  disabled={busy}
                  onClick={() => {
                    if (bulkConfirm === "trash") void bulk((id) => request("vault.trash", { id }));
                    else void emptyTrash();
                  }}
                >
                  {bulkConfirm === "trash" ? t("vault-bulk.trash") : t("vault-trash-empty")}
                </Button>
                <Button variant="quiet" autoFocus onClick={() => { setBulkConfirm(undefined); }}>
                  {t("common-cancel")}
                </Button>
              </>
            }
          >
            <p class="pr-note">{bulkConfirm === "trash" ? t("vault-bulk.trash-body") : t("vault-trash-empty.body", { count: list.length })}</p>
          </Dialog>
        )}
        {items !== undefined && list.length === 0 ? <p class="pr-vault__empty">{t(emptyText(view, mode === "search" && query !== "", tag !== undefined || lineTag !== undefined))}</p> : null}
        <div id={listId} role="listbox" aria-multiselectable={chosen === undefined ? undefined : "true"} aria-label={t("popup-result-count", { count: list.length })}>
          {groups.map((g, gi) => (
            <div key={`${g.letter}-${String(gi)}`} role="group" aria-label={g.letter === "" ? undefined : g.letter}>
              {g.letter === "" ? null : (
                <p class="pr-vault__letter" aria-hidden="true">
                  {g.letter}
                </p>
              )}
              {g.rows.map(({ item, i }) => (
                <EntryRow
                  key={item.id}
                  id={rowId(i)}
                  leading={
                    chosen === undefined ? (
                      <ListSigil source={svg(item.sigilSvg)} size="row" />
                    ) : (
                      <span class="pr-vault__check" data-checked={chosen.has(item.id) ? "true" : "false"}>
                        {chosen.has(item.id) ? <Icon name="check" size="sm" label={t("vault-bulk.select-item", { name: rowText(item, t("item-damaged")).title })} /> : null}
                      </span>
                    )
                  }
                  {...rowText(item, t("item-damaged"))}
                  selected={chosen === undefined ? i === selected : chosen.has(item.id)}
                  onPointerSelect={() => {
                    if (!wide) setIndex(i);
                  }}
                  onActivate={() => {
                    open(i);
                  }}
                />
              ))}
            </div>
          ))}
        </div>
      </section>
      {/* No live region: the detail holds secrets and a ticking code (critique 1, M6). */}
      <section class="pr-vault__detail" aria-label={t("vault-select")}>
        {creating !== undefined ? (
          <Editor key="new" create={creating} onClose={closeEditor} />
        ) : openId === undefined ? (
          <p class="pr-vault__empty">{t("vault-select")}</p>
        ) : (
          <ItemPane
            key={`${openId}-${String(reload)}`}
            id={openId}
            say={say}
            editing={editing}
            {...(route !== null && "open" in route && route.open === openId && route.address !== undefined ? { address: route.address } : {})}
            onEdit={setEditing}
            onCloseEditor={closeEditor}
            onBack={() => {
              setOpenId(undefined);
              inputRef.current?.focus();
            }}
            onChanged={() => {
              setReload((r) => r + 1);
            }}
            onOpen={(id) => {
              setOpenId(id);
              setReload((r) => r + 1);
            }}
          />
        )}
      </section>
    </div>
  );
}

interface PaneProps {
  id: string;
  say: Say;
  editing: boolean;
  /** A page to add as an address while editing (from the popup). */
  address?: string;
  onEdit: (on: boolean) => void;
  onCloseEditor: (saved: ItemDetail | undefined, met: SaveMet) => void;
  onBack: () => void;
  onChanged: () => void;
  /** Opens another item (the copy after Duplicate). */
  onOpen: (id: string) => void;
}

function ItemPane({ id, say, editing, address, onEdit, onCloseEditor, onBack, onChanged, onOpen }: PaneProps) {
  const t = useAppText();
  const locale = useLocale();
  const [detail, setDetail] = useState<ItemDetail | undefined>(undefined);
  const [history, setHistory] = useState<Revision[]>([]);
  const [code, setCode] = useState<{ code: string; remaining: number; period: number } | undefined>(undefined);
  const [tick, setTick] = useState(0);
  const [confirm, setConfirm] = useState<"trash" | "delete" | undefined>(undefined);
  /** Who wrote the version that cannot be read, once the device list is there. */
  const [writer, setWriter] = useState<string | undefined>(undefined);
  const damagedBy = detail?.item.summary.damagedBy;
  useEffect(() => {
    setWriter(undefined);
    if (damagedBy === undefined) return;
    let live = true;
    request("devices.list", {}).then(
      (all) => {
        if (live) setWriter(all.find((d) => d.id === damagedBy)?.name);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [damagedBy]);

  // A sync or another page can change the item while it is shown.
  useItemsLoad(
    async (live, again) => {
      const history = request("vault.history", { id }).then(
        (h) => {
          if (live()) setHistory(h);
        },
        () => undefined,
      );
      try {
        const d = await request("vault.get", { id });
        if (!live()) return;
        setDetail(d);
        document.body.dataset["ready"] = "item";
      } catch (e) {
        // Deleted here or elsewhere: the list closes the item, no error to tell.
        if (live() && !again) say(failureText(l10n, e));
      }
      await history;
    },
    [id, tick],
  );

  // The live code: fetched again when its period ends, so it never goes stale.
  const [codeTurn, setCodeTurn] = useState(0);
  /** An "ask again" item: the code shows only after the master password, and only on a click. */
  const [codeAsks, setCodeAsks] = useState(false);
  useEffect(() => {
    if (detail?.item.summary.hasTotp !== true) return;
    let live = true;
    let timer: number | undefined;
    request("totp.code", { id }).then(
      (c) => {
        if (!live) return;
        setCode(c);
        setCodeAsks(false);
        timer = window.setTimeout(() => {
          setCodeTurn((x) => x + 1);
        }, Math.max(1, c.remaining) * 1000 + 50);
      },
      (e: unknown) => {
        if (!live) return;
        setCode(undefined);
        setCodeAsks(asksAgain(e));
      },
    );
    return () => {
      live = false;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [detail, codeTurn]);

  if (detail === undefined) return <p class="pr-vault__empty">{t("common-loading")}</p>;
  if (editing) return <Editor detail={detail} {...(address === undefined ? {} : { address })} onClose={onCloseEditor} />;
  const item = detail.item;
  const s = item.summary;
  const unread = neverRead(s);
  const copied = (v: string) => {
    void copyText(v).then((until) => {
      say(copiedText(t, until), "copied");
    });
  };
  const access = item.fields.filter((f) => f.section === undefined && (f.kind === "username" || f.kind === "password" || f.kind === "email"));
  const more = item.fields.filter((f) => !access.includes(f) && f.kind !== "totp");

  const fieldRow = (f: FieldView) => {
    const label = fieldLabel(t, f);
    if (f.value.kind === "linked") return <Field key={f.fieldId} label={label} value={f.value.broken ? "—" : "→"} />;
    if (f.value.kind === "hidden") return <Field key={`${f.fieldId}-${String(item.revision)}`} label={label} value="" secret load={() => fieldValue(f)} onCopy={copied} />;
    return <Field key={f.fieldId} label={label} value={f.value.value} mono={isMono(f, s.template)} onCopy={copied} />;
  };

  const restore = async (revision: number) => {
    try {
      await confirmed(() => request("vault.restoreRevision", { id: s.id, revision }));
      say(t("vault-history-entry.restored", { revision }));
      setTick((x) => x + 1);
      onChanged();
    } catch (e) {
      say(failureText(l10n, e));
    }
  };

  const archive = async () => {
    try {
      await request("vault.archive", { id: s.id, archived: !s.archived });
      say(t(s.archived ? "vault-archive-remove" : "vault-archive-add"));
      setTick((x) => x + 1);
      onChanged();
    } catch (e) {
      say(failureText(l10n, e));
    }
  };

  const duplicate = async () => {
    try {
      const copy = await request("vault.duplicate", { id: s.id });
      say(t("vault-duplicated"));
      onOpen(copy.item.summary.id);
    } catch (e) {
      say(failureText(l10n, e));
    }
  };

  /** Trash, restore or delete for good; the list and the pane follow. */
  const lifecycle = async (what: "trash" | "restore" | "delete") => {
    setConfirm(undefined);
    try {
      if (what === "trash") await request("vault.trash", { id: s.id });
      else if (what === "restore") await request("vault.restore", { id: s.id });
      else await request("vault.deleteForever", { id: s.id });
      say(t(what === "trash" ? "vault-edit.trashed" : what === "restore" ? "vault-edit.restored" : "vault-edit.deleted"));
      onChanged();
      if (what === "delete") onBack();
      else setTick((x) => x + 1);
    } catch (e) {
      say(failureText(l10n, e));
    }
  };

  return (
    <article class="pr-item" aria-labelledby={`item-${s.id}`}>
      <div class="pr-vault__back">
        <Button variant="quiet" onClick={onBack}>
          {t("setup-back")}
        </Button>
      </div>
      <header class="pr-item__head">
        <Sigil source={svg(detail.sigilSvg)} size="detail" />
        <div>
          <h2 class="pr-item__name" id={`item-${s.id}`}>
            {rowText(s, t("item-damaged")).title}
          </h2>
          {s.host === undefined ? null : <HostName host={s.host} registrable={s.sigil.kind === "web" ? s.sigil.key : s.host} />}
        </div>
      </header>
      {s.damagedBy === undefined ? null : (
        <p class="pr-note">
          <Icon name="warning" size="sm" /> {t(unread ? "item-unreadable" : "item-damaged-by", { device: writer ?? t("vault-history-entry.unknown-device") })}
        </p>
      )}
      <div class="pr-actions">
        {s.trashedAt === undefined && !unread ? (
          <Button
            variant="ruled"
            onClick={() => {
              onEdit(true);
            }}
          >
            {t("vault-edit")}
          </Button>
        ) : null}
        {unread ? null : (
          <Button
            variant="quiet"
            onClick={() => {
              void request("vault.favorite", { id: s.id, favorite: !s.favorite }).then(() => {
                setTick((x) => x + 1);
                onChanged();
              });
            }}
          >
            {s.favorite ? t("vault-favorite-remove") : t("vault-favorite-add")}
          </Button>
        )}
        {s.trashedAt === undefined && !unread ? (
          <>
            <Button variant="quiet" onClick={() => { void archive(); }}>
              {s.archived ? t("vault-archive-remove") : t("vault-archive-add")}
            </Button>
            <Button variant="quiet" icon="copy" onClick={() => { void duplicate(); }}>
              {t("vault-duplicate")}
            </Button>
          </>
        ) : null}
        {unread ? (
          <Button variant="ruled" tone="danger" onClick={() => { setConfirm("delete"); }}>
            {t("vault-edit.delete-forever")}
          </Button>
        ) : s.trashedAt === undefined ? (
          <Button variant="quiet" tone="danger" onClick={() => { setConfirm("trash"); }}>
            {t("vault-edit.trash")}
          </Button>
        ) : (
          <>
            <Button variant="ruled" onClick={() => { void lifecycle("restore"); }}>
              {t("vault-edit.restore")}
            </Button>
            <Button variant="quiet" tone="danger" onClick={() => { setConfirm("delete"); }}>
              {t("vault-edit.delete-forever")}
            </Button>
          </>
        )}
      </div>
      {confirm === undefined ? null : (
        <Dialog
          open
          title={t(confirm === "trash" ? "vault-edit.trash-title" : "vault-edit.delete-title")}
          onClose={() => { setConfirm(undefined); }}
          actions={
            <>
              <Button variant="ruled" tone="danger" onClick={() => { void lifecycle(confirm); }}>
                {t(confirm === "trash" ? "vault-edit.trash" : "vault-edit.delete-forever")}
              </Button>
              <Button variant="quiet" autoFocus onClick={() => { setConfirm(undefined); }}>
                {t("common-cancel")}
              </Button>
            </>
          }
        >
          <p class="pr-note">{t(confirm === "trash" ? "vault-edit.trash-body" : "vault-edit.delete-body")}</p>
        </Dialog>
      )}
      {s.trashedAt === undefined ? null : <p class="pr-item__banner">{t("vault-trashed", { date: formatDate(locale, s.trashedAt) })}</p>}
      {s.archived && s.trashedAt === undefined ? <p class="pr-item__banner">{t("vault-archived")}</p> : null}
      {s.tags.length === 0 ? null : (
        <ul class="pr-item__tags" aria-label={t("vault-section-tags")}>
          {s.tags.map((x) => (
            <li key={x} class="pr-tag">
              <Icon name="hash" size="sm" />
              {x}
            </li>
          ))}
        </ul>
      )}
      <Conflicts
        key={item.revision}
        item={item}
        locale={locale}
        say={say}
        onCopy={copied}
        onChanged={() => {
          setTick((x) => x + 1);
          onChanged();
        }}
      />
      {item.uris.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-addresses")}</h3>
          <ul class="pr-item__list">
            {item.uris.map((u) => {
              const href = openable(u.uri, u.matchMode);
              return (
                <li key={u.uri} class="pr-item__address">
                  <span class="pr-mono">{u.uri}</span>
                  {href === undefined ? null : (
                    <a class="pr-button pr-button--quiet" href={href} target="_blank" rel="noopener noreferrer" aria-label={t("vault-open-address.label", { address: u.uri })}>
                      {t("vault-open-address")}
                    </a>
                  )}
                </li>
              );
            })}
          </ul>
        </>
      )}
      {access.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-access")}</h3>
          {access.map(fieldRow)}
        </>
      )}
      {code === undefined ? null : (
        <>
          <h3 class="pr-heading">{t("totp-label")}</h3>
          <TotpCode code={code.code} period={code.period} remaining={code.remaining} onCopy={copied} />
        </>
      )}
      {!codeAsks ? null : (
        <>
          <h3 class="pr-heading">{t("totp-label")}</h3>
          <Button
            variant="ruled"
            onClick={() => {
              confirmed(() => request("totp.code", { id })).then(
                () => { setCodeTurn((x) => x + 1); },
                (e: unknown) => { if (!asksAgain(e)) say(failureText(l10n, e)); },
              );
            }}
          >
            {t("confirm-access.show-code")}
          </Button>
        </>
      )}
      {item.passkeys.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-passkeys")}</h3>
          <ul class="pr-item__list">
            {item.passkeys.map((p) => (
              <li key={p.credentialId}>
                <span class="pr-mono">{p.rpId}</span> <span class="pr-secondary">{p.userName}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      {more.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-fields")}</h3>
          {more.map(fieldRow)}
        </>
      )}
      {item.notes === "" ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-notes")}</h3>
          <p class="pr-item__notes">{item.notes}</p>
        </>
      )}
      {(s.trashedAt !== undefined || unread) && item.attachments.length === 0 ? null : (
        <Attachments
          itemId={s.id}
          attachments={item.attachments}
          locale={locale}
          say={say}
          onChanged={() => {
            setTick((x) => x + 1);
            onChanged();
          }}
        />
      )}
      {item.passwordHistory.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-password-history")}</h3>
          {item.passwordHistory.map((h, i) => (
            <Field
              key={`${String(h.replacedAt)}-${String(i)}`}
              label={t("vault-password-replaced", { date: formatDate(locale, h.replacedAt) })}
              value=""
              secret
              load={() => confirmed(() => request("vault.reveal", { handle: h.handle }))}
              onCopy={copied}
            />
          ))}
        </>
      )}
      {history.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-history")}</h3>
          <ol class="pr-item__list pr-history">
            {history.map((r) => (
              <li key={r.revision} class="pr-history__entry">
                <span class="pr-history__what">
                  <span class="pr-secondary">{t("vault-history-entry", { revision: r.revision, date: formatDate(locale, r.modifiedAt) })}</span>
                  <span class="pr-secondary pr-history__detail">
                    {t("vault-history-entry.by", { device: r.deviceName ?? t("vault-history-entry.unknown-device") })}
                    {r.changes.length === 0 ? null : ` · ${t("vault-history-change")}: ${r.changes.map((c) => historyChange(t, c)).join(", ")}`}
                  </span>
                </span>
                {r.current ? (
                  <span class="pr-tag">{t("vault-history-entry.current")}</span>
                ) : (
                  <Button variant="quiet" onClick={() => void restore(r.revision)}>
                    {t("vault-history-entry.restore")}
                  </Button>
                )}
              </li>
            ))}
          </ol>
        </>
      )}
    </article>
  );
}

/** A history change name in the user's language: key names are translated, field labels stay as written. */
function historyChange(t: (id: AppTextId) => string, change: string): string {
  const id = HISTORY_CHANGES[change];
  return id === undefined ? change : t(id);
}

const HISTORY_CHANGES: Partial<Record<string, AppTextId>> = {
  created: "vault-history-change.created",
  name: "vault-history-change.name",
  notes: "vault-history-change.notes",
  uris: "vault-history-change.uris",
  tags: "vault-history-change.tags",
  favorite: "vault-history-change.favorite",
  reprompt: "vault-history-change.reprompt",
  archived: "vault-history-change.archived",
  trashed: "vault-history-change.trashed",
  attachments: "vault-history-change.attachments",
  passkeys: "vault-history-change.passkeys",
};
