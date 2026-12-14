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
import type { ItemDetail, ShownItem } from "../shared/protocol";
import { Button, Chip, Dialog, EntryRow, Field, HostName, Icon, ReachLine, reachMode, Sigil, TotpCode, useLocale, type SigilSource } from "../ui";
import { l10n } from "../app/boot";
import { copyText, fieldLabel, fieldOf, fieldValue } from "../app/secrets";
import { failureText, formatDate } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import { Attachments } from "./Attachments";
import { Editor } from "./Editor";
import type { Say } from "./Shell";

const VIEWS: readonly { view: ListView; text: AppTextId | "popup-chip-codes" }[] = [
  { view: "all", text: "vault-view-all" },
  { view: "favorites", text: "vault-view-favorites" },
  { view: "codes", text: "popup-chip-codes" },
  { view: "cards", text: "vault-view-cards" },
  { view: "notes", text: "vault-view-notes" },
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
const KEY_TEMPLATES: ReadonlySet<string> = new Set(["api"]);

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

/** What the vault page opens with, from its address (#item=, #edit=, #new=). */
export type Route = { open: string; edit: boolean } | { create: string | null } | null;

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

  const mode = reachMode(value);
  const query = value.replace(/^[>#+]\s*/, "").trim();
  const lineTag = mode === "tag" && query !== "" ? query : undefined;
  const filter = { view, sort, tag: tag, template: undefined };

  useEffect(() => {
    request("vault.tags", {}).then(setTags, () => {
      setTags([]);
    });
  }, [reload]);

  useEffect(() => {
    let live = true;
    // The search keeps to the chosen view and tag (critique 1, M5).
    const load =
      mode === "search" && query !== ""
        ? request("vault.search", { query, filter })
        : lineTag !== undefined
          ? request("vault.tagged", { prefix: lineTag })
          : request("vault.list", { filter });
    load.then(
      (r) => {
        if (!live) return;
        const searching = mode === "search" && query !== "";
        setItems(sort === "name" && !searching ? byName(r, locale) : r);
        document.body.dataset["ready"] = "items";
      },
      (e: unknown) => {
        if (live) say(failureText(l10n, e));
      },
    );
    return () => {
      live = false;
    };
  }, [mode, query, view, sort, tag, lineTag, reload]);

  const list = items ?? [];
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
  const rowId = (i: number) => `${listId}-o${String(i)}`;

  useEffect(() => {
    const row = selected < 0 ? null : document.getElementById(rowId(selected));
    row?.scrollIntoView({ block: "nearest" });
  }, [selected]);

  const open = (i: number) => {
    const item = list[i];
    setIndex(i);
    if (item === undefined || editing) return;
    setOpenId(item.id);
  };

  const copy = async (item: ShownItem, kind: "password" | "username" | "code") => {
    try {
      let text: string | undefined;
      if (kind === "code") {
        if (!item.hasTotp) {
          say(t("popup-no-code"));
          return;
        }
        text = (await request("totp.code", { id: item.id })).code;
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
      await copyText(text);
      say(t("popup-copied-uncleared"), "copied");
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

  const closeEditor = (saved: ItemDetail | undefined) => {
    setEditing(false);
    setCreating(undefined);
    if (saved !== undefined) {
      setOpenId(saved.item.summary.id);
      setReload((r) => r + 1);
      say(t("settings-saved"));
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
            {tags.slice(0, TAG_CHIPS).map((x) => (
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
        {items !== undefined && list.length === 0 ? <p class="pr-vault__empty">{t("health-none")}</p> : null}
        <div id={listId} role="listbox" aria-label={t("popup-result-count", { count: list.length })}>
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
                  leading={<Sigil source={svg(item.sigilSvg)} size="row" />}
                  title={item.name}
                  {...(item.subtitle === undefined ? {} : { detail: item.subtitle })}
                  selected={i === selected}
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
            onEdit={setEditing}
            onCloseEditor={closeEditor}
            onBack={() => {
              setOpenId(undefined);
              inputRef.current?.focus();
            }}
            onChanged={() => {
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
  onEdit: (on: boolean) => void;
  onCloseEditor: (saved: ItemDetail | undefined) => void;
  onBack: () => void;
  onChanged: () => void;
}

function ItemPane({ id, say, editing, onEdit, onCloseEditor, onBack, onChanged }: PaneProps) {
  const t = useAppText();
  const locale = useLocale();
  const [detail, setDetail] = useState<ItemDetail | undefined>(undefined);
  const [history, setHistory] = useState<Revision[]>([]);
  const [code, setCode] = useState<{ code: string; remaining: number; period: number } | undefined>(undefined);
  const [tick, setTick] = useState(0);
  const [confirm, setConfirm] = useState<"trash" | "delete" | undefined>(undefined);

  useEffect(() => {
    let live = true;
    request("vault.get", { id }).then(
      (d) => {
        if (!live) return;
        setDetail(d);
        document.body.dataset["ready"] = "item";
      },
      (e: unknown) => {
        if (live) say(failureText(l10n, e));
      },
    );
    request("vault.history", { id }).then(
      (h) => {
        if (live) setHistory(h);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [id, tick]);

  useEffect(() => {
    if (detail?.item.summary.hasTotp !== true) return;
    let live = true;
    request("totp.code", { id }).then(
      (c) => {
        if (live) setCode(c);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [detail]);

  if (detail === undefined) return <p class="pr-vault__empty">{t("common-loading")}</p>;
  if (editing) return <Editor detail={detail} onClose={onCloseEditor} />;
  const item = detail.item;
  const s = item.summary;
  const copied = (v: string) => {
    void copyText(v).then(() => {
      say(t("popup-copied-uncleared"), "copied");
    });
  };
  const access = item.fields.filter((f) => f.section === undefined && (f.kind === "username" || f.kind === "password" || f.kind === "email"));
  const more = item.fields.filter((f) => !access.includes(f) && f.kind !== "totp");

  const fieldRow = (f: FieldView) => {
    const label = fieldLabel(t, f);
    if (f.value.kind === "linked") return <Field key={f.fieldId} label={label} value={f.value.broken ? "—" : "→"} />;
    if (f.value.kind === "hidden") return <Field key={f.fieldId} label={label} value="" secret load={() => fieldValue(f)} onCopy={copied} />;
    return <Field key={f.fieldId} label={label} value={f.value.value} mono={isMono(f, s.template)} onCopy={copied} />;
  };

  const restore = async (revision: number) => {
    try {
      await request("vault.restoreRevision", { id: s.id, revision });
      say(t("vault-history-entry.restored", { revision }));
      setTick((x) => x + 1);
      onChanged();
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
            {s.name}
          </h2>
          {s.host === undefined ? null : <HostName host={s.host} registrable={s.sigil.kind === "web" ? s.sigil.key : s.host} />}
        </div>
      </header>
      <div class="pr-actions">
        {s.trashedAt === undefined ? (
          <Button
            variant="ruled"
            onClick={() => {
              onEdit(true);
            }}
          >
            {t("vault-edit")}
          </Button>
        ) : null}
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
        {s.trashedAt === undefined ? (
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
      {item.conflicts.length === 0 ? null : (
        <p class="pr-item__banner">
          <Icon name="warning" size="sm" />
          <span>{t("vault-conflict")}</span>
        </p>
      )}
      {item.uris.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-addresses")}</h3>
          <ul class="pr-item__list">
            {item.uris.map((u) => (
              <li key={u.uri} class="pr-mono">
                {u.uri}
              </li>
            ))}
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
      {s.trashedAt !== undefined && item.attachments.length === 0 ? null : (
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
      {history.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-history")}</h3>
          <ol class="pr-item__list pr-history">
            {history.map((r) => (
              <li key={r.revision} class="pr-history__entry">
                <span class="pr-secondary">{t("vault-history-entry", { revision: r.revision, date: formatDate(locale, r.modifiedAt) })}</span>
                {r.revision === item.revision ? (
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
