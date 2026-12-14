// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Vault items (docs/09 §6.3): left the Reichweite line, the view chips and
// the user's tags, a quiet sort switch and the list grouped by initial
// letter with sticky letters; right the item. Two columns from 720 px
// (45 em), else one, with the item replacing the list. Keys as in the
// popup: arrows move, Enter opens, Alt+P / Alt+U / Alt+C copy, Esc goes
// back. Editing in place is E-04.

import type { TargetedKeyboardEvent } from "preact";
import { useEffect, useId, useRef, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { ListView, Revision, SortOrder, TagCount } from "../shared/core";
import type { ItemDetail, ShownItem } from "../shared/protocol";
import { Button, Chip, EntryRow, Field, HostName, Icon, ReachLine, reachMode, Sigil, TotpCode, useLocale, type SigilSource } from "../ui";
import { l10n } from "../app/boot";
import { copyText, fieldOf, fieldValue } from "../app/secrets";
import { failureText, formatDate } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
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

const svg = (s: string): SigilSource => ({ kind: "svg", svg: s });

function initial(name: string, locale: string): string {
  const c = name.trim().charAt(0).toLocaleUpperCase(locale);
  return /\p{L}/u.test(c) ? c : "#";
}

export function Items({ say }: { say: Say }) {
  const t = useAppText();
  const locale = useLocale();
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [value, setValue] = useState("");
  const [view, setView] = useState<ListView>("all");
  const [tag, setTag] = useState<string | undefined>(undefined);
  const [sort, setSort] = useState<SortOrder>("name");
  const [tags, setTags] = useState<TagCount[]>([]);
  const [items, setItems] = useState<ShownItem[] | undefined>(undefined);
  const [index, setIndex] = useState(0);
  const [openId, setOpenId] = useState<string | undefined>(undefined);
  const [reload, setReload] = useState(0);

  const mode = reachMode(value);
  const query = value.replace(/^[>#+]\s*/, "").trim();
  const lineTag = mode === "tag" && query !== "" ? query : undefined;

  useEffect(() => {
    request("vault.tags", {}).then(setTags, () => {
      setTags([]);
    });
  }, [reload]);

  useEffect(() => {
    let live = true;
    const load =
      mode === "search" && query !== ""
        ? request("vault.search", { query })
        : request("vault.list", { filter: { view, sort, tag: lineTag ?? tag, template: undefined } });
    load.then(
      (r) => {
        if (!live) return;
        setItems(r);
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
  const selected = list.length === 0 ? -1 : Math.min(index, list.length - 1);
  const rowId = (i: number) => `${listId}-o${String(i)}`;

  useEffect(() => {
    const row = selected < 0 ? null : document.getElementById(rowId(selected));
    row?.scrollIntoView({ block: "nearest" });
  }, [selected]);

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
        say(t("common-not-yet"));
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
      if (list.length > 0) setIndex((selected + (e.key === "ArrowDown" ? 1 : -1) + list.length) % list.length);
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (current === undefined) say(t("popup-select-first"));
      else setOpenId(current.id);
    } else if (e.key === "Escape") {
      e.preventDefault();
      if (openId !== undefined) setOpenId(undefined);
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

  return (
    <div class="pr-vault" data-showing={openId === undefined ? "list" : "detail"}>
      <section class="pr-vault__list" aria-label={t("vault-title")}>
        <div class="pr-vault__reach">
          <ReachLine
            inputRef={inputRef}
            value={value}
            autoFocus
            onInput={(v) => {
              setValue(v);
              setIndex(0);
            }}
            onKeyDown={onKeyDown}
            listId={listId}
            activeId={selected < 0 ? undefined : rowId(selected)}
            expanded={list.length > 0}
          />
        </div>
        <div class="pr-vault__chips" role="group" aria-label={t("vault-title")}>
          {VIEWS.map((v) => (
            <Chip
              key={v.view}
              pressed={view === v.view && tag === undefined}
              onClick={() => {
                setView(v.view);
                setTag(undefined);
                setIndex(0);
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
                setIndex(0);
              }}
            >
              {x.tag}
            </Chip>
          ))}
        </div>
        <div class="pr-vault__sort" role="group" aria-label={t("vault-sort")}>
          <span>{t("vault-sort")}</span>
          {SORTS.map((s) => (
            <Button
              key={s.sort}
              variant="quiet"
              aria-pressed={sort === s.sort ? "true" : "false"}
              onClick={() => {
                setSort(s.sort);
                setIndex(0);
              }}
            >
              {t(s.text)}
            </Button>
          ))}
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
                    setIndex(i);
                  }}
                  onActivate={() => {
                    setIndex(i);
                    setOpenId(item.id);
                  }}
                />
              ))}
            </div>
          ))}
        </div>
      </section>
      <section class="pr-vault__detail" aria-live="polite">
        {openId === undefined ? (
          <p class="pr-vault__empty">{t("vault-select")}</p>
        ) : (
          <ItemPane
            key={openId}
            id={openId}
            say={say}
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

function ItemPane({ id, say, onBack, onChanged }: { id: string; say: Say; onBack: () => void; onChanged: () => void }) {
  const t = useAppText();
  const locale = useLocale();
  const [detail, setDetail] = useState<ItemDetail | undefined>(undefined);
  const [history, setHistory] = useState<Revision[]>([]);
  const [code, setCode] = useState<{ code: string; remaining: number; period: number } | undefined>(undefined);
  const [tick, setTick] = useState(0);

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
  const item = detail.item;
  const s = item.summary;
  const copied = (v: string) => {
    void copyText(v).then(() => {
      say(t("popup-copied-uncleared"), "copied");
    });
  };
  const access = item.fields.filter((f) => f.section === undefined && (f.kind === "username" || f.kind === "password" || f.kind === "email"));
  const more = item.fields.filter((f) => !access.includes(f) && f.kind !== "totp");

  const fieldRow = (f: (typeof item.fields)[number]) => {
    if (f.value.kind === "linked") return <Field key={f.fieldId} label={f.label} value={f.value.broken ? "—" : "→"} />;
    if (f.value.kind === "hidden") return <Field key={f.fieldId} label={f.label} value="" secret load={() => fieldValue(f)} onCopy={copied} />;
    return <Field key={f.fieldId} label={f.label} value={f.value.value} mono={f.kind === "url" || f.kind === "card_number" || f.kind === "iban"} onCopy={copied} />;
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
        <Button
          variant="ruled"
          onClick={() => {
            void request("vault.favorite", { id: s.id, favorite: !s.favorite }).then(() => {
              setTick((x) => x + 1);
              onChanged();
            });
          }}
        >
          {s.favorite ? t("vault-favorite-remove") : t("vault-favorite-add")}
        </Button>
      </div>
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
      {item.attachments.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-attachments")}</h3>
          <ul class="pr-item__list">
            {item.attachments.map((a) => (
              <li key={a.id}>{a.name}</li>
            ))}
          </ul>
        </>
      )}
      {history.length === 0 ? null : (
        <>
          <h3 class="pr-heading">{t("vault-section-history")}</h3>
          <ul class="pr-item__list">
            {history.map((r) => (
              <li key={r.revision} class="pr-secondary">
                {t("vault-history-entry", { revision: r.revision, date: formatDate(locale, r.modifiedAt) })}
              </li>
            ))}
          </ul>
        </>
      )}
    </article>
  );
}
