// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Conflicts (spec §7.2, ADR 0731): the same value was changed in two
// places. The item shows both values side by side, each secret hidden until
// asked for, and the user keeps the current one or takes the other. A line
// above the list leads to the items that wait for this choice.

import { useEffect, useState } from "preact/hooks";
import { request, subscribe } from "../shared/channel";
import type { ConflictView, FieldValue, ItemView, Resolution } from "../shared/core";
import type { ShownItem } from "../shared/protocol";
import { Button, Field, Icon } from "../ui";
import { l10n } from "../app/boot";
import { confirmed } from "../app/PasswordDialog";
import { fieldLabel } from "../app/secrets";
import { failureKind, failureText, formatDate } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import { currentValue, targetOf } from "./conflictValues";
import type { Say } from "./Shell";

/** The names of `ItemBody` keys (ConflictRef `key`) in the user's language. */
const KEY_TEXTS: Partial<Record<string, AppTextId>> = {
  name: "vault-history-change.name",
  notes: "vault-history-change.notes",
  uris: "vault-history-change.uris",
  favorite: "vault-history-change.favorite",
  reprompt: "vault-history-change.reprompt",
  archived: "vault-history-change.archived",
  attachments: "vault-history-change.attachments",
  passkeys: "vault-history-change.passkeys",
  template: "vault-edit-type",
};
const FIELD_TEXTS: Partial<Record<string, AppTextId>> = {
  label: "vault-conflict-part.label",
  kind: "vault-conflict-part.kind",
  sensitive: "vault-conflict-part.sensitive",
  section: "vault-conflict-part.section",
};

interface Props {
  item: ItemView;
  locale: string;
  say: Say;
  onCopy: (value: string) => void;
  /** A conflict was resolved: the pane and the list load again. */
  onChanged: () => void;
}

export function Conflicts({ item, locale, say, onCopy, onChanged }: Props) {
  const t = useAppText();
  const [busy, setBusy] = useState(false);
  if (item.conflicts.length === 0) return null;

  const name = (c: ConflictView): string => {
    const target = targetOf(c);
    if (target.of === "key") {
      const id = KEY_TEXTS[target.key];
      return id === undefined ? t("vault-conflict-part.unknown") : t(id);
    }
    const f = item.fields.find((x) => x.fieldId === target.fieldId);
    const label = f === undefined ? (c.label === "" ? t("vault-conflict-part.deleted-field") : c.label) : fieldLabel(t, f);
    if (target.of === "field") return label;
    const id = FIELD_TEXTS[target.part];
    return `${label}: ${id === undefined ? t("vault-conflict-part.unknown") : t(id)}`;
  };

  const bool = (v: string): string => (v === "true" ? t("vault-conflict-value.yes") : v === "false" ? t("vault-conflict-value.no") : v);
  const isBool = (c: ConflictView): boolean => {
    const target = targetOf(c);
    return (target.of === "key" && ["favorite", "reprompt", "archived"].includes(target.key)) || (target.of === "part" && target.part === "sensitive");
  };
  const row = (c: ConflictView, label: string, value: FieldValue | "deleted" | undefined) => {
    if (value === "deleted") return <Field label={label} value={t("vault-conflict-value.deleted")} />;
    if (value?.kind === "hidden") {
      const handle = value.handle;
      return <Field label={label} value="" secret load={() => confirmed(() => request("vault.reveal", { handle })).catch((e: unknown) => { say(failureText(l10n, e)); return undefined; })} onCopy={onCopy} />;
    }
    if (value?.kind !== "plain") return <Field label={label} value={t("vault-conflict-value.unknown")} />;
    if (value.value === "") return <Field label={label} value={t("vault-conflict-value.empty")} />;
    return <Field label={label} value={isBool(c) ? bool(value.value) : value.value} />;
  };

  const resolve = async (c: ConflictView, resolution: Resolution) => {
    setBusy(true);
    try {
      await confirmed(() => request("vault.resolveConflict", { id: item.summary.id, conflict: c.id, resolution }));
      say(t("vault-conflict-resolved"));
      onChanged();
    } catch (e) {
      // The item has another value by now than the one shown here: the
      // choice did nothing; show what is there (ADR 0731).
      if (failureKind(e) === "notFound") {
        say(t("vault-conflict-changed"));
        onChanged();
      } else say(failureText(l10n, e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section class="pr-conflicts" aria-label={t("vault-conflict-title")}>
      <p class="pr-item__banner">
        <Icon name="warning" size="sm" />
        <span>{t("vault-conflict")}</span>
      </p>
      <ul class="pr-item__list">
        {item.conflicts.map((c) => {
          const what = name(c);
          const other = c.other.kind === "plain" && c.other.value === "" && currentValue(item, c) === undefined ? undefined : c.other;
          return (
            <li key={c.id} class="pr-conflicts__entry">
              <h3 class="pr-heading">{what}</h3>
              {row(c, t("vault-conflict-value.now"), currentValue(item, c))}
              {row(c, t("vault-conflict-value.other", { device: c.deviceName ?? t("vault-history-entry.unknown-device"), date: formatDate(locale, c.time) }), other)}
              <div class="pr-actions">
                <Button variant="ruled" disabled={busy} aria-label={t("vault-conflict-keep.label", { what })} onClick={() => void resolve(c, "keepCurrent")}>
                  {t("vault-conflict-keep")}
                </Button>
                <Button variant="ruled" disabled={busy} aria-label={t("vault-conflict-use.label", { what })} onClick={() => void resolve(c, "useOther")}>
                  {t("vault-conflict-use")}
                </Button>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** So many items are named at once; the next ones follow when these are done. */
const NAMED = 5;

/** The items with open conflicts, above the list. */
export function ConflictItems({ reload, onOpen }: { reload: number; onOpen: (item: ShownItem) => void }) {
  const t = useAppText();
  const [items, setItems] = useState<ShownItem[]>([]);
  const [pushed, setPushed] = useState(0);
  // A sync can bring a conflict while the page is open.
  useEffect(
    () =>
      subscribe((push) => {
        if (push.kind === "items") setPushed((n) => n + 1);
      }),
    [],
  );
  useEffect(() => {
    let live = true;
    request("vault.conflicts", {}).then(
      (r) => {
        if (live) setItems(r);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [reload, pushed]);
  if (items.length === 0) return null;
  return (
    <div class="pr-conflicts__items" role="group" aria-label={t("vault-conflict-title")}>
      <Icon name="warning" size="sm" />
      <span>{t("vault-conflict-items", { count: items.length })}</span>
      {items.slice(0, NAMED).map((x) => (
        <Button key={x.id} variant="quiet" onClick={() => { onOpen(x); }}>
          {x.name}
        </Button>
      ))}
    </div>
  );
}
