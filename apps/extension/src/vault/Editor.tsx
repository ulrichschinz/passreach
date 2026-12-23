// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Editing in place (docs/09 §6.3): the item's detail becomes a form, no
// page of its own. ⌘S / Ctrl+S saves, Esc cancels and asks first when
// something changed. "Feld hinzufügen" offers the field kinds. Secrets are
// never loaded to edit them: a hidden field shows an empty input that
// means "unchanged" (FieldInput `keep`) until the user types a new value.
// Reordering fields by dragging is E-04 (ADR 0606).
//
// The same form makes a new login ("Login anlegen", 09 §6.2) with the
// page's address filled in.

import { useEffect, useId, useRef, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { FieldDraft, ItemDraft, Template } from "../shared/core";
import type { MatchMode } from "../shared/core";
import type { ItemDetail } from "../shared/protocol";
import { Button, Dialog, InputField, KeyHint, Sigil } from "../ui";
import { removalKept } from "./conflictValues";
import { parseTags } from "./listing";
import { l10n } from "../app/boot";
import { confirmed } from "../app/PasswordDialog";
import { fieldLabel } from "../app/secrets";
import { failureText } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import { Generator } from "../app/Generator";

/** Kinds "Feld hinzufügen" offers, with their label text. */
const ADDABLE: readonly { kind: string; text: AppTextId }[] = [
  { kind: "text", text: "vault-edit.kind-text" },
  { kind: "secret", text: "vault-edit.kind-secret" },
  { kind: "url", text: "vault-edit.kind-url" },
  { kind: "email", text: "vault-edit.kind-email" },
  { kind: "totp", text: "vault-edit.kind-totp" },
];
/** The match modes an address can have (08: host is the default). */
export const MATCH_MODES: readonly MatchMode[] = ["host", "domain", "exact", "prefix", "regex", "never"];
const SENSITIVE: ReadonlySet<string> = new Set(["password", "secret", "totp", "cvv", "pin", "ssh_private"]);

/** One field of the form: the draft and what the input shows. */
interface Row {
  key: string;
  draft: FieldDraft;
  /** The text of the input; for a kept secret "" (unchanged). */
  text: string;
  /** A secret that keeps its stored value until the user types. */
  keepSecret: boolean;
  /** Set once the user changed the value. */
  touched: boolean;
}

export interface EditorForm {
  name: string;
  uris: { uri: string; matchMode: MatchMode }[];
  rows: Row[];
  notes: string;
  /** Tags as typed: separated by commas, `/` for folders. */
  tags: string;
  /** The item type (template id). */
  template: string;
  /** Ask for confirmation before secrets are shown or filled. */
  reprompt: boolean;
}

const TEMPLATE_IDS: ReadonlySet<string> = new Set(["api-access", "bank-account", "card", "custom", "id-document", "identity", "login", "note", "software-license", "ssh-key", "wifi"]);

/** The template's name in the user's language; an unknown (newer) one keeps the client's name. */
function templateName(t: (id: AppTextId) => string, template: Template): string {
  return TEMPLATE_IDS.has(template.id) ? t(`vault-template.${template.id}` as AppTextId) : template.name;
}

/** A new item of a template: its suggested fields, empty; addresses only where the type has them. */
export function templateForm(template: Template, name: string, url: string | null): EditorForm {
  const host = url === null ? "" : new URL(url).hostname;
  return {
    name: name === "" ? host : name,
    // An empty row is not saved; it shows that the item can have an address.
    uris: template.hasUris ? [{ uri: url ?? "", matchMode: "host" }] : [],
    rows: template.fields.map((f, i) => ({
      key: `${f.kind}-${String(i)}`,
      draft: { fieldId: undefined, kind: f.kind, label: f.label, section: undefined, sensitive: f.sensitive || SENSITIVE.has(f.kind), value: { kind: "set", value: "" } },
      text: "",
      keepSecret: false,
      touched: true,
    })),
    notes: "",
    tags: "",
    template: template.id,
    reprompt: false,
  };
}

export function formOf(detail: ItemDetail): EditorForm {
  const item = detail.item;
  return {
    name: item.summary.name,
    uris: item.uris.map((u) => ({ uri: u.uri, matchMode: u.matchMode })),
    rows: item.fields.map((f) => ({
      key: f.fieldId,
      draft: { fieldId: f.fieldId, kind: f.kind, label: f.label, section: f.section, sensitive: f.sensitive, value: { kind: "keep" } },
      text: f.value.kind === "plain" ? f.value.value : "",
      keepSecret: f.value.kind !== "plain",
      touched: false,
    })),
    notes: item.notes,
    tags: item.summary.tags.join(", "),
    template: item.summary.template,
    reprompt: item.summary.reprompt,
  };
}

function newLoginForm(url: string | null, t: (id: AppTextId | "field-username" | "field-password") => string): EditorForm {
  const host = url === null ? "" : new URL(url).hostname;
  const row = (kind: string, label: string): Row => ({
    key: kind,
    draft: { fieldId: undefined, kind, label, section: undefined, sensitive: SENSITIVE.has(kind), value: { kind: "set", value: "" } },
    text: "",
    keepSecret: false,
    touched: true,
  });
  return { name: host, uris: [{ uri: url ?? "", matchMode: "host" }], rows: [row("username", t("field-username")), row("password", t("field-password"))], notes: "", tags: "", template: "login", reprompt: false };
}

/** The draft the client gets: changed values are set, all others kept. */
export function draftOf(form: EditorForm, base: ItemDetail | undefined): ItemDraft {
  const s = base?.item.summary;
  return {
    template: s?.template ?? form.template,
    name: form.name.trim(),
    fields: form.rows.map((r) => ({ ...r.draft, value: r.touched ? { kind: "set", value: r.text } : { kind: "keep" } })),
    uris: form.uris.map((u) => ({ uri: u.uri.trim(), matchMode: u.matchMode })).filter((u) => u.uri !== ""),
    tags: parseTags(form.tags),
    notes: form.notes,
    favorite: s?.favorite ?? false,
    reprompt: form.reprompt,
    sigilOverride: base?.item.sigilOverride,
  };
}

/** What a save met when another change had arrived meanwhile (ADR 0730). */
export interface SaveMet {
  /** Differing values became conflicts. */
  conflict: boolean;
  /** Something the user removed is still there. */
  kept: boolean;
}
const NOTHING_MET: SaveMet = { conflict: false, kept: false };

interface Props {
  /** The item to edit; absent for a new login. */
  detail?: ItemDetail;
  /** A new login, with this page address or none. */
  create?: string | null;
  /** Editing: this page is added as an address; saved only when the user saves. */
  address?: string;
  onClose: (saved: ItemDetail | undefined, met: SaveMet) => void;
}

export function Editor({ detail: shown, create, address, onClose }: Props) {
  const t = useAppText();
  const titleId = useId();
  const nameRef = useRef<HTMLInputElement>(null);
  // The form belongs to the item as it was when it opened: its revision is
  // the base the client merges against (ADR 0730), whatever the pane loads
  // meanwhile.
  const [detail] = useState(shown);
  const [start] = useState<EditorForm>(() => (detail === undefined ? newLoginForm(create ?? null, t) : formOf(detail)));
  const [form, setForm] = useState<EditorForm>(() => (address === undefined || start.uris.some((u) => u.uri === address) ? start : { ...start, uris: [...start.uris, { uri: address, matchMode: "host" }] }));
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [adding, setAdding] = useState(ADDABLE[0]?.kind ?? "text");
  /** The row whose generator is open (07 §4.4: every password field). */
  const [generating, setGenerating] = useState<string | undefined>(undefined);
  const dirty = JSON.stringify(form) !== JSON.stringify(start);
  const [templates, setTemplates] = useState<Template[]>([]);
  useEffect(() => {
    if (detail !== undefined) return;
    request("vault.templates", {}).then(setTemplates, () => {
      setTemplates([]);
    });
  }, []);
  const hasUris = templates.find((x) => x.id === form.template)?.hasUris ?? form.template === "login";
  const chooseTemplate = (id: string) => {
    const tpl = templates.find((x) => x.id === id);
    if (tpl === undefined) return;
    setForm((f) => ({ ...templateForm(tpl, f.name, create ?? null), notes: f.notes, tags: f.tags, reprompt: f.reprompt }));
  };

  useEffect(() => {
    nameRef.current?.focus();
    document.body.dataset["ready"] = "editor";
  }, []);

  const save = async () => {
    if (busy) return;
    if (form.name.trim() === "") {
      setError(t("vault-edit.name-missing"));
      nameRef.current?.focus();
      return;
    }
    setBusy(true);
    try {
      const draft = draftOf(form, detail);
      const saved = detail === undefined ? await request("vault.create", { draft }) : await confirmed(() => request("vault.update", { id: detail.item.summary.id, revision: detail.item.revision, draft }));
      onClose(saved, detail === undefined ? NOTHING_MET : { conflict: saved.item.conflicts.length > detail.item.conflicts.length, kept: removalKept(detail.item, draft, saved.item) });
    } catch (e) {
      setError(failureText(l10n, e));
    } finally {
      setBusy(false);
    }
  };
  const cancel = () => {
    if (dirty) setAsking(true);
    else onClose(undefined, NOTHING_MET);
  };
  const setRow = (key: string, text: string) => {
    setForm((f) => ({ ...f, rows: f.rows.map((r) => (r.key === key ? { ...r, text, touched: !(r.keepSecret && text === "") } : r)) }));
  };

  return (
    <form
      class="pr-item pr-editor"
      aria-labelledby={titleId}
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
      onKeyDown={(e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
          e.preventDefault();
          void save();
        } else if (e.key === "Escape" && !asking) {
          e.preventDefault();
          cancel();
        }
      }}
    >
      <header class="pr-item__head">
        {detail === undefined ? <Sigil source={{ kind: "empty" }} size="detail" /> : <Sigil source={{ kind: "svg", svg: detail.sigilSvg }} size="detail" />}
        <h2 class="pr-editor__title" id={titleId}>
          {detail !== undefined ? t("vault-edit") : form.template === "login" ? t("vault-edit.new-login") : t("vault-edit-new")}
        </h2>
      </header>
      {detail === undefined && templates.length > 1 ? (
        <label class="pr-editor__select pr-editor__type">
          <span>{t("vault-edit-type")}</span>
          <select
            value={form.template}
            onChange={(e) => {
              chooseTemplate(e.currentTarget.value);
            }}
          >
            {templates.map((x) => (
              <option key={x.id} value={x.id}>
                {templateName(t, x)}
              </option>
            ))}
          </select>
        </label>
      ) : null}
      <InputField label={t("vault-edit.name")} value={form.name} inputRef={nameRef} onInput={(v) => { setForm((f) => ({ ...f, name: v })); }} />
      {hasUris && <h3 class="pr-heading">{t("vault-section-addresses")}</h3>}
      {form.uris.map((u, i) => (
        <div class="pr-editor__row" key={`uri-${String(i)}`}>
          <InputField label={t("vault-edit.address")} value={u.uri} mono onInput={(v) => { setForm((f) => ({ ...f, uris: f.uris.map((x, j) => (j === i ? { ...x, uri: v } : x)) })); }} />
          <label class="pr-editor__select">
            <span class="pr-visually-hidden">{t("vault-edit.match")}</span>
            <select
              aria-label={t("vault-edit.match")}
              value={u.matchMode}
              onChange={(e) => {
                const m = e.currentTarget.value as MatchMode;
                setForm((f) => ({ ...f, uris: f.uris.map((x, j) => (j === i ? { ...x, matchMode: m } : x)) }));
              }}
            >
              {MATCH_MODES.map((m) => (
                <option key={m} value={m}>
                  {t(`vault-edit.match-${m}`)}
                </option>
              ))}
            </select>
          </label>
          <Button variant="quiet" onClick={() => { setForm((f) => ({ ...f, uris: f.uris.filter((_, j) => j !== i) })); }}>
            {t("vault-edit.remove")}
          </Button>
        </div>
      ))}
      {hasUris && (
        <div>
          <Button variant="quiet" icon="plus" onClick={() => { setForm((f) => ({ ...f, uris: [...f.uris, { uri: "", matchMode: "host" }] })); }}>
            {t("vault-edit.add-address")}
          </Button>
        </div>
      )}
      {hasUris && form.uris.every((u) => u.uri.trim() === "") ? (
        <p class="pr-note" role="status">
          {t("vault-edit.no-address")}
        </p>
      ) : null}
      <h3 class="pr-heading">{t("vault-section-fields")}</h3>
      {form.rows.map((r) =>
        r.draft.kind === "totp" && r.keepSecret ? null : (
          <div class="pr-editor__row" key={r.key}>
            <InputField
              label={fieldLabel(t, r.draft)}
              value={r.text}
              type={r.draft.sensitive || SENSITIVE.has(r.draft.kind) ? "password" : "text"}
              {...(r.keepSecret ? { note: t("vault-edit.keep") } : {})}
              onInput={(v) => {
                setRow(r.key, v);
              }}
            />
            {r.draft.kind === "password" || r.draft.kind === "secret" || r.draft.kind === "username" ? (
              <Button variant="quiet" icon="asterisk" onClick={() => { setGenerating(generating === r.key ? undefined : r.key); }}>
                {t("generator.open")}
              </Button>
            ) : null}
            <Button variant="quiet" onClick={() => { setForm((f) => ({ ...f, rows: f.rows.filter((x) => x.key !== r.key) })); }}>
              {t("vault-edit.remove")}
            </Button>
            {generating === r.key ? (
              <Generator
                kinds={r.draft.kind === "username" ? ["username"] : ["password", "passphrase"]}
                onUse={(v) => {
                  setForm((f) => ({ ...f, rows: f.rows.map((x) => (x.key === r.key ? { ...x, text: v, touched: true } : x)) }));
                  setGenerating(undefined);
                }}
              />
            ) : null}
          </div>
        ),
      )}
      <div class="pr-editor__add">
        <label class="pr-editor__select">
          <span class="pr-visually-hidden">{t("vault-edit.add-field")}</span>
          <select
            value={adding}
            onChange={(e) => {
              setAdding(e.currentTarget.value);
            }}
          >
            {ADDABLE.map((a) => (
              <option key={a.kind} value={a.kind}>
                {t(a.text)}
              </option>
            ))}
          </select>
        </label>
        <Button
          variant="quiet"
          icon="plus"
          onClick={() => {
            const kind = ADDABLE.find((a) => a.kind === adding) ?? ADDABLE[0];
            if (kind === undefined) return;
            const key = `new-${String(Date.now())}`;
            setForm((f) => ({
              ...f,
              rows: [...f.rows, { key, draft: { fieldId: undefined, kind: kind.kind, label: t(kind.text), section: undefined, sensitive: SENSITIVE.has(kind.kind), value: { kind: "set", value: "" } }, text: "", keepSecret: false, touched: true }],
            }));
          }}
        >
          {t("vault-edit.add-field")}
        </Button>
      </div>
      <h3 class="pr-heading">{t("vault-section-tags")}</h3>
      <InputField label={t("vault-edit-tags")} note={t("vault-edit-tags.note")} value={form.tags} onInput={(v) => { setForm((f) => ({ ...f, tags: v })); }} />
      <label class="pr-editor__check">
        <input
          type="checkbox"
          checked={form.reprompt}
          onChange={(e) => {
            const on = e.currentTarget.checked;
            setForm((f) => ({ ...f, reprompt: on }));
          }}
        />
        <span>{t("vault-edit-reprompt")}</span>
      </label>
      <h3 class="pr-heading">{t("vault-section-notes")}</h3>
      <label class="pr-editor__notes">
        <span class="pr-visually-hidden">{t("vault-section-notes")}</span>
        <textarea
          rows={4}
          value={form.notes}
          onInput={(e) => {
            const v = e.currentTarget.value;
            setForm((f) => ({ ...f, notes: v }));
          }}
        />
      </label>
      {error === undefined ? null : (
        <p class="pr-error-text" role="alert">
          {error}
        </p>
      )}
      <div class="pr-actions">
        <Button variant="filled" type="submit" busy={busy}>
          {t("popup-save")}
        </Button>
        <Button variant="quiet" onClick={cancel}>
          {t("common-cancel")}
        </Button>
        <KeyHint keys={["mod", "S"]} label={t("popup-save")} />
      </div>
      {asking ? (
        <Dialog
          open
          title={t("vault-edit.discard-title")}
          onClose={() => {
            setAsking(false);
          }}
          actions={
            <>
              <Button variant="ruled" tone="danger" onClick={() => { onClose(undefined, NOTHING_MET); }}>
                {t("vault-edit.discard")}
              </Button>
              <Button variant="quiet" autoFocus onClick={() => { setAsking(false); }}>
                {t("vault-edit.continue")}
              </Button>
            </>
          }
        >
          <p class="pr-note">{t("vault-edit.discard-body")}</p>
        </Dialog>
      ) : null}
    </form>
  );
}
