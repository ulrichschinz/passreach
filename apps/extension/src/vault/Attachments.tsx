// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Attachments of an item (C-12, 09 §6.3): list, attach a file, download,
// remove. The background encrypts and uploads; this page only reads the
// chosen file and saves the decrypted download through a blob URL that is
// revoked right after the click.

import { useRef, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { AttachmentView } from "../shared/core";
import { MAX_ATTACHMENT_BYTES } from "../shared/protocol";
import { Button } from "../ui";
import { l10n } from "../app/boot";
import { confirmed } from "../app/PasswordDialog";
import { failureText } from "../app/state";
import { useAppText } from "../app/texts";
import type { Say } from "./Shell";
import { timer } from "../../../../design/dist/tokens";

/** A size in B, KB or MB (decimal, one digit). */
export function formatSize(bytes: number, locale: string): string {
  const f = (n: number) =>
    n.toLocaleString(locale, { maximumFractionDigits: 1 });
  if (bytes < 1000) return `${f(bytes)} B`;
  if (bytes < 1_000_000) return `${f(bytes / 1000)} KB`;
  return `${f(bytes / 1_000_000)} MB`;
}

export function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000)
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

export function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const bin = atob(text);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

interface Props {
  itemId: string;
  attachments: readonly AttachmentView[];
  locale: string;
  say: Say;
  /** The item changed (reload the pane and the list). */
  onChanged: () => void;
}

export function Attachments({
  itemId,
  attachments,
  locale,
  say,
  onChanged,
}: Props) {
  const t = useAppText();
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState<string | undefined>(undefined);

  const add = async (file: File) => {
    if (file.size > MAX_ATTACHMENT_BYTES) {
      say(
        t("vault-attachment.too-large", {
          limit: MAX_ATTACHMENT_BYTES / (1024 * 1024),
        }),
      );
      return;
    }
    setBusy("add");
    try {
      const data = toBase64(new Uint8Array(await file.arrayBuffer()));
      await request("vault.addAttachment", {
        id: itemId,
        name: file.name,
        data,
      });
      say(t("vault-attachment.added", { name: file.name }));
      onChanged();
    } catch (e) {
      say(failureText(l10n, e));
    } finally {
      setBusy(undefined);
    }
  };

  const download = async (a: AttachmentView) => {
    setBusy(a.id);
    try {
      const bytes = fromBase64(
        await confirmed(() => request("vault.attachment", { id: itemId, attachment: a.id })),
      );
      const url = URL.createObjectURL(
        new Blob([bytes], { type: "application/octet-stream" }),
      );
      const link = document.createElement("a");
      link.href = url;
      link.download = a.name;
      link.click();
      // The decrypted bytes leave the page as soon as the download started.
      setTimeout(() => {
        URL.revokeObjectURL(url);
      }, timer.release);
      bytes.fill(0);
    } catch (e) {
      say(failureText(l10n, e));
    } finally {
      setBusy(undefined);
    }
  };

  const remove = async (a: AttachmentView) => {
    setBusy(a.id);
    try {
      await request("vault.removeAttachment", { id: itemId, attachment: a.id });
      say(t("vault-attachment.removed", { name: a.name }));
      onChanged();
    } catch (e) {
      say(failureText(l10n, e));
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <>
      <h3 class="pr-heading">{t("vault-section-attachments")}</h3>
      {attachments.length === 0 ? null : (
        <ul class="pr-item__list">
          {attachments.map((a) => (
            <li key={a.id} class="pr-attachment">
              <span>
                {t("vault-attachment", {
                  name: a.name,
                  size: formatSize(a.size, locale),
                })}
              </span>
              <Button
                variant="quiet"
                busy={busy === a.id}
                disabled={busy !== undefined}
                onClick={() => void download(a)}
              >
                {t("vault-attachment.download")}
              </Button>
              <Button
                variant="quiet"
                tone="danger"
                disabled={busy !== undefined}
                onClick={() => void remove(a)}
              >
                {t("vault-attachment.remove")}
              </Button>
            </li>
          ))}
        </ul>
      )}
      <input
        ref={input}
        type="file"
        hidden
        onChange={(e) => {
          const f = e.currentTarget.files?.[0];
          e.currentTarget.value = "";
          if (f !== undefined) void add(f);
        }}
      />
      <Button
        variant="ruled"
        busy={busy === "add"}
        disabled={busy !== undefined}
        onClick={() => input.current?.click()}
      >
        {busy === "add"
          ? t("vault-attachment.busy")
          : t("vault-attachment.add")}
      </Button>
    </>
  );
}
