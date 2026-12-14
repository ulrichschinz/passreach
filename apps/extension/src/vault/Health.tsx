// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Password health ("Zustand", docs/09 §6.3): a large brass ring with the
// score in Fraunces, below the cards (weak, reused, old, without a second
// factor, sites that offer codes, without an address), each with its list
// and the next sensible action. Computed on the device; nothing is sent.

import { useEffect, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { ShownHealth, ShownItem } from "../shared/protocol";
import { Button, Sigil } from "../ui";
import { l10n } from "../app/boot";
import { failureText } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";

/** Items listed per card; the rest is counted. */
const SHOWN = 5;
/** Ring geometry in its own viewBox units (not CSS lengths). */
const R = 44;
const CIRCUMFERENCE = 2 * Math.PI * R;

function Ring({ score, label }: { score: number; label: string }) {
  const clamped = Math.max(0, Math.min(100, score));
  return (
    <div class="pr-ring" role="img" aria-label={label}>
      <svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">
        <circle class="pr-ring__track" cx="50" cy="50" r={R} stroke-width="6" />
        <circle class="pr-ring__value" cx="50" cy="50" r={R} stroke-width="6" stroke-dasharray={`${String((clamped / 100) * CIRCUMFERENCE)} ${String(CIRCUMFERENCE)}`} />
      </svg>
      <span class="pr-ring__number" aria-hidden="true">
        {clamped}
      </span>
    </div>
  );
}

/** Opens an entry in the vault, in place for editing (09 §6.3). */
function openEntry(id: string, edit: boolean): void {
  window.location.hash = `${edit ? "edit" : "item"}=${encodeURIComponent(id)}`;
}

/**
 * One card: its list, and the next sensible action as a button (09 §6.3):
 * change the first password, or set up a code for the first login.
 */
function Card({ title, advice, next, items }: { title: AppTextId; advice: AppTextId; next: AppTextId; items: ShownItem[] }) {
  const t = useAppText();
  const first = items[0];
  return (
    <section class="pr-card pr-health__card" aria-labelledby={`h-${title}`}>
      <h2 id={`h-${title}`}>
        <span>{t(title)}</span>
        <span class="pr-health__count">{items.length}</span>
      </h2>
      <p class="pr-note">{items.length === 0 ? t("health-none") : t(advice)}</p>
      {items.length === 0 ? null : (
        <ul class="pr-health__items">
          {items.slice(0, SHOWN).map((x, i) => (
            <li key={`${x.id}-${String(i)}`}>
              <Sigil source={{ kind: "svg", svg: x.sigilSvg }} size="list" />
              <a class="pr-link" href={`#item=${encodeURIComponent(x.id)}`}>
                {x.name}
              </a>
            </li>
          ))}
          {items.length > SHOWN ? <li class="pr-muted">{t("health-more", { count: items.length - SHOWN })}</li> : null}
        </ul>
      )}
      {first === undefined ? null : (
        <div class="pr-actions">
          <Button variant="ruled" onClick={() => { openEntry(first.id, true); }}>
            {t(next, { name: first.name })}
          </Button>
        </div>
      )}
    </section>
  );
}

export function Health() {
  const t = useAppText();
  const [report, setReport] = useState<ShownHealth | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const load = () => {
    request("health.report", {}).then(
      (r) => {
        setReport(r);
        setError(undefined);
        document.body.dataset["ready"] = "health";
      },
      (e: unknown) => {
        setError(failureText(l10n, e));
      },
    );
  };
  useEffect(load, []);
  if (report === undefined) return <p class="pr-vault__empty">{error ?? t("common-loading")}</p>;
  return (
    <div class="pr-page">
      <div class="pr-health__top">
        <Ring score={report.score} label={t("health-score", { score: report.score })} />
        <div>
          <h2 class="pr-page__title">{t("health-score", { score: report.score })}</h2>
          <p class="pr-note">{t("health-checked", { count: report.checked })}</p>
          <p class="pr-note">{t("health-offline")}</p>
          <div class="pr-actions">
            <Button variant="ruled" onClick={load}>
              {t("health-refresh")}
            </Button>
          </div>
        </div>
      </div>
      <div class="pr-health__cards">
        <Card title="health-weak" advice="health-weak.advice" next="health-weak.next" items={report.weak} />
        <Card title="health-reused" advice="health-reused.advice" next="health-reused.next" items={report.reused.flat()} />
        <Card title="health-old" advice="health-old.advice" next="health-old.next" items={report.old} />
        <Card title="health-no-second-factor" advice="health-no-second-factor.advice" next="health-no-second-factor.next" items={report.noSecondFactor} />
        <Card title="health-totp-offered" advice="health-totp-offered.advice" next="health-totp-offered.next" items={report.totpOffered} />
        <Card title="health-no-url" advice="health-no-url.advice" next="health-no-url.next" items={report.noUrl} />
      </div>
    </div>
  );
}
