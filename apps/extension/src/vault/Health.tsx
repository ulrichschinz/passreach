// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Password health ("Zustand", docs/09 §6.3): a large brass ring with the
// score in Fraunces, below four cards (weak, reused, old, without a second
// factor), each with its list and the next sensible action.

import { useEffect, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { ShownHealth, ShownItem } from "../shared/protocol";
import { Sigil } from "../ui";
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

function Card({ title, action, items }: { title: AppTextId; action: AppTextId; items: ShownItem[] }) {
  const t = useAppText();
  return (
    <section class="pr-card pr-health__card" aria-labelledby={`h-${title}`}>
      <h2 id={`h-${title}`}>
        <span>{t(title)}</span>
        <span class="pr-health__count">{items.length}</span>
      </h2>
      <p class="pr-note">{items.length === 0 ? t("health-none") : t(action)}</p>
      {items.length === 0 ? null : (
        <ul class="pr-health__items">
          {items.slice(0, SHOWN).map((x, i) => (
            <li key={`${x.id}-${String(i)}`}>
              <Sigil source={{ kind: "svg", svg: x.sigilSvg }} size="list" />
              <span>{x.name}</span>
            </li>
          ))}
          {items.length > SHOWN ? <li class="pr-muted">{t("health-more", { count: items.length - SHOWN })}</li> : null}
        </ul>
      )}
    </section>
  );
}

export function Health() {
  const t = useAppText();
  const [report, setReport] = useState<ShownHealth | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  useEffect(() => {
    request("health.report", {}).then(
      (r) => {
        setReport(r);
        document.body.dataset["ready"] = "health";
      },
      (e: unknown) => {
        setError(failureText(l10n, e));
      },
    );
  }, []);
  if (report === undefined) return <p class="pr-vault__empty">{error ?? t("common-loading")}</p>;
  return (
    <div class="pr-page">
      <div class="pr-health__top">
        <Ring score={report.score} label={t("health-score", { score: report.score })} />
        <div>
          <h2 class="pr-page__title">{t("health-score", { score: report.score })}</h2>
          <p class="pr-note">{t("health-checked", { count: report.checked })}</p>
        </div>
      </div>
      <div class="pr-health__cards">
        <Card title="health-weak" action="health-weak-action" items={report.weak} />
        <Card title="health-reused" action="health-reused-action" items={report.reused.flat()} />
        <Card title="health-old" action="health-old-action" items={report.old} />
        <Card title="health-no-second-factor" action="health-no-second-factor-action" items={report.noSecondFactor} />
      </div>
    </div>
  );
}
