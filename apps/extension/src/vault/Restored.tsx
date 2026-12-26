// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// After the server was restored from a backup (spec/protocol.md §6.9,
// SCR-20): who is missing, the question only a person can answer, and the
// way back for a device the others went on without. Part of "Check
// connection"; nothing is shown while the server is trusted.

import { useEffect, useState } from "preact/hooks";
import { request, RequestFailed } from "../shared/channel";
import type { ReanchorPreview, RestorePhase, Status } from "../shared/core";
import { l10n } from "../app/boot";
import { PasswordDialog } from "../app/PasswordDialog";
import { failureKind, failureText } from "../app/state";
import { useAppText } from "../app/texts";
import { Button } from "../ui";

function when(epochSecs: number): string {
  return new Intl.DateTimeFormat(l10n.locale, { dateStyle: "medium", timeStyle: "short" }).format(new Date(epochSecs * 1000));
}

export function Restored({ status }: { status: Status }) {
  const [phase, setPhase] = useState<RestorePhase | null>(null);
  const [keeps, setKeeps] = useState(false);
  const [late, setLate] = useState<ReanchorPreview | null>(null);
  const [note, setNote] = useState<string | undefined>(undefined);
  const [tick, setTick] = useState(0);
  const kind = status.trust.kind;
  // The look below syncs, and then the server is "behind" for a moment: both
  // are one state here, or every look would end itself and start the next.
  const waits = kind === "restoring" || kind === "serverBehind";
  const asks = status.lock === "unlocked" && (waits || kind === "serverUntrusted");
  useEffect(() => {
    if (!asks) return;
    let live = true;
    request("restored.look", {}).then(
      (r) => {
        if (!live) return;
        setPhase(r.phase);
        setKeeps(r.keeps);
        setLate(r.late);
      },
      () => {
        // The steps of the diagnosis say what is wrong.
        if (live) {
          setPhase(null);
          setLate(null);
        }
      },
    );
    return () => {
      live = false;
    };
  }, [asks, waits, tick]);
  const look = () => {
    setTick((n) => n + 1);
  };
  const done = (text: string) => {
    setPhase(null);
    setLate(null);
    setNote(text);
    // What this device brought back may leave the phase to be confirmed.
    look();
  };
  return (
    <>
      {note === undefined ? null : (
        <p class="pr-note" role="status" data-restored="note">
          {note}
        </p>
      )}
      {phase !== null ? <Phase phase={phase} keeps={keeps} onLook={look} onDone={done} /> : null}
      {late !== null ? <Late late={late} behind={waits} onDone={done} /> : null}
    </>
  );
}

function Phase({ phase, keeps, onLook, onDone }: { phase: RestorePhase; keeps: boolean; onLook: () => void; onDone: (text: string) => void }) {
  const t = useAppText();
  const [lost, setLost] = useState<string[]>([]);
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const missing = phase.devices.filter((d) => d.missing);
  const open = missing.filter((d) => d.device.thisDevice || !lost.includes(d.device.id));
  const finish = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const ids = missing.map((d) => d.device.id);
      await request("restored.finish", { headSeq: phase.headSeq, lost: ids });
      onDone(ids.length === 0 ? t("restored-done") : `${t("restored-done")} ${t("restored-remove-next")}`);
    } catch (e) {
      // The phase is over, but this device cannot go on (ADR 0838): the text stays when this card goes.
      if (e instanceof RequestFailed && e.failure.message?.id === "restored-keys-gone") {
        onDone(failureText(l10n, e));
        return;
      }
      setError(failureText(l10n, e));
      // The list has changed: the answers were for another one.
      if (failureKind(e) === "devicesChanged") {
        setSure(false);
        setLost([]);
        onLook();
      }
    } finally {
      setBusy(false);
    }
  };
  return (
    <section class="pr-card" data-restored="phase">
      <h2 class="pr-device__name">{t("restored-title")}</h2>
      <p class="pr-note">{t("restored-intro")}</p>
      <p>{phase.backupAt === undefined ? t("restored-backup-unknown") : t("restored-backup-at", { date: when(phase.backupAt) })}</p>
      <h3>{t("restored-devices")}</h3>
      <ul>
        {phase.devices.map((d) => (
          <li key={d.device.id}>
            {d.device.name}
            {d.device.thisDevice ? ` (${t("restored-this-device")})` : ""}: <span class="pr-secondary">{t(d.missing ? "restored-missing" : "restored-connected")}</span>
          </li>
        ))}
      </ul>
      {keeps ? <p data-restored="keeps">{t("restored-keeps")}</p> : null}
      <div>
        <Button variant="ruled" onClick={onLook}>
          {t("restored-refresh")}
        </Button>
      </div>
      {missing
        .filter((d) => !d.device.thisDevice)
        .map((d) => (
          <label key={d.device.id} class="pr-choice" data-restored="lost">
            <input
              type="checkbox"
              checked={lost.includes(d.device.id)}
              onChange={() => {
                setLost(lost.includes(d.device.id) ? lost.filter((x) => x !== d.device.id) : [...lost, d.device.id]);
              }}
            />
            <span>{t("restored-lost", { name: d.device.name })}</span>
          </label>
        ))}
      <p>
        <strong>{t("restored-ask")}</strong>
      </p>
      <p class="pr-note">{t("restored-ask-body")}</p>
      <label class="pr-choice" data-restored="sure">
        <input
          type="checkbox"
          checked={sure}
          onChange={() => {
            setSure(!sure);
          }}
        />
        <span>{t("restored-ask-check")}</span>
      </label>
      {error === undefined ? null : (
        <p class="pr-note" role="alert">
          {error}
        </p>
      )}
      <div data-restored="finish">
        <Button variant="filled" busy={busy} disabled={!sure || open.length > 0} onClick={() => void finish()}>
          {t("restored-finish")}
        </Button>
      </div>
    </section>
  );
}

/** `behind`: nobody went on without this device, but the restored server does not know it. */
function Late({ late, behind, onDone }: { late: ReanchorPreview; behind: boolean; onDone: (text: string) => void }) {
  const t = useAppText();
  const [asking, setAsking] = useState(false);
  const block = late.block;
  if (block?.kind === "deviceRemoved") {
    return (
      <section class="pr-card" data-restored="removed">
        <h2 class="pr-device__name">{t("removed-title")}</h2>
        <p>{t("removed-body")}</p>
      </section>
    );
  }
  if (behind && block?.kind === "keysDiffer") {
    return (
      <section class="pr-card" data-restored="late">
        <h2 class="pr-device__name">{t("late-alone-title")}</h2>
        <p>{t("late-alone-keys")}</p>
      </section>
    );
  }
  const alone = behind && block === undefined;
  const confirm = t(alone ? "late-alone-confirm" : "late-confirm");
  const why =
    block === undefined
      ? t("late-help")
      : block.kind === "keysDiffer"
        ? t("late-block-keys")
        : block.kind === "removedDevices"
          ? t("late-block-devices", { names: block.names.join(", ") })
          : [
              t("late-block-written", { names: block.names.join(", ") }),
              ...(block.letIn.length === 0 ? [] : [t("late-block-let-in", { names: block.letIn.join(", ") })]),
            ].join(" ");
  return (
    <section class="pr-card" data-restored="late">
      <h2 class="pr-device__name">{t(alone ? "late-alone-title" : "late-title")}</h2>
      <p>{t(alone ? "late-alone-body" : "late-body")}</p>
      {alone ? null : <p>{why}</p>}
      {block === undefined ? (
        <div>
          <Button
            variant="filled"
            onClick={() => {
              setAsking(true);
            }}
          >
            {confirm}
          </Button>
        </div>
      ) : null}
      {asking ? (
        <PasswordDialog
          title={confirm}
          note={t(alone ? "late-alone-password" : "late-password")}
          onClose={() => {
            setAsking(false);
          }}
          onPassword={async (password) => {
            const count = await request("restored.bringOver", { password });
            setAsking(false);
            onDone(alone ? t("late-alone-done") : t("late-done", { count }));
          }}
        />
      ) : null}
    </section>
  );
}
