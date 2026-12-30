// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The vault page (docs/09 §6.3) in the side panel and in a tab: one shell
// with the section in the hash (#items, #health, #devices, #settings,
// #diagnosis, #generator), the lock screen while locked, the status thread at the
// bottom. No tab bar (09 §1): sections are reached through the menu.

import { useEffect, useRef, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { Status } from "../shared/core";
import { webext } from "../shared/webext";
import { Button, Logo, Menu, Sigil, StatusThread, timedNotice, UntrustedBanner, type Notice } from "../ui";
import { LockScreen } from "../app/LockScreen";
import { l10n } from "../app/boot";
import { failureText, threadState, useAppState } from "../app/state";
import { useConcerns } from "../app/concerns";
import { PasswordNotice } from "../app/PasswordNotice";
import { useAppText, type AppTextId } from "../app/texts";
import { Generator } from "../app/Generator";
import { Devices } from "./Devices";
import { Diagnosis } from "./Diagnosis";
import { Health } from "./Health";
import { Items, type Route } from "./Items";
import { SettingsPage } from "./Settings";

export type Section = "items" | "health" | "devices" | "settings" | "diagnosis" | "generator";
const SECTIONS: readonly Section[] = ["items", "health", "devices", "settings", "diagnosis", "generator"];

function sectionOf(hash: string): Section {
  const s = hash.replace(/^#/, "");
  if (s === "import") return "settings"; // the setup's last step; Settings.tsx shows the import
  return SECTIONS.find((x) => x === s) ?? "items";
}

/**
 * An item to open or edit, or a login to create, from the address:
 * `#item=<id>`, `#edit=<id>`, `#address=<id>,<page origin>` (edit with the
 * page as a new address, not saved until the user does), `#new` or `#new=<page origin>` (from the
 * popup's "Login anlegen" and the health cards).
 */
export function routeOf(hash: string): Route {
  const a = /^#address=([^,]+),(.+)$/.exec(hash);
  if (a?.[1] !== undefined && a[2] !== undefined) {
    const url = decodeURIComponent(a[2]);
    return { open: decodeURIComponent(a[1]), edit: true, ...(/^https?:\/\//.test(url) ? { address: url } : {}) };
  }
  const m = /^#(item|edit|new)(?:=(.*))?$/.exec(hash);
  if (m === null) return null;
  const arg = m[2] === undefined ? undefined : decodeURIComponent(m[2]);
  if (m[1] === "new") return { create: arg !== undefined && /^https?:\/\//.test(arg) ? arg : null };
  return arg === undefined || arg === "" ? null : { open: arg, edit: m[1] === "edit" };
}

const TITLES: Record<Section, AppTextId | "status-open-diagnosis"> = {
  items: "vault-title",
  health: "health-title",
  devices: "devices-title",
  settings: "settings-title",
  diagnosis: "diag-title",
  generator: "generator",
};

/** Shows a slip in the status thread; any section may call it. */
export type Say = (text: string, kind?: Notice["kind"]) => void;

export function VaultApp() {
  const t = useAppText();
  const { state, failed, refresh } = useAppState(l10n);
  const concerns = useConcerns(state?.status);
  const [section, setSection] = useState<Section>(() => sectionOf(window.location.hash));
  const [route, setRoute] = useState<Route>(() => routeOf(window.location.hash));
  const [notice, setNotice] = useState<Notice | null>(null);
  // R-02: an open key rotation is reminded until the kit of the newest keys is confirmed.
  const [reminder, setReminder] = useState<"rotate-kit-reminder" | "rotate-kit-outdated" | "rotate-due" | null>(null);
  const isUnlocked = state?.status.lock === "unlocked";
  const inPanel = new URLSearchParams(window.location.search).get("in") === "panel";

  useEffect(() => {
    const onHash = () => {
      setSection(sectionOf(window.location.hash));
      setRoute(routeOf(window.location.hash));
    };
    window.addEventListener("hashchange", onHash);
    return () => {
      window.removeEventListener("hashchange", onHash);
    };
  }, []);

  useEffect(() => {
    document.title = `${t(TITLES[section])} · PassReach`;
  }, [section]);

  useEffect(() => {
    if (!isUnlocked) return;
    Promise.all([request("devices.rotation", {}), request("account.newKeysDue", {})]).then(
      ([r, due]) => {
        setReminder(r === null || r.kitConfirmed ? (due ? "rotate-due" : null) : r.outdated ? "rotate-kit-outdated" : "rotate-kit-reminder");
      },
      () => undefined,
    );
  }, [isUnlocked, section]);

  const noticeId = useRef(0);
  const say: Say = (text, kind = "hint") => {
    noticeId.current += 1;
    setNotice(timedNotice(text, kind, noticeId.current));
  };
  const go = (s: Section) => {
    window.location.hash = s === "items" ? "" : s;
    setSection(s);
  };

  if (state === undefined) {
    return (
      <div class="pr-shell">
        <span />
        <p class="pr-vault__empty" role="status">
          {failed ?? t("common-loading")}
        </p>
      </div>
    );
  }

  const status: Status = state.status;
  const thread = threadState(status);
  const lock = async () => {
    await request("lock.lock", {});
  };
  const sync = async () => {
    try {
      const r = await request("sync.now", {});
      say(r.newConflicts > 0 ? t("popup-synced-conflicts", { count: r.newConflicts }) : t("popup-synced", { pulled: r.pulled, pushed: r.pushed }));
    } catch (e) {
      say(failureText(l10n, e));
    }
  };
  const openTab = () => {
    const api = webext();
    if (api === undefined) return;
    void api.tabs.create({ url: api.runtime.getURL(`vault.html${window.location.hash}`) });
  };

  let main;
  if (status.lock === "noAccount") {
    document.body.dataset["ready"] = "setup";
    main = (
      <div class="pr-shell__center">
        <div class="pr-lock">
          <Sigil source={{ kind: "empty" }} size="hero" />
          <h1 class="pr-lock__title">{t("popup-setup-needed")}</h1>
          <Button
            variant="filled"
            onClick={() => {
              const api = webext();
              if (api !== undefined) void api.tabs.create({ url: api.runtime.getURL("setup.html") });
            }}
          >
            {t("popup-setup-action")}
          </Button>
        </div>
      </div>
    );
  } else if (status.lock === "locked") {
    main = (
      <div class="pr-shell__center">
        <LockScreen state={state} onUnlocked={refresh} />
      </div>
    );
  } else if (section === "health") main = <Health />;
  else if (section === "devices") main = <Devices say={say} />;
  else if (section === "settings") main = <SettingsPage status={status} demo={state.demo} say={say} />;
  else if (section === "diagnosis") main = <Diagnosis status={status} demo={state.demo} />;
  // The generator with its session history (07 §4.4, E-04 "Verlauf des Generators").
  else if (section === "generator") main = <div class="pr-vault__generator"><Generator onCopied={() => { say(t("generator.copied"), "hint"); }} /></div>;
  else main = <Items key={JSON.stringify(route)} say={say} route={route} />;

  const unlocked = status.lock === "unlocked";
  return (
    <div class="pr-shell" data-in={inPanel ? "panel" : "tab"}>
      <header class="pr-shell__head">
        <p class="pr-shell__brand">
          <Logo locked={!unlocked} />
          <span>passreach</span>
        </p>
        <h1 class="pr-shell__title">{unlocked ? t(TITLES[section]) : ""}</h1>
        {unlocked ? (
          <Menu
            items={[
              { id: "items", label: t("vault-title"), icon: "vault", onSelect: () => { go("items"); } },
              { id: "health", label: t("health-title"), icon: "clock-countdown", onSelect: () => { go("health"); } },
              { id: "generator", label: t("generator"), icon: "asterisk", onSelect: () => { go("generator"); } },
              { id: "devices", label: t("devices-title"), icon: "command", onSelect: () => { go("devices"); } },
              { id: "settings", label: t("popup-menu-settings"), icon: "gear-six", onSelect: () => { go("settings"); } },
              { id: "diagnosis", label: t("status-open-diagnosis"), icon: "info", onSelect: () => { go("diagnosis"); } },
              ...(inPanel ? [{ id: "tab", label: t("vault-menu-open-tab"), icon: "arrows-out-simple" as const, onSelect: openTab }] : []),
              { id: "lock", label: t("popup-menu-lock"), icon: "lock-simple", onSelect: () => void lock() },
            ]}
          />
        ) : null}
      </header>
      <main class="pr-shell__main">
        {unlocked ? <UntrustedBanner state={thread.kind} onHelp={() => { go("diagnosis"); }} /> : null}
        {concerns.passwordBy === null ? null : <PasswordNotice by={concerns.passwordBy} full onOpen={() => { go("settings"); }} />}
        {unlocked && reminder !== null && section !== "settings" ? (
          <p class="pr-note" role="status">
            <a class="pr-link" href="#settings">
              {t(reminder)}
            </a>
          </p>
        ) : null}
        {unlocked && status.trust.kind === "restoring" && section !== "diagnosis" ? (
          <p class="pr-note" role="status">
            <a class="pr-link" href="#diagnosis">
              {t("restored-link")}
            </a>
          </p>
        ) : null}
        {main}
      </main>
      <StatusThread state={thread} notice={notice} banner={false} {...(unlocked ? { onSync: sync } : {})} onOpen={() => { go("diagnosis"); }} />
    </div>
  );
}
