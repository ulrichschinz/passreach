// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The vault page (docs/09 §6.3) in the side panel and in a tab: one shell
// with the section in the hash (#items, #health, #devices, #settings,
// #diagnosis), the lock screen while locked, the status thread at the
// bottom. No tab bar (09 §1): sections are reached through the menu.

import { useEffect, useRef, useState } from "preact/hooks";
import { request } from "../shared/channel";
import type { Status } from "../shared/core";
import { webext } from "../shared/webext";
import { Button, Menu, Sigil, StatusThread, timedNotice, UntrustedBanner, type Notice } from "../ui";
import { LockScreen } from "../app/LockScreen";
import { threadState, useAppState } from "../app/state";
import { useAppText, type AppTextId } from "../app/texts";
import { Devices } from "./Devices";
import { Diagnosis } from "./Diagnosis";
import { Health } from "./Health";
import { Items } from "./Items";
import { SettingsPage } from "./Settings";

export type Section = "items" | "health" | "devices" | "settings" | "diagnosis";
const SECTIONS: readonly Section[] = ["items", "health", "devices", "settings", "diagnosis"];

function sectionOf(hash: string): Section {
  const s = hash.replace(/^#/, "");
  return SECTIONS.find((x) => x === s) ?? "items";
}

const TITLES: Record<Section, AppTextId | "status-open-diagnosis"> = {
  items: "vault-title",
  health: "health-title",
  devices: "devices-title",
  settings: "settings-title",
  diagnosis: "diag-title",
};

/** Shows a slip in the status thread; any section may call it. */
export type Say = (text: string, kind?: Notice["kind"]) => void;

export function VaultApp() {
  const t = useAppText();
  const { state, failed, refresh } = useAppState();
  const [section, setSection] = useState<Section>(() => sectionOf(window.location.hash));
  const [notice, setNotice] = useState<Notice | null>(null);
  const inPanel = new URLSearchParams(window.location.search).get("in") === "panel";

  useEffect(() => {
    const onHash = () => {
      setSection(sectionOf(window.location.hash));
    };
    window.addEventListener("hashchange", onHash);
    return () => {
      window.removeEventListener("hashchange", onHash);
    };
  }, []);

  useEffect(() => {
    document.title = `${t(TITLES[section])} · PassReach`;
  }, [section]);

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
          {failed ? t("common-error") : t("common-loading")}
        </p>
      </div>
    );
  }

  const status: Status = state.status;
  const thread = threadState(status);
  const lock = async () => {
    await request("lock.lock", {});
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
  else if (section === "diagnosis") main = <Diagnosis status={status} />;
  else main = <Items say={say} />;

  const unlocked = status.lock === "unlocked";
  return (
    <div class="pr-shell" data-in={inPanel ? "panel" : "tab"}>
      <header class="pr-shell__head">
        <p class="pr-shell__brand">passreach</p>
        <h1 class="pr-shell__title">{unlocked ? t(TITLES[section]) : ""}</h1>
        {unlocked ? (
          <Menu
            items={[
              { id: "items", label: t("vault-menu-items"), icon: "vault", onSelect: () => { go("items"); } },
              { id: "health", label: t("vault-menu-health"), icon: "clock-countdown", onSelect: () => { go("health"); } },
              { id: "devices", label: t("vault-menu-devices"), icon: "command", onSelect: () => { go("devices"); } },
              { id: "settings", label: t("vault-menu-settings"), icon: "gear-six", onSelect: () => { go("settings"); } },
              { id: "diagnosis", label: t("status-open-diagnosis"), icon: "info", onSelect: () => { go("diagnosis"); } },
              ...(inPanel ? [{ id: "tab", label: t("vault-menu-open-tab"), icon: "arrows-out-simple" as const, onSelect: openTab }] : []),
              { id: "lock", label: t("popup-menu-lock"), icon: "lock-simple", onSelect: () => void lock() },
            ]}
          />
        ) : null}
      </header>
      <main class="pr-shell__main">
        {unlocked && thread.kind === "untrusted" ? <UntrustedBanner onHelp={() => { go("diagnosis"); }} /> : null}
        {main}
      </main>
      <StatusThread state={thread} notice={notice} banner={false} onOpen={() => { go("diagnosis"); }} />
    </div>
  );
}
