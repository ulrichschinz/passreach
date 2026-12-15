// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The emergency kit as a printable sheet and as a text file (docs/08 §11).
// The sheet is built with DOM nodes (no HTML strings) in a fresh window that
// holds no script; the browser's print dialog also offers "Save as PDF".

import type { EmergencyKit } from "../shared/core";
import type { AppTextId } from "../app/texts";
import { fontSizes, line, themes, timer } from "../../../../design/dist/tokens";

type T = (id: AppTextId) => string;

/** The kit's lines as label/value pairs, in the order of the sheet. */
export function kitLines(kit: EmergencyKit, t: T): [string, string][] {
  return [
    [t("setup-kit-account"), kit.accountId],
    [t("settings-server"), kit.serverUrls.join(", ")],
    [t("kit-page-fingerprint"), kit.serverFingerprint.join(" ")],
    [t("setup-kit-secret"), kit.secretKey],
    [t("kit-page-link"), kit.link],
  ];
}

/** The kit as plain text (the file the CLI's `kit --out` writes, translated). */
export function kitText(kit: EmergencyKit, t: T): string {
  const lines = [t("kit-page-title"), "", t("kit-page-warning"), ""];
  for (const [label, value] of kitLines(kit, t)) lines.push(`${label}: ${value}`);
  lines.push("", `${t("kit-page-password")}: ______________________________`, "");
  return lines.join("\n");
}

/** Opens the kit as a sheet in a new window and starts printing. */
export function printKit(kit: EmergencyKit, t: T): boolean {
  const w = window.open("", "_blank");
  if (w === null) return false;
  const d = w.document;
  d.title = t("kit-page-title");
  const style = d.createElement("style");
  // The sheet has no token stylesheet: its values come from the tokens here,
  // ink in the Papier theme's text colour.
  const ink = themes.papier["text.primary"];
  style.textContent =
    `body{font:${String(fontSizes.md)}px/1.5 system-ui,sans-serif;max-width:40em;margin:2em auto;color:${ink}}` +
    "h1{font-size:1.5em}dt{font-weight:600;margin-top:1em}dd{margin:0;font-family:ui-monospace,monospace;word-break:break-all}" +
    `.warn{border:${String(line.thread)}px solid ${ink};padding:.75em}.line{border-bottom:${String(line.hair)}px solid ${ink};height:2em}`;
  d.head.append(style);
  const h1 = d.createElement("h1");
  h1.textContent = t("kit-page-title");
  const warn = d.createElement("p");
  warn.className = "warn";
  warn.textContent = t("kit-page-warning");
  const dl = d.createElement("dl");
  for (const [label, value] of [...kitLines(kit, t), [t("kit-page-password"), ""] as [string, string]]) {
    const dt = d.createElement("dt");
    dt.textContent = label;
    const dd = d.createElement("dd");
    if (value === "") dd.className = "line";
    else dd.textContent = value;
    dl.append(dt, dd);
  }
  d.body.replaceChildren(h1, warn, dl);
  w.focus();
  w.print();
  return true;
}

/** Offers the kit as a text file download. */
export function saveKit(kit: EmergencyKit, t: T): void {
  const blob = new Blob([kitText(kit, t)], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "passreach-emergency-kit.txt";
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
  }, timer.kitRelease);
}
