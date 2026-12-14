// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The emergency kit as a text file and as a print sheet (08 §11, 09 §8).
// The kit holds the Account Secret Key in clear by design: it is the paper
// (or file) the person keeps offline. Nothing here stores it in the
// extension; the file goes straight to the browser's download.

import type { EmergencyKit } from "../shared/core";

export interface KitLabels {
  title: string;
  intro: string;
  account: string;
  secret: string;
  servers: string;
  fingerprint: string;
  genesis: string;
  created: string;
  link: string;
  password: string;
}

/** The kit as plain text, one labelled value per line. */
export function kitText(kit: EmergencyKit, l: KitLabels, created: string): string {
  return [
    l.title,
    "",
    l.intro,
    "",
    `${l.account}: ${kit.accountId}`,
    `${l.secret}: ${kit.secretKey}`,
    `${l.servers}: ${kit.serverUrls.join(" , ")}`,
    `${l.fingerprint}: ${kit.serverFingerprint.join(" ")}`,
    `${l.genesis}: ${kit.genesisHash}`,
    `${l.created}: ${created}`,
    "",
    `${l.link}:`,
    kit.link,
    "",
    `${l.password}: ______________________________`,
    "",
  ].join("\n");
}

/** File name without the account in it (the name may show in download lists). */
export const KIT_FILE_NAME = "passreach-emergency-kit.txt";

/** Hands the text to the browser's download; the object URL is revoked when the page goes. */
export function downloadText(name: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.rel = "noopener";
  document.body.append(a);
  a.click();
  a.remove();
  window.addEventListener(
    "pagehide",
    () => {
      URL.revokeObjectURL(url);
    },
    { once: true },
  );
}
