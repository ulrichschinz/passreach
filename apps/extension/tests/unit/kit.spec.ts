// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// The emergency kit sheet and file (Settings and setup): every part of the
// kit is on it, in order, with the warning and the line for the password.

import { expect, test } from "@playwright/test";
import { kitLines, kitText } from "../../src/vault/kit";
import type { EmergencyKit } from "../../src/shared/core";

const kit: EmergencyKit = {
  accountId: "ACCOUNTID",
  serverUrls: ["https://a.example", "https://b.example"],
  serverFingerprint: ["FPRINT"],
  genesisHash: "GENESIS",
  secretKey: "ABCD-EFGH",
  link: "passreach:kit?u=x&f=y&a=z&g=w&k=v",
  createdAt: 0,
};
const t = (id: string) => `<${id}>`;

test("kit lines hold account, servers, fingerprint, secret key and link", () => {
  expect(kitLines(kit, t)).toEqual([
    ["<setup-kit-account>", "ACCOUNTID"],
    ["<settings-server>", "https://a.example, https://b.example"],
    ["<kit-page-fingerprint>", "FPRINT"],
    ["<setup-kit-secret>", "ABCD-EFGH"],
    ["<kit-page-link>", "passreach:kit?u=x&f=y&a=z&g=w&k=v"],
  ]);
});

test("kit text has title, warning, all lines and the password line", () => {
  const text = kitText(kit, t);
  expect(text.startsWith("<kit-page-title>\n\n<kit-page-warning>\n")).toBe(true);
  expect(text).toContain("<setup-kit-secret>: ABCD-EFGH\n");
  expect(text).toContain("<kit-page-link>: passreach:kit?u=x&f=y&a=z&g=w&k=v\n");
  expect(text).toContain("<kit-page-password>: ____");
  expect(text).not.toContain("<kit-unchecked>");
  expect(kitText({ ...kit, checked: true }, t)).toBe(text);
  // Not a word that it works if the server has not confirmed it (ADR 0836).
  expect(kitText({ ...kit, checked: false }, t)).toContain("<kit-page-warning>\n\n<kit-unchecked>\n");
  // Another password belongs to it: the sheet names it (ADR 0838).
  const named = (id: string, args?: Record<string, string>) => `<${id}${args?.["date"] ?? ""}>`;
  const older = kitText({ ...kit, checked: false, passwordSet: " 1 May" }, named);
  expect(older).toContain("<kit-page-warning>\n\n<kit-older-password 1 May>\n");
  expect(older).not.toContain("<kit-unchecked>");
});
