// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// E-02: the master-password strength estimate and the emergency kit file.

import { expect, test } from "@playwright/test";
import { kitText, type KitLabels } from "../../src/setup/kitFile";
import { masterPasswordBits, masterPasswordStrength } from "../../src/setup/strength";
import type { EmergencyKit } from "../../src/shared/core";

test("strength: empty and common passwords are weak", () => {
  expect(masterPasswordBits("")).toBe(0);
  expect(masterPasswordStrength("password")).toBe("weak");
  expect(masterPasswordStrength("Password1234")).toBe("weak");
  expect(masterPasswordStrength("aaaaaaaaaaaaaaaaaaaa")).toBe("weak");
  expect(masterPasswordStrength("abcdefghijklmnop")).toBe("weak");
});

test("strength: long mixed passphrases rate strong", () => {
  expect(["strong", "very-strong"]).toContain(masterPasswordStrength("Lampe-Kiesel-Orbit-Fjord-73"));
  expect(masterPasswordStrength("q7#Vt!mZ2p@Lx9&Rw4$Kb8^Nh")).toBe("very-strong");
});

test("strength: grows with length", () => {
  expect(masterPasswordBits("Tr4m-Kopf-W")).toBeLessThan(masterPasswordBits("Tr4m-Kopf-Wiese-Bogen"));
});

const labels: KitLabels = { title: "Kit", intro: "Keep", account: "Account", secret: "Secret", servers: "Server", fingerprint: "Fingerprint", genesis: "Genesis", created: "Created", link: "Kit link", password: "Master password" };

test("kit file: holds every value the sign-in needs", () => {
  const kit: EmergencyKit = {
    accountId: "ACC123",
    serverUrls: ["https://vault.tail1234.ts.net", "https://standby.tail1234.ts.net:8443"],
    serverFingerprint: ["ABCD", "EFGH", "IJKL", "MNOP"],
    genesisHash: "00ff",
    secretKey: "A3-BBBBB-CCCCC",
    link: "passreach:kit?x",
    createdAt: 1,
  };
  const text = kitText(kit, labels, "today");
  expect(text).toContain("Account: ACC123");
  expect(text).toContain("Secret: A3-BBBBB-CCCCC");
  expect(text).toContain("https://vault.tail1234.ts.net , https://standby.tail1234.ts.net:8443");
  expect(text).toContain("Fingerprint: ABCD EFGH IJKL MNOP");
  // The real client signs in only with the full kit link.
  expect(text).toContain("Kit link:\npassreach:kit?x");
  // The master password is never written, only a blank line for the pen.
  expect(text).toMatch(/Master password: _+/);
});
