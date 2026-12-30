// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// E-02 main path on the fake client: invitation → fingerprint → master
// password with strength meter → emergency kit saved as a file and
// confirmed → home seal → save-offer mode.

import { click, fill, send, waitFor, waitReady } from "./driver";
import { expect, test } from "./fixture";

test("the setup wizard creates an account with strength meter and kit file", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "noAccount", extraItems: 0 });
  await d.open("setup.html");
  expect(await waitReady(d)).toBe("setup");
  // An empty field is no expired invitation; pairing has a field of its own and says what it needs.
  await click(d, "button", "Verbinden");
  await waitFor(d, () => document.body.innerText.includes("Füge zuerst den Einladungslink ein."), null);
  await click(d, "button", "Mit Code koppeln");
  await waitFor(d, () => document.querySelector("main label")?.textContent.includes("Kopplungslink") === true, null);
  await click(d, "button", "Koppeln");
  await waitFor(d, () => document.body.innerText.includes("Füge zuerst den Kopplungslink ein."), null);
  await click(d, "button", "Zurück");
  await waitFor(d, () => document.querySelector("main label")?.textContent.includes("Einladungslink") === true, null);
  await click(d, "button", "Beispiel-Einladung einsetzen");
  await click(d, "button", "Verbinden");
  await waitFor(d, () => document.querySelector(".pr-fingerprint") !== null, null);
  await click(d, "button", "Stimmt überein");
  await waitFor(d, () => document.querySelectorAll("input[type=password]").length === 2, null);

  // The suggestion fills both fields with the same passphrase.
  await click(d, "button", "Passphrase vorschlagen");
  await waitFor(d, () => {
    const v = Array.from(document.querySelectorAll<HTMLInputElement>(".pr-setup input[type=password]")).map((i) => i.value);
    return v.length === 2 && v[0] !== "" && v[0] === v[1];
  }, null);
  await fill(d, ".pr-setup input[type=password]", "password");
  await waitFor(d, () => document.querySelector("[data-strength]")?.getAttribute("data-strength") === "weak", null);
  const strong = "Lampe-Kiesel-Orbit-Fjord-73-Wiese";
  await fill(d, ".pr-setup input[type=password]", strong);
  await waitFor(d, () => ["strong", "very-strong"].includes(document.querySelector("[data-strength]")?.getAttribute("data-strength") ?? ""), null);
  await d.evaluate((pw) => {
    const inputs = document.querySelectorAll<HTMLInputElement>(".pr-setup input[type=password]");
    const last = inputs[inputs.length - 1];
    if (last === undefined) throw new Error("no repeat field");
    last.value = pw;
    last.dispatchEvent(new Event("input", { bubbles: true }));
  }, strong);
  await click(d, "button", "Weiter");

  // Kit step: the confirmation is required, the file save sets the notice.
  await waitFor(d, () => document.querySelector("input[type=checkbox]") !== null, null);
  expect(await d.evaluate(() => document.querySelector(".pr-kit-sheet") === null, null)).toBe(true);
  // The browser's real download is stubbed: it would leave the test's profile.
  await d.evaluate(() => {
    HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) {
      document.body.dataset["kitDownload"] = this.download;
    };
  }, null);
  await click(d, "button", "Notfallkit als Datei speichern");
  await waitFor(d, () => document.body.dataset["kitDownload"] === "passreach-emergency-kit.txt", null);
  await waitFor(d, () => document.body.innerText.includes("Downloads"), null);
  await click(d, "button", "Weiter");
  await waitFor(d, () => document.body.innerText.includes("Bestätige zuerst"), null);
  await click(d, "input[type=checkbox]");
  await click(d, "button", "Weiter");
  await waitFor(d, () => document.querySelector(".pr-setup [class*=seal]") !== null || document.body.innerText.includes("Heimsiegel"), null);
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { status: { lock: "unlocked" } } });

  // Last step: the save-offer mode (07 §4.1) is chosen here.
  await click(d, "button", "Weiter");
  await waitFor(d, () => document.querySelector("input[name=setup-mode]") !== null, null);
  await click(d, "input[name=setup-mode]");
  await waitFor(d, () => document.querySelector<HTMLInputElement>("input[name=setup-mode]")?.checked === true, null);
  expect(await send(d, "app.state", {})).toMatchObject({ ok: true, value: { mode: "strict" } });

  // The offer to import leads to the import, not to a word that it does not exist.
  await d.evaluate(() => {
    const g = globalThis as unknown as Record<"browser" | "chrome", { tabs: { create(p: { url: string }): Promise<void> } } | undefined>;
    const tabs = (g.browser ?? g.chrome)?.tabs;
    if (tabs !== undefined) tabs.create = (p) => { document.body.dataset["opened"] = p.url; return Promise.resolve(); };
  }, null);
  await click(d, "button", "Importieren");
  await waitFor(d, () => document.body.dataset["opened"]?.endsWith("/vault.html#import") === true, null);
  await d.open("vault.html#import");
  await waitFor(d, () => {
    const at = document.querySelector(".pr-transfer input:focus")?.getBoundingClientRect().top ?? -1;
    return at >= 0 && at < window.innerHeight;
  }, null);
});

test("a used invitation says so and shows the way to the account", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "noAccount", extraItems: 0 });
  await d.open("setup.html");
  expect(await waitReady(d)).toBe("setup");
  await click(d, "button", "Beispiel-Einladung einsetzen");
  // The fake server's used invitation (`FakeClient::USED_INVITE_LINK`): of the same length.
  const link = await d.evaluate(() => document.querySelector<HTMLInputElement>("main input, main textarea")?.value ?? "", null);
  const used = link.replace(/t=FAKEINVITEVALID(A+)$/, (_, a: string) => `t=FAKEINVITEUSED${a}A`);
  expect(used).not.toBe(link);
  await fill(d, "main input, main textarea", used);
  await click(d, "button", "Verbinden");
  await waitFor(d, () => document.querySelector(".pr-fingerprint") !== null, null);
  await click(d, "button", "Stimmt überein");
  await waitFor(d, () => document.querySelectorAll("input[type=password]").length === 2, null);
  await click(d, "button", "Passphrase vorschlagen");
  await waitFor(d, () => Array.from(document.querySelectorAll<HTMLInputElement>(".pr-setup input[type=password]")).every((i) => i.value !== ""), null);
  await click(d, "button", "Weiter");
  await waitFor(d, () => document.body.innerText.includes("Mit dieser Einladung wurde schon ein Konto angelegt.") && document.body.innerText.includes("Ich habe schon ein Konto"), null);
});
