// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Moving in and out through Settings → Data on the REAL client (ADR 0745):
// a synthetic Bitwarden export in, the same again, the encrypted export
// PRX1 out and into another, empty account. Field-by-field checks are in
// crates/pr-import/tests/moving.rs and crates/pr-client/tests/real_transfer.rs;
// here the page, the channel and the KDF worker are under test. Needs the
// same server and build as real.spec.ts.

import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import process from "node:process";
import { launch, send, waitFor, type ExtDriver } from "./driver";
import { expect, extPort, test } from "./fixture";

const MOCK = process.env["PR_MOCK_URL"] ?? "";
const SERVER_ID = process.env["PR_MOCK_SERVER_ID"] ?? "";
const PASSWORD = "moving day master password";
const FILE_PASSWORD = "moving day file password";
const FIXTURE = resolve(dirname(fileURLToPath(import.meta.url)), "../../../../crates/pr-import/tests/fixtures/bitwarden-full.json");

test.skip(MOCK === "" || SERVER_ID === "", "needs PR_MOCK_URL and PR_MOCK_SERVER_ID (server running)");

function b32(bytes: Uint8Array): string {
  const bits = Array.from(bytes, (b) => b.toString(2).padStart(8, "0")).join("");
  return (bits.match(/.{1,5}/gu) ?? []).map((x) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[Number.parseInt(x.padEnd(5, "0"), 2)]).join("");
}

/** A new, empty account, with Settings → Data on the screen. */
async function account(d: ExtDriver): Promise<void> {
  const token = randomBytes(32);
  const r = await fetch(`${MOCK}/mock/invites?token=${token.toString("hex")}`, { method: "POST", headers: { "PassReach-Mock-Control": "1" } });
  expect(r.ok, await r.text()).toBe(true);
  const link = `passreach:invite?u=${encodeURIComponent(MOCK)}&f=${b32(Buffer.from(SERVER_ID, "hex"))}&t=${b32(token)}`;
  await d.open("setup.html");
  expect(await send(d, "setup.invite", { link })).toMatchObject({ ok: true });
  const kit = await send(d, "setup.create", { link, password: PASSWORD });
  expect(kit.ok, JSON.stringify(kit.failure)).toBe(true);
  await send(d, "setup.kitStored", {});
  await d.open("vault.html#settings");
  await waitFor(d, () => document.querySelector(".pr-transfer") !== null, null);
}

/** Types into the password field with this label. */
async function type(d: ExtDriver, label: string, value: string): Promise<void> {
  const found = await d.evaluate(
    ({ label, value }) => {
      const input = Array.from(document.querySelectorAll<HTMLInputElement>(".pr-transfer input[type=password]")).find((i) => Array.from(i.labels ?? []).some((l) => l.innerText.trim() === label));
      if (input === undefined) return false;
      input.value = value;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    },
    { label, value },
  );
  expect(found, label).toBe(true);
}

async function press(d: ExtDriver, label: string): Promise<void> {
  await waitFor(
    d,
    (label) => {
      const b = Array.from(document.querySelectorAll<HTMLButtonElement>(".pr-transfer button")).find((x) => x.innerText.trim() === label);
      if (b === undefined || b.getAttribute("aria-disabled") === "true") return false;
      b.click();
      return true;
    },
    label,
  );
}

/** Imports a file as a user does and returns what the page then says. */
async function importFile(d: ExtDriver, kind: string, content: Uint8Array, password = ""): Promise<string> {
  // The radio buttons in their order on the page; an old report is marked so that it is not read as the new one.
  await d.evaluate(
    (at) => {
      document.querySelectorAll<HTMLInputElement>("input[name=transfer-kind]")[at]?.click();
      for (const old of document.querySelectorAll<HTMLElement>(".pr-transfer__report, .pr-transfer [role=alert]")) old.dataset["old"] = "";
    },
    ["bitwarden", "csv", "passreach"].indexOf(kind),
  );
  await d.evaluate((b64) => {
    const input = document.querySelector<HTMLInputElement>(".pr-transfer input[type=file]");
    if (input === null) throw new Error("no file input");
    const files = new DataTransfer();
    files.items.add(new File([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], "export"));
    input.files = files.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }, Buffer.from(content).toString("base64"));
  if (password !== "") await type(d, "Exportpasswort der Datei", password);
  await press(d, "Importieren");
  await waitFor(d, () => document.querySelector(".pr-transfer__report:not([data-old]), .pr-transfer [role=alert]:not([data-old])") !== null, null, 60_000);
  return d.evaluate(() => document.querySelector<HTMLElement>(".pr-transfer__report:not([data-old]), .pr-transfer [role=alert]:not([data-old])")?.innerText ?? "", null);
}

test("Settings → Data: Bitwarden in, again, PRX1 out and into an empty account", async ({ driver: d, extBrowser }, info) => {
  test.setTimeout(240_000);
  await account(d);
  const bitwarden = readFileSync(FIXTURE);
  // The wrong format is refused in words, and nothing is created.
  expect(await importFile(d, "csv", bitwarden)).toContain("passt nicht zum gewählten Format");
  const first = await importFile(d, "bitwarden", bitwarden);
  expect(first).toContain("Importiert: 14 / 14");
  expect(first).toContain("contract.pdf");
  expect(first).toContain("passkey for rsa.example.test not taken over");
  expect(first).not.toContain("-secret-");
  const second = await importFile(d, "bitwarden", bitwarden);
  expect(second).toContain("Importiert: 0 / 14");
  expect(second).toContain("Schon im Tresor, nicht noch einmal importiert: 14");

  // Export: not without the right master password.
  expect(await send(d, "transfer.export", { master: "wrong wrong", password: FILE_PASSWORD })).toMatchObject({ ok: false, failure: { error: { kind: "wrongPassword" } } });
  const out = (await send(d, "transfer.export", { master: PASSWORD, password: FILE_PASSWORD })) as { ok: boolean; value: { file: string; items: number; leftOut: string[] }; failure?: unknown };
  expect(out.ok, JSON.stringify(out.failure)).toBe(true);
  expect(out.value).toMatchObject({ items: 14, leftOut: [] });
  const file = Buffer.from(out.value.file, "base64");
  // The page does the same and shows what is in the file.
  await type(d, "Dein Master-Passwort", PASSWORD);
  await type(d, "Exportpasswort, mindestens 8 Zeichen", FILE_PASSWORD);
  await type(d, "Exportpasswort wiederholen", FILE_PASSWORD);
  await press(d, "Verschlüsselt exportieren");
  await waitFor(d, () => document.querySelector<HTMLElement>(".pr-transfer")?.innerText.includes("Einträge in der Datei: 14") === true, null, 60_000);

  const other = await launch(extBrowser, { locale: "de-DE", scheme: "dark", port: extPort(info.parallelIndex) + 20 });
  try {
    await account(other);
    expect(await importFile(other, "passreach", file)).toContain("Gib ihr Exportpasswort ein");
    expect(await importFile(other, "passreach", file, "wrong password")).toContain("Das Exportpasswort ist falsch");
    const moved = await importFile(other, "passreach", file, FILE_PASSWORD);
    // Nothing is lost on the way; only items that ask again may be named, under a
    // heading with their number (ADR 0745, 8).
    const lines = moved.split("\n").filter((l) => l.trim() !== "" && !/its secrets cannot be opened|\(\d+\)$/u.test(l.trim()));
    expect(lines).toEqual(["Importiert: 14 / 14"]);
    // Same content in both vaults: each entry of the file is a duplicate now.
    expect(await importFile(other, "passreach", file, FILE_PASSWORD)).toContain("Schon im Tresor, nicht noch einmal importiert: 14");
    const trash = (await send(other, "vault.list", { filter: { view: "trash", sort: "name" } })) as { value: { name: string }[] };
    expect(trash.value.map((i) => i.name)).toEqual(["In the trash"]);
    await expect.poll(async () => ((await send(other, "app.state", {})) as { value: { status: { pendingWrites: number } } }).value.status.pendingWrites, { timeout: 15_000 }).toBe(0);
  } finally {
    await other.close();
  }
});
