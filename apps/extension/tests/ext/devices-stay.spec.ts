// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

/// <reference types="node" />

// SCR-15: before a revocation or a key rotation the user sees every device
// that stays, with the date it was added and by whom, and only the ticked
// ones stay.

import { click, fill, send, waitFor, type ExtDriver } from "./driver";
import { expect, test } from "./fixture";

const PASSWORD = "correct horse battery staple";
const DIALOG = "dialog[open]";

interface ShownDevice {
  id: string;
  name: string;
  thisDevice: boolean;
  revoked: boolean;
}

test.use({ extLocale: "en-US" });

test.beforeEach(async ({ driver: d }) => {
  await d.open("vault.html");
  expect(await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 })).toMatchObject({ ok: true });
});

const devices = async (d: ExtDriver) => (await send(d, "devices.list", {})).value as ShownDevice[];

/** The rows of the list: text, tick, and whether the tick can be changed. */
const rows = (d: ExtDriver) =>
  d.evaluate(
    (dialog) =>
      Array.from(document.querySelectorAll<HTMLElement>(`${dialog} [data-stay] label`)).map((l) => {
        const box = l.querySelector("input");
        return { text: l.innerText, ticked: box?.checked === true, fixed: box?.disabled === true };
      }),
    DIALOG,
  );

const list = (d: ExtDriver) => waitFor(d, (dialog) => document.querySelector(`${dialog} [data-stay]`) !== null, DIALOG);

test("revoking shows the devices that stay, and only the ticked ones do", async ({ driver: d }) => {
  await d.open("vault.html#devices");
  await waitFor(d, () => document.body.dataset["ready"] === "devices", null);
  await click(d, ".pr-device .pr-button--danger");
  await list(d);

  const all = (await devices(d)).filter((x) => !x.revoked);
  const shown = await rows(d);
  expect(shown).toHaveLength(all.length - 1);
  const gone = all.find((x) => !shown.some((r) => r.text.includes(x.name)));
  const own = all.find((x) => x.thisDevice);
  if (gone === undefined || own === undefined) throw new Error("devices of the sample account");
  for (const r of shown) {
    expect(r.text).toMatch(/First device, since .*\d{4}|Added on .*\d{4}.* by \S/);
    expect(r.ticked).toBe(true);
    expect(r.fixed, "only this device is fixed").toBe(r.text.startsWith(own.name));
  }

  // The dialog says what each answer does, and what a plain revocation does not.
  const variant = () => d.evaluate((dialog) => document.querySelector<HTMLElement>(`${dialog} [data-variant]`)?.innerText ?? "", DIALOG);
  expect(await variant()).toBe("");
  await click(d, `${DIALOG} label`, "not sure");
  await waitFor(d, (dialog) => document.querySelector(`${dialog} [data-variant="rotate"]`) !== null, DIALOG);
  await click(d, `${DIALOG} label`, "surely locked");
  await waitFor(d, (dialog) => document.querySelector(`${dialog} [data-variant="revoke-only"]`) !== null, DIALOG);
  expect(await variant()).toContain("does not stop anyone who already took the keys");

  // Without a tick on the third device, both go. A wrong password in between
  // does not bring the tick back.
  await click(d, `${DIALOG} [data-stay] input:not(:disabled)`);
  await fill(d, `${DIALOG} input[type=text]`, gone.name);
  await fill(d, `${DIALOG} input[type=password]`, "wrong password");
  await click(d, `${DIALOG} .pr-button--danger`);
  await waitFor(d, (dialog) => document.querySelector<HTMLInputElement>(`${dialog} input[type=password]`)?.value === "", DIALOG);
  expect((await rows(d)).filter((r) => r.ticked)).toHaveLength(1);
  await fill(d, `${DIALOG} input[type=password]`, PASSWORD);
  await click(d, `${DIALOG} .pr-button--danger`);
  await waitFor(d, () => document.body.innerText.includes("The keys of your vault are still the same."), null);
  expect((await devices(d)).filter((x) => !x.revoked).map((x) => x.id)).toEqual([own.id]);
});

test("a list that is out of date changes nothing", async ({ driver: d }) => {
  const all = await devices(d);
  const gone = all.find((x) => !x.thisDevice && !x.revoked);
  const preview = (await send(d, "devices.stayPreview", { removing: gone?.id ?? null })).value as { headSeq: number; devices: { device: ShownDevice }[] };
  const stay = { headSeq: preview.headSeq + 1, remaining: preview.devices.map((x) => x.device.id) };
  expect(await send(d, "devices.revoke", { id: gone?.id, wasUnlocked: "yes", stay, password: PASSWORD })).toMatchObject({ ok: false, failure: { code: "DevicesChanged" } });
  expect(await devices(d)).toEqual(all);
});

test("the key rotation shows the same list", async ({ driver: d }) => {
  await d.open("vault.html#settings");
  await waitFor(d, () => document.body.dataset["ready"] === "settings", null);
  await click(d, "button", "Rotate keys");
  await list(d);
  const all = (await devices(d)).filter((x) => !x.revoked);
  expect(await rows(d)).toHaveLength(all.length);
  await click(d, `${DIALOG} [data-stay] input:not(:disabled)`);
  await fill(d, `${DIALOG} input[type=password]`, PASSWORD);
  await d.press("Enter");
  await waitFor(d, (dialog) => document.querySelector(dialog) === null, DIALOG);
  expect((await devices(d)).filter((x) => !x.revoked)).toHaveLength(all.length - 1);
});

test("a removed device is not kept silently by a rotation that is already open", async ({ driver: d }) => {
  await d.open("vault.html#settings");
  await waitFor(d, () => document.body.dataset["ready"] === "settings", null);
  await click(d, "button", "Rotate keys");
  await list(d);
  // Another device starts a rotation that keeps all devices while the dialog is open.
  const preview = (await send(d, "devices.stayPreview", { removing: null })).value as { headSeq: number; devices: { device: ShownDevice }[] };
  const stay = { headSeq: preview.headSeq, remaining: preview.devices.map((x) => x.device.id) };
  expect(await send(d, "account.rotate", { stay, password: PASSWORD })).toMatchObject({ ok: true });
  await click(d, `${DIALOG} [data-stay] input:not(:disabled)`);
  await fill(d, `${DIALOG} input[type=password]`, PASSWORD);
  await d.press("Enter");
  await waitFor(d, () => document.body.innerText.includes("Another key rotation is still open."), null);
  await waitFor(d, () => document.body.innerText.includes("The key change is not finished"), null);
  expect((await devices(d)).filter((x) => !x.revoked)).toHaveLength(stay.remaining.length);
});

test("a list that is out of date is loaded again in the dialog", async ({ driver: d }) => {
  const all = (await devices(d)).filter((x) => !x.revoked);
  const others = all.filter((x) => !x.thisDevice);
  const [gone, second] = others;
  if (gone === undefined || second === undefined) throw new Error("devices of the sample account");
  await d.open("vault.html#devices");
  await waitFor(d, () => document.body.dataset["ready"] === "devices", null);
  await click(d, ".pr-device .pr-button--danger");
  await list(d);
  const before = await rows(d);
  const target = others.find((x) => !before.some((r) => r.text.includes(x.name)));
  const other = target === gone ? second : gone;
  if (target === undefined) throw new Error("the dialog leaves the revoked device out");
  // Meanwhile the other device goes.
  const preview = (await send(d, "devices.stayPreview", { removing: other.id })).value as { headSeq: number; devices: { device: ShownDevice }[] };
  const stay = { headSeq: preview.headSeq, remaining: preview.devices.map((x) => x.device.id) };
  expect(await send(d, "devices.revoke", { id: other.id, wasUnlocked: "no", stay, password: PASSWORD })).toMatchObject({ ok: true });
  await click(d, `${DIALOG} label`, "surely locked");
  await fill(d, `${DIALOG} input[type=text]`, target.name);
  await fill(d, `${DIALOG} input[type=password]`, PASSWORD);
  await click(d, `${DIALOG} .pr-button--danger`);
  await waitFor(d, (dialog) => (document.querySelector<HTMLElement>(dialog)?.innerText ?? "").includes("Your devices have changed in the meantime."), DIALOG);
  await waitFor(d, (dialog) => document.querySelectorAll(`${dialog} [data-stay] input`).length > 0, DIALOG);
  expect(await rows(d)).toHaveLength(before.length - 1);
  expect((await devices(d)).filter((x) => !x.revoked)).toHaveLength(all.length - 1);
});
