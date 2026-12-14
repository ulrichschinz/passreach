// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Item editing in the built extension: create with a match mode, update
// the address's match mode, trash, restore, and delete for good (only from
// the trash).

import { send } from "./driver";
import { expect, test } from "./fixture";

interface Detail { item: { summary: { id: string; trashedAt?: number }; revision: number; uris: { uri: string; matchMode: string }[] } }

test("create, change match mode, trash, restore, delete for good", async ({ driver: d }) => {
  await d.open("vault.html");
  await send(d, "demo.reset", { scenario: "unlocked", extraItems: 0 });
  const draft = {
    template: "login",
    name: "Bearbeiten-Test",
    fields: [
      { kind: "username", label: "Benutzername", sensitive: false, value: { kind: "set", value: "mara" } },
      { kind: "password", label: "Passwort", sensitive: true, value: { kind: "set", value: "Pw-1-sehr-lang!" } },
    ],
    uris: [{ uri: "https://edit.e04.test/login", matchMode: "exact" }],
    tags: [],
    notes: "Notiz",
    favorite: false,
    reprompt: false,
  };
  const made = (await send(d, "vault.create", { draft })) as { ok: boolean; value: Detail };
  expect(made.ok).toBe(true);
  const id = made.value.item.summary.id;
  expect(made.value.item.uris[0]?.matchMode).toBe("exact");

  const changed = (await send(d, "vault.update", { id, revision: made.value.item.revision, draft: { ...draft, uris: [{ uri: "https://edit.e04.test/login", matchMode: "domain" }] } })) as { ok: boolean; value: Detail };
  expect(changed.ok).toBe(true);
  expect(changed.value.item.uris[0]?.matchMode).toBe("domain");

  // Delete for good refuses a live item.
  expect(((await send(d, "vault.deleteForever", { id })) as { ok: boolean }).ok).toBe(false);
  expect(await send(d, "vault.trash", { id })).toEqual({ ok: true, value: null });
  expect(((await send(d, "vault.get", { id })) as { value: Detail }).value.item.summary.trashedAt).toBeDefined();
  expect(await send(d, "vault.restore", { id })).toEqual({ ok: true, value: null });
  expect(((await send(d, "vault.get", { id })) as { value: Detail }).value.item.summary.trashedAt ?? undefined).toBeUndefined();
  expect(await send(d, "vault.trash", { id })).toEqual({ ok: true, value: null });
  expect(await send(d, "vault.deleteForever", { id })).toEqual({ ok: true, value: null });
  expect(((await send(d, "vault.get", { id })) as { ok: boolean }).ok).toBe(false);
});
