// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// A damaged item (spec/protocol.md §6.4) is marked in every list, and never
// shows as a row without a text.

import { expect, test } from "@playwright/test";
import { rowText } from "../../src/shared/damaged";

const row = (name: string, subtitle?: string, damagedBy?: string) => rowText({ name, subtitle, damagedBy }, "Damaged");

test("a damaged item is marked in its row", () => {
  expect(row("Mail", "me@a.test")).toEqual({ title: "Mail", detail: "me@a.test" });
  expect(row("Mail")).toEqual({ title: "Mail" });
  expect(row("Mail", "me@a.test", "00")).toEqual({ title: "Mail", detail: "Damaged · me@a.test" });
  expect(row("Mail", undefined, "00")).toEqual({ title: "Mail", detail: "Damaged" });
  expect(row("", undefined, "00")).toEqual({ title: "Damaged" });
});
