// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// HostCompared marks label by label (critique round 4, M3): a readable label
// is marked only when its own text differs, and the character diff runs only
// inside the A-labels of the labels that differ. These tests need no browser.

import { expect, test } from "@playwright/test";
import { compareHosts } from "../src/ui/HostName";
import { encodeLabel } from "../src/ui/punycode";

const x = (s: string) => `xn--${encodeLabel(s)}`;

/** The marked text per label, "" for an unmarked label. */
const marks = (labels: readonly (readonly { text: string; marked: boolean }[])[] | undefined) =>
  (labels ?? []).map((runs) =>
    runs
      .filter((r) => r.marked)
      .map((r) => r.text)
      .join(""),
  );

test("a new right-to-left subdomain marks only itself, not the next label's dot", () => {
  const page = `${x("مثال")}.bank.example`;
  const c = compareHosts(page, "bank.example");
  expect(marks(c.readable)).toEqual(["مثال", "", ""]);
  expect(marks(c.runs)).toEqual([x("مثال"), "", ""]);
  // The saved host has nothing the page lacks.
  const s = compareHosts("bank.example", page);
  expect(s.readable).toBeUndefined();
  expect(marks(s.runs)).toEqual(["", ""]);
});

test("a shared xn-- prefix does not tie two different labels together", () => {
  const page = `${x("ישראל")}.${x("שלום")}.com`;
  const saved = `${x("שלום")}.com`;
  const c = compareHosts(page, saved);
  // The registrable label is the same on both sides and stays unmarked.
  expect(marks(c.readable)).toEqual(["ישראל", "", ""]);
  expect(marks(c.runs)).toEqual([x("ישראל"), "", ""]);
  const s = compareHosts(saved, page);
  expect(marks(s.readable)).toEqual(["", ""]);
  expect(marks(s.runs)).toEqual(["", ""]);
});

test("a difference only inside an IDN label marks that label and the differing characters of its A-label", () => {
  const page = `${x("bücher")}.example`;
  const saved = `${x("büchen")}.example`;
  const c = compareHosts(page, saved);
  expect(marks(c.readable)).toEqual(["bücher", ""]);
  const [head, changed] = (() => {
    const a = x("bücher");
    const b = x("büchen");
    let p = 0;
    while (a[p] === b[p]) p++;
    let s = 0;
    while (a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
    return [a.slice(0, p), a.slice(p, a.length - s)];
  })();
  expect(head.startsWith("xn--")).toBe(true);
  expect(marks(c.runs)).toEqual([changed, ""]);
  // Only part of the A-label is marked, never the "xn--" both share.
  expect(changed.startsWith("xn--")).toBe(false);
});

test("a plain ASCII pair marks the differing characters of the differing label", () => {
  const c = compareHosts("login.example-bank.com", "login.example.com");
  expect(c.readable).toBeUndefined();
  expect(marks(c.runs)).toEqual(["", "-bank", ""]);
  const s = compareHosts("login.example.com", "login.example-bank.com");
  expect(marks(s.runs)).toEqual(["", "", ""]);
  // A whole new label carries its own dot, not the next label's.
  expect(marks(compareHosts("a.b.example.com", "b.example.com").runs)).toEqual(["a", "", "", ""]);
  expect(marks(compareHosts("a.x.b.com", "a.b.com").runs)).toEqual(["", ".x", "", ""]);
});
