// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Hostnames are security statements (docs/09 §5: the written hostname, not
// the sigil, carries them). They are set in the mono face so look-alike
// characters stay apart (l/1, rn/m, 0/O; ADR 0447) and isolated from the
// text around them in left-to-right order. A hostname breaks before a dot
// first; only a label too long for a line of its own breaks inside, and
// its continuation lines carry a brass cue (ui.css). Hosts are given in
// A-label form, as browsers report them. An IDN host that the strict
// decoder vouches for (punycode.ts) shows the readable form and, on a line
// of its own, the A-label form; any other host shows only its A-label form.
// Comparison and marking always run on the A-label form (docs/08 §6).

import { Fragment } from "preact";
import type { ComponentChildren } from "preact";
import { displayHost, hostForText } from "./punycode";

/**
 * The labels are boxes of their own, which some browsers read with a pause
 * between them ("login .example .com"); assistive technology gets the host
 * as one plain string instead (readable form and A-label for IDN hosts).
 */
function Spoken({ host, children }: { host: string; children: ComponentChildren }) {
  return (
    <>
      <span class="pr-visually-hidden">{hostForText(host)}</span>
      <span aria-hidden="true">{children}</span>
    </>
  );
}

export interface Run {
  text: string;
  marked: boolean;
}

interface Char {
  ch: string;
  marked: boolean;
}

/** Runs of characters of one kind of marking, merged. */
function marked(chars: readonly Char[]): ComponentChildren[] {
  const runs: Run[] = [];
  for (const { ch, marked: m } of chars) {
    const last = runs.at(-1);
    if (last !== undefined && last.marked === m) last.text += ch;
    else runs.push({ text: ch, marked: m });
  }
  return runs.map((r, k) =>
    r.marked ? (
      <mark key={k} class="pr-hostname__diff">
        {r.text}
      </mark>
    ) : (
      r.text
    ),
  );
}

/**
 * The text of one label. A label breaks anywhere (ui.css), but never right
 * after a hyphen of its own, which would read like hyphenation (critique
 * round 4, m4): each run of hyphens is glued to the character after it.
 */
function LabelText({ runs }: { runs: readonly Run[] }) {
  const chars = runs.flatMap((r) => Array.from(r.text, (ch) => ({ ch, marked: r.marked })));
  // Units: a single character, or hyphens with the character after them.
  const units: Char[][] = [];
  for (let i = 0; i < chars.length; ) {
    let j = i;
    while (j < chars.length && chars[j]?.ch === "-") j++;
    j = Math.min(chars.length, j + 1);
    units.push(chars.slice(i, j));
    i = j;
  }
  // Segments: units of one marking in a row share one mark; a glued unit
  // across the edge of a mark stands on its own.
  const out: ComponentChildren[] = [];
  let segment: Char[][] = [];
  const flush = () => {
    if (segment.length === 0) return;
    const m = segment[0]?.[0]?.marked ?? false;
    const inner: ComponentChildren[] = [];
    let plain = "";
    for (const u of segment) {
      if (u.length === 1) {
        plain += u[0]?.ch ?? "";
        continue;
      }
      if (plain !== "") inner.push(plain);
      plain = "";
      inner.push(<span class="pr-hostname__glue">{u.map((c) => c.ch).join("")}</span>);
    }
    if (plain !== "") inner.push(plain);
    out.push(m ? <mark class="pr-hostname__diff">{inner}</mark> : inner);
    segment = [];
  };
  for (const u of units) {
    const uniform = u.every((c) => c.marked === u[0]?.marked);
    if (!uniform) {
      flush();
      out.push(<span class="pr-hostname__glue">{marked(u)}</span>);
      continue;
    }
    if (segment.length > 0 && segment[0]?.[0]?.marked !== u[0]?.marked) flush();
    segment.push(u);
  }
  flush();
  return <>{out}</>;
}

/**
 * One hostname line: labels as units that break before their dot. A label
 * given as runs carries its own leading dot (so a changed dot is marked).
 */
function Line({ labels, muted = 0 }: { labels: readonly (string | readonly Run[])[]; muted?: number }) {
  return (
    <>
      {labels.map((label, i) => (
        <Fragment key={i}>
          {i > 0 ? <wbr /> : null}
          <span class={i < muted ? "pr-hostname__label pr-hostname__sub" : "pr-hostname__label"}>
            <LabelText runs={typeof label === "string" ? [{ text: i > 0 ? `.${label}` : label, marked: false }] : label} />
          </span>
        </Fragment>
      ))}
    </>
  );
}

/** The A-label form under a readable IDN host. */
function ALabel({ labels }: { labels: readonly (string | readonly Run[])[] }) {
  return (
    <span class="pr-hostname__alabel">
      <Line labels={labels} />
    </span>
  );
}

interface HostNameProps {
  /** The hostname in A-label form. */
  host: string;
  /**
   * The registrable domain (eTLD+1) in A-label form, from the client's
   * public suffix list. Shown in full strength; the subdomain before it is
   * muted.
   */
  registrable: string;
}

/** A hostname: muted subdomain, strong registrable domain. */
export function HostName({ host, registrable }: HostNameProps) {
  const d = displayHost(host);
  const reg = displayHost(registrable).aLabel;
  const all = d.aLabel.split(".");
  const regCount = d.aLabel === reg ? all.length : d.aLabel.endsWith(`.${reg}`) ? reg.split(".").length : all.length;
  const shown = d.kind === "idn" ? d.readable.split(".") : all;
  // The subdomain's labels are muted; the dot before the registrable
  // domain belongs to its first label, so the line breaks before it.
  const subCount = shown.length - regCount;
  return (
    <span class={`pr-hostname${d.kind === "idn" ? " pr-hostname--idn" : ""}`}>
      <Spoken host={host}>
        <span class="pr-hostname__reg">
          <Line labels={shown} muted={subCount} />
        </span>
        {d.kind === "idn" ? <ALabel labels={all} /> : null}
      </Spoken>
    </span>
  );
}

/** Common prefix and suffix of two strings, in characters. */
export function diffHost(a: string, b: string): [string, string, string] {
  let p = 0;
  while (p < a.length && p < b.length && a[p] === b[p]) p++;
  let s = 0;
  while (s < a.length - p && s < b.length - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
  return [a.slice(0, p), a.slice(p, a.length - s), a.slice(a.length - s)];
}

/**
 * Which labels of `a` differ from `b`, and how. Hosts are compared label by
 * label: the labels both share at the right end and at the left end are
 * equal; of the labels in between, those of `a` that pair with one of `b`
 * (counted from the right) get a character diff inside that pair, and those
 * without a partner are new as a whole.
 */
export function diffLabels(a: readonly string[], b: readonly string[]): ({ kind: "same" } | { kind: "new" } | { kind: "changed"; parts: [string, string, string] })[] {
  let right = 0;
  while (right < a.length && right < b.length && a[a.length - 1 - right] === b[b.length - 1 - right]) right++;
  let left = 0;
  while (left < a.length - right && left < b.length - right && a[left] === b[left]) left++;
  const shift = b.length - a.length;
  return a.map((label, i) => {
    if (i < left || i >= a.length - right) return { kind: "same" };
    const j = i + shift;
    const partner = j >= left && j < b.length - right ? b[j] : undefined;
    if (partner === undefined) return { kind: "new" };
    if (partner === label) return { kind: "same" };
    return { kind: "changed", parts: diffHost(label, partner) };
  });
}

/**
 * A hostname in full with the part that differs from `other` marked. The
 * comparison runs on the A-label forms, label by label (`diffLabels`), and
 * by character only inside a label that differs: a shared "xn--" or a dot
 * never ties two different labels together. An IDN host shown readable
 * marks every readable label whose own text differs and adds its A-label
 * form, marked by character, below. The mark follows the labels, so the
 * name can still break before any dot.
 */
export function HostCompared({ host, other }: { host: string; other: string }) {
  const { runs, readable } = compareHosts(host, other);
  if (readable === undefined) {
    return (
      <span class="pr-hostname pr-hostname--compared">
        <Spoken host={host}>
          <Line labels={runs} />
        </Spoken>
      </span>
    );
  }
  return (
    <span class="pr-hostname pr-hostname--compared pr-hostname--idn">
      <Spoken host={host}>
        <Line labels={readable} />
        <ALabel labels={runs} />
      </Spoken>
    </span>
  );
}

const SITE = /^(https?:\/\/)?(\[[0-9a-f:.]*\]|[^/:?#@]+)(:\d+)?([/?#].*)?$/i;

/**
 * Two sites that a warning compares: hosts, `host:port` or addresses with
 * their scheme, as the client's matching gives them (spec/protocol.md §13).
 * The host is compared like in `HostCompared`; a scheme, port or path that
 * differs is marked as a whole.
 */
export function SiteCompared({ site, other }: { site: string; other: string }) {
  const a = SITE.exec(site);
  const b = SITE.exec(other);
  // No address (the pattern of a `regex` entry): shown as it is, escaped.
  if (a === null || b === null) return <HostCompared host={site} other={other} />;
  const part = (i: 1 | 3 | 4) => {
    // Addresses are ASCII; anything else in a stored one is not shown as text.
    const text = (a[i] ?? "").replace(/[^\x21-\x7e]/gu, "\ufffd");
    if (text === "") return null;
    return a[i] === b[i] ? text : <mark class="pr-hostname__diff">{text}</mark>;
  };
  if (a[1] === undefined && a[3] === undefined && a[4] === undefined) return <HostCompared host={a[2] ?? ""} other={b[2] ?? ""} />;
  return (
    <span class="pr-hostname pr-hostname--site">
      {part(1)}
      <HostCompared host={a[2] ?? ""} other={b[2] ?? ""} />
      {part(3)}
      {part(4)}
    </span>
  );
}

/**
 * What `HostCompared` shows: the A-label line as runs per label (a label
 * after the first carries its dot), and for an IDN host shown readable the
 * readable labels, each marked whole or not at all.
 */
export function compareHosts(host: string, other: string): { runs: Run[][]; readable?: Run[][] } {
  const d = displayHost(host);
  const labels = d.aLabel.split(".");
  const diff = diffLabels(labels, displayHost(other).aLabel.split("."));
  const runs = labels.map((label, i): Run[] => {
    const dot = i > 0 ? "." : "";
    const how = diff[i] ?? { kind: "same" };
    if (how.kind === "same") return [{ text: `${dot}${label}`, marked: false }];
    if (how.kind === "new") return [{ text: `${dot}${label}`, marked: true }];
    const [head, changed, tail] = how.parts;
    return [
      { text: `${dot}${head}`, marked: false },
      { text: changed, marked: true },
      { text: tail, marked: false },
    ].filter((r) => r.text !== "");
  });
  if (d.kind !== "idn") return { runs };
  // Readable and A-labels correspond one to one: a readable label is marked
  // whole when its own label differs.
  const readable = d.readable.split(".").map((label, i) => [{ text: i > 0 ? `.${label}` : label, marked: (diff[i]?.kind ?? "same") !== "same" }]);
  return { runs, readable };
}
