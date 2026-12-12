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

interface Run {
  text: string;
  marked: boolean;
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
            {i > 0 && typeof label === "string" ? "." : null}
            {typeof label === "string"
              ? label
              : label.map((r, k) =>
                  r.marked ? (
                    <mark key={k} class="pr-hostname__diff">
                      {r.text}
                    </mark>
                  ) : (
                    r.text
                  ),
                )}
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
 * A hostname in full with the part that differs from `other` marked. The
 * comparison runs on the A-label forms, character by character; an IDN
 * host shown readable marks every readable label whose A-label differs and
 * adds its A-label form, marked by character, below. The mark follows the
 * labels, so the name can still break before any dot, also inside the
 * marked part.
 */
export function HostCompared({ host, other }: { host: string; other: string }) {
  const d = displayHost(host);
  const a = d.aLabel;
  const [head, diff] = diffHost(a, displayHost(other).aLabel);
  const from = head.length;
  const to = from + diff.length;
  let at = 0;
  const runs = a.split(".").map((label, i) => {
    const start = at;
    const text = i > 0 ? `.${label}` : label;
    at += text.length;
    const out: Run[] = [];
    Array.from(text).forEach((ch, k) => {
      const m = start + k >= from && start + k < to;
      const last = out.at(-1);
      if (last !== undefined && last.marked === m) last.text += ch;
      else out.push({ text: ch, marked: m });
    });
    return out;
  });
  if (d.kind !== "idn") {
    return (
      <span class="pr-hostname pr-hostname--compared">
        <Spoken host={host}>
          <Line labels={runs} />
        </Spoken>
      </span>
    );
  }
  // Readable and A-labels correspond one to one: a readable label is marked
  // whole when its A-label has a marked character.
  const readable = d.readable.split(".").map((label, i) => [{ text: i > 0 ? `.${label}` : label, marked: runs[i]?.some((r) => r.marked) ?? false }]);
  return (
    <span class="pr-hostname pr-hostname--compared pr-hostname--idn">
      <Spoken host={host}>
        <Line labels={readable} />
        <ALabel labels={runs} />
      </Spoken>
    </span>
  );
}
