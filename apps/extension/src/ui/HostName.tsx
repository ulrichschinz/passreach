// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Hostnames are security statements (docs/09 §5: the written hostname, not
// the sigil, carries them). They are set in the mono face so look-alike
// characters stay apart (l/1, rn/m, 0/O; ADR 0447), never break inside a
// label, and break only before a dot. Hosts with non-ASCII characters
// show the readable form and, on a line of its own, the A-label form the
// comparison runs on (docs/08 §6).

import { Fragment } from "preact";
import { toUnicodeHost } from "./punycode";

function Labels({ text, cls }: { text: string; cls: string }) {
  if (text === "") return null;
  const parts = text.split(".");
  return (
    <>
      {parts.map((label, i) => (
        <Fragment key={i}>
          {i > 0 ? <wbr /> : null}
          <span class={cls}>
            {i > 0 ? "." : null}
            {label}
          </span>
        </Fragment>
      ))}
    </>
  );
}

interface HostNameProps {
  host: string;
  /**
   * The registrable domain (eTLD+1), from the client's public suffix list.
   * Shown in full strength; the subdomain before it is muted.
   */
  registrable: string;
}

/** The A-label form under a readable IDN host; nothing for ASCII hosts. */
function ALabel({ host, shown }: { host: string; shown: string }) {
  if (shown === host) return null;
  return (
    <span class="pr-hostname__alabel">
      <Labels text={host} cls="pr-hostname__label" />
    </span>
  );
}

/** A hostname: muted subdomain, strong registrable domain. */
export function HostName({ host: aLabel, registrable: aRegistrable }: HostNameProps) {
  const host = toUnicodeHost(aLabel);
  const registrable = toUnicodeHost(aRegistrable);
  const sub = host.endsWith(`.${registrable}`) ? host.slice(0, host.length - registrable.length - 1) : "";
  const reg = sub === "" ? host : registrable;
  return (
    <span class={`pr-hostname${host === aLabel ? "" : " pr-hostname--idn"}`}>
      {sub === "" ? null : (
        <span class="pr-hostname__sub">
          <Labels text={sub} cls="pr-hostname__label" />
        </span>
      )}
      {sub === "" ? null : (
        <>
          <wbr />
          <span class="pr-hostname__label pr-hostname__sub">.</span>
        </>
      )}
      <span class="pr-hostname__reg">
        <Labels text={reg} cls="pr-hostname__label" />
      </span>
      <ALabel host={aLabel} shown={host} />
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
 * A hostname in full with the part that differs from `other` marked; an
 * IDN host adds its A-label form below. The mark follows the labels, so
 * the name can still break before any dot, also inside the marked part.
 */
export function HostCompared({ host: aLabel, other }: { host: string; other: string }) {
  const host = toUnicodeHost(aLabel);
  const [head, diff] = diffHost(host, toUnicodeHost(other));
  const from = head.length;
  const to = from + diff.length;
  let at = 0;
  return (
    <span class={`pr-hostname pr-hostname--compared${host === aLabel ? "" : " pr-hostname--idn"}`}>
      {host.split(".").map((label, i) => {
        const start = at;
        const text = i > 0 ? `.${label}` : label;
        at += text.length;
        // Runs of marked and unmarked characters inside this label.
        const runs: { text: string; marked: boolean }[] = [];
        Array.from(text).forEach((ch, k) => {
          const marked = start + k >= from && start + k < to;
          const last = runs.at(-1);
          if (last !== undefined && last.marked === marked) last.text += ch;
          else runs.push({ text: ch, marked });
        });
        return (
          <Fragment key={i}>
            {i > 0 ? <wbr /> : null}
            <span class="pr-hostname__label">
              {runs.map((r, k) =>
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
        );
      })}
      <ALabel host={aLabel} shown={host} />
    </span>
  );
}
