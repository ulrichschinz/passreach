// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

// Hostnames are security statements (docs/09 §5: the written hostname, not
// the sigil, carries them). They are set in the mono face so look-alike
// characters stay apart (l/1, rn/m, 0/O; ADR 0447), never break inside a
// label, and break only before a dot.

import { Fragment } from "preact";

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

/** A hostname: muted subdomain, strong registrable domain. */
export function HostName({ host, registrable }: HostNameProps) {
  const sub = host.endsWith(`.${registrable}`) ? host.slice(0, host.length - registrable.length - 1) : "";
  const reg = sub === "" ? host : registrable;
  return (
    <span class="pr-hostname">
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

/** A hostname with the part that differs from `other` marked. */
export function HostCompared({ host, other }: { host: string; other: string }) {
  const [head, diff, tail] = diffHost(host, other);
  return (
    <span class="pr-hostname pr-hostname--compared">
      <Labels text={head} cls="pr-hostname__label" />
      {diff === "" ? null : <mark class="pr-hostname__diff">{diff}</mark>}
      <span class="pr-hostname__label">{tail}</span>
    </span>
  );
}
