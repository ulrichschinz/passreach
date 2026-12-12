# 0200 — T-03 test sites: `.test` hostnames, ports and browser-only name mapping

- Status: accepted (revised in the T-03 fix round)
- Date: 2026-12-12
- Work package: T-03

## Context
T-03 needs many origins on one machine, several registrable domains, plain
http pages that are really insecure, and same-host-other-port cases, without
`/etc/hosts` changes or other system settings. The first version used
`*.localhost`. Those names are "potentially trustworthy": an http page on
`*.localhost` is a secure context, so the http attack page was not
realistic, and the PSL reading needed a reinterpretation of docs/08 §6
("IP addresses and `localhost`: only `exact`").

## Decision
- Every test host is a name below `.test` (RFC 6761 reserved TLD), e.g.
  `login.shop.test`, `evil.test`. The index stays on `localhost:47080`.
- The names are mapped to loopback **by the browser under test only**:
  Chromium with `--host-resolver-rules="MAP *.test 127.0.0.1"`, Firefox with
  the pref `network.dns.localDomains` (exact names; `serve.mjs --print-hosts`
  prints the value). No system resolver, no hosts file.
- One server process, three ports: `47080` http, `47443` https, `47444` https
  (second origin for the same host, ADR 0202). The certificate is self-signed
  for all host directories (regenerated when the host list changes), kept in
  `tests/sites/.tls/`, never trusted system-wide.
- `test` is not in the Public Suffix List, so the default rule applies: the
  registrable domain is the last two labels. New registrable domains are new
  second-level names (`evil.test`, `nordufer.test`), not new ports. docs/08
  §6 applies unchanged; no special reading for `localhost` is needed.
- The self-check verifies in Chromium that every https page is a secure
  context and every http page is not.

## Consequences
Plain `curl` or a browser without the flag cannot resolve the names; the
README gives the exact launch flags. Ports are fixed because expectation
files carry absolute origins.
