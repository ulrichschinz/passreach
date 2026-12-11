# 0200 · T-03 test sites: hostnames, ports and registrable domains

Status: accepted (T-03) · Date: 2026-12-11

## Context
T-03 needs many origins on one machine, several registrable domains, an http
origin and same-host-other-port cases, without `/etc/hosts` changes or other
system settings.

## Decision
- Every test host is a name below `.localhost`. Chrome and Firefox resolve
  `*.localhost` to loopback by themselves (RFC 6761), so nothing on the system
  changes. The server picks the site from the `Host` header:
  `tests/sites/hosts/<hostname>/<path>`.
- One server process, three ports: `47080` http, `47443` https, `47444` https
  (second port). The https certificate is self-signed, generated with the
  system `openssl` into `tests/sites/.tls/` (git-ignored), and never trusted
  system-wide; browsers in tests run with certificate errors ignored.
- **Registrable domain.** `localhost` is not in the Public Suffix List, so the
  PSL default rule `*` applies: `localhost` acts as the public suffix and the
  registrable domain is the last two labels (`login.shop.localhost` →
  `shop.localhost`). New registrable domains are therefore made by a new
  second-level label (`evil.localhost`, `werbering.localhost`), not by a new
  port. The rule "IP addresses and `localhost`: only `exact`" in docs/08 §6 is
  read as applying to the bare name `localhost` and to IP literals, not to
  `*.localhost` names. `pr-match` must keep this behaviour (or offer it in a
  test mode), otherwise the `related` expectations of T-03 cannot hold.
- The second https port exists for the "same host, different port" case
  (ADR 0202), where a second origin is needed that the PSL cannot separate.
- Punycode hosts are stored as A-labels (`xn--…`) in directory names.

## Consequences
Pages work in any current Chromium or Firefox without setup. Ports are fixed
because expectation files carry absolute origins; they can be overridden with
`T03_HTTP_PORT`, `T03_HTTPS_PORT`, `T03_HTTPS_ALT_PORT`, but then the
expectation origins no longer match.
