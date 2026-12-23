# 0738 — Limits before sign-in, trusted proxy, event streams

- Status: accepted
- Date: 2026-12-22
- Work package: S-05, O-01 (server review S-6, S-8, S-9)

## Context
Clients that never signed in could use up memory and file descriptors:
no limit on connections, no timeouts, 9 MiB bodies held for anyone, finished
connections never collected. Behind `tailscale serve` all clients shared one
rate limit. Event streams went on after the logout of their session.

## Decision
1. At most 512 connections; more wait in the listen queue. A new connection
   has 15 s for its first request head, a kept one 100 s for the next (Go
   proxies drop idle ones after 90 s). A body may pause for 20 s and take
   300 s. After an accept error the server waits 100 ms.
2. Bodies come out of two budgets: 32 MiB for endpoints without a token,
   128 MiB for known tokens. The first 64 KiB of a body are free, so a full
   budget keeps nobody from signing in. A body with an unknown token is
   hashed, because the refusal is signed over it, and not kept. Without room
   the answer is `503`.
3. The signing budget of `spec/api.md` §1.3 is on: 1200 per minute.
4. `--trusted-proxy`: for connections from loopback the source is the last
   entry of `X-Forwarded-For`, the one the proxy added. Anything that is not
   an IP address is ignored. Both deployments set it (SCR-13).
5. An event stream ends with its session: logout, expiry, revoked device. A
   stream that falls 64 events behind is closed; the client reconnects.
6. The systemd unit and the container get memory and task limits.

## Consequences
- Another program on the server machine can claim any address towards the
  proxy setting. Sign-in stays limited per device and account.
- One peer can still occupy all connections or the whole signing budget for
  a while. In a tailnet the peers are known; the log names the source.
- Tests: `silent_and_slow_connections_are_closed`, `body_budget`,
  `source_behind_a_proxy`, `forwarded_addresses_count_only_behind_a_trusted_proxy`,
  `an_event_stream_ends_at_logout`.
