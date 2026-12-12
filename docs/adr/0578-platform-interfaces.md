# 0578 — Platform interfaces: `Store`, `Transport`, `Platform`

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
`08` §10 names three interfaces the core gets from each platform (storage,
HTTP, randomness/time/secure slots). `04` §3.1 starts with
`Client::new(store, platform_hooks)`. The fake needs none of them, but C-07
and the platform adapters (E-01, L-01) need them fixed early.

## Decision
`pr_client::platform` defines
- `Store`: async key-value store over the tables of `spec/protocol.md` §11.1
  with atomic multi-write `commit` (crash leaves all or nothing);
- `Transport`: one request/response call plus a server-sent event stream;
  every call names its endpoint (`HttpRequest.base_url`, `events(base_url,
  path)`), so the client can create an account from an invitation link,
  diagnose any URL and fail over between the account's ordered endpoints
  (`04` §3.2); the server identity is checked by the client, not the
  transport. Failures map to `ClientError::Offline` / `Connection`;
- `Platform`: CSPRNG, informational clock, secure slots (keychain,
  `storage.session`) and an `Argon2Hint` (ADR 0304: separate instance in
  WASM).
`MemoryStore` and `FixedPlatform` are in-memory versions for tests;
`FixedPlatform` (deterministic "randomness") is compiled only with the
feature `fake` or in tests. The
constructor of the real client is C-07's; it takes these three.

- Every rule that depends on time (idle lock, token, capture, pairing,
  plan and trash lifetimes, the unlock pause) reads `Platform::now`; the
  contract suite moves that clock through its fixture (ADR 0579).

## Consequences
- The interfaces are provisional until C-07 uses them (they are not part of
  what the UI packages depend on).
