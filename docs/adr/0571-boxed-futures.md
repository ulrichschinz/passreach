# 0571 — Boxed futures, `Send` only on native targets

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
The real client waits on storage (SQLite, IndexedDB) and the network
(`reqwest`, `fetch`). `async fn` in traits is not object safe, and
ADR 0570 needs `&dyn Client`. In the browser, the adapters hold JavaScript
values that are not `Send`; natively, UniFFI and multi-threaded runtimes need
`Send` futures.

## Decision
Every asynchronous method returns `ApiFuture<'_, T>` =
`Pin<Box<dyn Future<Output = Result<T, ClientError>> + Send + '_>>` on native
targets and the same without `Send` on `wasm32`. `MaybeSend`/`MaybeSync`
express the bound on the traits. No async runtime is part of the contract;
the crate depends on none.

Pure, cheap functions (`status`, `sigil`, `home_seal`) stay synchronous.

## Consequences
- One allocation per call; negligible.
- The fake returns futures that are ready at once; callers must still
  `await` them, and the contract suite drives them through a real waker, so
  code written against the fake also works with the real client.
- Rejected: `async-trait` (extra dependency, same boxing); generic
  `impl Future` returns (not object safe).
