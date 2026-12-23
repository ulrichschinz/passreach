// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr_sync::Http` on the global `fetch` (works in pages, workers and the
//! extension's service worker; sprint version, C-07).
//!
//! `fetch` has no time limit of its own: a server that accepts a request
//! and never answers would hold a sync for ever (ADR 0711). Every request
//! gets one until its answer begins, and a normal answer also for every
//! part of its body; the event stream may stay silent as long as it likes.
//! Nor has it a limit for the size of an answer: the request says how long
//! one can be, and `fetch` is aborted beyond that.
//! A request whose future is dropped (the vault was locked, ADR 0710) is
//! aborted.

use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
use pr_sync::{
    AnswerBody, ByteStream, Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture,
    answer_timeout_ms, body_timeout_ms,
};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, spawn_local};

#[wasm_bindgen(inline_js = "export class FetchCall {
  constructor() { this.control = new AbortController(); }
  async within(ms, work) {
    const timer = setTimeout(() => this.control.abort(), ms);
    try { return await work; } finally { clearTimeout(timer); }
  }
  async open(url, init, ms) {
    init.signal = this.control.signal;
    const answer = await this.within(ms, globalThis.fetch(url, init));
    this.reader = answer.body === null ? undefined : answer.body.getReader();
    return [answer.status, answer.headers.get('passreach-server-sig')];
  }
  async next() {
    if (this.reader !== undefined) {
      const part = await this.reader.read();
      if (!part.done) return part.value;
    }
    // Complete: nothing is left to abort, the connection stays usable.
    this.complete = true;
    return undefined;
  }
  nextWithin(ms) { return this.within(ms, this.next()); }
  abort() { if (this.complete !== true) this.control.abort(); }
}")]
extern "C" {
    /// One request: its `AbortController` and the reader of its answer.
    type FetchCall;

    #[wasm_bindgen(constructor)]
    fn new() -> FetchCall;
    #[wasm_bindgen(method)]
    fn open(this: &FetchCall, url: &str, init: &Object, ms: u32) -> Promise;
    #[wasm_bindgen(method)]
    fn next(this: &FetchCall) -> Promise;
    #[wasm_bindgen(method, js_name = nextWithin)]
    fn next_within(this: &FetchCall, ms: u32) -> Promise;
    #[wasm_bindgen(method)]
    fn abort(this: &FetchCall);
}

/// HTTP through `fetch`.
pub(crate) struct FetchHttp;

/// A request under way; dropping it before its answer is complete ends it.
struct Call(FetchCall);

impl Drop for Call {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn js_err(e: &JsValue) -> SyncError {
    SyncError::Transport(e.as_string().unwrap_or_else(|| "fetch failed".to_owned()))
}

/// No answer, a broken connection or no answer in time.
async fn offline(p: Promise) -> Result<JsValue, SyncError> {
    JsFuture::from(p).await.map_err(|_| SyncError::Offline)
}

impl Call {
    /// Sends the request; status and `PassReach-Server-Sig` (`None` when
    /// absent; CORS must expose it).
    async fn open(req: HttpReq) -> Result<(Self, u16, Option<String>), SyncError> {
        let init = Object::new();
        let set = |k: &str, v: &JsValue| Reflect::set(&init, &k.into(), v).map_err(|e| js_err(&e));
        set("method", &req.method.into())?;
        let headers = Array::new();
        for (k, v) in &req.headers {
            headers.push(&Array::of2(&k.into(), &v.into()));
        }
        set("headers", &headers)?;
        if !req.body.is_empty() {
            set("body", &Uint8Array::from(req.body.as_slice()))?;
        }
        let call = Self(FetchCall::new());
        let limit = answer_timeout_ms(req.body.len());
        let head: Array = offline(call.0.open(&req.url, &init, limit)).await?.into();
        let status = head.get(0).as_f64().unwrap_or(0.0) as u16;
        Ok((call, status, head.get(1).as_string()))
    }
}

/// Reads a body of at most `limit` bytes to its end.
async fn read(call: &Call, limit: usize) -> Result<Vec<u8>, SyncError> {
    let mut body = AnswerBody::new(limit);
    let start = js_sys::Date::now();
    loop {
        // A clock set back counts as no time gone.
        let elapsed = (js_sys::Date::now() - start).max(0.0) as u64;
        let wait = body_timeout_ms(body.len(), elapsed);
        let part = offline(call.0.next_within(wait)).await?;
        if part.is_undefined() {
            return Ok(body.into_vec());
        }
        body.push(&Uint8Array::new(&part).to_vec())?;
    }
}

async fn send(req: HttpReq) -> Result<HttpResp, SyncError> {
    let max_answer = req.max_answer;
    let (call, status, server_sig) = Call::open(req).await?;
    Ok(HttpResp {
        status,
        body: read(&call, max_answer).await?,
        server_sig,
    })
}

/// A body that has been read already.
struct Complete(Option<Vec<u8>>);

impl ByteStream for Complete {
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
        let part = self.0.take().map(Ok);
        Box::pin(async move { part })
    }
}

/// The body of the event stream, without a time limit.
struct FetchStream(Call);

impl ByteStream for FetchStream {
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
        Box::pin(async move {
            match offline(self.0.0.next()).await {
                Ok(part) if part.is_undefined() => None,
                Ok(part) => Some(Ok(Uint8Array::new(&part).to_vec())),
                Err(e) => Some(Err(e)),
            }
        })
    }
}

impl Http for FetchHttp {
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        Box::pin(async move {
            let max_answer = req.max_answer;
            let (call, status, server_sig) = Call::open(req).await?;
            let body: Box<dyn ByteStream> = if status == 200 {
                Box::new(FetchStream(call))
            } else {
                Box::new(Complete(Some(read(&call, max_answer).await?)))
            };
            Ok(HttpStream {
                status,
                server_sig,
                body,
            })
        })
    }

    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(send(req))
    }

    fn detach(&self, task: SyncFuture<'static, ()>) {
        spawn_local(task);
    }
}
