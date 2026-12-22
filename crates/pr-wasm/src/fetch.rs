// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr_sync::Http` on the global `fetch` (works in pages, workers and the
//! extension's service worker; sprint version, C-07).

use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use pr_sync::{ByteStream, Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

/// HTTP through `fetch`.
pub(crate) struct FetchHttp;

fn js_err(e: &JsValue) -> SyncError {
    SyncError::Transport(e.as_string().unwrap_or_else(|| "fetch failed".to_owned()))
}

/// Aborts a `fetch` when its time is up; dropping it stops the clock.
struct Deadline {
    controller: JsValue,
    timer: JsValue,
}

impl Deadline {
    /// `None` where the platform has no `AbortController` or timers.
    fn start(time: core::time::Duration) -> Option<Self> {
        let global = js_sys::global();
        let get = |o: &JsValue, k: &str| Reflect::get(o, &k.into()).ok();
        let class: Function = get(&global, "AbortController")?.dyn_into().ok()?;
        let controller = Reflect::construct(&class, &Array::new()).ok()?;
        let mut d = Self {
            controller,
            timer: JsValue::UNDEFINED,
        };
        d.restart(time)?;
        Some(d)
    }

    fn restart(&mut self, time: core::time::Duration) -> Option<()> {
        self.stop();
        let global = js_sys::global();
        let abort: Function = Reflect::get(&self.controller, &"abort".into())
            .ok()?
            .dyn_into()
            .ok()?;
        let set: Function = Reflect::get(&global, &"setTimeout".into())
            .ok()?
            .dyn_into()
            .ok()?;
        let bound = Reflect::get(&abort, &"bind".into())
            .ok()?
            .dyn_into::<Function>()
            .ok()?
            .call1(&abort, &self.controller)
            .ok()?;
        self.timer = set
            .call2(&global, &bound, &(time.as_millis() as f64).into())
            .ok()?;
        Some(())
    }

    fn stop(&mut self) {
        if self.timer.is_undefined() {
            return;
        }
        let global = js_sys::global();
        if let Ok(f) = Reflect::get(&global, &"clearTimeout".into())
            && let Ok(f) = f.dyn_into::<Function>()
        {
            let _ = f.call1(&global, &self.timer);
        }
        self.timer = JsValue::UNDEFINED;
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn send(req: HttpReq) -> Result<HttpResp, SyncError> {
    let mut deadline = Deadline::start(pr_sync::answer_timeout(req.body.len()));
    let (status, server_sig, resp) = fetch_resp(req, deadline.as_ref()).await?;
    if let Some(d) = &mut deadline {
        d.restart(pr_sync::BODY_TIMEOUT);
    }
    let array_buffer: Function = Reflect::get(&resp, &"arrayBuffer".into())
        .map_err(|e| js_err(&e))?
        .dyn_into()
        .map_err(|e| js_err(&e))?;
    let p: Promise = array_buffer
        .call0(&resp)
        .map_err(|e| js_err(&e))?
        .dyn_into()
        .map_err(|e| js_err(&e))?;
    let buf = JsFuture::from(p).await.map_err(|e| js_err(&e))?;
    let body = Uint8Array::new(&buf).to_vec();
    Ok(HttpResp {
        status,
        body,
        server_sig,
    })
}

/// Reads a `fetch` body through its `ReadableStream` reader.
struct FetchStream {
    reader: JsValue,
}

impl ByteStream for FetchStream {
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
        Box::pin(async move {
            let read: Function = match Reflect::get(&self.reader, &"read".into())
                .and_then(|f| f.dyn_into::<Function>().map_err(JsValue::from))
            {
                Ok(f) => f,
                Err(e) => return Some(Err(js_err(&e))),
            };
            let p: Promise = match read
                .call0(&self.reader)
                .and_then(|p| p.dyn_into::<Promise>().map_err(JsValue::from))
            {
                Ok(p) => p,
                Err(e) => return Some(Err(js_err(&e))),
            };
            let r = match JsFuture::from(p).await {
                Ok(r) => r,
                Err(_) => return Some(Err(SyncError::Offline)),
            };
            if Reflect::get(&r, &"done".into())
                .ok()
                .and_then(|d| d.as_bool())
                .unwrap_or(true)
            {
                return None;
            }
            let v = Reflect::get(&r, &"value".into()).ok()?;
            Some(Ok(Uint8Array::new(&v).to_vec()))
        })
    }
}

async fn stream(req: HttpReq) -> Result<HttpStream, SyncError> {
    // Only until the headers are there: the stream itself stays open.
    let deadline = Deadline::start(pr_sync::answer_timeout(req.body.len()));
    let (status, server_sig, resp) = fetch_resp(req, deadline.as_ref()).await?;
    drop(deadline);
    let body = Reflect::get(&resp, &"body".into()).map_err(|e| js_err(&e))?;
    let get_reader: Function = Reflect::get(&body, &"getReader".into())
        .map_err(|e| js_err(&e))?
        .dyn_into()
        .map_err(|e| js_err(&e))?;
    let reader = get_reader.call0(&body).map_err(|e| js_err(&e))?;
    Ok(HttpStream {
        status,
        server_sig,
        body: Box::new(FetchStream { reader }),
    })
}

async fn fetch_resp(
    req: HttpReq,
    deadline: Option<&Deadline>,
) -> Result<(u16, Option<String>, JsValue), SyncError> {
    let global = js_sys::global();
    let fetch: Function = Reflect::get(&global, &"fetch".into())
        .map_err(|e| js_err(&e))?
        .dyn_into()
        .map_err(|e| js_err(&e))?;
    let init = Object::new();
    let set = |k: &str, v: &JsValue| Reflect::set(&init, &k.into(), v).map_err(|e| js_err(&e));
    set("method", &req.method.into())?;
    if let Some(d) = deadline {
        let signal = Reflect::get(&d.controller, &"signal".into()).map_err(|e| js_err(&e))?;
        set("signal", &signal)?;
    }
    let headers = Array::new();
    for (k, v) in &req.headers {
        headers.push(&Array::of2(&k.into(), &v.into()));
    }
    set("headers", &headers)?;
    if !req.body.is_empty() {
        set("body", &Uint8Array::from(req.body.as_slice()))?;
    }
    let promise: Promise = fetch
        .call2(&global, &req.url.into(), &init)
        .map_err(|e| js_err(&e))?
        .dyn_into()
        .map_err(|e| js_err(&e))?;
    let resp = JsFuture::from(promise)
        .await
        .map_err(|_| SyncError::Offline)?;
    let status = Reflect::get(&resp, &"status".into())
        .ok()
        .and_then(|s| s.as_f64())
        .unwrap_or(0.0) as u16;
    // `PassReach-Server-Sig` (null when absent; CORS must expose it).
    let server_sig = Reflect::get(&resp, &"headers".into())
        .ok()
        .and_then(|h| {
            let get: Function = Reflect::get(&h, &"get".into()).ok()?.dyn_into().ok()?;
            get.call1(&h, &"passreach-server-sig".into()).ok()
        })
        .and_then(|v| v.as_string());
    Ok((status, server_sig, resp))
}

impl Http for FetchHttp {
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        Box::pin(stream(req))
    }

    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(send(req))
    }
}
