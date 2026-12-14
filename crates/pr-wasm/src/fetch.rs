// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `pr_sync::Http` on the global `fetch` (works in pages, workers and the
//! extension's service worker; sprint version, C-07).

use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use pr_sync::{Http, HttpReq, HttpResp, SyncError, SyncFuture};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

/// HTTP through `fetch`.
pub(crate) struct FetchHttp;

fn js_err(e: &JsValue) -> SyncError {
    SyncError::Transport(e.as_string().unwrap_or_else(|| "fetch failed".to_owned()))
}

async fn send(req: HttpReq) -> Result<HttpResp, SyncError> {
    let global = js_sys::global();
    let fetch: Function = Reflect::get(&global, &"fetch".into())
        .map_err(|e| js_err(&e))?
        .dyn_into()
        .map_err(|e| js_err(&e))?;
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

impl Http for FetchHttp {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(send(req))
    }
}
