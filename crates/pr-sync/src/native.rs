// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Native HTTP transport on hyper (sprint version: plain HTTP, for the
//! local mock server; must run inside a tokio runtime).

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::{Http, HttpReq, HttpResp, SyncError, SyncFuture};

/// hyper client over plain HTTP.
#[derive(Clone)]
pub struct HyperHttp {
    client: Client<HttpConnector, Full<Bytes>>,
}

impl core::fmt::Debug for HyperHttp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HyperHttp")
    }
}

impl Default for HyperHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl HyperHttp {
    /// A new client (call inside a tokio runtime).
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: Client::builder(TokioExecutor::new()).build_http(),
        }
    }
}

impl Http for HyperHttp {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let mut b = http::Request::builder().method(req.method).uri(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            let r = b
                .body(Full::new(Bytes::from(req.body)))
                .map_err(|e| SyncError::Transport(e.to_string()))?;
            let resp =
                tokio::time::timeout(core::time::Duration::from_secs(30), self.client.request(r))
                    .await
                    .map_err(|_| SyncError::Transport("timeout".into()))?
                    // No response at all (refused, reset, closed pooled
                    // connection): the server is not reachable.
                    .map_err(|_| SyncError::Offline)?;
            let status = resp.status().as_u16();
            let server_sig = resp
                .headers()
                .get("passreach-server-sig")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| SyncError::Transport(e.to_string()))?
                .to_bytes()
                .to_vec();
            Ok(HttpResp {
                status,
                body,
                server_sig,
            })
        })
    }
}
