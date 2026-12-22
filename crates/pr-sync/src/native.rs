// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Native HTTP transport on hyper (must run inside a tokio runtime).
//!
//! `https://` goes through rustls with the Mozilla root store
//! (webpki-roots), so `https://<machine>.<tailnet>.ts.net` behind
//! `tailscale serve` works out of the box. Plain `http://` is allowed only
//! to loopback hosts (the local server and the mock); any other `http://`
//! URL is refused before a connection is made (fail closed).

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::{ByteStream, Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

/// hyper client: https via rustls, plain http to loopback only.
#[derive(Clone)]
pub struct HyperHttp {
    /// `None` if the TLS setup failed: every request then fails closed.
    client: Option<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>,
}

/// Whether `url` may be requested: `https://` to any host, `http://` only
/// to `localhost`, `127.0.0.0/8` or `[::1]`. Everything else is refused.
#[must_use]
pub fn transport_allowed(url: &str) -> bool {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return false;
    };
    match (uri.scheme_str(), uri.host()) {
        (Some("https"), Some(h)) => !h.is_empty(),
        (Some("http"), Some(h)) => is_loopback_host(h),
        _ => false,
    }
}

/// The rustls error somewhere in `e`'s source chain, as text.
fn tls_error(e: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(t) = err.downcast_ref::<rustls::Error>() {
            return Some(format!("TLS: {t}"));
        }
        // io::Error hides its payload from source(): step into it.
        cur = match err
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
            None => err.source(),
        };
    }
    None
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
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
        // rustls on ring with the bundled Mozilla roots: no platform
        // verifier, so the result does not depend on the host's CA store.
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map(|b| {
            b.with_root_certificates(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth()
        });
        let client = tls.ok().map(|tls| {
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls)
                .https_or_http()
                .enable_http1()
                .build();
            Client::builder(TokioExecutor::new()).build(https)
        });
        Self { client }
    }
}

struct HyperStream(hyper::body::Incoming);

impl ByteStream for HyperStream {
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
        Box::pin(async move {
            loop {
                match self.0.frame().await? {
                    Ok(f) => {
                        if let Ok(d) = f.into_data() {
                            return Some(Ok(d.to_vec()));
                        }
                    }
                    Err(e) => return Some(Err(SyncError::Transport(e.to_string()))),
                }
            }
        })
    }
}

impl Http for HyperHttp {
    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        Box::pin(async move {
            if !transport_allowed(&req.url) {
                return Err(SyncError::Transport(
                    "only https://, or http:// to loopback, is allowed".into(),
                ));
            }
            let Some(client) = self.client.as_ref() else {
                return Err(SyncError::Transport("TLS setup failed".into()));
            };
            let mut b = http::Request::builder().method(req.method).uri(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            let r = b
                .body(Full::new(Bytes::from(req.body)))
                .map_err(|e| SyncError::Transport(e.to_string()))?;
            let resp = tokio::time::timeout(core::time::Duration::from_secs(30), client.request(r))
                .await
                .map_err(|_| SyncError::Transport("timeout".into()))?
                .map_err(|e| tls_error(&e).map_or(SyncError::Offline, SyncError::Transport))?;
            let status = resp.status().as_u16();
            let server_sig = resp
                .headers()
                .get("passreach-server-sig")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            Ok(HttpStream {
                status,
                server_sig,
                body: Box::new(HyperStream(resp.into_body())),
            })
        })
    }

    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            if !transport_allowed(&req.url) {
                return Err(SyncError::Transport(
                    "only https://, or http:// to loopback, is allowed".into(),
                ));
            }
            let Some(client) = self.client.as_ref() else {
                return Err(SyncError::Transport("TLS setup failed".into()));
            };
            let mut b = http::Request::builder().method(req.method).uri(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            let wait = crate::answer_timeout(req.body.len());
            let r = b
                .body(Full::new(Bytes::from(req.body)))
                .map_err(|e| SyncError::Transport(e.to_string()))?;
            let resp = tokio::time::timeout(wait, client.request(r))
                .await
                .map_err(|_| SyncError::Offline)?
                // No response at all (refused, reset, closed pooled
                // connection): the server is not reachable. A failed TLS
                // handshake (unknown CA, wrong name, not TLS) is reported
                // as such, not as "offline".
                .map_err(|e| tls_error(&e).map_or(SyncError::Offline, SyncError::Transport))?;
            let status = resp.status().as_u16();
            let server_sig = resp
                .headers()
                .get("passreach-server-sig")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = tokio::time::timeout(crate::BODY_TIMEOUT, resp.into_body().collect())
                .await
                .map_err(|_| SyncError::Offline)?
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_anywhere_http_only_loopback() {
        for ok in [
            "https://box.tail1234.ts.net/v1/server",
            "https://box.tail1234.ts.net:8443/v1/server",
            "https://example.org",
            "http://127.0.0.1:8787/v1/server",
            "http://127.1.2.3/",
            "http://localhost:8787/",
            "http://LOCALHOST/",
            "http://[::1]:8787/",
        ] {
            assert!(transport_allowed(ok), "{ok}");
        }
        for bad in [
            "http://box.tail1234.ts.net/v1/server",
            "http://100.64.0.1:8787/",
            "http://192.168.1.10/",
            "http://localhost.evil.example/",
            "http://127.0.0.1.evil.example/",
            "ftp://127.0.0.1/",
            "box.ts.net/v1/server",
            "",
            "https://",
        ] {
            assert!(!transport_allowed(bad), "{bad}");
        }
    }

    fn get(url: &str) -> HttpReq {
        HttpReq {
            method: "GET",
            url: url.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn block_on<F: core::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn plain_http_to_a_remote_host_is_refused_before_connecting() {
        let r = block_on(async {
            HyperHttp::new()
                .send(get("http://box.tail1234.ts.net/v1/server"))
                .await
        });
        assert!(
            matches!(r, Err(SyncError::Transport(ref m)) if m.contains("https")),
            "{r:?}"
        );
    }

    #[test]
    fn https_client_builds_and_reports_unreachable_as_offline() {
        // Port 9 on loopback: nothing listens, the TCP connect fails before TLS.
        let r = block_on(async {
            HyperHttp::new()
                .send(get("https://127.0.0.1:9/v1/server"))
                .await
        });
        assert!(matches!(r, Err(SyncError::Offline)), "{r:?}");
    }

    #[test]
    fn https_refuses_a_server_that_is_not_tls() {
        // A plain TCP listener that answers with HTTP/1.1 text: the TLS
        // handshake must fail; nothing is sent in clear.
        block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut s, _)) = l.accept().await {
                    use tokio::io::AsyncWriteExt;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                        .await;
                }
            });
            let r = HyperHttp::new()
                .send(get(&format!("https://127.0.0.1:{port}/v1/server")))
                .await;
            assert!(
                matches!(r, Err(SyncError::Transport(ref m)) if m.starts_with("TLS: ")),
                "{r:?}"
            );
        });
    }

    /// A server that accepts and never answers must not hold the client.
    #[test]
    fn a_silent_server_times_out() {
        block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let silent = tokio::spawn(async move { l.accept().await });
            let start = std::time::Instant::now();
            let r = HyperHttp::new()
                .send(get(&format!("http://127.0.0.1:{port}/v1/server")))
                .await;
            assert_eq!(r.err(), Some(SyncError::Offline));
            assert!(start.elapsed() < crate::answer_timeout(0) * 2);
            silent.abort();
        });
    }

    /// Live check against a real https server (for example
    /// `PR_TLS_LIVE_URL=https://<machine>.<tailnet>.ts.net/v1/server`):
    /// the webpki chain must verify and some HTTP status must come back.
    #[test]
    #[ignore = "needs network; set PR_TLS_LIVE_URL"]
    fn live_https_endpoint_verifies() {
        let Ok(url) = std::env::var("PR_TLS_LIVE_URL") else {
            return;
        };
        let r = block_on(async { HyperHttp::new().send(get(&url)).await });
        let resp = r.unwrap();
        assert!((100..600).contains(&resp.status));
    }
}
