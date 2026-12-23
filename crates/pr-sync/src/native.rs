// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Native HTTP transport on hyper (must run inside a tokio runtime).
//!
//! `https://` goes through rustls with the Mozilla root store
//! (webpki-roots), so `https://<machine>.<tailnet>.ts.net` behind
//! `tailscale serve` works out of the box. Plain `http://` is allowed only
//! to loopback hosts (the local server and the mock); any other `http://`
//! URL is refused before a connection is made (fail closed).

use core::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::{
    AnswerBody, ByteStream, Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture,
    answer_timeout_ms, body_timeout_ms,
};

/// hyper client: https via rustls, plain http to loopback only.
#[derive(Clone)]
pub struct HyperHttp {
    /// `None` if the TLS setup failed: every request then fails closed.
    client: Option<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>,
    /// Replaces [`answer_timeout_ms`] (tests).
    wait: Option<Duration>,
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
        Self { client, wait: None }
    }

    /// The same with another time limit for every answer (tests).
    #[must_use]
    pub fn with_answer_timeout(mut self, wait: Duration) -> Self {
        self.wait = Some(wait);
        self
    }

    fn wait(&self, body_len: usize) -> Duration {
        self.wait
            .unwrap_or_else(|| Duration::from_millis(u64::from(answer_timeout_ms(body_len))))
    }
}

impl HyperHttp {
    /// Sends the request; status, `PassReach-Server-Sig` and the body, which
    /// is still to be read.
    async fn open(
        &self,
        req: HttpReq,
    ) -> Result<(u16, Option<String>, hyper::body::Incoming), SyncError> {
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
        let wait = self.wait(req.body.len());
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
        let server_sig = resp
            .headers()
            .get("passreach-server-sig")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok((resp.status().as_u16(), server_sig, resp.into_body()))
    }

    /// Reads a body of at most `limit` bytes to its end; every part must
    /// come in time as well.
    async fn read(
        &self,
        mut incoming: hyper::body::Incoming,
        limit: usize,
    ) -> Result<Vec<u8>, SyncError> {
        let mut body = AnswerBody::new(limit);
        let start = std::time::Instant::now();
        let left = |received| {
            let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let ms = body_timeout_ms(received, elapsed);
            Duration::from_millis(u64::from(ms)).min(self.wait(0))
        };
        while let Some(frame) = tokio::time::timeout(left(body.len()), incoming.frame())
            .await
            .map_err(|_| SyncError::Offline)?
        {
            let frame = frame.map_err(|e| SyncError::Transport(e.to_string()))?;
            if let Ok(d) = frame.into_data() {
                body.push(&d)?;
            }
        }
        Ok(body.into_vec())
    }
}

/// A body that has been read already.
struct Complete(Option<Vec<u8>>);

impl ByteStream for Complete {
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
        let part = self.0.take().map(Ok);
        Box::pin(async move { part })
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
    fn detach(&self, task: SyncFuture<'static, ()>) {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(task);
        }
    }

    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        Box::pin(async move {
            let limit = req.max_answer;
            let (status, server_sig, incoming) = self.open(req).await?;
            let body: Box<dyn ByteStream> = if status == 200 {
                Box::new(HyperStream(incoming))
            } else {
                Box::new(Complete(Some(self.read(incoming, limit).await?)))
            };
            Ok(HttpStream {
                status,
                server_sig,
                body,
            })
        })
    }

    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        Box::pin(async move {
            let limit = req.max_answer;
            let (status, server_sig, incoming) = self.open(req).await?;
            Ok(HttpResp {
                status,
                body: self.read(incoming, limit).await?,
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
            max_answer: crate::MIN_MAX_ANSWER,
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

    /// X-LOCKHANG: a server that accepts and never answers, or stops in the
    /// middle of an answer, counts as unreachable after the time limit; the
    /// silent event stream stays open far longer than that.
    #[test]
    fn a_silent_server_is_offline_but_a_silent_event_stream_is_not() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                        if head.starts_with("GET /half") {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nhalf")
                                .await;
                        }
                        if head.starts_with("GET /events") {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                                .await;
                            tokio::time::sleep(Duration::from_millis(900)).await;
                            let _ = s.write_all(b"4\r\nping\r\n").await;
                        }
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    });
                }
            });
            let http = HyperHttp::new().with_answer_timeout(Duration::from_millis(150));
            for path in ["never", "half"] {
                let r = tokio::time::timeout(
                    Duration::from_secs(10),
                    http.send(get(&format!("http://127.0.0.1:{port}/{path}"))),
                )
                .await
                .unwrap();
                assert!(matches!(r, Err(SyncError::Offline)), "{path}: {r:?}");
            }
            let mut s = http
                .stream(get(&format!("http://127.0.0.1:{port}/events")))
                .await
                .unwrap();
            assert_eq!(s.body.next().await.unwrap().unwrap(), b"ping");
        });
        assert_eq!(answer_timeout_ms(0), 20_000);
        assert!(answer_timeout_ms(4 << 20) > 120_000);
        // A part may take 20 s; a trickle ends after 5 min, a large body on
        // a slow line does not.
        assert_eq!(body_timeout_ms(0, 0), 20_000);
        assert_eq!(body_timeout_ms(300, 299_000), 1_009);
        assert_eq!(body_timeout_ms(300, 301_000), 0);
        assert_eq!(body_timeout_ms(64 << 20, 900_000), 20_000);
    }

    /// A server that never stops talking is cut off at the length the
    /// request allows, also in an error of the event stream. Only the stream
    /// itself has no length; what listens to it bounds each event.
    #[test]
    fn an_endless_answer_is_cut_off() {
        use core::sync::atomic::{AtomicU64, Ordering::SeqCst};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const FLOOD: u64 = 64 * 1024 * 1024;
        block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let taken = alloc::sync::Arc::new(AtomicU64::new(0));
            let count = taken.clone();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let failed = String::from_utf8_lossy(&buf[..n]).starts_with("GET /500");
                    let status = if failed { "500 No" } else { "200 OK" };
                    let head = format!("HTTP/1.1 {status}\r\ntransfer-encoding: chunked\r\n\r\n");
                    let _ = s.write_all(head.as_bytes()).await;
                    let part = [b"4000\r\n".as_slice(), &[b'x'; 0x4000], b"\r\n"].concat();
                    for _ in 0..FLOOD / 0x4000 {
                        if s.write_all(&part).await.is_err() {
                            break;
                        }
                        count.fetch_add(0x4000, SeqCst);
                    }
                }
            });
            let http = HyperHttp::new();
            let url = |p: &str| format!("http://127.0.0.1:{port}/{p}");
            for path in ["200", "500"] {
                let r = http.send(get(&url(path))).await;
                assert!(matches!(r, Err(SyncError::Decode(_))), "{path}: {r:?}");
            }
            // Read to its end before the caller sees it, as it is no stream.
            let r = http.stream(get(&url("500"))).await.map(drop);
            assert!(matches!(r, Err(SyncError::Decode(_))), "{r:?}");
            // What the sockets hold is more than the client took.
            let taken = taken.load(SeqCst);
            assert!(taken < FLOOD / 2, "{taken} bytes were taken");

            let mut s = http.stream(get(&url("200"))).await.unwrap();
            let mut read = 0;
            while read <= 2 * crate::MIN_MAX_ANSWER {
                read += s.body.next().await.unwrap().unwrap().len();
            }
        });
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
            assert!(start.elapsed() < 2 * Duration::from_millis(answer_timeout_ms(0).into()));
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
