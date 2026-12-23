// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Locking ends every request that is under way (ADR 0710). A server that
//! accepts a request and never answers must not hold anything up: not the
//! lock itself (it waits for nothing), and not the next unlock, which has
//! to wait for the sync gate. Only network waits are cut; a write to the
//! local store always runs to its end.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pr_sync::{ByteStream, Http, HttpReq, HttpResp, HttpStream, SyncError, SyncFuture};

#[derive(Default)]
struct State {
    /// Counts the locks.
    generation: u64,
    next_id: u64,
    waiting: HashMap<u64, Waker>,
}

/// Counts the locks and wakes the requests that began before the last one.
#[derive(Default)]
pub(super) struct Cut(Mutex<State>);

impl Cut {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes with every lock: work that began under another generation
    /// must not bring keys back.
    pub(super) fn generation(&self) -> u64 {
        self.state().generation
    }

    /// Ends every request that is under way.
    pub(super) fn cut(&self) {
        let waiting = {
            let mut s = self.state();
            s.generation += 1;
            core::mem::take(&mut s.waiting)
        };
        for w in waiting.into_values() {
            w.wake();
        }
    }
}

/// `inner`, or `None` as soon as a lock ends it.
struct Until<'a, T> {
    cut: &'a Cut,
    generation: u64,
    id: u64,
    inner: SyncFuture<'a, T>,
}

impl<'a, T> Until<'a, T> {
    fn new(cut: &'a Cut, generation: u64, inner: SyncFuture<'a, T>) -> Self {
        let id = {
            let mut s = cut.state();
            s.next_id += 1;
            s.next_id
        };
        Self {
            cut,
            generation,
            id,
            inner,
        }
    }
}

impl<T> Future for Until<'_, T> {
    type Output = Option<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        {
            let mut s = self.cut.state();
            if s.generation != self.generation {
                return Poll::Ready(None);
            }
            s.waiting.insert(self.id, cx.waker().clone());
        }
        self.inner.as_mut().poll(cx).map(Some)
    }
}

impl<T> Drop for Until<'_, T> {
    fn drop(&mut self) {
        self.cut.state().waiting.remove(&self.id);
    }
}

/// The client's HTTP layer: `inner`, cut at every lock.
pub(super) struct CutHttp {
    pub inner: Arc<dyn Http>,
    pub cut: Arc<Cut>,
}

struct CutStream {
    inner: Box<dyn ByteStream>,
    cut: Arc<Cut>,
    generation: u64,
}

impl ByteStream for CutStream {
    fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
        Box::pin(async move {
            Until::new(&self.cut, self.generation, self.inner.next())
                .await
                .unwrap_or(Some(Err(SyncError::Cancelled)))
        })
    }
}

impl Http for CutHttp {
    fn send(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
        let until = Until::new(&self.cut, self.cut.generation(), self.inner.send(req));
        Box::pin(async move { until.await.unwrap_or(Err(SyncError::Cancelled)) })
    }

    fn stream(&self, req: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
        let generation = self.cut.generation();
        let until = Until::new(&self.cut, generation, self.inner.stream(req));
        Box::pin(async move {
            let s = until.await.unwrap_or(Err(SyncError::Cancelled))?;
            Ok(HttpStream {
                status: s.status,
                server_sig: s.server_sig,
                body: Box::new(CutStream {
                    inner: s.body,
                    cut: Arc::clone(&self.cut),
                    generation,
                }),
            })
        })
    }

    fn detach(&self, task: SyncFuture<'static, ()>) {
        self.inner.detach(task);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;
    use core::time::Duration;

    /// Accepts every request and never answers; a stream opens and stays
    /// silent.
    struct Silent;
    struct SilentBody;
    impl ByteStream for SilentBody {
        fn next(&mut self) -> SyncFuture<'_, Option<Result<Vec<u8>, SyncError>>> {
            Box::pin(core::future::pending())
        }
    }
    impl Http for Silent {
        fn send(&self, _: HttpReq) -> SyncFuture<'_, Result<HttpResp, SyncError>> {
            Box::pin(core::future::pending())
        }
        fn stream(&self, _: HttpReq) -> SyncFuture<'_, Result<HttpStream, SyncError>> {
            Box::pin(async {
                Ok(HttpStream {
                    status: 200,
                    server_sig: None,
                    body: Box::new(SilentBody),
                })
            })
        }
    }

    fn get() -> HttpReq {
        HttpReq {
            method: "GET",
            url: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            max_answer: pr_sync::MIN_MAX_ANSWER,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cut_ends_requests_and_streams_and_leaves_later_ones_alone() {
        let cut = Arc::new(Cut::default());
        let http = Arc::new(CutHttp {
            inner: Arc::new(Silent),
            cut: Arc::clone(&cut),
        });
        let h = Arc::clone(&http);
        let request = tokio::spawn(async move { h.send(get()).await.map(drop) });
        let h = Arc::clone(&http);
        let stream = tokio::spawn(async move {
            let mut s = h.stream(get()).await.unwrap();
            s.body.next().await.unwrap().map(drop)
        });
        while cut.state().waiting.len() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        cut.cut();
        let long = Duration::from_secs(5);
        for t in [request, stream] {
            let r = tokio::time::timeout(long, t).await.unwrap().unwrap();
            assert!(matches!(r, Err(SyncError::Cancelled)), "{r:?}");
        }
        assert!(cut.state().waiting.is_empty(), "wakers left behind");
        let later = tokio::time::timeout(Duration::from_millis(20), http.send(get())).await;
        assert!(later.is_err(), "a later request was cut");
        assert!(cut.state().waiting.is_empty(), "wakers left behind");
    }
}
