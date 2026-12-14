// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Drives the API's boxed futures.
//!
//! The CLI runs one call at a time. The real client's transport (hyper in
//! `pr-sync`) needs a tokio runtime, so calls run on a small multi-thread
//! runtime that lives for the whole process; background tasks the client
//! spawns (connections, live sync) keep running between calls. If the
//! runtime cannot be built, a thread-parking executor is used, which is
//! enough for the fake (its futures are ready at once).

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .ok()
        })
        .as_ref()
}

/// Enters the runtime for code that must run inside it without awaiting,
/// e.g. constructing the real client (`HyperHttp::new`). Keep the guard
/// alive while that code runs.
pub fn enter() -> Option<tokio::runtime::EnterGuard<'static>> {
    runtime().map(tokio::runtime::Runtime::enter)
}

/// Drives `future` to completion on the current thread.
pub fn block_on<F: Future>(future: F) -> F::Output {
    match runtime() {
        Some(rt) => rt.block_on(future),
        None => park_on(future),
    }
}

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

fn park_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
        thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::{block_on, park_on};

    #[test]
    fn ready_future_completes() {
        assert_eq!(block_on(async { 41 + 1 }), 42);
        assert_eq!(park_on(async { 41 + 1 }), 42);
    }

    #[test]
    fn timer_future_completes() {
        block_on(async { tokio::time::sleep(std::time::Duration::from_millis(5)).await });
    }
}
