// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! One sync at a time (ADR 0700). A push and a pull of the same vault must
//! not interleave: the live sync would fetch the commit another call has
//! just pushed, and that push would then find its own commit already there
//! and report an error. No async runtime is assumed (native and WASM).

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[derive(Default)]
struct State {
    held: bool,
    waiting: Vec<Waker>,
}

/// An async mutual exclusion without a value.
#[derive(Default)]
pub(super) struct Gate(Mutex<State>);

impl Gate {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until no one holds the gate and takes it.
    pub(super) fn enter(&self) -> Enter<'_> {
        Enter(self)
    }
}

/// The future of [`Gate::enter`].
pub(super) struct Enter<'a>(&'a Gate);

impl<'a> Future for Enter<'a> {
    type Output = Pass<'a>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Pass<'a>> {
        let mut s = self.0.state();
        if s.held {
            if !s.waiting.iter().any(|w| w.will_wake(cx.waker())) {
                s.waiting.push(cx.waker().clone());
            }
            return Poll::Pending;
        }
        s.held = true;
        Poll::Ready(Pass(self.0))
    }
}

/// Holds the gate until dropped (also when its future is cancelled).
#[must_use]
pub(super) struct Pass<'a>(&'a Gate);

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        let waiting = {
            let mut s = self.0.state();
            s.held = false;
            core::mem::take(&mut s.waiting)
        };
        // All of them: a waiter whose future was dropped must not swallow
        // the only wake-up.
        for w in waiting {
            w.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;
    use core::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    #[tokio::test(flavor = "multi_thread")]
    async fn one_at_a_time_and_nobody_is_forgotten() {
        let gate = Arc::new(Gate::default());
        let inside = Arc::new(AtomicU32::new(0));
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let (gate, inside) = (Arc::clone(&gate), Arc::clone(&inside));
            tasks.push(tokio::spawn(async move {
                for _ in 0..50 {
                    let _pass = gate.enter().await;
                    assert_eq!(inside.fetch_add(1, Ordering::SeqCst), 0);
                    tokio::task::yield_now().await;
                    inside.fetch_sub(1, Ordering::SeqCst);
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_cancelled_waiter_does_not_block_the_next() {
        let gate = Gate::default();
        let pass = gate.enter().await;
        let short = core::time::Duration::from_millis(5);
        assert!(tokio::time::timeout(short, gate.enter()).await.is_err());
        drop(pass);
        let long = core::time::Duration::from_secs(5);
        assert!(tokio::time::timeout(long, gate.enter()).await.is_ok());
    }
}
