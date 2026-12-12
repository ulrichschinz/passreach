// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A small broadcast of [`ClientEvent`]s to every open subscription.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use crate::{BoxFuture, ClientEvent, EventStream};

#[derive(Debug, Default)]
struct Queue {
    events: VecDeque<ClientEvent>,
    waker: Option<Waker>,
    closed: bool,
}

/// The sending side, owned by the fake.
#[derive(Debug, Default)]
pub(crate) struct Hub {
    subscribers: Mutex<Vec<Arc<Mutex<Queue>>>>,
}

impl Hub {
    pub fn subscribe(&self) -> Subscription {
        let queue = Arc::new(Mutex::new(Queue::default()));
        self.subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&queue));
        Subscription { queue }
    }

    pub fn publish(&self, events: Vec<ClientEvent>) {
        if events.is_empty() {
            return;
        }
        let mut subs = self
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // A subscription whose stream was dropped holds the only other
        // reference; forget it.
        subs.retain(|q| Arc::strong_count(q) > 1);
        for sub in subs.iter() {
            let mut q = sub.lock().unwrap_or_else(PoisonError::into_inner);
            q.events.extend(events.iter().cloned());
            if let Some(w) = q.waker.take() {
                w.wake();
            }
        }
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        let subs = self
            .subscribers
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for sub in subs.iter() {
            let mut q = sub.lock().unwrap_or_else(PoisonError::into_inner);
            q.closed = true;
            if let Some(w) = q.waker.take() {
                w.wake();
            }
        }
    }
}

/// The receiving side handed to the app.
#[derive(Debug)]
pub(crate) struct Subscription {
    queue: Arc<Mutex<Queue>>,
}

struct Next {
    queue: Arc<Mutex<Queue>>,
}

impl core::future::Future for Next {
    type Output = Option<ClientEvent>;

    fn poll(self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(event) = q.events.pop_front() {
            Poll::Ready(Some(event))
        } else if q.closed {
            Poll::Ready(None)
        } else {
            q.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl EventStream for Subscription {
    fn next(&mut self) -> BoxFuture<'_, Option<ClientEvent>> {
        Box::pin(Next {
            queue: Arc::clone(&self.queue),
        })
    }

    fn try_next(&mut self) -> Option<ClientEvent> {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .events
            .pop_front()
    }
}
