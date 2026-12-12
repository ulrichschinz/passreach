// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A small broadcast of [`ClientEvent`]s to every open subscription.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError, Weak};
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
    inner: Arc<HubInner>,
}

/// A handle that can publish to a hub while its fake lives (the pairing
/// relay holds one for the existing device).
#[derive(Clone, Debug)]
pub(crate) struct HubHandle(Weak<HubInner>);

impl HubHandle {
    pub fn publish(&self, events: Vec<ClientEvent>) {
        if let Some(inner) = self.0.upgrade() {
            inner.publish(events);
        }
    }
}

#[derive(Debug, Default)]
struct HubInner {
    subscribers: Mutex<Vec<Arc<Mutex<Queue>>>>,
}

impl Hub {
    pub fn handle(&self) -> HubHandle {
        HubHandle(Arc::downgrade(&self.inner))
    }

    pub fn subscribe(&self) -> Subscription {
        self.inner.subscribe()
    }

    pub fn publish(&self, events: Vec<ClientEvent>) {
        self.inner.publish(events);
    }
}

impl HubInner {
    fn subscribe(&self) -> Subscription {
        let queue = Arc::new(Mutex::new(Queue::default()));
        self.subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&queue));
        Subscription { queue }
    }

    fn publish(&self, events: Vec<ClientEvent>) {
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

impl Drop for HubInner {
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
