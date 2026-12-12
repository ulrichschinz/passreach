// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Futures returned by the API traits (ADR 0571).
//!
//! The traits must be usable as trait objects (`&dyn Client`), so their
//! asynchronous methods return boxed futures instead of using `async fn`.
//! On native targets the futures are `Send`, so a multi-threaded runtime
//! and UniFFI can drive them; on `wasm32` they are not, because the browser
//! adapters (`IndexedDB`, `fetch`) hold JavaScript values that are not
//! `Send`.

use core::future::Future;
use core::pin::Pin;

use crate::ClientError;

/// A boxed future: `Send` on native targets, not on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A boxed future: `Send` on native targets, not on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// `Send` on native targets; no requirement on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// `Send` on native targets; no requirement on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// `Sync` on native targets; no requirement on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSync: Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Sync + ?Sized> MaybeSync for T {}

/// `Sync` on native targets; no requirement on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSync {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSync for T {}

/// The result of every fallible API call.
pub type ClientResult<T> = Result<T, ClientError>;

/// The future returned by every asynchronous API call.
pub type ApiFuture<'a, T> = BoxFuture<'a, ClientResult<T>>;
