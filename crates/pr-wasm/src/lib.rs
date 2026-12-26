// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach wasm-bindgen bindings for the browser extension (ADR 0575).
//!
//! [`WasmClient`] wraps a `pr_client::Client` for JavaScript. Every method
//! of the client API becomes a method named after its namespace
//! (`vault().list` → `vaultList`) that returns a Promise of plain objects.
//! The TypeScript declarations of those objects are generated from the Rust
//! types (tsify) and land in `pr_wasm.d.ts`. A failed call rejects with a
//! `PassReachError` (a subclass of `Error`): `errorCode` is the stable code
//! (`ClientError::code`), `error` the serialized `ClientError` with its
//! data, `userMessage` the I-01 message (`{ id, args }`) the UI shows, and
//! `message` a developer text without secrets. Byte values (attachments,
//! export files) cross as `Uint8Array`.
//!
//! Until the real client exists (C-07), the only constructor is
//! `WasmClient.fake`, which also exposes the fake's switches; it exists
//! only in builds with the feature `fake`, never in release builds.
//!
//! This crate is the one place in the core where generated binding code may
//! need `unsafe`; it is therefore `deny` (overridable per item with a
//! justification) instead of `forbid`.

#![deny(unsafe_code)]

use std::cell::RefCell;
use std::rc::Rc;

use js_sys::{Promise, Reflect};
use pr_client::{
    AccessProof, Client, ClientError, EventStream, ExportRequest, FillRequest, ItemDraft, ItemId,
    ListFilter, Origin, PassphraseOptions, PasswordOptions, PlatformKeyAssertion, Resolution,
    SecretBytes, SecretHandle, SecretString, Settings, SigilKind, Site, UsernameOptions,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

#[cfg(feature = "fake")]
use pr_client::fake::FakeClient;

#[cfg(all(feature = "real", target_arch = "wasm32"))]
mod fetch;
#[cfg(all(feature = "real", target_arch = "wasm32"))]
mod slots;
mod transfer;

/// Whether the extension offers PIN unlock. Owner default of SCR-08
/// (pending decision 2, `spec/protocol.md` §11.2): not offered, because a
/// memory image of a PIN-locked extension allows offline guessing and no
/// extension has hardware-limited attempts (deviation from goal Z8 of
/// `docs/02`). Until the owner decides otherwise, `setPin` is refused with
/// `Unsupported` (`pin-unlock`); flipping this constant is the whole
/// revert (ADR 0575 amendment).
const PIN_UNLOCK_OFFERED: bool = false;

/// `account().set_pin`, or `Unsupported` while the extension does not
/// offer PIN unlock.
fn set_pin_if_offered(
    c: &dyn Client,
    pin: SecretString,
    proof: AccessProof,
) -> pr_client::ApiFuture<'_, pr_client::UnlockMethods> {
    if PIN_UNLOCK_OFFERED {
        c.account().set_pin(pin, proof)
    } else {
        drop((pin, proof));
        Box::pin(core::future::ready(Err(ClientError::Unsupported {
            feature: "pin-unlock".into(),
        })))
    }
}

/// Serializes a value as a plain JS object (`undefined` for `None`, as
/// the generated declarations say).
fn to_js<T: Serialize + ?Sized>(value: &T) -> Result<JsValue, JsValue> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::new())
        .map_err(|e| internal(&e.to_string()))
}

/// Reads an argument; a mismatch is an `InvalidInput` error.
fn from_js<T: DeserializeOwned>(value: JsValue, argument: &str) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|_| {
        error_to_js(&ClientError::invalid(
            argument,
            pr_client::InvalidReason::Malformed,
        ))
    })
}

fn internal(detail: &str) -> JsValue {
    error_to_js(&ClientError::Internal {
        detail: detail.to_owned(),
    })
}

#[wasm_bindgen(inline_js = "export class PassReachError extends Error {
  constructor(message, errorCode, error, userMessage) {
    super(message);
    this.name = 'PassReachError';
    this.errorCode = errorCode;
    this.error = error;
    this.userMessage = userMessage;
  }
}")]
extern "C" {
    /// The JavaScript class every rejection is an instance of.
    #[wasm_bindgen(js_name = PassReachError)]
    type PassReachErrorJs;

    #[wasm_bindgen(constructor, js_class = PassReachError)]
    fn new(
        message: &str,
        error_code: &str,
        error: JsValue,
        user_message: JsValue,
    ) -> PassReachErrorJs;
}

#[wasm_bindgen(typescript_custom_section)]
const PASSREACH_ERROR_TS: &str = r#"
/** Every rejected promise of `WasmClient` rejects with a `PassReachError`. */
export interface PassReachError extends Error {
    readonly name: "PassReachError";
    /** The stable code, e.g. `"Locked"` or `"QuotaExceeded"`. */
    readonly errorCode: string;
    /** The error with its data (`kind` and the variant's fields). */
    readonly error: ClientError;
    /** The I-01 text the UI shows, if I-01 has one. */
    readonly userMessage: UserMessage | undefined;
}
"#;

/// The rejection value: a `PassReachError` carrying the code, the
/// serialized error and its I-01 message.
fn error_to_js(error: &ClientError) -> JsValue {
    let data = error
        .serialize(&serde_wasm_bindgen::Serializer::new())
        .unwrap_or_else(|_| js_sys::Object::new().into());
    #[cfg(feature = "real")]
    let message = pr_client::real::message_of(error);
    #[cfg(not(feature = "real"))]
    let message = error.message();
    let user_message = message
        .and_then(|m| to_js(&m).ok())
        .unwrap_or(JsValue::UNDEFINED);
    PassReachErrorJs::new(&error.to_string(), error.code(), data, user_message).into()
}

/// Whether a rejection value is a `PassReachError`.
#[wasm_bindgen(js_name = isPassReachError, unchecked_return_type = "boolean")]
pub fn is_passreach_error(value: &JsValue) -> bool {
    value.dyn_ref::<PassReachErrorJs>().is_some()
        || Reflect::get(value, &"name".into())
            .ok()
            .and_then(|n| n.as_string())
            .is_some_and(|n| n == "PassReachError")
}

/// The PassReach client for JavaScript.
#[wasm_bindgen]
pub struct WasmClient {
    inner: Rc<dyn Client>,
    /// The isolated password KDF host (slots' `kdf`), for export/import
    /// passwords; `None` without platform slots.
    kdf_host: Option<std::sync::Arc<dyn pr_client::platform::Platform>>,
    /// The real client again, for live sync (`watchOnce`, S-07); `None`
    /// for the fake.
    #[cfg(all(feature = "real", target_arch = "wasm32"))]
    live: Option<Rc<pr_client::real::RealClient>>,
    #[cfg(feature = "fake")]
    fake: Rc<FakeClient>,
}

#[cfg(feature = "fake")]
#[wasm_bindgen]
impl WasmClient {
    /// A fake client (ADR 0576). `scenario` is `"noAccount"`, `"locked"`
    /// (default) or `"unlocked"`; `seed` selects the sample vault (default:
    /// the standard one).
    #[wasm_bindgen(js_name = fake)]
    pub fn fake(
        #[wasm_bindgen(
            unchecked_param_type = "\"noAccount\" | \"locked\" | \"unlocked\" | undefined"
        )]
        scenario: Option<String>,
        seed: Option<u32>,
    ) -> Result<WasmClient, JsValue> {
        let seed = seed.map_or(FakeClient::DEFAULT_SEED, u64::from);
        let fake = Rc::new(match scenario.as_deref() {
            None | Some("locked") => FakeClient::new(seed),
            Some("unlocked") => FakeClient::unlocked(seed),
            Some("noAccount") => FakeClient::without_account(seed),
            Some(_) => {
                return Err(error_to_js(&ClientError::invalid(
                    "scenario",
                    pr_client::InvalidReason::NotAllowed,
                )));
            }
        });
        let inner: Rc<dyn Client> = fake.clone();
        Ok(WasmClient {
            inner,
            kdf_host: None,
            #[cfg(all(feature = "real", target_arch = "wasm32"))]
            live: None,
            fake,
        })
    }

    /// The sample account's master password.
    #[wasm_bindgen(js_name = fakePassword)]
    pub fn fake_password() -> String {
        FakeClient::PASSWORD.to_owned()
    }

    /// Fake switch: the trust state (`TrustState`).
    #[wasm_bindgen(js_name = fakeSetTrust)]
    pub fn fake_set_trust(
        &self,
        #[wasm_bindgen(unchecked_param_type = "TrustState")] trust: JsValue,
    ) -> Result<(), JsValue> {
        self.fake.set_trust(from_js(trust, "trust")?);
        Ok(())
    }

    /// Fake switch: adds an item of which no version can be read.
    #[wasm_bindgen(js_name = fakeAddUnreadable)]
    pub fn fake_add_unreadable(&self) {
        self.fake.seed(pr_client::fake::Scenario::Unreadable);
    }

    /// Fake switch: the connection (`Connection`).
    #[wasm_bindgen(js_name = fakeSetConnection)]
    pub fn fake_set_connection(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Connection")] connection: JsValue,
    ) -> Result<(), JsValue> {
        self.fake.set_connection(from_js(connection, "connection")?);
        Ok(())
    }

    /// Fake switch: lock as the system or idle timer would (`LockReason`).
    #[wasm_bindgen(js_name = fakeLockFor)]
    pub fn fake_lock_for(
        &self,
        #[wasm_bindgen(unchecked_param_type = "LockReason")] reason: JsValue,
    ) -> Result<(), JsValue> {
        self.fake.lock_for(from_js(reason, "reason")?);
        Ok(())
    }

    /// Fake switch: move the clock forward by `secs` seconds.
    #[wasm_bindgen(js_name = fakeAdvance)]
    pub fn fake_advance(&self, secs: u32) {
        self.fake.advance(u64::from(secs));
    }

    /// Fake switch: the new device of the pairing `id` started here answers
    /// at once (name "Phone (new)").
    #[wasm_bindgen(js_name = fakeSimulateNewDevice)]
    pub fn fake_simulate_new_device(&self, id: &str) -> Result<(), JsValue> {
        let id = pr_client::PairingId::parse(id).map_err(|e| error_to_js(&e))?;
        self.fake.simulate_new_device(&id);
        Ok(())
    }

    /// Fake switch: the next call fails with this `ClientError`.
    #[wasm_bindgen(js_name = fakeFailNext)]
    pub fn fake_fail_next(
        &self,
        #[wasm_bindgen(unchecked_param_type = "ClientError")] error: JsValue,
    ) -> Result<(), JsValue> {
        self.fake.fail_next(from_js(error, "error")?);
        Ok(())
    }
}

#[cfg(all(feature = "real", target_arch = "wasm32"))]
#[wasm_bindgen]
impl WasmClient {
    /// The real client (C-07 sprint cut): talks to the server named in the
    /// invitation or kit through `fetch`. Starts without account; state is
    /// kept in memory only in this version (no IndexedDB persistence yet).
    #[wasm_bindgen(js_name = real)]
    pub fn real() -> WasmClient {
        let http: std::sync::Arc<dyn pr_sync::Http> = std::sync::Arc::new(fetch::FetchHttp);
        let live = Rc::new(pr_client::real::RealClient::new(http));
        let inner: Rc<dyn Client> = live.clone();
        WasmClient {
            inner,
            kdf_host: None,
            live: Some(live),
            // With both features the fake switches act on an unused fake.
            #[cfg(feature = "fake")]
            fake: Rc::new(FakeClient::without_account(FakeClient::DEFAULT_SEED)),
        }
    }

    /// The real client with local persistence (H-1b, docs/08 §10): account
    /// metadata and the device keys sealed under the URK in IndexedDB
    /// (`pr_store::IdbStore`), the Account Secret Key in the secure slot
    /// `slots` (`storage.local`, docs/08 §10 table; without platform
    /// protection, SCR-06 no. 7). Nothing stored unlocks without the master
    /// password; the URK stays in memory only (ADR 0310). Resolves to a
    /// client in state `locked` if an account was stored, else `noAccount`.
    /// `slots` is `{ get(name): Promise<Uint8Array | null>,
    /// put(name, bytes): Promise<void>, delete(name): Promise<void> }`.
    /// Fails closed: a store that cannot be opened or read rejects, and what
    /// the client says to it is a `PassReachError`.
    #[wasm_bindgen(js_name = realPersistent)]
    #[expect(
        clippy::arc_with_non_send_sync,
        reason = "wasm32 is single threaded; RealClient takes Arc<dyn Store>"
    )]
    pub async fn real_persistent(db_name: String, slots: JsValue) -> Result<WasmClient, JsValue> {
        let http: std::sync::Arc<dyn pr_sync::Http> = std::sync::Arc::new(fetch::FetchHttp);
        let store = pr_store::IdbStore::open(&db_name)
            .await
            .map_err(|e| JsValue::from_str(&format!("store: {e}")))?;
        let platform = std::sync::Arc::new(slots::JsSlots::new(slots)?);
        let kdf_host: std::sync::Arc<dyn pr_client::platform::Platform> = platform.clone();
        let client =
            pr_client::real::RealClient::with_storage(http, std::sync::Arc::new(store), platform);
        client.load().await.map_err(|e| error_to_js(&e))?;
        let live = Rc::new(client);
        let inner: Rc<dyn Client> = live.clone();
        Ok(WasmClient {
            inner,
            kdf_host: Some(kdf_host),
            live: Some(live),
            #[cfg(feature = "fake")]
            fake: Rc::new(FakeClient::without_account(FakeClient::DEFAULT_SEED)),
        })
    }

    /// An invitation link for `server_url`, `server_id_hex` and `token_hex`
    /// (64 hex digits each), e.g. from the mock's `/mock/invites`.
    #[wasm_bindgen(js_name = inviteLink)]
    pub fn invite_link(
        server_url: &str,
        server_id_hex: &str,
        token_hex: &str,
    ) -> Result<String, JsValue> {
        let parse = |h: &str| -> Option<[u8; 32]> {
            if h.len() != 64 {
                return None;
            }
            let mut out = [0u8; 32];
            for (i, o) in out.iter_mut().enumerate() {
                *o = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
            }
            Some(out)
        };
        let bad = || {
            error_to_js(&ClientError::invalid(
                "hex",
                pr_client::InvalidReason::Malformed,
            ))
        };
        Ok(pr_client::real::invite_link(
            server_url,
            &parse(server_id_hex).ok_or_else(bad)?,
            &parse(token_hex).ok_or_else(bad)?,
        ))
    }
}

#[wasm_bindgen]
impl WasmClient {
    /// `client.status()`.
    #[wasm_bindgen(unchecked_return_type = "Status")]
    pub fn status(&self) -> Result<JsValue, JsValue> {
        to_js(&self.inner.status())
    }

    /// `client.events()`: a new subscription.
    pub fn events(&self) -> WasmEvents {
        WasmEvents {
            stream: Rc::new(RefCell::new(Some(self.inner.events()))),
        }
    }

    /// `client.sigil(kind, key, size)` as SVG text.
    pub fn sigil(
        &self,
        #[wasm_bindgen(unchecked_param_type = "SigilKind")] kind: JsValue,
        key: &str,
        size: u32,
    ) -> Result<String, JsValue> {
        let kind: SigilKind = from_js(kind, "kind")?;
        self.inner
            .sigil(kind, key, size)
            .map_err(|e| error_to_js(&e))
    }

    /// `client.home_seal(size, dark)` as SVG text.
    #[wasm_bindgen(js_name = homeSeal)]
    pub fn home_seal(&self, size: u32, dark: bool) -> Result<String, JsValue> {
        self.inner
            .home_seal(size, dark)
            .map_err(|e| error_to_js(&e))
    }
}

/// A subscription to client events.
#[wasm_bindgen]
pub struct WasmEvents {
    stream: Rc<RefCell<Option<Box<dyn EventStream>>>>,
}

#[wasm_bindgen]
impl WasmEvents {
    /// The next event; waits until one arrives, `undefined` when the
    /// client is gone. One `next()` at a time per subscription.
    #[wasm_bindgen(unchecked_return_type = "Promise<ClientEvent | undefined>")]
    pub fn next(&self) -> Promise {
        let cell = Rc::clone(&self.stream);
        future_to_promise(async move {
            let taken = cell.try_borrow_mut().ok().and_then(|mut s| s.take());
            let Some(mut stream) = taken else {
                return Err(error_to_js(&ClientError::InvalidState {
                    reason: "next() is already waiting".into(),
                }));
            };
            let event = stream.next().await;
            if let Ok(mut slot) = cell.try_borrow_mut() {
                *slot = Some(stream);
            }
            to_js(&event)
        })
    }

    /// The next event if one is queued, else `undefined`.
    #[wasm_bindgen(js_name = tryNext, unchecked_return_type = "ClientEvent | undefined")]
    pub fn try_next(&self) -> Result<JsValue, JsValue> {
        let event = self
            .stream
            .try_borrow_mut()
            .ok()
            .and_then(|mut s| s.as_mut().and_then(|s| s.try_next()));
        to_js(&event)
    }
}

/// Live sync (S-07), in every build so the extension's types have it.
#[wasm_bindgen]
impl WasmClient {
    /// Whether this client can follow the server's event stream
    /// (`watchOnce`).
    #[wasm_bindgen(js_name = liveSync)]
    pub fn live_sync(&self) -> bool {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        return self.live.is_some();
        #[cfg(not(all(feature = "real", target_arch = "wasm32")))]
        false
    }

    /// One round of live sync (S-07): waits for a change hint on the
    /// server's event stream, then syncs. Resolves to the `SyncReport` of
    /// that sync, or `undefined` when the stream ended without a hint.
    /// Rejects like `syncNow` (and with `locked` while locked); the caller
    /// loops with backoff.
    #[wasm_bindgen(js_name = watchOnce, unchecked_return_type = "Promise<SyncReport | undefined>")]
    pub fn watch_once(&self) -> Promise {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        let live = self.live.clone();
        future_to_promise(async move {
            #[cfg(all(feature = "real", target_arch = "wasm32"))]
            if let Some(live) = live {
                let out = live.watch_once_impl().await.map_err(|e| error_to_js(&e))?;
                return to_js(&out);
            }
            Err(error_to_js(&ClientError::InvalidState {
                reason: "live sync needs the real client".into(),
            }))
        })
    }
}

#[cfg(any(feature = "fake", all(feature = "real", target_arch = "wasm32")))]
#[wasm_bindgen]
impl WasmClient {
    /// The `SecurityEvent` of the change of the master password by another
    /// device, alone or with new keys (`KeysRotated`), that nobody has
    /// confirmed here yet by entering the one that counts now (ADR 0805,
    /// 0808), else `undefined`. Not part of the client API (frozen).
    #[wasm_bindgen(js_name = passwordChangedBy, unchecked_return_type = "Promise<SecurityEvent | undefined>")]
    pub fn password_changed_by(&self) -> Promise {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        let live = self.live.clone();
        future_to_promise(async move {
            #[cfg(all(feature = "real", target_arch = "wasm32"))]
            if let Some(live) = live {
                let by = live.password_changed_by().await;
                return to_js(&by.map_err(|e| error_to_js(&e))?);
            }
            Ok(JsValue::UNDEFINED)
        })
    }

    /// `changePassword` for a user whose old password somebody else may know:
    /// `newKeysDue` says so until the keys are renewed (ADR 0830). Not part
    /// of the client API (frozen).
    #[wasm_bindgen(js_name = changeKnownPassword, unchecked_return_type = "Promise<void>")]
    pub fn change_known_password(&self, old: String, new: String) -> Promise {
        let (old, new) = (SecretString::from(old), SecretString::from(new));
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        if let Some(live) = self.live.clone() {
            return future_to_promise(async move {
                let done = live.change_known_password(old, new).await;
                done.map_err(|e| error_to_js(&e))?;
                Ok(JsValue::UNDEFINED)
            });
        }
        let client = self.inner.clone();
        future_to_promise(async move {
            let done = client.account().change_password(old, new).await;
            done.map_err(|e| error_to_js(&e))?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// Whether the user still wants new keys (`changeKnownPassword`).
    #[wasm_bindgen(js_name = newKeysDue, unchecked_return_type = "Promise<boolean>")]
    pub fn new_keys_due(&self) -> Promise {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        let live = self.live.clone();
        future_to_promise(async move {
            #[cfg(all(feature = "real", target_arch = "wasm32"))]
            if let Some(live) = live {
                let due = live.new_keys_due().await.map_err(|e| error_to_js(&e))?;
                return Ok(JsValue::from_bool(due));
            }
            Ok(JsValue::FALSE)
        })
    }

    /// Whether a device has left since the open rotation began: then only a
    /// new one keeps it out (ADR 0809). Not part of the client API (frozen).
    #[wasm_bindgen(js_name = rotationOutdated)]
    pub fn rotation_outdated(&self) -> bool {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        if let Some(live) = &self.live {
            return live.open_rotation_is_outdated();
        }
        false
    }

    /// Whether the server confirmed the kit that `emergencyKit` gave out
    /// last (ADR 0836). Not part of the client API (frozen).
    #[wasm_bindgen(js_name = kitChecked)]
    pub fn kit_checked(&self) -> bool {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        if let Some(live) = &self.live {
            return live.kit_checked();
        }
        true
    }

    /// If that kit opens the account only with another master password than
    /// the one just typed: when it was set, in Unix seconds (ADR 0838). Not
    /// part of the client API (frozen).
    #[wasm_bindgen(js_name = kitPasswordSet)]
    pub fn kit_password_set(&self) -> Option<f64> {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        if let Some(live) = &self.live {
            return live.kit_password_set().map(|at| at as f64);
        }
        None
    }

    /// Whether this device keeps something to itself while a restored server
    /// waits for the devices (ADR 0838). Not part of the client API (frozen).
    #[wasm_bindgen(js_name = holdsBack)]
    pub fn holds_back(&self) -> bool {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        if let Some(live) = &self.live {
            return live.holds_back();
        }
        false
    }

    /// The items that hold `password` in a password field, for the reuse
    /// warning of a submitted login (`spec/protocol.md` §13). Reveals and
    /// logs nothing. Not part of the client API (frozen, ADR 0719).
    #[wasm_bindgen(js_name = itemsWithPassword, unchecked_return_type = "Promise<ItemSummary[]>")]
    pub fn items_with_password(&self, password: String) -> Promise {
        #[cfg(all(feature = "real", target_arch = "wasm32"))]
        let live = self.live.clone();
        #[cfg(feature = "fake")]
        let fake = Rc::clone(&self.fake);
        future_to_promise(async move {
            let password = SecretString::from(password);
            #[cfg(all(feature = "real", target_arch = "wasm32"))]
            if let Some(live) = live {
                let out = live.items_with_password(password.expose());
                return to_js(&out.map_err(|e| error_to_js(&e))?);
            }
            #[cfg(feature = "fake")]
            return to_js(
                &fake
                    .items_with_password(password.expose())
                    .map_err(|e| error_to_js(&e))?,
            );
            #[cfg(not(feature = "fake"))]
            Err(error_to_js(&ClientError::InvalidState {
                reason: "no client".into(),
            }))
        })
    }
}

/// Defines one asynchronous API method: arguments arrive as JS values with
/// the given TypeScript types and are deserialized; the result is a Promise
/// of the serialized value.
macro_rules! api {
    ($(
        $(#[doc = $doc:literal])+
        $js:literal fn $name:ident($($arg:ident: $ty:ty = $ts:literal),*) -> $ret:literal
            |$c:ident| $call:expr;
    )*) => {$(
        #[wasm_bindgen]
        impl WasmClient {
            $(#[doc = $doc])+
            #[wasm_bindgen(js_name = $js, unchecked_return_type = $ret)]
            pub fn $name(&self, $(#[wasm_bindgen(unchecked_param_type = $ts)] $arg: JsValue),*) -> Promise {
                let rc = Rc::clone(&self.inner);
                future_to_promise(async move {
                    $(let $arg: $ty = from_js($arg, stringify!($arg))?;)*
                    let $c: &dyn Client = &*rc;
                    let out = $call.await.map_err(|e| error_to_js(&e))?;
                    to_js(&out)
                })
            }
        }
    )*};
}

api! {
    /// `client.unlock_with_password(password)`.
    "unlockWithPassword" fn unlock_with_password(password: SecretString = "string") -> "Promise<Status>"
        |c| c.unlock_with_password(password);
    /// `client.unlock_with_pin(pin)`.
    "unlockWithPin" fn unlock_with_pin(pin: SecretString = "string") -> "Promise<Status>"
        |c| c.unlock_with_pin(pin);
    /// `client.unlock_with_platform_key(assertion)`.
    "unlockWithPlatformKey" fn unlock_with_platform_key(assertion: PlatformKeyAssertion = "PlatformKeyAssertion") -> "Promise<Status>"
        |c| c.unlock_with_platform_key(assertion);
    /// `client.lock()`.
    "lock" fn lock() -> "Promise<Status>"
        |c| c.lock();

    /// `onboarding().inspect_invite(link)`.
    "inspectInvite" fn inspect_invite(link: String = "string") -> "Promise<InviteInfo>"
        |c| c.onboarding().inspect_invite(&link);
    /// `onboarding().create_account(link, password, device)`.
    "createAccount" fn create_account(link: String = "string", password: SecretString = "string", device: pr_client::DeviceInfo = "DeviceInfo") -> "Promise<EmergencyKit>"
        |c| c.onboarding().create_account(&link, password, device);
    /// `onboarding().confirm_kit_stored()`.
    "confirmKitStored" fn confirm_kit_stored() -> "Promise<void>"
        |c| c.onboarding().confirm_kit_stored();
    /// `onboarding().pair_as_new_device(link, device)`.
    "pairAsNewDevice" fn pair_as_new_device(link: SecretString = "string", device: pr_client::DeviceInfo = "DeviceInfo") -> "Promise<PairingSession>"
        |c| c.onboarding().pair_as_new_device(link, device);
    /// `onboarding().confirm_pairing(id, matches)`.
    "confirmPairing" fn confirm_pairing(id: pr_client::PairingId = "string", matches: bool = "boolean") -> "Promise<Status>"
        |c| c.onboarding().confirm_pairing(id, matches);
    /// `onboarding().login_with_emergency_kit(kit, password, device)`.
    "loginWithEmergencyKit" fn login_with_emergency_kit(kit: SecretString = "string", password: SecretString = "string", device: pr_client::DeviceInfo = "DeviceInfo") -> "Promise<Status>"
        |c| c.onboarding().login_with_emergency_kit(kit, password, device);
    /// `onboarding().login_with_recovery_code(newDevice, code, newPassword)`.
    "loginWithRecoveryCode" fn login_with_recovery_code(new_device: Option<pr_client::NewDevice> = "NewDevice | undefined", code: SecretString = "string", new_password: SecretString = "string") -> "Promise<Status>"
        |c| c.onboarding().login_with_recovery_code(new_device, code, new_password);

    /// `account().unlock_methods()`.
    "unlockMethods" fn unlock_methods() -> "Promise<UnlockMethods>"
        |c| c.account().unlock_methods();
    /// `account().set_pin(pin, proof)`; refused with `Unsupported` while
    /// the extension does not offer PIN unlock (SCR-08 owner default).
    "setPin" fn set_pin(pin: SecretString = "string", proof: AccessProof = "AccessProof") -> "Promise<UnlockMethods>"
        |c| set_pin_if_offered(c, pin, proof);
    /// `account().remove_pin()`.
    "removePin" fn remove_pin() -> "Promise<UnlockMethods>"
        |c| c.account().remove_pin();
    /// `account().register_platform_key(assertion, proof)`.
    "registerPlatformKey" fn register_platform_key(assertion: PlatformKeyAssertion = "PlatformKeyAssertion", proof: AccessProof = "AccessProof") -> "Promise<UnlockMethods>"
        |c| c.account().register_platform_key(assertion, proof);
    /// `account().remove_platform_key()`.
    "removePlatformKey" fn remove_platform_key() -> "Promise<UnlockMethods>"
        |c| c.account().remove_platform_key();
    /// `account().confirm_access(proof)`.
    "confirmAccess" fn confirm_access(proof: AccessProof = "AccessProof") -> "Promise<void>"
        |c| c.account().confirm_access(proof);
    /// `account().change_password(old, new)`.
    "changePassword" fn change_password(old: SecretString = "string", new: SecretString = "string") -> "Promise<void>"
        |c| c.account().change_password(old, new);
    /// `account().create_recovery_code(proof)`.
    "createRecoveryCode" fn create_recovery_code(proof: AccessProof = "AccessProof") -> "Promise<string>"
        |c| c.account().create_recovery_code(proof);
    /// `account().remove_recovery_code(proof)`.
    "removeRecoveryCode" fn remove_recovery_code(proof: AccessProof = "AccessProof") -> "Promise<void>"
        |c| c.account().remove_recovery_code(proof);
    /// `account().has_recovery_code()`.
    "hasRecoveryCode" fn has_recovery_code() -> "Promise<boolean>"
        |c| c.account().has_recovery_code();
    /// `account().recovery_code_lost()`.
    "recoveryCodeLost" fn recovery_code_lost() -> "Promise<boolean>"
        |c| c.account().recovery_code_lost();
    /// `account().rotate_keys(stay, proof)`.
    "rotateKeys" fn rotate_keys(stay: pr_client::StayChoice = "StayChoice", proof: AccessProof = "AccessProof") -> "Promise<RotationProgress>"
        |c| c.account().rotate_keys(stay, proof);
    /// `account().rotation_state()`.
    "rotationState" fn rotation_state() -> "Promise<RotationProgress | undefined>"
        |c| c.account().rotation_state();
    /// `account().emergency_kit(proof)`.
    "emergencyKit" fn emergency_kit(proof: AccessProof = "AccessProof") -> "Promise<EmergencyKit>"
        |c| c.account().emergency_kit(proof);
    /// `account().confirm_rotation_kit()`.
    "confirmRotationKit" fn confirm_rotation_kit() -> "Promise<RotationProgress>"
        |c| c.account().confirm_rotation_kit();
    /// `account().security_log()`.
    "securityLog" fn security_log() -> "Promise<SecurityEvent[]>"
        |c| c.account().security_log();

    /// `vault().list(filter)`.
    "vaultList" fn vault_list(filter: ListFilter = "ListFilter") -> "Promise<ItemSummary[]>"
        |c| c.vault().list(filter);
    /// `vault().search(query)`.
    "vaultSearch" fn vault_search(query: String = "string") -> "Promise<ItemSummary[]>"
        |c| c.vault().search(&query);
    /// `vault().get(id)`.
    "vaultGet" fn vault_get(id: ItemId = "string") -> "Promise<ItemView>"
        |c| c.vault().get(id);
    /// `vault().reveal(handle)`.
    "vaultReveal" fn vault_reveal(handle: SecretHandle = "SecretHandle") -> "Promise<string>"
        |c| c.vault().reveal(handle);
    /// `vault().create(draft)`.
    "vaultCreate" fn vault_create(draft: ItemDraft = "ItemDraft") -> "Promise<ItemView>"
        |c| c.vault().create(draft);
    /// `vault().update(id, baseRevision, draft)`.
    "vaultUpdate" fn vault_update(id: ItemId = "string", base_revision: u64 = "number", draft: ItemDraft = "ItemDraft") -> "Promise<ItemView>"
        |c| c.vault().update(id, base_revision, draft);
    /// `vault().trash(id)`.
    "vaultTrash" fn vault_trash(id: ItemId = "string") -> "Promise<void>"
        |c| c.vault().trash(id);
    /// `vault().restore(id)`.
    "vaultRestore" fn vault_restore(id: ItemId = "string") -> "Promise<void>"
        |c| c.vault().restore(id);
    /// `vault().delete_forever(id)`.
    "vaultDeleteForever" fn vault_delete_forever(id: ItemId = "string") -> "Promise<void>"
        |c| c.vault().delete_forever(id);
    /// `vault().empty_trash()`.
    "vaultEmptyTrash" fn vault_empty_trash() -> "Promise<number>"
        |c| c.vault().empty_trash();
    /// `vault().set_archived(id, archived)`.
    "vaultSetArchived" fn vault_set_archived(id: ItemId = "string", archived: bool = "boolean") -> "Promise<void>"
        |c| c.vault().set_archived(id, archived);
    /// `vault().set_favorite(id, favorite)`.
    "vaultSetFavorite" fn vault_set_favorite(id: ItemId = "string", favorite: bool = "boolean") -> "Promise<void>"
        |c| c.vault().set_favorite(id, favorite);
    /// `vault().duplicate(id)`.
    "vaultDuplicate" fn vault_duplicate(id: ItemId = "string") -> "Promise<ItemView>"
        |c| c.vault().duplicate(id);
    /// `vault().tags()`.
    "vaultTags" fn vault_tags() -> "Promise<TagCount[]>"
        |c| c.vault().tags();
    /// `vault().history(id)`.
    "vaultHistory" fn vault_history(id: ItemId = "string") -> "Promise<Revision[]>"
        |c| c.vault().history(id);
    /// `vault().restore_revision(id, revision)`.
    "vaultRestoreRevision" fn vault_restore_revision(id: ItemId = "string", revision: u64 = "number") -> "Promise<ItemView>"
        |c| c.vault().restore_revision(id, revision);
    /// `vault().add_attachment(id, name, content)`.
    "vaultAddAttachment" fn vault_add_attachment(id: ItemId = "string", name: String = "string", content: SecretBytes = "Uint8Array") -> "Promise<AttachmentView>"
        |c| c.vault().add_attachment(id, &name, content);
    /// `vault().attachment(id, attachment)`.
    "vaultAttachment" fn vault_attachment(id: ItemId = "string", attachment: pr_client::AttachmentId = "string") -> "Promise<Uint8Array>"
        |c| c.vault().attachment(id, attachment);
    /// `vault().remove_attachment(id, attachment)`.
    "vaultRemoveAttachment" fn vault_remove_attachment(id: ItemId = "string", attachment: pr_client::AttachmentId = "string") -> "Promise<void>"
        |c| c.vault().remove_attachment(id, attachment);

    /// `autofill().classify(site, item)`.
    "autofillClassify" fn autofill_classify(site: Site = "Site", item: ItemId = "string") -> "Promise<Classification>"
        |c| c.autofill().classify(site, item);
    /// `autofill().candidates(site)`.
    "autofillCandidates" fn autofill_candidates(site: Site = "Site") -> "Promise<Candidates>"
        |c| c.autofill().candidates(site);
    /// `autofill().fill_payload(request)`.
    "autofillFillPayload" fn autofill_fill_payload(request: FillRequest = "FillRequest") -> "Promise<FillPayload>"
        |c| c.autofill().fill_payload(request);
    /// `autofill().remember_site(site, item)`.
    "autofillRememberSite" fn autofill_remember_site(site: Site = "Site", item: ItemId = "string") -> "Promise<ItemView>"
        |c| c.autofill().remember_site(site, item);

    /// `pending_save().offer(login)`.
    "pendingSaveOffer" fn pending_save_offer(login: pr_client::CapturedLogin = "CapturedLogin") -> "Promise<PendingSave | undefined>"
        |c| c.pending_save().offer(login);
    /// `pending_save().list()`.
    "pendingSaveList" fn pending_save_list() -> "Promise<PendingSave[]>"
        |c| c.pending_save().list();
    /// `pending_save().accept(id)`.
    "pendingSaveAccept" fn pending_save_accept(id: pr_client::PendingSaveId = "string") -> "Promise<ItemView>"
        |c| c.pending_save().accept(id);
    /// `pending_save().dismiss(id)`.
    "pendingSaveDismiss" fn pending_save_dismiss(id: pr_client::PendingSaveId = "string") -> "Promise<void>"
        |c| c.pending_save().dismiss(id);
    /// `pending_save().never_for_site(id)`.
    "pendingSaveNeverForSite" fn pending_save_never_for_site(id: pr_client::PendingSaveId = "string") -> "Promise<void>"
        |c| c.pending_save().never_for_site(id);

    /// `passkeys().list(rpId, origin)`.
    "passkeysList" fn passkeys_list(rp_id: String = "string", origin: Origin = "Origin") -> "Promise<PasskeyCandidate[]>"
        |c| c.passkeys().list(&rp_id, origin);
    /// `passkeys().create(request, origin)`.
    "passkeysCreate" fn passkeys_create(request: pr_client::PasskeyCreateRequest = "PasskeyCreateRequest", origin: Origin = "Origin") -> "Promise<PasskeyCreated>"
        |c| c.passkeys().create(request, origin);
    /// `passkeys().get(request, origin)`.
    "passkeysGet" fn passkeys_get(request: pr_client::PasskeyGetRequest = "PasskeyGetRequest", origin: Origin = "Origin") -> "Promise<PasskeyAssertion>"
        |c| c.passkeys().get(request, origin);

    /// `totp().code(id)`.
    "totpCode" fn totp_code(id: ItemId = "string") -> "Promise<TotpCode>"
        |c| c.totp().code(id);
    /// `totp().parse_setup(uri)`.
    "totpParseSetup" fn totp_parse_setup(uri: SecretString = "string") -> "Promise<TotpSetup>"
        |c| c.totp().parse_setup(uri);

    /// `sync().now()`.
    "syncNow" fn sync_now() -> "Promise<SyncReport>"
        |c| c.sync().now();
    /// `sync().state()`.
    "syncState" fn sync_state() -> "Promise<SyncState>"
        |c| c.sync().state();
    /// `sync().reanchor_preview()`.
    "syncReanchorPreview" fn sync_reanchor_preview() -> "Promise<ReanchorPreview>"
        |c| c.sync().reanchor_preview();
    /// `sync().reanchor(password)`.
    "syncReanchor" fn sync_reanchor(password: SecretString = "string") -> "Promise<ReanchorOutcome>"
        |c| c.sync().reanchor(password);
    /// `sync().restore_phase()`.
    "syncRestorePhase" fn sync_restore_phase() -> "Promise<RestorePhase | undefined>"
        |c| c.sync().restore_phase();
    /// `sync().finish_restore(head_seq, lost)`.
    "syncFinishRestore" fn sync_finish_restore(head_seq: u64 = "number", lost: Vec<pr_client::DeviceId> = "string[]") -> "Promise<SyncReport>"
        |c| c.sync().finish_restore(head_seq, lost);

    /// `devices().list()`.
    "devicesList" fn devices_list() -> "Promise<Device[]>"
        |c| c.devices().list();
    /// `devices().start_pairing()`.
    "devicesStartPairing" fn devices_start_pairing() -> "Promise<PairingOffer>"
        |c| c.devices().start_pairing();
    /// `devices().pairing_status(id)`.
    "devicesPairingStatus" fn devices_pairing_status(id: pr_client::PairingId = "string") -> "Promise<PairingStatus>"
        |c| c.devices().pairing_status(id);
    /// `devices().confirm_pairing(id, matches, proof)`.
    "devicesConfirmPairing" fn devices_confirm_pairing(id: pr_client::PairingId = "string", matches: bool = "boolean", proof: AccessProof = "AccessProof") -> "Promise<Device>"
        |c| c.devices().confirm_pairing(id, matches, proof);
    /// `devices().stay_preview(removing)`.
    "devicesStayPreview" fn devices_stay_preview(removing: Option<pr_client::DeviceId> = "string | undefined") -> "Promise<StayPreview>"
        |c| c.devices().stay_preview(removing);
    /// `devices().revoke(id, wasUnlocked, stay, proof)`.
    "devicesRevoke" fn devices_revoke(id: pr_client::DeviceId = "string", was_unlocked: pr_client::WasUnlocked = "WasUnlocked", stay: pr_client::StayChoice = "StayChoice", proof: AccessProof = "AccessProof") -> "Promise<RevokeOutcome>"
        |c| c.devices().revoke(id, was_unlocked, stay, proof);
    /// `devices().rename_this_device(name)`.
    "devicesRenameThisDevice" fn devices_rename_this_device(name: String = "string") -> "Promise<void>"
        |c| c.devices().rename_this_device(&name);

    /// `sharing().vaults()`.
    "sharingVaults" fn sharing_vaults() -> "Promise<VaultInfo[]>"
        |c| c.sharing().vaults();
    /// `sharing().contacts()`.
    "sharingContacts" fn sharing_contacts() -> "Promise<Contact[]>"
        |c| c.sharing().contacts();

    /// `transfer().export(request)`.
    "transferExport" fn transfer_export(request: ExportRequest = "ExportRequest") -> "Promise<ExportFile>"
        |c| c.transfer().export(request);
    /// `transfer().detect(content)`.
    "transferDetect" fn transfer_detect(content: SecretBytes = "Uint8Array") -> "Promise<FormatGuess[]>"
        |c| c.transfer().detect(content);
    /// `transfer().plan_import(request)`.
    "transferPlanImport" fn transfer_plan_import(request: pr_client::ImportRequest = "ImportRequest") -> "Promise<ImportPlan>"
        |c| c.transfer().plan_import(request);
    /// `transfer().apply_import(plan, choice)`.
    "transferApplyImport" fn transfer_apply_import(plan: pr_client::ImportPlanId = "string", choice: pr_client::ImportChoice = "ImportChoice") -> "Promise<ImportReport>"
        |c| c.transfer().apply_import(plan, choice);
    /// `transfer().discard_import(plan)`.
    "transferDiscardImport" fn transfer_discard_import(plan: pr_client::ImportPlanId = "string") -> "Promise<void>"
        |c| c.transfer().discard_import(plan);

    /// `generator().password(options)`.
    "generatorPassword" fn generator_password(options: PasswordOptions = "PasswordOptions") -> "Promise<string>"
        |c| c.generator().password(options);
    /// `generator().passphrase(options)`.
    "generatorPassphrase" fn generator_passphrase(options: PassphraseOptions = "PassphraseOptions") -> "Promise<string>"
        |c| c.generator().passphrase(options);
    /// `generator().username(options)`.
    "generatorUsername" fn generator_username(options: UsernameOptions = "UsernameOptions") -> "Promise<string>"
        |c| c.generator().username(options);
    /// `generator().history()`.
    "generatorHistory" fn generator_history() -> "Promise<GeneratedValue[]>"
        |c| c.generator().history();

    /// `diagnostics().check_server(url)`.
    "diagnosticsCheckServer" fn diagnostics_check_server(url: String = "string") -> "Promise<DiagResult[]>"
        |c| c.diagnostics().check_server(&url);
    /// `health().report()`.
    "healthReport" fn health_report() -> "Promise<HealthReport>"
        |c| c.health().report();
    /// `conflicts().list()`.
    "conflictsList" fn conflicts_list() -> "Promise<ItemConflicts[]>"
        |c| c.conflicts().list();
    /// `conflicts().resolve(item, conflict, resolution)`.
    "conflictsResolve" fn conflicts_resolve(item: ItemId = "string", conflict: pr_client::ConflictId = "string", resolution: Resolution = "Resolution") -> "Promise<ItemView>"
        |c| c.conflicts().resolve(item, conflict, resolution);
    /// `templates().list()`.
    "templatesList" fn templates_list() -> "Promise<Template[]>"
        |c| c.templates().list();
    /// `settings().get()`.
    "settingsGet" fn settings_get() -> "Promise<Settings>"
        |c| c.settings().get();
    /// `settings().set(settings)`.
    "settingsSet" fn settings_set(settings: Settings = "Settings") -> "Promise<Settings>"
        |c| c.settings().set(settings);
}

/// Parses `scheme://host[:port]` into an `Origin` (for the content script
/// and the example page).
#[wasm_bindgen(js_name = parseOrigin, unchecked_return_type = "Origin")]
pub fn parse_origin(text: &str) -> Result<JsValue, JsValue> {
    let origin = Origin::parse(text).map_err(|e| error_to_js(&e))?;
    to_js(&origin)
}

/// The registrable domain of a host (Public Suffix List with private
/// entries, `pr-match`, C-08); `undefined` for IP addresses, `localhost`
/// and bare public suffixes.
#[wasm_bindgen(js_name = registrableDomain)]
#[must_use]
pub fn registrable_domain(host: &str) -> Option<String> {
    pr_match::normalize_host(host)
        .as_deref()
        .and_then(pr_match::registrable_domain)
}

/// Classifies a form field for the content script (`pr-match` form rules,
/// C-08/E-05): `inputType` and `autocomplete` attributes and the joined
/// name, id, label and placeholder words. Returns the class name in
/// kebab case (`username`, `current-password`, `new-password`,
/// `one-time-code`, `card-number`, `card-cvv`, `card-expiry`, `card-name`,
/// `email`, `other`).
#[wasm_bindgen(js_name = classifyField)]
#[must_use]
pub fn classify_field(input_type: &str, autocomplete: &str, words: &str) -> String {
    use pr_match::form::{FieldClass, FieldHints, classify_field};
    let class = classify_field(&FieldHints {
        input_type: &input_type.to_ascii_lowercase(),
        autocomplete,
        words,
    });
    match class {
        FieldClass::Username => "username",
        FieldClass::CurrentPassword => "current-password",
        FieldClass::NewPassword => "new-password",
        FieldClass::OneTimeCode => "one-time-code",
        FieldClass::CardNumber => "card-number",
        FieldClass::CardCvv => "card-cvv",
        FieldClass::CardExpiry => "card-expiry",
        FieldClass::CardName => "card-name",
        FieldClass::Email => "email",
        FieldClass::Other => "other",
    }
    .to_owned()
}
