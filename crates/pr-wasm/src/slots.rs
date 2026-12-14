// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0
//! The browser `Platform` (H-1b): secure slots in `storage.local` through
//! three JS callbacks (docs/08 §10 table: ASK without platform protection,
//! SCR-06 no. 7), randomness from `crypto.getRandomValues` via pr-crypto.

use js_sys::{Function, Promise, Reflect, Uint8Array};
use pr_client::platform::{Argon2Hint, Platform, PlatformError};
use pr_client::{BoxFuture, SecretBytes};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

/// Secure slots backed by `{ get, put, delete }` JS functions, and the
/// password KDF backed by an optional `kdf(password, salt, mKib, t)` JS
/// function that runs Argon2id in a fresh, discarded instance (ADR
/// 0304/0544) and resolves to the 32-byte output.
pub(crate) struct JsSlots {
    obj: JsValue,
    get: Function,
    put: Function,
    delete: Function,
    kdf: Option<Function>,
}

fn other(detail: &str) -> PlatformError {
    PlatformError::Other {
        detail: detail.to_owned(),
    }
}

impl JsSlots {
    pub(crate) fn new(obj: JsValue) -> Result<Self, JsValue> {
        let f = |name: &str| -> Result<Function, JsValue> {
            Reflect::get(&obj, &JsValue::from_str(name))?
                .dyn_into::<Function>()
                .map_err(|_| JsValue::from_str(&format!("slots.{name} is not a function")))
        };
        let kdf = Reflect::get(&obj, &JsValue::from_str("kdf"))?;
        let kdf = if kdf.is_undefined() || kdf.is_null() {
            None
        } else {
            Some(
                kdf.dyn_into::<Function>()
                    .map_err(|_| JsValue::from_str("slots.kdf is not a function"))?,
            )
        };
        Ok(Self {
            get: f("get")?,
            put: f("put")?,
            delete: f("delete")?,
            kdf,
            obj,
        })
    }

    async fn call(&self, f: &Function, args: &[JsValue]) -> Result<JsValue, PlatformError> {
        let arr = js_sys::Array::new();
        for a in args {
            arr.push(a);
        }
        let p = f
            .apply(&self.obj, &arr)
            .map_err(|_| other("slot call threw"))?
            .dyn_into::<Promise>()
            .map_err(|_| other("slot call returned no promise"))?;
        JsFuture::from(p)
            .await
            .map_err(|_| other("slot call rejected"))
    }
}

impl Platform for JsSlots {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        pr_crypto::random_bytes(buf).map_err(|_| PlatformError::Unavailable)
    }

    fn now(&self) -> u64 {
        (js_sys::Date::now() / 1000.0) as u64
    }

    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        let name = JsValue::from_str(name);
        Box::pin(async move {
            let v = self.call(&self.get, &[name]).await?;
            if v.is_null() || v.is_undefined() {
                return Ok(None);
            }
            let arr = v
                .dyn_into::<Uint8Array>()
                .map_err(|_| other("slot value is not a Uint8Array"))?;
            let bytes = arr.to_vec();
            arr.fill(0, 0, arr.length());
            Ok(Some(SecretBytes::from(bytes)))
        })
    }

    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        let name = JsValue::from_str(name);
        let arr = Uint8Array::from(value.expose());
        drop(value);
        Box::pin(async move {
            self.call(&self.put, &[name, arr.into()]).await?;
            Ok(())
        })
    }

    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        let name = JsValue::from_str(name);
        Box::pin(async move {
            self.call(&self.delete, &[name]).await?;
            Ok(())
        })
    }

    fn password_kdf(
        &self,
        password: SecretBytes,
        salt: [u8; 32],
        m_kib: u32,
        t: u32,
    ) -> Option<BoxFuture<'_, Result<SecretBytes, PlatformError>>> {
        let f = self.kdf.as_ref()?;
        // The host wipes this copy after writing it into the KDF instance.
        let pw = Uint8Array::from(password.expose());
        drop(password);
        let salt = Uint8Array::from(&salt[..]);
        Some(Box::pin(async move {
            let res = self
                .call(f, &[pw.clone().into(), salt.into(), m_kib.into(), t.into()])
                .await;
            // Wipe our view whatever happened (the host should have already).
            pw.fill(0, 0, pw.length());
            let v = res?;
            let arr = v
                .dyn_into::<Uint8Array>()
                .map_err(|_| other("kdf result is not a Uint8Array"))?;
            let bytes = arr.to_vec();
            arr.fill(0, 0, arr.length());
            if bytes.len() != 32 {
                return Err(other("kdf result is not 32 bytes"));
            }
            Ok(SecretBytes::from(bytes))
        }))
    }

    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: true,
        }
    }
}
