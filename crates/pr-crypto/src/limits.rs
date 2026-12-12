// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Plaintext bounds per sealed structure of suite 0 (SCR-07 items 3 and 4).
//!
//! [`crate::aead_seal`] / [`crate::aead_open`] accept plaintexts up to
//! [`crate::MAX_PLAINTEXT_LEN`] (64 MiB, needed by `LocalSealed`), and
//! [`crate::seal_to`] / [`crate::open_from`] up to
//! [`crate::MAX_SEAL_TO_PLAINTEXT_LEN`] (the CDDL cap of `SealedTo`). Each
//! structure that carries a sealed value has a much smaller bound in
//! `spec/cddl/`. A caller that opens a structure passes its bound to
//! [`crate::aead_open_bounded`] or [`crate::open_from_bounded`], so an
//! oversized ciphertext is refused before any key derivation, also when the
//! caller did not go through `pr-format`'s decoder.

/// A sealed 32-byte key (`sealed-key`: `wrapped_item_key`, every
/// `sealed_urk`): ct 48 bytes.
pub const SEALED_KEY: usize = 32;
/// `sealed_body`: `pad(enc(ItemBody))` ≤ 272 KiB (protocol §2.4): ct ≤ 278 544.
pub const SEALED_BODY: usize = 278_528;
/// `KeyEnvelope.sealed_identity`: `enc(IdentityKeys)`, 166 bytes: ct 182.
pub const IDENTITY_KEYS: usize = 166;
/// The generic CDDL `AeadSealed` (`ct` ≤ 278 544), e.g. the pairing payload.
pub const AEAD_SEALED: usize = 278_528;
/// One attachment chunk of `pad(file)` (protocol §6.8): 64 KiB, ct ≤ 65 552.
pub const ATTACHMENT_CHUNK: usize = 65_536;
/// `LocalSealed` (local index, device keys, rekey-pending): 64 MiB.
pub const LOCAL_SEALED: usize = 64 * 1024 * 1024;
/// `seal_to` of `enc(RekeyGrant)` (protocol §8.2): 100–104 bytes.
pub const REKEY_GRANT: usize = 104;
/// `seal_to` of a vault key `VK` (protocol §12): 32 bytes.
pub const VAULT_KEY: usize = 32;
