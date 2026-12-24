// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Closed schemas of the API bodies, transcribed from `spec/cddl/` (ADR 0501).
//!
//! The mock checks every request body against these before it looks at the
//! content; the contract tests check every response body. `pr-format`
//! (C-02) replaces this module with generated or hand-written typed codecs.

use crate::cbor::Value;

/// A schema type.
#[derive(Clone, Debug)]
pub enum Ty {
    /// Any value.
    Any,
    /// Unsigned integer in `min..=max`.
    Uint(u64, u64),
    /// Byte string with a length in `min..=max`.
    Bytes(usize, usize),
    /// Byte string with a length in `min..=max` where `max` is a protocol
    /// maximum that api.md §1.7 answers with `TooLarge` (`sealed_body`).
    LimitBytes(usize, usize),
    /// Text with a byte length in `min..=max`.
    Text(usize, usize),
    /// A device name: 1 to 64 bytes, rule `device-name-text`.
    DeviceName,
    /// `false` or `true`.
    Bool,
    /// `null`.
    Null,
    /// One of these texts.
    TextIn(&'static [&'static str]),
    /// First matching alternative.
    Or(Vec<Ty>),
    /// Array of one element type. `limit` marks arrays whose maximum is an
    /// advertised server limit: exceeding it is `TooLarge`, not `BadRequest`.
    List {
        /// Element type.
        of: Box<Ty>,
        /// Minimum length.
        min: usize,
        /// Maximum length.
        max: usize,
        /// Exceeding `max` is a limit violation.
        limit: bool,
    },
    /// Fixed-length array with one type per position.
    Tuple(Vec<Ty>),
    /// Map with integer keys; `(key, type, required)`. Closed.
    Map(Vec<(u64, Ty, bool)>),
    /// Map keyed by 16-byte ids.
    IdMap(Box<Ty>),
    /// Tag 24 around an item of this type.
    Embedded(Box<Ty>),
}

/// Why a value does not match a schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaError {
    /// A limit was exceeded (`TooLarge`) rather than the shape being wrong.
    pub too_large: bool,
    /// Where, as a path of keys and indices.
    pub path: String,
    /// What.
    pub message: String,
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at {}",
            self.message,
            if self.path.is_empty() {
                "/"
            } else {
                &self.path
            }
        )
    }
}

fn err(path: &str, message: impl Into<String>) -> SchemaError {
    SchemaError {
        too_large: false,
        path: path.to_owned(),
        message: message.into(),
    }
}

/// Checks `v` against `ty`.
pub fn check(ty: &Ty, v: &Value) -> Result<(), SchemaError> {
    check_at(ty, v, "")
}

fn check_at(ty: &Ty, v: &Value, path: &str) -> Result<(), SchemaError> {
    match ty {
        Ty::Any => Ok(()),
        Ty::Uint(lo, hi) => match v {
            Value::Uint(n) if n >= lo && n <= hi => Ok(()),
            Value::Uint(n) => Err(err(path, format!("integer {n} outside {lo}..{hi}"))),
            _ => Err(err(path, "expected an unsigned integer")),
        },
        Ty::Bytes(lo, hi) => match v {
            Value::Bytes(b) if b.len() >= *lo && b.len() <= *hi => Ok(()),
            Value::Bytes(b) => Err(err(
                path,
                format!("byte string of length {} outside {lo}..{hi}", b.len()),
            )),
            _ => Err(err(path, "expected a byte string")),
        },
        Ty::LimitBytes(lo, hi) => match v {
            Value::Bytes(b) if b.len() > *hi => {
                let mut e = err(
                    path,
                    format!("byte string of length {} above the maximum {hi}", b.len()),
                );
                e.too_large = true;
                Err(e)
            }
            _ => check_at(&Ty::Bytes(*lo, *hi), v, path),
        },
        Ty::Text(lo, hi) => match v {
            Value::Text(t) if t.len() >= *lo && t.len() <= *hi => Ok(()),
            Value::Text(_) => Err(err(path, format!("text length outside {lo}..{hi}"))),
            _ => Err(err(path, "expected text")),
        },
        Ty::Bool => match v {
            Value::Bool(_) => Ok(()),
            _ => Err(err(path, "expected a boolean")),
        },
        Ty::Null => match v {
            Value::Null => Ok(()),
            _ => Err(err(path, "expected null")),
        },
        // Rule `device-name-text` (protocol.md §5.2, SCR-10).
        Ty::DeviceName => match v {
            Value::Text(t) if !(1..=64).contains(&t.len()) => {
                Err(err(path, "text length outside 1..64"))
            }
            Value::Text(t) if t.chars().any(refused_in_device_name) => Err(err(
                path,
                "control or bidirectional character in a device name",
            )),
            Value::Text(_) => Ok(()),
            _ => Err(err(path, "expected text")),
        },
        Ty::TextIn(options) => match v {
            Value::Text(t) if options.contains(&t.as_str()) => Ok(()),
            _ => Err(err(path, format!("expected one of {options:?}"))),
        },
        Ty::Or(alts) => {
            let mut first = None;
            for a in alts {
                match check_at(a, v, path) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        first.get_or_insert(e);
                    }
                }
            }
            Err(first.unwrap_or_else(|| err(path, "no alternative")))
        }
        Ty::List {
            of,
            min,
            max,
            limit,
        } => {
            let items = v.as_array().ok_or_else(|| err(path, "expected an array"))?;
            if items.len() > *max {
                let mut e = err(
                    path,
                    format!("{} elements, at most {max} allowed", items.len()),
                );
                e.too_large = *limit;
                return Err(e);
            }
            if items.len() < *min {
                return Err(err(
                    path,
                    format!("{} elements, at least {min} required", items.len()),
                ));
            }
            for (i, item) in items.iter().enumerate() {
                check_at(of, item, &format!("{path}/{i}"))?;
            }
            Ok(())
        }
        Ty::Tuple(types) => {
            let items = v.as_array().ok_or_else(|| err(path, "expected an array"))?;
            if items.len() != types.len() {
                return Err(err(
                    path,
                    format!("{} elements, expected {}", items.len(), types.len()),
                ));
            }
            for (i, (t, item)) in types.iter().zip(items).enumerate() {
                check_at(t, item, &format!("{path}/{i}"))?;
            }
            Ok(())
        }
        Ty::Map(fields) => {
            let Value::Map(entries) = v else {
                return Err(err(path, "expected a map"));
            };
            for (k, _) in entries {
                let known = k
                    .as_uint()
                    .is_some_and(|k| fields.iter().any(|(fk, _, _)| *fk == k));
                if !known {
                    return Err(err(path, "unknown key (closed schema)"));
                }
            }
            for (key, t, required) in fields {
                match v.get(*key) {
                    Some(val) => check_at(t, val, &format!("{path}/{key}"))?,
                    None if *required => {
                        return Err(err(path, format!("required key {key} is missing")));
                    }
                    None => {}
                }
            }
            Ok(())
        }
        Ty::IdMap(of) => {
            let Value::Map(entries) = v else {
                return Err(err(path, "expected a map"));
            };
            for (k, val) in entries {
                if !matches!(k, Value::Bytes(b) if b.len() == 16) {
                    return Err(err(path, "expected 16-byte id keys"));
                }
                check_at(of, val, &format!("{path}/id"))?;
            }
            Ok(())
        }
        Ty::Embedded(inner) => match v {
            Value::Embedded { inner: iv, .. } => check_at(inner, iv, &format!("{path}/~")),
            _ => Err(err(path, "expected embedded CBOR (tag 24)")),
        },
    }
}

// ----------------------------------------------------------------- helpers --

const U32: u64 = u32::MAX as u64;

fn uint() -> Ty {
    Ty::Uint(0, u64::MAX)
}
fn u32t() -> Ty {
    Ty::Uint(0, U32)
}
fn lit_uint(n: u64) -> Ty {
    Ty::Uint(n, n)
}
fn bstr(n: usize) -> Ty {
    Ty::Bytes(n, n)
}
fn id16() -> Ty {
    bstr(16)
}
fn hash32() -> Ty {
    bstr(32)
}
fn key32() -> Ty {
    bstr(32)
}
fn sig_pub() -> Ty {
    bstr(2689)
}
fn kem_pub() -> Ty {
    bstr(1665)
}
fn kem_ct() -> Ty {
    bstr(1665)
}
/// The `signature` length range of 00-common.cddl.
pub fn signature() -> Ty {
    Ty::Bytes(4635, 4730)
}
fn lit(s: &'static str) -> Ty {
    Ty::TextIn(match s {
        "chain" => &["chain"],
        "commit" => &["commit"],
        "record" => &["record"],
        "pw-envelope" => &["pw-envelope"],
        "key-envelope" => &["key-envelope"],
        "recovery-envelope" => &["recovery-envelope"],
        "argon2id-v13" => &["argon2id-v13"],
        "genesis" => &["genesis"],
        "device_add" => &["device_add"],
        "device_add_recovery" => &["device_add_recovery"],
        "device_revoke" => &["device_revoke"],
        "device_rename" => &["device_rename"],
        "pw_envelope_hash" => &["pw_envelope_hash"],
        "security_state" => &["security_state"],
        "identity_rotate" => &["identity_rotate"],
        "recovery_set" => &["recovery_set"],
        "recovery_revoke" => &["recovery_revoke"],
        "rotation_begin" => &["rotation_begin"],
        "rotation_end" => &["rotation_end"],
        _ => &[],
    })
}
fn nullable(t: Ty) -> Ty {
    Ty::Or(vec![t, Ty::Null])
}
fn list(of: Ty, min: usize, max: usize) -> Ty {
    Ty::List {
        of: Box::new(of),
        min,
        max,
        limit: false,
    }
}
fn limit_list(of: Ty, min: usize, max: usize) -> Ty {
    Ty::List {
        of: Box::new(of),
        min,
        max,
        limit: true,
    }
}
fn tuple(t: Vec<Ty>) -> Ty {
    Ty::Tuple(t)
}
fn map(fields: Vec<(u64, Ty)>) -> Ty {
    Ty::Map(fields.into_iter().map(|(k, t)| (k, t, true)).collect())
}
fn map_opt(fields: Vec<(u64, Ty, bool)>) -> Ty {
    Ty::Map(fields)
}
fn device_name() -> Ty {
    Ty::DeviceName
}
/// The characters rule `device-name-text` refuses.
fn refused_in_device_name(c: char) -> bool {
    matches!(c,
        '\0'..='\x1f' | '\x7f'..='\u{9f}' | '\u{61c}' | '\u{200e}' | '\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}
fn platform_name() -> Ty {
    Ty::Text(1, 32)
}
fn chain_seq_any() -> Ty {
    Ty::Uint(0, 9999)
}

// ---------------------------------------------------------- common types --

/// `AeadSealed`.
pub fn aead_sealed() -> Ty {
    tuple(vec![hash32(), bstr(24), Ty::Bytes(16, 278_544)])
}
/// `sealed-pairing-payload`: the sealed `PairingPayload` of a hand-over
/// (ct 173 … 62 641, SCR-08 / SCR-07 item 4).
fn sealed_pairing_payload() -> Ty {
    tuple(vec![hash32(), bstr(24), Ty::Bytes(173, 62_641)])
}
fn sealed_key() -> Ty {
    tuple(vec![hash32(), bstr(24), bstr(48)])
}
/// `sealed-body`: the ciphertext above the protocol maximum of 278 544
/// bytes is `TooLarge`; the configured key 1 bounds the plaintext, which
/// only clients can check (api.md §1.7, SCR-03).
fn sealed_body() -> Ty {
    tuple(vec![hash32(), bstr(24), Ty::LimitBytes(528, 278_544)])
}
/// `SealedTo`.
pub fn sealed_to() -> Ty {
    tuple(vec![kem_ct(), Ty::Bytes(16, 65_536)])
}
/// `sealed-rekey-grant`: a sealed `RekeyGrant` (100 … 104 bytes of
/// plaintext, so 116 … 120 of ciphertext; protocol.md §2.4, SCR-07 item 3).
/// A per-use bound, not a `ServerLimits` one: outside it is `BadRequest`.
fn sealed_rekey_grant() -> Ty {
    tuple(vec![kem_ct(), Ty::Bytes(116, 120)])
}
fn device_grant() -> Ty {
    map(vec![(1, id16()), (2, sealed_rekey_grant())])
}
fn vault_head() -> Ty {
    tuple(vec![uint(), hash32()])
}
fn chain_head() -> Ty {
    tuple(vec![chain_seq_any(), hash32()])
}
fn vault_heads() -> Ty {
    Ty::IdMap(Box::new(vault_head()))
}

// --------------------------------------------------------------- account --

fn kdf_params() -> Ty {
    tuple(vec![
        lit("argon2id-v13"),
        Ty::Uint(65_536, 262_144),
        Ty::Uint(3, 16),
        lit_uint(1),
    ])
}
/// `PwEnvelope`.
pub fn pw_envelope() -> Ty {
    tuple(vec![
        lit_uint(0),
        lit("pw-envelope"),
        id16(),
        kdf_params(),
        bstr(32),
        uint(),
        Ty::Uint(1, u64::MAX),
        sealed_key(),
    ])
}
/// `KeyEnvelope`.
pub fn key_envelope() -> Ty {
    tuple(vec![
        lit_uint(0),
        lit("key-envelope"),
        id16(),
        u32t(),
        tuple(vec![hash32(), bstr(24), Ty::Bytes(183, 170_151)]),
    ])
}
/// `RecoveryEnvelope`.
pub fn recovery_envelope() -> Ty {
    tuple(vec![
        lit_uint(0),
        lit("recovery-envelope"),
        id16(),
        uint(),
        sealed_key(),
    ])
}
fn device_cert() -> Ty {
    map(vec![
        (1, id16()),
        (2, sig_pub()),
        (3, kem_pub()),
        (4, device_name()),
        (5, platform_name()),
    ])
}

fn entry(typ: &'static str, payload: Ty, seq: Ty, signer: Ty) -> Ty {
    tuple(vec![
        lit_uint(0),
        lit("chain"),
        id16(),
        seq,
        hash32(),
        lit(typ),
        payload,
        uint(),
        signer,
    ])
}
fn seq_pos() -> Ty {
    Ty::Uint(1, 9999)
}

fn chain_genesis() -> Ty {
    let payload = map(vec![
        (1, sig_pub()),
        (2, kem_pub()),
        (3, device_cert()),
        (4, hash32()),
        (5, hash32()),
        (6, id16()),
        (7, id16()),
        (8, hash32()),
    ]);
    entry("genesis", payload, lit_uint(0), id16())
}
fn chain_identity_rotate() -> Ty {
    let payload = map(vec![
        (1, sig_pub()),
        (2, kem_pub()),
        (3, hash32()),
        (4, hash32()),
        (5, u32t()),
        (6, hash32()),
    ]);
    entry("identity_rotate", payload, seq_pos(), id16())
}
fn single_signed_entry() -> Ty {
    Ty::Or(vec![
        entry("device_add", device_cert(), seq_pos(), id16()),
        entry("device_add_recovery", device_cert(), seq_pos(), Ty::Null),
        entry(
            "device_revoke",
            map(vec![(1, id16()), (2, vault_heads())]),
            seq_pos(),
            id16(),
        ),
        entry(
            "pw_envelope_hash",
            map(vec![(1, hash32())]),
            seq_pos(),
            id16(),
        ),
        entry(
            "security_state",
            map(vec![(1, Ty::Uint(0, 255)), (2, uint())]),
            seq_pos(),
            id16(),
        ),
        entry("recovery_set", map(vec![(1, hash32())]), seq_pos(), id16()),
        entry("recovery_revoke", map(vec![]), seq_pos(), id16()),
        entry(
            "rotation_begin",
            map(vec![
                (1, u32t()),
                (2, list(id16(), 1, 64)),
                (3, vault_heads()),
            ]),
            seq_pos(),
            id16(),
        ),
        entry("rotation_end", map(vec![(1, u32t())]), seq_pos(), id16()),
        // SCR-10
        entry(
            "device_rename",
            map(vec![(1, id16()), (2, device_name())]),
            seq_pos(),
            id16(),
        ),
    ])
}

/// `SignedChainEntry`.
pub fn signed_chain_entry() -> Ty {
    Ty::Or(vec![
        tuple(vec![
            Ty::Embedded(Box::new(chain_genesis())),
            list(signature(), 2, 2),
        ]),
        tuple(vec![
            Ty::Embedded(Box::new(chain_identity_rotate())),
            list(signature(), 3, 3),
        ]),
        tuple(vec![
            Ty::Embedded(Box::new(single_signed_entry())),
            list(signature(), 1, 1),
        ]),
    ])
}

// ----------------------------------------------------------------- vault --

/// `Record`.
pub fn record() -> Ty {
    tuple(vec![
        lit_uint(0),
        lit("record"),
        id16(),
        id16(),
        Ty::Uint(1, u64::MAX),
        nullable(Ty::Uint(1, u64::MAX)),
        Ty::Uint(0, 1),
        u32t(),
        sealed_key(),
        sealed_body(),
    ])
}
fn commit() -> Ty {
    tuple(vec![
        lit_uint(0),
        lit("commit"),
        id16(),
        uint(),
        hash32(),
        u32t(),
        id16(),
        id16(),
        chain_seq_any(),
        limit_list(tuple(vec![id16(), Ty::Uint(1, u64::MAX), hash32()]), 0, 500),
        limit_list(id16(), 0, 500),
        hash32(),
        uint(),
    ])
}
/// `SignedCommit`.
pub fn signed_commit() -> Ty {
    tuple(vec![Ty::Embedded(Box::new(commit())), signature()])
}
fn records() -> Ty {
    limit_list(record(), 0, 500)
}

// ------------------------------------------------------------------- api --

fn vault_genesis() -> Ty {
    map(vec![(1, signed_commit()), (2, records())])
}
fn pairing_hello() -> Ty {
    map(vec![
        (1, id16()),
        (2, sig_pub()),
        (3, kem_pub()),
        (4, device_name()),
        (5, platform_name()),
        (6, bstr(64)),
    ])
}
fn pairing_handover() -> Ty {
    map(vec![
        (1, id16()),
        (2, kem_ct()),
        (3, sealed_pairing_payload()),
    ])
}
fn pairing_confirm() -> Ty {
    map(vec![(1, Ty::Bool), (2, bstr(64))])
}
fn server_limits() -> Ty {
    map((1..=8).map(|k| (k, uint())).collect())
}
fn stored_grant() -> Ty {
    map(vec![(1, u32t()), (2, sealed_rekey_grant())])
}
fn restore_phase() -> Ty {
    map_opt(vec![(1, list(id16(), 0, 64), true), (2, uint(), false)])
}
fn vault_info() -> Ty {
    map(vec![
        (1, id16()),
        (2, Ty::TextIn(&["account", "personal", "shared"])),
        (3, vault_head()),
        (4, u32t()),
    ])
}
fn device_info() -> Ty {
    map(vec![
        (1, id16()),
        (2, device_name()),
        (3, platform_name()),
        (4, nullable(uint())),
        (5, Ty::Bool),
    ])
}
fn audit_event() -> Ty {
    map(vec![
        (1, uint()),
        (2, nullable(id16())),
        (3, Ty::Text(1, 64)),
        (4, nullable(Ty::Text(0, 64))),
        (5, uint()),
    ])
}

/// The schema of an API structure by its CDDL rule name.
pub fn by_name(name: &str) -> Option<Ty> {
    Some(match name {
        "EmptyBody" => map(vec![]),
        "ErrorBody" => map(vec![(1, Ty::Text(1, 64)), (2, nullable(Ty::Text(0, 1024)))]),
        "ServerLimits" => server_limits(),
        "ServerInfoResponse" => map(vec![
            (1, hash32()),
            (2, sig_pub()),
            (3, Ty::Text(1, 32)),
            (4, Ty::Text(1, 32)),
            (5, list(Ty::Text(1, 32), 0, 32)),
            (6, server_limits()),
        ]),
        "HealthResponse" => map(vec![
            (1, Ty::TextIn(&["ok", "degraded"])),
            (2, Ty::TextIn(&["primary", "standby"])),
        ]),
        "VaultGenesis" => vault_genesis(),
        "CreateAccountRequest" => map(vec![
            (1, bstr(32)),
            (2, signed_chain_entry()),
            (3, pw_envelope()),
            (4, key_envelope()),
            (5, key32()),
            (6, vault_genesis()),
            (7, vault_genesis()),
        ]),
        "CreateAccountResponse" => map(vec![(1, id16())]),
        "PairingCreateRequest" => map(vec![(1, id16())]),
        "PairingHello" => pairing_hello(),
        "PairingHandover" => pairing_handover(),
        "PairingConfirm" => pairing_confirm(),
        "PairingStatusResponse" => map_opt(vec![
            (1, nullable(pairing_hello()), true),
            (2, nullable(pairing_handover()), true),
            // Absent until the new device has decided (SCR-08); never null.
            (3, pairing_confirm(), false),
        ]),
        "BootstrapResponse" => map(vec![
            // Empty only if `after` >= head_seq (SCR-03).
            (1, list(signed_chain_entry(), 0, 500)),
            (2, pw_envelope()),
            (3, key_envelope()),
            (4, chain_seq_any()),
            (5, nullable(recovery_envelope())),
        ]),
        "AuthChallengeRequest" => map(vec![(1, id16())]),
        "AuthChallengeResponse" => map(vec![(1, bstr(32))]),
        "AuthDeviceRequest" => map(vec![(1, id16()), (2, bstr(32)), (3, signature())]),
        "AuthDeviceResponse" => map(vec![(1, bstr(32)), (2, uint())]),
        "AuthEmergencyKitRequest" => map(vec![(1, id16()), (2, key32())]),
        "AuthIdentityChallengeRequest" => map(vec![(1, id16())]),
        "AuthIdentityRequest" => map(vec![
            (1, id16()),
            (2, bstr(32)),
            (3, signature()),
            (4, key32()),
        ]),
        "AuthEmergencyKitResponse" => map(vec![(1, bstr(32)), (2, uint())]),
        "Quota" => map(vec![(1, uint()), (2, uint())]),
        "VaultInfo" => vault_info(),
        "AccountResponse" => map(vec![
            (1, id16()),
            (2, chain_head()),
            (3, list(vault_info(), 0, 1024)),
            (4, map(vec![(1, uint()), (2, uint())])),
        ]),
        "ChainListResponse" => map(vec![
            (1, list(signed_chain_entry(), 0, 500)),
            (2, chain_head()),
        ]),
        "ChainAppendRequest" => map(vec![(1, signed_chain_entry())]),
        "RestoreUploadRequest" => map_opt(vec![
            (1, limit_list(signed_chain_entry(), 1, 500), true),
            (2, pw_envelope(), false),
            (3, key_envelope(), false),
            (4, recovery_envelope(), false),
        ]),
        "VerifierUpdateRequest" => map_opt(vec![
            (1, key32(), false),
            (2, key32(), false),
            (3, hash32(), false),
            (4, hash32(), false),
        ]),
        "ReconcileRequest" => map_opt(vec![
            (1, chain_head(), true),
            (2, vault_heads(), true),
            (3, list(id16(), 0, 64), false),
        ]),
        "ReconcileResponse" => map_opt(vec![
            (1, Ty::Bool, true),
            (2, Ty::Bool, true),
            (3, Ty::Bool, true),
            (4, restore_phase(), false),
        ]),
        "RestorePhase" => restore_phase(),
        "ChainAppendResponse" => map(vec![(1, chain_seq_any())]),
        "EnvelopeUpdateRequest" => map(vec![
            (1, pw_envelope()),
            (2, key32()),
            (3, signed_chain_entry()),
        ]),
        "RecoveryUpdateRequest" => map(vec![
            (1, recovery_envelope()),
            (2, signed_chain_entry()),
            (3, key32()),
        ]),
        "DeviceGrant" => device_grant(),
        "RekeyRequest" => map(vec![
            (1, signed_chain_entry()),
            (2, signed_chain_entry()),
            (3, pw_envelope()),
            (4, key_envelope()),
            (5, key32()),
            (6, list(device_grant(), 0, 63)),
        ]),
        "StoredGrant" => stored_grant(),
        "GrantsResponse" => map(vec![(1, nullable(stored_grant()))]),
        "DeviceInfo" => device_info(),
        "DevicesResponse" => map(vec![(1, list(device_info(), 0, 1024))]),
        "CreateVaultRequest" => map(vec![
            (1, Ty::TextIn(&["personal", "shared"])),
            (2, signed_commit()),
            (3, records()),
        ]),
        "CommitsResponse" => map(vec![
            (1, list(signed_commit(), 0, 500)),
            (2, records()),
            (3, vault_head()),
        ]),
        "SnapshotResponse" => map(vec![
            (1, signed_commit()),
            (2, records()),
            (3, nullable(id16())),
        ]),
        "CommitPushRequest" => map(vec![(1, signed_commit()), (2, records())]),
        "CommitPushResponse" => map(vec![(1, vault_head())]),
        "RecordResponse" => map(vec![(1, record())]),
        "BlobCreateRequest" => map(vec![
            (1, id16()),
            (2, id16()),
            (3, Ty::Uint(584, 104_989_256)),
        ]),
        "BlobCreateResponse" => map(vec![(1, uint())]),
        "BlobCompleteRequest" => map(vec![(1, bstr(64))]),
        "VaultEvent" => map(vec![(1, id16()), (2, uint())]),
        "ChainEvent" => map(vec![(1, chain_seq_any())]),
        "AuditEvent" => audit_event(),
        "AuditResponse" => map(vec![(1, list(audit_event(), 0, 500))]),
        "SignedChainEntry" => signed_chain_entry(),
        "SignedCommit" => signed_commit(),
        "Record" => record(),
        "PwEnvelope" => pw_envelope(),
        "KeyEnvelope" => key_envelope(),
        "RecoveryEnvelope" => recovery_envelope(),
        "SealedTo" => sealed_to(),
        _ => return None,
    })
}
