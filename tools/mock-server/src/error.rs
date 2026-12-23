// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! API error codes of `spec/errors.md` §1 and their HTTP status.

use crate::cbor::{Value, encode};

/// Every API error code of `spec/errors.md`, with its HTTP status.
pub const CODES: &[(&str, u16)] = &[
    ("BadRequest", 400),
    ("Unauthorized", 401),
    ("Forbidden", 403),
    ("NotFound", 404),
    ("HeadMoved", 409),
    ("ChainConflict", 409),
    ("HeadsStale", 409),
    ("AlreadySet", 409),
    ("InviteUsed", 409),
    ("Expired", 410),
    ("SnapshotRequired", 410),
    ("Gone", 410),
    ("TooLarge", 413),
    ("HashMismatch", 422),
    ("RangeNotSatisfiable", 416),
    ("StateRootMismatch", 422),
    ("BadSignature", 422),
    ("InviteInvalid", 403),
    ("BadCredentials", 403),
    ("ChallengeExpired", 401),
    ("UnknownDevice", 403),
    ("DeviceRevoked", 403),
    ("QuotaExceeded", 507),
    ("RateLimited", 429),
    ("Unavailable", 503),
    ("Restoring", 503),
    ("Internal", 500),
];

/// HTTP status of an error code; unknown codes map to 500.
pub fn status_of(code: &str) -> u16 {
    CODES
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, s)| *s)
        .unwrap_or(500)
}

/// An API error: code plus optional English detail (never secret).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    /// Code from `spec/errors.md`.
    pub code: &'static str,
    /// Human-readable hint.
    pub detail: Option<String>,
    /// `Retry-After` seconds, for `RateLimited` and `Unavailable`.
    pub retry_after: Option<u64>,
}

impl ApiError {
    /// Error with a detail text.
    pub fn new(code: &'static str, detail: impl Into<String>) -> ApiError {
        ApiError {
            code,
            detail: Some(detail.into()),
            retry_after: None,
        }
    }

    /// Error without detail.
    pub fn bare(code: &'static str) -> ApiError {
        ApiError {
            code,
            detail: None,
            retry_after: None,
        }
    }

    /// `BadRequest` with a detail.
    pub fn bad(detail: impl Into<String>) -> ApiError {
        ApiError::new("BadRequest", detail)
    }

    /// HTTP status.
    pub fn status(&self) -> u16 {
        status_of(self.code)
    }

    /// Encoded `ErrorBody`.
    pub fn body(&self) -> Vec<u8> {
        let detail = match &self.detail {
            Some(d) => Value::Text(d.chars().take(1024).collect()),
            None => Value::Null,
        };
        encode(&Value::map([(1, Value::text(self.code)), (2, detail)]))
    }
}

/// Looks a code up by name, for forced errors.
pub fn code_by_name(name: &str) -> Option<&'static str> {
    CODES.iter().find(|(c, _)| *c == name).map(|(c, _)| *c)
}

/// Result type of the domain operations.
pub type ApiResult<T> = Result<T, ApiError>;
