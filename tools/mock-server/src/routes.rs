// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The endpoint table of `spec/api.md` §3, used by the request pipeline for
//! the checks of §1.7 that come before a handler runs: path and method,
//! query presence, request body kind, and the rate-limit class of §1.6.

use http::Method;

/// How an endpoint authenticates (api.md §1.4) and so which rate limits of
/// §1.6 apply to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// No authentication: the per-source limit (30/min).
    Open,
    /// Unauthenticated `auth/*` and restore: only the per-(device or
    /// account, source) pair limit, keyed by a field of the body.
    Pair,
    /// Session token.
    Token,
    /// Session token or enroll token (`POST /v1/account/chain`).
    TokenOrEnroll,
}

impl Auth {
    /// `true` for Token and Enroll endpoints.
    pub fn is_token(self) -> bool {
        matches!(self, Auth::Token | Auth::TokenOrEnroll)
    }
}

/// The request body an endpoint takes (api.md §1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyKind {
    /// No body: zero bytes.
    None,
    /// `application/cbor`.
    Cbor,
    /// `application/octet-stream` (blob chunks).
    Octets,
}

impl BodyKind {
    /// The exact `Content-Type` a request with this body carries.
    pub fn media_type(self) -> Option<&'static str> {
        match self {
            BodyKind::None => None,
            BodyKind::Cbor => Some("application/cbor"),
            BodyKind::Octets => Some("application/octet-stream"),
        }
    }
}

/// One endpoint of api.md §3.
#[derive(Clone, Copy, Debug)]
pub struct Endpoint {
    /// HTTP method.
    pub method: &'static str,
    /// Path; `*` stands for one non-empty segment (an id or a number).
    pub pattern: &'static str,
    /// Authentication kind.
    pub auth: Auth,
    /// Query parameters it takes; empty: none, and any query is `BadRequest`.
    pub params: &'static [&'static str],
    /// Request body.
    pub body: BodyKind,
}

const fn ep(
    method: &'static str,
    pattern: &'static str,
    auth: Auth,
    params: &'static [&'static str],
    body: BodyKind,
) -> Endpoint {
    Endpoint {
        method,
        pattern,
        auth,
        params,
        body,
    }
}

use Auth::{Open, Pair, Token, TokenOrEnroll};
use BodyKind::{Cbor, None as NoBody, Octets};

/// Every endpoint of api.md §3.
pub const ENDPOINTS: &[Endpoint] = &[
    ep("GET", "/v1/server", Open, &[], NoBody),
    ep("GET", "/v1/health", Open, &[], NoBody),
    ep("POST", "/v1/accounts", Open, &[], Cbor),
    ep("POST", "/v1/pairing", Token, &[], Cbor),
    ep("PUT", "/v1/pairing/*/hello", Open, &[], Cbor),
    ep("PUT", "/v1/pairing/*/confirm", Open, &[], Cbor),
    ep("GET", "/v1/pairing/*", Open, &[], NoBody),
    ep("PUT", "/v1/pairing/*/payload", Token, &[], Cbor),
    ep(
        "GET",
        "/v1/account/bootstrap",
        Open,
        &["account_id", "after"],
        NoBody,
    ),
    ep("POST", "/v1/auth/challenge", Pair, &[], Cbor),
    ep("POST", "/v1/auth/device", Pair, &[], Cbor),
    ep("POST", "/v1/auth/emergency-kit", Pair, &[], Cbor),
    ep("POST", "/v1/auth/identity-challenge", Pair, &[], Cbor),
    ep("POST", "/v1/auth/identity", Pair, &[], Cbor),
    ep("POST", "/v1/auth/logout", Token, &[], NoBody),
    ep("GET", "/v1/account", Token, &[], NoBody),
    ep("GET", "/v1/account/chain", Token, &["after"], NoBody),
    ep("POST", "/v1/account/chain", TokenOrEnroll, &[], Cbor),
    ep("POST", "/v1/account/restore", Pair, &[], Cbor),
    ep("PUT", "/v1/account/verifiers", Token, &[], Cbor),
    ep("POST", "/v1/account/reconcile", Token, &[], Cbor),
    ep("PUT", "/v1/account/envelope", Token, &[], Cbor),
    ep("PUT", "/v1/account/rekey", Token, &[], Cbor),
    ep("PUT", "/v1/account/recovery", Token, &[], Cbor),
    ep("GET", "/v1/account/grants", Token, &[], NoBody),
    ep("GET", "/v1/devices", Token, &[], NoBody),
    ep("POST", "/v1/vaults", Token, &[], Cbor),
    ep(
        "GET",
        "/v1/vaults/*/commits",
        Token,
        &["after", "limit"],
        NoBody,
    ),
    ep("POST", "/v1/vaults/*/commits", TokenOrEnroll, &[], Cbor),
    ep("GET", "/v1/vaults/*/snapshot", Token, &["after"], NoBody),
    ep("GET", "/v1/vaults/*/records/*/*", Token, &[], NoBody),
    ep("POST", "/v1/blobs", Token, &[], Cbor),
    ep("PUT", "/v1/blobs/*/chunks/*", Token, &[], Octets),
    ep("POST", "/v1/blobs/*/complete", Token, &[], Cbor),
    ep("GET", "/v1/blobs/*", Token, &[], NoBody),
    ep("GET", "/v1/events", Token, &[], NoBody),
    ep("GET", "/v1/audit", Token, &["after"], NoBody),
];

/// What a method and path name.
#[derive(Clone, Copy, Debug)]
pub enum Route {
    /// An endpoint.
    Endpoint(&'static Endpoint),
    /// A known path with a method of `GET/POST/PUT/DELETE` it does not
    /// define: `400 BadRequest` (api.md §1.1, no `405`).
    WrongMethod,
    /// A path that names no endpoint: `404 NotFound`.
    Unknown,
}

fn matches(pattern: &str, path: &str) -> bool {
    let mut p = pattern.split('/');
    let mut s = path.split('/');
    loop {
        match (p.next(), s.next()) {
            (None, None) => return true,
            (Some("*"), Some(seg)) if !seg.is_empty() => {}
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

/// Classifies a request.
pub fn classify(method: &Method, path: &str) -> Route {
    let mut known_path = false;
    for e in ENDPOINTS {
        if matches(e.pattern, path) {
            if e.method == method.as_str() {
                return Route::Endpoint(e);
            }
            known_path = true;
        }
    }
    if known_path {
        Route::WrongMethod
    } else {
        Route::Unknown
    }
}

/// `true` for the methods a conforming client may send (api.md §1.7).
pub fn is_api_method(method: &Method) -> bool {
    matches!(method.as_str(), "GET" | "POST" | "PUT" | "DELETE")
}

#[cfg(test)]
mod tests {
    use super::{Auth, Route, classify};
    use http::Method;

    #[test]
    fn classifies_paths_methods_and_classes() {
        let id = "00112233445566778899aabbccddeeff";
        let r = classify(&Method::GET, &format!("/v1/vaults/{id}/records/{id}/3"));
        assert!(matches!(r, Route::Endpoint(e) if e.auth == Auth::Token));
        let r = classify(&Method::GET, &format!("/v1/blobs/{id}"));
        assert!(matches!(r, Route::Endpoint(e) if e.pattern == "/v1/blobs/*"));
        let r = classify(&Method::POST, "/v1/account/chain");
        assert!(matches!(r, Route::Endpoint(e) if e.auth == Auth::TokenOrEnroll));
        assert!(matches!(
            classify(&Method::DELETE, "/v1/health"),
            Route::WrongMethod
        ));
        assert!(matches!(
            classify(&Method::GET, "/v1/blobs//x"),
            Route::Unknown
        ));
        assert!(matches!(
            classify(&Method::GET, "/v1/blobs/"),
            Route::Unknown
        ));
        assert!(matches!(
            classify(&Method::GET, "/v2/server"),
            Route::Unknown
        ));
        assert!(matches!(
            classify(&Method::POST, "/v1/auth/device"),
            Route::Endpoint(e) if e.auth == Auth::Pair
        ));
    }
}
