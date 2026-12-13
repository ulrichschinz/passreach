// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Blobs: create, chunks, complete, download with ranges.

use http::Method;
use pr_mock_server::Config;
use pr_mock_server::cbor::Value;
use pr_mock_server::domain::Limits;
use pr_mock_server::util::sha512;

use crate::fixtures::{Account, Ids, b, hexs, u};
use crate::harness::{Cap, Client, Env};
use crate::require;
use crate::sample::{Sample, vb};

fn blob_bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

async fn upload(client: &Client, blob: &[u8; 16], vault: &[u8; 16], data: &[u8], chunk: usize) {
    let req = Value::map([(1, b(blob)), (2, b(vault)), (3, u(data.len() as u64))]);
    let v = client
        .post_v("/v1/blobs", &req)
        .await
        .ok("BlobCreateResponse");
    assert_eq!(v.get(1).and_then(Value::as_uint), Some(0));
    for (i, c) in data.chunks(chunk).enumerate() {
        client
            .put(&format!("/v1/blobs/{}/chunks/{i}", hexs(blob)), c)
            .await
            .ok_empty();
    }
    let done = Value::map([(1, b(&sha512(data)))]);
    client
        .post_v(&format!("/v1/blobs/{}/complete", hexs(blob)), &done)
        .await
        .ok_empty();
}

#[tokio::test]
async fn upload_resume_and_download() {
    let config = Config {
        limits: Limits {
            chunk: 1024,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let chunk = env.limit(6) as usize;
    let (acc, client) = Account::create(&env).await;
    let blob = Ids::new().id();
    let data = blob_bytes(2 * chunk + 100);
    let req = Value::map([
        (1, b(&blob)),
        (2, b(&acc.personal.id)),
        (3, u(data.len() as u64)),
    ]);
    client
        .post_v("/v1/blobs", &req)
        .await
        .ok("BlobCreateResponse");
    let path = format!("/v1/blobs/{}", hexs(&blob));
    client
        .put(&format!("{path}/chunks/0"), &data[..chunk])
        .await
        .ok_empty();
    // Not downloadable before completion.
    client.get(&path).await.err("NotFound");
    // Resume point after a restart of the upload.
    let v = client
        .post_v("/v1/blobs", &req)
        .await
        .ok("BlobCreateResponse");
    assert_eq!(v.get(1).and_then(Value::as_uint), Some(1));
    // Completing with chunks missing is refused.
    client
        .post_v(
            &format!("{path}/complete"),
            &Value::map([(1, b(&sha512(&data)))]),
        )
        .await
        .err("BadRequest");
    client
        .put(&format!("{path}/chunks/1"), &data[chunk..2 * chunk])
        .await
        .ok_empty();
    client
        .put(&format!("{path}/chunks/2"), &data[2 * chunk..])
        .await
        .ok_empty();
    client
        .post_v(
            &format!("{path}/complete"),
            &Value::map([(1, b(&sha512(b"other")))]),
        )
        .await
        .err("HashMismatch");
    // A mismatch discards the chunks: the resume point is 0 again.
    let v = client
        .post_v("/v1/blobs", &req)
        .await
        .ok("BlobCreateResponse");
    assert_eq!(v.get(1).and_then(Value::as_uint), Some(0));
    for (i, c) in data.chunks(chunk).enumerate() {
        client
            .put(&format!("{path}/chunks/{i}"), c)
            .await
            .ok_empty();
    }
    client
        .post_v(
            &format!("{path}/complete"),
            &Value::map([(1, b(&sha512(&data)))]),
        )
        .await
        .ok_empty();
    // Completed: the resume point is the chunk count; a repeat of
    // `complete` with the same hash is 200, with another HashMismatch, and
    // the blob stays.
    let v = client
        .post_v("/v1/blobs", &req)
        .await
        .ok("BlobCreateResponse");
    assert_eq!(v.get(1).and_then(Value::as_uint), Some(3));
    client
        .post_v(
            &format!("{path}/complete"),
            &Value::map([(1, b(&sha512(&data)))]),
        )
        .await
        .ok_empty();
    client
        .post_v(
            &format!("{path}/complete"),
            &Value::map([(1, b(&sha512(b"other")))]),
        )
        .await
        .err("HashMismatch");
    client
        .put(&format!("{path}/chunks/0"), &data[..chunk])
        .await
        .err("AlreadySet");
    // Download: unsigned (api.md §1.3 exemption), whole and ranges.
    let r = client.get(&path).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, data);
    assert!(r.unsigned, "GET /v1/blobs/{{id}} is not signed");
    assert_eq!(
        r.headers.get("accept-ranges").and_then(|v| v.to_str().ok()),
        Some("bytes"),
        "the download announces range support"
    );
    assert_eq!(
        r.headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    let range = |h: &str| vec![("range", h.to_owned())];
    let r = client
        .send(Method::GET, &path, None, &range("bytes=10-19"))
        .await
        .unwrap();
    assert_eq!(r.status, 206);
    assert_eq!(r.body, &data[10..20]);
    assert!(r.unsigned, "a partial download is not signed either");
    assert_eq!(
        r.headers.get("accept-ranges").and_then(|v| v.to_str().ok()),
        Some("bytes")
    );
    let total = data.len();
    assert_eq!(
        r.headers.get("content-range").and_then(|v| v.to_str().ok()),
        Some(format!("bytes 10-19/{total}").as_str())
    );
    let r = client
        .send(
            Method::GET,
            &path,
            None,
            &range(&format!("bytes={}-", total - 5)),
        )
        .await
        .unwrap();
    assert_eq!(r.body, &data[total - 5..]);
    // The end may lie beyond the size: clamped.
    let r = client
        .send(
            Method::GET,
            &path,
            None,
            &range(&format!("bytes={}-{}", total - 2, total + 50)),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 206);
    assert_eq!(r.body, &data[total - 2..]);
    // Another syntax (suffix ranges included) or several ranges: a signed
    // 400 (api.md §2.8, SCR-03).
    for bad in [
        "bytes=-3".to_owned(),
        "bytes=5-2".to_owned(),
        "items=0-1".to_owned(),
        "bytes=0-1,4-5".to_owned(),
        "bytes=x-".to_owned(),
    ] {
        let r = client
            .send(Method::GET, &path, None, &range(&bad))
            .await
            .unwrap();
        r.err("BadRequest");
        assert!(!r.unsigned, "range error is signed: {bad}");
    }
    let r = client
        .send(
            Method::GET,
            &path,
            None,
            &[
                ("range", "bytes=0-1".to_owned()),
                ("range", "bytes=2-3".to_owned()),
            ],
        )
        .await
        .unwrap();
    r.err("BadRequest");
    // A range starting at or beyond the size: a signed 416 with
    // `Content-Range: bytes */size` (an unsigned header).
    for bad in [
        format!("bytes={total}-"),
        format!("bytes={}-{}", total + 1, total + 9),
    ] {
        let r = client
            .send(Method::GET, &path, None, &range(&bad))
            .await
            .unwrap();
        r.err("RangeNotSatisfiable");
        assert!(!r.unsigned, "416 is signed");
        assert_eq!(
            r.headers.get("content-range").and_then(|v| v.to_str().ok()),
            Some(format!("bytes */{total}").as_str())
        );
    }
}

#[tokio::test]
async fn blob_errors() {
    let config = Config {
        limits: Limits {
            chunk: 1024,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let chunk = env.limit(6) as usize;
    let (acc, client) = Account::create(&env).await;
    let unknown = hexs(&Ids::new().id());
    client
        .put(&format!("/v1/blobs/{unknown}/chunks/0"), &[1, 2, 3])
        .await
        .err("NotFound");
    client
        .post(
            &format!("/v1/blobs/{unknown}/complete"),
            &vb("BlobCompleteRequest", "basic"),
        )
        .await
        .err("NotFound");
    client
        .get(&format!("/v1/blobs/{unknown}"))
        .await
        .err("NotFound");
    // Over the largest blob.
    client
        .post("/v1/blobs", &vb("BlobCreateRequest", "too-large"))
        .await
        .err("TooLarge");
    // Another account's vault.
    let (_other, oc) = Account::create(&env).await;
    let blob = Ids::new().id();
    let req = Value::map([
        (1, b(&blob)),
        (2, b(&acc.personal.id)),
        (3, u(chunk as u64 + 976)),
    ]);
    oc.post_v("/v1/blobs", &req).await.err("Forbidden");
    client
        .post_v("/v1/blobs", &req)
        .await
        .ok("BlobCreateResponse");
    let path = format!("/v1/blobs/{}", hexs(&blob));
    // A repeat with another size or vault: BadRequest; with the same: the
    // resume point.
    let other_size = Value::map([
        (1, b(&blob)),
        (2, b(&acc.personal.id)),
        (3, u(chunk as u64 + 977)),
    ]);
    client
        .post_v("/v1/blobs", &other_size)
        .await
        .err("BadRequest");
    let other_vault = Value::map([
        (1, b(&blob)),
        (2, b(&acc.account_vault.id)),
        (3, u(chunk as u64 + 976)),
    ]);
    client
        .post_v("/v1/blobs", &other_vault)
        .await
        .err("BadRequest");
    // Chunk larger than the chunk size: TooLarge; index beyond the size,
    // a gap, any other wrong length: BadRequest (SCR-03).
    client
        .put(&format!("{path}/chunks/0"), &vec![0u8; chunk + 1])
        .await
        .err("TooLarge");
    client
        .put(&format!("{path}/chunks/2"), &[0u8; 10])
        .await
        .err("BadRequest");
    client
        .put(&format!("{path}/chunks/1"), &[0u8; 976])
        .await
        .err("BadRequest");
    client
        .put(&format!("{path}/chunks/0"), &[0u8; 10])
        .await
        .err("BadRequest");
    // Devices of another account: Forbidden for chunk, complete, download.
    oc.put(&format!("{path}/chunks/0"), &vec![0u8; chunk])
        .await
        .err("Forbidden");
    oc.post_v(
        &format!("{path}/complete"),
        &Value::map([(1, b(&sha512(b"x")))]),
    )
    .await
    .err("Forbidden");
    oc.get(&path).await.err("Forbidden");
    let data = blob_bytes(chunk + 976);
    // Chunk 0 may be replaced while the blob is incomplete.
    client
        .put(&format!("{path}/chunks/0"), &vec![9u8; chunk])
        .await
        .ok_empty();
    client
        .put(&format!("{path}/chunks/0"), &data[..chunk])
        .await
        .ok_empty();
    client
        .put(&format!("{path}/chunks/1"), &data[chunk..])
        .await
        .ok_empty();
    client
        .post_v(
            &format!("{path}/complete"),
            &Value::map([(1, b(&sha512(&data)))]),
        )
        .await
        .ok_empty();
    oc.get(&path).await.err("Forbidden");
    // Quota.
    env.quota(&acc.id, 0).await;
    let req = Value::map([
        (1, b(&Ids::new().id())),
        (2, b(&acc.personal.id)),
        (3, u(2000)),
    ]);
    client.post_v("/v1/blobs", &req).await.err("QuotaExceeded");
}

#[tokio::test]
async fn small_blob_with_default_limits() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    let blob = Ids::new().id();
    let data = blob_bytes(584);
    upload(&s.client, &blob, &s.vid, &data, env.limit(6) as usize).await;
    assert_eq!(
        s.client
            .get(&format!("/v1/blobs/{}", hexs(&blob)))
            .await
            .body,
        data
    );
    let _ = Account::build;
}

/// A blob size above the blob size of a file of the configured attachment
/// limit (key 4) is TooLarge; below 584 BadRequest (api.md §2.8, SCR-03).
#[tokio::test]
async fn blob_size_bounds_follow_the_attachment_limit() {
    let config = Config {
        limits: Limits {
            attachment: 1000,
            ..Limits::default()
        },
        ..Config::default()
    };
    let env = Env::start_with(config).await;
    require!(env, Cap::Control, Cap::PlaceholderSigs, Cap::Config);
    let (acc, client) = Account::create(&env).await;
    // A file of 1000 bytes pads to 1024 and has one 64 KiB chunk: 1096.
    let req = |size: u64| {
        Value::map([
            (1, b(&Ids::new().id())),
            (2, b(&acc.personal.id)),
            (3, u(size)),
        ])
    };
    client
        .post_v("/v1/blobs", &req(1096))
        .await
        .ok("BlobCreateResponse");
    client.post_v("/v1/blobs", &req(1097)).await.err("TooLarge");
    client
        .post_v("/v1/blobs", &req(584))
        .await
        .ok("BlobCreateResponse");
    client
        .post_v("/v1/blobs", &req(583))
        .await
        .err("BadRequest");
    client.post_v("/v1/blobs", &req(0)).await.err("BadRequest");
}
