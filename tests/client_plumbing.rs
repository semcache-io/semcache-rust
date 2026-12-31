mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use chrono::{TimeZone, Utc};
use serde_json::json;
use uuid::Uuid;

use common::{MockAction, MockServer, RecordedRequest};
use semcache_sdk::{
    Client, ClientConfig, DEFAULT_ENDPOINT, DeleteRequest, DiffRequest, DiffResponse, ErrorKind,
    GetRequest, GetResponse, Keyring, ListBundlesRequest, ListEntriesRequest, MatchedBy,
    NoCandidatesReason, RetryPolicy, SetRequest, VersionsRequest, parse_retry_after,
    regional_endpoint,
};

#[test]
fn should_validate_client_builder_regions_endpoints_and_redact_secrets() {
    // Default global endpoint.
    let global = Client::builder().build().expect("default client");
    assert_eq!(global.base_url(), DEFAULT_ENDPOINT);

    // Regional endpoint validation.
    let eu = Client::builder()
        .region("eu-central-1")
        .api_key("sc_secret_token_do_not_log")
        .build()
        .expect("regional client");
    assert_eq!(eu.base_url(), "https://eu-central-1.api.semcache.io");
    let dbg = format!("{eu:?}");
    assert!(!dbg.contains("sc_secret_token_do_not_log"));
    assert!(dbg.contains("<redacted>"));

    // Valid edge-length regions (2 chars and 32 chars).
    assert_eq!(
        regional_endpoint("us").unwrap(),
        "https://us.api.semcache.io"
    );
    let max_slug = "a".repeat(32);
    assert_eq!(
        regional_endpoint(&max_slug).unwrap(),
        format!("https://{max_slug}.api.semcache.io")
    );

    // Invalid regions.
    for bad in [
        "",
        "a",
        "US-EAST-1",
        "eu--central-1",
        "-eu-1",
        "eu-1-",
        " eu-1",
        "eu-1 ",
        "1eu-central",
        "eu_central_1",
        &"a".repeat(33),
    ] {
        let err = regional_endpoint(bad).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidInput, "region '{bad}'");
    }

    // Mutually exclusive endpoint + region.
    let both = Client::builder()
        .endpoint("https://custom.semcache.io")
        .region("eu-central-1")
        .build()
        .unwrap_err();
    assert_eq!(both.kind, ErrorKind::InvalidInput);

    // Invalid scheme.
    let bad_scheme = Client::builder()
        .endpoint("ftp://api.semcache.io")
        .build()
        .unwrap_err();
    assert_eq!(bad_scheme.kind, ErrorKind::InvalidInput);

    // Zero timeouts and invalid retry policy.
    let mut cfg = ClientConfig {
        call_timeout: Duration::ZERO,
        ..ClientConfig::default()
    };
    assert_eq!(
        Client::new(cfg.clone()).unwrap_err().kind,
        ErrorKind::InvalidInput
    );
    cfg.call_timeout = Duration::from_secs(5);
    cfg.get_timeout = Duration::ZERO;
    assert_eq!(
        Client::new(cfg.clone()).unwrap_err().kind,
        ErrorKind::InvalidInput
    );
    cfg.get_timeout = Duration::from_millis(500);
    cfg.retry = RetryPolicy {
        max_attempts: 0,
        ..RetryPolicy::default()
    };
    assert_eq!(
        Client::new(cfg.clone()).unwrap_err().kind,
        ErrorKind::InvalidInput
    );
    cfg.retry = RetryPolicy {
        max_attempts: 2,
        initial_backoff: Duration::from_secs(2),
        max_backoff: Duration::from_secs(1),
    };
    assert_eq!(Client::new(cfg).unwrap_err().kind, ErrorKind::InvalidInput);
}

#[test]
fn should_never_serialize_threshold_in_get_or_diff_requests() {
    let get_minimal = GetRequest::new("docs/q1.pdf", "What was Q1 revenue?");
    let get_minimal_val = serde_json::to_value(&get_minimal).expect("serialize minimal GetRequest");
    assert!(get_minimal_val.get("threshold").is_none());
    assert!(
        !serde_json::to_string(&get_minimal)
            .expect("serialize minimal GetRequest string")
            .contains("threshold")
    );

    let get_full = GetRequest::new("docs/q1.pdf", "What was Q1 revenue?")
        .bundle_version("v2")
        .k(3)
        .consistent(true);
    let get_full_val = serde_json::to_value(&get_full).expect("serialize full GetRequest");
    assert!(get_full_val.get("threshold").is_none());
    assert_eq!(get_full_val["bundle_id"], json!("docs/q1.pdf"));
    assert_eq!(get_full_val["bundle_version"], json!("v2"));
    assert_eq!(get_full_val["k"], json!(3));
    assert_eq!(get_full_val["consistent"], json!(true));
    assert!(
        !serde_json::to_string(&get_full)
            .expect("serialize full GetRequest string")
            .contains("threshold")
    );

    let diff_req = DiffRequest::new("docs/q1.pdf", "v1", "v2", "What was Q1 revenue?");
    let diff_val = serde_json::to_value(&diff_req).expect("serialize DiffRequest");
    assert!(diff_val.get("threshold").is_none());
    assert_eq!(diff_val["bundle_id"], json!("docs/q1.pdf"));
    assert_eq!(diff_val["from_version"], json!("v1"));
    assert_eq!(diff_val["to_version"], json!("v2"));
    assert_eq!(diff_val["question"], json!("What was Q1 revenue?"));
    assert!(
        !serde_json::to_string(&diff_req)
            .expect("serialize DiffRequest string")
            .contains("threshold")
    );

    let cache_id = Uuid::new_v4();
    let get_resp: GetResponse = serde_json::from_value(json!({
        "cache_id": cache_id,
        "encrypted": false,
        "candidates": [],
        "reason": "no_match"
    }))
    .expect("GetResponse deserializes without threshold_applied");
    assert_eq!(get_resp.cache_id, cache_id);
    assert_eq!(get_resp.reason, Some(NoCandidatesReason::NoMatch));

    let diff_resp: DiffResponse = serde_json::from_value(json!({
        "cache_id": cache_id,
        "encrypted": false,
        "question": "What was Q1 revenue?",
        "from": { "bundle_version": "v1", "reason": "no_entries" },
        "to": { "bundle_version": "v2", "reason": "no_entries" }
    }))
    .expect("DiffResponse deserializes without threshold");
    assert_eq!(diff_resp.cache_id, cache_id);
    assert_eq!(diff_resp.from.reason, Some(NoCandidatesReason::NoEntries));
}

#[test]
fn should_parse_integer_and_http_date_retry_after_headers() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000);
    assert_eq!(parse_retry_after("0", now), Some(Duration::ZERO));
    assert_eq!(parse_retry_after("12", now), Some(Duration::from_secs(12)));
    assert_eq!(
        parse_retry_after("  7  ", now),
        Some(Duration::from_secs(7))
    );

    let future = httpdate::fmt_http_date(now + Duration::from_secs(9));
    assert_eq!(
        parse_retry_after(&future, now),
        Some(Duration::from_secs(9))
    );

    let past = httpdate::fmt_http_date(now - Duration::from_secs(15));
    assert_eq!(parse_retry_after(&past, now), Some(Duration::ZERO));

    assert_eq!(parse_retry_after("", now), None);
    assert_eq!(parse_retry_after("-3", now), None);
    assert_eq!(parse_retry_after("not-a-valid-date", now), None);
}

#[tokio::test]
async fn should_exercise_all_nine_plumbing_endpoints_and_encryption_round_trip() {
    let cache_id = Uuid::new_v4();
    let entry_id = Uuid::new_v4();
    let now_str = "2026-06-01T12:00:00Z";
    let stored_v1: Arc<tokio::sync::Mutex<Option<String>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let stored_v2: Arc<tokio::sync::Mutex<Option<String>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let v1_srv = Arc::clone(&stored_v1);
    let v2_srv = Arc::clone(&stored_v2);

    let server = MockServer::start(move |req: RecordedRequest| {
        let v1 = Arc::clone(&v1_srv);
        let v2 = Arc::clone(&v2_srv);
        async move {
            assert_eq!(req.header("authorization"), Some("Bearer sc_test_key"));
            assert_eq!(req.header("accept"), Some("application/json"));

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v1/regions") => MockAction::json(
                    200,
                    &json!({
                        "global_endpoint": "https://api.semcache.io",
                        "regions": [
                            {
                                "id": "us-east-1",
                                "label": "US East (Virginia)",
                                "short_label": "US East",
                                "endpoint": "https://us-east-1.api.semcache.io",
                                "accepts_new_caches": true
                            },
                            {
                                "id": "eu-central-1",
                                "label": "Europe (Frankfurt)",
                                "short_label": "EU Central",
                                "endpoint": "https://eu-central-1.api.semcache.io",
                                "accepts_new_caches": true
                            }
                        ]
                    }),
                ),
                ("POST", p) if p.ends_with("/set") => {
                    let body = req.json_body();
                    assert_eq!(body["answer_encrypted"], json!(true));
                    let ans = body["answer"].as_str().unwrap().to_owned();
                    let ver = body
                        .get("bundle_version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("default");
                    if ver == "v2" {
                        *v2.lock().await = Some(ans);
                        MockAction::json(
                            200,
                            &json!({
                                "cache_id": cache_id,
                                "stored": true,
                                "etag": "etag-v2",
                                "revision": 2
                            }),
                        )
                    } else {
                        *v1.lock().await = Some(ans);
                        MockAction::json(
                            200,
                            &json!({
                                "cache_id": cache_id,
                                "stored": true,
                                "etag": "etag-v1",
                                "revision": 1
                            }),
                        )
                    }
                }
                ("POST", p) if p.ends_with("/get") => {
                    let body = req.json_body();
                    assert_eq!(body["bundle_id"], json!("docs/q1.pdf"));
                    assert!(body.get("threshold").is_none());
                    let enc = v1.lock().await.clone().unwrap();
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "candidates": [
                                {
                                    "question": "What was Q1 revenue?",
                                    "answer": enc,
                                    "etag": "etag-v1",
                                    "revision": 1,
                                    "probability": 0.98,
                                    "matched_by": "meaning"
                                },
                                {
                                    "question": "Corrupt candidate",
                                    "answer": "not-valid-base64!!!",
                                    "etag": "etag-bad",
                                    "revision": 1,
                                    "probability": 0.90,
                                    "matched_by": "exact_text"
                                }
                            ]
                        }),
                    )
                }
                ("POST", p) if p.ends_with("/diff") => {
                    let body = req.json_body();
                    assert_eq!(body["from_version"], json!("default"));
                    assert_eq!(body["to_version"], json!("v2"));
                    assert!(body.get("threshold").is_none());
                    let enc1 = v1.lock().await.clone().unwrap();
                    let enc2 = v2.lock().await.clone().unwrap();
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "question": "What was Q1 revenue?",
                            "from": {
                                "bundle_version": "default",
                                "candidate": {
                                    "question": "What was Q1 revenue?",
                                    "answer": enc1,
                                    "etag": "etag-v1",
                                    "revision": 1,
                                    "probability": 1.0,
                                    "matched_by": "exact_text"
                                }
                            },
                            "to": {
                                "bundle_version": "v2",
                                "candidate": {
                                    "question": "What was Q1 revenue?",
                                    "answer": enc2,
                                    "etag": "etag-v2",
                                    "revision": 2,
                                    "probability": 1.0,
                                    "matched_by": "exact_text"
                                }
                            },
                            "answer_changed": null
                        }),
                    )
                }
                ("POST", p) if p.ends_with("/entries") => {
                    let body = req.json_body();
                    assert_eq!(body["match"], json!("*revenue*"));
                    assert_eq!(body["include_answers"], json!(true));
                    let enc1 = v1.lock().await.clone().unwrap();
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "items": [
                                {
                                    "id": entry_id,
                                    "bundle_id": "docs/q1.pdf",
                                    "bundle_version": "default",
                                    "question": "What was Q1 revenue?",
                                    "answer": enc1,
                                    "answer_bytes": 120,
                                    "etag": "etag-v1",
                                    "revision": 1,
                                    "created_at": now_str,
                                    "updated_at": now_str
                                },
                                {
                                    "id": Uuid::new_v4(),
                                    "bundle_id": "docs/q1.pdf",
                                    "bundle_version": "default",
                                    "question": "Bad payload?",
                                    "answer": "!!!corrupt!!!",
                                    "answer_bytes": 13,
                                    "etag": "etag-bad",
                                    "revision": 1,
                                    "created_at": now_str,
                                    "updated_at": now_str
                                }
                            ],
                            "next_cursor": null
                        }),
                    )
                }
                ("POST", p) if p.ends_with("/bundles") => {
                    let body = req.json_body();
                    assert_eq!(body["match"], json!("docs/*"));
                    MockAction::json(
                        200,
                        &json!({
                            "items": [
                                {
                                    "bundle_id": "docs/q1.pdf",
                                    "created_at": now_str,
                                    "version_count": 2,
                                    "entry_count": 4
                                }
                            ],
                            "next_cursor": null
                        }),
                    )
                }
                ("POST", p) if p.ends_with("/versions") => {
                    let body = req.json_body();
                    assert_eq!(body["bundle_id"], json!("docs/q1.pdf"));
                    MockAction::json(
                        200,
                        &json!({
                            "items": [
                                {
                                    "bundle_version": "v2",
                                    "previous_version": "default",
                                    "first_seen_at": now_str
                                }
                            ],
                            "next_cursor": null
                        }),
                    )
                }
                ("POST", p) if p.ends_with("/delete") => {
                    let body = req.json_body();
                    assert_eq!(body["bundle_id"], json!("docs/q1.pdf"));
                    assert_eq!(body["question"], json!("What was Q1 revenue?"));
                    MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": true }))
                }
                ("POST", p) if p.ends_with("/delete-bundle") => {
                    let body = req.json_body();
                    assert_eq!(body["bundle_id"], json!("docs/q1.pdf"));
                    MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": true }))
                }
                _ => MockAction::json(404, &json!({ "kind": "not_found", "detail": "unknown" })),
            }
        }
    })
    .await;

    let key = Keyring::generate_key();
    let client = Client::builder()
        .endpoint(server.url())
        .api_key("sc_test_key")
        .keyring(Keyring::single(key))
        .build()
        .expect("build client");

    // 1. list_regions
    let regions = client.list_regions().await.expect("list_regions");
    assert_eq!(regions.global_endpoint, "https://api.semcache.io");
    assert_eq!(regions.regions.len(), 2);
    assert_eq!(regions.regions[1].id, "eu-central-1");

    // 2. set (omitted bundle_version defaults to "default" in AAD, plus explicit "v2")
    let set1 = client
        .set(
            cache_id,
            &SetRequest::new("docs/q1.pdf", "What was Q1 revenue?", "$42.5M GAAP")
                .expire_in_seconds(3600),
        )
        .await
        .expect("set v1");
    assert!(set1.stored);
    assert_eq!(set1.revision, Some(1));
    assert!(
        !stored_v1
            .lock()
            .await
            .as_ref()
            .unwrap()
            .contains("$42.5M GAAP"),
        "server must only receive encrypted ciphertext"
    );

    let set2 = client
        .set(
            cache_id,
            &SetRequest::new("docs/q1.pdf", "What was Q1 revenue?", "$43.1M restated")
                .bundle_version("v2"),
        )
        .await
        .expect("set v2");
    assert!(set2.stored);
    assert_eq!(set2.revision, Some(2));

    // 3. get (decrypts valid candidate, silently skips corrupt candidate)
    let got = client
        .get(
            cache_id,
            &GetRequest::new("docs/q1.pdf", "Q1 revenue?").k(2),
        )
        .await
        .expect("get");
    assert!(got.encrypted);
    assert_eq!(got.candidates.len(), 1);
    assert_eq!(got.candidates[0].answer, "$42.5M GAAP");
    assert_eq!(got.candidates[0].matched_by, MatchedBy::Meaning);

    // 4. diff (decrypts both sides and recomputes answer_changed locally!)
    let diff = client
        .diff(
            cache_id,
            &DiffRequest::new("docs/q1.pdf", "default", "v2", "What was Q1 revenue?"),
        )
        .await
        .expect("diff");
    assert_eq!(diff.from.candidate.as_ref().unwrap().answer, "$42.5M GAAP");
    assert_eq!(
        diff.to.candidate.as_ref().unwrap().answer,
        "$43.1M restated"
    );
    assert_eq!(diff.answer_changed, Some(true));

    // 5. list_entries (decrypts valid entry, preserves metadata with answer: None on corrupt entry)
    let entries = client
        .list_entries(
            cache_id,
            &ListEntriesRequest::new()
                .match_pattern("*revenue*")
                .include_answers(true),
        )
        .await
        .expect("list_entries");
    assert_eq!(entries.items.len(), 2);
    assert_eq!(entries.items[0].answer.as_deref(), Some("$42.5M GAAP"));
    assert_eq!(entries.items[1].question, "Bad payload?");
    assert_eq!(entries.items[1].answer, None);

    // 6. list_bundles
    let bundles = client
        .list_bundles(cache_id, &ListBundlesRequest::new().match_pattern("docs/*"))
        .await
        .expect("list_bundles");
    assert_eq!(bundles.items.len(), 1);
    assert_eq!(bundles.items[0].bundle_id, "docs/q1.pdf");
    assert_eq!(bundles.items[0].version_count, 2);

    // 7. bundle_versions
    let versions = client
        .bundle_versions(cache_id, &VersionsRequest::new("docs/q1.pdf"))
        .await
        .expect("bundle_versions");
    assert_eq!(versions.items.len(), 1);
    assert_eq!(versions.items[0].bundle_version, "v2");
    assert_eq!(
        versions.items[0].previous_version.as_deref(),
        Some("default")
    );

    // 8. delete
    let del = client
        .delete(
            cache_id,
            &DeleteRequest::new("docs/q1.pdf", "What was Q1 revenue?"),
        )
        .await
        .expect("delete");
    assert!(del.deleted);

    // 9. delete_bundle
    let del_bundle = client
        .delete_bundle(cache_id, "docs/q1.pdf")
        .await
        .expect("delete_bundle");
    assert!(del_bundle.deleted);
}

#[tokio::test]
async fn should_recompute_diff_answer_changed_false_when_decrypted_answers_match() {
    let cache_id = Uuid::new_v4();
    let key = Keyring::generate_key();
    let keyring = Keyring::single(key);

    let enc_from = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        semcache_sdk::encrypt(
            &keyring,
            &semcache_sdk::EnvelopeBinding {
                cache_id,
                bundle_id: "b1",
                bundle_version: "v1",
                question: "Q?",
            },
            "identical answer",
        )
        .unwrap(),
    );
    let enc_to = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        semcache_sdk::encrypt(
            &keyring,
            &semcache_sdk::EnvelopeBinding {
                cache_id,
                bundle_id: "b1",
                bundle_version: "v2",
                question: "Q?",
            },
            "identical answer",
        )
        .unwrap(),
    );

    let server = MockServer::start(move |_| {
        let enc_from = enc_from.clone();
        let enc_to = enc_to.clone();
        async move {
            MockAction::json(
                200,
                &json!({
                    "cache_id": cache_id,
                    "encrypted": true,
                    "question": "Q?",
                    "from": {
                        "bundle_version": "v1",
                        "candidate": {
                            "question": "Q?",
                            "answer": enc_from,
                            "etag": "e1",
                            "probability": 1.0,
                            "matched_by": "exact_text"
                        }
                    },
                    "to": {
                        "bundle_version": "v2",
                        "candidate": {
                            "question": "Q?",
                            "answer": enc_to,
                            "etag": "e2",
                            "probability": 1.0,
                            "matched_by": "exact_text"
                        }
                    },
                    "answer_changed": true
                }),
            )
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .keyring(keyring)
        .build()
        .unwrap();

    let diff = client
        .diff(cache_id, &DiffRequest::new("b1", "v1", "v2", "Q?"))
        .await
        .unwrap();
    assert_eq!(diff.answer_changed, Some(false));
    assert_eq!(diff.from.candidate.unwrap().revision, 1);
    assert_eq!(diff.to.reason, None);
}

#[tokio::test]
async fn should_validate_set_request_client_side_without_sending_http() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = MockServer::start(move |_| {
        let hits_c = Arc::clone(&hits_srv);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            MockAction::json(200, &json!({}))
        }
    })
    .await;

    let client = Client::builder().endpoint(server.url()).build().unwrap();
    let cache_id = Uuid::new_v4();
    let ts = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();

    let invalid_cases = [
        SetRequest::new("b1", "Q?", "A").expire_in_seconds(0),
        SetRequest::new("b1", "Q?", "A")
            .expire_in_seconds(60)
            .expire_at(ts),
        SetRequest::new("b1", "Q?", "A").if_revision(0),
        SetRequest::new("b1", "Q?", "A")
            .only_if_new(true)
            .if_match("etag-1"),
        SetRequest::new("b1", "Q?", "A")
            .only_if_new(true)
            .if_revision(1),
        SetRequest::new("b1", "Q?", "A")
            .if_match("etag-1")
            .if_revision(1),
    ];

    for req in &invalid_cases {
        let err = client.set(cache_id, req).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert_eq!(err.status, 400);
        assert!(!err.fields.is_empty());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn should_parse_421_wrong_region_without_retrying() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = MockServer::start(move |_| {
        let hits_c = Arc::clone(&hits_srv);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            MockAction::json(
                421,
                &json!({
                    "type": "https://semcache.io/errors/wrong_region",
                    "title": "Wrong Region",
                    "status": 421,
                    "detail": "Cache lives in eu-central-1",
                    "kind": "wrong_region",
                    "request_id": "req-421-xyz",
                    "region": "eu-central-1",
                    "endpoint": "https://eu-central-1.api.semcache.io"
                }),
            )
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        })
        .build()
        .unwrap();

    let err = client
        .get(Uuid::new_v4(), &GetRequest::new("b1", "Q?"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::WrongRegion);
    assert_eq!(err.status, 421);
    assert_eq!(err.request_id.as_deref(), Some("req-421-xyz"));
    assert_eq!(err.region.as_deref(), Some("eu-central-1"));
    assert_eq!(
        err.endpoint.as_deref(),
        Some("https://eu-central-1.api.semcache.io")
    );
    assert!(!err.is_retryable());
    assert!(!err.is_degradable());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn should_retry_429_502_503_and_network_resets_honoring_retry_after_and_deadline() {
    let cache_id = Uuid::new_v4();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    // Attempt 1: 429 with integer Retry-After: 0
    // Attempt 2: 503 with HTTP-date Retry-After in the past (0ms wait)
    // Attempt 3: 502 Bad Gateway
    // Attempt 4: TCP drop (transient network error)
    // Attempt 5: 200 OK
    let server = MockServer::start(move |_| {
        let hits_c = Arc::clone(&hits_srv);
        async move {
            let n = hits_c.fetch_add(1, Ordering::SeqCst);
            match n {
                0 => MockAction::json_with_headers(
                    429,
                    &json!({ "kind": "rate_limited", "detail": "slow down" }),
                    vec![("Retry-After", "0".to_owned())],
                ),
                1 => {
                    let past = httpdate::fmt_http_date(SystemTime::now() - Duration::from_secs(2));
                    MockAction::json_with_headers(
                        503,
                        &json!({ "kind": "unavailable", "detail": "restarting" }),
                        vec![("Retry-After", past)],
                    )
                }
                2 => MockAction::json(
                    502,
                    &json!({ "kind": "unavailable", "detail": "upstream bad gateway" }),
                ),
                3 => MockAction::DropConnection,
                _ => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": false,
                        "candidates": [],
                        "reason": "no_entries"
                    }),
                ),
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .retry(RetryPolicy {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
        })
        .build()
        .unwrap();

    let resp = client
        .get(cache_id, &GetRequest::new("b1", "Q?"))
        .await
        .expect("succeeds after retries");
    assert_eq!(resp.reason, Some(NoCandidatesReason::NoEntries));
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn should_stop_retrying_immediately_when_retry_after_exceeds_call_timeout() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = MockServer::start(move |_| {
        let hits_c = Arc::clone(&hits_srv);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            MockAction::json_with_headers(
                429,
                &json!({ "kind": "rate_limited", "detail": "quota exceeded" }),
                vec![("Retry-After", "60".to_owned())],
            )
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .call_timeout(Duration::from_millis(200))
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    let start = tokio::time::Instant::now();
    let err = client
        .get(Uuid::new_v4(), &GetRequest::new("b1", "Q?"))
        .await
        .unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(err.kind, ErrorKind::RateLimited);
    assert_eq!(err.retry_after_ms, Some(60_000));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn should_never_retry_conditional_writes_even_on_503() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = MockServer::start(move |_| {
        let hits_c = Arc::clone(&hits_srv);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            MockAction::json(
                503,
                &json!({ "kind": "unavailable", "detail": "temporary outage" }),
            )
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .retry(RetryPolicy {
            max_attempts: 4,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    let cache_id = Uuid::new_v4();
    let conditional_reqs = [
        SetRequest::new("b1", "Q?", "A").only_if_new(true),
        SetRequest::new("b1", "Q?", "A").if_match("etag-1"),
        SetRequest::new("b1", "Q?", "A").if_revision(3),
    ];

    for (idx, req) in conditional_reqs.iter().enumerate() {
        let err = client.set(cache_id, req).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unavailable);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            idx + 1,
            "conditional set #{idx} must execute exactly once"
        );
    }
}

#[tokio::test]
async fn should_reject_redirects_without_following_or_retrying() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = MockServer::start(move |req: RecordedRequest| {
        let hits_c = Arc::clone(&hits_srv);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            if req.path == "/v1/regions" {
                MockAction::redirect(302, "/redirected-target")
            } else {
                panic!("client must never follow redirects to {}", req.path);
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .api_key("sc_secret_never_forward")
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    let err = client.list_regions().await.unwrap_err();
    assert_eq!(err.status, 302);
    assert_eq!(err.kind, ErrorKind::Internal);
    assert!(err.detail.contains("redirect"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn should_support_custom_http_client_and_decode_rfc9457_field_errors() {
    let server = MockServer::start(move |req: RecordedRequest| async move {
        if req.path == "/v1/regions" {
            assert_eq!(req.header("x-custom-client"), Some("yes"));
            MockAction::json_with_headers(
                400,
                &json!({
                    "title": "Invalid Input",
                    "status": 400,
                    "detail": "validation failed",
                    "kind": "invalid_input",
                    "fields": [
                        { "field": "question", "message": "must not be empty" }
                    ]
                }),
                vec![("X-Request-Id", "req-hdr-99".to_owned())],
            )
        } else {
            MockAction::json(404, &json!({}))
        }
    })
    .await;

    let mut default_headers = reqwest::header::HeaderMap::new();
    default_headers.insert(
        "x-custom-client",
        reqwest::header::HeaderValue::from_static("yes"),
    );
    let custom_http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .default_headers(default_headers)
        .build()
        .unwrap();

    let client = Client::builder()
        .endpoint(server.url())
        .http_client(custom_http)
        .build()
        .unwrap();

    let err = client.list_regions().await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert_eq!(err.status, 400);
    assert_eq!(err.request_id.as_deref(), Some("req-hdr-99"));
    assert_eq!(err.fields.len(), 1);
    assert_eq!(err.fields[0].field, "question");
    assert_eq!(err.fields[0].message, "must not be empty");
    let rendered = err.to_string();
    assert!(rendered.contains("invalid_input"));
    assert!(rendered.contains("req-hdr-99"));
}

#[tokio::test]
async fn should_follow_verified_421_region_redirects_and_cache_per_cache_id() {
    let cache_id = Uuid::new_v4();
    let global_hits = Arc::new(AtomicUsize::new(0));
    let target_hits = Arc::new(AtomicUsize::new(0));

    let target_hits_srv = Arc::clone(&target_hits);
    let target_server = MockServer::start(move |req: RecordedRequest| {
        let hits = Arc::clone(&target_hits_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if req.path.ends_with("/set") {
                MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "stored": true,
                        "etag": "ee".repeat(32),
                        "revision": 1
                    }),
                )
            } else {
                MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": false,
                        "candidates": [],
                        "reason": "no_entries"
                    }),
                )
            }
        }
    })
    .await;

    let target_url = target_server.url().to_owned();
    let global_hits_srv = Arc::clone(&global_hits);
    let global_server = MockServer::start(move |_| {
        let hits = Arc::clone(&global_hits_srv);
        let ep = format!("{target_url}/");
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            MockAction::json(
                421,
                &json!({
                    "status": 421,
                    "kind": "wrong_region",
                    "detail": "Hosted in eu-central-1",
                    "region": "eu-central-1",
                    "endpoint": ep
                }),
            )
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(global_server.url())
        .api_key("semc_test")
        .follow_region_redirects(true)
        .retry(RetryPolicy {
            max_attempts: 1,
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(5),
        })
        .build()
        .unwrap();

    let get_res = client
        .get(cache_id, &GetRequest::new("b1", "Q?"))
        .await
        .unwrap();
    assert!(get_res.candidates.is_empty());

    // Conditional set goes straight to cached regional server (zero extra 421).
    let set_res = client
        .set(
            cache_id,
            &SetRequest::new("b1", "Q?", "A").only_if_new(true),
        )
        .await
        .unwrap();
    assert!(set_res.stored);
    assert_eq!(global_hits.load(Ordering::SeqCst), 1);
    assert_eq!(target_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn should_reject_untrusted_421_redirect_targets_and_prevent_loops() {
    let cache_id = Uuid::new_v4();
    let bad_hits = Arc::new(AtomicUsize::new(0));
    let bad_hits_srv = Arc::clone(&bad_hits);

    let untrusted_server = MockServer::start(move |_| {
        let hits = Arc::clone(&bad_hits_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            MockAction::json(
                421,
                &json!({
                    "status": 421,
                    "kind": "wrong_region",
                    "detail": "Untrusted redirect",
                    "endpoint": "https://evil.example.com"
                }),
            )
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(untrusted_server.url())
        .follow_region_redirects(true)
        .build()
        .unwrap();
    let err = client
        .get(cache_id, &GetRequest::new("b1", "Q?"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::WrongRegion);
    assert_eq!(bad_hits.load(Ordering::SeqCst), 1);

    // Loop guard: target server also returns 421 -> stop after 1 hop.
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let hits_b_srv = Arc::clone(&hits_b);
    let srv_b = MockServer::start(move |_| {
        let hits = Arc::clone(&hits_b_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            MockAction::json(
                421,
                &json!({
                    "status": 421,
                    "kind": "wrong_region",
                    "detail": "Still wrong region",
                    "endpoint": "http://127.0.0.1:9"
                }),
            )
        }
    })
    .await;

    let b_url = srv_b.url().to_owned();
    let hits_a_srv = Arc::clone(&hits_a);
    let srv_a = MockServer::start(move |_| {
        let hits = Arc::clone(&hits_a_srv);
        let ep = b_url.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            MockAction::json(
                421,
                &json!({
                    "status": 421,
                    "kind": "wrong_region",
                    "detail": "Try B",
                    "endpoint": ep
                }),
            )
        }
    })
    .await;

    let loop_client = Client::builder()
        .endpoint(srv_a.url())
        .follow_region_redirects(true)
        .build()
        .unwrap();
    let loop_err = loop_client
        .set(
            cache_id,
            &SetRequest::new("b1", "Q?", "A").only_if_new(true),
        )
        .await
        .unwrap_err();
    assert_eq!(loop_err.kind, ErrorKind::WrongRegion);
    assert_eq!(hits_a.load(Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn should_send_stable_idempotency_key_across_retries_and_align_408_422_504() {
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Mutex;

    type SeenKeys = Arc<Mutex<Vec<(String, Option<String>)>>>;

    let cache_id = Uuid::new_v4();
    let seen: SeenKeys = Arc::new(Mutex::new(Vec::new()));
    let fail_next = Arc::new(AtomicBool::new(false));

    let seen_srv = Arc::clone(&seen);
    let fail_srv = Arc::clone(&fail_next);
    let server = MockServer::start(move |req: RecordedRequest| {
        let seen_c = Arc::clone(&seen_srv);
        let fail_c = Arc::clone(&fail_srv);
        async move {
            let key = req.header("idempotency-key").map(str::to_owned);
            seen_c.lock().await.push((req.path.clone(), key));
            if fail_c.swap(false, Ordering::SeqCst) {
                return MockAction::json(
                    503,
                    &json!({ "kind": "unavailable", "detail": "retry once" }),
                );
            }
            if req.path.ends_with("/set") {
                MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "stored": true,
                        "etag": "aa".repeat(32),
                        "revision": 1
                    }),
                )
            } else {
                MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": true }))
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    fail_next.store(true, Ordering::SeqCst);
    client
        .set(cache_id, &SetRequest::new("b1", "Q1?", "A1"))
        .await
        .unwrap();
    client
        .set(cache_id, &SetRequest::new("b1", "Q2?", "A2"))
        .await
        .unwrap();
    fail_next.store(true, Ordering::SeqCst);
    client
        .delete(cache_id, &DeleteRequest::new("b1", "Q1?"))
        .await
        .unwrap();
    fail_next.store(true, Ordering::SeqCst);
    client.delete_bundle(cache_id, "b1").await.unwrap();

    let records = seen.lock().await;
    let set_keys: Vec<_> = records
        .iter()
        .filter(|(p, _)| p.ends_with("/set"))
        .map(|(_, k)| k.as_deref())
        .collect();
    assert_eq!(set_keys.len(), 3);
    assert!(set_keys[0].is_some());
    assert_eq!(set_keys[0], set_keys[1]);
    assert_ne!(set_keys[0], set_keys[2]);

    let del_keys: Vec<_> = records
        .iter()
        .filter(|(p, _)| p.ends_with("/delete"))
        .map(|(_, k)| k.as_deref())
        .collect();
    assert_eq!(del_keys.len(), 2);
    assert!(del_keys[0].is_some());
    assert_eq!(del_keys[0], del_keys[1]);

    let del_bundle_keys: Vec<_> = records
        .iter()
        .filter(|(p, _)| p.ends_with("/delete-bundle"))
        .map(|(_, k)| k.as_deref())
        .collect();
    assert_eq!(del_bundle_keys.len(), 2);
    assert!(del_bundle_keys[0].is_some());
    assert_eq!(del_bundle_keys[0], del_bundle_keys[1]);

    for (status, expected_kind, degradable) in [
        (408u16, ErrorKind::DeadlineExceeded, true),
        (504u16, ErrorKind::DeadlineExceeded, true),
        (500u16, ErrorKind::Internal, true),
        (422u16, ErrorKind::InvalidInput, false),
    ] {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let status_server = MockServer::start(move |_| {
            let h = Arc::clone(&hits_c);
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                MockAction::Response {
                    status,
                    reason: "Err",
                    headers: vec![],
                    body: Vec::new(),
                }
            }
        })
        .await;

        let err_client = Client::builder()
            .endpoint(status_server.url())
            .retry(RetryPolicy {
                max_attempts: 3,
                initial_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(10),
            })
            .build()
            .unwrap();

        let err = err_client
            .get(cache_id, &GetRequest::new("b1", "Q?"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, expected_kind);
        assert_eq!(err.status, status);
        assert!(!err.is_retryable());
        assert_eq!(err.is_degradable(), degradable);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn should_reject_timeouts_above_24h_and_deserialize_unknown_enum_variants() {
    assert_eq!(
        Client::builder()
            .call_timeout(Duration::MAX)
            .build()
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        Client::builder()
            .get_timeout(Duration::from_secs(24 * 60 * 60 + 1))
            .build()
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );

    let cache_id = Uuid::new_v4();
    let get_resp: GetResponse = serde_json::from_value(json!({
        "cache_id": cache_id,
        "encrypted": false,
        "candidates": [{
            "question": "Q?",
            "answer": "A",
            "etag": "e1",
            "revision": 1,
            "probability": 0.9,
            "matched_by": "future_match_mode"
        }],
        "reason": "future_reason_code"
    }))
    .expect("unknown enum variants must decode to Unknown");
    assert_eq!(get_resp.candidates[0].matched_by, MatchedBy::Unknown);
    assert_eq!(get_resp.reason, Some(NoCandidatesReason::Unknown));
}

#[tokio::test]
async fn should_sanitize_control_chars_before_aad_binding_and_wire_send() {
    let cache_id = Uuid::new_v4();
    let stored: Arc<tokio::sync::Mutex<Option<(String, String)>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let stored_srv = Arc::clone(&stored);

    let server = MockServer::start(move |req: RecordedRequest| {
        let stored_c = Arc::clone(&stored_srv);
        async move {
            let body = req.json_body();
            if req.path.ends_with("/set") {
                let q = body["question"].as_str().unwrap().to_owned();
                let a = body["answer"].as_str().unwrap().to_owned();
                *stored_c.lock().await = Some((q, a));
                MockAction::json(
                    200,
                    &json!({ "cache_id": cache_id, "stored": true, "etag": "e1", "revision": 1 }),
                )
            } else {
                let (q, a) = stored_c.lock().await.clone().unwrap();
                assert_eq!(body["question"].as_str().unwrap(), q);
                MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": true,
                        "candidates": [{
                            "question": q,
                            "answer": a,
                            "etag": "e1",
                            "revision": 1,
                            "probability": 1.0,
                            "matched_by": "exact_text"
                        }]
                    }),
                )
            }
        }
    })
    .await;

    let key = Keyring::single(Keyring::generate_key());
    let client = Client::builder()
        .endpoint(server.url())
        .keyring(key)
        .build()
        .unwrap();

    let dirty_q = "What\u{0000} is\u{0007} Q1\n\trevenue?\u{007f}\u{009b}";
    let expected_q = "What is Q1\n\trevenue?";
    assert_eq!(semcache_sdk::sanitize_question(dirty_q), expected_q);

    client
        .set(cache_id, &SetRequest::new("b1", dirty_q, "$42M"))
        .await
        .unwrap();
    assert_eq!(stored.lock().await.as_ref().unwrap().0, expected_q);

    let got = client
        .get(cache_id, &GetRequest::new("b1", dirty_q))
        .await
        .unwrap();
    assert_eq!(got.candidates.len(), 1);
    assert_eq!(got.candidates[0].answer, "$42M");
}

#[tokio::test]
async fn should_fail_closed_on_missing_or_mismatched_keyring_and_support_without_keyring() {
    let cache_id = Uuid::new_v4();
    let encrypted_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let enc_srv = Arc::clone(&encrypted_flag);
    let now_str = "2026-06-01T12:00:00Z";

    let server = MockServer::start(move |req: RecordedRequest| {
        let is_enc = enc_srv.load(Ordering::SeqCst);
        async move {
            match req.path.as_str() {
                p if p.ends_with("/get") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": is_enc,
                        "candidates": [{
                            "question": "Q?",
                            "answer": if is_enc { "ciphertext-b64" } else { "plaintext answer" },
                            "etag": "e1",
                            "revision": 1,
                            "probability": 1.0,
                            "matched_by": "exact_text"
                        }]
                    }),
                ),
                p if p.ends_with("/diff") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": is_enc,
                        "question": "Q?",
                        "from": { "bundle_version": "v1", "reason": "no_entries" },
                        "to": { "bundle_version": "v2", "reason": "no_entries" }
                    }),
                ),
                p if p.ends_with("/entries") => {
                    let body = req.json_body();
                    let inc = body.get("include_answers") == Some(&json!(true));
                    let mut item = json!({
                        "id": Uuid::new_v4(),
                        "bundle_id": "b1",
                        "bundle_version": "v1",
                        "question": "Q?",
                        "answer_bytes": 16,
                        "etag": "e1",
                        "revision": 1,
                        "created_at": now_str,
                        "updated_at": now_str
                    });
                    if inc {
                        item["answer"] = json!(if is_enc {
                            "ciphertext-b64"
                        } else {
                            "plaintext answer"
                        });
                    }
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": is_enc,
                            "items": [item]
                        }),
                    )
                }
                _ => MockAction::json(404, &json!({})),
            }
        }
    })
    .await;

    // 1. Server encrypted=true, client has NO keyring -> get/diff/list_entries(include_answers=true) fail closed.
    let no_key_client = Client::builder().endpoint(server.url()).build().unwrap();
    assert_eq!(
        no_key_client
            .get(cache_id, &GetRequest::new("b1", "Q?"))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        no_key_client
            .diff(cache_id, &DiffRequest::new("b1", "v1", "v2", "Q?"))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        no_key_client
            .list_entries(cache_id, &ListEntriesRequest::new().include_answers(true))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    // Metadata-only list_entries (include_answers=false) succeeds without keyring.
    let meta = no_key_client
        .list_entries(cache_id, &ListEntriesRequest::new())
        .await
        .unwrap();
    assert_eq!(meta.items.len(), 1);
    assert_eq!(meta.items[0].answer, None);

    // 2. Server encrypted=false, client HAS keyring -> downgrade rejected unless CacheHandle::without_keyring() is used.
    encrypted_flag.store(false, Ordering::SeqCst);
    let keyed_client = Client::builder()
        .endpoint(server.url())
        .keyring(Keyring::single(Keyring::generate_key()))
        .build()
        .unwrap();
    assert_eq!(
        keyed_client
            .get(cache_id, &GetRequest::new("b1", "Q?"))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        keyed_client
            .diff(cache_id, &DiffRequest::new("b1", "v1", "v2", "Q?"))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        keyed_client
            .list_entries(cache_id, &ListEntriesRequest::new().include_answers(true))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );

    // Explicit opt-out via CacheHandle::without_keyring() succeeds on plaintext cache.
    let plain_handle = keyed_client.cache(cache_id).without_keyring();
    let got = plain_handle
        .get(&GetRequest::new("b1", "Q?"))
        .await
        .unwrap();
    assert_eq!(got.candidates[0].answer, "plaintext answer");
    let listed = plain_handle
        .list_entries(&ListEntriesRequest::new().include_answers(true))
        .await
        .unwrap();
    assert_eq!(listed.items[0].answer.as_deref(), Some("plaintext answer"));
}

#[tokio::test]
async fn should_classify_stalled_body_read_as_deadline_exceeded() {
    let cache_id = Uuid::new_v4();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = MockServer::start(move |_| {
        let h = Arc::clone(&hits_srv);
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            MockAction::StallBody {
                status: 200,
                delay: Duration::from_secs(2),
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .call_timeout(Duration::from_millis(120))
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    let err = client
        .get(cache_id, &GetRequest::new("b1", "Q?"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DeadlineExceeded);
    assert_eq!(err.status, 504);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn should_deserialize_all_no_candidates_reason_variants_including_unavailable_and_unknown() {
    let cases = [
        ("unavailable", NoCandidatesReason::Unavailable),
        ("no_match", NoCandidatesReason::NoMatch),
        ("no_entries", NoCandidatesReason::NoEntries),
        ("future_reason", NoCandidatesReason::Unknown),
    ];

    let cache_id = Uuid::new_v4();
    for (wire, expected) in cases {
        let parsed: NoCandidatesReason =
            serde_json::from_value(json!(wire)).expect("deserialize NoCandidatesReason");
        assert_eq!(parsed, expected, "wire value {wire:?}");

        let get_resp: GetResponse = serde_json::from_value(json!({
            "cache_id": cache_id,
            "encrypted": false,
            "candidates": [],
            "reason": wire
        }))
        .expect("deserialize GetResponse with reason");
        assert_eq!(
            get_resp.reason,
            Some(expected),
            "GetResponse reason {wire:?}"
        );
    }

    let diff_resp: DiffResponse = serde_json::from_value(json!({
        "cache_id": cache_id,
        "encrypted": false,
        "question": "Q?",
        "from": { "bundle_version": "v1", "reason": "unavailable" },
        "to": { "bundle_version": "v2", "reason": "future_reason" }
    }))
    .expect("deserialize DiffResponse with unavailable and unknown reasons");
    assert_eq!(diff_resp.from.reason, Some(NoCandidatesReason::Unavailable));
    assert_eq!(diff_resp.to.reason, Some(NoCandidatesReason::Unknown));
}

#[tokio::test]
async fn should_support_guarded_delete_and_preserve_struct_literal_callers() {
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Mutex;

    type CapturedDelete = (serde_json::Value, Option<String>);

    let cache_id = Uuid::new_v4();
    let captured: Arc<Mutex<Vec<CapturedDelete>>> = Arc::new(Mutex::new(Vec::new()));
    let return_503 = Arc::new(AtomicBool::new(false));

    let captured_srv = Arc::clone(&captured);
    let fail_srv = Arc::clone(&return_503);
    let server = MockServer::start(move |req: RecordedRequest| {
        let captured_c = Arc::clone(&captured_srv);
        let fail_c = Arc::clone(&fail_srv);
        async move {
            let body = req.json_body();
            let idem = req.header("idempotency-key").map(str::to_owned);
            captured_c.lock().await.push((body.clone(), idem));
            if fail_c.load(Ordering::SeqCst) {
                return MockAction::json(
                    503,
                    &json!({ "kind": "unavailable", "detail": "temporary" }),
                );
            }
            let deleted = body.get("if_revision").and_then(|v| v.as_u64()) != Some(99);
            MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": deleted }))
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .api_key("semc_test")
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    // Existing DeleteRequest struct literal compiles unchanged (3 fields).
    let req = DeleteRequest {
        bundle_id: "  café / policy  ".into(),
        bundle_version: Some(" v1 / α ".into()),
        question: "  What is the SLA?  ".into(),
    };

    // Reject revision == 0 client-side without sending any HTTP call.
    let err = client
        .delete_if_revision(cache_id, &req, 0)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert!(captured.lock().await.is_empty());

    // Unguarded delete omits if_revision and preserves literal IDs.
    let unguarded = client.delete(cache_id, &req).await.unwrap();
    assert!(unguarded.deleted);

    // Guarded delete sends exact if_revision and returns deleted: false on stale with no unguarded retry.
    let stale = client.delete_if_revision(cache_id, &req, 99).await.unwrap();
    assert!(!stale.deleted);

    // Guarded delete does not retry automatically on 503.
    return_503.store(true, Ordering::SeqCst);
    let err_503 = client
        .delete_if_revision(cache_id, &req, 3)
        .await
        .unwrap_err();
    assert_eq!(err_503.kind, ErrorKind::Unavailable);

    let sent = captured.lock().await;
    assert_eq!(sent.len(), 3);
    assert!(sent[0].0.get("if_revision").is_none());
    assert!(sent[0].1.is_some());
    assert_eq!(sent[0].0["bundle_id"], "  café / policy  ");
    assert_eq!(sent[0].0["bundle_version"], " v1 / α ");
    assert_eq!(sent[0].0["question"], "  What is the SLA?  ");
    assert_eq!(sent[1].0["if_revision"], 99);
    assert!(sent[1].1.is_some());
    assert_eq!(sent[2].0["if_revision"], 3);
}

#[test]
fn should_reject_invalid_api_key_and_endpoint_query_or_fragment() {
    // BB-277: API keys with newlines/control chars/spaces fail loudly at construction without echoing the secret.
    let secret = "semc_secret_value_123\n";
    let err = Client::builder().api_key(secret).build().unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert!(
        !err.detail.contains("semc_secret_value_123"),
        "error detail must never echo secret key"
    );

    let err_empty = Client::builder().api_key("").build().unwrap_err();
    assert_eq!(err_empty.kind, ErrorKind::InvalidInput);

    // BB-280: endpoint URLs with ?query or #fragment are rejected.
    let err_query = Client::builder()
        .endpoint("https://api.semcache.io?foo=bar")
        .build()
        .unwrap_err();
    assert_eq!(err_query.kind, ErrorKind::InvalidInput);

    let err_frag = Client::builder()
        .endpoint("https://api.semcache.io#section")
        .build()
        .unwrap_err();
    assert_eq!(err_frag.kind, ErrorKind::InvalidInput);
}

#[test]
fn should_serialize_consistent_flag_on_diff_and_versions_requests() {
    let diff_default = serde_json::to_value(DiffRequest::new("b1", "v1", "v2", "Q?")).unwrap();
    assert!(diff_default.get("consistent").is_none());

    let diff_consistent =
        serde_json::to_value(DiffRequest::new("b1", "v1", "v2", "Q?").consistent(true)).unwrap();
    assert_eq!(diff_consistent["consistent"], json!(true));

    let versions_default = serde_json::to_value(VersionsRequest::new("b1")).unwrap();
    assert!(versions_default.get("consistent").is_none());

    let versions_consistent =
        serde_json::to_value(VersionsRequest::new("b1").consistent(true)).unwrap();
    assert_eq!(versions_consistent["consistent"], json!(true));
}
