mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::{TimeZone, Utc};
use serde_json::json;
use tokio::sync::Mutex;
use uuid::Uuid;

use common::{MockAction, MockServer, RecordedRequest};
use semcache_sdk::{
    BundleGetOptions, BundleGetOrSetOptions, BundleSetOptions, Client, DeleteRequest,
    EnvelopeBinding, ErrorKind, GetOrSetOutcome, GetOrSetRequest, Keyring, ListBundlesRequest,
    ListEntriesRequest, MatchedBy, ProducedAnswer, RetryPolicy, VersionsRequest, encrypt,
};

#[tokio::test]
async fn should_scope_cache_and_bundle_handles_with_keyring_override_and_default_ttl() {
    let cache_id = Uuid::new_v4();
    let now_str = "2026-06-01T12:00:00Z";
    let captured_sets: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let sets_srv = Arc::clone(&captured_sets);

    let server = MockServer::start(move |req: RecordedRequest| {
        let sets = Arc::clone(&sets_srv);
        async move {
            let body = req.json_body();
            match req.path.as_str() {
                p if p.ends_with("/set") => {
                    sets.lock().await.push(body);
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "stored": true,
                            "etag": "e1",
                            "revision": 1
                        }),
                    )
                }
                p if p.ends_with("/get") => {
                    assert!(body.get("threshold").is_none());
                    let stored = sets.lock().await.last().cloned();
                    let candidates = match stored {
                        Some(s) => vec![json!({
                            "question": s["question"],
                            "answer": s["answer"],
                            "etag": "e1",
                            "revision": 1,
                            "probability": 1.0,
                            "matched_by": "exact_text"
                        })],
                        None => vec![],
                    };
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "candidates": candidates
                        }),
                    )
                }
                p if p.ends_with("/diff") => {
                    assert!(body.get("threshold").is_none());
                    let stored = sets.lock().await.last().cloned().unwrap();
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "question": body["question"],
                            "from": {
                                "bundle_version": body["from_version"],
                                "candidate": {
                                    "question": stored["question"],
                                    "answer": stored["answer"],
                                    "etag": "e1",
                                    "revision": 1,
                                    "probability": 1.0,
                                    "matched_by": "exact_text"
                                }
                            },
                            "to": {
                                "bundle_version": body["to_version"],
                                "reason": "no_entries"
                            }
                        }),
                    )
                }
                p if p.ends_with("/entries") => {
                    assert_eq!(body["bundle_id"], json!("docs/handbook"));
                    if body.get("all_versions") == Some(&json!(true)) {
                        assert!(
                            body.get("bundle_version").is_none(),
                            "all_versions=true must omit bundle_version on a versioned BundleHandle"
                        );
                    } else {
                        assert_eq!(body["bundle_version"], json!("v2"));
                    }
                    let stored = sets.lock().await.last().cloned().unwrap();
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "items": [{
                                "id": Uuid::new_v4(),
                                "bundle_id": "docs/handbook",
                                "bundle_version": "v2",
                                "question": stored["question"],
                                "answer": stored["answer"],
                                "answer_bytes": 120,
                                "etag": "e1",
                                "revision": 1,
                                "created_at": now_str,
                                "updated_at": now_str
                            }]
                        }),
                    )
                }
                p if p.ends_with("/versions") => {
                    assert_eq!(body["bundle_id"], json!("docs/handbook"));
                    MockAction::json(
                        200,
                        &json!({
                            "items": [{
                                "bundle_version": "v2",
                                "previous_version": "v1",
                                "first_seen_at": now_str
                            }]
                        }),
                    )
                }
                p if p.ends_with("/delete") => {
                    assert_eq!(body["bundle_id"], json!("docs/handbook"));
                    assert_eq!(body["bundle_version"], json!("v2"));
                    MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": true }))
                }
                p if p.ends_with("/delete-bundle") => {
                    assert_eq!(body["bundle_id"], json!("docs/handbook"));
                    MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": true }))
                }
                _ => MockAction::json(404, &json!({ "kind": "not_found", "detail": "missing" })),
            }
        }
    })
    .await;

    let client_key = Keyring::single(Keyring::generate_key());
    let cache_override_key = Keyring::single(Keyring::generate_key());

    let client = Client::builder()
        .endpoint(server.url())
        .keyring(client_key)
        .build()
        .unwrap();

    let cache = client
        .cache(cache_id)
        .with_keyring(cache_override_key.clone())
        .with_default_ttl(Duration::from_secs(7200));
    assert_eq!(cache.cache_id(), cache_id);

    let bundle = cache.bundle("docs/handbook").version("v2");
    assert_eq!(bundle.cache_id(), cache_id);
    assert_eq!(bundle.bundle_id(), "docs/handbook");
    assert_eq!(bundle.bundle_version(), Some("v2"));

    // bundle.set applies default_ttl (7200s) and encrypts with cache_override_key (NOT client_key).
    let set_resp = bundle.set("PTO policy?", "Unlimited PTO").await.unwrap();
    assert!(set_resp.stored);

    let recorded = captured_sets.lock().await[0].clone();
    assert_eq!(recorded["bundle_id"], json!("docs/handbook"));
    assert_eq!(recorded["bundle_version"], json!("v2"));
    assert_eq!(recorded["expire_in_seconds"], json!(7200));
    assert_eq!(recorded["answer_encrypted"], json!(true));

    // Verify wire ciphertext decrypts with cache_override_key.
    let cipher_b64 = recorded["answer"].as_str().unwrap();
    let raw = BASE64_STD.decode(cipher_b64).unwrap();
    let plain = semcache_sdk::decrypt(
        &cache_override_key,
        &EnvelopeBinding {
            cache_id,
            bundle_id: "docs/handbook",
            bundle_version: "v2",
            question: "PTO policy?",
        },
        &raw,
    )
    .expect("must encrypt with CacheHandle override keyring");
    assert_eq!(plain, "Unlimited PTO");

    // bundle.get_with decrypts using cache_override_key.
    let got = bundle
        .get_with(
            "PTO policy?",
            &BundleGetOptions::default().k(1).consistent(true),
        )
        .await
        .unwrap();
    assert_eq!(got.candidates[0].answer, "Unlimited PTO");

    // bundle.set_with explicit expire_at overrides default_ttl (expire_in_seconds must be omitted!).
    let exp = Utc.with_ymd_and_hms(2027, 5, 1, 0, 0, 0).unwrap();
    bundle
        .set_with(
            "PTO policy?",
            "Updated PTO",
            &BundleSetOptions::default().expire_at(exp),
        )
        .await
        .unwrap();
    let recorded2 = captured_sets.lock().await[1].clone();
    assert!(recorded2.get("expire_in_seconds").is_none());
    assert!(recorded2.get("expire_at").is_some());

    // bundle.diff, list_entries, iter_entries, versions, iter_versions, delete, delete_all.
    let diff = bundle.diff("v2", "v3", "PTO policy?").await.unwrap();
    assert_eq!(diff.from.candidate.unwrap().answer, "Updated PTO");
    assert_eq!(diff.answer_changed, None);

    let listed = bundle
        .list_entries(&ListEntriesRequest::new().include_answers(true))
        .await
        .unwrap();
    assert_eq!(listed.items[0].answer.as_deref(), Some("Updated PTO"));

    let iterated = bundle
        .iter_entries(ListEntriesRequest::new().include_answers(true))
        .collect_all()
        .await
        .unwrap();
    assert_eq!(iterated.len(), 1);
    assert_eq!(iterated[0].answer.as_deref(), Some("Updated PTO"));

    // all_versions=true on a version-pinned BundleHandle must omit bundle_version on the wire.
    let all_ver_listed = bundle
        .list_entries(
            &ListEntriesRequest::new()
                .all_versions(true)
                .include_answers(true),
        )
        .await
        .unwrap();
    assert_eq!(all_ver_listed.items.len(), 1);
    let all_ver_iter = bundle
        .iter_entries(
            ListEntriesRequest::new()
                .all_versions(true)
                .include_answers(true),
        )
        .collect_all()
        .await
        .unwrap();
    assert_eq!(all_ver_iter.len(), 1);

    let vers = bundle.versions(Some(10), None).await.unwrap();
    assert_eq!(vers.items[0].bundle_version, "v2");

    let vers_all = bundle.iter_versions(Some(10)).collect_all().await.unwrap();
    assert_eq!(vers_all.len(), 1);

    assert!(bundle.delete("PTO policy?").await.unwrap().deleted);
    assert!(bundle.delete_all().await.unwrap().deleted);

    // bundle_versioned convenience constructor.
    let bv = cache.bundle_versioned("docs/handbook", "v9");
    assert_eq!(bv.bundle_version(), Some("v9"));
}

#[tokio::test]
async fn should_handle_all_get_or_set_paths_hits_misses_ttl_degradation_and_errors() {
    let cache_id = Uuid::new_v4();
    let mode = Arc::new(Mutex::new("hit".to_owned()));
    let last_get = Arc::new(Mutex::new(None::<serde_json::Value>));
    let last_set = Arc::new(Mutex::new(None::<serde_json::Value>));
    let set_count = Arc::new(AtomicUsize::new(0));

    let mode_srv = Arc::clone(&mode);
    let get_srv = Arc::clone(&last_get);
    let set_srv = Arc::clone(&last_set);
    let set_cnt_srv = Arc::clone(&set_count);

    let server = MockServer::start(move |req: RecordedRequest| {
        let mode = Arc::clone(&mode_srv);
        let last_get = Arc::clone(&get_srv);
        let last_set = Arc::clone(&set_srv);
        let set_count = Arc::clone(&set_cnt_srv);
        async move {
            let body = req.json_body();
            let cur_mode = mode.lock().await.clone();
            if req.path.ends_with("/get") {
                *last_get.lock().await = Some(body);
                match cur_mode.as_str() {
                    "hit" => MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": false,
                            "candidates": [{
                                "question": "What is revenue?",
                                "answer": "$10M",
                                "etag": "e-hit",
                                "revision": 4,
                                "probability": 0.96,
                                "matched_by": "meaning"
                            }]
                        }),
                    ),
                    "miss" | "set_fails" => MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": false,
                            "candidates": [],
                            "reason": "no_match"
                        }),
                    ),
                    "slow_get" => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        MockAction::json(200, &json!({}))
                    }
                    "503_get" => MockAction::json(
                        503,
                        &json!({ "kind": "unavailable", "detail": "backend down" }),
                    ),
                    "429_get" => MockAction::json_with_headers(
                        429,
                        &json!({ "kind": "rate_limited", "detail": "too many requests" }),
                        vec![("Retry-After", "5".to_owned())],
                    ),
                    "400_get" => MockAction::json(
                        400,
                        &json!({ "kind": "invalid_input", "detail": "bad question" }),
                    ),
                    "401_get" => MockAction::json(
                        401,
                        &json!({ "kind": "unauthorized", "detail": "bad key" }),
                    ),
                    "403_get" => {
                        MockAction::json(403, &json!({ "kind": "forbidden", "detail": "denied" }))
                    }
                    "404_get" => MockAction::json(
                        404,
                        &json!({ "kind": "not_found", "detail": "cache missing" }),
                    ),
                    "421_get" => MockAction::json(
                        421,
                        &json!({
                            "kind": "wrong_region",
                            "detail": "wrong region",
                            "region": "eu-central-1",
                            "endpoint": "https://eu-central-1.api.semcache.io"
                        }),
                    ),
                    _ => unreachable!(),
                }
            } else if req.path.ends_with("/set") {
                set_count.fetch_add(1, Ordering::SeqCst);
                *last_set.lock().await = Some(body);
                if cur_mode == "set_fails" {
                    MockAction::json(
                        409,
                        &json!({ "kind": "conflict", "detail": "storage limit reached" }),
                    )
                } else {
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "stored": true,
                            "etag": "e-new",
                            "revision": 7
                        }),
                    )
                }
            } else {
                MockAction::json(404, &json!({}))
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .get_timeout(Duration::from_millis(80))
        .retry(RetryPolicy {
            max_attempts: 1,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    let cache = client.cache(cache_id).with_default_expire_in_seconds(1800);
    let bundle = cache.bundle("docs/report").version("v1");

    // 1. Hit: k = 1 sent, produce NOT called.
    let produced_flag = Arc::new(AtomicBool::new(false));
    let flag_c = Arc::clone(&produced_flag);
    let hit = bundle
        .get_or_set_with(
            "Revenue?",
            &BundleGetOrSetOptions::default().consistent(true),
            || async move {
                flag_c.store(true, Ordering::SeqCst);
                Ok(ProducedAnswer::new("should not run"))
            },
        )
        .await
        .unwrap();
    assert!(!produced_flag.load(Ordering::SeqCst));
    assert!(hit.is_hit());
    assert!(!hit.is_degraded());
    assert_eq!(hit.answer(), "$10M");
    let get_wire = last_get.lock().await.clone().unwrap();
    assert_eq!(get_wire["k"], json!(1));
    assert!(get_wire.get("threshold").is_none());
    assert_eq!(get_wire["consistent"], json!(true));
    match hit {
        GetOrSetOutcome::Hit {
            matched_question,
            etag,
            revision,
            matched_by,
            ..
        } => {
            assert_eq!(matched_question, "What is revenue?");
            assert_eq!(etag, "e-hit");
            assert_eq!(revision, 4);
            assert_eq!(matched_by, MatchedBy::Meaning);
        }
        GetOrSetOutcome::Miss { .. } => panic!("expected Hit"),
    }

    // 2. Normal miss with cacheable=true falls back to CacheHandle default TTL (1800s).
    *mode.lock().await = "miss".to_owned();
    let miss_default = bundle
        .get_or_set("Margins?", || async { Ok(ProducedAnswer::new("62%")) })
        .await
        .unwrap();
    match miss_default {
        GetOrSetOutcome::Miss {
            answer,
            stored,
            degraded,
            revision,
            degrade_error,
            store_error,
        } => {
            assert_eq!(answer, "62%");
            assert!(stored);
            assert!(!degraded);
            assert_eq!(revision, Some(7));
            assert!(degrade_error.is_none());
            assert!(store_error.is_none());
        }
        GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
    }
    let set_wire = last_set.lock().await.clone().unwrap();
    assert_eq!(set_wire["expire_in_seconds"], json!(1800));
    assert!(set_wire.get("expire_at").is_none());

    // 3. Normal miss with explicit expire_in_seconds and expire_in(Duration) override default TTL.
    let _ = bundle
        .get_or_set("Cash?", || async {
            Ok(ProducedAnswer::new("$5M").expire_in_seconds(120))
        })
        .await
        .unwrap();
    assert_eq!(
        last_set.lock().await.as_ref().unwrap()["expire_in_seconds"],
        json!(120)
    );
    let _ = bundle
        .get_or_set("Debt?", || async {
            Ok(ProducedAnswer::new("$1M").expire_in(Duration::from_secs(45)))
        })
        .await
        .unwrap();
    assert_eq!(
        last_set.lock().await.as_ref().unwrap()["expire_in_seconds"],
        json!(45)
    );

    // 4. Normal miss with explicit expire_at overrides default TTL (no expire_in_seconds sent).
    let exp_at = Utc.with_ymd_and_hms(2027, 6, 1, 0, 0, 0).unwrap();
    let _ = bundle
        .get_or_set("Guidance?", || async move {
            Ok(ProducedAnswer::new("$50M").expire_at(exp_at))
        })
        .await
        .unwrap();
    let set_exp_wire = last_set.lock().await.clone().unwrap();
    assert!(set_exp_wire.get("expire_in_seconds").is_none());
    assert!(set_exp_wire.get("expire_at").is_some());

    // 5. Normal miss with cacheable=false skips /set completely.
    let sets_before = set_count.load(Ordering::SeqCst);
    let uncacheable = bundle
        .get_or_set("Unknown?", || async {
            Ok(ProducedAnswer::new("I cannot tell").uncacheable())
        })
        .await
        .unwrap();
    assert_eq!(set_count.load(Ordering::SeqCst), sets_before);
    match uncacheable {
        GetOrSetOutcome::Miss {
            answer,
            stored,
            degraded,
            revision,
            degrade_error,
            store_error,
        } => {
            assert_eq!(answer, "I cannot tell");
            assert!(!stored);
            assert!(!degraded);
            assert_eq!(revision, None);
            assert!(degrade_error.is_none());
            assert!(store_error.is_none());
        }
        GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
    }

    // 6. Degradable timeout on /get: degrades cleanly, skips /set, populates degrade_error.
    *mode.lock().await = "slow_get".to_owned();
    let sets_before = set_count.load(Ordering::SeqCst);
    let degraded_timeout = bundle
        .get_or_set("Slow lookup?", || async {
            Ok(ProducedAnswer::new("fresh from LLM"))
        })
        .await
        .unwrap();
    assert_eq!(set_count.load(Ordering::SeqCst), sets_before);
    assert!(degraded_timeout.is_degraded());
    match degraded_timeout {
        GetOrSetOutcome::Miss {
            answer,
            stored,
            degraded,
            revision,
            degrade_error,
            store_error,
        } => {
            assert_eq!(answer, "fresh from LLM");
            assert!(!stored);
            assert!(degraded);
            assert_eq!(revision, None);
            assert_eq!(degrade_error.unwrap().kind, ErrorKind::DeadlineExceeded);
            assert!(store_error.is_none());
        }
        GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
    }

    // 7. Degradable 503 and 429 on /get: degrade cleanly, skip /set, populate degrade_error.
    for (m, expected_kind) in [
        ("503_get", ErrorKind::Unavailable),
        ("429_get", ErrorKind::RateLimited),
    ] {
        *mode.lock().await = m.to_owned();
        let sets_before = set_count.load(Ordering::SeqCst);
        let degraded_res = cache
            .get_or_set(&GetOrSetRequest::new("docs/report", m), || async {
                Ok(ProducedAnswer::new("fallback answer"))
            })
            .await
            .unwrap();
        assert_eq!(set_count.load(Ordering::SeqCst), sets_before);
        match degraded_res {
            GetOrSetOutcome::Miss {
                degraded,
                stored,
                degrade_error,
                store_error,
                ..
            } => {
                assert!(degraded);
                assert!(!stored);
                assert_eq!(degrade_error.unwrap().kind, expected_kind);
                assert!(store_error.is_none());
            }
            GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
        }
    }

    // 8. Normal miss where best-effort /set fails: returns answer and populates store_error.
    *mode.lock().await = "set_fails".to_owned();
    let store_failed = bundle
        .get_or_set("Store fails?", || async {
            Ok(ProducedAnswer::new("valuable LLM output"))
        })
        .await
        .unwrap();
    match store_failed {
        GetOrSetOutcome::Miss {
            answer,
            stored,
            degraded,
            revision,
            degrade_error,
            store_error,
        } => {
            assert_eq!(answer, "valuable LLM output");
            assert!(!stored);
            assert!(!degraded);
            assert_eq!(revision, None);
            assert!(degrade_error.is_none());
            let serr = store_error.expect("store_error populated");
            assert_eq!(serr.kind, ErrorKind::Conflict);
            assert_eq!(serr.status, 409);
        }
        GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
    }

    // 9. Non-degradable 400, 401, 403, 404, 421 return Err immediately without calling produce().
    for (m, expected_kind) in [
        ("400_get", ErrorKind::InvalidInput),
        ("401_get", ErrorKind::Unauthorized),
        ("403_get", ErrorKind::Forbidden),
        ("404_get", ErrorKind::NotFound),
        ("421_get", ErrorKind::WrongRegion),
    ] {
        *mode.lock().await = m.to_owned();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_c = Arc::clone(&ran);
        let err = bundle
            .get_or_set("Fail fast?", || async move {
                ran_c.store(true, Ordering::SeqCst);
                Ok(ProducedAnswer::new("never"))
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind, expected_kind);
        assert!(
            !ran.load(Ordering::SeqCst),
            "produce must not run on non-degradable error {m}"
        );
    }
}

#[tokio::test]
async fn should_auto_paginate_entries_bundles_and_versions_and_guard_cursor_loops() {
    let cache_id = Uuid::new_v4();
    let now_str = "2026-06-01T12:00:00Z";
    let key = Keyring::single(Keyring::generate_key());

    let enc_a = BASE64_STD.encode(
        encrypt(
            &key,
            &EnvelopeBinding {
                cache_id,
                bundle_id: "b1",
                bundle_version: "v1",
                question: "q1",
            },
            "answer-1",
        )
        .unwrap(),
    );
    let enc_b = BASE64_STD.encode(
        encrypt(
            &key,
            &EnvelopeBinding {
                cache_id,
                bundle_id: "b1",
                bundle_version: "v1",
                question: "q2",
            },
            "answer-2",
        )
        .unwrap(),
    );

    let version_calls = Arc::new(AtomicUsize::new(0));
    let vc_srv = Arc::clone(&version_calls);

    let server = MockServer::start(move |req: RecordedRequest| {
        let enc_a = enc_a.clone();
        let enc_b = enc_b.clone();
        let vc = Arc::clone(&vc_srv);
        async move {
            let body = req.json_body();
            let cursor = body.get("cursor").and_then(|v| v.as_str());
            if req.path.ends_with("/entries") {
                // Page 1 -> item q1 + cursor "p2"
                // Page 2 -> empty items + cursor "p3" (tests skipping empty middle page!)
                // Page 3 -> item q2 + empty cursor "" (tests empty cursor termination!)
                match cursor {
                    None => MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "items": [{
                                "id": Uuid::new_v4(),
                                "bundle_id": "b1",
                                "bundle_version": "v1",
                                "question": "q1",
                                "answer": enc_a,
                                "answer_bytes": 8,
                                "etag": "e1",
                                "revision": 1,
                                "created_at": now_str,
                                "updated_at": now_str
                            }],
                            "next_cursor": "p2"
                        }),
                    ),
                    Some("p2") => MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "items": [],
                            "next_cursor": "p3"
                        }),
                    ),
                    Some("p3") => MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "items": [{
                                "id": Uuid::new_v4(),
                                "bundle_id": "b1",
                                "bundle_version": "v1",
                                "question": "q2",
                                "answer": enc_b,
                                "answer_bytes": 8,
                                "etag": "e2",
                                "revision": 1,
                                "created_at": now_str,
                                "updated_at": now_str
                            }],
                            "next_cursor": ""
                        }),
                    ),
                    _ => panic!("unexpected entries cursor: {cursor:?}"),
                }
            } else if req.path.ends_with("/bundles") {
                match cursor {
                    None => MockAction::json(
                        200,
                        &json!({
                            "items": [{
                                "bundle_id": "b1",
                                "created_at": now_str,
                                "version_count": 1,
                                "entry_count": 2
                            }],
                            "next_cursor": "b-next"
                        }),
                    ),
                    Some("b-next") => MockAction::json(
                        200,
                        &json!({
                            "items": [{
                                "bundle_id": "b2",
                                "created_at": now_str,
                                "version_count": 3,
                                "entry_count": 5
                            }],
                            "next_cursor": null
                        }),
                    ),
                    _ => panic!("unexpected bundles cursor: {cursor:?}"),
                }
            } else if req.path.ends_with("/versions") {
                // Deliberately loops cursors: None -> "c1" -> "c2" -> "c1" (must stop cleanly!).
                vc.fetch_add(1, Ordering::SeqCst);
                match cursor {
                    None => MockAction::json(
                        200,
                        &json!({
                            "items": [{ "bundle_version": "v3", "first_seen_at": now_str }],
                            "next_cursor": "c1"
                        }),
                    ),
                    Some("c1") => MockAction::json(
                        200,
                        &json!({
                            "items": [{ "bundle_version": "v2", "first_seen_at": now_str }],
                            "next_cursor": "c2"
                        }),
                    ),
                    Some("c2") => MockAction::json(
                        200,
                        &json!({
                            "items": [{ "bundle_version": "v1", "first_seen_at": now_str }],
                            "next_cursor": "c1"
                        }),
                    ),
                    _ => panic!("unexpected versions cursor"),
                }
            } else {
                MockAction::json(404, &json!({}))
            }
        }
    })
    .await;

    let client = Client::builder().endpoint(server.url()).build().unwrap();
    let cache = client.cache(cache_id).with_keyring(key);

    // EntriesPager: multi-page + empty middle page + empty cursor termination + decryption.
    let mut entries_pager = cache.entries_pager(ListEntriesRequest::new().include_answers(true));
    let first = entries_pager.next_item().await.unwrap().unwrap();
    let second = entries_pager.next_item().await.unwrap().unwrap();
    let end = entries_pager.next_item().await.unwrap();
    assert_eq!(first.question, "q1");
    assert_eq!(first.answer.as_deref(), Some("answer-1"));
    assert_eq!(second.question, "q2");
    assert_eq!(second.answer.as_deref(), Some("answer-2"));
    assert!(end.is_none());

    // BundlesPager: collect_all across 2 pages.
    let bundles = cache
        .iter_bundles(ListBundlesRequest::new().limit(1))
        .collect_all()
        .await
        .unwrap();
    assert_eq!(bundles.len(), 2);
    assert_eq!(bundles[0].bundle_id, "b1");
    assert_eq!(bundles[1].bundle_id, "b2");

    // VersionsPager: guards against repeated cursor ("c1") loop without hanging!
    let versions = cache
        .iter_bundle_versions(VersionsRequest::new("b1"))
        .collect_all()
        .await
        .unwrap();
    assert_eq!(versions.len(), 3);
    assert_eq!(versions[0].bundle_version, "v3");
    assert_eq!(versions[2].bundle_version, "v1");
    assert_eq!(version_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn should_delete_bundles_with_bounded_concurrency_order_and_partial_errors() {
    let cache_id = Uuid::new_v4();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let cur_srv = Arc::clone(&in_flight);
    let max_srv = Arc::clone(&max_in_flight);

    let server = MockServer::start(move |req: RecordedRequest| {
        let cur = Arc::clone(&cur_srv);
        let max = Arc::clone(&max_srv);
        async move {
            let now_active = cur.fetch_add(1, Ordering::SeqCst) + 1;
            max.fetch_max(now_active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            cur.fetch_sub(1, Ordering::SeqCst);

            let body = req.json_body();
            let bid = body["bundle_id"].as_str().unwrap();
            if bid == "bundle-fail" {
                MockAction::json(
                    403,
                    &json!({ "kind": "forbidden", "detail": "access denied" }),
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
            max_attempts: 1,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    let targets = [
        "bundle-0",
        "bundle-1",
        "bundle-fail",
        "bundle-3",
        "bundle-4",
        "bundle-5",
        "bundle-6",
        "bundle-7",
    ];
    let results = client
        .cache(cache_id)
        .delete_bundles(targets, Some(3))
        .await;

    assert_eq!(results.len(), targets.len());
    for (i, expected_id) in targets.iter().enumerate() {
        assert_eq!(results[i].bundle_id, *expected_id);
        if *expected_id == "bundle-fail" {
            assert_eq!(results[i].deleted, None);
            assert_eq!(
                results[i].error.as_ref().unwrap().kind,
                ErrorKind::Forbidden
            );
        } else {
            assert_eq!(results[i].deleted, Some(true));
            assert!(results[i].error.is_none());
        }
    }

    let peak = max_in_flight.load(Ordering::SeqCst);
    assert!(peak <= 3, "in-flight concurrency exceeded limit 3: {peak}");
    assert!(
        peak >= 2,
        "expected concurrent execution with limit=3, observed peak={peak}"
    );
}

#[tokio::test]
async fn should_deduplicate_bundle_ids_in_delete_bundles_preserving_order() {
    let cache_id = Uuid::new_v4();
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);

    let server = MockServer::start(move |req: RecordedRequest| {
        let seen_c = Arc::clone(&seen_srv);
        async move {
            let bid = req.json_body()["bundle_id"].as_str().unwrap().to_owned();
            seen_c.lock().await.push(bid);
            MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": true }))
        }
    })
    .await;

    let client = Client::builder().endpoint(server.url()).build().unwrap();
    let results = client
        .delete_bundles(cache_id, ["b2", "b1", "b2", "b3", "b1"], Some(4))
        .await;

    let returned_ids: Vec<&str> = results.iter().map(|r| r.bundle_id.as_str()).collect();
    assert_eq!(returned_ids, vec!["b2", "b1", "b3"]);
    assert_eq!(seen.lock().await.len(), 3);
}

#[tokio::test]
async fn should_handle_sdk02_sdk03_sdk04_sdk10_sdk14_in_get_or_set() {
    let cache_id = Uuid::new_v4();
    let mode = Arc::new(Mutex::new("miss".to_owned()));
    let get_hits = Arc::new(AtomicUsize::new(0));
    let set_hits = Arc::new(AtomicUsize::new(0));

    let mode_srv = Arc::clone(&mode);
    let get_srv = Arc::clone(&get_hits);
    let set_srv = Arc::clone(&set_hits);

    let server = MockServer::start(move |req: RecordedRequest| {
        let mode_c = Arc::clone(&mode_srv);
        let get_c = Arc::clone(&get_srv);
        let set_c = Arc::clone(&set_srv);
        async move {
            let cur = mode_c.lock().await.clone();
            if req.path.ends_with("/get") {
                get_c.fetch_add(1, Ordering::SeqCst);
                match cur.as_str() {
                    "500" => MockAction::json(
                        500,
                        &json!({ "kind": "internal", "detail": "server panic" }),
                    ),
                    "bad_json" => MockAction::Response {
                        status: 200,
                        reason: "OK",
                        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                        body: b"not-json{".to_vec(),
                    },
                    "encrypted_missing_key" => MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": true,
                            "candidates": []
                        }),
                    ),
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
            } else {
                set_c.fetch_add(1, Ordering::SeqCst);
                if cur == "slow_set" {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                if cur == "503_set" {
                    return MockAction::json(
                        503,
                        &json!({ "kind": "unavailable", "detail": "try later" }),
                    );
                }
                MockAction::json(
                    200,
                    &json!({ "cache_id": cache_id, "stored": true, "etag": "e1", "revision": 1 }),
                )
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .call_timeout(Duration::from_secs(5))
        .get_timeout(Duration::from_millis(80))
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();
    let bundle = client.cache(cache_id).bundle("b1");

    // SDK-02: >4096 Unicode chars skips cache completely; 4096 4-byte emoji chars hits cache.
    let too_long = "a".repeat(semcache_sdk::MAX_QUESTION_CHARS + 1);
    let skipped = bundle
        .get_or_set(too_long, || async { Ok(ProducedAnswer::new("live")) })
        .await
        .unwrap();
    assert_eq!(skipped.answer(), "live");
    assert_eq!(get_hits.load(Ordering::SeqCst), 0);
    assert_eq!(set_hits.load(Ordering::SeqCst), 0);

    let exact_4096_emojis = "😀".repeat(semcache_sdk::MAX_QUESTION_CHARS);
    let _ = bundle
        .get_or_set(exact_4096_emojis, || async {
            Ok(ProducedAnswer::new("stored"))
        })
        .await
        .unwrap();
    assert_eq!(get_hits.load(Ordering::SeqCst), 1);
    assert_eq!(set_hits.load(Ordering::SeqCst), 1);

    // SDK-10: Blank/whitespace answers skip /set.
    let sets_before = set_hits.load(Ordering::SeqCst);
    let blank = bundle
        .get_or_set("Blank?", || async { Ok(ProducedAnswer::new("   \n\t  ")) })
        .await
        .unwrap();
    assert_eq!(set_hits.load(Ordering::SeqCst), sets_before);
    match blank {
        GetOrSetOutcome::Miss {
            stored,
            store_error,
            ..
        } => {
            assert!(!stored);
            assert!(store_error.is_none());
        }
        GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
    }

    // SDK-04: HTTP 500 and malformed 200 JSON degrade cleanly to produce().
    for m in ["500", "bad_json"] {
        *mode.lock().await = m.to_owned();
        let res = bundle
            .get_or_set("Degrade?", || async { Ok(ProducedAnswer::new("fallback")) })
            .await
            .unwrap();
        assert!(res.is_degraded(), "mode {m} must degrade");
        assert_eq!(res.answer(), "fallback");
    }

    // SDK-03: Encrypted cache without keyring fails fast (does NOT degrade or call produce).
    *mode.lock().await = "encrypted_missing_key".to_owned();
    let ran = Arc::new(AtomicBool::new(false));
    let ran_c = Arc::clone(&ran);
    let err = bundle
        .get_or_set("Secret?", || async move {
            ran_c.store(true, Ordering::SeqCst);
            Ok(ProducedAnswer::new("never"))
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert!(!ran.load(Ordering::SeqCst));

    // SDK-14: Best-effort /set is bounded by get_timeout (80ms, not 5s) and never retried on 503.
    *mode.lock().await = "slow_set".to_owned();
    let started = tokio::time::Instant::now();
    let slow_out = bundle
        .get_or_set("Slow set?", || async {
            Ok(ProducedAnswer::new("fast-out"))
        })
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "best-effort set must use get_timeout, not call_timeout"
    );
    match slow_out {
        GetOrSetOutcome::Miss {
            answer,
            stored,
            store_error,
            ..
        } => {
            assert_eq!(answer, "fast-out");
            assert!(!stored);
            assert_eq!(store_error.unwrap().kind, ErrorKind::DeadlineExceeded);
        }
        GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
    }

    *mode.lock().await = "503_set".to_owned();
    let sets_before = set_hits.load(Ordering::SeqCst);
    let out_503 = bundle
        .get_or_set("No retry set?", || async { Ok(ProducedAnswer::new("ok")) })
        .await
        .unwrap();
    assert_eq!(set_hits.load(Ordering::SeqCst), sets_before + 1);
    match out_503 {
        GetOrSetOutcome::Miss { store_error, .. } => {
            assert_eq!(store_error.unwrap().kind, ErrorKind::Unavailable);
        }
        GetOrSetOutcome::Hit { .. } => panic!("expected Miss"),
    }
}

#[tokio::test]
async fn should_forward_delete_if_revision_on_cache_and_bundle_handles() {
    use tokio::sync::Mutex;

    let cache_id = Uuid::new_v4();
    let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);

    let server = MockServer::start(move |req: RecordedRequest| {
        let captured_c = Arc::clone(&captured_srv);
        async move {
            let body = req.json_body();
            captured_c.lock().await.push(body.clone());
            let deleted = body.get("if_revision").and_then(|v| v.as_u64()) != Some(7);
            MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": deleted }))
        }
    })
    .await;

    let client = Client::builder().endpoint(server.url()).build().unwrap();
    let cache = client.cache(cache_id);
    let bundle = cache.bundle_versioned("  policy / α  ", " v2 ");

    let stale = bundle
        .delete_if_revision("  Refund window?  ", 7)
        .await
        .unwrap();
    assert!(!stale.deleted);

    let ok = cache
        .delete_if_revision(
            &DeleteRequest::new("  policy / α  ", "  Refund window?  ").bundle_version(" v2 "),
            8,
        )
        .await
        .unwrap();
    assert!(ok.deleted);

    let sent = captured.lock().await;
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["bundle_id"], "  policy / α  ");
    assert_eq!(sent[0]["bundle_version"], " v2 ");
    assert_eq!(sent[0]["question"], "  Refund window?  ");
    assert_eq!(sent[0]["if_revision"], 7);
    assert_eq!(sent[1]["if_revision"], 8);
}
