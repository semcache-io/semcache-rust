mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde_json::json;
use tokio::sync::Mutex;
use uuid::Uuid;

use common::{MockAction, MockServer, RecordedRequest};
use semcache_sdk::{
    Actor, ActorKind, BundleGetOptions, BundleGetOrSetOptions, BundleSetOptions,
    BundleSummaryRecord, BundleVersionRecord, Candidate, Client, DeleteVersionRequest,
    DocumentDiffStatus, DocumentManifestEntry, EntryProvenance, EntryRecord, EnvelopeBinding,
    ErrorKind, GetRequest, GetResponse, GoldenApproveRequest, GoldenCopyVersionRequest,
    GoldenFreezeRequest, GoldenHistoryRequest, GoldenListRequest, GoldenLockAction, GoldenLockMeta,
    GoldenLockRequest, GoldenReviewItemStatus, GoldenReviewRequest, GoldenReviewResponse,
    GoldenStatusRequest, GoldenStatusResponse, GoldenUnlockRequest, Keyring, MatchedBy,
    ProducedAnswer, RetryPolicy, SetRequest, SourceCitation, StageCandidateHint,
    TextDiffGranularity, TextDiffOp, TrustStatus, UpsertBundleMetadataRequest, encrypt,
};

fn encrypt_for_aad(
    keyring: &Keyring,
    cache_id: Uuid,
    bundle_id: &str,
    bundle_version: &str,
    question: &str,
    plaintext: &str,
) -> String {
    let raw = encrypt(
        keyring,
        &EnvelopeBinding {
            cache_id,
            bundle_id,
            bundle_version,
            question,
        },
        plaintext,
    )
    .expect("encrypt test payload");
    BASE64_STD.encode(raw)
}

#[tokio::test]
async fn should_decrypt_golden_locked_and_aliased_get_responses_using_served_aad() {
    let cache_id = Uuid::new_v4();
    let keyring = Keyring::single(Keyring::generate_key());

    let enc_golden_v1 = encrypt_for_aad(
        &keyring,
        cache_id,
        "docs/policy.pdf",
        "v1",
        "What is the PTO policy?",
        "20 days paid leave (v1 golden)",
    );
    let enc_bypass_v2 = encrypt_for_aad(
        &keyring,
        cache_id,
        "docs/policy.pdf",
        "v2",
        "What is the PTO policy?",
        "25 days paid leave (v2 candidate)",
    );
    let enc_alias_target = encrypt_for_aad(
        &keyring,
        cache_id,
        "canonical/policy.pdf",
        "v1",
        "What is the PTO policy?",
        "Aliased golden answer",
    );
    let enc_legacy_default = encrypt_for_aad(
        &keyring,
        cache_id,
        "legacy/no-served-fields.pdf",
        "default",
        "Legacy question?",
        "Legacy default answer",
    );
    let enc_legacy_explicit = encrypt_for_aad(
        &keyring,
        cache_id,
        "legacy/no-served-fields.pdf",
        "v3",
        "Legacy question?",
        "Legacy v3 answer",
    );

    let enc_v1_srv = enc_golden_v1.clone();
    let enc_v2_srv = enc_bypass_v2.clone();
    let enc_alias_srv = enc_alias_target.clone();
    let enc_def_srv = enc_legacy_default.clone();
    let enc_exp_srv = enc_legacy_explicit.clone();

    let server = MockServer::start(move |req: RecordedRequest| {
        let enc_v1 = enc_v1_srv.clone();
        let enc_v2 = enc_v2_srv.clone();
        let enc_alias = enc_alias_srv.clone();
        let enc_def = enc_def_srv.clone();
        let enc_exp = enc_exp_srv.clone();
        async move {
            let body = req.json_body();
            let bundle_id = body["bundle_id"].as_str().unwrap();
            let bypass = body
                .get("bypass_golden_lock")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            match bundle_id {
                "docs/policy.pdf" if !bypass => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": true,
                        "served_bundle_version": "v1",
                        "golden_lock": {
                            "golden_version": "v1",
                            "bypassed": false
                        },
                        "stage_candidate": {
                            "bundle_version": "v2",
                            "canonical_question": "What is the PTO policy?",
                            "needed": true
                        },
                        "candidates": [{
                            "question": "What is the PTO policy?",
                            "answer": enc_v1,
                            "etag": "etag-v1",
                            "revision": 3,
                            "probability": 0.99,
                            "matched_by": "meaning",
                            "trust_status": "human_verified",
                            "provenance": {
                                "agent": "hr-assistant",
                                "model": "model-a",
                                "citations": [{ "doc": "policy.pdf", "section": "4.1", "page": "12" }]
                            }
                        }]
                    }),
                ),
                "docs/policy.pdf" => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": true,
                        "served_bundle_version": "v2",
                        "golden_lock": {
                            "golden_version": "v1",
                            "bypassed": true
                        },
                        "candidates": [{
                            "question": "What is the PTO policy?",
                            "answer": enc_v2,
                            "etag": "etag-v2",
                            "revision": 4,
                            "probability": 1.0,
                            "matched_by": "exact_text",
                            "trust_status": "auto_cached"
                        }]
                    }),
                ),
                "old-alias/policy.pdf" => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": true,
                        "served_bundle_id": "canonical/policy.pdf",
                        "served_bundle_version": "v1",
                        "golden_lock": {
                            "golden_version": "v1",
                            "bypassed": false
                        },
                        "candidates": [{
                            "question": "What is the PTO policy?",
                            "answer": enc_alias,
                            "etag": "etag-alias",
                            "revision": 2,
                            "probability": 1.0,
                            "matched_by": "exact_text"
                        }]
                    }),
                ),
                "legacy/no-served-fields.pdf" => {
                    let is_v3 = body.get("bundle_version").and_then(|v| v.as_str()) == Some("v3");
                    let answer = if is_v3 { enc_exp } else { enc_def };
                    // Simulates older server omitting served_bundle_version and served_bundle_id,
                    // or returning empty strings.
                    if is_v3 {
                        MockAction::json(
                            200,
                            &json!({
                                "cache_id": cache_id,
                                "encrypted": true,
                                "served_bundle_id": "",
                                "served_bundle_version": "",
                                "candidates": [{
                                    "question": "Legacy question?",
                                    "answer": answer,
                                    "etag": "etag-leg-v3",
                                    "revision": 1,
                                    "probability": 1.0,
                                    "matched_by": "exact_text"
                                }]
                            }),
                        )
                    } else {
                        MockAction::json(
                            200,
                            &json!({
                                "cache_id": cache_id,
                                "encrypted": true,
                                "candidates": [{
                                    "question": "Legacy question?",
                                    "answer": answer,
                                    "etag": "etag-leg-def",
                                    "revision": 1,
                                    "probability": 1.0,
                                    "matched_by": "exact_text"
                                }]
                            }),
                        )
                    }
                }
                _ => MockAction::json(404, &json!({ "kind": "not_found", "detail": "unknown" })),
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .keyring(keyring)
        .build()
        .unwrap();

    // 1. Golden-Locked lookup requesting v2 serves v1 ciphertext and decrypts via served_bundle_version="v1".
    let locked = client
        .get(
            cache_id,
            &GetRequest::new("docs/policy.pdf", "PTO policy?").bundle_version("v2"),
        )
        .await
        .expect("golden-locked get");
    assert_eq!(locked.served_bundle_version, "v1");
    assert_eq!(locked.served_bundle_id, None);
    assert_eq!(
        locked.golden_lock,
        Some(GoldenLockMeta {
            golden_version: "v1".into(),
            bypassed: false
        })
    );
    assert_eq!(
        locked.stage_candidate,
        Some(StageCandidateHint {
            bundle_version: "v2".into(),
            canonical_question: "What is the PTO policy?".into(),
            needed: true
        })
    );
    assert_eq!(locked.candidates.len(), 1);
    assert_eq!(
        locked.candidates[0].answer,
        "20 days paid leave (v1 golden)"
    );
    assert_eq!(
        locked.candidates[0].trust_status,
        TrustStatus::HumanVerified
    );
    assert_eq!(
        locked.candidates[0]
            .provenance
            .as_ref()
            .and_then(|p| p.agent.as_deref()),
        Some("hr-assistant")
    );

    // 2. Bypass Golden Lock requesting v2 serves v2 ciphertext and decrypts via served_bundle_version="v2".
    let bypassed = client
        .get(
            cache_id,
            &GetRequest::new("docs/policy.pdf", "PTO policy?")
                .bundle_version("v2")
                .bypass_golden_lock(true),
        )
        .await
        .expect("bypassed get");
    assert_eq!(bypassed.served_bundle_version, "v2");
    assert_eq!(
        bypassed.golden_lock,
        Some(GoldenLockMeta {
            golden_version: "v1".into(),
            bypassed: true
        })
    );
    assert_eq!(bypassed.candidates.len(), 1);
    assert_eq!(
        bypassed.candidates[0].answer,
        "25 days paid leave (v2 candidate)"
    );

    // 3. Merge alias + Golden Lock decrypts via served_bundle_id="canonical/policy.pdf" and served_bundle_version="v1".
    let aliased = client
        .get(
            cache_id,
            &GetRequest::new("old-alias/policy.pdf", "PTO policy?").bundle_version("v2"),
        )
        .await
        .expect("aliased get");
    assert_eq!(
        aliased.served_bundle_id.as_deref(),
        Some("canonical/policy.pdf")
    );
    assert_eq!(aliased.served_bundle_version, "v1");
    assert_eq!(aliased.candidates.len(), 1);
    assert_eq!(aliased.candidates[0].answer, "Aliased golden answer");

    // 4. Legacy server omitting served_bundle_id/served_bundle_version falls back to request bundle + "default".
    let leg_def = client
        .get(
            cache_id,
            &GetRequest::new("legacy/no-served-fields.pdf", "Legacy question?"),
        )
        .await
        .expect("legacy default get");
    assert_eq!(leg_def.served_bundle_version, "");
    assert_eq!(leg_def.candidates.len(), 1);
    assert_eq!(leg_def.candidates[0].answer, "Legacy default answer");

    // 5. Empty served_bundle_id / served_bundle_version strings fall back to request bundle_id + bundle_version.
    let leg_v3 = client
        .get(
            cache_id,
            &GetRequest::new("legacy/no-served-fields.pdf", "Legacy question?")
                .bundle_version("v3"),
        )
        .await
        .expect("legacy v3 get");
    assert_eq!(leg_v3.candidates.len(), 1);
    assert_eq!(leg_v3.candidates[0].answer, "Legacy v3 answer");
}

#[tokio::test]
async fn should_decode_rfc9457_problem_code_and_not_retry_conflicts() {
    let cache_id = Uuid::new_v4();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = MockServer::start(move |req: RecordedRequest| {
        let hits_c = Arc::clone(&hits_srv);
        async move {
            hits_c.fetch_add(1, Ordering::SeqCst);
            let body = req.json_body();
            let q = body["question"].as_str().unwrap_or("");
            match q {
                "locked" => MockAction::json(
                    409,
                    &json!({
                        "type": "https://semcache.io/problems/conflict",
                        "title": "Conflict",
                        "status": 409,
                        "detail": "golden_locked: cannot write to locked golden version",
                        "kind": "conflict",
                        "code": "golden_locked",
                        "request_id": "req-conflict-1"
                    }),
                ),
                "empty_code" => MockAction::json(
                    409,
                    &json!({
                        "status": 409,
                        "detail": "generic conflict",
                        "kind": "conflict",
                        "code": ""
                    }),
                ),
                _ => MockAction::json(
                    409,
                    &json!({
                        "status": 409,
                        "detail": "no code present",
                        "kind": "conflict"
                    }),
                ),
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

    let err = client
        .set(cache_id, &SetRequest::new("b1", "locked", "A"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Conflict);
    assert_eq!(err.status, 409);
    assert_eq!(err.code(), Some("golden_locked"));
    assert_eq!(err.code.as_deref(), Some("golden_locked"));
    assert_eq!(err.request_id.as_deref(), Some("req-conflict-1"));
    assert!(!err.is_retryable());
    assert!(!err.is_degradable());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let err_empty = client
        .set(cache_id, &SetRequest::new("b1", "empty_code", "A"))
        .await
        .unwrap_err();
    assert_eq!(err_empty.code(), None);

    let err_missing = client
        .set(cache_id, &SetRequest::new("b1", "missing", "A"))
        .await
        .unwrap_err();
    assert_eq!(err_missing.code(), None);
}

#[tokio::test]
async fn should_exercise_all_twelve_golden_lock_and_metadata_endpoints_and_review_decryption() {
    let cache_id = Uuid::new_v4();
    let hist_id = Uuid::new_v4();
    let now_str = "2026-12-27T11:00:00Z";
    let keyring = Keyring::single(Keyring::generate_key());

    let enc_golden_ans = encrypt_for_aad(
        &keyring,
        cache_id,
        "docs/handbook",
        "v1",
        "What is PTO?",
        "15 days",
    );
    let enc_cand_ans = encrypt_for_aad(
        &keyring,
        cache_id,
        "docs/handbook",
        "v2",
        "What is PTO?",
        "20 days",
    );

    type RecordedCalls = Arc<Mutex<Vec<(String, serde_json::Value, Option<String>)>>>;

    let seen_paths: RecordedCalls = Arc::new(Mutex::new(Vec::new()));
    let fail_delete_ver_once = Arc::new(AtomicBool::new(true));
    let fail_lock_503 = Arc::new(AtomicBool::new(false));
    let review_encrypted = Arc::new(AtomicBool::new(true));

    let seen_srv = Arc::clone(&seen_paths);
    let fail_del_srv = Arc::clone(&fail_delete_ver_once);
    let fail_lock_srv = Arc::clone(&fail_lock_503);
    let rev_enc_srv = Arc::clone(&review_encrypted);
    let enc_g_srv = enc_golden_ans.clone();
    let enc_c_srv = enc_cand_ans.clone();

    let server = MockServer::start(move |req: RecordedRequest| {
        let seen = Arc::clone(&seen_srv);
        let fail_del = Arc::clone(&fail_del_srv);
        let fail_lock = Arc::clone(&fail_lock_srv);
        let rev_enc = Arc::clone(&rev_enc_srv);
        let enc_g = enc_g_srv.clone();
        let enc_c = enc_c_srv.clone();
        async move {
            let body = req.json_body();
            let idem = req.header("idempotency-key").map(str::to_owned);
            seen.lock()
                .await
                .push((req.path.clone(), body.clone(), idem));

            match req.path.as_str() {
                p if p.ends_with("/delete-version") => {
                    if fail_del.swap(false, Ordering::SeqCst) {
                        return MockAction::json(
                            503,
                            &json!({ "kind": "unavailable", "detail": "retry delete-version" }),
                        );
                    }
                    MockAction::json(200, &json!({ "cache_id": cache_id, "deleted": true }))
                }
                p if p.ends_with("/bundles/metadata") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": body["bundle_id"],
                        "bundle_version": body.get("bundle_version"),
                        "updated": true
                    }),
                ),
                p if p.ends_with("/golden-lock/lock") => {
                    if fail_lock.load(Ordering::SeqCst) {
                        return MockAction::json(
                            503,
                            &json!({ "kind": "unavailable", "detail": "must not retry mutation" }),
                        );
                    }
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "bundle_id": body["bundle_id"],
                            "locked": true,
                            "golden_version": body["bundle_version"],
                            "version_hash": "sha256:v1hash",
                            "lock_revision": 1,
                            "entry_count": 12,
                            "locked_at": now_str,
                            "locked_by": { "kind": "api_key", "id": "key_1", "label": "ci-bot" },
                            "reason": body.get("reason")
                        }),
                    )
                }
                p if p.ends_with("/golden-lock/freeze") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": body["bundle_id"],
                        "bundle_version": body["bundle_version"],
                        "frozen_for_review": true,
                        "version_hash": "sha256:v2hash",
                        "entry_count": 13,
                        "frozen_at": now_str
                    }),
                ),
                p if p.ends_with("/golden-lock/unfreeze") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": body["bundle_id"],
                        "bundle_version": body["bundle_version"],
                        "frozen_for_review": false,
                        "version_hash": "sha256:v2hash",
                        "entry_count": 13,
                        "frozen_at": null
                    }),
                ),
                p if p.ends_with("/golden-lock/approve") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": body["bundle_id"],
                        "locked": true,
                        "golden_version": body["bundle_version"],
                        "version_hash": body["expected_version_hash"],
                        "lock_revision": 2,
                        "entry_count": 13,
                        "locked_at": now_str,
                        "locked_by": { "kind": "user", "id": "usr_1", "label": "Reviewer" },
                        "reason": body.get("reason"),
                        "previous_golden_version": "v1",
                        "action": "approved",
                        "missing_keys_count": 0
                    }),
                ),
                p if p.ends_with("/golden-lock/unlock") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": body["bundle_id"],
                        "locked": false,
                        "golden_version": null,
                        "version_hash": null,
                        "lock_revision": 3,
                        "entry_count": 0,
                        "locked_at": null,
                        "locked_by": { "kind": "system", "label": "release-automation" },
                        "reason": body.get("reason")
                    }),
                ),
                p if p.ends_with("/golden-lock/status") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": body["bundle_id"],
                        "locked": true,
                        "golden_version": "v1",
                        "version_hash": "sha256:v1hash",
                        "lock_revision": 1,
                        "entry_count": 12,
                        "locked_at": now_str,
                        "pending_versions": [{
                            "bundle_version": "v2",
                            "entry_count": 13,
                            "first_seen_at": now_str,
                            "frozen_for_review": true,
                            "version_hash": "sha256:v2hash",
                            "version_label": "Q4 Policy Update",
                            "change_note": "Updated PTO allowance"
                        }]
                    }),
                ),
                p if p.ends_with("/golden-lock/list") => MockAction::json(
                    200,
                    &json!({
                        "items": [{
                            "bundle_id": "docs/handbook",
                            "title": "Employee Handbook",
                            "golden_version": "v1",
                            "lock_revision": 1,
                            "entry_count": 12,
                            "locked_at": now_str,
                            "pending_version_count": 1,
                            "newest_pending_version": {
                                "bundle_version": "v2",
                                "entry_count": 13,
                                "first_seen_at": now_str,
                                "frozen_for_review": true,
                                "version_hash": "sha256:v2hash"
                            }
                        }],
                        "next_cursor": "cur-next"
                    }),
                ),
                p if p.ends_with("/golden-lock/review") => {
                    let is_enc = rev_enc.load(Ordering::SeqCst);
                    let inc = body
                        .get("include_answers")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let g_ans = if inc {
                        Some(if is_enc {
                            enc_g
                        } else {
                            "15 days plain".to_owned()
                        })
                    } else {
                        None
                    };
                    let c_ans = if inc {
                        Some(if is_enc {
                            enc_c
                        } else {
                            "20 days plain".to_owned()
                        })
                    } else {
                        None
                    };
                    let mut items = vec![json!({
                        "question": "What is PTO?",
                        "status": "changed",
                        "golden": {
                            "answer": g_ans,
                            "answer_digest": "dig-v1",
                            "answer_bytes": 7,
                            "etag": "etag-g1",
                            "revision": 1,
                            "trust_status": "human_verified",
                            "updated_at": now_str
                        },
                        "candidate": {
                            "answer": c_ans,
                            "answer_digest": "dig-v2",
                            "answer_bytes": 7,
                            "etag": "etag-c2",
                            "revision": 2,
                            "trust_status": "auto_cached",
                            "updated_at": now_str
                        },
                        "text_diff": {
                            "changed": true,
                            "granularity": "word",
                            "segments": [
                                { "op": "delete", "text": "15" },
                                { "op": "insert", "text": "20" },
                                { "op": "equal", "text": " days" }
                            ],
                            "inserted_chars": 2,
                            "deleted_chars": 2
                        }
                    })];
                    if is_enc && inc {
                        items.push(json!({
                            "question": "Corrupt entry?",
                            "status": "changed",
                            "golden": {
                                "answer": "!!!corrupt-base64!!!",
                                "answer_digest": "dig-bad",
                                "answer_bytes": 10,
                                "etag": "etag-bad",
                                "revision": 1,
                                "trust_status": "auto_cached",
                                "updated_at": now_str
                            },
                            "candidate": null
                        }));
                    }
                    MockAction::json(
                        200,
                        &json!({
                            "cache_id": cache_id,
                            "encrypted": is_enc,
                            "bundle_id": "docs/handbook",
                            "summary": {
                                "golden_version": "v1",
                                "golden_version_hash": "sha256:v1hash",
                                "candidate_version": "v2",
                                "candidate_version_hash": "sha256:v2hash",
                                "candidate_frozen_for_review": true,
                                "golden_entry_count": 12,
                                "candidate_entry_count": 13,
                                "unchanged_count": 10,
                                "changed_count": 2,
                                "missing_in_candidate_count": 0,
                                "added_in_candidate_count": 1,
                                "ready_to_approve": true
                            },
                            "document_diffs": [{
                                "doc_key": "handbook.pdf",
                                "status": "modified",
                                "from": { "filename": "handbook.pdf", "hash": "sha256:old", "size_bytes": 1000 },
                                "to": { "filename": "handbook.pdf", "hash": "sha256:new", "size_bytes": 1200 }
                            }],
                            "items": items,
                            "next_cursor": null
                        }),
                    )
                }
                p if p.ends_with("/golden-lock/history") => MockAction::json(
                    200,
                    &json!({
                        "items": [{
                            "id": hist_id,
                            "action": "approved",
                            "from_version": "v1",
                            "to_version": "v2",
                            "version_hash": "sha256:v2hash",
                            "lock_revision": 2,
                            "actor": { "kind": "user", "id": "usr_1", "label": "Reviewer" },
                            "reason": "LGTM",
                            "created_at": now_str
                        }],
                        "next_cursor": null
                    }),
                ),
                p if p.ends_with("/golden-lock/copy-version") => MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": body["bundle_id"],
                        "from_version": body["from_version"],
                        "to_version": body["to_version"],
                        "copied_count": 10,
                        "skipped_count": 2,
                        "to_version_hash": "sha256:copiedhash"
                    }),
                ),
                _ => MockAction::json(404, &json!({ "kind": "not_found", "detail": "unknown" })),
            }
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(server.url())
        .keyring(keyring.clone())
        .retry(RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(10),
        })
        .build()
        .unwrap();

    // 1. delete_version: retries 503 with stable Idempotency-Key.
    let del_ver = client
        .delete_version(cache_id, &DeleteVersionRequest::new("docs/handbook", "v0"))
        .await
        .expect("delete_version");
    assert!(del_ver.deleted);
    {
        let log = seen_paths.lock().await;
        let del_calls: Vec<_> = log
            .iter()
            .filter(|(p, _, _)| p.ends_with("/delete-version"))
            .collect();
        assert_eq!(del_calls.len(), 2);
        assert!(del_calls[0].2.is_some());
        assert_eq!(del_calls[0].2, del_calls[1].2);
    }

    // 2. upsert_bundle_metadata via BundleHandle (scopes bundle_id + pinned bundle_version).
    let cache = client.cache(cache_id);
    let bundle = cache.bundle("docs/handbook").version("v2");
    let meta_req = UpsertBundleMetadataRequest::new("ignored-by-handle")
        .title("Employee Handbook")
        .description("Company HR policy")
        .tags(vec!["hr".into(), "policy".into()])
        .owner_team("people-ops")
        .version_label("2026-Q4")
        .change_note("Updated PTO")
        .documents(vec![
            DocumentManifestEntry::new("handbook.pdf", "sha256:new", 1200)
                .doc_id("doc-handbook")
                .mime_type("application/pdf"),
        ]);
    let meta_resp = bundle
        .upsert_bundle_metadata(&meta_req)
        .await
        .expect("upsert_bundle_metadata");
    assert!(meta_resp.updated);
    assert_eq!(meta_resp.bundle_id, "docs/handbook");
    assert_eq!(meta_resp.bundle_version.as_deref(), Some("v2"));

    // 3. golden_lock (and verify mutations are NOT retried on 503).
    let locked = bundle
        .golden_lock(
            &GoldenLockRequest::new("ignored", "v1")
                .expected_version_hash("sha256:v1hash")
                .reason("Initial lock"),
        )
        .await
        .expect("golden_lock");
    assert!(locked.locked);
    assert_eq!(locked.golden_version.as_deref(), Some("v1"));
    assert_eq!(
        locked.locked_by,
        Some(Actor {
            kind: ActorKind::ApiKey,
            id: Some("key_1".into()),
            label: Some("ci-bot".into()),
        })
    );

    fail_lock_503.store(true, Ordering::SeqCst);
    let lock_calls_before = seen_paths
        .lock()
        .await
        .iter()
        .filter(|(p, _, _)| p.ends_with("/golden-lock/lock"))
        .count();
    let lock_err = client
        .golden_lock(cache_id, &GoldenLockRequest::new("docs/handbook", "v1"))
        .await
        .unwrap_err();
    assert_eq!(lock_err.kind, ErrorKind::Unavailable);
    let lock_calls_after = seen_paths
        .lock()
        .await
        .iter()
        .filter(|(p, _, _)| p.ends_with("/golden-lock/lock"))
        .count();
    assert_eq!(
        lock_calls_after,
        lock_calls_before + 1,
        "golden_lock must not auto-retry"
    );
    fail_lock_503.store(false, Ordering::SeqCst);

    // 4 & 5. golden_freeze / golden_unfreeze via BundleHandle & CacheHandle.
    let frozen = bundle
        .golden_freeze(&GoldenFreezeRequest::new("ignored", "v2").reason("Ready for review"))
        .await
        .expect("golden_freeze");
    assert!(frozen.frozen_for_review);
    assert_eq!(frozen.version_hash, "sha256:v2hash");

    let unfrozen = cache
        .golden_unfreeze(&GoldenFreezeRequest::new("docs/handbook", "v2"))
        .await
        .expect("golden_unfreeze");
    assert!(!unfrozen.frozen_for_review);

    // 6. golden_review (encrypted with keyring -> decrypts both v1 golden and v2 candidate sides,
    // preserves corrupt side metadata with answer=None).
    let review = bundle
        .golden_review(
            &GoldenReviewRequest::new("ignored", "v2")
                .status_filter(vec![GoldenReviewItemStatus::Changed])
                .match_pattern("*PTO*")
                .include_answers(true)
                .limit(50)
                .consistent(true),
        )
        .await
        .expect("golden_review encrypted");
    assert!(review.encrypted);
    assert!(review.summary.ready_to_approve);
    assert_eq!(review.document_diffs.len(), 1);
    assert_eq!(
        review.document_diffs[0].status,
        DocumentDiffStatus::Modified
    );
    assert_eq!(review.items.len(), 2);
    assert_eq!(review.items[0].status, GoldenReviewItemStatus::Changed);
    assert_eq!(
        review.items[0]
            .golden
            .as_ref()
            .and_then(|s| s.answer.as_deref()),
        Some("15 days")
    );
    assert_eq!(
        review.items[0]
            .candidate
            .as_ref()
            .and_then(|s| s.answer.as_deref()),
        Some("20 days")
    );
    assert_eq!(
        review.items[0]
            .text_diff
            .as_ref()
            .map(|d| (d.granularity, d.segments[0].op)),
        Some((TextDiffGranularity::Word, TextDiffOp::Delete))
    );
    // Corrupt side keeps metadata with answer: None.
    assert_eq!(review.items[1].question, "Corrupt entry?");
    assert_eq!(review.items[1].golden.as_ref().unwrap().answer, None);

    // Encryption contract on golden_review:
    // (a) Encrypted cache without keyring fails closed when include_answers is true or omitted
    //     (server defaults include_answers=true), and succeeds when include_answers=false.
    let no_key_client = Client::builder().endpoint(server.url()).build().unwrap();
    assert_eq!(
        no_key_client
            .golden_review(
                cache_id,
                &GoldenReviewRequest::new("docs/handbook", "v2").include_answers(true)
            )
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    assert_eq!(
        no_key_client
            .golden_review(cache_id, &GoldenReviewRequest::new("docs/handbook", "v2"))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    let meta_only_review = no_key_client
        .golden_review(
            cache_id,
            &GoldenReviewRequest::new("docs/handbook", "v2").include_answers(false),
        )
        .await
        .expect("metadata-only review without keyring");
    assert_eq!(
        meta_only_review.items[0].golden.as_ref().unwrap().answer,
        None
    );

    // (b) Plaintext cache with keyring fails closed unless CacheHandle::without_keyring() is used.
    review_encrypted.store(false, Ordering::SeqCst);
    assert_eq!(
        client
            .golden_review(
                cache_id,
                &GoldenReviewRequest::new("docs/handbook", "v2").include_answers(true)
            )
            .await
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    let plain_review = client
        .cache(cache_id)
        .without_keyring()
        .bundle("docs/handbook")
        .golden_review(&GoldenReviewRequest::new("ignored", "v2").include_answers(true))
        .await
        .expect("plaintext review with without_keyring");
    assert_eq!(
        plain_review.items[0]
            .golden
            .as_ref()
            .and_then(|s| s.answer.as_deref()),
        Some("15 days plain")
    );
    assert_eq!(
        plain_review.items[0]
            .candidate
            .as_ref()
            .and_then(|s| s.answer.as_deref()),
        Some("20 days plain")
    );

    // 7. golden_approve (flattened GoldenLockRecord + action + previous_golden_version).
    let approved = bundle
        .golden_approve(
            &GoldenApproveRequest::new("ignored", "v2", "sha256:v2hash")
                .expected_golden_version("v1")
                .expected_lock_revision(1)
                .allow_missing_keys(false)
                .reason("Reviewed and approved"),
        )
        .await
        .expect("golden_approve");
    assert!(approved.lock.locked);
    assert_eq!(approved.lock.golden_version.as_deref(), Some("v2"));
    assert_eq!(approved.lock.lock_revision, 2);
    assert_eq!(approved.previous_golden_version, "v1");
    assert_eq!(approved.action, GoldenLockAction::Approved);
    assert_eq!(approved.missing_keys_count, 0);

    // 8. golden_unlock.
    let unlocked = bundle
        .golden_unlock(
            &GoldenUnlockRequest::new("ignored")
                .expected_golden_version("v2")
                .expected_lock_revision(2)
                .reason("End of freeze"),
        )
        .await
        .expect("golden_unlock");
    assert!(!unlocked.locked);
    assert_eq!(unlocked.lock_revision, 3);

    // 9. golden_status via BundleHandle and Client.
    let status = bundle
        .golden_status(Some(true))
        .await
        .expect("golden_status");
    assert!(status.lock.locked);
    assert_eq!(status.pending_versions.len(), 1);
    assert_eq!(status.pending_versions[0].bundle_version, "v2");
    assert_eq!(
        status.pending_versions[0].version_label.as_deref(),
        Some("Q4 Policy Update")
    );
    let _ = client
        .golden_status(
            cache_id,
            &GoldenStatusRequest::new("docs/handbook").consistent(false),
        )
        .await
        .expect("client golden_status");

    // 10. golden_list via CacheHandle.
    let list = cache
        .golden_list(
            &GoldenListRequest::new()
                .match_pattern("docs/*")
                .pending_only(true)
                .limit(20)
                .consistent(true),
        )
        .await
        .expect("golden_list");
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].bundle_id, "docs/handbook");
    assert_eq!(list.items[0].pending_version_count, 1);
    assert_eq!(list.next_cursor.as_deref(), Some("cur-next"));

    // 11. golden_history via BundleHandle and Client.
    let hist = bundle
        .golden_history(Some(10), None, Some(true))
        .await
        .expect("golden_history");
    assert_eq!(hist.items.len(), 1);
    assert_eq!(hist.items[0].id, hist_id);
    assert_eq!(hist.items[0].action, GoldenLockAction::Approved);
    assert_eq!(hist.items[0].actor.kind, ActorKind::User);
    let _ = client
        .golden_history(
            cache_id,
            &GoldenHistoryRequest::new("docs/handbook").limit(5),
        )
        .await
        .expect("client golden_history");

    // 12. golden_copy_version via BundleHandle and CacheHandle.
    let copied = bundle
        .golden_copy_version(
            &GoldenCopyVersionRequest::new("ignored", "v1", "v2")
                .questions(vec!["What is PTO?".into()])
                .overwrite(true),
        )
        .await
        .expect("golden_copy_version");
    assert_eq!(copied.bundle_id, "docs/handbook");
    assert_eq!(copied.copied_count, 10);
    assert_eq!(copied.skipped_count, 2);
    assert_eq!(copied.to_version_hash, "sha256:copiedhash");

    // Verify BundleHandle::delete_version delegates cleanly.
    let del_via_handle = bundle
        .delete_version("v0")
        .await
        .expect("handle delete_version");
    assert!(del_via_handle.deleted);
}

#[tokio::test]
async fn should_send_provenance_documents_and_bypass_across_set_get_and_get_or_set() {
    let cache_id = Uuid::new_v4();
    let captured_get: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_set: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));

    let get_srv = Arc::clone(&captured_get);
    let set_srv = Arc::clone(&captured_set);

    let server = MockServer::start(move |req: RecordedRequest| {
        let get_c = Arc::clone(&get_srv);
        let set_c = Arc::clone(&set_srv);
        async move {
            let body = req.json_body();
            if req.path.ends_with("/get") {
                get_c.lock().await.push(body);
                MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "encrypted": false,
                        "served_bundle_version": "v2",
                        "candidates": [],
                        "reason": "no_match"
                    }),
                )
            } else if req.path.ends_with("/set") {
                set_c.lock().await.push(body);
                MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "stored": true,
                        "etag": "e-new",
                        "revision": 1
                    }),
                )
            } else {
                MockAction::json(404, &json!({}))
            }
        }
    })
    .await;

    let client = Client::builder().endpoint(server.url()).build().unwrap();
    let bundle = client.cache(cache_id).bundle("docs/spec").version("v2");

    let prov = EntryProvenance::new()
        .agent("legal-copilot")
        .model("frontier-1")
        .prompt_version("p-2026-12")
        .citation(SourceCitation::new("msa.pdf").section("7.2").page("14"))
        .trace_id("trace-abc-123")
        .custom(json!({ "jurisdiction": "US-DE" }));

    let docs = vec![
        DocumentManifestEntry::new("msa.pdf", "sha256:1234", 4096)
            .doc_id("msa-2026")
            .title("Master Services Agreement"),
    ];

    // 1. Direct SetRequest builders
    let _ = client
        .set(
            cache_id,
            &SetRequest::new("docs/spec", "Indemnity cap?", "$1M")
                .bundle_version("v2")
                .provenance(prov.clone())
                .documents(docs.clone()),
        )
        .await
        .expect("direct set with provenance & documents");

    // 2. BundleHandle::set_with and get_with
    let _ = bundle
        .set_with(
            "Governing law?",
            "Delaware",
            &BundleSetOptions::default()
                .provenance(prov.clone())
                .documents(docs.clone()),
        )
        .await
        .expect("bundle set_with");
    let _ = bundle
        .get_with(
            "Governing law?",
            &BundleGetOptions::default().bypass_golden_lock(true),
        )
        .await
        .expect("bundle get_with");

    // 3. BundleHandle::get_or_set_with + ProducedAnswer::provenance
    let outcome = bundle
        .get_or_set_with(
            "Notice period?",
            &BundleGetOrSetOptions::default()
                .consistent(true)
                .bypass_golden_lock(true)
                .documents(docs.clone()),
            || async { Ok(ProducedAnswer::new("30 days").provenance(prov.clone())) },
        )
        .await
        .expect("bundle get_or_set_with");
    assert_eq!(outcome.answer(), "30 days");

    let gets = captured_get.lock().await;
    assert_eq!(gets.len(), 2);
    assert_eq!(gets[0]["bypass_golden_lock"], json!(true));
    assert_eq!(gets[1]["bypass_golden_lock"], json!(true));

    let sets = captured_set.lock().await;
    assert_eq!(sets.len(), 3);
    for wire in sets.iter() {
        assert_eq!(wire["provenance"]["agent"], json!("legal-copilot"));
        assert_eq!(wire["provenance"]["trace_id"], json!("trace-abc-123"));
        assert_eq!(wire["provenance"]["citations"][0]["doc"], json!("msa.pdf"));
        assert_eq!(wire["provenance"]["custom"]["jurisdiction"], json!("US-DE"));
        assert_eq!(wire["documents"][0]["doc_id"], json!("msa-2026"));
        assert_eq!(wire["documents"][0]["size_bytes"], json!(4096));
    }
}

#[test]
fn should_deserialize_legacy_payloads_and_unknown_enum_variants_cleanly() {
    let cache_id = Uuid::new_v4();
    let entry_id = Uuid::new_v4();
    let now_str = "2026-06-01T12:00:00Z";

    // Legacy GetResponse + Candidate without any new fields.
    let legacy_get: GetResponse = serde_json::from_value(json!({
        "cache_id": cache_id,
        "encrypted": false,
        "candidates": [{
            "question": "Q?",
            "answer": "A",
            "etag": "e1",
            "probability": 0.95,
            "matched_by": "meaning"
        }]
    }))
    .expect("legacy GetResponse");
    assert_eq!(legacy_get.served_bundle_version, "");
    assert_eq!(legacy_get.served_bundle_id, None);
    assert_eq!(legacy_get.golden_lock, None);
    assert_eq!(legacy_get.stage_candidate, None);
    assert_eq!(legacy_get.candidates[0].revision, 1);
    assert_eq!(
        legacy_get.candidates[0].trust_status,
        TrustStatus::AutoCached
    );
    assert_eq!(legacy_get.candidates[0].provenance, None);
    assert_eq!(legacy_get.candidates[0].matched_by, MatchedBy::Meaning);

    // Legacy EntryRecord without trust/verification/provenance/metrics fields.
    let legacy_entry: EntryRecord = serde_json::from_value(json!({
        "id": entry_id,
        "bundle_id": "b1",
        "bundle_version": "v1",
        "question": "Q?",
        "answer_bytes": 1,
        "etag": "e1",
        "created_at": now_str,
        "updated_at": now_str
    }))
    .expect("legacy EntryRecord");
    assert_eq!(legacy_entry.revision, 1);
    assert_eq!(legacy_entry.trust_status, TrustStatus::AutoCached);
    assert_eq!(legacy_entry.verified_by, None);
    assert_eq!(legacy_entry.verified_at, None);
    assert_eq!(legacy_entry.verification_reason, None);
    assert_eq!(legacy_entry.provenance, None);
    assert_eq!(legacy_entry.hits_30d, None);
    assert_eq!(legacy_entry.pending_v2_update, None);

    // Legacy BundleSummaryRecord without metadata/governance fields.
    let legacy_bundle: BundleSummaryRecord = serde_json::from_value(json!({
        "bundle_id": "b1",
        "created_at": now_str,
        "version_count": 2,
        "entry_count": 5
    }))
    .expect("legacy BundleSummaryRecord");
    assert_eq!(legacy_bundle.title, None);
    assert_eq!(legacy_bundle.description, None);
    assert!(legacy_bundle.tags.is_empty());
    assert_eq!(legacy_bundle.owner_team, None);
    assert_eq!(legacy_bundle.golden_version, None);
    assert_eq!(legacy_bundle.pending_version_count, 0);
    assert_eq!(legacy_bundle.verified_entry_count, 0);
    assert!(legacy_bundle.documents.is_empty());

    // Legacy BundleVersionRecord without Golden Lock / manifest fields.
    let legacy_version: BundleVersionRecord = serde_json::from_value(json!({
        "bundle_version": "v1",
        "first_seen_at": now_str
    }))
    .expect("legacy BundleVersionRecord");
    assert!(!legacy_version.is_golden);
    assert!(!legacy_version.frozen_for_review);
    assert_eq!(legacy_version.entry_count, 0);
    assert_eq!(legacy_version.version_hash, None);
    assert_eq!(legacy_version.version_label, None);
    assert_eq!(legacy_version.change_note, None);
    assert!(legacy_version.documents.is_empty());

    // GoldenStatusResponse without pending_versions defaults to empty Vec.
    let minimal_status: GoldenStatusResponse = serde_json::from_value(json!({
        "cache_id": cache_id,
        "bundle_id": "b1",
        "locked": false,
        "lock_revision": 0,
        "entry_count": 0
    }))
    .expect("minimal GoldenStatusResponse");
    assert!(minimal_status.pending_versions.is_empty());

    // GoldenReviewResponse without document_diffs defaults to empty Vec.
    let minimal_review: GoldenReviewResponse = serde_json::from_value(json!({
        "cache_id": cache_id,
        "encrypted": false,
        "bundle_id": "b1",
        "summary": {
            "golden_version": "v1",
            "golden_version_hash": "sha256:a",
            "candidate_version": "v2",
            "candidate_version_hash": "sha256:b",
            "candidate_frozen_for_review": false,
            "golden_entry_count": 1,
            "candidate_entry_count": 1,
            "unchanged_count": 1,
            "changed_count": 0,
            "missing_in_candidate_count": 0,
            "added_in_candidate_count": 0,
            "ready_to_approve": false
        },
        "items": []
    }))
    .expect("minimal GoldenReviewResponse");
    assert!(minimal_review.document_diffs.is_empty());

    // Forward-compatible unknown enum variants across all new enums.
    assert_eq!(
        serde_json::from_str::<ActorKind>("\"future_actor\"").unwrap(),
        ActorKind::Unknown
    );
    assert_eq!(
        serde_json::from_str::<TrustStatus>("\"future_trust\"").unwrap(),
        TrustStatus::Unknown
    );
    assert_eq!(
        serde_json::from_str::<DocumentDiffStatus>("\"future_diff\"").unwrap(),
        DocumentDiffStatus::Unknown
    );
    assert_eq!(
        serde_json::from_str::<TextDiffOp>("\"future_op\"").unwrap(),
        TextDiffOp::Unknown
    );
    assert_eq!(
        serde_json::from_str::<TextDiffGranularity>("\"future_granularity\"").unwrap(),
        TextDiffGranularity::Unknown
    );
    assert_eq!(
        serde_json::from_str::<GoldenLockAction>("\"future_action\"").unwrap(),
        GoldenLockAction::Unknown
    );
    assert_eq!(
        serde_json::from_str::<GoldenReviewItemStatus>("\"future_status\"").unwrap(),
        GoldenReviewItemStatus::Unknown
    );

    // Ensure Candidate with explicit unknown trust_status also decodes cleanly.
    let cand: Candidate = serde_json::from_value(json!({
        "question": "Q?",
        "answer": "A",
        "etag": "e1",
        "probability": 1.0,
        "matched_by": "exact_text",
        "trust_status": "ai_audited"
    }))
    .unwrap();
    assert_eq!(cand.trust_status, TrustStatus::Unknown);
}

#[tokio::test]
async fn should_follow_421_region_redirects_on_golden_lock_endpoints() {
    let cache_id = Uuid::new_v4();
    let global_hits = Arc::new(AtomicUsize::new(0));
    let regional_hits = Arc::new(AtomicUsize::new(0));

    let regional_hits_srv = Arc::clone(&regional_hits);
    let regional_server = MockServer::start(move |req: RecordedRequest| {
        let hits = Arc::clone(&regional_hits_srv);
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            if req.path.ends_with("/golden-lock/status") {
                MockAction::json(
                    200,
                    &json!({
                        "cache_id": cache_id,
                        "bundle_id": "docs/policy",
                        "locked": true,
                        "golden_version": "v1",
                        "lock_revision": 1,
                        "entry_count": 3,
                        "pending_versions": []
                    }),
                )
            } else {
                MockAction::json(404, &json!({ "kind": "not_found", "detail": "unknown" }))
            }
        }
    })
    .await;

    let target_url = regional_server.url();
    let global_hits_srv = Arc::clone(&global_hits);
    let global_server = MockServer::start(move |_| {
        let hits = Arc::clone(&global_hits_srv);
        let ep = target_url.clone();
        async move {
            hits.fetch_add(1, Ordering::SeqCst);
            MockAction::json(
                421,
                &json!({
                    "status": 421,
                    "kind": "wrong_region",
                    "detail": "Cache hosted in eu-central-1",
                    "region": "eu-central-1",
                    "endpoint": ep
                }),
            )
        }
    })
    .await;

    let client = Client::builder()
        .endpoint(global_server.url())
        .follow_region_redirects(true)
        .build()
        .unwrap();

    let status = client
        .golden_status(cache_id, &GoldenStatusRequest::new("docs/policy"))
        .await
        .expect("golden_status after 421 redirect");
    assert!(status.lock.locked);
    assert_eq!(status.lock.golden_version.as_deref(), Some("v1"));
    assert_eq!(global_hits.load(Ordering::SeqCst), 1);
    assert_eq!(regional_hits.load(Ordering::SeqCst), 1);

    // Second call uses cached regional endpoint directly.
    let status2 = client
        .cache(cache_id)
        .bundle("docs/policy")
        .golden_status(None)
        .await
        .expect("cached regional golden_status");
    assert!(status2.lock.locked);
    assert_eq!(global_hits.load(Ordering::SeqCst), 1);
    assert_eq!(regional_hits.load(Ordering::SeqCst), 2);
}
