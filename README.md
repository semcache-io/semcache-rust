# Semcache Rust SDK (`semcache-sdk`)

[![CI](https://github.com/semcache-io/semcache-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/semcache-io/semcache-rust/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/semcache-sdk.svg)](https://crates.io/crates/semcache-sdk)
[![Docs.rs](https://docs.rs/semcache-sdk/badge.svg)](https://docs.rs/semcache-sdk)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Official standalone Rust SDK for [Semcache](https://semcache.io) — sub-100ms semantic and exact caching for LLM, RAG, and AI agent responses.

- **Cut repetitive LLM token spend by 40–60%** with automatic exact and semantic cache hits.
- **Versioned knowledge bundles** (`bundle_id` + `bundle_version`) for deterministic invalidation and side-by-side answer diffs across document revisions.
- **Client-side answer encryption (AES-256-GCM)** with zero-downtime key rotation (`Keyring`) — keys never leave your application.
- **Fail-open `get_or_set`** with fast lookup timeouts so cache hiccups never stall user-facing inference.
- **Clean plumbing & porcelain layers**, bounded retries honoring `Retry-After`, auto-paginating async cursor pagers, and a lean pure-Rust TLS stack (`rustls`).

Requires Rust **1.88+** (Edition 2024).

## Installation

```bash
cargo add semcache-sdk
```

Or in `Cargo.toml`:

```toml
[dependencies]
semcache-sdk = "0.3"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
uuid = "1"
```

## Copyable Prompt for Your AI Coding Agent

Paste this into Claude Code, Cursor, Codex, or your coding agent to integrate `semcache-sdk` cleanly into a Rust service:

```text
Integrate the official Semcache Rust SDK (`semcache-sdk`, crate `semcache_sdk`) to cache our repetitive LLM/RAG answers:

1. Add `semcache-sdk` (`cargo add semcache-sdk`, Rust 1.88+ / Edition 2024).
2. Read `SEMCACHE_API_KEY` and `SEMCACHE_CACHE_ID` from environment variables (and optional `SEMCACHE_REGION` or `SEMCACHE_ENCRYPTION_KEY`); never hardcode keys.
3. Build one shared `Client` via `Client::builder().api_key(...).build()?`, bind a `CacheHandle` with `client.cache(cache_id).with_default_ttl(...)`, and scope documents via `.bundle(bundle_id).version(version)`.
4. Wrap our async LLM call with `bundle.get_or_set(question, || async { Ok(ProducedAnswer::new(answer)) }).await?` so cache hits return immediately and transient errors fail open to the producer closure.
5. For RAG or document Q&A, compute a deterministic `bundle_version(&[(name, bytes), ...])` whenever source documents change instead of overwriting old versions in place.
6. Use `ProducedAnswer::new(answer).uncacheable()` for error fallbacks or user-private data that must not be shared across callers.
7. Respect SDK invariants: configure either `.region(...)` or `.endpoint(...)` (never both), and either `.expire_in(...)` or `.expire_at(...)` (never both). Do not swallow `ErrorKind::Unauthorized`, `ErrorKind::Forbidden`, or `ErrorKind::WrongRegion`.
8. Add tests covering hit, miss + store, `.uncacheable()`, and graceful degradation, then run `cargo test`.
```

## Quick Start (Porcelain Handles + `get_or_set`)

```rust
use std::time::Duration;
use semcache_sdk::{Client, GetOrSetOutcome, ProducedAnswer, bundle_version};
use uuid::Uuid;

#[tokio::main]
async fn main() -> semcache_sdk::Result<()> {
    let client = Client::builder()
        .api_key(std::env::var("SEMCACHE_API_KEY").expect("SEMCACHE_API_KEY"))
        .build()?;

    let cache_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let version = bundle_version(&[
        ("q1-report.pdf", b"Q1 GAAP revenue was $42.5M"),
        ("appendix.md", b"All figures unaudited."),
    ]);

    let bundle = client
        .cache(cache_id)
        .with_default_ttl(Duration::from_secs(3600))
        .bundle("finance/q1-2026")
        .version(version);

    let outcome = bundle
        .get_or_set("What was Q1 revenue?", || async {
            // Only runs on a cache miss (or degraded lookup):
            let llm_answer = "$42.5M GAAP".to_owned();
            Ok(ProducedAnswer::new(llm_answer))
        })
        .await?;

    match outcome {
        GetOrSetOutcome::Hit { answer, probability, .. } => {
            println!("Cache hit ({probability:.2}): {answer}");
        }
        GetOrSetOutcome::Miss { answer, stored, degraded, .. } => {
            println!("Cache miss (stored={stored}, degraded={degraded}): {answer}");
        }
    }
    Ok(())
}
```

### Controlling Cacheability & Per-Entry Expiration

Inspect your model's output before deciding whether to cache it or how long it should live:

```rust
use std::time::Duration;
use semcache_sdk::ProducedAnswer;

let uncacheable = ProducedAnswer::new("I don't know right now.").uncacheable();
let short_lived = ProducedAnswer::new("$42.5M GAAP").expire_in(Duration::from_secs(300));
```

## Client-Side Answer Encryption & Key Rotation

Configure a [`Keyring`] on either the `Client` or an individual `CacheHandle`. Answers are encrypted locally with AES-256-GCM before leaving your process and transparently decrypted on `get`, `diff`, and `list_entries`, while your encryption keys never leave your application. Semcache still sees question text, bundle IDs, versions, encrypted answer size, and a per-cache equality digest (used to check whether two answers in the same cache match without reading them):

```rust
use semcache_sdk::{Client, Keyring};
use uuid::Uuid;

# fn example() -> semcache_sdk::Result<()> {
// Generate a new 256-bit key (store safely in your secret manager):
let new_key_b64 = Keyring::generate_key_base64();
let old_key_b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

// Encrypt new writes with `new_key_b64` while still decrypting entries written with `old_key_b64`:
let keyring = Keyring::from_base64(&new_key_b64, &[old_key_b64])?;

let client = Client::builder()
    .api_key("semc_...")
    .keyring(keyring)
    .build()?;
# let _ = (client, Uuid::nil());
# Ok(())
# }
```

## Regional Endpoints & Discovery

By default, `Client::builder()` targets the global endpoint `https://api.semcache.io`. To pin requests to a specific region (for example, `eu-central-1` → `https://eu-central-1.api.semcache.io`):

```rust
use semcache_sdk::Client;

# async fn example() -> semcache_sdk::Result<()> {
let client = Client::builder()
    .region("eu-central-1")
    .api_key("semc_...")
    .build()?;

let regions = client.list_regions().await?;
println!("Global endpoint: {}", regions.global_endpoint);
# Ok(())
# }
```

If a request reaches the wrong region, Semcache returns `ErrorKind::WrongRegion` (`421`) with `err.region` and `err.endpoint` populated so you can target the right regional endpoint.

For multi-region applications connecting through the global endpoint (`https://api.semcache.io`), opt in with `.follow_region_redirects(true)` to automatically follow verified regional `421` redirects (at most once per call) and cache the resolved endpoint per `cache_id`:

```rust
use semcache_sdk::Client;

# async fn example() -> semcache_sdk::Result<()> {
let client = Client::builder()
    .api_key("semc_...")
    .follow_region_redirects(true)
    .build()?;
# Ok(())
# }
```

## Auto-Paginating Cursor Pagers & Bulk Invalidation

```rust
use semcache_sdk::{Client, ListBundlesRequest, ListEntriesRequest};
use uuid::Uuid;

# async fn example(client: Client, cache_id: Uuid) -> semcache_sdk::Result<()> {
let cache = client.cache(cache_id);

// Stream all entries matching a wildcard across pages:
let mut pager = cache.entries_pager(
    ListEntriesRequest::new()
        .bundle_id("finance/q1-2026")
        .match_pattern("*revenue*")
        .include_answers(true)
        .limit(100),
);
while let Some(entry) = pager.next_item().await? {
    println!("{} -> {:?}", entry.question, entry.answer);
}

// Collect all bundles:
let bundles = cache
    .bundles_pager(ListBundlesRequest::new().limit(50))
    .collect_all()
    .await?;

// Bulk-delete bundles with bounded concurrency (default 8):
let results = cache
    .delete_bundles(["docs/old-1", "docs/old-2"], Some(8))
    .await;
let deleted = results.iter().filter(|r| r.deleted == Some(true)).count();
for failed in results.iter().filter(|r| r.error.is_some()) {
    eprintln!("failed deleting {}: {:?}", failed.bundle_id, failed.error);
}
println!("Listed {} bundles, deleted {} bundles", bundles.len(), deleted);
# Ok(())
# }
```

## Plumbing API

For direct 1:1 access to core cache, bundle metadata, and Golden Lock HTTP endpoints, call methods directly on `Client`:

- `client.list_regions()` — `GET /v1/regions`
- `client.get(cache_id, &GetRequest)` — `POST /v1/caches/{cache_id}/get`
- `client.set(cache_id, &SetRequest)` — `POST /v1/caches/{cache_id}/set`
- `client.delete(cache_id, &DeleteRequest)` — `POST /v1/caches/{cache_id}/delete`
- `client.delete_if_revision(cache_id, &DeleteRequest, revision)` — `POST /v1/caches/{cache_id}/delete` (guarded by `if_revision`)
- `client.delete_bundle(cache_id, bundle_id)` — `POST /v1/caches/{cache_id}/delete-bundle`
- `client.delete_version(cache_id, &DeleteVersionRequest)` — `POST /v1/caches/{cache_id}/delete-version`
- `client.diff(cache_id, &DiffRequest)` — `POST /v1/caches/{cache_id}/diff`
- `client.list_entries(cache_id, &ListEntriesRequest)` — `POST /v1/caches/{cache_id}/entries`
- `client.list_bundles(cache_id, &ListBundlesRequest)` — `POST /v1/caches/{cache_id}/bundles`
- `client.bundle_versions(cache_id, &VersionsRequest)` — `POST /v1/caches/{cache_id}/versions`
- `client.upsert_bundle_metadata(cache_id, &UpsertBundleMetadataRequest)` — `POST /v1/caches/{cache_id}/bundles/metadata`
- `client.golden_lock` / `golden_approve` / `golden_unlock` / `golden_freeze` / `golden_unfreeze` / `golden_status` / `golden_list` / `golden_review` / `golden_history` / `golden_copy_version` — `/v1/caches/{cache_id}/golden-lock/*`

## Error Handling & Retries

All errors are returned as structured `SemcacheError` values containing `kind`, `status`, `detail`, `fields`, `request_id`, `retry_after_ms`, `region`, and `endpoint`:

- Transient errors (`429`, `502`, `503`, and transient network failures) are automatically retried up to `RetryPolicy::max_attempts` (default `3`) with full-jitter exponential backoff and `Retry-After` header support, strictly bounded by `call_timeout`. `504` timeouts degrade in `get_or_set` without retrying.
- Conditional writes (`only_if_new`, `if_match`, `if_revision`) and guarded deletes (`delete_if_revision`) are **never** automatically retried.
- HTTP redirects are disabled by default so API keys are never forwarded unexpectedly.

## Official Semcache Packages

| Package | Registry | Repo |
| --- | --- | --- |
| TypeScript SDK (`@semcache/sdk`) | [npm](https://www.npmjs.com/package/@semcache/sdk) | [semcache-io/semcache-typescript](https://github.com/semcache-io/semcache-typescript) |
| Python SDK (`semcache-sdk`) | [PyPI](https://pypi.org/project/semcache-sdk/) | [semcache-io/semcache-python](https://github.com/semcache-io/semcache-python) |
| Rust SDK (`semcache-sdk`) | [crates.io](https://crates.io/crates/semcache-sdk) | [semcache-io/semcache-rust](https://github.com/semcache-io/semcache-rust) |
| Go SDK (`semcache-go`) | [pkg.go.dev](https://pkg.go.dev/github.com/semcache-io/semcache-go) | [semcache-io/semcache-go](https://github.com/semcache-io/semcache-go) |
| MCP Server (`@semcache/mcp`) | [npm](https://www.npmjs.com/package/@semcache/mcp) | [semcache-io/semcache-mcp](https://github.com/semcache-io/semcache-mcp) |

Documentation: [semcache.io/docs](https://semcache.io/docs)

## License

MIT — Copyright (c) 2026 Oonga Studio LTD. See [LICENSE](LICENSE).
