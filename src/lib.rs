//! Official standalone Rust SDK for [Semcache](https://semcache.io) — semantic and exact
//! caching for LLM, RAG, and AI agent responses.
//!
//! # Architecture
//!
//! The SDK is split into two clean layers:
//!
//! - **Plumbing** ([`Client`], [`ClientBuilder`], [`ClientConfig`], [`crypto`], wire request and
//!   response structs): 1:1 typed access to core cache, bundle metadata, and Golden Lock HTTP
//!   endpoints with bounded retries, `Retry-After` support, RFC 9457 structured errors, and
//!   transparent client-side AES-256-GCM encryption.
//! - **Porcelain** ([`CacheHandle`], [`BundleHandle`], [`GetOrSetOutcome`], [`ProducedAnswer`],
//!   [`EntriesPager`], [`BundlesPager`], [`VersionsPager`], [`crypto::bundle_version`]):
//!   ergonomic scoped handles, fail-open look-aside `get_or_set`, bounded-concurrency bulk bundle
//!   invalidation, and auto-paginating async cursor pagers.
//!
//! # Quick Start
//!
//! ```no_run
//! use std::time::Duration;
//! use semcache_sdk::{Client, ProducedAnswer};
//! use uuid::Uuid;
//!
//! # async fn example() -> semcache_sdk::Result<()> {
//! let client = Client::builder()
//!     .api_key(std::env::var("SEMCACHE_API_KEY").unwrap())
//!     .build()?;
//!
//! let cache_id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
//! let bundle = client
//!     .cache(cache_id)
//!     .with_default_ttl(Duration::from_secs(3600))
//!     .bundle("docs/q1-2026.pdf")
//!     .version("v1");
//!
//! let outcome = bundle
//!     .get_or_set("What was Q1 revenue?", || async {
//!         // Replace with your LLM call:
//!         Ok(ProducedAnswer::new("$42.5M GAAP"))
//!     })
//!     .await?;
//!
//! println!("Answer: {}", outcome.answer());
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod client;
pub mod crypto;
pub mod error;
pub mod handles;
pub mod porcelain;
pub mod retry;
pub mod types;

pub use client::{Client, ClientBuilder, ClientConfig, regional_endpoint};
pub use crypto::{
    EnvelopeBinding, Keyring, bundle_version, bundle_version_from_manifest, decrypt, derive_key_id,
    encrypt, try_bundle_version_from_manifest,
};
pub use error::{Error, ErrorDetails, ErrorKind, FieldError, Result, SemcacheError};
pub use handles::{
    BundleGetOptions, BundleGetOrSetOptions, BundleHandle, BundleSetOptions, CacheHandle,
};
pub use porcelain::{
    BundlesPager, DEFAULT_DELETE_CONCURRENCY, DeleteBundlesResult, EntriesPager, GetOrSetOutcome,
    GetOrSetRequest, ProducedAnswer, VersionsPager,
};
pub use retry::{RetryPolicy, parse_retry_after};
pub use types::{
    Actor, ActorKind, BundleSummaryRecord, BundleVersionRecord, Candidate, DEFAULT_BUNDLE_VERSION,
    DEFAULT_ENDPOINT, DeleteBundleResponse, DeleteRequest, DeleteResponse, DeleteVersionRequest,
    DeleteVersionResponse, DiffRequest, DiffResponse, DiffSide, DocumentDiffItem,
    DocumentDiffStatus, DocumentManifestEntry, EntryProvenance, EntryRecord, GetRequest,
    GetResponse, GoldenApproveRequest, GoldenApproveResponse, GoldenCopyVersionRequest,
    GoldenCopyVersionResponse, GoldenFreezeRequest, GoldenFreezeResponse, GoldenHistoryRequest,
    GoldenListRequest, GoldenLockAction, GoldenLockHistoryRecord, GoldenLockMeta, GoldenLockRecord,
    GoldenLockRequest, GoldenLockStatusSummary, GoldenReviewItem, GoldenReviewItemStatus,
    GoldenReviewRequest, GoldenReviewResponse, GoldenReviewSide, GoldenReviewSummary,
    GoldenStatusRequest, GoldenStatusResponse, GoldenUnlockRequest, ListBundlesRequest,
    ListEntriesRequest, ListEntriesResponse, MAX_QUESTION_CHARS, MatchedBy, NoCandidatesReason,
    Page, PendingVersionSummary, RegionInfo, RegionsResponse, SetRequest, SetResponse,
    SourceCitation, StageCandidateHint, TextDiffGranularity, TextDiffOp, TextDiffPayload,
    TextDiffSegment, TrustStatus, UpsertBundleMetadataRequest, UpsertBundleMetadataResponse,
    VersionsRequest, sanitize_question,
};
