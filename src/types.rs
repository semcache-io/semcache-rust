//! Wire request and response types matching the public Semcache HTTP API.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, SemcacheError};

/// Canonical `bundle_version` applied by the server when omitted on `/get`, `/set`, or `/delete`.
pub const DEFAULT_BUNDLE_VERSION: &str = "default";

/// Default global Semcache API base URL (`https://api.semcache.io`).
pub const DEFAULT_ENDPOINT: &str = "https://api.semcache.io";

/// Maximum Unicode scalar value (character) count accepted for a question by Semcache.
pub const MAX_QUESTION_CHARS: usize = 4096;

/// Removes invisible Unicode control characters (`Cc`) while keeping `\n`, `\r`, and `\t`,
/// matching server-side question normalization so client encryption AAD and wire payloads stay aligned.
#[must_use]
pub fn sanitize_question(raw: &str) -> String {
    if !raw
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return raw.to_owned();
    }
    raw.chars()
        .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .collect()
}

const fn default_revision() -> u64 {
    1
}

/// How a returned candidate matched the query question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MatchedBy {
    /// Matched the stored question text verbatim.
    ExactText,
    /// Matched the stored question by semantic equivalence.
    Meaning,
    /// Forward-compatible fallback for unrecognized server match modes.
    #[serde(other)]
    Unknown,
}

/// Reason a lookup returned an empty candidate list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NoCandidatesReason {
    /// The target bundle version contains no live cached entries.
    NoEntries,
    /// Entries exist, but none matched the query.
    NoMatch,
    /// Semantic matching was temporarily unavailable.
    Unavailable,
    /// Forward-compatible fallback for unrecognized server reasons.
    #[serde(other)]
    Unknown,
}

/// Customer-facing region entry returned by `GET /v1/regions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionInfo {
    /// Canonical lowercase region identifier (for example, `"eu-central-1"`).
    pub id: String,
    /// Full display label for the region.
    pub label: String,
    /// Short display label for the region.
    pub short_label: String,
    /// Regional API base URL.
    pub endpoint: String,
    /// Whether new caches can currently be provisioned in this region.
    pub accepts_new_caches: bool,
}

/// Response body for `GET /v1/regions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionsResponse {
    /// Global API endpoint URL.
    pub global_endpoint: String,
    /// Available deployment regions.
    pub regions: Vec<RegionInfo>,
}

/// Single matched candidate entry returned by `/get` or `/diff`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// Stored canonical question that matched the query.
    pub question: String,
    /// Plaintext answer (automatically decrypted when a keyring is configured on an encrypted cache).
    pub answer: String,
    /// Version tag of the stored entry, usable with conditional updates via `if_match`.
    pub etag: String,
    /// Monotonically increasing server revision of the stored entry (`1, 2, 3, ...`).
    #[serde(default = "default_revision")]
    pub revision: u64,
    /// Match confidence score in `[0.0, 1.0]`.
    pub probability: f64,
    /// Whether the entry matched by exact text or semantic meaning.
    pub matched_by: MatchedBy,
}

/// Request body for `POST /v1/caches/{cache_id}/get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Optional bundle version; defaults to `"default"` on the server when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    /// User question to look up.
    pub question: String,
    /// Maximum number of candidates to return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k: Option<u32>,
    /// Request strong read-after-write consistency when `Some(true)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl GetRequest {
    /// Creates a new lookup request for a bundle and question.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>, question: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: None,
            question: question.into(),
            k: None,
            consistent: None,
        }
    }

    /// Sets the target `bundle_version`.
    #[must_use]
    pub fn bundle_version(mut self, version: impl Into<String>) -> Self {
        self.bundle_version = Some(version.into());
        self
    }

    /// Sets the maximum number of candidates `k`.
    #[must_use]
    pub const fn k(mut self, k: u32) -> Self {
        self.k = Some(k);
        self
    }

    /// Requests strong consistency for this lookup.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }
}

/// Response body for `POST /v1/caches/{cache_id}/get`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Whether this cache stores client-side encrypted answers.
    pub encrypted: bool,
    /// Matched candidates ordered by relevance.
    pub candidates: Vec<Candidate>,
    /// Populated when `candidates` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<NoCandidatesReason>,
}

/// Request body for `POST /v1/caches/{cache_id}/set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Optional bundle version; defaults to `"default"` on the server when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    /// Canonical question key.
    pub question: String,
    /// Plaintext answer, or Base64-encoded encrypted payload when `answer_encrypted == Some(true)`.
    pub answer: String,
    /// Marks `answer` as already encrypted client-side.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_encrypted: Option<bool>,
    /// Conditional write: store only if no live entry exists for this key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_if_new: Option<bool>,
    /// Conditional write: store only if the live entry's `etag` matches this value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_match: Option<String>,
    /// Conditional write: store only if the live entry's `revision` equals this value (`>= 1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_revision: Option<u64>,
    /// Optional relative entry TTL in seconds (`> 0`). Mutually exclusive with `expire_at`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_in_seconds: Option<u64>,
    /// Optional absolute expiration timestamp (RFC 3339 UTC). Mutually exclusive with `expire_in_seconds`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<DateTime<Utc>>,
}

impl SetRequest {
    /// Creates a new store request for a bundle, question, and answer.
    #[must_use]
    pub fn new(
        bundle_id: impl Into<String>,
        question: impl Into<String>,
        answer: impl Into<String>,
    ) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: None,
            question: question.into(),
            answer: answer.into(),
            answer_encrypted: None,
            only_if_new: None,
            if_match: None,
            if_revision: None,
            expire_in_seconds: None,
            expire_at: None,
        }
    }

    /// Sets the target `bundle_version`.
    #[must_use]
    pub fn bundle_version(mut self, version: impl Into<String>) -> Self {
        self.bundle_version = Some(version.into());
        self
    }

    /// Enables or disables the `only_if_new` conditional write guard.
    #[must_use]
    pub const fn only_if_new(mut self, only_if_new: bool) -> Self {
        self.only_if_new = Some(only_if_new);
        self
    }

    /// Sets the `if_match` etag precondition for optimistic concurrency control.
    #[must_use]
    pub fn if_match(mut self, etag: impl Into<String>) -> Self {
        self.if_match = Some(etag.into());
        self
    }

    /// Sets the `if_revision` precondition (`>= 1`) for optimistic concurrency control.
    #[must_use]
    pub const fn if_revision(mut self, revision: u64) -> Self {
        self.if_revision = Some(revision);
        self
    }

    /// Sets a relative expiration duration in whole seconds (`> 0`).
    #[must_use]
    pub const fn expire_in_seconds(mut self, seconds: u64) -> Self {
        self.expire_in_seconds = Some(seconds);
        self
    }

    /// Sets a relative expiration from a [`Duration`] (whole seconds, must be `>= 1s`).
    #[must_use]
    pub const fn expire_in(mut self, duration: Duration) -> Self {
        self.expire_in_seconds = Some(duration.as_secs());
        self
    }

    /// Sets an absolute UTC expiration timestamp.
    #[must_use]
    pub const fn expire_at(mut self, at: DateTime<Utc>) -> Self {
        self.expire_at = Some(at);
        self
    }

    /// Returns `true` if any conditional write precondition is active on this request.
    #[must_use]
    pub const fn is_conditional(&self) -> bool {
        matches!(self.only_if_new, Some(true))
            || self.if_match.is_some()
            || self.if_revision.is_some()
    }

    /// Validates mutual-exclusion and range constraints before sending the request.
    pub fn validate(&self) -> Result<()> {
        if let Some(secs) = self.expire_in_seconds
            && secs == 0
        {
            return Err(SemcacheError::field(
                "expire_in_seconds",
                "must be greater than 0",
            ));
        }
        if self.expire_in_seconds.is_some() && self.expire_at.is_some() {
            return Err(SemcacheError::field(
                "expire_in_seconds",
                "expire_in_seconds and expire_at are mutually exclusive",
            ));
        }
        if let Some(rev) = self.if_revision
            && rev < 1
        {
            return Err(SemcacheError::field("if_revision", "must be >= 1"));
        }
        let preconditions = usize::from(matches!(self.only_if_new, Some(true)))
            + usize::from(self.if_match.is_some())
            + usize::from(self.if_revision.is_some());
        if preconditions > 1 {
            return Err(SemcacheError::field(
                "only_if_new",
                "only_if_new, if_match, and if_revision are mutually exclusive",
            ));
        }
        Ok(())
    }
}

/// Response body for `POST /v1/caches/{cache_id}/set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// `true` if the entry was stored, `false` if a conditional precondition did not match.
    pub stored: bool,
    /// Version tag of the stored entry when `stored == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// Monotonically increasing revision of the stored entry when `stored == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
}

/// Request body for `POST /v1/caches/{cache_id}/delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Optional bundle version; defaults to `"default"` on the server when omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    /// Question key to delete.
    pub question: String,
}

impl DeleteRequest {
    /// Creates a delete request for one question within a bundle.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>, question: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: None,
            question: question.into(),
        }
    }

    /// Sets the target `bundle_version`.
    #[must_use]
    pub fn bundle_version(mut self, version: impl Into<String>) -> Self {
        self.bundle_version = Some(version.into());
        self
    }
}

/// Response body for `POST /v1/caches/{cache_id}/delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Whether an active entry was removed.
    pub deleted: bool,
}

/// Wire request body for `POST /v1/caches/{cache_id}/delete-bundle`.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct DeleteBundleRequest {
    pub bundle_id: String,
}

/// Response body for `POST /v1/caches/{cache_id}/delete-bundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteBundleResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Whether the bundle had active data removed.
    pub deleted: bool,
}

/// Request body for `POST /v1/caches/{cache_id}/diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Baseline bundle version.
    pub from_version: String,
    /// Target bundle version to compare against `from_version`.
    pub to_version: String,
    /// Question to compare across both bundle versions.
    pub question: String,
}

impl DiffRequest {
    /// Creates a new version-comparison request.
    #[must_use]
    pub fn new(
        bundle_id: impl Into<String>,
        from_version: impl Into<String>,
        to_version: impl Into<String>,
        question: impl Into<String>,
    ) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            from_version: from_version.into(),
            to_version: to_version.into(),
            question: question.into(),
        }
    }
}

/// Match result for one side (`from` or `to`) of a `/diff` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffSide {
    /// Bundle version evaluated for this side.
    pub bundle_version: String,
    /// Best matched candidate for this version, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<Candidate>,
    /// Optional server-computed answer digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_digest: Option<String>,
    /// Reason no candidate was returned on this side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<NoCandidatesReason>,
}

/// Response body for `POST /v1/caches/{cache_id}/diff`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Whether this cache uses client-side encryption.
    pub encrypted: bool,
    /// Question compared across versions.
    pub question: String,
    /// Match result for `from_version`.
    pub from: DiffSide,
    /// Match result for `to_version`.
    pub to: DiffSide,
    /// Whether the answers differ between `from` and `to`.
    /// Recomputed locally after decryption when `encrypted == true` and a keyring is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_changed: Option<bool>,
}

/// Request body for `POST /v1/caches/{cache_id}/entries`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntriesRequest {
    /// Optional bundle filter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Optional bundle version filter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    /// Case-insensitive wildcard pattern (`*`, `?`) matched against `question`.
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_pattern: Option<String>,
    /// Include answers in the response (defaults to `false`; metadata only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_answers: Option<bool>,
    /// Include older bundle versions of each key (defaults to `false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_versions: Option<bool>,
    /// Maximum entries per page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Request strong read-after-write consistency when `Some(true)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl ListEntriesRequest {
    /// Creates an empty entries listing request.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filters entries to a specific `bundle_id`.
    #[must_use]
    pub fn bundle_id(mut self, bundle_id: impl Into<String>) -> Self {
        self.bundle_id = Some(bundle_id.into());
        self
    }

    /// Filters entries to a specific `bundle_version`.
    #[must_use]
    pub fn bundle_version(mut self, bundle_version: impl Into<String>) -> Self {
        self.bundle_version = Some(bundle_version.into());
        self
    }

    /// Filters entries by case-insensitive wildcard pattern (`*`, `?`) against `question`.
    #[must_use]
    pub fn match_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.match_pattern = Some(pattern.into());
        self
    }

    /// Opts into returning entry answers alongside metadata.
    #[must_use]
    pub const fn include_answers(mut self, include: bool) -> Self {
        self.include_answers = Some(include);
        self
    }

    /// Includes older bundle versions of each key when `true`.
    #[must_use]
    pub const fn all_versions(mut self, all: bool) -> Self {
        self.all_versions = Some(all);
        self
    }

    /// Sets the page size limit.
    #[must_use]
    pub const fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Sets the pagination cursor.
    #[must_use]
    pub fn cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Requests strong consistency for this listing.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }
}

/// One active cached entry returned by `POST /v1/caches/{cache_id}/entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryRecord {
    /// Entry unique identifier.
    pub id: Uuid,
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Knowledge bundle version.
    pub bundle_version: String,
    /// Stored canonical question.
    pub question: String,
    /// Stored answer (present only when `include_answers` was `true`; decrypted if a keyring is configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// Stored answer size in bytes.
    pub answer_bytes: u32,
    /// Version tag of the entry.
    pub etag: String,
    /// Monotonically increasing revision of the entry (`1, 2, 3, ...`).
    #[serde(default = "default_revision")]
    pub revision: u64,
    /// Entry creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
    /// Optional expiration timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Paginated response body for `POST /v1/caches/{cache_id}/entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntriesResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Whether this cache uses client-side encryption.
    pub encrypted: bool,
    /// Entries returned on this page.
    pub items: Vec<EntryRecord>,
    /// Opaque cursor for fetching the next page, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Request body for `POST /v1/caches/{cache_id}/bundles`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBundlesRequest {
    /// Case-insensitive wildcard pattern (`*`, `?`) matched against `bundle_id`.
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_pattern: Option<String>,
    /// Maximum bundles per page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Request strong read-after-write consistency when `Some(true)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl ListBundlesRequest {
    /// Creates an empty bundle listing request.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filters bundles by case-insensitive wildcard pattern (`*`, `?`) against `bundle_id`.
    #[must_use]
    pub fn match_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.match_pattern = Some(pattern.into());
        self
    }

    /// Sets the page size limit.
    #[must_use]
    pub const fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Sets the pagination cursor.
    #[must_use]
    pub fn cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    /// Requests strong consistency for this listing.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }
}

/// Summary of one live bundle in a cache, returned by `POST /v1/caches/{cache_id}/bundles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSummaryRecord {
    /// Bundle identifier.
    pub bundle_id: String,
    /// First-seen creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Number of active versions for this bundle.
    pub version_count: u64,
    /// Number of live cached entries across versions of this bundle.
    pub entry_count: u64,
}

/// Request body for `POST /v1/caches/{cache_id}/versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionsRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Maximum version records per page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

impl VersionsRequest {
    /// Creates a new bundle version history request.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            limit: None,
            cursor: None,
        }
    }

    /// Sets the page size limit.
    #[must_use]
    pub const fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Sets the pagination cursor.
    #[must_use]
    pub fn cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }
}

/// One bundle version record returned by `POST /v1/caches/{cache_id}/versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVersionRecord {
    /// Version string.
    pub bundle_version: String,
    /// Preceding version string, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    /// Timestamp when this version was first recorded (UTC).
    pub first_seen_at: DateTime<Utc>,
}

/// Generic cursor-paged response wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    /// Items returned on this page.
    pub items: Vec<T>,
    /// Opaque cursor for fetching the next page, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}
