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

/// Kind of authenticated actor performing a request or mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ActorKind {
    /// Authenticated API key.
    ApiKey,
    /// Authenticated interactive user.
    User,
    /// Automated platform action.
    System,
    /// Forward-compatible fallback for unrecognized server actor kinds.
    #[serde(other)]
    Unknown,
}

/// Wire representation of an audit or verification actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// Category of actor.
    pub kind: ActorKind,
    /// Optional stable identifier for the actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Optional human-readable label for the actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Governance verification state of a stored answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TrustStatus {
    /// Cached automatically without human verification.
    #[default]
    AutoCached,
    /// Reviewed and verified by a human editor.
    HumanVerified,
    /// Edited and curated directly by a human editor.
    HumanEdited,
    /// Forward-compatible fallback for unrecognized server trust statuses.
    #[serde(other)]
    Unknown,
}

/// Citation pointer attached to an answer's provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCitation {
    /// Source document name or identifier.
    pub doc: String,
    /// Optional section heading or clause reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// Optional page number or range reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
}

impl SourceCitation {
    /// Creates a new citation pointing to a source document.
    #[must_use]
    pub fn new(doc: impl Into<String>) -> Self {
        Self {
            doc: doc.into(),
            section: None,
            page: None,
        }
    }

    /// Sets the cited section reference.
    #[must_use]
    pub fn section(mut self, section: impl Into<String>) -> Self {
        self.section = Some(section.into());
        self
    }

    /// Sets the cited page reference.
    #[must_use]
    pub fn page(mut self, page: impl Into<String>) -> Self {
        self.page = Some(page.into());
        self
    }
}

/// Optional caller-supplied provenance metadata explaining how an answer was generated.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EntryProvenance {
    /// Optional application or AI agent name that produced the answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Optional LLM model identifier that generated the answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional prompt template version identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_version: Option<String>,
    /// Optional list of source citations supporting the answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<SourceCitation>,
    /// Optional distributed trace or request correlation identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Optional caller-defined structured JSON metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<serde_json::Value>,
}

impl EntryProvenance {
    /// Creates an empty provenance record.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the producing agent name.
    #[must_use]
    pub fn agent(mut self, agent: impl Into<String>) -> Self {
        self.agent = Some(agent.into());
        self
    }

    /// Sets the generating model identifier.
    #[must_use]
    pub fn model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Sets the prompt template version.
    #[must_use]
    pub fn prompt_version(mut self, prompt_version: impl Into<String>) -> Self {
        self.prompt_version = Some(prompt_version.into());
        self
    }

    /// Appends one source citation.
    #[must_use]
    pub fn citation(mut self, citation: SourceCitation) -> Self {
        self.citations.push(citation);
        self
    }

    /// Replaces the citation list.
    #[must_use]
    pub fn citations(mut self, citations: Vec<SourceCitation>) -> Self {
        self.citations = citations;
        self
    }

    /// Sets the trace correlation identifier.
    #[must_use]
    pub fn trace_id(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }

    /// Sets custom structured JSON metadata.
    #[must_use]
    pub fn custom(mut self, custom: serde_json::Value) -> Self {
        self.custom = Some(custom);
        self
    }
}

/// Metadata-only descriptor for one source document inside a bundle version (no raw file contents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentManifestEntry {
    /// Optional stable logical document identifier used for manifest hashing and cross-version diffs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<String>,
    /// Optional human-readable document title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Document filename (also used as fallback key when `doc_id` is absent or blank).
    pub filename: String,
    /// Optional short description of the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Content hash of the source document (for example, `"sha256:..."`).
    pub hash: String,
    /// Size of the source document in bytes.
    pub size_bytes: u64,
    /// Optional MIME type of the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Optional source URL or storage reference for the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// Optional source document creation timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    /// Optional source document last-modified timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl DocumentManifestEntry {
    /// Creates a new document manifest entry with required filename, content hash, and byte size.
    #[must_use]
    pub fn new(filename: impl Into<String>, hash: impl Into<String>, size_bytes: u64) -> Self {
        Self {
            doc_id: None,
            title: None,
            filename: filename.into(),
            description: None,
            hash: hash.into(),
            size_bytes,
            mime_type: None,
            source_url: None,
            created_at: None,
            updated_at: None,
        }
    }

    /// Sets the stable logical `doc_id`.
    #[must_use]
    pub fn doc_id(mut self, doc_id: impl Into<String>) -> Self {
        self.doc_id = Some(doc_id.into());
        self
    }

    /// Sets the human-readable document title.
    #[must_use]
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets the document description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets the document MIME type.
    #[must_use]
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Sets the document source URL.
    #[must_use]
    pub fn source_url(mut self, source_url: impl Into<String>) -> Self {
        self.source_url = Some(source_url.into());
        self
    }

    /// Sets the document creation timestamp (UTC).
    #[must_use]
    pub const fn created_at(mut self, created_at: DateTime<Utc>) -> Self {
        self.created_at = Some(created_at);
        self
    }

    /// Sets the document last-modified timestamp (UTC).
    #[must_use]
    pub const fn updated_at(mut self, updated_at: DateTime<Utc>) -> Self {
        self.updated_at = Some(updated_at);
        self
    }
}

/// Document-level diff classification between two bundle version manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DocumentDiffStatus {
    /// Document hash is identical in both versions.
    Unchanged,
    /// Document exists in both versions with a different content hash or metadata.
    Modified,
    /// Document was added in the candidate version.
    Added,
    /// Document was removed in the candidate version.
    Removed,
    /// Forward-compatible fallback for unrecognized server diff statuses.
    #[serde(other)]
    Unknown,
}

/// One changed, added, removed, or unchanged source document between two versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentDiffItem {
    /// Logical key matching the document across versions (`doc_id` or `filename`).
    pub doc_key: String,
    /// Classification of the document change.
    pub status: DocumentDiffStatus,
    /// Baseline (golden) manifest entry, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<DocumentManifestEntry>,
    /// Candidate manifest entry, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<DocumentManifestEntry>,
}

/// Active Golden Lock metadata attached to `/get` responses when a bundle is locked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenLockMeta {
    /// Currently pinned Golden Lock version.
    pub golden_version: String,
    /// `true` if this lookup explicitly bypassed the Golden Lock.
    pub bypassed: bool,
}

/// Opt-in background staging hint returned by `/get` when a Golden-Locked bundle receives traffic
/// for an unfrozen newer version that does not yet have the matched canonical question populated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageCandidateHint {
    /// Newer candidate bundle version that can be populated.
    pub bundle_version: String,
    /// Canonical question to generate and stage for `bundle_version`.
    pub canonical_question: String,
    /// `true` when the candidate version does not yet contain this canonical question.
    pub needed: bool,
}

/// Text diff segment operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TextDiffOp {
    /// Unchanged text span.
    Equal,
    /// Inserted text span in the candidate answer.
    Insert,
    /// Deleted text span from the golden answer.
    Delete,
    /// Forward-compatible fallback for unrecognized server diff operations.
    #[serde(other)]
    Unknown,
}

/// Granularity chosen for a structured text diff payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TextDiffGranularity {
    /// Word-level diff segments.
    Word,
    /// Line-level diff segments.
    Line,
    /// Summary counts only (when text exceeded inline diff bounds).
    SummaryOnly,
    /// Forward-compatible fallback for unrecognized server granularities.
    #[serde(other)]
    Unknown,
}

/// One coalesced span inside a [`TextDiffPayload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextDiffSegment {
    /// Diff operation for this span.
    pub op: TextDiffOp,
    /// Text content of this span.
    pub text: String,
}

/// Structured word- or line-level diff returned in Golden Lock Change Review responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextDiffPayload {
    /// Whether the compared texts differ.
    pub changed: bool,
    /// Diff granularity chosen by the server.
    pub granularity: TextDiffGranularity,
    /// Ordered diff segments.
    pub segments: Vec<TextDiffSegment>,
    /// Total inserted character count.
    pub inserted_chars: usize,
    /// Total deleted character count.
    pub deleted_chars: usize,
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
    /// Governance verification state of this entry.
    #[serde(default)]
    pub trust_status: TrustStatus,
    /// Optional caller-supplied provenance metadata describing how this answer was produced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<EntryProvenance>,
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
    /// Explicitly bypass an active Golden Lock to inspect `bundle_version` (requires `golden_lock:bypass` scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_golden_lock: Option<bool>,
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
            bypass_golden_lock: None,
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

    /// Explicitly bypasses an active Golden Lock for this lookup when `true`.
    #[must_use]
    pub const fn bypass_golden_lock(mut self, bypass: bool) -> Self {
        self.bypass_golden_lock = Some(bypass);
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
    /// Effective bundle version that served this lookup (used for AAD decryption when Golden-Locked).
    #[serde(default)]
    pub served_bundle_version: String,
    /// Target bundle ID when the requested `bundle_id` resolved through an active merge alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_bundle_id: Option<String>,
    /// Active Golden Lock metadata when the bundle is locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_lock: Option<GoldenLockMeta>,
    /// Opt-in background staging hint when a Golden-Locked bundle receives traffic for an unfrozen newer version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_candidate: Option<StageCandidateHint>,
    /// Matched candidates ordered by relevance.
    pub candidates: Vec<Candidate>,
    /// Populated when `candidates` is empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<NoCandidatesReason>,
}

/// Request body for `POST /v1/caches/{cache_id}/set`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Optional caller-supplied provenance metadata describing how this answer was produced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<EntryProvenance>,
    /// Optional multi-document metadata manifest upserted for `(bundle_id, bundle_version)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documents: Option<Vec<DocumentManifestEntry>>,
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
            provenance: None,
            documents: None,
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

    /// Attaches optional provenance metadata describing how this answer was produced.
    #[must_use]
    pub fn provenance(mut self, provenance: EntryProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    /// Attaches a multi-document metadata manifest upserted for `(bundle_id, bundle_version)`.
    #[must_use]
    pub fn documents(mut self, documents: Vec<DocumentManifestEntry>) -> Self {
        self.documents = Some(documents);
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
    /// Effective bundle version where the write was evaluated (e.g. `"v1"` or auto-created draft `"v2"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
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
    /// When `true`, read strongly consistently from the primary region instead of a local replica.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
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
            consistent: None,
        }
    }

    /// Requests a strongly consistent primary read when `true`.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Governance verification state of this entry.
    #[serde(default)]
    pub trust_status: TrustStatus,
    /// Actor who verified or edited this entry, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_by: Option<Actor>,
    /// Timestamp when this entry was verified or edited (UTC), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<DateTime<Utc>>,
    /// Human-readable reason recorded when verifying or editing this entry, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_reason: Option<String>,
    /// Optional caller-supplied provenance metadata describing how this answer was produced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<EntryProvenance>,
    /// Approximate cache hit count over the trailing 30 days, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hits_30d: Option<u64>,
    /// Whether a newer candidate version update is pending review for this entry, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_v2_update: Option<bool>,
    /// Entry creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
    /// Optional expiration timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Paginated response body for `POST /v1/caches/{cache_id}/entries`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// Optional human-readable display title for the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional description of the bundle's contents or scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional metadata tags attached to the bundle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Optional owning team identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_team: Option<String>,
    /// Currently pinned Golden Lock version, if the bundle is locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_version: Option<String>,
    /// Number of staged candidate versions pending review.
    #[serde(default)]
    pub pending_version_count: u64,
    /// Number of human-verified or human-edited entries in this bundle.
    #[serde(default)]
    pub verified_entry_count: u64,
    /// Source document metadata manifest for this bundle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<DocumentManifestEntry>,
    /// Opaque optimistic-concurrency revision token for bundle metadata patches.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub metadata_revision: String,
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
    /// When `true`, read strongly consistently from the primary region instead of a local replica.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl VersionsRequest {
    /// Creates a new bundle version history request.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            limit: None,
            cursor: None,
            consistent: None,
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

    /// Requests a strongly consistent primary read when `true`.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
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
    /// Whether this version is the currently active Golden-Locked version.
    #[serde(default)]
    pub is_golden: bool,
    /// Whether this version is frozen for Change Review.
    #[serde(default)]
    pub frozen_for_review: bool,
    /// Number of active entries stored under this version.
    #[serde(default)]
    pub entry_count: u64,
    /// Deterministic server-computed content fingerprint of the entries in this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_hash: Option<String>,
    /// Optional human-readable label for this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_label: Option<String>,
    /// Optional change note describing what changed in this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_note: Option<String>,
    /// Source document metadata manifest associated with this version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<DocumentManifestEntry>,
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

// ---------------------------------------------------------------------------
// Version Deletion, Bundle Metadata & Golden Lock Operations
// ---------------------------------------------------------------------------

/// Request body for `POST /v1/caches/{cache_id}/delete-version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteVersionRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Specific bundle version to delete.
    pub bundle_version: String,
}

impl DeleteVersionRequest {
    /// Creates a request to delete one specific version of a bundle.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>, bundle_version: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: bundle_version.into(),
        }
    }
}

/// Response body for `POST /v1/caches/{cache_id}/delete-version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteVersionResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Whether the target version existed and was deleted.
    pub deleted: bool,
}

/// Request body for `POST /v1/caches/{cache_id}/bundles/metadata`.
///
/// Bundle-level catalog fields (`title`, `description`, `tags`, `owner_team`) are replaced
/// together as a full record; omitting any of those fields clears its existing value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertBundleMetadataRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Optional bundle version when updating version-level label, change note, or document manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    /// Optional human-readable bundle title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional bundle description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional bundle metadata tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// Optional owning team identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_team: Option<String>,
    /// Optional human-readable label for `bundle_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_label: Option<String>,
    /// Optional change note describing `bundle_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_note: Option<String>,
    /// Optional multi-document metadata manifest for `(bundle_id, bundle_version)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documents: Option<Vec<DocumentManifestEntry>>,
}

impl UpsertBundleMetadataRequest {
    /// Creates a metadata upsert request for `bundle_id`.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: None,
            title: None,
            description: None,
            tags: None,
            owner_team: None,
            version_label: None,
            change_note: None,
            documents: None,
        }
    }

    /// Sets the target `bundle_version`.
    #[must_use]
    pub fn bundle_version(mut self, bundle_version: impl Into<String>) -> Self {
        self.bundle_version = Some(bundle_version.into());
        self
    }

    /// Sets the bundle display title.
    #[must_use]
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets the bundle description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Sets the bundle metadata tags.
    #[must_use]
    pub fn tags(mut self, tags: Vec<String>) -> Self {
        self.tags = Some(tags);
        self
    }

    /// Sets the owning team identifier.
    #[must_use]
    pub fn owner_team(mut self, owner_team: impl Into<String>) -> Self {
        self.owner_team = Some(owner_team.into());
        self
    }

    /// Sets the human-readable label for `bundle_version`.
    #[must_use]
    pub fn version_label(mut self, version_label: impl Into<String>) -> Self {
        self.version_label = Some(version_label.into());
        self
    }

    /// Sets the change note for `bundle_version`.
    #[must_use]
    pub fn change_note(mut self, change_note: impl Into<String>) -> Self {
        self.change_note = Some(change_note.into());
        self
    }

    /// Sets the document metadata manifest for `(bundle_id, bundle_version)`.
    #[must_use]
    pub fn documents(mut self, documents: Vec<DocumentManifestEntry>) -> Self {
        self.documents = Some(documents);
        self
    }
}

/// Response body for `POST /v1/caches/{cache_id}/bundles/metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertBundleMetadataResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Bundle version updated, if version-level metadata was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    /// Whether metadata was updated.
    pub updated: bool,
}

/// Audit/history action recorded on a Golden Lock lifecycle transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum GoldenLockAction {
    /// Bundle was locked onto a golden version.
    Locked,
    /// Candidate version was frozen for Change Review.
    Frozen,
    /// Candidate version was unfrozen so staging writes can resume.
    Unfrozen,
    /// Candidate version was approved and promoted to become the new golden version.
    Approved,
    /// Golden Lock rolled back to a previously approved version.
    RolledBack,
    /// Golden Lock was removed from the bundle.
    Unlocked,
    /// Forward-compatible fallback for unrecognized server lock actions.
    #[serde(other)]
    Unknown,
}

/// Active Golden Lock snapshot for a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenLockRecord {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Whether a Golden Lock is currently active on this bundle.
    pub locked: bool,
    /// Currently pinned golden version when `locked == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_version: Option<String>,
    /// Deterministic content fingerprint of the pinned golden version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_hash: Option<String>,
    /// Monotonically increasing lock revision used for optimistic concurrency checks.
    pub lock_revision: u64,
    /// Number of entries in the pinned golden version.
    pub entry_count: u64,
    /// Timestamp when the current lock state took effect (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_at: Option<DateTime<Utc>>,
    /// Actor who performed the latest lock transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_by: Option<Actor>,
    /// Optional human-readable audit reason for the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenLockRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Existing bundle version to pin as golden.
    pub bundle_version: String,
    /// Optional integrity check requiring the target version's hash to match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version_hash: Option<String>,
    /// Optional audit reason for locking this bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GoldenLockRequest {
    /// Creates a request to lock `bundle_id` onto `bundle_version`.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>, bundle_version: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: bundle_version.into(),
            expected_version_hash: None,
            reason: None,
        }
    }

    /// Sets the expected version hash precondition.
    #[must_use]
    pub fn expected_version_hash(mut self, hash: impl Into<String>) -> Self {
        self.expected_version_hash = Some(hash.into());
        self
    }

    /// Sets the audit reason.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/freeze` and `/unfreeze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenFreezeRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Candidate bundle version to freeze or unfreeze.
    pub bundle_version: String,
    /// Optional audit reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GoldenFreezeRequest {
    /// Creates a freeze or unfreeze request for `(bundle_id, bundle_version)`.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>, bundle_version: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: bundle_version.into(),
            reason: None,
        }
    }

    /// Sets the audit reason.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// Response body for `POST /v1/caches/{cache_id}/golden-lock/freeze` and `/unfreeze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenFreezeResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Candidate bundle version that was frozen or unfrozen.
    pub bundle_version: String,
    /// Resulting freeze state (`true` when frozen for review).
    pub frozen_for_review: bool,
    /// Deterministic content fingerprint of the candidate version.
    pub version_hash: String,
    /// Number of active entries in the candidate version.
    pub entry_count: u64,
    /// Timestamp when the version was frozen (UTC), if currently frozen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_at: Option<DateTime<Utc>>,
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenApproveRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Candidate version to promote as the new golden version.
    pub bundle_version: String,
    /// Required fingerprint of the reviewed candidate version (prevents approving unreviewed changes).
    pub expected_version_hash: String,
    /// Optional optimistic concurrency check on the currently active golden version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_golden_version: Option<String>,
    /// Optional optimistic concurrency check on the current `lock_revision`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_lock_revision: Option<u64>,
    /// Allow promoting even when some golden questions are missing in the candidate version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_missing_keys: Option<bool>,
    /// Optional audit reason for approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GoldenApproveRequest {
    /// Creates an approval request promoting `bundle_version` with its verified `expected_version_hash`.
    #[must_use]
    pub fn new(
        bundle_id: impl Into<String>,
        bundle_version: impl Into<String>,
        expected_version_hash: impl Into<String>,
    ) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: bundle_version.into(),
            expected_version_hash: expected_version_hash.into(),
            expected_golden_version: None,
            expected_lock_revision: None,
            allow_missing_keys: None,
            reason: None,
        }
    }

    /// Sets the expected currently active golden version precondition.
    #[must_use]
    pub fn expected_golden_version(mut self, version: impl Into<String>) -> Self {
        self.expected_golden_version = Some(version.into());
        self
    }

    /// Sets the expected `lock_revision` precondition.
    #[must_use]
    pub const fn expected_lock_revision(mut self, lock_revision: u64) -> Self {
        self.expected_lock_revision = Some(lock_revision);
        self
    }

    /// Permits approval when golden keys are missing in the candidate version.
    #[must_use]
    pub const fn allow_missing_keys(mut self, allow: bool) -> Self {
        self.allow_missing_keys = Some(allow);
        self
    }

    /// Sets the audit reason.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// Response body for `POST /v1/caches/{cache_id}/golden-lock/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenApproveResponse {
    /// Updated Golden Lock snapshot (flattened onto the response JSON object).
    #[serde(flatten)]
    pub lock: GoldenLockRecord,
    /// Previously active golden version prior to this approval.
    pub previous_golden_version: String,
    /// Recorded transition action (`approved` or `rolled_back`).
    pub action: GoldenLockAction,
    /// Number of golden keys absent in the newly promoted version.
    pub missing_keys_count: u64,
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/unlock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenUnlockRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Optional optimistic concurrency check on the currently active golden version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_golden_version: Option<String>,
    /// Optional optimistic concurrency check on the current `lock_revision`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_lock_revision: Option<u64>,
    /// Optional audit reason for unlocking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl GoldenUnlockRequest {
    /// Creates an unlock request for `bundle_id`.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            expected_golden_version: None,
            expected_lock_revision: None,
            reason: None,
        }
    }

    /// Sets the expected currently active golden version precondition.
    #[must_use]
    pub fn expected_golden_version(mut self, version: impl Into<String>) -> Self {
        self.expected_golden_version = Some(version.into());
        self
    }

    /// Sets the expected `lock_revision` precondition.
    #[must_use]
    pub const fn expected_lock_revision(mut self, lock_revision: u64) -> Self {
        self.expected_lock_revision = Some(lock_revision);
        self
    }

    /// Sets the audit reason.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenStatusRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Request strong read-after-write consistency when `Some(true)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl GoldenStatusRequest {
    /// Creates a status request for `bundle_id`.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            consistent: None,
        }
    }

    /// Requests strong consistency for this status query.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }
}

/// Summary of one staged candidate version awaiting review on a locked bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingVersionSummary {
    /// Candidate bundle version identifier.
    pub bundle_version: String,
    /// Number of entries currently stored in this candidate version.
    pub entry_count: u64,
    /// Timestamp when this candidate version was first seen (UTC).
    pub first_seen_at: DateTime<Utc>,
    /// Whether this candidate version is frozen for review.
    pub frozen_for_review: bool,
    /// Deterministic content fingerprint of this candidate version.
    pub version_hash: String,
    /// Optional human-readable version label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_label: Option<String>,
    /// Optional change note for this candidate version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_note: Option<String>,
}

/// Response body for `POST /v1/caches/{cache_id}/golden-lock/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenStatusResponse {
    /// Current Golden Lock snapshot (flattened onto the response JSON object).
    #[serde(flatten)]
    pub lock: GoldenLockRecord,
    /// Unreviewed candidate versions staged alongside the active Golden Locked version.
    #[serde(default)]
    pub pending_versions: Vec<PendingVersionSummary>,
    /// Previously locked/approved versions retained as instant 1-click rollback baselines.
    #[serde(default)]
    pub rollback_versions: Vec<PendingVersionSummary>,
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenListRequest {
    /// Case-insensitive wildcard pattern (`*`, `?`) matched against `bundle_id`.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_pattern: Option<String>,
    /// When `Some(true)`, return only locked bundles with pending candidate versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_only: Option<bool>,
    /// Maximum locked bundles per page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Request strong read-after-write consistency when `Some(true)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl GoldenListRequest {
    /// Creates an empty locked-bundle list request.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Filters locked bundles by wildcard pattern (`*`, `?`) against `bundle_id`.
    #[must_use]
    pub fn match_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.match_pattern = Some(pattern.into());
        self
    }

    /// Filters to only bundles with pending candidate versions when `true`.
    #[must_use]
    pub const fn pending_only(mut self, pending_only: bool) -> Self {
        self.pending_only = Some(pending_only);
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

/// Summary row for one locked bundle returned by `POST /v1/caches/{cache_id}/golden-lock/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenLockStatusSummary {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Optional display title of the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Currently pinned golden version.
    pub golden_version: String,
    /// Current lock revision.
    pub lock_revision: u64,
    /// Number of entries in the pinned golden version.
    pub entry_count: u64,
    /// Timestamp when the current lock state was recorded (UTC).
    pub locked_at: DateTime<Utc>,
    /// Number of staged candidate versions pending review.
    pub pending_version_count: u64,
    /// Most recently seen pending candidate version, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_pending_version: Option<PendingVersionSummary>,
}

/// Entry comparison status inside a Golden Lock Change Review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum GoldenReviewItemStatus {
    /// Question exists in both versions with an identical answer.
    Unchanged,
    /// Question exists in both versions with a different answer.
    Changed,
    /// Question exists in the golden version but is missing from the candidate version.
    MissingInCandidate,
    /// Question exists only in the candidate version.
    AddedInCandidate,
    /// Forward-compatible fallback for unrecognized server review statuses.
    #[serde(other)]
    Unknown,
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenReviewRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Candidate bundle version to compare against the active golden version.
    pub candidate_version: String,
    /// Optional status filter limiting returned comparison rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_filter: Option<Vec<GoldenReviewItemStatus>>,
    /// Case-insensitive wildcard pattern (`*`, `?`) matched against `question`.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_pattern: Option<String>,
    /// Include entry answers alongside digests and metadata (server defaults to `true`; pass `Some(false)` for metadata-only review).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_answers: Option<bool>,
    /// Maximum comparison items per page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Request strong read-after-write consistency when `Some(true)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl GoldenReviewRequest {
    /// Creates a Change Review request comparing `candidate_version` against the active golden version.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>, candidate_version: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            candidate_version: candidate_version.into(),
            status_filter: None,
            match_pattern: None,
            include_answers: None,
            limit: None,
            cursor: None,
            consistent: None,
        }
    }

    /// Filters items to the specified review statuses.
    #[must_use]
    pub fn status_filter(mut self, statuses: Vec<GoldenReviewItemStatus>) -> Self {
        self.status_filter = Some(statuses);
        self
    }

    /// Filters questions by wildcard pattern (`*`, `?`).
    #[must_use]
    pub fn match_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.match_pattern = Some(pattern.into());
        self
    }

    /// Includes entry answers on both sides when `true` (automatically decrypted when a keyring is configured).
    #[must_use]
    pub const fn include_answers(mut self, include: bool) -> Self {
        self.include_answers = Some(include);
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

    /// Requests strong consistency for this review query.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }
}

/// Aggregate counters and integrity fingerprints for a Change Review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenReviewSummary {
    /// Currently pinned golden version.
    pub golden_version: String,
    /// Deterministic content fingerprint of the golden version.
    pub golden_version_hash: String,
    /// Candidate version under review.
    pub candidate_version: String,
    /// Deterministic content fingerprint of the candidate version.
    pub candidate_version_hash: String,
    /// Whether the candidate version is frozen for review.
    pub candidate_frozen_for_review: bool,
    /// Total entries in the golden version.
    pub golden_entry_count: u64,
    /// Total entries in the candidate version.
    pub candidate_entry_count: u64,
    /// Entries with identical answers in both versions.
    pub unchanged_count: u64,
    /// Entries with changed answers between versions.
    pub changed_count: u64,
    /// Entries present in golden but missing in candidate.
    pub missing_in_candidate_count: u64,
    /// Entries newly added in candidate.
    pub added_in_candidate_count: u64,
    /// `true` when the candidate version meets approval readiness checks.
    pub ready_to_approve: bool,
}

/// Entry snapshot for one side (`golden` or `candidate`) of a Change Review item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenReviewSide {
    /// Entry answer when `include_answers` was `true` (decrypted if a keyring is configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// Server-computed equality digest of the stored answer.
    pub answer_digest: String,
    /// Stored answer size in bytes.
    pub answer_bytes: u32,
    /// Version tag of the entry.
    pub etag: String,
    /// Monotonically increasing revision of the entry.
    pub revision: u64,
    /// Governance verification state of the entry.
    #[serde(default)]
    pub trust_status: TrustStatus,
    /// Last update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// One question comparison row inside a Change Review page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenReviewItem {
    /// Canonical question compared across versions.
    pub question: String,
    /// Classification of the change between golden and candidate.
    pub status: GoldenReviewItemStatus,
    /// Golden version entry snapshot, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden: Option<GoldenReviewSide>,
    /// Candidate version entry snapshot, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<GoldenReviewSide>,
    /// Optional structured word- or line-level text diff when answers are readable server-side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_diff: Option<TextDiffPayload>,
}

/// Response body for `POST /v1/caches/{cache_id}/golden-lock/review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenReviewResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Whether this cache uses client-side encryption.
    pub encrypted: bool,
    /// Resolved knowledge bundle identifier.
    pub bundle_id: String,
    /// Aggregate review summary and version fingerprints.
    pub summary: GoldenReviewSummary,
    /// Source document manifest diffs between golden and candidate versions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_diffs: Vec<DocumentDiffItem>,
    /// Comparison items returned on this page.
    pub items: Vec<GoldenReviewItem>,
    /// Opaque cursor for fetching the next page, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/copy-version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenCopyVersionRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Source bundle version to copy entries from.
    pub from_version: String,
    /// Target bundle version to copy entries into.
    pub to_version: String,
    /// Optional subset of canonical questions to copy (copies all when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub questions: Option<Vec<String>>,
    /// Overwrite existing entries in `to_version` when `Some(true)` (defaults to `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overwrite: Option<bool>,
}

impl GoldenCopyVersionRequest {
    /// Creates a copy-version request from `from_version` into `to_version`.
    #[must_use]
    pub fn new(
        bundle_id: impl Into<String>,
        from_version: impl Into<String>,
        to_version: impl Into<String>,
    ) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            from_version: from_version.into(),
            to_version: to_version.into(),
            questions: None,
            overwrite: None,
        }
    }

    /// Restricts copying to a specific list of canonical questions.
    #[must_use]
    pub fn questions(mut self, questions: Vec<String>) -> Self {
        self.questions = Some(questions);
        self
    }

    /// Controls whether existing entries in `to_version` are overwritten.
    #[must_use]
    pub const fn overwrite(mut self, overwrite: bool) -> Self {
        self.overwrite = Some(overwrite);
        self
    }
}

/// Response body for `POST /v1/caches/{cache_id}/golden-lock/copy-version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenCopyVersionResponse {
    /// Cache identifier echoed by the server.
    pub cache_id: Uuid,
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Source bundle version copied from.
    pub from_version: String,
    /// Target bundle version copied into.
    pub to_version: String,
    /// Number of entries copied into `to_version`.
    pub copied_count: u64,
    /// Number of entries skipped (for example, already present when `overwrite` is `false`).
    pub skipped_count: u64,
    /// Updated content fingerprint of `to_version`.
    pub to_version_hash: String,
}

/// Request body for `POST /v1/caches/{cache_id}/golden-lock/history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenHistoryRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Maximum history records per page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Opaque pagination cursor from a previous page's `next_cursor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Request strong read-after-write consistency when `Some(true)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent: Option<bool>,
}

impl GoldenHistoryRequest {
    /// Creates a Golden Lock history request for `bundle_id`.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            limit: None,
            cursor: None,
            consistent: None,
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

    /// Requests strong consistency for this history query.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }
}

/// One immutable audit timeline row for a Golden Lock transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenLockHistoryRecord {
    /// Unique identifier for this history event.
    pub id: Uuid,
    /// Lifecycle action recorded.
    pub action: GoldenLockAction,
    /// Previous golden version before the transition, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_version: Option<String>,
    /// Target version after the transition, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_version: Option<String>,
    /// Content fingerprint associated with the transition, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_hash: Option<String>,
    /// Lock revision recorded for this transition.
    pub lock_revision: u64,
    /// Authenticated actor who performed the transition.
    pub actor: Actor,
    /// Optional human-readable audit reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Timestamp when the transition occurred (UTC).
    pub created_at: DateTime<Utc>,
}
