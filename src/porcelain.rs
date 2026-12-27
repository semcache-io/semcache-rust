//! High-level porcelain workflows: look-aside `get_or_set`, bounded-concurrency bulk bundle
//! deletion, and auto-paginating async cursor pagers.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt};
use uuid::Uuid;

use crate::client::{Client, KeyringOverride};
use crate::error::{Result, SemcacheError};
use crate::handles::CacheHandle;
use crate::types::{
    BundleSummaryRecord, BundleVersionRecord, DocumentManifestEntry, EntryProvenance, EntryRecord,
    GetRequest, ListBundlesRequest, ListEntriesRequest, MAX_QUESTION_CHARS, MatchedBy, SetRequest,
    VersionsRequest, sanitize_question,
};

/// Default concurrency limit used by `delete_bundles`.
pub const DEFAULT_DELETE_CONCURRENCY: usize = 8;

/// Input parameters for [`Client::get_or_set`] and [`CacheHandle::get_or_set`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetOrSetRequest {
    /// Knowledge bundle identifier.
    pub bundle_id: String,
    /// Optional bundle version; defaults to `"default"` on the server when omitted.
    pub bundle_version: Option<String>,
    /// User question to look up or cache.
    pub question: String,
    /// Request strong read-after-write consistency on lookup when `true`.
    pub consistent: bool,
    /// Explicitly bypass an active Golden Lock to inspect `bundle_version` when `true`.
    pub bypass_golden_lock: bool,
    /// Optional multi-document metadata manifest upserted when storing on a miss.
    pub documents: Option<Vec<DocumentManifestEntry>>,
}

impl GetOrSetRequest {
    /// Creates a new look-aside request for a bundle and question.
    #[must_use]
    pub fn new(bundle_id: impl Into<String>, question: impl Into<String>) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            bundle_version: None,
            question: question.into(),
            consistent: false,
            bypass_golden_lock: false,
            documents: None,
        }
    }

    /// Sets the target `bundle_version`.
    #[must_use]
    pub fn bundle_version(mut self, version: impl Into<String>) -> Self {
        self.bundle_version = Some(version.into());
        self
    }

    /// Requests strong consistency for the cache lookup.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = consistent;
        self
    }

    /// Explicitly bypasses an active Golden Lock during lookup when `true`.
    #[must_use]
    pub const fn bypass_golden_lock(mut self, bypass: bool) -> Self {
        self.bypass_golden_lock = bypass;
        self
    }

    /// Attaches a multi-document metadata manifest upserted when storing on a cache miss.
    #[must_use]
    pub fn documents(mut self, documents: Vec<DocumentManifestEntry>) -> Self {
        self.documents = Some(documents);
        self
    }
}

/// Output returned by the caller's `produce` closure inside `get_or_set`, allowing callers to
/// inspect the generated answer before deciding whether and how long to cache it.
#[derive(Debug, Clone, PartialEq)]
pub struct ProducedAnswer {
    /// Generated answer text.
    pub answer: String,
    /// Whether this answer should be written back to Semcache (defaults to `true`).
    pub cacheable: bool,
    /// Optional relative entry TTL in seconds (`> 0`). Mutually exclusive with `expire_at`.
    pub expire_in_seconds: Option<u64>,
    /// Optional absolute UTC expiration timestamp. Mutually exclusive with `expire_in_seconds`.
    pub expire_at: Option<DateTime<Utc>>,
    /// Optional provenance metadata describing how this answer was produced.
    pub provenance: Option<EntryProvenance>,
}

impl ProducedAnswer {
    /// Creates a cacheable answer with no explicit per-entry TTL override.
    #[must_use]
    pub fn new(answer: impl Into<String>) -> Self {
        Self {
            answer: answer.into(),
            cacheable: true,
            expire_in_seconds: None,
            expire_at: None,
            provenance: None,
        }
    }

    /// Marks this answer as uncacheable so `get_or_set` skips writing it to Semcache.
    #[must_use]
    pub const fn uncacheable(mut self) -> Self {
        self.cacheable = false;
        self
    }

    /// Explicitly sets whether this answer may be cached.
    #[must_use]
    pub const fn cacheable(mut self, cacheable: bool) -> Self {
        self.cacheable = cacheable;
        self
    }

    /// Sets a relative expiration duration in whole seconds (`> 0`).
    #[must_use]
    pub const fn expire_in_seconds(mut self, seconds: u64) -> Self {
        self.expire_in_seconds = Some(seconds);
        self.expire_at = None;
        self
    }

    /// Sets a relative expiration from a [`Duration`] (whole seconds, must be `>= 1s`).
    #[must_use]
    pub const fn expire_in(mut self, duration: Duration) -> Self {
        self.expire_in_seconds = Some(duration.as_secs());
        self.expire_at = None;
        self
    }

    /// Sets an absolute UTC expiration timestamp.
    #[must_use]
    pub const fn expire_at(mut self, at: DateTime<Utc>) -> Self {
        self.expire_at = Some(at);
        self.expire_in_seconds = None;
        self
    }

    /// Attaches optional provenance metadata describing how this answer was produced.
    #[must_use]
    pub fn provenance(mut self, provenance: EntryProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }
}

/// Outcome of a `get_or_set` call.
#[derive(Debug, Clone)]
pub enum GetOrSetOutcome {
    /// Cache lookup returned a matching answer; `produce` was not called.
    Hit {
        /// Cached answer (decrypted if a keyring is configured).
        answer: String,
        /// Stored canonical question that matched.
        matched_question: String,
        /// Entry version tag.
        etag: String,
        /// Entry server revision.
        revision: u64,
        /// Match confidence score.
        probability: f64,
        /// Whether the match was exact or semantic.
        matched_by: MatchedBy,
    },
    /// Cache missed (or degraded cleanly on a transient outage) and `produce` generated the answer.
    Miss {
        /// Answer returned by `produce`.
        answer: String,
        /// `true` if the produced answer was written to Semcache.
        stored: bool,
        /// `true` if the lookup hit a transient error and degraded gracefully without stalling.
        degraded: bool,
        /// Server revision assigned when `stored == true`.
        revision: Option<u64>,
        /// Underlying transient error when `degraded == true`.
        degrade_error: Option<SemcacheError>,
        /// Underlying error when best-effort `set` failed after a normal miss.
        store_error: Option<SemcacheError>,
    },
}

impl GetOrSetOutcome {
    /// Returns the answer text for both hits and misses.
    #[must_use]
    pub fn answer(&self) -> &str {
        match self {
            Self::Hit { answer, .. } | Self::Miss { answer, .. } => answer,
        }
    }

    /// Consumes the outcome and returns the answer string.
    #[must_use]
    pub fn into_answer(self) -> String {
        match self {
            Self::Hit { answer, .. } | Self::Miss { answer, .. } => answer,
        }
    }

    /// Returns `true` when the outcome was a cache hit.
    #[must_use]
    pub const fn is_hit(&self) -> bool {
        matches!(self, Self::Hit { .. })
    }

    /// Returns `true` when lookup degraded gracefully on a transient cache error.
    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        matches!(self, Self::Miss { degraded: true, .. })
    }
}

/// Per-bundle result returned by `delete_bundles`.
#[derive(Debug, Clone)]
pub struct DeleteBundlesResult {
    /// Target bundle identifier.
    pub bundle_id: String,
    /// `Some(true)` / `Some(false)` when the delete request succeeded.
    pub deleted: Option<bool>,
    /// Populated if deleting this bundle failed.
    pub error: Option<SemcacheError>,
}

/// Shared cursor-tracking state guarding against empty and repeated server cursors.
struct CursorPager<T> {
    buffer: VecDeque<T>,
    next_cursor: Option<String>,
    seen_cursors: HashSet<String>,
    done: bool,
}

impl<T> CursorPager<T> {
    fn new(initial_cursor: Option<String>) -> Self {
        let mut seen_cursors = HashSet::new();
        if let Some(ref c) = initial_cursor
            && !c.is_empty()
        {
            seen_cursors.insert(c.clone());
        }
        Self {
            buffer: VecDeque::new(),
            next_cursor: initial_cursor,
            seen_cursors,
            done: false,
        }
    }

    async fn next_item<F, Fut>(&mut self, mut fetch_page: F) -> Result<Option<T>>
    where
        F: FnMut(Option<String>) -> Fut,
        Fut: Future<Output = Result<(Vec<T>, Option<String>)>>,
    {
        loop {
            if let Some(item) = self.buffer.pop_front() {
                return Ok(Some(item));
            }
            if self.done {
                return Ok(None);
            }

            let cursor = self.next_cursor.clone();
            let (items, next_cursor) = fetch_page(cursor).await?;

            match next_cursor {
                Some(c) if !c.is_empty() && self.seen_cursors.insert(c.clone()) => {
                    self.next_cursor = Some(c);
                }
                _ => {
                    self.next_cursor = None;
                    self.done = true;
                }
            }

            self.buffer.extend(items);
        }
    }
}

/// Auto-paginating async cursor pager for cached entries (`POST /v1/caches/{cache_id}/entries`).
pub struct EntriesPager {
    client: Client,
    cache_id: Uuid,
    keyring: KeyringOverride,
    base_req: ListEntriesRequest,
    pager: CursorPager<EntryRecord>,
}

impl EntriesPager {
    pub(crate) fn new(
        client: Client,
        cache_id: Uuid,
        keyring: KeyringOverride,
        mut req: ListEntriesRequest,
    ) -> Self {
        let initial_cursor = req.cursor.take();
        Self {
            client,
            cache_id,
            keyring,
            base_req: req,
            pager: CursorPager::new(initial_cursor),
        }
    }

    /// Fetches and returns the next entry across pages, or `Ok(None)` when exhausted.
    pub async fn next_item(&mut self) -> Result<Option<EntryRecord>> {
        let client = &self.client;
        let cache_id = self.cache_id;
        let keyring = &self.keyring;
        let base_req = &self.base_req;

        self.pager
            .next_item(|cursor| async move {
                let mut req = base_req.clone();
                req.cursor = cursor;
                let resp = client
                    .list_entries_with_keyring(cache_id, &req, keyring)
                    .await?;
                Ok((resp.items, resp.next_cursor))
            })
            .await
    }

    /// Consumes the pager and collects all remaining entries into a `Vec`.
    pub async fn collect_all(mut self) -> Result<Vec<EntryRecord>> {
        let mut all = Vec::new();
        while let Some(item) = self.next_item().await? {
            all.push(item);
        }
        Ok(all)
    }
}

/// Auto-paginating async cursor pager for bundles (`POST /v1/caches/{cache_id}/bundles`).
pub struct BundlesPager {
    client: Client,
    cache_id: Uuid,
    base_req: ListBundlesRequest,
    pager: CursorPager<BundleSummaryRecord>,
}

impl BundlesPager {
    pub(crate) fn new(client: Client, cache_id: Uuid, mut req: ListBundlesRequest) -> Self {
        let initial_cursor = req.cursor.take();
        Self {
            client,
            cache_id,
            base_req: req,
            pager: CursorPager::new(initial_cursor),
        }
    }

    /// Fetches and returns the next bundle summary across pages, or `Ok(None)` when exhausted.
    pub async fn next_item(&mut self) -> Result<Option<BundleSummaryRecord>> {
        let client = &self.client;
        let cache_id = self.cache_id;
        let base_req = &self.base_req;

        self.pager
            .next_item(|cursor| async move {
                let mut req = base_req.clone();
                req.cursor = cursor;
                let page = client.list_bundles(cache_id, &req).await?;
                Ok((page.items, page.next_cursor))
            })
            .await
    }

    /// Consumes the pager and collects all remaining bundle summaries into a `Vec`.
    pub async fn collect_all(mut self) -> Result<Vec<BundleSummaryRecord>> {
        let mut all = Vec::new();
        while let Some(item) = self.next_item().await? {
            all.push(item);
        }
        Ok(all)
    }
}

/// Auto-paginating async cursor pager for bundle versions (`POST /v1/caches/{cache_id}/versions`).
pub struct VersionsPager {
    client: Client,
    cache_id: Uuid,
    base_req: VersionsRequest,
    pager: CursorPager<BundleVersionRecord>,
}

impl VersionsPager {
    pub(crate) fn new(client: Client, cache_id: Uuid, mut req: VersionsRequest) -> Self {
        let initial_cursor = req.cursor.take();
        Self {
            client,
            cache_id,
            base_req: req,
            pager: CursorPager::new(initial_cursor),
        }
    }

    /// Fetches and returns the next version record across pages, or `Ok(None)` when exhausted.
    pub async fn next_item(&mut self) -> Result<Option<BundleVersionRecord>> {
        let client = &self.client;
        let cache_id = self.cache_id;
        let base_req = &self.base_req;

        self.pager
            .next_item(|cursor| async move {
                let mut req = base_req.clone();
                req.cursor = cursor;
                let page = client.bundle_versions(cache_id, &req).await?;
                Ok((page.items, page.next_cursor))
            })
            .await
    }

    /// Consumes the pager and collects all remaining version records into a `Vec`.
    pub async fn collect_all(mut self) -> Result<Vec<BundleVersionRecord>> {
        let mut all = Vec::new();
        while let Some(item) = self.next_item().await? {
            all.push(item);
        }
        Ok(all)
    }
}

impl Client {
    /// Creates a scoped [`CacheHandle`] bound to `cache_id`.
    #[must_use]
    pub fn cache(&self, cache_id: Uuid) -> CacheHandle {
        CacheHandle::new(self.clone(), cache_id)
    }

    /// Look-aside helper: queries Semcache with `k = 1` under `get_timeout`; on miss, calls
    /// `produce()` and best-effort stores cacheable answers.
    ///
    /// Degradable lookup failures (`503`, `429`, `504`, transport errors) gracefully fall back to
    /// `produce()`, skip `set`, and return `GetOrSetOutcome::Miss` with `degraded: true` and
    /// `degrade_error: Some(err)`. Non-degradable errors (`400`, `401`, `403`, `404`, `421`) are
    /// returned immediately as `Err(err)`.
    pub async fn get_or_set<F, Fut>(
        &self,
        cache_id: Uuid,
        req: &GetOrSetRequest,
        produce: F,
    ) -> Result<GetOrSetOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<ProducedAnswer>>,
    {
        self.get_or_set_inner(cache_id, req, &KeyringOverride::Inherit, None, produce)
            .await
    }

    /// Deletes multiple bundles with bounded concurrency (default [`DEFAULT_DELETE_CONCURRENCY`]),
    /// deduplicating repeated bundle IDs while preserving first-seen order and returning per-bundle
    /// success or error details.
    pub async fn delete_bundles(
        &self,
        cache_id: Uuid,
        bundle_ids: impl IntoIterator<Item = impl AsRef<str>>,
        concurrency: Option<usize>,
    ) -> Vec<DeleteBundlesResult> {
        let mut seen = HashSet::new();
        let mut ids = Vec::new();
        for id in bundle_ids {
            let owned = id.as_ref().to_owned();
            if seen.insert(owned.clone()) {
                ids.push(owned);
            }
        }
        if ids.is_empty() {
            return Vec::new();
        }
        let limit = concurrency.unwrap_or(DEFAULT_DELETE_CONCURRENCY).max(1);

        let mut indexed: Vec<(usize, DeleteBundlesResult)> =
            stream::iter(ids.into_iter().enumerate())
                .map(|(idx, bundle_id)| async move {
                    let result = match self.delete_bundle(cache_id, bundle_id.clone()).await {
                        Ok(resp) => DeleteBundlesResult {
                            bundle_id,
                            deleted: Some(resp.deleted),
                            error: None,
                        },
                        Err(err) => DeleteBundlesResult {
                            bundle_id,
                            deleted: None,
                            error: Some(err),
                        },
                    };
                    (idx, result)
                })
                .buffer_unordered(limit)
                .collect()
                .await;

        indexed.sort_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, res)| res).collect()
    }

    /// Creates an auto-paginating [`EntriesPager`] for `cache_id`.
    #[must_use]
    pub fn entries_pager(&self, cache_id: Uuid, req: ListEntriesRequest) -> EntriesPager {
        EntriesPager::new(self.clone(), cache_id, KeyringOverride::Inherit, req)
    }

    /// Creates an auto-paginating [`BundlesPager`] for `cache_id`.
    #[must_use]
    pub fn bundles_pager(&self, cache_id: Uuid, req: ListBundlesRequest) -> BundlesPager {
        BundlesPager::new(self.clone(), cache_id, req)
    }

    /// Creates an auto-paginating [`VersionsPager`] for `cache_id`.
    #[must_use]
    pub fn versions_pager(&self, cache_id: Uuid, req: VersionsRequest) -> VersionsPager {
        VersionsPager::new(self.clone(), cache_id, req)
    }

    pub(crate) async fn get_or_set_inner<F, Fut>(
        &self,
        cache_id: Uuid,
        req: &GetOrSetRequest,
        keyring_override: &KeyringOverride,
        default_expire_in_seconds: Option<u64>,
        produce: F,
    ) -> Result<GetOrSetOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<ProducedAnswer>>,
    {
        let sanitized_question = sanitize_question(&req.question);
        if sanitized_question.chars().count() > MAX_QUESTION_CHARS {
            let produced = produce().await?;
            return Ok(GetOrSetOutcome::Miss {
                answer: produced.answer,
                stored: false,
                degraded: false,
                revision: None,
                degrade_error: None,
                store_error: None,
            });
        }

        let get_req = GetRequest {
            bundle_id: req.bundle_id.clone(),
            bundle_version: req.bundle_version.clone(),
            question: sanitized_question.clone(),
            k: Some(1),
            consistent: if req.consistent { Some(true) } else { None },
            bypass_golden_lock: if req.bypass_golden_lock {
                Some(true)
            } else {
                None
            },
        };

        let degrade_error = match self
            .get_with_options(cache_id, &get_req, self.get_timeout(), keyring_override)
            .await
        {
            Ok(resp) => {
                if let Some(best) = resp.candidates.into_iter().next() {
                    return Ok(GetOrSetOutcome::Hit {
                        answer: best.answer,
                        matched_question: best.question,
                        etag: best.etag,
                        revision: best.revision,
                        probability: best.probability,
                        matched_by: best.matched_by,
                    });
                }
                None
            }
            Err(err) if err.is_degradable() => Some(err),
            Err(err) => return Err(err),
        };

        let produced = produce().await?;
        if degrade_error.is_some() {
            return Ok(GetOrSetOutcome::Miss {
                answer: produced.answer,
                stored: false,
                degraded: true,
                revision: None,
                degrade_error,
                store_error: None,
            });
        }

        if !produced.cacheable || produced.answer.trim().is_empty() {
            return Ok(GetOrSetOutcome::Miss {
                answer: produced.answer,
                stored: false,
                degraded: false,
                revision: None,
                degrade_error: None,
                store_error: None,
            });
        }

        let expire_in_seconds =
            if produced.expire_in_seconds.is_none() && produced.expire_at.is_none() {
                default_expire_in_seconds
            } else {
                produced.expire_in_seconds
            };

        let set_req = SetRequest {
            bundle_id: req.bundle_id.clone(),
            bundle_version: req.bundle_version.clone(),
            question: sanitized_question,
            answer: produced.answer.clone(),
            answer_encrypted: None,
            only_if_new: None,
            if_match: None,
            if_revision: None,
            expire_in_seconds,
            expire_at: produced.expire_at,
            provenance: produced.provenance,
            documents: req.documents.clone(),
        };

        let (stored, revision, store_error) = match self
            .set_with_options(
                cache_id,
                &set_req,
                keyring_override,
                self.get_timeout(),
                false,
            )
            .await
        {
            Ok(res) => (res.stored, res.revision, None),
            Err(err) => (false, None, Some(err)),
        };

        Ok(GetOrSetOutcome::Miss {
            answer: produced.answer,
            stored,
            degraded: false,
            revision,
            degrade_error: None,
            store_error,
        })
    }
}
