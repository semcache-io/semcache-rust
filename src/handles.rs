//! Scoped porcelain handles ([`CacheHandle`] and [`BundleHandle`]) for ergonomic cache and
//! knowledge-bundle operations.

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::client::Client;
use crate::crypto::Keyring;
use crate::error::Result;
use crate::porcelain::{
    BundlesPager, DeleteBundlesResult, EntriesPager, GetOrSetOutcome, GetOrSetRequest,
    ProducedAnswer, VersionsPager,
};
use crate::types::{
    BundleSummaryRecord, BundleVersionRecord, DeleteBundleResponse, DeleteRequest, DeleteResponse,
    DiffRequest, DiffResponse, GetRequest, GetResponse, ListBundlesRequest, ListEntriesRequest,
    ListEntriesResponse, Page, SetRequest, SetResponse, VersionsRequest,
};

/// Scoped handle bound to a single cache UUID, with optional per-cache keyring and default TTL.
///
/// Created via [`Client::cache`]. Cloning is inexpensive and shares the underlying HTTP pool.
#[derive(Debug, Clone)]
pub struct CacheHandle {
    client: Client,
    cache_id: Uuid,
    keyring: Option<Keyring>,
    default_expire_in_seconds: Option<u64>,
}

impl CacheHandle {
    pub(crate) fn new(client: Client, cache_id: Uuid) -> Self {
        Self {
            client,
            cache_id,
            keyring: None,
            default_expire_in_seconds: None,
        }
    }

    /// Returns the cache UUID this handle targets.
    #[must_use]
    pub const fn cache_id(&self) -> Uuid {
        self.cache_id
    }

    /// Overrides the client's keyring for all operations performed through this handle.
    #[must_use]
    pub fn with_keyring(mut self, keyring: Keyring) -> Self {
        self.keyring = Some(keyring);
        self
    }

    /// Sets a default entry TTL (whole seconds, must be `>= 1s`) applied to `set` and `get_or_set`
    /// when neither `expire_in_seconds` nor `expire_at` is specified on the request/answer.
    #[must_use]
    pub const fn with_default_ttl(mut self, ttl: Duration) -> Self {
        self.default_expire_in_seconds = Some(ttl.as_secs());
        self
    }

    /// Sets a default entry TTL in seconds (`> 0`) applied to `set` and `get_or_set` when neither
    /// `expire_in_seconds` nor `expire_at` is specified.
    #[must_use]
    pub const fn with_default_expire_in_seconds(mut self, seconds: u64) -> Self {
        self.default_expire_in_seconds = Some(seconds);
        self
    }

    /// Returns a [`BundleHandle`] scoped to `bundle_id` within this cache.
    #[must_use]
    pub fn bundle(&self, bundle_id: impl Into<String>) -> BundleHandle {
        BundleHandle {
            cache: self.clone(),
            bundle_id: bundle_id.into(),
            bundle_version: None,
        }
    }

    /// Returns a [`BundleHandle`] scoped to both `bundle_id` and `bundle_version`.
    #[must_use]
    pub fn bundle_versioned(
        &self,
        bundle_id: impl Into<String>,
        bundle_version: impl Into<String>,
    ) -> BundleHandle {
        BundleHandle {
            cache: self.clone(),
            bundle_id: bundle_id.into(),
            bundle_version: Some(bundle_version.into()),
        }
    }

    /// Looks up cached answers (`POST /v1/caches/{cache_id}/get`).
    pub async fn get(&self, req: &GetRequest) -> Result<GetResponse> {
        self.client
            .get_with_options(
                self.cache_id,
                req,
                self.client.call_timeout(),
                self.keyring.as_ref(),
            )
            .await
    }

    /// Stores a cached answer (`POST /v1/caches/{cache_id}/set`), applying this handle's default
    /// TTL when neither `expire_in_seconds` nor `expire_at` is set on `req`.
    pub async fn set(&self, req: &SetRequest) -> Result<SetResponse> {
        let mut outgoing = req.clone();
        if outgoing.expire_in_seconds.is_none() && outgoing.expire_at.is_none() {
            outgoing.expire_in_seconds = self.default_expire_in_seconds;
        }
        self.client
            .set_with_keyring(self.cache_id, &outgoing, self.keyring.as_ref())
            .await
    }

    /// Runs the look-aside `get_or_set` workflow using this handle's keyring and default TTL.
    pub async fn get_or_set<F, Fut>(
        &self,
        req: &GetOrSetRequest,
        produce: F,
    ) -> Result<GetOrSetOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<ProducedAnswer>>,
    {
        self.client
            .get_or_set_inner(
                self.cache_id,
                req,
                self.keyring.as_ref(),
                self.default_expire_in_seconds,
                produce,
            )
            .await
    }

    /// Removes one cached question (`POST /v1/caches/{cache_id}/delete`).
    pub async fn delete(&self, req: &DeleteRequest) -> Result<DeleteResponse> {
        self.client.delete(self.cache_id, req).await
    }

    /// Removes all versions and entries for one bundle (`POST /v1/caches/{cache_id}/delete-bundle`).
    pub async fn delete_bundle(
        &self,
        bundle_id: impl Into<String>,
    ) -> Result<DeleteBundleResponse> {
        self.client.delete_bundle(self.cache_id, bundle_id).await
    }

    /// Concurrently deletes multiple bundles with bounded concurrency (default 8).
    pub async fn delete_bundles(
        &self,
        bundle_ids: impl IntoIterator<Item = impl AsRef<str>>,
        concurrency: Option<usize>,
    ) -> Vec<DeleteBundlesResult> {
        self.client
            .delete_bundles(self.cache_id, bundle_ids, concurrency)
            .await
    }

    /// Compares cached answers across two versions of a bundle (`POST /v1/caches/{cache_id}/diff`).
    pub async fn diff(&self, req: &DiffRequest) -> Result<DiffResponse> {
        self.client
            .diff_with_keyring(self.cache_id, req, self.keyring.as_ref())
            .await
    }

    /// Lists one page of active entries (`POST /v1/caches/{cache_id}/entries`).
    pub async fn list_entries(&self, req: &ListEntriesRequest) -> Result<ListEntriesResponse> {
        self.client
            .list_entries_with_keyring(self.cache_id, req, self.keyring.as_ref())
            .await
    }

    /// Creates an auto-paginating [`EntriesPager`] for this cache.
    #[must_use]
    pub fn entries_pager(&self, req: ListEntriesRequest) -> EntriesPager {
        EntriesPager::new(
            self.client.clone(),
            self.cache_id,
            self.keyring.clone(),
            req,
        )
    }

    /// Alias for [`Self::entries_pager`].
    #[must_use]
    pub fn iter_entries(&self, req: ListEntriesRequest) -> EntriesPager {
        self.entries_pager(req)
    }

    /// Lists one page of live bundles (`POST /v1/caches/{cache_id}/bundles`).
    pub async fn list_bundles(
        &self,
        req: &ListBundlesRequest,
    ) -> Result<Page<BundleSummaryRecord>> {
        self.client.list_bundles(self.cache_id, req).await
    }

    /// Creates an auto-paginating [`BundlesPager`] for this cache.
    #[must_use]
    pub fn bundles_pager(&self, req: ListBundlesRequest) -> BundlesPager {
        BundlesPager::new(self.client.clone(), self.cache_id, req)
    }

    /// Alias for [`Self::bundles_pager`].
    #[must_use]
    pub fn iter_bundles(&self, req: ListBundlesRequest) -> BundlesPager {
        self.bundles_pager(req)
    }

    /// Lists one page of bundle versions (`POST /v1/caches/{cache_id}/versions`).
    pub async fn bundle_versions(
        &self,
        req: &VersionsRequest,
    ) -> Result<Page<BundleVersionRecord>> {
        self.client.bundle_versions(self.cache_id, req).await
    }

    /// Creates an auto-paginating [`VersionsPager`] for a bundle in this cache.
    #[must_use]
    pub fn versions_pager(&self, req: VersionsRequest) -> VersionsPager {
        VersionsPager::new(self.client.clone(), self.cache_id, req)
    }

    /// Alias for [`Self::versions_pager`].
    #[must_use]
    pub fn iter_bundle_versions(&self, req: VersionsRequest) -> VersionsPager {
        self.versions_pager(req)
    }
}

/// Optional parameters for [`BundleHandle::get_with`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BundleGetOptions {
    /// Maximum number of candidates to return.
    pub k: Option<u32>,
    /// Custom similarity threshold.
    pub threshold: Option<f64>,
    /// Request strong read-after-write consistency.
    pub consistent: Option<bool>,
}

impl BundleGetOptions {
    /// Sets `k`.
    #[must_use]
    pub const fn k(mut self, k: u32) -> Self {
        self.k = Some(k);
        self
    }

    /// Sets `threshold`.
    #[must_use]
    pub const fn threshold(mut self, threshold: f64) -> Self {
        self.threshold = Some(threshold);
        self
    }

    /// Sets `consistent`.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }
}

/// Optional parameters for [`BundleHandle::set_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleSetOptions {
    /// Store only if no live entry exists for this key.
    pub only_if_new: Option<bool>,
    /// Store only if the live entry's etag matches.
    pub if_match: Option<String>,
    /// Store only if the live entry's revision matches (`>= 1`).
    pub if_revision: Option<u64>,
    /// Relative TTL in whole seconds (`> 0`).
    pub expire_in_seconds: Option<u64>,
    /// Absolute UTC expiration timestamp.
    pub expire_at: Option<DateTime<Utc>>,
}

impl BundleSetOptions {
    /// Sets `only_if_new`.
    #[must_use]
    pub const fn only_if_new(mut self, only_if_new: bool) -> Self {
        self.only_if_new = Some(only_if_new);
        self
    }

    /// Sets `if_match`.
    #[must_use]
    pub fn if_match(mut self, etag: impl Into<String>) -> Self {
        self.if_match = Some(etag.into());
        self
    }

    /// Sets `if_revision`.
    #[must_use]
    pub const fn if_revision(mut self, revision: u64) -> Self {
        self.if_revision = Some(revision);
        self
    }

    /// Sets `expire_in_seconds`.
    #[must_use]
    pub const fn expire_in_seconds(mut self, seconds: u64) -> Self {
        self.expire_in_seconds = Some(seconds);
        self
    }

    /// Sets relative TTL from a [`Duration`].
    #[must_use]
    pub const fn expire_in(mut self, duration: Duration) -> Self {
        self.expire_in_seconds = Some(duration.as_secs());
        self
    }

    /// Sets `expire_at`.
    #[must_use]
    pub const fn expire_at(mut self, at: DateTime<Utc>) -> Self {
        self.expire_at = Some(at);
        self
    }
}

/// Optional parameters for [`BundleHandle::get_or_set_with`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BundleGetOrSetOptions {
    /// Custom similarity threshold.
    pub threshold: Option<f64>,
    /// Request strong consistency on lookup.
    pub consistent: bool,
}

impl BundleGetOrSetOptions {
    /// Sets `threshold`.
    #[must_use]
    pub const fn threshold(mut self, threshold: f64) -> Self {
        self.threshold = Some(threshold);
        self
    }

    /// Sets `consistent`.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = consistent;
        self
    }
}

/// Scoped handle bound to a single `bundle_id` (and optional `bundle_version`) inside a cache.
///
/// Created via [`CacheHandle::bundle`] or [`CacheHandle::bundle_versioned`]. Inherits the parent
/// [`CacheHandle`]'s keyring and default TTL.
#[derive(Debug, Clone)]
pub struct BundleHandle {
    cache: CacheHandle,
    bundle_id: String,
    bundle_version: Option<String>,
}

impl BundleHandle {
    /// Returns the owning cache UUID.
    #[must_use]
    pub const fn cache_id(&self) -> Uuid {
        self.cache.cache_id()
    }

    /// Returns the bound `bundle_id`.
    #[must_use]
    pub fn bundle_id(&self) -> &str {
        &self.bundle_id
    }

    /// Returns the bound `bundle_version`, if set.
    #[must_use]
    pub fn bundle_version(&self) -> Option<&str> {
        self.bundle_version.as_deref()
    }

    /// Returns a copy of this handle pinned to `bundle_version`.
    #[must_use]
    pub fn version(mut self, bundle_version: impl Into<String>) -> Self {
        self.bundle_version = Some(bundle_version.into());
        self
    }

    /// Looks up cached answers for `question` in this bundle.
    pub async fn get(&self, question: impl Into<String>) -> Result<GetResponse> {
        self.get_with(question, &BundleGetOptions::default()).await
    }

    /// Looks up cached answers for `question` with custom lookup options.
    pub async fn get_with(
        &self,
        question: impl Into<String>,
        opts: &BundleGetOptions,
    ) -> Result<GetResponse> {
        let req = GetRequest {
            bundle_id: self.bundle_id.clone(),
            bundle_version: self.bundle_version.clone(),
            question: question.into(),
            k: opts.k,
            threshold: opts.threshold,
            consistent: opts.consistent,
        };
        self.cache.get(&req).await
    }

    /// Stores an answer for `question` in this bundle.
    pub async fn set(
        &self,
        question: impl Into<String>,
        answer: impl Into<String>,
    ) -> Result<SetResponse> {
        self.set_with(question, answer, &BundleSetOptions::default())
            .await
    }

    /// Stores an answer for `question` with conditional write or TTL options.
    pub async fn set_with(
        &self,
        question: impl Into<String>,
        answer: impl Into<String>,
        opts: &BundleSetOptions,
    ) -> Result<SetResponse> {
        let req = SetRequest {
            bundle_id: self.bundle_id.clone(),
            bundle_version: self.bundle_version.clone(),
            question: question.into(),
            answer: answer.into(),
            answer_encrypted: None,
            only_if_new: opts.only_if_new,
            if_match: opts.if_match.clone(),
            if_revision: opts.if_revision,
            expire_in_seconds: opts.expire_in_seconds,
            expire_at: opts.expire_at,
        };
        self.cache.set(&req).await
    }

    /// Runs the look-aside `get_or_set` workflow for `question` in this bundle.
    pub async fn get_or_set<F, Fut>(
        &self,
        question: impl Into<String>,
        produce: F,
    ) -> Result<GetOrSetOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<ProducedAnswer>>,
    {
        self.get_or_set_with(question, &BundleGetOrSetOptions::default(), produce)
            .await
    }

    /// Runs `get_or_set` with custom threshold or consistency options.
    pub async fn get_or_set_with<F, Fut>(
        &self,
        question: impl Into<String>,
        opts: &BundleGetOrSetOptions,
        produce: F,
    ) -> Result<GetOrSetOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<ProducedAnswer>>,
    {
        let req = GetOrSetRequest {
            bundle_id: self.bundle_id.clone(),
            bundle_version: self.bundle_version.clone(),
            question: question.into(),
            threshold: opts.threshold,
            consistent: opts.consistent,
        };
        self.cache.get_or_set(&req, produce).await
    }

    /// Deletes a single question from this bundle (and pinned version, if set).
    pub async fn delete(&self, question: impl Into<String>) -> Result<DeleteResponse> {
        let req = DeleteRequest {
            bundle_id: self.bundle_id.clone(),
            bundle_version: self.bundle_version.clone(),
            question: question.into(),
        };
        self.cache.delete(&req).await
    }

    /// Deletes all versions and entries belonging to this bundle.
    pub async fn delete_all(&self) -> Result<DeleteBundleResponse> {
        self.cache.delete_bundle(self.bundle_id.clone()).await
    }

    /// Compares cached answers for `question` between two versions of this bundle.
    pub async fn diff(
        &self,
        from_version: impl Into<String>,
        to_version: impl Into<String>,
        question: impl Into<String>,
        threshold: Option<f64>,
    ) -> Result<DiffResponse> {
        let req = DiffRequest {
            bundle_id: self.bundle_id.clone(),
            from_version: from_version.into(),
            to_version: to_version.into(),
            question: question.into(),
            threshold,
        };
        self.cache.diff(&req).await
    }

    /// Lists one page of active entries scoped to this bundle (and pinned version when `req.bundle_version` is `None`).
    pub async fn list_entries(&self, req: &ListEntriesRequest) -> Result<ListEntriesResponse> {
        let scoped = self.scope_entries_request(req.clone());
        self.cache.list_entries(&scoped).await
    }

    /// Creates an auto-paginating [`EntriesPager`] scoped to this bundle.
    #[must_use]
    pub fn iter_entries(&self, req: ListEntriesRequest) -> EntriesPager {
        let scoped = self.scope_entries_request(req);
        self.cache.entries_pager(scoped)
    }

    /// Lists one page of version history for this bundle.
    pub async fn versions(
        &self,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> Result<Page<BundleVersionRecord>> {
        let req = VersionsRequest {
            bundle_id: self.bundle_id.clone(),
            limit,
            cursor,
        };
        self.cache.bundle_versions(&req).await
    }

    /// Creates an auto-paginating [`VersionsPager`] for this bundle's version history.
    #[must_use]
    pub fn iter_versions(&self, limit: Option<u32>) -> VersionsPager {
        let req = VersionsRequest {
            bundle_id: self.bundle_id.clone(),
            limit,
            cursor: None,
        };
        self.cache.versions_pager(req)
    }

    fn scope_entries_request(&self, mut req: ListEntriesRequest) -> ListEntriesRequest {
        req.bundle_id = Some(self.bundle_id.clone());
        if req.all_versions != Some(true) && req.bundle_version.is_none() {
            req.bundle_version = self.bundle_version.clone();
        }
        req
    }
}
