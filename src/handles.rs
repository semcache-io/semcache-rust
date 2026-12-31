//! Scoped porcelain handles ([`CacheHandle`] and [`BundleHandle`]) for ergonomic cache and
//! knowledge-bundle operations.

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::client::{Client, KeyringOverride};
use crate::crypto::Keyring;
use crate::error::Result;
use crate::porcelain::{
    BundlesPager, DeleteBundlesResult, EntriesPager, GetOrSetOutcome, GetOrSetRequest,
    ProducedAnswer, VersionsPager,
};
use crate::types::{
    BundleSummaryRecord, BundleVersionRecord, DeleteBundleResponse, DeleteRequest, DeleteResponse,
    DeleteVersionRequest, DeleteVersionResponse, DiffRequest, DiffResponse, DocumentManifestEntry,
    EntryProvenance, GetRequest, GetResponse, GoldenApproveRequest, GoldenApproveResponse,
    GoldenCopyVersionRequest, GoldenCopyVersionResponse, GoldenFreezeRequest, GoldenFreezeResponse,
    GoldenHistoryRequest, GoldenListRequest, GoldenLockHistoryRecord, GoldenLockRecord,
    GoldenLockRequest, GoldenLockStatusSummary, GoldenReviewRequest, GoldenReviewResponse,
    GoldenStatusRequest, GoldenStatusResponse, GoldenUnlockRequest, ListBundlesRequest,
    ListEntriesRequest, ListEntriesResponse, Page, SetRequest, SetResponse,
    UpsertBundleMetadataRequest, UpsertBundleMetadataResponse, VersionsRequest,
};

/// Scoped handle bound to a single cache UUID, with optional per-cache keyring and default TTL.
///
/// Created via [`Client::cache`]. Cloning is inexpensive and shares the underlying HTTP pool.
#[derive(Debug, Clone)]
pub struct CacheHandle {
    client: Client,
    cache_id: Uuid,
    keyring: KeyringOverride,
    default_expire_in_seconds: Option<u64>,
}

impl CacheHandle {
    pub(crate) fn new(client: Client, cache_id: Uuid) -> Self {
        Self {
            client,
            cache_id,
            keyring: KeyringOverride::Inherit,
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
        self.keyring = KeyringOverride::Use(keyring);
        self
    }

    /// Explicitly disables any client-level keyring for this handle, allowing operations against
    /// a plaintext cache from a client configured with a default keyring.
    #[must_use]
    pub fn without_keyring(mut self) -> Self {
        self.keyring = KeyringOverride::Disable;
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
                &self.keyring,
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
            .set_with_keyring(self.cache_id, &outgoing, &self.keyring)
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
                &self.keyring,
                self.default_expire_in_seconds,
                produce,
            )
            .await
    }

    /// Removes one cached question (`POST /v1/caches/{cache_id}/delete`).
    pub async fn delete(&self, req: &DeleteRequest) -> Result<DeleteResponse> {
        self.client.delete(self.cache_id, req).await
    }

    /// Removes one cached question only when its live revision matches `revision` (`>= 1`).
    pub async fn delete_if_revision(
        &self,
        req: &DeleteRequest,
        revision: u64,
    ) -> Result<DeleteResponse> {
        self.client
            .delete_if_revision(self.cache_id, req, revision)
            .await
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
            .diff_with_keyring(self.cache_id, req, &self.keyring)
            .await
    }

    /// Lists one page of active entries (`POST /v1/caches/{cache_id}/entries`).
    pub async fn list_entries(&self, req: &ListEntriesRequest) -> Result<ListEntriesResponse> {
        self.client
            .list_entries_with_keyring(self.cache_id, req, &self.keyring)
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

    /// Removes one specific version of a bundle (`POST /v1/caches/{cache_id}/delete-version`).
    pub async fn delete_version(
        &self,
        req: &DeleteVersionRequest,
    ) -> Result<DeleteVersionResponse> {
        self.client.delete_version(self.cache_id, req).await
    }

    /// Creates or updates bundle-level and version-level metadata and source document manifests
    /// (`POST /v1/caches/{cache_id}/bundles/metadata`).
    pub async fn upsert_bundle_metadata(
        &self,
        req: &UpsertBundleMetadataRequest,
    ) -> Result<UpsertBundleMetadataResponse> {
        self.client.upsert_bundle_metadata(self.cache_id, req).await
    }

    /// Locks a bundle onto an existing version (`POST /v1/caches/{cache_id}/golden-lock/lock`).
    pub async fn golden_lock(&self, req: &GoldenLockRequest) -> Result<GoldenLockRecord> {
        self.client.golden_lock(self.cache_id, req).await
    }

    /// Promotes a reviewed candidate version to become the active Golden Lock version
    /// (`POST /v1/caches/{cache_id}/golden-lock/approve`).
    pub async fn golden_approve(
        &self,
        req: &GoldenApproveRequest,
    ) -> Result<GoldenApproveResponse> {
        self.client.golden_approve(self.cache_id, req).await
    }

    /// Removes an active Golden Lock from a bundle
    /// (`POST /v1/caches/{cache_id}/golden-lock/unlock`).
    pub async fn golden_unlock(&self, req: &GoldenUnlockRequest) -> Result<GoldenLockRecord> {
        self.client.golden_unlock(self.cache_id, req).await
    }

    /// Freezes a staged candidate version for Change Review
    /// (`POST /v1/caches/{cache_id}/golden-lock/freeze`).
    pub async fn golden_freeze(&self, req: &GoldenFreezeRequest) -> Result<GoldenFreezeResponse> {
        self.client.golden_freeze(self.cache_id, req).await
    }

    /// Unfreezes a staged candidate version so updates can resume
    /// (`POST /v1/caches/{cache_id}/golden-lock/unfreeze`).
    pub async fn golden_unfreeze(&self, req: &GoldenFreezeRequest) -> Result<GoldenFreezeResponse> {
        self.client.golden_unfreeze(self.cache_id, req).await
    }

    /// Retrieves the Golden Lock status and pending candidate versions for a bundle
    /// (`POST /v1/caches/{cache_id}/golden-lock/status`).
    pub async fn golden_status(&self, req: &GoldenStatusRequest) -> Result<GoldenStatusResponse> {
        self.client.golden_status(self.cache_id, req).await
    }

    /// Lists locked bundles in this cache (`POST /v1/caches/{cache_id}/golden-lock/list`).
    pub async fn golden_list(
        &self,
        req: &GoldenListRequest,
    ) -> Result<Page<GoldenLockStatusSummary>> {
        self.client.golden_list(self.cache_id, req).await
    }

    /// Runs a Golden Lock Change Review using this handle's keyring settings
    /// (`POST /v1/caches/{cache_id}/golden-lock/review`).
    pub async fn golden_review(&self, req: &GoldenReviewRequest) -> Result<GoldenReviewResponse> {
        self.client
            .golden_review_with_keyring(self.cache_id, req, &self.keyring)
            .await
    }

    /// Lists the immutable Golden Lock audit history for a bundle
    /// (`POST /v1/caches/{cache_id}/golden-lock/history`).
    pub async fn golden_history(
        &self,
        req: &GoldenHistoryRequest,
    ) -> Result<Page<GoldenLockHistoryRecord>> {
        self.client.golden_history(self.cache_id, req).await
    }

    /// Copies entries from one version to another on plaintext or server-side-encrypted caches
    /// (`POST /v1/caches/{cache_id}/golden-lock/copy-version`).
    pub async fn golden_copy_version(
        &self,
        req: &GoldenCopyVersionRequest,
    ) -> Result<GoldenCopyVersionResponse> {
        self.client.golden_copy_version(self.cache_id, req).await
    }
}

/// Optional parameters for [`BundleHandle::get_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleGetOptions {
    /// Maximum number of candidates to return.
    pub k: Option<u32>,
    /// Request strong read-after-write consistency.
    pub consistent: Option<bool>,
    /// Explicitly bypass an active Golden Lock to inspect the pinned version.
    pub bypass_golden_lock: Option<bool>,
}

impl BundleGetOptions {
    /// Sets `k`.
    #[must_use]
    pub const fn k(mut self, k: u32) -> Self {
        self.k = Some(k);
        self
    }

    /// Sets `consistent`.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = Some(consistent);
        self
    }

    /// Sets `bypass_golden_lock`.
    #[must_use]
    pub const fn bypass_golden_lock(mut self, bypass: bool) -> Self {
        self.bypass_golden_lock = Some(bypass);
        self
    }
}

/// Optional parameters for [`BundleHandle::set_with`].
#[derive(Debug, Clone, Default, PartialEq)]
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
    /// Optional caller-supplied provenance metadata describing how this answer was produced.
    pub provenance: Option<EntryProvenance>,
    /// Optional multi-document metadata manifest upserted for this bundle version.
    pub documents: Option<Vec<DocumentManifestEntry>>,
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

    /// Attaches optional provenance metadata.
    #[must_use]
    pub fn provenance(mut self, provenance: EntryProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    /// Attaches a multi-document metadata manifest.
    #[must_use]
    pub fn documents(mut self, documents: Vec<DocumentManifestEntry>) -> Self {
        self.documents = Some(documents);
        self
    }
}

/// Optional parameters for [`BundleHandle::get_or_set_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleGetOrSetOptions {
    /// Request strong consistency on lookup.
    pub consistent: bool,
    /// Explicitly bypass an active Golden Lock during lookup when `true`.
    pub bypass_golden_lock: bool,
    /// Optional multi-document metadata manifest upserted when storing on a miss.
    pub documents: Option<Vec<DocumentManifestEntry>>,
}

impl BundleGetOrSetOptions {
    /// Sets `consistent`.
    #[must_use]
    pub const fn consistent(mut self, consistent: bool) -> Self {
        self.consistent = consistent;
        self
    }

    /// Sets `bypass_golden_lock`.
    #[must_use]
    pub const fn bypass_golden_lock(mut self, bypass: bool) -> Self {
        self.bypass_golden_lock = bypass;
        self
    }

    /// Attaches a multi-document metadata manifest upserted on cache miss writes.
    #[must_use]
    pub fn documents(mut self, documents: Vec<DocumentManifestEntry>) -> Self {
        self.documents = Some(documents);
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
            consistent: opts.consistent,
            bypass_golden_lock: opts.bypass_golden_lock,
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

    /// Stores an answer for `question` with conditional write, TTL, provenance, or manifest options.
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
            provenance: opts.provenance.clone(),
            documents: opts.documents.clone(),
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

    /// Runs `get_or_set` with custom consistency, bypass, or manifest options.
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
            consistent: opts.consistent,
            bypass_golden_lock: opts.bypass_golden_lock,
            documents: opts.documents.clone(),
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

    /// Deletes a single question from this bundle only when its live revision matches `revision` (`>= 1`).
    pub async fn delete_if_revision(
        &self,
        question: impl Into<String>,
        revision: u64,
    ) -> Result<DeleteResponse> {
        let req = DeleteRequest {
            bundle_id: self.bundle_id.clone(),
            bundle_version: self.bundle_version.clone(),
            question: question.into(),
        };
        self.cache.delete_if_revision(&req, revision).await
    }

    /// Deletes all versions and entries belonging to this bundle.
    pub async fn delete_all(&self) -> Result<DeleteBundleResponse> {
        self.cache.delete_bundle(self.bundle_id.clone()).await
    }

    /// Deletes one specific version of this bundle.
    pub async fn delete_version(
        &self,
        bundle_version: impl Into<String>,
    ) -> Result<DeleteVersionResponse> {
        let req = DeleteVersionRequest::new(self.bundle_id.clone(), bundle_version);
        self.cache.delete_version(&req).await
    }

    /// Creates or updates metadata and source document manifests scoped to this bundle
    /// (and pinned `bundle_version` when `req.bundle_version` is `None`).
    pub async fn upsert_bundle_metadata(
        &self,
        req: &UpsertBundleMetadataRequest,
    ) -> Result<UpsertBundleMetadataResponse> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        if scoped.bundle_version.is_none() {
            scoped.bundle_version = self.bundle_version.clone();
        }
        self.cache.upsert_bundle_metadata(&scoped).await
    }

    /// Locks this bundle onto a version (`req.bundle_id` is scoped to this handle).
    pub async fn golden_lock(&self, req: &GoldenLockRequest) -> Result<GoldenLockRecord> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        self.cache.golden_lock(&scoped).await
    }

    /// Promotes a reviewed candidate version on this bundle (`req.bundle_id` is scoped to this handle).
    pub async fn golden_approve(
        &self,
        req: &GoldenApproveRequest,
    ) -> Result<GoldenApproveResponse> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        self.cache.golden_approve(&scoped).await
    }

    /// Unlocks this bundle (`req.bundle_id` is scoped to this handle).
    pub async fn golden_unlock(&self, req: &GoldenUnlockRequest) -> Result<GoldenLockRecord> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        self.cache.golden_unlock(&scoped).await
    }

    /// Freezes a candidate version of this bundle for Change Review (`req.bundle_id` is scoped to this handle).
    pub async fn golden_freeze(&self, req: &GoldenFreezeRequest) -> Result<GoldenFreezeResponse> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        self.cache.golden_freeze(&scoped).await
    }

    /// Unfreezes a candidate version of this bundle (`req.bundle_id` is scoped to this handle).
    pub async fn golden_unfreeze(&self, req: &GoldenFreezeRequest) -> Result<GoldenFreezeResponse> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        self.cache.golden_unfreeze(&scoped).await
    }

    /// Retrieves the Golden Lock status and pending candidate versions for this bundle.
    pub async fn golden_status(&self, consistent: Option<bool>) -> Result<GoldenStatusResponse> {
        let req = GoldenStatusRequest {
            bundle_id: self.bundle_id.clone(),
            consistent,
        };
        self.cache.golden_status(&req).await
    }

    /// Runs a Golden Lock Change Review for this bundle using the parent handle's keyring
    /// (`req.bundle_id` is scoped to this handle).
    pub async fn golden_review(&self, req: &GoldenReviewRequest) -> Result<GoldenReviewResponse> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        self.cache.golden_review(&scoped).await
    }

    /// Lists one page of immutable Golden Lock audit history for this bundle.
    pub async fn golden_history(
        &self,
        limit: Option<u32>,
        cursor: Option<String>,
        consistent: Option<bool>,
    ) -> Result<Page<GoldenLockHistoryRecord>> {
        let req = GoldenHistoryRequest {
            bundle_id: self.bundle_id.clone(),
            limit,
            cursor,
            consistent,
        };
        self.cache.golden_history(&req).await
    }

    /// Copies entries between versions of this bundle (`req.bundle_id` is scoped to this handle).
    pub async fn golden_copy_version(
        &self,
        req: &GoldenCopyVersionRequest,
    ) -> Result<GoldenCopyVersionResponse> {
        let mut scoped = req.clone();
        scoped.bundle_id = self.bundle_id.clone();
        self.cache.golden_copy_version(&scoped).await
    }

    /// Compares cached answers for `question` between two versions of this bundle.
    pub async fn diff(
        &self,
        from_version: impl Into<String>,
        to_version: impl Into<String>,
        question: impl Into<String>,
    ) -> Result<DiffResponse> {
        let req = DiffRequest {
            bundle_id: self.bundle_id.clone(),
            from_version: from_version.into(),
            to_version: to_version.into(),
            question: question.into(),
            consistent: None,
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
            consistent: None,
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
            consistent: None,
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
