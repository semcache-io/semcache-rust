//! Low-level HTTP plumbing client for the Semcache public API.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use url::{Host, Url};
use uuid::Uuid;

use crate::crypto::{EnvelopeBinding, Keyring, decrypt_base64, encrypt_base64};
use crate::error::{ErrorKind, FieldError, Result, SemcacheError};
use crate::retry::{RetryPolicy, compute_backoff, parse_retry_after};
use crate::types::{
    BundleSummaryRecord, BundleVersionRecord, Candidate, DEFAULT_BUNDLE_VERSION, DEFAULT_ENDPOINT,
    DeleteBundleRequest, DeleteBundleResponse, DeleteRequest, DeleteResponse, DeleteVersionRequest,
    DeleteVersionResponse, DiffRequest, DiffResponse, GetRequest, GetResponse,
    GoldenApproveRequest, GoldenApproveResponse, GoldenCopyVersionRequest,
    GoldenCopyVersionResponse, GoldenFreezeRequest, GoldenFreezeResponse, GoldenHistoryRequest,
    GoldenListRequest, GoldenLockHistoryRecord, GoldenLockRecord, GoldenLockRequest,
    GoldenLockStatusSummary, GoldenReviewRequest, GoldenReviewResponse, GoldenStatusRequest,
    GoldenStatusResponse, GoldenUnlockRequest, ListBundlesRequest, ListEntriesRequest,
    ListEntriesResponse, Page, RegionsResponse, SetRequest, SetResponse,
    UpsertBundleMetadataRequest, UpsertBundleMetadataResponse, VersionsRequest, sanitize_question,
};

const USER_AGENT: &str = concat!("semcache-sdk-rust/", env!("CARGO_PKG_VERSION"));
const MAX_REGION_CACHE_ENTRIES: usize = 1024;
const MAX_CLIENT_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const TRUSTED_REGION_APEXES: [&str; 2] = ["api.semcache.io", "api.staging.semcache.io"];

/// Three-state per-handle keyring override allowing a handle to inherit the client keyring,
/// override it with another keyring, or explicitly disable encryption for a plaintext cache.
#[derive(Debug, Clone, Default)]
pub(crate) enum KeyringOverride {
    #[default]
    Inherit,
    Use(Keyring),
    Disable,
}

fn check_encryption_contract(resp_encrypted: bool, has_keyring: bool) -> Result<()> {
    match (resp_encrypted, has_keyring) {
        (true, false) => Err(SemcacheError::invalid_input(
            "cache is encrypted, but no encryption keyring is configured",
        )),
        (false, true) => Err(SemcacheError::invalid_input(
            "encryption keyring is configured, but server returned a plaintext response; use CacheHandle::without_keyring() for plaintext caches",
        )),
        _ => Ok(()),
    }
}

fn is_valid_region_slug(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.contains("--")
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn trusted_region_apex(host: &str) -> Option<&'static str> {
    let lower = host.to_ascii_lowercase();
    for apex in TRUSTED_REGION_APEXES {
        if lower == apex {
            return Some(apex);
        }
        if let Some(prefix) = lower.strip_suffix(&format!(".{apex}"))
            && is_valid_region_slug(prefix)
        {
            return Some(apex);
        }
    }
    None
}

fn resolve_trusted_redirect_endpoint(candidate: &str, configured_base_url: &str) -> Option<String> {
    let target = Url::parse(candidate.trim()).ok()?;
    let configured = Url::parse(configured_base_url.trim()).ok()?;
    if !target.username().is_empty()
        || target.password().is_some()
        || target.query().is_some()
        || target.fragment().is_some()
    {
        return None;
    }
    if !matches!(target.path(), "" | "/") {
        return None;
    }
    let configured_host = configured.host_str()?;
    let target_host = target.host_str()?;
    if is_loopback_url(&configured) {
        if target.scheme() != configured.scheme() || !is_loopback_url(&target) {
            return None;
        }
        return Some(target.origin().ascii_serialization());
    }
    if target.scheme() != "https" || target.port().is_some() {
        return None;
    }
    let configured_apex = trusted_region_apex(configured_host)?;
    let target_apex = trusted_region_apex(target_host)?;
    if configured_apex != target_apex {
        return None;
    }
    Some(target.origin().ascii_serialization())
}

#[derive(Default)]
struct RegionEndpointCache {
    entries: HashMap<Uuid, String>,
    order: VecDeque<Uuid>,
}

impl RegionEndpointCache {
    fn get(&self, cache_id: Uuid) -> Option<String> {
        self.entries.get(&cache_id).cloned()
    }

    fn insert(&mut self, cache_id: Uuid, endpoint: String) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) = self.entries.entry(cache_id)
        {
            entry.insert(endpoint);
            return;
        }
        if self.entries.len() >= MAX_REGION_CACHE_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.order.push_back(cache_id);
        self.entries.insert(cache_id, endpoint);
    }

    fn remove(&mut self, cache_id: Uuid) {
        if self.entries.remove(&cache_id).is_some() {
            self.order.retain(|id| *id != cache_id);
        }
    }
}

/// Validates a region slug and returns its regional API base URL
/// (`https://<region>.api.semcache.io`).
///
/// Region slugs must be 2–32 lowercase ASCII characters matching
/// `^[a-z][a-z0-9-]*[a-z0-9]$` with no consecutive hyphens (`--`).
pub fn regional_endpoint(region: &str) -> Result<String> {
    let trimmed = region.trim();
    if trimmed != region || !is_valid_region_slug(trimmed) {
        return Err(SemcacheError::field(
            "region",
            format!(
                "invalid region '{region}': expected lowercase region identifier like 'eu-central-1'"
            ),
        ));
    }
    Ok(format!("https://{trimmed}.api.semcache.io"))
}

fn validate_endpoint(endpoint: &str) -> Result<(String, Url)> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed)
        .map_err(|_| SemcacheError::field("endpoint", format!("invalid endpoint '{endpoint}'")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SemcacheError::field(
            "endpoint",
            "endpoint scheme must be http or https",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(SemcacheError::field(
            "endpoint",
            format!("endpoint '{endpoint}' must include a host"),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SemcacheError::field(
            "endpoint",
            "endpoint must not include a query string or fragment",
        ));
    }
    Ok((trimmed.to_owned(), parsed))
}

fn validate_api_key(api_key: &str) -> Result<()> {
    if api_key.is_empty() || !api_key.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(SemcacheError::field(
            "api_key",
            "api_key must contain only visible ASCII characters (no whitespace or control characters)",
        ));
    }
    Ok(())
}

fn resolve_endpoint(endpoint: Option<&str>, region: Option<&str>) -> Result<(String, Url)> {
    match (endpoint, region) {
        (Some(_), Some(_)) => Err(SemcacheError::field(
            "endpoint",
            "specify either 'endpoint' or 'region', not both",
        )),
        (Some(ep), None) => validate_endpoint(ep),
        (None, Some(reg)) => {
            let ep = regional_endpoint(reg)?;
            validate_endpoint(&ep)
        }
        (None, None) => validate_endpoint(DEFAULT_ENDPOINT),
    }
}

/// Configuration for constructing a [`Client`].
#[derive(Clone)]
pub struct ClientConfig {
    /// Custom API base URL. Mutually exclusive with `region`.
    /// Defaults to [`DEFAULT_ENDPOINT`] (`https://api.semcache.io`) when neither is set.
    pub endpoint: Option<String>,
    /// Target region slug (for example, `"eu-central-1"`). Mutually exclusive with `endpoint`.
    pub region: Option<String>,
    /// Workspace or cache API key sent as `Authorization: Bearer <api_key>`.
    pub api_key: Option<String>,
    /// Optional customer keyring enabling transparent client-side AES-256-GCM encryption.
    pub keyring: Option<Keyring>,
    /// Overall request deadline across retries (default `10s`).
    pub call_timeout: Duration,
    /// Fast lookup timeout used by `get_or_set` (default `1.5s`).
    pub get_timeout: Duration,
    /// Bounded retry policy for transient failures.
    pub retry: RetryPolicy,
    /// Opt into automatically following verified HTTP `421` (`wrong_region`) responses
    /// (at most once per call) and caching the resolved regional endpoint per `cache_id`.
    /// Defaults to `false` so misrouted single-region clients fail loudly unless opted in.
    pub follow_region_redirects: bool,
    /// Optional custom `reqwest::Client`.
    ///
    /// When omitted, the SDK builds a `reqwest::Client` with redirects disabled
    /// (`reqwest::redirect::Policy::none()`). Callers supplying a custom client should also
    /// disable redirects so bearer credentials are never forwarded across redirects.
    pub http_client: Option<reqwest::Client>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            region: None,
            api_key: None,
            keyring: None,
            call_timeout: Duration::from_secs(10),
            get_timeout: Duration::from_millis(1500),
            retry: RetryPolicy::default(),
            follow_region_redirects: false,
            http_client: None,
        }
    }
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("keyring", &self.keyring)
            .field("call_timeout", &self.call_timeout)
            .field("get_timeout", &self.get_timeout)
            .field("retry", &self.retry)
            .field("follow_region_redirects", &self.follow_region_redirects)
            .field("custom_http_client", &self.http_client.is_some())
            .finish()
    }
}

/// Fluent builder for constructing a [`Client`].
#[derive(Debug, Clone, Default)]
pub struct ClientBuilder {
    config: ClientConfig,
}

impl ClientBuilder {
    /// Creates a new builder with default settings targeting `https://api.semcache.io`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets an explicit API base URL. Mutually exclusive with [`Self::region`].
    #[must_use]
    pub fn endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.config.endpoint = Some(endpoint.into());
        self
    }

    /// Targets a single-region Semcache endpoint (`https://<region>.api.semcache.io`).
    /// Mutually exclusive with [`Self::endpoint`].
    #[must_use]
    pub fn region(mut self, region: impl Into<String>) -> Self {
        self.config.region = Some(region.into());
        self
    }

    /// Sets the bearer API key.
    #[must_use]
    pub fn api_key(mut self, api_key: impl Into<String>) -> Self {
        self.config.api_key = Some(api_key.into());
        self
    }

    /// Configures a client-side AES-256-GCM keyring for transparent answer encryption/decryption.
    #[must_use]
    pub fn keyring(mut self, keyring: Keyring) -> Self {
        self.config.keyring = Some(keyring);
        self
    }

    /// Sets the overall per-call timeout across retries (default `10s`).
    #[must_use]
    pub const fn call_timeout(mut self, timeout: Duration) -> Self {
        self.config.call_timeout = timeout;
        self
    }

    /// Sets the fast lookup timeout used by `get_or_set` (default `1.5s`).
    #[must_use]
    pub const fn get_timeout(mut self, timeout: Duration) -> Self {
        self.config.get_timeout = timeout;
        self
    }

    /// Sets the bounded retry policy for transient failures.
    #[must_use]
    pub const fn retry(mut self, retry: RetryPolicy) -> Self {
        self.config.retry = retry;
        self
    }

    /// Opts into automatically following verified HTTP `421` (`wrong_region`) responses
    /// (at most once per call) and caching the resolved regional endpoint per `cache_id`.
    #[must_use]
    pub const fn follow_region_redirects(mut self, follow: bool) -> Self {
        self.config.follow_region_redirects = follow;
        self
    }

    /// Supplies a custom [`reqwest::Client`].
    #[must_use]
    pub fn http_client(mut self, http_client: reqwest::Client) -> Self {
        self.config.http_client = Some(http_client);
        self
    }

    /// Validates configuration and constructs a [`Client`].
    pub fn build(self) -> Result<Client> {
        Client::new(self.config)
    }
}

struct ClientInner {
    http: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
    keyring: Option<Keyring>,
    call_timeout: Duration,
    get_timeout: Duration,
    retry: RetryPolicy,
    follow_region_redirects: bool,
    region_endpoints: RwLock<RegionEndpointCache>,
}

/// Async HTTP client for the Semcache public API.
///
/// Cloning a `Client` is inexpensive and shares the underlying HTTP connection pool.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.inner.base_url)
            .field(
                "api_key",
                &self.inner.api_key.as_ref().map(|_| "<redacted>"),
            )
            .field("keyring", &self.inner.keyring)
            .field("call_timeout", &self.inner.call_timeout)
            .field("get_timeout", &self.inner.get_timeout)
            .field("retry", &self.inner.retry)
            .field(
                "follow_region_redirects",
                &self.inner.follow_region_redirects,
            )
            .finish()
    }
}

impl Client {
    /// Returns a [`ClientBuilder`] with default settings.
    #[must_use]
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Validates `config` and constructs a new [`Client`].
    pub fn new(config: ClientConfig) -> Result<Self> {
        let (base_url, parsed) =
            resolve_endpoint(config.endpoint.as_deref(), config.region.as_deref())?;
        if let Some(ref api_key) = config.api_key {
            validate_api_key(api_key)?;
        }
        if config.call_timeout.is_zero() {
            return Err(SemcacheError::field("call_timeout", "must be > 0"));
        }
        if config.call_timeout > MAX_CLIENT_TIMEOUT {
            return Err(SemcacheError::field("call_timeout", "must be <= 24h"));
        }
        if config.get_timeout.is_zero() {
            return Err(SemcacheError::field("get_timeout", "must be > 0"));
        }
        if config.get_timeout > MAX_CLIENT_TIMEOUT {
            return Err(SemcacheError::field("get_timeout", "must be <= 24h"));
        }
        config.retry.validate()?;

        let http = match config.http_client {
            Some(client) => client,
            None => {
                let is_loopback = is_loopback_url(&parsed);
                let mut builder = reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(2).min(config.call_timeout))
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent(USER_AGENT);
                if is_loopback {
                    builder = builder.no_proxy();
                }
                builder.build().map_err(|e| {
                    SemcacheError::new(ErrorKind::Internal, 500, "failed building HTTP client")
                        .with_source(e)
                })?
            }
        };

        Ok(Self {
            inner: Arc::new(ClientInner {
                http,
                base_url,
                api_key: config.api_key,
                keyring: config.keyring,
                call_timeout: config.call_timeout,
                get_timeout: config.get_timeout,
                retry: config.retry,
                follow_region_redirects: config.follow_region_redirects,
                region_endpoints: RwLock::new(RegionEndpointCache::default()),
            }),
        })
    }

    fn lookup_region_endpoint(&self, cache_id: Uuid) -> Option<String> {
        self.inner
            .region_endpoints
            .read()
            .ok()
            .and_then(|guard| guard.get(cache_id))
    }

    fn remember_region_endpoint(&self, cache_id: Uuid, endpoint: String) {
        if let Ok(mut guard) = self.inner.region_endpoints.write() {
            guard.insert(cache_id, endpoint);
        }
    }

    fn forget_region_endpoint(&self, cache_id: Uuid) {
        if let Ok(mut guard) = self.inner.region_endpoints.write() {
            guard.remove(cache_id);
        }
    }

    /// Returns the resolved base URL used for API requests.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.inner.base_url
    }

    /// Returns the configured fast lookup timeout used by `get_or_set`.
    #[must_use]
    pub fn get_timeout(&self) -> Duration {
        self.inner.get_timeout
    }

    /// Returns the configured overall call timeout.
    #[must_use]
    pub fn call_timeout(&self) -> Duration {
        self.inner.call_timeout
    }

    /// Lists available Semcache deployment regions and endpoints (`GET /v1/regions`).
    pub async fn list_regions(&self) -> Result<RegionsResponse> {
        self.request_json::<(), RegionsResponse>(
            Method::GET,
            "/v1/regions",
            None,
            None,
            true,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Looks up exact or semantically matching cached answers (`POST /v1/caches/{cache_id}/get`).
    ///
    /// When the response has `encrypted == true` and a keyring is configured, each candidate answer
    /// is decrypted locally bound to the caller's `cache_id`, the effective served `bundle_id`
    /// (`served_bundle_id` when resolved through a merge alias, otherwise the request `bundle_id`),
    /// the effective served `bundle_version` (`served_bundle_version` when populated by the server,
    /// otherwise the request `bundle_version` or [`DEFAULT_BUNDLE_VERSION`]), and the candidate
    /// `question`. Candidates that fail authentication or decryption are omitted from `candidates`.
    pub async fn get(&self, cache_id: Uuid, req: &GetRequest) -> Result<GetResponse> {
        self.get_with_options(
            cache_id,
            req,
            self.inner.call_timeout,
            &KeyringOverride::Inherit,
        )
        .await
    }

    /// Stores a cached answer (`POST /v1/caches/{cache_id}/set`).
    ///
    /// Validates mutual-exclusion rules client-side before sending. When a keyring is configured
    /// and `req.answer_encrypted != Some(true)`, encrypts `req.answer` client-side with AES-256-GCM
    /// bound to `cache_id`, `bundle_id`, effective `bundle_version`, and `question`.
    /// Conditional writes (`only_if_new`, `if_match`, `if_revision`) are never retried.
    pub async fn set(&self, cache_id: Uuid, req: &SetRequest) -> Result<SetResponse> {
        self.set_with_keyring(cache_id, req, &KeyringOverride::Inherit)
            .await
    }

    /// Removes a single cached question from a bundle (`POST /v1/caches/{cache_id}/delete`).
    pub async fn delete(&self, cache_id: Uuid, req: &DeleteRequest) -> Result<DeleteResponse> {
        self.send_delete(cache_id, req, None).await
    }

    /// Removes a single cached question only if its live revision matches `revision` (`>= 1`).
    ///
    /// Returns `deleted: false` when the entry is absent or its live revision has changed.
    /// Rejects `revision == 0` client-side and never retries automatically.
    pub async fn delete_if_revision(
        &self,
        cache_id: Uuid,
        req: &DeleteRequest,
        revision: u64,
    ) -> Result<DeleteResponse> {
        if revision < 1 {
            return Err(SemcacheError::field("if_revision", "must be >= 1"));
        }
        self.send_delete(cache_id, req, Some(revision)).await
    }

    async fn send_delete(
        &self,
        cache_id: Uuid,
        req: &DeleteRequest,
        if_revision: Option<u64>,
    ) -> Result<DeleteResponse> {
        #[derive(Serialize)]
        struct WireDeleteRequest<'a> {
            bundle_id: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            bundle_version: Option<&'a str>,
            question: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            if_revision: Option<u64>,
        }

        let outgoing = WireDeleteRequest {
            bundle_id: &req.bundle_id,
            bundle_version: req.bundle_version.as_deref(),
            question: sanitize_question(&req.question),
            if_revision,
        };
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/delete"),
            Some(cache_id),
            Some(&outgoing),
            if_revision.is_none(),
            Some(Uuid::new_v4().to_string()),
            self.inner.call_timeout,
        )
        .await
    }

    /// Invalidates all versions and entries for a bundle (`POST /v1/caches/{cache_id}/delete-bundle`).
    pub async fn delete_bundle(
        &self,
        cache_id: Uuid,
        bundle_id: impl Into<String>,
    ) -> Result<DeleteBundleResponse> {
        let req = DeleteBundleRequest {
            bundle_id: bundle_id.into(),
        };
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/delete-bundle"),
            Some(cache_id),
            Some(&req),
            true,
            Some(Uuid::new_v4().to_string()),
            self.inner.call_timeout,
        )
        .await
    }

    /// Compares cached answers for a question across two versions of a bundle
    /// (`POST /v1/caches/{cache_id}/diff`).
    ///
    /// When `resp.encrypted == true` and a keyring is configured, both sides are decrypted locally
    /// and `answer_changed` is recomputed from the decrypted plaintexts.
    pub async fn diff(&self, cache_id: Uuid, req: &DiffRequest) -> Result<DiffResponse> {
        self.diff_with_keyring(cache_id, req, &KeyringOverride::Inherit)
            .await
    }

    /// Lists active entries in a cache (`POST /v1/caches/{cache_id}/entries`).
    ///
    /// When `resp.encrypted == true`, `include_answers == Some(true)`, and a keyring is configured,
    /// each item's `answer` is decrypted locally bound to `cache_id`, `item.bundle_id`,
    /// `item.bundle_version`, and `item.question`. Items whose payload fails decryption keep their
    /// metadata with `answer: None`.
    pub async fn list_entries(
        &self,
        cache_id: Uuid,
        req: &ListEntriesRequest,
    ) -> Result<ListEntriesResponse> {
        self.list_entries_with_keyring(cache_id, req, &KeyringOverride::Inherit)
            .await
    }

    /// Lists live bundles in a cache (`POST /v1/caches/{cache_id}/bundles`).
    pub async fn list_bundles(
        &self,
        cache_id: Uuid,
        req: &ListBundlesRequest,
    ) -> Result<Page<BundleSummaryRecord>> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/bundles"),
            Some(cache_id),
            Some(req),
            true,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Lists version history for a bundle (`POST /v1/caches/{cache_id}/versions`).
    pub async fn bundle_versions(
        &self,
        cache_id: Uuid,
        req: &VersionsRequest,
    ) -> Result<Page<BundleVersionRecord>> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/versions"),
            Some(cache_id),
            Some(req),
            true,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Removes one specific version of a bundle (`POST /v1/caches/{cache_id}/delete-version`).
    pub async fn delete_version(
        &self,
        cache_id: Uuid,
        req: &DeleteVersionRequest,
    ) -> Result<DeleteVersionResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/delete-version"),
            Some(cache_id),
            Some(req),
            true,
            Some(Uuid::new_v4().to_string()),
            self.inner.call_timeout,
        )
        .await
    }

    /// Creates or updates bundle-level and version-level metadata and source document manifests
    /// (`POST /v1/caches/{cache_id}/bundles/metadata`).
    pub async fn upsert_bundle_metadata(
        &self,
        cache_id: Uuid,
        req: &UpsertBundleMetadataRequest,
    ) -> Result<UpsertBundleMetadataResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/bundles/metadata"),
            Some(cache_id),
            Some(req),
            false,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Locks a bundle onto an existing version (`POST /v1/caches/{cache_id}/golden-lock/lock`).
    pub async fn golden_lock(
        &self,
        cache_id: Uuid,
        req: &GoldenLockRequest,
    ) -> Result<GoldenLockRecord> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/lock"),
            Some(cache_id),
            Some(req),
            false,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Promotes a reviewed candidate version to become the active Golden Lock version
    /// (`POST /v1/caches/{cache_id}/golden-lock/approve`).
    pub async fn golden_approve(
        &self,
        cache_id: Uuid,
        req: &GoldenApproveRequest,
    ) -> Result<GoldenApproveResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/approve"),
            Some(cache_id),
            Some(req),
            false,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Removes an active Golden Lock from a bundle (`POST /v1/caches/{cache_id}/golden-lock/unlock`).
    pub async fn golden_unlock(
        &self,
        cache_id: Uuid,
        req: &GoldenUnlockRequest,
    ) -> Result<GoldenLockRecord> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/unlock"),
            Some(cache_id),
            Some(req),
            false,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Freezes a staged candidate version for Change Review
    /// (`POST /v1/caches/{cache_id}/golden-lock/freeze`).
    pub async fn golden_freeze(
        &self,
        cache_id: Uuid,
        req: &GoldenFreezeRequest,
    ) -> Result<GoldenFreezeResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/freeze"),
            Some(cache_id),
            Some(req),
            false,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Unfreezes a staged candidate version so updates can resume
    /// (`POST /v1/caches/{cache_id}/golden-lock/unfreeze`).
    pub async fn golden_unfreeze(
        &self,
        cache_id: Uuid,
        req: &GoldenFreezeRequest,
    ) -> Result<GoldenFreezeResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/unfreeze"),
            Some(cache_id),
            Some(req),
            false,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Retrieves the Golden Lock status and pending candidate versions for a bundle
    /// (`POST /v1/caches/{cache_id}/golden-lock/status`).
    pub async fn golden_status(
        &self,
        cache_id: Uuid,
        req: &GoldenStatusRequest,
    ) -> Result<GoldenStatusResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/status"),
            Some(cache_id),
            Some(req),
            true,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Lists locked bundles in a cache (`POST /v1/caches/{cache_id}/golden-lock/list`).
    pub async fn golden_list(
        &self,
        cache_id: Uuid,
        req: &GoldenListRequest,
    ) -> Result<Page<GoldenLockStatusSummary>> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/list"),
            Some(cache_id),
            Some(req),
            true,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Runs a Golden Lock Change Review comparing a candidate version against the active golden
    /// version (`POST /v1/caches/{cache_id}/golden-lock/review`).
    ///
    /// When `resp.encrypted == true`, `include_answers == Some(true)`, and a keyring is configured,
    /// each side's answer is decrypted locally bound to `cache_id`, `resp.bundle_id`, that side's
    /// version (`summary.golden_version` or `summary.candidate_version`), and `item.question`.
    /// Sides whose payload fails decryption keep their metadata with `answer: None`.
    pub async fn golden_review(
        &self,
        cache_id: Uuid,
        req: &GoldenReviewRequest,
    ) -> Result<GoldenReviewResponse> {
        self.golden_review_with_keyring(cache_id, req, &KeyringOverride::Inherit)
            .await
    }

    /// Lists the immutable Golden Lock audit history for a bundle
    /// (`POST /v1/caches/{cache_id}/golden-lock/history`).
    pub async fn golden_history(
        &self,
        cache_id: Uuid,
        req: &GoldenHistoryRequest,
    ) -> Result<Page<GoldenLockHistoryRecord>> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/history"),
            Some(cache_id),
            Some(req),
            true,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    /// Copies entries from one version to another on plaintext or server-side-encrypted caches
    /// (`POST /v1/caches/{cache_id}/golden-lock/copy-version`).
    pub async fn golden_copy_version(
        &self,
        cache_id: Uuid,
        req: &GoldenCopyVersionRequest,
    ) -> Result<GoldenCopyVersionResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/golden-lock/copy-version"),
            Some(cache_id),
            Some(req),
            false,
            None,
            self.inner.call_timeout,
        )
        .await
    }

    pub(crate) fn effective_keyring<'a>(
        &'a self,
        override_kr: &'a KeyringOverride,
    ) -> Option<&'a Keyring> {
        match override_kr {
            KeyringOverride::Inherit => self.inner.keyring.as_ref(),
            KeyringOverride::Use(kr) => Some(kr),
            KeyringOverride::Disable => None,
        }
    }

    pub(crate) async fn get_with_options(
        &self,
        cache_id: Uuid,
        req: &GetRequest,
        timeout: Duration,
        keyring_override: &KeyringOverride,
    ) -> Result<GetResponse> {
        let mut outgoing = req.clone();
        outgoing.question = sanitize_question(&outgoing.question);
        let mut resp: GetResponse = self
            .request_json(
                Method::POST,
                &format!("/v1/caches/{cache_id}/get"),
                Some(cache_id),
                Some(&outgoing),
                true,
                None,
                timeout,
            )
            .await?;

        let keyring = self.effective_keyring(keyring_override);
        check_encryption_contract(resp.encrypted, keyring.is_some())?;

        if resp.encrypted
            && let Some(keyring) = keyring
        {
            let served_bundle = resp
                .served_bundle_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&outgoing.bundle_id);
            let effective_version = if !resp.served_bundle_version.is_empty() {
                resp.served_bundle_version.as_str()
            } else {
                outgoing
                    .bundle_version
                    .as_deref()
                    .unwrap_or(DEFAULT_BUNDLE_VERSION)
            };
            resp.candidates = resp
                .candidates
                .into_iter()
                .filter_map(|cand| {
                    decrypt_candidate(keyring, cache_id, served_bundle, effective_version, cand)
                })
                .collect();
        }
        Ok(resp)
    }

    pub(crate) async fn set_with_keyring(
        &self,
        cache_id: Uuid,
        req: &SetRequest,
        keyring_override: &KeyringOverride,
    ) -> Result<SetResponse> {
        self.set_with_options(
            cache_id,
            req,
            keyring_override,
            self.inner.call_timeout,
            !req.is_conditional(),
        )
        .await
    }

    pub(crate) async fn set_with_options(
        &self,
        cache_id: Uuid,
        req: &SetRequest,
        keyring_override: &KeyringOverride,
        timeout: Duration,
        allow_retry: bool,
    ) -> Result<SetResponse> {
        req.validate()?;
        let mut outgoing = req.clone();
        outgoing.question = sanitize_question(&outgoing.question);
        if let Some(keyring) = self.effective_keyring(keyring_override)
            && outgoing.answer_encrypted != Some(true)
        {
            let effective_version = outgoing
                .bundle_version
                .as_deref()
                .unwrap_or(DEFAULT_BUNDLE_VERSION);
            let binding = EnvelopeBinding {
                cache_id,
                bundle_id: &outgoing.bundle_id,
                bundle_version: effective_version,
                question: &outgoing.question,
            };
            outgoing.answer = encrypt_base64(keyring, &binding, &outgoing.answer)?;
            outgoing.answer_encrypted = Some(true);
        }

        let retryable = allow_retry && !outgoing.is_conditional();
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/set"),
            Some(cache_id),
            Some(&outgoing),
            retryable,
            Some(Uuid::new_v4().to_string()),
            timeout,
        )
        .await
    }

    pub(crate) async fn diff_with_keyring(
        &self,
        cache_id: Uuid,
        req: &DiffRequest,
        keyring_override: &KeyringOverride,
    ) -> Result<DiffResponse> {
        let mut outgoing = req.clone();
        outgoing.question = sanitize_question(&outgoing.question);
        let mut resp: DiffResponse = self
            .request_json(
                Method::POST,
                &format!("/v1/caches/{cache_id}/diff"),
                Some(cache_id),
                Some(&outgoing),
                true,
                None,
                self.inner.call_timeout,
            )
            .await?;

        let keyring = self.effective_keyring(keyring_override);
        check_encryption_contract(resp.encrypted, keyring.is_some())?;

        if resp.encrypted
            && let Some(keyring) = keyring
        {
            resp.from.candidate = resp.from.candidate.and_then(|cand| {
                decrypt_candidate(
                    keyring,
                    cache_id,
                    &outgoing.bundle_id,
                    &outgoing.from_version,
                    cand,
                )
            });
            resp.to.candidate = resp.to.candidate.and_then(|cand| {
                decrypt_candidate(
                    keyring,
                    cache_id,
                    &outgoing.bundle_id,
                    &outgoing.to_version,
                    cand,
                )
            });
            resp.answer_changed = match (&resp.from.candidate, &resp.to.candidate) {
                (Some(from_cand), Some(to_cand)) => Some(from_cand.answer != to_cand.answer),
                _ => None,
            };
        }
        Ok(resp)
    }

    pub(crate) async fn list_entries_with_keyring(
        &self,
        cache_id: Uuid,
        req: &ListEntriesRequest,
        keyring_override: &KeyringOverride,
    ) -> Result<ListEntriesResponse> {
        let mut resp: ListEntriesResponse = self
            .request_json(
                Method::POST,
                &format!("/v1/caches/{cache_id}/entries"),
                Some(cache_id),
                Some(req),
                true,
                None,
                self.inner.call_timeout,
            )
            .await?;

        let keyring = self.effective_keyring(keyring_override);
        if req.include_answers == Some(true) || resp.items.iter().any(|item| item.answer.is_some())
        {
            check_encryption_contract(resp.encrypted, keyring.is_some())?;
        }

        if resp.encrypted
            && let Some(keyring) = keyring
        {
            for item in &mut resp.items {
                if let Some(encoded) = item.answer.take() {
                    let binding = EnvelopeBinding {
                        cache_id,
                        bundle_id: &item.bundle_id,
                        bundle_version: &item.bundle_version,
                        question: &item.question,
                    };
                    item.answer = decrypt_base64(keyring, &binding, &encoded).ok();
                }
            }
        }
        Ok(resp)
    }

    pub(crate) async fn golden_review_with_keyring(
        &self,
        cache_id: Uuid,
        req: &GoldenReviewRequest,
        keyring_override: &KeyringOverride,
    ) -> Result<GoldenReviewResponse> {
        let mut resp: GoldenReviewResponse = self
            .request_json(
                Method::POST,
                &format!("/v1/caches/{cache_id}/golden-lock/review"),
                Some(cache_id),
                Some(req),
                true,
                None,
                self.inner.call_timeout,
            )
            .await?;

        let keyring = self.effective_keyring(keyring_override);
        let has_any_answer = req.include_answers != Some(false)
            || resp.items.iter().any(|item| {
                item.golden.as_ref().is_some_and(|s| s.answer.is_some())
                    || item.candidate.as_ref().is_some_and(|s| s.answer.is_some())
            });
        if has_any_answer {
            check_encryption_contract(resp.encrypted, keyring.is_some())?;
        }

        if resp.encrypted
            && let Some(keyring) = keyring
        {
            let bundle_id = if !resp.bundle_id.is_empty() {
                resp.bundle_id.as_str()
            } else {
                req.bundle_id.as_str()
            };
            let golden_ver = resp.summary.golden_version.as_str();
            let cand_ver = resp.summary.candidate_version.as_str();
            for item in &mut resp.items {
                if let Some(side) = &mut item.golden
                    && let Some(encoded) = side.answer.take()
                {
                    let binding = EnvelopeBinding {
                        cache_id,
                        bundle_id,
                        bundle_version: golden_ver,
                        question: &item.question,
                    };
                    side.answer = decrypt_base64(keyring, &binding, &encoded).ok();
                }
                if let Some(side) = &mut item.candidate
                    && let Some(encoded) = side.answer.take()
                {
                    let binding = EnvelopeBinding {
                        cache_id,
                        bundle_id,
                        bundle_version: cand_ver,
                        question: &item.question,
                    };
                    side.answer = decrypt_base64(keyring, &binding, &encoded).ok();
                }
            }
        }
        Ok(resp)
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        cache_id: Option<Uuid>,
        body: Option<&B>,
        retryable: bool,
        idempotency_key: Option<String>,
        timeout: Duration,
    ) -> Result<R> {
        let mut active_base_url = if self.inner.follow_region_redirects
            && let Some(cid) = cache_id
            && let Some(cached) = self.lookup_region_endpoint(cid)
        {
            cached
        } else {
            self.inner.base_url.clone()
        };
        let mut followed_region_redirect = false;
        let body_bytes = match body {
            Some(payload) => Some(serde_json::to_vec(payload).map_err(|e| {
                SemcacheError::field("body", format!("failed serializing request: {e}"))
            })?),
            None => None,
        };

        let bounded_timeout = timeout.min(MAX_CLIENT_TIMEOUT);
        let now = Instant::now();
        let deadline = now
            .checked_add(bounded_timeout)
            .unwrap_or_else(|| now + MAX_CLIENT_TIMEOUT);
        let max_attempts = if retryable {
            self.inner.retry.max_attempts
        } else {
            1
        };

        let mut attempt = 1;
        while attempt <= max_attempts {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SemcacheError::new(
                    ErrorKind::DeadlineExceeded,
                    504,
                    "request deadline exceeded",
                ));
            }

            let url = format!("{active_base_url}{path}");
            let err = match self
                .send_and_decode::<R>(
                    method.clone(),
                    &url,
                    body_bytes.as_deref(),
                    idempotency_key.as_deref(),
                    deadline,
                )
                .await
            {
                Ok(parsed) => return Ok(parsed),
                Err(err) => err,
            };

            if err.kind == ErrorKind::WrongRegion
                && self.inner.follow_region_redirects
                && let Some(cid) = cache_id
            {
                if !followed_region_redirect
                    && let Some(target) = err.endpoint.as_deref()
                    && let Some(trusted) =
                        resolve_trusted_redirect_endpoint(target, &self.inner.base_url)
                    && trusted != active_base_url
                {
                    followed_region_redirect = true;
                    active_base_url = trusted.clone();
                    self.remember_region_endpoint(cid, trusted);
                    continue;
                }
                self.forget_region_endpoint(cid);
                return Err(err);
            }

            if attempt >= max_attempts || !err.is_retryable() {
                return Err(err);
            }

            let wait = compute_backoff(attempt, &self.inner.retry, err.retry_after());
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || wait >= left {
                return Err(err);
            }
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
            attempt += 1;
        }

        Err(SemcacheError::new(
            ErrorKind::Internal,
            500,
            "retry loop exhausted",
        ))
    }

    async fn send_and_decode<R: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<&[u8]>,
        idempotency_key: Option<&str>,
        deadline: Instant,
    ) -> Result<R> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(SemcacheError::new(
                ErrorKind::DeadlineExceeded,
                504,
                "request deadline exceeded",
            ));
        }

        let mut req = self
            .inner
            .http
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json")
            .timeout(remaining);
        if let Some(api_key) = &self.inner.api_key {
            req = req.bearer_auth(api_key);
        }
        if let Some(idem) = idempotency_key {
            req = req.header("Idempotency-Key", idem);
        }
        if let Some(bytes) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes.to_vec());
        }

        let resp = req.send().await.map_err(|e| {
            let now = Instant::now();
            if e.is_builder() {
                SemcacheError::new(
                    ErrorKind::InvalidInput,
                    400,
                    "invalid HTTP request configuration",
                )
            } else if e.is_connect() && now < deadline {
                SemcacheError::new(ErrorKind::Unavailable, 503, "HTTP connect failure")
                    .with_source(e)
            } else if e.is_timeout() || now >= deadline {
                SemcacheError::new(ErrorKind::DeadlineExceeded, 504, "HTTP request timed out")
                    .with_source(e)
            } else {
                SemcacheError::new(ErrorKind::Unavailable, 503, "HTTP transport failure")
                    .with_source(e)
            }
        })?;

        let status = resp.status();
        if status.is_success() {
            let body_left = deadline.saturating_duration_since(Instant::now());
            if body_left.is_zero() {
                return Err(SemcacheError::new(
                    ErrorKind::DeadlineExceeded,
                    504,
                    "request deadline exceeded while reading response body",
                ));
            }
            let bytes = tokio::time::timeout(body_left, resp.bytes())
                .await
                .map_err(|_| {
                    SemcacheError::new(
                        ErrorKind::DeadlineExceeded,
                        504,
                        "timed out reading response body",
                    )
                })?
                .map_err(|e| {
                    if e.is_timeout() || Instant::now() >= deadline {
                        SemcacheError::new(
                            ErrorKind::DeadlineExceeded,
                            504,
                            "timed out reading response body",
                        )
                        .with_source(e)
                    } else {
                        SemcacheError::new(
                            ErrorKind::Unavailable,
                            503,
                            "failed reading response body",
                        )
                        .with_source(e)
                    }
                })?;
            return serde_json::from_slice::<R>(&bytes).map_err(|e| {
                SemcacheError::new(
                    ErrorKind::Internal,
                    status.as_u16(),
                    "failed decoding JSON response",
                )
                .with_source(e)
            });
        }

        Err(decode_error_response(resp, deadline).await)
    }
}

fn decrypt_candidate(
    keyring: &Keyring,
    cache_id: Uuid,
    bundle_id: &str,
    bundle_version: &str,
    cand: Candidate,
) -> Option<Candidate> {
    let binding = EnvelopeBinding {
        cache_id,
        bundle_id,
        bundle_version,
        question: &cand.question,
    };
    let plaintext = decrypt_base64(keyring, &binding, &cand.answer).ok()?;
    Some(Candidate {
        answer: plaintext,
        ..cand
    })
}

async fn decode_error_response(resp: reqwest::Response, deadline: Instant) -> SemcacheError {
    let status = resp.status().as_u16();
    let header_request_id = resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let header_retry_after_ms = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| parse_retry_after(raw, SystemTime::now()))
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if (300..400).contains(&status) {
        let mut err = SemcacheError::new(
            ErrorKind::Internal,
            status,
            format!("unexpected HTTP {status} redirect (redirects are disabled)"),
        );
        err.details_mut().request_id = header_request_id;
        return err;
    }

    let body_left = deadline.saturating_duration_since(Instant::now());
    let bytes = if body_left.is_zero() {
        Vec::new()
    } else {
        match tokio::time::timeout(body_left, resp.bytes()).await {
            Ok(Ok(b)) => b.to_vec(),
            _ => Vec::new(),
        }
    };

    if content_type.contains("json")
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(&bytes)
    {
        let kind = map
            .get("kind")
            .and_then(|v| serde_json::from_value::<ErrorKind>(v.clone()).ok())
            .unwrap_or_else(|| ErrorKind::from_status(status));
        let detail = map
            .get("detail")
            .and_then(|v| v.as_str())
            .or_else(|| map.get("title").and_then(|v| v.as_str()))
            .map(str::to_owned)
            .unwrap_or_else(|| format!("HTTP {status} error"));
        let code = map
            .get("code")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let fields = parse_field_errors(map.get("fields"));
        let request_id = map
            .get("request_id")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or(header_request_id);
        let retry_after_ms = map
            .get("retry_after_ms")
            .and_then(|v| v.as_u64())
            .or(header_retry_after_ms);
        let region = map
            .get("region")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let endpoint = map
            .get("endpoint")
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        let mut err = SemcacheError::new(kind, status, detail);
        let details = err.details_mut();
        details.code = code;
        details.fields = fields;
        details.request_id = request_id;
        details.retry_after_ms = retry_after_ms;
        details.region = region;
        details.endpoint = endpoint;
        return err;
    }

    let mut err = SemcacheError::new(
        ErrorKind::from_status(status),
        status,
        format!("HTTP {status} error"),
    );
    let details = err.details_mut();
    details.request_id = header_request_id;
    details.retry_after_ms = header_retry_after_ms;
    err
}

fn parse_field_errors(raw: Option<&serde_json::Value>) -> Vec<FieldError> {
    let mut out = Vec::new();
    match raw {
        Some(serde_json::Value::Array(arr)) => {
            for item in arr {
                if let Some(obj) = item.as_object()
                    && let (Some(field), Some(message)) = (
                        obj.get("field").and_then(|v| v.as_str()),
                        obj.get("message").and_then(|v| v.as_str()),
                    )
                {
                    out.push(FieldError::new(field, message));
                }
            }
        }
        Some(serde_json::Value::Object(obj)) => {
            for (field, val) in obj {
                let message = val
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| val.to_string());
                out.push(FieldError::new(field, message));
            }
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{is_loopback_url, resolve_trusted_redirect_endpoint};
    use url::Url;

    #[test]
    fn should_detect_all_loopback_hosts_including_127_subnet_and_ipv6() {
        for good in [
            "http://localhost:8080",
            "http://LOCALHOST:8080",
            "http://127.0.0.1:8080",
            "http://127.0.0.2:8080",
            "http://[::1]:8080",
        ] {
            let url = Url::parse(good).unwrap();
            assert!(is_loopback_url(&url), "expected loopback for {good}");
        }
        for bad in [
            "https://api.semcache.io",
            "http://192.168.1.1:8080",
            "http://10.0.0.1:8080",
            "http://[2001:db8::1]:8080",
        ] {
            let url = Url::parse(bad).unwrap();
            assert!(!is_loopback_url(&url), "expected non-loopback for {bad}");
        }
        assert_eq!(
            resolve_trusted_redirect_endpoint("http://127.0.0.2:9000", "http://[::1]:8080")
                .as_deref(),
            Some("http://127.0.0.2:9000")
        );
    }

    #[test]
    fn should_validate_trusted_421_redirect_targets_strictly() {
        assert_eq!(
            resolve_trusted_redirect_endpoint(
                "https://eu-central-1.api.semcache.io/",
                "https://api.semcache.io"
            )
            .as_deref(),
            Some("https://eu-central-1.api.semcache.io")
        );
        assert_eq!(
            resolve_trusted_redirect_endpoint(
                "https://us-east-1.api.staging.semcache.io",
                "https://api.staging.semcache.io"
            )
            .as_deref(),
            Some("https://us-east-1.api.staging.semcache.io")
        );
        for bad in [
            "https://evil.example.com",
            "https://api.semcache.io.evil.com",
            "http://eu-central-1.api.semcache.io",
            "https://user:pass@eu-central-1.api.semcache.io",
            "https://eu-central-1.api.semcache.io:8443",
            "https://eu-central-1.api.semcache.io/extra",
            "https://eu-central-1.api.staging.semcache.io",
        ] {
            assert_eq!(
                resolve_trusted_redirect_endpoint(bad, "https://api.semcache.io"),
                None,
                "expected {bad} to be rejected"
            );
        }
    }
}
