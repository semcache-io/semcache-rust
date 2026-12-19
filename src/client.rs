//! Low-level HTTP plumbing client for the Semcache public API.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::time::Instant;
use url::Url;
use uuid::Uuid;

use crate::crypto::{EnvelopeBinding, Keyring, decrypt_base64, encrypt_base64};
use crate::error::{ErrorKind, FieldError, Result, SemcacheError};
use crate::retry::{RetryPolicy, compute_backoff, parse_retry_after};
use crate::types::{
    BundleSummaryRecord, BundleVersionRecord, Candidate, DEFAULT_BUNDLE_VERSION, DEFAULT_ENDPOINT,
    DeleteBundleRequest, DeleteBundleResponse, DeleteRequest, DeleteResponse, DiffRequest,
    DiffResponse, GetRequest, GetResponse, ListBundlesRequest, ListEntriesRequest,
    ListEntriesResponse, Page, RegionsResponse, SetRequest, SetResponse, VersionsRequest,
};

const USER_AGENT: &str = concat!("semcache-sdk-rust/", env!("CARGO_PKG_VERSION"));

/// Validates a region slug and returns its regional API base URL
/// (`https://<region>.api.semcache.io`).
///
/// Region slugs must be 2–32 lowercase ASCII characters matching
/// `^[a-z][a-z0-9-]*[a-z0-9]$` with no consecutive hyphens (`--`).
pub fn regional_endpoint(region: &str) -> Result<String> {
    let trimmed = region.trim();
    let bytes = trimmed.as_bytes();
    let valid = trimmed == region
        && (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !trimmed.contains("--");
    if !valid {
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
    Ok((trimmed.to_owned(), parsed))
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
        if config.call_timeout.is_zero() {
            return Err(SemcacheError::field("call_timeout", "must be > 0"));
        }
        if config.get_timeout.is_zero() {
            return Err(SemcacheError::field("get_timeout", "must be > 0"));
        }
        config.retry.validate()?;

        let http = match config.http_client {
            Some(client) => client,
            None => {
                let is_loopback =
                    matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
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
            }),
        })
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
            true,
            self.inner.call_timeout,
        )
        .await
    }

    /// Looks up exact or semantically matching cached answers (`POST /v1/caches/{cache_id}/get`).
    ///
    /// When the response has `encrypted == true` and a keyring is configured, each candidate answer
    /// is decrypted locally bound to the caller's `cache_id`, `bundle_id`, effective
    /// `bundle_version`, and candidate `question`. Candidates that fail authentication or decryption
    /// are omitted from `candidates`.
    pub async fn get(&self, cache_id: Uuid, req: &GetRequest) -> Result<GetResponse> {
        self.get_with_options(cache_id, req, self.inner.call_timeout, None)
            .await
    }

    /// Stores a cached answer (`POST /v1/caches/{cache_id}/set`).
    ///
    /// Validates mutual-exclusion rules client-side before sending. When a keyring is configured
    /// and `req.answer_encrypted != Some(true)`, encrypts `req.answer` client-side with AES-256-GCM
    /// bound to `cache_id`, `bundle_id`, effective `bundle_version`, and `question`.
    /// Conditional writes (`only_if_new`, `if_match`, `if_revision`) are never retried.
    pub async fn set(&self, cache_id: Uuid, req: &SetRequest) -> Result<SetResponse> {
        self.set_with_keyring(cache_id, req, None).await
    }

    /// Removes a single cached question from a bundle (`POST /v1/caches/{cache_id}/delete`).
    pub async fn delete(&self, cache_id: Uuid, req: &DeleteRequest) -> Result<DeleteResponse> {
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/delete"),
            Some(req),
            true,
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
            Some(&req),
            true,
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
        self.diff_with_keyring(cache_id, req, None).await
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
        self.list_entries_with_keyring(cache_id, req, None).await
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
            Some(req),
            true,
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
            Some(req),
            true,
            self.inner.call_timeout,
        )
        .await
    }

    pub(crate) fn effective_keyring<'a>(
        &'a self,
        override_kr: Option<&'a Keyring>,
    ) -> Option<&'a Keyring> {
        override_kr.or(self.inner.keyring.as_ref())
    }

    pub(crate) async fn get_with_options(
        &self,
        cache_id: Uuid,
        req: &GetRequest,
        timeout: Duration,
        keyring_override: Option<&Keyring>,
    ) -> Result<GetResponse> {
        let mut resp: GetResponse = self
            .request_json(
                Method::POST,
                &format!("/v1/caches/{cache_id}/get"),
                Some(req),
                true,
                timeout,
            )
            .await?;

        if resp.encrypted
            && let Some(keyring) = self.effective_keyring(keyring_override)
        {
            let effective_version = req
                .bundle_version
                .as_deref()
                .unwrap_or(DEFAULT_BUNDLE_VERSION);
            resp.candidates = resp
                .candidates
                .into_iter()
                .filter_map(|cand| {
                    decrypt_candidate(keyring, cache_id, &req.bundle_id, effective_version, cand)
                })
                .collect();
        }
        Ok(resp)
    }

    pub(crate) async fn set_with_keyring(
        &self,
        cache_id: Uuid,
        req: &SetRequest,
        keyring_override: Option<&Keyring>,
    ) -> Result<SetResponse> {
        req.validate()?;
        let mut outgoing = req.clone();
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

        let retryable = !outgoing.is_conditional();
        self.request_json(
            Method::POST,
            &format!("/v1/caches/{cache_id}/set"),
            Some(&outgoing),
            retryable,
            self.inner.call_timeout,
        )
        .await
    }

    pub(crate) async fn diff_with_keyring(
        &self,
        cache_id: Uuid,
        req: &DiffRequest,
        keyring_override: Option<&Keyring>,
    ) -> Result<DiffResponse> {
        let mut resp: DiffResponse = self
            .request_json(
                Method::POST,
                &format!("/v1/caches/{cache_id}/diff"),
                Some(req),
                true,
                self.inner.call_timeout,
            )
            .await?;

        if resp.encrypted
            && let Some(keyring) = self.effective_keyring(keyring_override)
        {
            resp.from.candidate = resp.from.candidate.and_then(|cand| {
                decrypt_candidate(keyring, cache_id, &req.bundle_id, &req.from_version, cand)
            });
            resp.to.candidate = resp.to.candidate.and_then(|cand| {
                decrypt_candidate(keyring, cache_id, &req.bundle_id, &req.to_version, cand)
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
        keyring_override: Option<&Keyring>,
    ) -> Result<ListEntriesResponse> {
        let mut resp: ListEntriesResponse = self
            .request_json(
                Method::POST,
                &format!("/v1/caches/{cache_id}/entries"),
                Some(req),
                true,
                self.inner.call_timeout,
            )
            .await?;

        if resp.encrypted
            && let Some(keyring) = self.effective_keyring(keyring_override)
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

    async fn request_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        retryable: bool,
        timeout: Duration,
    ) -> Result<R> {
        let url = format!("{}{}", self.inner.base_url, path);
        let body_bytes = match body {
            Some(payload) => Some(serde_json::to_vec(payload).map_err(|e| {
                SemcacheError::field("body", format!("failed serializing request: {e}"))
            })?),
            None => None,
        };

        let deadline = Instant::now() + timeout;
        let max_attempts = if retryable {
            self.inner.retry.max_attempts
        } else {
            1
        };

        for attempt in 1..=max_attempts {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SemcacheError::new(
                    ErrorKind::DeadlineExceeded,
                    504,
                    "request deadline exceeded",
                ));
            }

            let err = match self
                .send_and_decode::<R>(method.clone(), &url, body_bytes.as_deref(), deadline)
                .await
            {
                Ok(parsed) => return Ok(parsed),
                Err(err) => err,
            };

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
        if let Some(bytes) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes.to_vec());
        }

        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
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
                    SemcacheError::new(ErrorKind::Unavailable, 503, "failed reading response body")
                        .with_source(e)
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
