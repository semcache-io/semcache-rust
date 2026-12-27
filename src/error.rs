//! Structured error types returned by the Semcache SDK.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical error classification returned by the Semcache API and SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ErrorKind {
    /// Request failed client-side or server-side input validation (`400`).
    InvalidInput,
    /// Missing, expired, or invalid API key (`401`).
    Unauthorized,
    /// Authenticated caller lacks permission or workspace is suspended (`403`).
    Forbidden,
    /// Target cache or resource does not exist (`404`).
    NotFound,
    /// HTTP method not allowed for this route (`405`).
    MethodNotAllowed,
    /// Precondition or quota conflict (`409`).
    Conflict,
    /// Request body exceeded server size limits (`413`).
    PayloadTooLarge,
    /// Cache is hosted in a different region; retry against the returned endpoint (`421`).
    WrongRegion,
    /// Request rate limit exceeded (`429`).
    RateLimited,
    /// Service temporarily unavailable or transient transport error (`502`/`503`).
    Unavailable,
    /// Request exceeded caller deadline or upstream timeout (`504`).
    DeadlineExceeded,
    /// Unexpected server or protocol error (`500`).
    Internal,
}

impl ErrorKind {
    /// Maps an HTTP status code to its canonical [`ErrorKind`].
    #[must_use]
    pub const fn from_status(status: u16) -> Self {
        match status {
            400 | 422 => Self::InvalidInput,
            401 => Self::Unauthorized,
            403 => Self::Forbidden,
            404 => Self::NotFound,
            405 => Self::MethodNotAllowed,
            408 => Self::DeadlineExceeded,
            409 => Self::Conflict,
            413 => Self::PayloadTooLarge,
            421 => Self::WrongRegion,
            429 => Self::RateLimited,
            502 | 503 => Self::Unavailable,
            504 => Self::DeadlineExceeded,
            _ => Self::Internal,
        }
    }

    /// Returns the wire snake_case identifier for this error kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Conflict => "conflict",
            Self::PayloadTooLarge => "payload_too_large",
            Self::WrongRegion => "wrong_region",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-field validation detail attached to [`ErrorKind::InvalidInput`] errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldError {
    /// Name of the invalid field.
    pub field: String,
    /// Human-readable reason the field is invalid.
    pub message: String,
}

impl FieldError {
    /// Creates a new field validation error.
    #[must_use]
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Structured fields carried inside [`SemcacheError`].
///
/// Boxed inside [`SemcacheError`] so `Result<T, SemcacheError>` remains compact on the stack.
/// All fields are directly accessible on [`SemcacheError`] via [`Deref`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorDetails {
    /// Canonical error category.
    pub kind: ErrorKind,
    /// HTTP status code associated with this error (`0` when not tied to an HTTP response).
    pub status: u16,
    /// Human-readable error message.
    pub detail: String,
    /// Optional machine-readable error sub-code from RFC 9457 `Problem` (for example,
    /// `"golden_locked"`, `"version_frozen"`, `"candidate_changed"`, or `"missing_golden_keys"`).
    pub code: Option<String>,
    /// Optional per-field validation failures.
    pub fields: Vec<FieldError>,
    /// Server-assigned request identifier for support and tracing.
    pub request_id: Option<String>,
    /// Server-suggested backoff delay in milliseconds (from JSON body or `Retry-After`).
    pub retry_after_ms: Option<u64>,
    /// Target region slug populated on [`ErrorKind::WrongRegion`] (`421`) responses.
    pub region: Option<String>,
    /// Target regional endpoint populated on [`ErrorKind::WrongRegion`] (`421`) responses.
    pub endpoint: Option<String>,
}

/// Structured error returned by all Semcache SDK operations.
///
/// Implements [`Deref<Target = ErrorDetails>`], exposing `kind`, `status`, `detail`, `code`,
/// `fields`, `request_id`, `retry_after_ms`, `region`, and `endpoint` directly while keeping
/// `Result` stack frames small.
#[derive(Debug, Clone, Error)]
#[error("{}", self.format_display())]
pub struct SemcacheError {
    inner: Box<ErrorDetails>,
    #[source]
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl Deref for SemcacheError {
    type Target = ErrorDetails;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl SemcacheError {
    /// Creates a structured error without field errors or metadata.
    #[must_use]
    pub fn new(kind: ErrorKind, status: u16, detail: impl Into<String>) -> Self {
        Self {
            inner: Box::new(ErrorDetails {
                kind,
                status,
                detail: detail.into(),
                code: None,
                fields: Vec::new(),
                request_id: None,
                retry_after_ms: None,
                region: None,
                endpoint: None,
            }),
            source: None,
        }
    }

    /// Creates a client-side [`ErrorKind::InvalidInput`] error (`400`).
    #[must_use]
    pub fn invalid_input(detail: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput, 400, detail)
    }

    /// Creates a client-side [`ErrorKind::InvalidInput`] error attached to a single field.
    #[must_use]
    pub fn field(field: impl Into<String>, message: impl Into<String>) -> Self {
        let field = field.into();
        let message = message.into();
        let detail = format!("{field}: {message}");
        let mut err = Self::new(ErrorKind::InvalidInput, 400, detail);
        err.inner.fields.push(FieldError { field, message });
        err
    }

    /// Attaches an underlying error source for error chain inspection.
    #[must_use]
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Arc::new(source));
        self
    }

    pub(crate) fn details_mut(&mut self) -> &mut ErrorDetails {
        &mut self.inner
    }

    /// Returns `true` when automatic retries are safe and appropriate for this error.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(
            self.inner.kind,
            ErrorKind::Unavailable | ErrorKind::RateLimited
        )
    }

    /// Returns `true` when `get_or_set` should degrade gracefully to the producer closure
    /// rather than failing the caller's request.
    #[must_use]
    pub fn is_degradable(&self) -> bool {
        matches!(
            self.inner.kind,
            ErrorKind::Unavailable
                | ErrorKind::RateLimited
                | ErrorKind::DeadlineExceeded
                | ErrorKind::Internal
        )
    }

    /// Returns the server-suggested retry delay as a [`Duration`], if present.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        self.inner.retry_after_ms.map(Duration::from_millis)
    }

    /// Returns the optional machine-readable RFC 9457 error sub-code (for example,
    /// `"golden_locked"` or `"candidate_changed"`), if present.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.inner.code.as_deref()
    }

    fn format_display(&self) -> String {
        match &self.inner.request_id {
            Some(req_id) => format!(
                "SemcacheError({}, status={}): {} [request_id={}]",
                self.inner.kind, self.inner.status, self.inner.detail, req_id
            ),
            None => format!(
                "SemcacheError({}, status={}): {}",
                self.inner.kind, self.inner.status, self.inner.detail
            ),
        }
    }
}

/// Alias for [`SemcacheError`].
pub type Error = SemcacheError;

/// Convenience result alias used across the Semcache SDK.
pub type Result<T> = std::result::Result<T, SemcacheError>;
