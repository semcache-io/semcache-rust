//! Bounded retry policy, `Retry-After` parsing, and full-jitter exponential backoff.

use std::time::{Duration, SystemTime};

use rand::Rng;

use crate::error::{Result, SemcacheError};

/// Configuration for automatic bounded retries on transient errors (`429`, `502`, `503`,
/// and transient network failures).
///
/// Conditional writes (`only_if_new`, `if_match`, `if_revision`) are never retried automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total number of attempts including the initial call (must be `>= 1`; default `3`).
    pub max_attempts: usize,
    /// Base backoff delay for full-jitter exponential backoff (default `100ms`).
    pub initial_backoff: Duration,
    /// Upper cap for full-jitter exponential backoff (must be `>= initial_backoff`; default `1s`).
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(1),
        }
    }
}

impl RetryPolicy {
    /// Validates retry policy bounds.
    pub fn validate(&self) -> Result<()> {
        if self.max_attempts < 1 {
            return Err(SemcacheError::field("retry.max_attempts", "must be >= 1"));
        }
        if self.max_backoff < self.initial_backoff {
            return Err(SemcacheError::field(
                "retry.max_backoff",
                "must be >= initial_backoff",
            ));
        }
        Ok(())
    }
}

/// Parses an HTTP `Retry-After` header value in either integer-seconds (`"2"`) or IMF-fixdate
/// HTTP-date (`"Wed, 21 Oct 2015 07:28:00 GMT"`) format relative to `now`.
#[must_use]
pub fn parse_retry_after(raw: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(secs) = trimmed.parse::<u64>()
    {
        return Some(Duration::from_secs(secs));
    }
    if let Ok(target) = httpdate::parse_http_date(trimmed) {
        return Some(target.duration_since(now).unwrap_or(Duration::ZERO));
    }
    None
}

/// Computes the sleep duration before retry attempt `attempt + 1` (1-indexed `attempt`), honoring
/// an explicit `Retry-After` delay when present or applying full-jitter exponential backoff.
pub(crate) fn compute_backoff(
    attempt: usize,
    policy: &RetryPolicy,
    retry_after: Option<Duration>,
) -> Duration {
    if let Some(wait) = retry_after {
        return wait;
    }
    let shift = attempt.saturating_sub(1).min(31) as u32;
    let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    let cap = policy
        .initial_backoff
        .saturating_mul(factor)
        .min(policy.max_backoff);
    if cap.is_zero() {
        return Duration::ZERO;
    }
    let cap_nanos = u64::try_from(cap.as_nanos()).unwrap_or(u64::MAX);
    let jittered = rand::thread_rng().gen_range(0..=cap_nanos);
    Duration::from_nanos(jittered)
}
