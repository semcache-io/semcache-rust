//! Client-side AES-256-GCM answer encryption, key rotation, and deterministic bundle versioning.
//!
//! Encrypted answers are encrypted and authenticated locally in your application before leaving
//! your process; encryption keys never reach Semcache.

use std::collections::HashMap;
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{ErrorKind, Result, SemcacheError};
use crate::types::DocumentManifestEntry;

type HmacSha256 = Hmac<Sha256>;

/// Wire format version byte for client-side encrypted answer payloads.
pub const PAYLOAD_VERSION: u8 = 1;
/// Length of a symmetric customer encryption key in bytes (256 bits).
pub const KEY_LEN: usize = 32;
/// Length of the derived key identifier prefix in bytes.
pub const KEY_ID_LEN: usize = 8;
/// Length of the per-entry random HKDF salt in bytes.
pub const SALT_LEN: usize = 32;
/// Length of the AES-256-GCM nonce in bytes.
pub const NONCE_LEN: usize = 12;
/// Length of the per-cache authenticated plaintext digest in bytes.
pub const DIGEST_LEN: usize = 32;
/// Length of the AES-256-GCM authentication tag in bytes.
pub const TAG_LEN: usize = 16;
/// Length of the fixed header before the ciphertext (`1 + 8 + 32 + 12 + 32 = 85` bytes).
pub const HEADER_LEN: usize = 1 + KEY_ID_LEN + SALT_LEN + NONCE_LEN + DIGEST_LEN;
/// Minimum valid byte length of an encrypted answer payload (`HEADER_LEN + TAG_LEN = 101` bytes).
pub const MIN_PAYLOAD_LEN: usize = HEADER_LEN + TAG_LEN;

const KID_PREFIX: &[u8] = b"semcache.kid.v1\0";
const ANSWER_KEY_INFO: &[u8] = b"semcache.answer.v1";
const DIGEST_KEY_INFO: &[u8] = b"semcache.digest.v1";
const BUNDLE_VERSION_PREFIX: &[u8] = b"semcache.bundle_version.v1\0";
const BUNDLE_MANIFEST_VERSION_PREFIX: &[u8] = b"semcache.bundle_manifest_version.v1\0";

/// Context metadata cryptographically bound into AES-256-GCM associated data so encrypted answers
/// cannot be swapped across caches, bundles, versions, or questions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeBinding<'a> {
    /// Owning cache UUID.
    pub cache_id: Uuid,
    /// Knowledge bundle identifier.
    pub bundle_id: &'a str,
    /// Effective bundle version (use `"default"` when omitted on the request).
    pub bundle_version: &'a str,
    /// Canonical question stored with this answer.
    pub question: &'a str,
}

#[derive(Clone)]
struct SecretKey([u8; KEY_LEN]);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Customer keyring holding one active 256-bit key (`current`) and zero or more rotated `previous`
/// keys for zero-downtime key rotation.
#[derive(Clone)]
pub struct Keyring {
    current: SecretKey,
    current_id: [u8; KEY_ID_LEN],
    keys_by_id: HashMap<[u8; KEY_ID_LEN], SecretKey>,
    previous_count: usize,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("current_key_id", &self.current_key_id_hex())
            .field("previous_keys", &self.previous_count)
            .finish()
    }
}

impl Keyring {
    /// Constructs a keyring from an active 32-byte key and optional rotated previous keys.
    ///
    /// New writes always encrypt with `current`; reads look up the key matching the payload's
    /// 8-byte key identifier across `current` and `previous`.
    #[must_use]
    pub fn new(current: [u8; KEY_LEN], previous: impl IntoIterator<Item = [u8; KEY_LEN]>) -> Self {
        let current_id = derive_key_id(&current);
        let mut keys_by_id = HashMap::new();
        keys_by_id.insert(current_id, SecretKey(current));

        let mut previous_count = 0usize;
        for prev in previous {
            previous_count += 1;
            let pid = derive_key_id(&prev);
            keys_by_id.entry(pid).or_insert(SecretKey(prev));
        }

        Self {
            current: SecretKey(current),
            current_id,
            keys_by_id,
            previous_count,
        }
    }

    /// Convenience constructor for a keyring with a single active key and no rotated previous keys.
    #[must_use]
    pub fn single(current: [u8; KEY_LEN]) -> Self {
        Self::new(current, [])
    }

    /// Constructs a keyring from standard Base64-encoded 32-byte keys.
    pub fn from_base64(current: &str, previous: &[&str]) -> Result<Self> {
        let current_key = decode_key_base64("current", current)?;
        let mut prev_keys = Vec::with_capacity(previous.len());
        for (idx, raw) in previous.iter().enumerate() {
            prev_keys.push(decode_key_base64(&format!("previous[{idx}]"), raw)?);
        }
        Ok(Self::new(current_key, prev_keys))
    }

    /// Generates a cryptographically random 32-byte (256-bit) encryption key using OS randomness.
    #[must_use]
    pub fn generate_key() -> [u8; KEY_LEN] {
        let mut key = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut key);
        key
    }

    /// Generates a cryptographically random 32-byte key encoded as standard Base64.
    #[must_use]
    pub fn generate_key_base64() -> String {
        let mut key = Self::generate_key();
        let encoded = BASE64_STD.encode(key);
        key.zeroize();
        encoded
    }

    /// Returns the 8-byte key identifier derived from the active (`current`) key.
    #[must_use]
    pub const fn current_key_id(&self) -> [u8; KEY_ID_LEN] {
        self.current_id
    }

    /// Returns the active key identifier as a lowercase 16-character hex string.
    #[must_use]
    pub fn current_key_id_hex(&self) -> String {
        hex::encode(self.current_id)
    }

    pub(crate) const fn current_key(&self) -> &[u8; KEY_LEN] {
        &self.current.0
    }

    pub(crate) fn find(&self, key_id: &[u8; KEY_ID_LEN]) -> Option<&[u8; KEY_LEN]> {
        self.keys_by_id.get(key_id).map(|k| &k.0)
    }
}

fn decode_key_base64(field: &str, encoded: &str) -> Result<[u8; KEY_LEN]> {
    let mut raw = BASE64_STD
        .decode(encoded.trim())
        .map_err(|e| SemcacheError::field(field, format!("invalid base64 key: {e}")))?;
    if raw.len() != KEY_LEN {
        let len = raw.len();
        raw.zeroize();
        return Err(SemcacheError::field(
            field,
            format!("encryption key must be exactly {KEY_LEN} bytes (got {len})"),
        ));
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&raw);
    raw.zeroize();
    Ok(key)
}

/// Derives the 8-byte key identifier for a 32-byte symmetric key (`SHA-256("semcache.kid.v1\0" || key)[..8]`).
#[must_use]
pub fn derive_key_id(key: &[u8; KEY_LEN]) -> [u8; KEY_ID_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(KID_PREFIX);
    hasher.update(key);
    let digest = hasher.finalize();
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&digest[..KEY_ID_LEN]);
    id
}

fn hkdf_expand_32(ikm: &[u8; KEY_LEN], salt: &[u8], info: &[u8]) -> Result<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; KEY_LEN];
    hk.expand(info, &mut okm).map_err(|_| {
        SemcacheError::new(
            ErrorKind::Internal,
            500,
            "failed deriving subkey via HKDF-SHA256",
        )
    })?;
    Ok(okm)
}

fn compute_digest(
    key: &[u8; KEY_LEN],
    cache_id: Uuid,
    plaintext: &[u8],
) -> Result<[u8; DIGEST_LEN]> {
    let mut digest_key = hkdf_expand_32(key, cache_id.as_bytes(), DIGEST_KEY_INFO)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&digest_key).map_err(|_| {
        digest_key.zeroize();
        SemcacheError::new(ErrorKind::Internal, 500, "failed initializing HMAC-SHA256")
    })?;
    digest_key.zeroize();
    mac.update(plaintext);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn push_lp32(buf: &mut Vec<u8>, value: &str, field: &str) -> Result<()> {
    let len = u32::try_from(value.len()).map_err(|_| {
        SemcacheError::field(field, "binding field exceeds maximum encodable length")
    })?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
    Ok(())
}

fn build_aad(
    version: u8,
    key_id: &[u8; KEY_ID_LEN],
    binding: &EnvelopeBinding<'_>,
    digest: &[u8; DIGEST_LEN],
) -> Result<Vec<u8>> {
    let cap = 1
        + KEY_ID_LEN
        + 16
        + (4 + binding.bundle_id.len())
        + (4 + binding.bundle_version.len())
        + (4 + binding.question.len())
        + DIGEST_LEN;
    let mut aad = Vec::with_capacity(cap);
    aad.push(version);
    aad.extend_from_slice(key_id);
    aad.extend_from_slice(binding.cache_id.as_bytes());
    push_lp32(&mut aad, binding.bundle_id, "bundle_id")?;
    push_lp32(&mut aad, binding.bundle_version, "bundle_version")?;
    push_lp32(&mut aad, binding.question, "question")?;
    aad.extend_from_slice(digest);
    Ok(aad)
}

/// Encrypts `plaintext` with the keyring's active key using client-side AES-256-GCM encryption
/// bound to `binding`.
pub fn encrypt(
    keyring: &Keyring,
    binding: &EnvelopeBinding<'_>,
    plaintext: &str,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    encrypt_with_salt_and_nonce(keyring, binding, plaintext, salt, nonce)
}

/// Deterministic encryption helper for wire-vector verification tests.
#[doc(hidden)]
pub fn encrypt_with_salt_and_nonce(
    keyring: &Keyring,
    binding: &EnvelopeBinding<'_>,
    plaintext: &str,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let key = keyring.current_key();
    let key_id = keyring.current_key_id();
    let plaintext_bytes = plaintext.as_bytes();

    let mut enc_key = hkdf_expand_32(key, &salt, ANSWER_KEY_INFO)?;
    let digest = compute_digest(key, binding.cache_id, plaintext_bytes)?;
    let aad = build_aad(PAYLOAD_VERSION, &key_id, binding, &digest)?;

    let cipher = Aes256Gcm::new_from_slice(&enc_key).map_err(|_| {
        enc_key.zeroize();
        SemcacheError::new(ErrorKind::Internal, 500, "failed initializing AES-256-GCM")
    })?;
    enc_key.zeroize();

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| {
            SemcacheError::new(ErrorKind::Internal, 500, "AES-256-GCM encryption failed")
        })?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.push(PAYLOAD_VERSION);
    out.extend_from_slice(&key_id);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&digest);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates an encrypted answer payload using `keyring` and verifies that it is
/// bound to `binding`.
pub fn decrypt(keyring: &Keyring, binding: &EnvelopeBinding<'_>, payload: &[u8]) -> Result<String> {
    if payload.len() < MIN_PAYLOAD_LEN {
        return Err(SemcacheError::invalid_input(format!(
            "encrypted answer payload too short ({} bytes, minimum {MIN_PAYLOAD_LEN})",
            payload.len()
        )));
    }
    let version = payload[0];
    if version != PAYLOAD_VERSION {
        return Err(SemcacheError::invalid_input(format!(
            "unsupported encrypted answer payload version {version}"
        )));
    }

    let mut key_id = [0u8; KEY_ID_LEN];
    key_id.copy_from_slice(&payload[1..1 + KEY_ID_LEN]);
    let salt_start = 1 + KEY_ID_LEN;
    let nonce_start = salt_start + SALT_LEN;
    let digest_start = nonce_start + NONCE_LEN;
    let ct_start = digest_start + DIGEST_LEN;

    let salt = &payload[salt_start..nonce_start];
    let nonce = &payload[nonce_start..digest_start];
    let mut digest = [0u8; DIGEST_LEN];
    digest.copy_from_slice(&payload[digest_start..ct_start]);
    let ciphertext = &payload[ct_start..];

    let key = keyring.find(&key_id).ok_or_else(|| {
        SemcacheError::invalid_input(format!("unknown encryption key_id {}", hex::encode(key_id)))
    })?;

    let mut enc_key = hkdf_expand_32(key, salt, ANSWER_KEY_INFO)?;
    let aad = build_aad(version, &key_id, binding, &digest)?;

    let cipher = Aes256Gcm::new_from_slice(&enc_key).map_err(|_| {
        enc_key.zeroize();
        SemcacheError::new(ErrorKind::Internal, 500, "failed initializing AES-256-GCM")
    })?;
    enc_key.zeroize();

    let plaintext_bytes = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            SemcacheError::invalid_input(
                "encrypted answer authentication failed (tampered payload or mismatched binding)",
            )
        })?;

    let expected_digest = compute_digest(key, binding.cache_id, &plaintext_bytes)?;
    if !bool::from(expected_digest.ct_eq(&digest)) {
        return Err(SemcacheError::invalid_input(
            "encrypted answer digest verification failed",
        ));
    }

    String::from_utf8(plaintext_bytes).map_err(|e| {
        SemcacheError::invalid_input(format!("decrypted answer is not valid UTF-8: {e}"))
    })
}

pub(crate) fn encrypt_base64(
    keyring: &Keyring,
    binding: &EnvelopeBinding<'_>,
    plaintext: &str,
) -> Result<String> {
    let raw = encrypt(keyring, binding, plaintext)?;
    Ok(BASE64_STD.encode(raw))
}

pub(crate) fn decrypt_base64(
    keyring: &Keyring,
    binding: &EnvelopeBinding<'_>,
    encoded: &str,
) -> Result<String> {
    let raw = BASE64_STD
        .decode(encoded.trim())
        .map_err(|e| SemcacheError::invalid_input(format!("invalid base64 payload: {e}")))?;
    decrypt(keyring, binding, &raw)
}

/// Computes a deterministic, order-independent multi-document `bundle_version` fingerprint
/// (`sha256:<64-lowercase-hex>`), byte-for-byte compatible across Semcache SDKs.
#[must_use]
pub fn bundle_version(parts: &[(&str, &[u8])]) -> String {
    let mut sorted: Vec<(&str, &[u8])> = parts.to_vec();
    sorted.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then_with(|| a.1.cmp(b.1))
    });

    let mut hasher = Sha256::new();
    hasher.update(BUNDLE_VERSION_PREFIX);
    for (name, content) in sorted {
        hasher.update((name.len() as u64).to_be_bytes());
        hasher.update(name.as_bytes());
        hasher.update((content.len() as u64).to_be_bytes());
        hasher.update(content);
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Trims strictly ASCII whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`, `'\x0b'`, `'\x0c'`)
/// so cross-SDK manifest hashes agree byte-for-byte across JS, Python, Go, and Rust (`BB-307`).
fn trim_ascii_whitespace(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

fn hash_manifest_pairs(mut keyed: Vec<(&str, &str)>) -> String {
    keyed.sort_unstable();

    let mut hasher = Sha256::new();
    hasher.update(BUNDLE_MANIFEST_VERSION_PREFIX);
    for (key, hash) in keyed {
        hasher.update((key.len() as u64).to_be_bytes());
        hasher.update(key.as_bytes());
        hasher.update((hash.len() as u64).to_be_bytes());
        hasher.update(hash.as_bytes());
    }
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

/// Computes a deterministic, order-independent multi-document `bundle_version` fingerprint
/// (`sha256:<64-lowercase-hex>`) from a list of [`DocumentManifestEntry`] descriptors,
/// byte-for-byte compatible across Semcache SDKs.
///
/// Each document is keyed by its ASCII-trimmed non-empty `doc_id`, falling back to its
/// ASCII-trimmed `filename`, paired with its ASCII-trimmed content `hash`.
/// Prefer [`try_bundle_version_from_manifest`] when validating untrusted manifests.
#[must_use]
pub fn bundle_version_from_manifest(docs: &[DocumentManifestEntry]) -> String {
    let keyed: Vec<(&str, &str)> = docs
        .iter()
        .map(|d| {
            let key = d
                .doc_id
                .as_deref()
                .map(trim_ascii_whitespace)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| trim_ascii_whitespace(&d.filename));
            (key, trim_ascii_whitespace(&d.hash))
        })
        .collect();
    hash_manifest_pairs(keyed)
}

/// Validating variant of [`bundle_version_from_manifest`] that rejects documents missing a
/// non-empty key (`doc_id` or `filename`) or `hash` after canonical ASCII whitespace trimming,
/// matching the TypeScript, Python, and Go SDKs.
pub fn try_bundle_version_from_manifest(docs: &[DocumentManifestEntry]) -> Result<String> {
    let mut keyed: Vec<(&str, &str)> = Vec::with_capacity(docs.len());
    for (idx, d) in docs.iter().enumerate() {
        let key = d
            .doc_id
            .as_deref()
            .map(trim_ascii_whitespace)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| trim_ascii_whitespace(&d.filename));
        if key.is_empty() {
            return Err(SemcacheError::invalid_input(format!(
                "document[{idx}] must have non-empty doc_id or filename"
            )));
        }
        let hash = trim_ascii_whitespace(&d.hash);
        if hash.is_empty() {
            return Err(SemcacheError::invalid_input(format!(
                "document[{idx}].hash must not be empty"
            )));
        }
        keyed.push((key, hash));
    }
    Ok(hash_manifest_pairs(keyed))
}
