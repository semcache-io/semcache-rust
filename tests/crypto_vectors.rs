use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::Deserialize;
use uuid::Uuid;

use semcache_sdk::crypto::{
    DIGEST_LEN, HEADER_LEN, KEY_ID_LEN, MIN_PAYLOAD_LEN, NONCE_LEN, PAYLOAD_VERSION, SALT_LEN,
    encrypt_with_salt_and_nonce,
};
use semcache_sdk::{
    DocumentManifestEntry, EnvelopeBinding, ErrorKind, Keyring, bundle_version,
    bundle_version_from_manifest, decrypt, derive_key_id, encrypt,
    try_bundle_version_from_manifest,
};

#[derive(Debug, Deserialize)]
struct VectorFile {
    version: u8,
    cases: Vec<VectorCase>,
}

#[derive(Debug, Deserialize)]
struct VectorCase {
    name: String,
    key_base64: String,
    key_id_hex: String,
    cache_id: String,
    bundle_id: String,
    bundle_version: String,
    question: String,
    plaintext: String,
    salt_hex: String,
    nonce_hex: String,
    digest_hex: String,
    envelope_base64: String,
}

fn load_vectors() -> VectorFile {
    let raw = include_str!("../testdata/crypto_v1.json");
    serde_json::from_str(raw).expect("testdata/crypto_v1.json should parse")
}

#[test]
fn should_match_all_five_vendored_crypto_vectors_byte_for_byte() {
    let file = load_vectors();
    assert_eq!(file.version, PAYLOAD_VERSION);
    assert_eq!(file.cases.len(), 5);

    for case in &file.cases {
        let key_vec = BASE64_STD
            .decode(&case.key_base64)
            .expect("valid base64 key");
        let key: [u8; 32] = key_vec.try_into().expect("32-byte key");

        let derived_id = derive_key_id(&key);
        assert_eq!(
            hex::encode(derived_id),
            case.key_id_hex,
            "case '{}' key_id mismatch",
            case.name
        );

        let keyring = Keyring::from_base64(&case.key_base64, &[]).expect("keyring from base64");
        assert_eq!(keyring.current_key_id(), derived_id);
        assert_eq!(keyring.current_key_id_hex(), case.key_id_hex);

        let cache_id = Uuid::parse_str(&case.cache_id).expect("valid UUID");
        let binding = EnvelopeBinding {
            cache_id,
            bundle_id: &case.bundle_id,
            bundle_version: &case.bundle_version,
            question: &case.question,
        };

        let expected_payload = BASE64_STD
            .decode(&case.envelope_base64)
            .expect("valid base64 payload");

        // Verify decryption against vendored ciphertext.
        let decrypted =
            decrypt(&keyring, &binding, &expected_payload).expect("decrypt vendored vector");
        assert_eq!(
            decrypted, case.plaintext,
            "case '{}' plaintext mismatch",
            case.name
        );

        // Verify exact deterministic encryption reproduces the exact wire bytes and digest.
        let salt: [u8; SALT_LEN] = hex::decode(&case.salt_hex)
            .expect("salt hex")
            .try_into()
            .expect("32-byte salt");
        let nonce: [u8; NONCE_LEN] = hex::decode(&case.nonce_hex)
            .expect("nonce hex")
            .try_into()
            .expect("12-byte nonce");

        let produced =
            encrypt_with_salt_and_nonce(&keyring, &binding, &case.plaintext, salt, nonce)
                .expect("deterministic encrypt");
        assert_eq!(
            BASE64_STD.encode(&produced),
            case.envelope_base64,
            "case '{}' wire payload mismatch",
            case.name
        );

        let digest_start = 1 + KEY_ID_LEN + SALT_LEN + NONCE_LEN;
        let digest_end = digest_start + DIGEST_LEN;
        assert_eq!(
            hex::encode(&produced[digest_start..digest_end]),
            case.digest_hex,
            "case '{}' digest mismatch",
            case.name
        );
    }
}

#[test]
fn should_support_key_rotation_and_reject_unknown_keys() {
    let old_key = Keyring::generate_key();
    let new_key = Keyring::generate_key();
    assert_ne!(old_key, new_key);

    let cache_id = Uuid::new_v4();
    let binding = EnvelopeBinding {
        cache_id,
        bundle_id: "docs/contract.pdf",
        bundle_version: "v2",
        question: "What is the termination clause?",
    };

    let old_ring = Keyring::single(old_key);
    let payload = encrypt(&old_ring, &binding, "30 days written notice").expect("encrypt old");

    // Rotated keyring with new active key + old previous key decrypts seamlessly.
    let rotated = Keyring::new(new_key, [old_key]);
    assert_eq!(
        decrypt(&rotated, &binding, &payload).expect("decrypt rotated"),
        "30 days written notice"
    );

    // Base64 constructor also supports rotation.
    let rotated_b64 =
        Keyring::from_base64(&BASE64_STD.encode(new_key), &[&BASE64_STD.encode(old_key)])
            .expect("from_base64 rotated");
    assert_eq!(
        decrypt(&rotated_b64, &binding, &payload).expect("decrypt rotated b64"),
        "30 days written notice"
    );

    // Keyring without the old key fails cleanly with InvalidInput.
    let new_only = Keyring::single(new_key);
    let err = decrypt(&new_only, &binding, &payload).unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert!(err.detail.contains("unknown encryption key_id"));
}

#[test]
fn should_reject_wrong_binding_and_tampered_payloads() {
    let key = Keyring::generate_key();
    let keyring = Keyring::single(key);
    let cache_id = Uuid::new_v4();
    let binding = EnvelopeBinding {
        cache_id,
        bundle_id: "docs/q1.pdf",
        bundle_version: "v1",
        question: "What was Q1 revenue?",
    };

    let payload = encrypt(&keyring, &binding, "$42.5M GAAP").expect("encrypt");
    assert!(payload.len() >= MIN_PAYLOAD_LEN);

    // Wrong cache_id.
    let wrong_cache = EnvelopeBinding {
        cache_id: Uuid::new_v4(),
        ..binding
    };
    assert_eq!(
        decrypt(&keyring, &wrong_cache, &payload).unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // Wrong bundle_id.
    let wrong_bundle = EnvelopeBinding {
        bundle_id: "docs/q2.pdf",
        ..binding
    };
    assert_eq!(
        decrypt(&keyring, &wrong_bundle, &payload).unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // Wrong bundle_version.
    let wrong_version = EnvelopeBinding {
        bundle_version: "v2",
        ..binding
    };
    assert_eq!(
        decrypt(&keyring, &wrong_version, &payload)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );

    // Wrong question.
    let wrong_question = EnvelopeBinding {
        question: "What was Q2 revenue?",
        ..binding
    };
    assert_eq!(
        decrypt(&keyring, &wrong_question, &payload)
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );

    // Tampered ciphertext byte.
    let mut bad_ct = payload.clone();
    bad_ct[HEADER_LEN] ^= 0x01;
    assert_eq!(
        decrypt(&keyring, &binding, &bad_ct).unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // Tampered auth tag byte.
    let mut bad_tag = payload.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x80;
    assert_eq!(
        decrypt(&keyring, &binding, &bad_tag).unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // Tampered embedded digest byte.
    let mut bad_digest = payload.clone();
    let digest_idx = 1 + KEY_ID_LEN + SALT_LEN + NONCE_LEN;
    bad_digest[digest_idx] ^= 0xff;
    assert_eq!(
        decrypt(&keyring, &binding, &bad_digest).unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // Unsupported version byte.
    let mut bad_ver = payload.clone();
    bad_ver[0] = 2;
    assert_eq!(
        decrypt(&keyring, &binding, &bad_ver).unwrap_err().kind,
        ErrorKind::InvalidInput
    );

    // Truncated payload.
    assert_eq!(
        decrypt(&keyring, &binding, &payload[..MIN_PAYLOAD_LEN - 1])
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
}

#[test]
fn should_generate_keys_validate_base64_and_redact_debug() {
    let k1 = Keyring::generate_key_base64();
    let k2 = Keyring::generate_key_base64();
    assert_ne!(k1, k2);

    let ring = Keyring::from_base64(&k1, &[&k2]).expect("valid generated keys");
    let dbg = format!("{ring:?}");
    assert!(!dbg.contains(&k1), "Debug must not expose raw base64 key");
    assert!(dbg.contains(&ring.current_key_id_hex()));

    // Bad base64 and wrong key sizes fail cleanly.
    assert_eq!(
        Keyring::from_base64("!!!not-base64!!!", &[])
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    let short_b64 = BASE64_STD.encode([0u8; 16]);
    assert_eq!(
        Keyring::from_base64(&short_b64, &[]).unwrap_err().kind,
        ErrorKind::InvalidInput
    );
    let long_b64 = BASE64_STD.encode([0u8; 33]);
    assert_eq!(
        Keyring::from_base64(&k1, &[&long_b64]).unwrap_err().kind,
        ErrorKind::InvalidInput
    );
}

#[test]
fn should_compute_order_independent_exact_bundle_version_hash() {
    let v1 = bundle_version(&[("b.txt", b"beta"), ("a.txt", b"alpha")]);
    let v2 = bundle_version(&[("a.txt", b"alpha"), ("b.txt", b"beta")]);
    assert_eq!(v1, v2);
    assert_eq!(
        v1,
        "sha256:f0d668531eb951b73cb938fc3b5499aa19fcf41436b8a0137a956044b2927d5e"
    );

    // Content change changes hash.
    let v3 = bundle_version(&[("a.txt", b"alpha"), ("b.txt", b"BETA")]);
    assert_ne!(v1, v3);

    // Same file name with distinct contents is also order-independent.
    let dup1 = bundle_version(&[("doc.md", b"part-2"), ("doc.md", b"part-1")]);
    let dup2 = bundle_version(&[("doc.md", b"part-1"), ("doc.md", b"part-2")]);
    assert_eq!(dup1, dup2);

    // Multibyte UTF-8 filenames and payloads work deterministically.
    let utf1 = bundle_version(&[("合同/café.txt", "条款".as_bytes()), ("a.txt", b"1")]);
    let utf2 = bundle_version(&[("a.txt", b"1"), ("合同/café.txt", "条款".as_bytes())]);
    assert_eq!(utf1, utf2);
}

#[test]
fn should_compute_order_independent_bundle_version_from_manifest_matching_wire_formula() {
    use sha2::{Digest, Sha256};

    let doc_a = DocumentManifestEntry::new("alpha.pdf", "sha256:aaa111", 1024)
        .doc_id("doc-alpha")
        .title("Alpha Spec");
    let doc_b = DocumentManifestEntry::new("beta.pdf", "sha256:bbb222", 2048);

    let v_ab = bundle_version_from_manifest(&[doc_a.clone(), doc_b.clone()]);
    let v_ba = bundle_version_from_manifest(&[doc_b.clone(), doc_a.clone()]);
    assert!(v_ab.starts_with("sha256:"));
    assert_eq!(v_ab.len(), 7 + 64);
    assert_eq!(v_ab, v_ba);

    // Cross-check exact cross-SDK wire formula (`semcache.bundle_manifest_version.v1\0` + sorted (key, hash)).
    // Note: "beta.pdf" < "doc-alpha" lexicographically.
    let mut expected = Sha256::new();
    expected.update(b"semcache.bundle_manifest_version.v1\0");
    for (k, h) in [
        ("beta.pdf", "sha256:bbb222"),
        ("doc-alpha", "sha256:aaa111"),
    ] {
        expected.update((k.len() as u64).to_be_bytes());
        expected.update(k.as_bytes());
        expected.update((h.len() as u64).to_be_bytes());
        expected.update(h.as_bytes());
    }
    assert_eq!(v_ab, format!("sha256:{}", hex::encode(expected.finalize())));

    // Blank/whitespace doc_id falls back to trimmed filename; trimmed hashes match.
    let doc_b_whitespace =
        DocumentManifestEntry::new("  beta.pdf  ", "  sha256:bbb222  ", 99999).doc_id("   ");
    assert_eq!(
        bundle_version_from_manifest(&[doc_a.clone(), doc_b_whitespace]),
        v_ab
    );

    // Changing content hash produces a distinct version fingerprint.
    let doc_b_changed = DocumentManifestEntry::new("beta.pdf", "sha256:ccc333", 2048);
    assert_ne!(
        bundle_version_from_manifest(&[doc_a.clone(), doc_b_changed]),
        v_ab
    );

    // Multibyte UTF-8 keys and hashes are deterministic and order-independent.
    let utf_a = DocumentManifestEntry::new("合同/条款.pdf", "sha256:111", 500);
    let utf_b = DocumentManifestEntry::new("café.pdf", "sha256:222", 600).doc_id("文档-1");
    assert_eq!(
        bundle_version_from_manifest(&[utf_a.clone(), utf_b.clone()]),
        bundle_version_from_manifest(&[utf_b, utf_a])
    );

    // Cross-SDK canonical ASCII-only whitespace trimming vector (preserves U+FEFF, U+0085, U+001F).
    let canon = DocumentManifestEntry::new(
        " \t\u{feff}a.pdf\u{0085}\r\n ",
        " \u{001f}sha256:123\x0b\x0c ",
        12,
    );
    let want_canon = "sha256:a7857e1343569aaf98c90b9c4f51778f5906d23794cf014b5731fc80e97331be";
    assert_eq!(
        bundle_version_from_manifest(std::slice::from_ref(&canon)),
        want_canon
    );
    assert_eq!(
        try_bundle_version_from_manifest(&[canon]).unwrap(),
        want_canon
    );

    // Validating variant rejects blank keys or hashes.
    let missing_key = DocumentManifestEntry::new("\t\r\n", "sha256:123", 0).doc_id("   ");
    assert_eq!(
        try_bundle_version_from_manifest(&[missing_key])
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
    let missing_hash = DocumentManifestEntry::new("a.pdf", " \x0b\x0c ", 0);
    assert_eq!(
        try_bundle_version_from_manifest(&[missing_hash])
            .unwrap_err()
            .kind,
        ErrorKind::InvalidInput
    );
}
