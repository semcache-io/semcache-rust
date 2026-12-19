use std::fs;
use std::path::{Path, PathBuf};

/// Hex-encoded disallowed internal substrings (stored encoded so they never appear in source or tests).
const BANNED_SUBSTR_HEX: &[&str] = &[
    "656e76656c6f7065207631",
    "757569647637",
    "757569645f7637",
    "6e6f775f7637",
    "646174612d706c616e65",
    "646174615f706c616e65",
    "6461746120706c616e65",
    "636f6e74726f6c2d706c616e65",
    "636f6e74726f6c5f706c616e65",
    "636f6e74726f6c20706c616e65",
    "63656c6c5f6964",
    "7067766563746f72",
    "6f6e6e78",
    "63726f73732d656e636f646572",
    "63726f73735f656e636f646572",
    "656d62656464696e67",
    "6c6f63616c2d737461636b",
    "6c6f63616c5f737461636b",
    "6f6f6e67612d73747564696f2f73656d6361636865",
    "74696e795f64656e7365",
    "73686f72746c6973745f6b",
    "6e6f6e655f70726f626162696c697479",
    "726564697320676c6f62",
    "6b65797365742d706167696e61746564",
    "736f66742d64656c657465",
    "736f66745f64656c657465",
    "2f76312f6f70657261746f72",
    "766563746f72206461746162617365",
    "6879627269642072657472696576616c",
    "73656d616e746963206a75646765",
];

/// Hex-encoded disallowed standalone internal tokens matched on identifier/word boundaries.
const BANNED_WORD_HEX: &[&str] = &["6a6576", "636173", "667473"];

fn decode_hex_list(list: &[&str]) -> Vec<String> {
    list.iter()
        .map(|h| {
            let bytes = hex::decode(h).expect("valid hex pattern");
            String::from_utf8(bytes).expect("utf-8 pattern")
        })
        .collect()
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read directory") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + nlen;
        let after_ok = after_idx >= bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

#[test]
fn should_contain_zero_disallowed_internal_terms_in_source_docs_and_fixtures() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_files(&root.join("src"), &mut files);
    collect_files(&root.join("tests"), &mut files);
    collect_files(&root.join("testdata"), &mut files);
    if root.join(".github").exists() {
        collect_files(&root.join(".github"), &mut files);
    }
    files.push(root.join("README.md"));
    files.push(root.join("Cargo.toml"));

    assert!(
        files.len() >= 13,
        "expected at least 13 files to scan, found {}",
        files.len()
    );

    let banned_substr = decode_hex_list(BANNED_SUBSTR_HEX);
    let banned_words = decode_hex_list(BANNED_WORD_HEX);
    let mut violations = Vec::new();

    for path in &files {
        let content = fs::read_to_string(path).expect("read scanned file");
        let lower = content.to_ascii_lowercase();
        let rel = path.strip_prefix(root).unwrap_or(path);

        for needle in &banned_substr {
            if lower.contains(needle) {
                violations.push(format!("{}: matched restricted substring", rel.display()));
            }
        }
        for word in &banned_words {
            if contains_word(&lower, word) {
                violations.push(format!("{}: matched restricted token", rel.display()));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "IP hygiene violations detected:\n{}",
        violations.join("\n")
    );
}

#[test]
fn should_have_zero_internal_workspace_dependencies_in_cargo_toml() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");

    // Only the package name itself may start with "semcache-"; no dependency may reference an internal crate.
    let deps_section = cargo_toml
        .split("[dependencies]")
        .nth(1)
        .expect("Cargo.toml must have [dependencies]");
    assert!(
        !deps_section.contains("semcache-"),
        "standalone SDK must not depend on any internal semcache-* crate"
    );
    assert!(
        !deps_section.contains("path ="),
        "standalone SDK must not use local path dependencies"
    );
}
