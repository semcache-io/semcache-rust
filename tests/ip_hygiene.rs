use std::fs;
use std::path::Path;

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

#[test]
fn should_keep_readme_version_aligned_with_cargo_toml() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    let pkg_version = env!("CARGO_PKG_VERSION");
    let mut parts = pkg_version.split('.');
    let major = parts.next().expect("major version");
    let minor = parts.next().expect("minor version");
    let expected = format!("semcache-sdk = \"{major}.{minor}\"");
    assert!(
        readme.contains(&expected),
        "README.md must list `{expected}` matching Cargo.toml version {pkg_version}"
    );
}
